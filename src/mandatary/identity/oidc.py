# Copyright 2026 Noel Kirthiraj
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Workload identity from an enterprise identity provider (whitepaper 6.1): Entra ID and Okta.

The agent obtains an access token for the gateway from its organization's provider, by Entra
workload identity federation or an Okta client-credentials grant, and presents it. The adapter
discovers the provider's keys (OIDC discovery), verifies issuer, audience, expiry and age, and
accepts only an application's token, never a person's. A token with ``cnf.jkt`` (an Okta DPoP-bound
token) is bound to that key; otherwise it is bound to the first DPoP key it is presented with.
"""

from __future__ import annotations

import time
from typing import Any

import httpx2 as httpx
from joserfc import jws, jwt
from joserfc.errors import JoseError
from joserfc.jwk import KeySet

from mandatary.canonical import sha256_digest
from mandatary.identity import IdentityError, WorkloadIdentity
from mandatary.identity.jwks import Refreshing, fetch_json

CLOCK_SKEW = 60


def _invalid(message: str) -> IdentityError:
    return IdentityError("workload-credential-invalid", message)


class OidcWorkloadAdapter:
    """Shared verification for an OIDC provider's workload access tokens."""

    type = "oidc"
    identity_claim = "sub"

    def __init__(self, issuer: str, audience: str, http: httpx.Client, max_age_seconds: int) -> None:
        self.issuer, self.audience, self.max_age = issuer.rstrip("/"), audience, max_age_seconds
        self._discovery = Refreshing(lambda: fetch_json(http, f"{self.issuer}/.well-known/openid-configuration"))
        self._keys = Refreshing(lambda: fetch_json(http, self._jwks_uri()))

    def _jwks_uri(self) -> str:
        document = self._discovery.get()
        if document.get("issuer", "").rstrip("/") != self.issuer:
            raise _invalid("the provider's discovery document names a different issuer")
        uri = document.get("jwks_uri")
        if not isinstance(uri, str):
            raise _invalid("the provider publishes no jwks_uri")
        return uri

    def check(self, claims: dict[str, Any]) -> None:
        """Provider-specific checks that this is an application's token. Raise IdentityError."""

    def verify(self, credential: str, audience: str) -> WorkloadIdentity:
        try:
            kid = jws.extract_compact(credential.encode("ascii")).protected.get("kid")
        except (JoseError, ValueError, UnicodeError) as exc:
            raise _invalid(f"malformed token: {exc}") from exc
        keys = KeySet.import_key_set(self._keys.get(kid if isinstance(kid, str) else None))  # type: ignore[arg-type]
        try:
            claims = dict(jwt.decode(credential, keys, algorithms=["ES256", "RS256", "PS256"]).claims)
        except (JoseError, ValueError) as exc:
            raise _invalid(f"token signature does not verify against {self.issuer}: {exc}") from exc
        now = time.time()
        aud = claims.get("aud")
        audiences = aud if isinstance(aud, list) else [aud]
        if claims.get("iss") != self.issuer:
            raise _invalid("token issued by another provider")
        if self.audience not in audiences:
            raise _invalid("token is for another audience")
        exp, iat, nbf = claims.get("exp"), claims.get("iat"), claims.get("nbf", claims.get("iat"))
        if not isinstance(exp, (int, float)) or exp + CLOCK_SKEW < now:
            raise _invalid("token has expired")
        if not isinstance(iat, (int, float)) or now - iat > self.max_age or iat > now + CLOCK_SKEW:
            raise _invalid(f"token is older than {self.max_age} seconds or from the future")
        if isinstance(nbf, (int, float)) and nbf > now + CLOCK_SKEW:
            raise _invalid("token is not yet valid")
        self.check(claims)
        identity = claims.get(self.identity_claim)
        if not isinstance(identity, str) or not identity:
            raise _invalid(f"token has no {self.identity_claim} claim")
        cnf = claims.get("cnf")
        if isinstance(cnf, dict) and isinstance(cnf.get("jkt"), str):
            return WorkloadIdentity(type=self.type, id=identity, jkt=cnf["jkt"], expires_at=int(exp))
        token_id = claims.get("jti") or claims.get("uti") or sha256_digest(credential.encode())
        return WorkloadIdentity(
            type=self.type,
            id=identity,
            jkt=None,
            credential_id=f"{self.issuer}#{token_id}",
            expires_at=int(exp),
        )


class EntraAdapter(OidcWorkloadAdapter):
    """Microsoft Entra ID, v2 tokens, one tenant. The identity is the service principal's ``oid``."""

    type = "entra-fic"
    identity_claim = "oid"

    def __init__(self, authority: str, tenant_id: str, audience: str, http: httpx.Client, max_age_seconds: int):
        self.tenant_id = tenant_id
        super().__init__(f"{authority.rstrip('/')}/{tenant_id}/v2.0", audience, http, max_age_seconds)

    def check(self, claims: dict[str, Any]) -> None:
        if claims.get("tid") != self.tenant_id:
            raise _invalid("token is from another tenant")
        if claims.get("idtyp") != "app" or "scp" in claims:
            raise _invalid("token is a person's, not an application's (idtyp app, no scp)")


class OktaAdapter(OidcWorkloadAdapter):
    """An Okta authorization server. The identity is the client ID (``sub`` equals ``cid``)."""

    type = "okta"
    identity_claim = "sub"

    def check(self, claims: dict[str, Any]) -> None:
        if not claims.get("cid") or claims.get("cid") != claims.get("sub"):
            raise _invalid("token is a person's, not a client-credentials token (sub must equal cid)")
