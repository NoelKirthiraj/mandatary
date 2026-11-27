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
"""SPIFFE workload identity adapter (whitepaper 6.1).

Trusts one trust domain, whose bundle it fetches from a SPIFFE bundle endpoint (the JWKS format
with ``x509-svid`` and ``jwt-svid`` keys) and refreshes on rotation.

- **X.509-SVID** (preferred): the credential is the PEM certificate chain. The chain is verified
  to the trust domain's X.509 authorities, the SPIFFE ID is the leaf's URI SAN, and the workload
  must sign its DPoP proofs with the SVID's own key, so the task token is bound to it.
- **JWT-SVID**: verified with py-spiffe against the bundle's JWT authorities and the gateway as
  audience. It is a bearer credential, bound to the first DPoP key it is presented with.
"""

from __future__ import annotations

import base64
import datetime as dt
import json
from typing import Any

import httpx2 as httpx
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.verification import PolicyBuilder, Store, VerificationError
from joserfc import jws
from joserfc.errors import JoseError
from joserfc.jwk import ECKey
from spiffe import JwtBundle, JwtSvid, TrustDomain

from mandatary.canonical import sha256_digest
from mandatary.identity import IdentityError, WorkloadIdentity
from mandatary.identity.jwks import Refreshing, fetch_json
from mandatary.keys import thumbprint

PEM_PREFIX = "-----BEGIN CERTIFICATE-----"


def _invalid(message: str) -> IdentityError:
    return IdentityError("workload-credential-invalid", message)


class SpiffeAdapter:
    type = "spiffe"

    def __init__(self, trust_domain: str, bundle_url: str, http: httpx.Client) -> None:
        self.trust_domain = trust_domain
        self._bundle = Refreshing(lambda: fetch_json(http, bundle_url))

    def verify(self, credential: str, audience: str) -> WorkloadIdentity:
        if credential.lstrip().startswith(PEM_PREFIX):
            return self._x509(credential)
        return self._jwt(credential, audience)

    def _spiffe_id(self, value: str) -> str:
        prefix = f"spiffe://{self.trust_domain}/"
        if not value.startswith(prefix):
            raise _invalid(f"SPIFFE ID {value} is not in trust domain {self.trust_domain}")
        return value

    # X.509-SVID

    def _authorities(self) -> list[x509.Certificate]:
        keys = self._bundle.get().get("keys", [])
        roots: list[x509.Certificate] = []
        for key in keys:
            if key.get("use") == "x509-svid":
                roots.extend(x509.load_der_x509_certificate(base64.b64decode(c)) for c in key.get("x5c", []))
        if not roots:
            raise _invalid("the trust bundle has no X.509 authorities")
        return roots

    def _x509(self, credential: str) -> WorkloadIdentity:
        try:
            chain = x509.load_pem_x509_certificates(credential.encode("ascii"))
        except ValueError as exc:
            raise _invalid(f"malformed X.509-SVID: {exc}") from exc
        leaf, intermediates = chain[0], chain[1:]
        verifier = PolicyBuilder().store(Store(self._authorities())).time(dt.datetime.now(dt.UTC))
        try:
            verified = verifier.build_client_verifier().verify(leaf, intermediates)
        except VerificationError as exc:
            raise _invalid(f"X.509-SVID does not chain to the trust domain: {exc}") from exc
        uris = [s.value for s in verified.subjects or [] if isinstance(s, x509.UniformResourceIdentifier)]
        if len(uris) != 1:
            raise _invalid("an X.509-SVID carries exactly one SPIFFE ID")
        public = leaf.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        try:
            jwk = ECKey.import_key(public).as_dict(private=False)
        except ValueError as exc:
            raise _invalid(f"the SVID key is not a P-256 key usable with ES256: {exc}") from exc
        return WorkloadIdentity(
            type=self.type,
            id=self._spiffe_id(uris[0]),
            jkt=thumbprint(dict(jwk)),
            expires_at=int(leaf.not_valid_after_utc.timestamp()),
        )

    # JWT-SVID

    def _jwt(self, credential: str, audience: str) -> WorkloadIdentity:
        try:
            kid = jws.extract_compact(credential.encode("ascii")).protected.get("kid")
        except (JoseError, ValueError, UnicodeError) as exc:
            raise _invalid(f"malformed JWT-SVID: {exc}") from exc
        document: dict[str, Any] = self._bundle.get(kid if isinstance(kid, str) else None)
        jwt_keys = {"keys": [k for k in document.get("keys", []) if k.get("use") == "jwt-svid"]}
        try:
            bundle = JwtBundle.parse(TrustDomain(self.trust_domain), json.dumps(jwt_keys).encode())
            svid = JwtSvid.parse_and_validate(credential, bundle, {audience})
        except Exception as exc:  # py-spiffe raises several unrelated error types
            raise _invalid(f"JWT-SVID rejected: {exc}") from exc
        return WorkloadIdentity(
            type=self.type,
            id=self._spiffe_id(str(svid.spiffe_id)),
            jkt=None,
            credential_id=f"jwt-svid:{sha256_digest(credential.encode())}",
            expires_at=int(svid.expiry),
        )
