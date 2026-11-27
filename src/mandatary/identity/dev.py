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
"""Dev identity adapter: a local certificate authority that issues JWT SVIDs.

It stands in for a SPIFFE trust domain (milestone 5 adds the real adapter). The CA key is
generated into the dev key directory. An SVID names the workload (``sub``) and binds it to
the workload's own key (``cnf.jkt``), which the workload proves on every request with DPoP.
Never use this adapter outside development: whoever holds the CA key can mint any identity.
"""

from __future__ import annotations

import time
import uuid
from pathlib import Path
from typing import Any

from joserfc import jwt
from joserfc.errors import JoseError
from joserfc.jwk import ECKey
from joserfc.jwt import JWTClaimsRegistry

from mandatary.identity import IdentityError, WorkloadIdentity
from mandatary.keys import load_or_create_key

CA_KEY_FILE = "dev-ca.jwk"
SVID_TYP = "JWT"
DEV_TRUST_DOMAIN = "spiffe://dev.mandatary"


class DevIdentityAdapter:
    type = "dev"

    def __init__(self, ca_key: ECKey) -> None:
        self._ca = ca_key

    @classmethod
    def from_dir(cls, key_dir: Path) -> DevIdentityAdapter:
        return cls(load_or_create_key(key_dir / CA_KEY_FILE))

    def issue_svid(self, workload_id: str, workload_jkt: str, audience: str, ttl_seconds: int = 3600) -> str:
        """Issue a JWT SVID for ``workload_id`` bound to the key with thumbprint ``workload_jkt``."""
        if not workload_id.startswith(DEV_TRUST_DOMAIN + "/"):
            raise ValueError(f"dev SVIDs are issued only inside {DEV_TRUST_DOMAIN}")
        now = int(time.time())
        claims: dict[str, Any] = {
            "iss": DEV_TRUST_DOMAIN,
            "sub": workload_id,
            "aud": audience,
            "iat": now,
            "exp": now + ttl_seconds,
            "jti": str(uuid.uuid4()),
            "cnf": {"jkt": workload_jkt},
        }
        return jwt.encode({"alg": "ES256", "kid": self._ca.kid, "typ": SVID_TYP}, claims, self._ca)

    def verify(self, credential: str, audience: str) -> WorkloadIdentity:
        try:
            token = jwt.decode(credential, self._ca, algorithms=["ES256"])
            JWTClaimsRegistry(
                iss={"essential": True, "value": DEV_TRUST_DOMAIN},
                aud={"essential": True, "value": audience},
                sub={"essential": True},
                exp={"essential": True},
            ).validate(token.claims)
        except (JoseError, ValueError) as exc:
            raise IdentityError("workload-credential-invalid", f"SVID rejected: {exc}") from exc
        cnf = token.claims.get("cnf")
        if not isinstance(cnf, dict) or not isinstance(cnf.get("jkt"), str):
            raise IdentityError("workload-credential-invalid", "SVID has no key binding (cnf.jkt)")
        return WorkloadIdentity(type=self.type, id=str(token.claims["sub"]), jkt=cnf["jkt"])
