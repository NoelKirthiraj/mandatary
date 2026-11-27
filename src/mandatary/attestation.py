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
"""Configuration digest attestation (whitepaper 6.1, requirement R1; ADR 0006).

An attester (a deployment pipeline, build system or admission controller) that knows what an agent
runs signs a statement: this agent, this configuration digest, valid until this time. The agent
presents the statement when it asks for a task token. The gateway accepts it only from a registered
attester and only if the digest is the agent's registered, approved configuration, so a runtime
cannot vouch for itself.
"""

from __future__ import annotations

import json
import time
from typing import Any

from joserfc import jws
from joserfc.errors import JoseError
from joserfc.jwk import ECKey

ATTESTATION_TYP = "mandatary-config-attestation+jws"
CLOCK_SKEW = 30


class AttestationError(Exception):
    def __init__(self, rule: str, message: str) -> None:
        super().__init__(message)
        self.rule = rule


def sign_attestation(agent_id: str, config_digest: str, key: ECKey, *, ttl_seconds: int = 3600) -> str:
    """The attester's statement that ``agent_id`` runs the configuration with ``config_digest``."""
    now = int(time.time())
    payload = {"agent_id": agent_id, "config_digest": config_digest, "iat": now, "exp": now + ttl_seconds}
    header = {"alg": "ES256", "kid": key.kid, "typ": ATTESTATION_TYP}
    return jws.serialize_compact(header, json.dumps(payload, separators=(",", ":")).encode("utf-8"), key)


def attester_kid(statement: str) -> str:
    try:
        kid = jws.extract_compact(statement.encode("ascii")).protected.get("kid")
    except (JoseError, ValueError, UnicodeError) as exc:
        raise AttestationError("config-attestation-invalid", f"malformed attestation: {exc}") from exc
    if not isinstance(kid, str):
        raise AttestationError("config-attestation-invalid", "the attestation names no key")
    return kid


def verify_attestation(statement: str, key: ECKey, agent_id: str) -> str:
    """Verify a statement for ``agent_id`` under the attester's key; return the attested digest."""
    try:
        result = jws.deserialize_compact(statement, key, algorithms=["ES256"])
        payload: Any = json.loads(result.payload)
    except (JoseError, ValueError) as exc:
        raise AttestationError("config-attestation-invalid", f"the attestation does not verify: {exc}") from exc
    if result.protected.get("typ") != ATTESTATION_TYP or not isinstance(payload, dict):
        raise AttestationError("config-attestation-invalid", "not a configuration attestation")
    if payload.get("agent_id") != agent_id:
        raise AttestationError("config-attestation-mismatch", "the attestation is for a different agent")
    exp, iat = payload.get("exp"), payload.get("iat")
    now = time.time()
    if not isinstance(exp, int) or not isinstance(iat, int) or exp + CLOCK_SKEW < now or iat > now + CLOCK_SKEW:
        raise AttestationError("config-attestation-expired", "the attestation has expired or is not yet valid")
    digest = payload.get("config_digest")
    if not isinstance(digest, str):
        raise AttestationError("config-attestation-invalid", "the attestation names no configuration digest")
    return digest
