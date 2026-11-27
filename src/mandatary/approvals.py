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
"""Human sign-off signatures (whitepaper 5.4, 6.6; invariant 6).

An approver holds a registered P-256 key. Two things are signed with it:

- an **approval decision**: a compact JWS (``typ`` ``mandatary-approval+jws``) whose payload
  names the approval, the task, the mandate, the tool, the digest of the exact arguments, the
  decision, the approver and the gateway. It becomes the ``sig`` of the approval evidence event.
- an **approver assertion**: a JWT (``typ`` ``mandatary-approver+jwt``) valid for at most two
  minutes, presented as a bearer credential to read the queue.

A kill is signed the same way as a decision, with ``action: "kill"``. The gateway signs the
outcomes no human decides (timeouts, admin kills) with its own key, so every approval event
carries a signature.
"""

from __future__ import annotations

import json
import time
import uuid
from typing import Any

from joserfc import jws, jwt
from joserfc.errors import JoseError
from joserfc.jwk import ECKey

APPROVAL_TYP = "mandatary-approval+jws"
ASSERTION_TYP = "mandatary-approver+jwt"
ASSERTION_MAX_LIFETIME = 120
DECISION_MAX_AGE = 300
CLOCK_SKEW = 30
TIMEOUT_APPROVER = "system:approval-timeout"
ADMIN_APPROVER = "admin"
CASCADE_APPROVER = "system:revocation-cascade"


class ApprovalSignatureError(Exception):
    def __init__(self, rule: str, message: str) -> None:
        super().__init__(message)
        self.rule = rule


def approval_payload(entry: dict[str, Any], decision: str, approver: str, iat: int, audience: str) -> dict[str, Any]:
    """The payload an approver signs for one approval entry, as the gateway serves it."""
    return {
        "approval_id": entry["approval_id"],
        "corr_id": entry["corr_id"],
        "mandate_id": entry["mandate"]["mandate_id"],
        "tool": entry["action"]["tool"],
        "args_digest": entry["args_digest"],
        "decision": decision,
        "approver": approver,
        "iat": iat,
        "aud": audience,
    }


def kill_payload(
    corr_id: str, reason: str, approver: str, iat: int, audience: str, caused_by: str | None = None
) -> dict[str, Any]:
    """A signed kill. ``caused_by`` names the ancestor task whose kill cascaded to this one."""
    payload = {
        "action": "kill",
        "corr_id": corr_id,
        "reason": reason,
        "approver": approver,
        "iat": iat,
        "aud": audience,
    }
    if caused_by is not None:
        payload["caused_by"] = caused_by
    return payload


def sign_approval(payload: dict[str, Any], key: ECKey) -> str:
    header = {"alg": "ES256", "kid": key.kid, "typ": APPROVAL_TYP}
    return jws.serialize_compact(header, json.dumps(payload, separators=(",", ":")).encode("utf-8"), key)


def approver_assertion(key: ECKey, sub: str, audience: str, iat: int | None = None) -> str:
    issued = int(time.time()) if iat is None else iat
    claims = {"sub": sub, "aud": audience, "iat": issued, "exp": issued + 60, "jti": str(uuid.uuid4())}
    return jwt.encode({"alg": "ES256", "kid": key.kid, "typ": ASSERTION_TYP}, claims, key)


def signer_kid(token: str) -> str:
    """The ``kid`` a compact JWS claims to be signed with (unverified)."""
    try:
        header = jws.extract_compact(token.encode("ascii")).protected
    except (JoseError, ValueError, UnicodeError) as exc:
        raise ApprovalSignatureError("approver-unauthenticated", f"malformed signature: {exc}") from exc
    kid = header.get("kid")
    if not isinstance(kid, str):
        raise ApprovalSignatureError("approver-unauthenticated", "signature names no key")
    return kid


def verify_signed_payload(token: str, key: ECKey, typ: str = APPROVAL_TYP) -> dict[str, Any]:
    """Verify a signed decision or kill and return its payload."""
    try:
        result = jws.deserialize_compact(token, key, algorithms=["ES256"])
        if result.protected.get("typ") != typ:
            raise ApprovalSignatureError("approver-unauthenticated", "wrong signature type")
        payload = json.loads(result.payload)
    except (JoseError, ValueError) as exc:
        raise ApprovalSignatureError("approver-unauthenticated", f"signature does not verify: {exc}") from exc
    if not isinstance(payload, dict):
        raise ApprovalSignatureError("approval-payload-mismatch", "payload is not an object")
    return payload


def check_fresh(payload: dict[str, Any], now: float | None = None) -> None:
    iat = payload.get("iat")
    current = time.time() if now is None else now
    if not isinstance(iat, int) or iat > current + CLOCK_SKEW or current - iat > DECISION_MAX_AGE:
        raise ApprovalSignatureError("approval-stale", "the signature is too old or from the future")


def verify_assertion(token: str, key: ECKey, sub: str, audience: str) -> None:
    """Verify an approver's bearer assertion for the queue."""
    try:
        decoded = jwt.decode(token, key, algorithms=["ES256"])
    except (JoseError, ValueError) as exc:
        raise ApprovalSignatureError("approver-unauthenticated", f"assertion does not verify: {exc}") from exc
    claims, now = decoded.claims, time.time()
    iat, exp = claims.get("iat"), claims.get("exp")
    if (
        decoded.header.get("typ") != ASSERTION_TYP
        or claims.get("sub") != sub
        or claims.get("aud") != audience
        or not isinstance(iat, int)
        or not isinstance(exp, int)
        or exp - iat > ASSERTION_MAX_LIFETIME
        or iat > now + CLOCK_SKEW
        or now > exp + CLOCK_SKEW
    ):
        raise ApprovalSignatureError("approver-unauthenticated", "assertion is expired, misdirected or malformed")
