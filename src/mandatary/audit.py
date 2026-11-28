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
"""Verifying the signatures in an evidence chain (ADR 0002).

The hash chain proves the events were not altered after they were written. It does not prove
an approval came from the approver it names: whoever can rewrite the log can rewrite the chain.
The signatures prove that, given keys from a source the auditor trusts:

- an ``approval`` or ``revocation`` event naming a human approver must carry a JWS made with a
  key registered to that approver;
- one naming ``system:approval-timeout``, ``admin`` or ``system:revocation-cascade`` must carry a
  JWS made with a gateway key;
- the signed payload must bind the event: its task, its approver, its decision and, for an
  approval, the digest of the exact arguments;
- a ``mandate_issued`` event's mandate must carry a signature by a key registered to the
  principal it names (a root mandate) or by a gateway key (a child mandate), and match the
  recorded mandate id and hash (ADR 0013).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from mandatary.approvals import (
    ADMIN_APPROVER,
    CASCADE_APPROVER,
    TIMEOUT_APPROVER,
    ApprovalSignatureError,
    signer_kid,
    verify_signed_payload,
)
from mandatary.canonical import digest_of
from mandatary.keys import import_key
from mandatary.mandate import MandateSignatureError
from mandatary.mandate import verify as verify_mandate

GATEWAY_SIGNERS = frozenset({TIMEOUT_APPROVER, ADMIN_APPROVER, CASCADE_APPROVER})


@dataclass
class TrustedKeys:
    """Public keys an auditor trusts: registered approvers by kid, and the gateway's JWKS."""

    approvers: dict[str, tuple[str, dict[str, Any]]] = field(default_factory=dict)
    gateway: dict[str, dict[str, Any]] = field(default_factory=dict)
    principals: dict[str, tuple[str, dict[str, Any]]] = field(default_factory=dict)

    @classmethod
    def from_documents(
        cls, approvers: list[dict[str, Any]], jwks: dict[str, Any], principals: list[dict[str, Any]] | None = None
    ) -> TrustedKeys:
        """Build from ``GET /v1/approvers``, ``/.well-known/jwks.json`` and ``GET /v1/principals``."""
        return cls(
            approvers={a["kid"]: (a["sub"], a["jwk"]) for a in approvers},
            gateway={k["kid"]: k for k in jwks.get("keys", [])},
            principals={p["kid"]: (p["sub"], p["jwk"]) for p in principals or []},
        )

    @classmethod
    def from_file(cls, text: str) -> TrustedKeys:
        """A keys file: ``{"approvers": [...], "principals": [...], "jwks": {"keys": [...]}}``."""
        data = json.loads(text)
        return cls.from_documents(data.get("approvers", []), data.get("jwks", {}), data.get("principals", []))


def signed_events(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [e for e in events if isinstance(e.get("approval"), dict) and "sig" in e["approval"]]


def _check(event: dict[str, Any], keys: TrustedKeys) -> str | None:
    approval = event["approval"]
    approver, result, sig = approval.get("approver"), approval.get("result"), approval["sig"]
    try:
        kid = signer_kid(sig)
    except ApprovalSignatureError as exc:
        return f"signature is malformed: {exc}"
    if approver in GATEWAY_SIGNERS:
        jwk = keys.gateway.get(kid)
        if jwk is None:
            return f"signed by {kid}, which is not a gateway key"
    else:
        registered = keys.approvers.get(kid)
        if registered is None and event.get("type") == "revocation":
            registered = keys.principals.get(kid)  # a principal may kill their own task
        if registered is None:
            return f"signed by {kid}, which is not a registered approver's key"
        if registered[0] != approver:
            return f"signed with {registered[0]}'s key but names {approver} as the approver"
        jwk = registered[1]
    try:
        payload = verify_signed_payload(sig, import_key(jwk))
    except ApprovalSignatureError as exc:
        return f"signature does not verify: {exc}"
    if payload.get("approver") != approver:
        return "signed payload names a different approver"
    if payload.get("corr_id") != event.get("corr_id"):
        return "signed payload is for a different task"
    if result == "killed":
        if payload.get("action") != "kill":
            return "a kill is not signed as a kill"
        return None
    if event.get("type") != "approval":
        return f"a {event.get('type')} event carries a {result} approval"
    if payload.get("decision") != result:
        return f"signed decision {payload.get('decision')!r} differs from the recorded {result!r}"
    if payload.get("args_digest") != (event.get("action") or {}).get("args_digest"):
        return "signed payload is for different arguments"
    return None


def mandate_events(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [e for e in events if e.get("type") == "mandate_issued" and isinstance(e.get("mandate"), dict)]


def _check_mandate(event: dict[str, Any], keys: TrustedKeys) -> str | None:
    mandate = event["mandate"]
    if mandate.get("mandate_id") != event.get("mandate_id"):
        return "the recorded mandate is not the one the event names"
    if event.get("mandate_hash") is not None and digest_of(mandate) != event["mandate_hash"]:
        return "the recorded mandate does not match its recorded hash"
    kid = str((mandate.get("signature") or {}).get("kid"))
    if mandate.get("parent_mandate_id") is None:
        registered = keys.principals.get(kid)
        if registered is None:
            return f"mandate signed by {kid}, which is not a registered principal key"
        if registered[0] != (mandate.get("principal") or {}).get("sub"):
            return f"mandate signed with {registered[0]}'s key but names another principal"
        jwk = registered[1]
    else:
        gateway = keys.gateway.get(kid)
        if gateway is None:
            return f"child mandate signed by {kid}, which is not a gateway key"
        jwk = gateway
    try:
        verify_mandate(mandate, import_key(jwk))
    except MandateSignatureError as exc:
        return f"mandate signature does not verify: {exc}"
    return None


def verify_signatures(events: list[dict[str, Any]], keys: TrustedKeys) -> list[str]:
    """Problems with the signatures in ``events``; empty if every signature checks out."""
    problems = []
    for event in signed_events(events):
        problem = _check(event, keys)
        if problem:
            problems.append(f"event {event.get('seq')} ({event.get('type')}): {problem}")
    for event in mandate_events(events):
        problem = _check_mandate(event, keys)
        if problem:
            problems.append(f"event {event.get('seq')} (mandate_issued): {problem}")
    return problems
