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
"""Mandate and token issuer (whitepaper 5.2, 6.2, 6.4).

``issue_task`` is the only code path that mints a task token. It enforces invariant 1:
a verified mandate signature, a registry match on workload identity and configuration
digest, and every permitted tool present in the agent's registered manifest.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from typing import Any

from joserfc import jwt
from joserfc.errors import JoseError
from joserfc.jwk import ECKey
from joserfc.jwt import JWTClaimsRegistry
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from mandatary import evidence, replay, schemas
from mandatary.argument_rules import ArgumentRuleError, validate_rules
from mandatary.attestation import AttestationError, attester_kid, verify_attestation
from mandatary.canonical import parse_time, utc_now
from mandatary.config import Settings
from mandatary.db import (
    AgentRow,
    AttesterRow,
    DelegationRow,
    MandateRow,
    PrincipalKeyRow,
    PrincipalRow,
    TaskRow,
    ToolRow,
    WorkloadCredentialRow,
)
from mandatary.dpop import DPoPError, verify_proof
from mandatary.identity import IdentityAdapter, IdentityError, WorkloadIdentity
from mandatary.keys import import_key
from mandatary.mandate import MandateSignatureError, mandate_hash
from mandatary.mandate import verify as verify_mandate_signature

# Version label carried in decision events for checks the issuer makes itself.
ISSUER_CHECKS_VERSION = "issuer-checks@m1"
TOKEN_TYP = "at+jwt"
UNKNOWN_AGENT = "urn:mandatary:agent:unidentified"


class IssuanceDenied(Exception):
    """Token issuance refused. ``rule`` names the failed check; ``corr_id`` holds the evidence."""

    def __init__(self, rule: str, message: str, corr_id: str) -> None:
        super().__init__(message)
        self.rule = rule
        self.corr_id = corr_id


class _Refusal(Exception):
    def __init__(self, rule: str, message: str) -> None:
        super().__init__(message)
        self.rule = rule


@dataclass(frozen=True)
class IssuedTask:
    corr_id: str
    task_token: str
    expires_in: int
    claims: dict[str, Any]


def _amount(value: Any) -> Decimal | None:
    if isinstance(value, bool) or not isinstance(value, int | float | str):
        return None
    try:
        return Decimal(str(value))
    except InvalidOperation:
        return None


def _check_entitlement(session: Session, mandate: Mapping[str, Any]) -> None:
    """Refuse a mandate that permits a tool, or a limit, beyond what its principal may grant.
    A principal with no entitlement may grant nothing (fail closed)."""
    sub = mandate["principal"]["sub"]
    principal = session.get(PrincipalRow, sub)
    _check(principal is not None, "principal-entitlement-exceeded", f"{sub} has no entitlement")
    assert principal is not None
    entitlement = principal.entitlement
    outside = sorted(set(mandate["permitted_tools"]) - set(entitlement["tools"]))
    _check(not outside, "principal-entitlement-exceeded", f"{sub} is not entitled to grant {outside}")
    limits = mandate.get("limits") or {}
    for name, ceiling in (entitlement.get("limits") or {}).items():
        granted = _amount(limits.get(name))
        _check(
            granted is not None and granted <= Decimal(str(ceiling)),
            "principal-limit-exceeded",
            f"{name}: the mandate grants {limits.get(name, 'no limit')}, {sub} may grant at most {ceiling}",
        )


def _check(condition: bool, rule: str, message: str) -> None:
    if not condition:
        raise _Refusal(rule, message)


def issue_task(
    session: Session,
    settings: Settings,
    identity: Mapping[str, IdentityAdapter],
    signing_key: ECKey,
    *,
    mandate: dict[str, Any],
    workload_credential: str,
    dpop_proof: str,
    config_digest: str,
    request_url: str,
    approval_policies: Collection[str] = ("approval/default",),
    config_attestation: str | None = None,
    corr_id: str | None = None,
) -> IssuedTask:
    """Verify everything invariant 1 requires, then record and mint a task token."""
    corr_id = corr_id or str(uuid.uuid4())
    try:
        return _issue(
            session,
            settings,
            identity,
            signing_key,
            corr_id,
            mandate,
            workload_credential,
            dpop_proof,
            config_digest,
            request_url,
            approval_policies,
            config_attestation,
        )
    except _Refusal as refusal:
        session.rollback()
        agent_id = mandate.get("agent_id") if isinstance(mandate, dict) else None
        valid_mandate_id = _is_uuid(mandate.get("mandate_id")) if isinstance(mandate, dict) else False
        evidence.append(
            session,
            corr_id,
            "decision",
            agent_id if isinstance(agent_id, str) and ":" in agent_id else UNKNOWN_AGENT,
            mandate_id=mandate["mandate_id"] if valid_mandate_id else None,
            decision={"result": "deny", "policy_version": ISSUER_CHECKS_VERSION, "rules_fired": [refusal.rule]},
        )
        session.commit()
        raise IssuanceDenied(refusal.rule, str(refusal), corr_id) from refusal


def _is_uuid(value: Any) -> bool:
    try:
        uuid.UUID(str(value))
    except ValueError:
        return False
    return isinstance(value, str)


def _issue(
    session: Session,
    settings: Settings,
    identity: Mapping[str, IdentityAdapter],
    signing_key: ECKey,
    corr_id: str,
    mandate: dict[str, Any],
    workload_credential: str,
    dpop_proof: str,
    config_digest: str,
    request_url: str,
    approval_policies: Collection[str],
    config_attestation: str | None,
) -> IssuedTask:
    # (a) The mandate is well formed and its signature verifies: under a key bound to its principal,
    # or, for a subagent's mandate, under the gateway's own key, as issued by delegation (ADR 0005).
    try:
        schemas.validate("task_mandate", mandate)
    except schemas.SchemaError as exc:
        raise _Refusal("mandate-schema-invalid", str(exc)) from exc
    principal = mandate["principal"]
    depth, parent_corr_id = 0, None
    parent_expires: int | None = None
    if mandate.get("parent_mandate_id") is None:
        kid = mandate["signature"]["kid"]
        signer = session.get(PrincipalKeyRow, kid)
        _check(signer is not None, "mandate-signer-unknown", f"no trusted principal key {kid}")
        assert signer is not None
        _check(
            signer.sub == principal["sub"] and signer.idp == principal["idp"],
            "mandate-signer-not-principal",
            "the signing key belongs to a different principal",
        )
        signer_key = import_key(signer.jwk)
    else:
        delegation = session.get(DelegationRow, mandate["mandate_id"])
        _check(
            delegation is not None and delegation.parent_mandate_id == mandate["parent_mandate_id"],
            "delegation-not-issued-by-gateway",
            "a mandate naming a parent must be one the gateway issued by delegation",
        )
        assert delegation is not None
        parent_task = session.get(TaskRow, delegation.parent_corr_id)
        _check(
            not delegation.revoked and parent_task is not None and parent_task.state == "active",
            "mandate-revoked",
            "this child mandate, or the task that delegated it, has been revoked",
        )
        assert parent_task is not None
        depth, parent_corr_id = delegation.depth, parent_task.corr_id
        # A child task ends no later than the task that delegated it (ADR 0013).
        lapse = parent_task.expires_at
        parent_expires = int((lapse if lapse.tzinfo else lapse.replace(tzinfo=UTC)).timestamp())
        signer_key = signing_key
    try:
        verify_mandate_signature(mandate, signer_key)
    except MandateSignatureError as exc:
        raise _Refusal("mandate-signature-invalid", str(exc)) from exc
    try:
        validate_rules(mandate.get("argument_rules", {}))
    except ArgumentRuleError as exc:
        raise _Refusal("argument-rule-invalid", str(exc)) from exc
    _check(
        mandate["approval_policy_ref"] in approval_policies,
        "approval-policy-unknown",
        f"the active policy defines no approval policy {mandate['approval_policy_ref']!r}",
    )
    now = utc_now()
    _check(parse_time(mandate["not_before"]) <= now, "mandate-not-yet-valid", "mandate not_before is in the future")
    expires = parse_time(mandate["expires"])
    _check(now < expires, "mandate-expired", "mandate has expired")
    _check(
        session.get(MandateRow, mandate["mandate_id"]) is None,
        "mandate-replayed",
        "this mandate has already been presented",
    )

    # (b) The caller proves the workload identity registered for the agent, with a key bound to it,
    # and a registered attester vouches for the configuration it runs (ADR 0006).
    agent = session.get(AgentRow, mandate["agent_id"])
    _check(agent is not None, "agent-not-registered", f"no registry record for {mandate['agent_id']}")
    assert agent is not None
    record = agent.record
    registered = record["workload_identity"]
    adapter = identity.get(registered["type"])
    _check(
        adapter is not None,
        "identity-adapter-not-enabled",
        f"this gateway does not accept {registered['type']} workload identities",
    )
    assert adapter is not None
    try:
        workload = adapter.verify(workload_credential, settings.audience)
    except IdentityError as exc:
        raise _Refusal(exc.rule, str(exc)) from exc
    try:
        jkt = verify_proof(dpop_proof, "POST", request_url, settings.dpop_max_age_seconds)
    except DPoPError as exc:
        raise _Refusal(exc.rule, str(exc)) from exc
    if workload.key_bound:
        _check(jkt == workload.jkt, "workload-key-mismatch", "DPoP key is not the key bound to the workload credential")
    else:
        _check(
            bind_bearer_credential(session, workload, jkt, now),
            "workload-credential-rebound",
            "this workload credential was first presented with a different key",
        )
    _check(
        replay.remember(session, dpop_proof, jkt, now, settings.dpop_max_age_seconds),
        "dpop-proof-replayed",
        "this DPoP proof has already been used",
    )
    _check(record["lifecycle_state"] == "approved", "agent-not-approved", "agent lifecycle state is not approved")
    _check(
        registered["id"] == workload.id,
        "workload-identity-mismatch",
        "caller's workload identity is not the one registered for this agent",
    )
    attester_id: str | None = None
    if config_attestation is not None or settings.config_attestation == "required":
        _check(config_attestation is not None, "config-attestation-missing", "a configuration attestation is required")
        assert config_attestation is not None
        try:
            attester = session.get(AttesterRow, attester_kid(config_attestation))
            _check(attester is not None, "config-attester-unknown", "the attestation is not from a registered attester")
            assert attester is not None
            attested = verify_attestation(config_attestation, import_key(attester.jwk), mandate["agent_id"])
            attester_id = attester.kid
        except AttestationError as exc:
            raise _Refusal(exc.rule, str(exc)) from exc
        _check(
            attested == config_digest,
            "config-digest-mismatch",
            "the configuration digest reported differs from the attested one",
        )
    _check(
        config_digest == agent.config_digest,
        "config-digest-mismatch",
        "the configuration digest differs from the registered, approved configuration",
    )

    # (c) Every permitted tool is in the agent's registered manifest and in the tool registry.
    manifest = set(record["config"]["tool_manifest"])
    outside = sorted(set(mandate["permitted_tools"]) - manifest)
    _check(not outside, "tool-not-in-manifest", f"mandate permits tools outside the manifest: {outside}")
    known = set(session.scalars(select(ToolRow.tool_id).where(ToolRow.tool_id.in_(mandate["permitted_tools"]))))
    unknown = sorted(set(mandate["permitted_tools"]) - known)
    _check(not unknown, "tool-not-registered", f"mandate permits unregistered tools: {unknown}")

    # (d) A root mandate grants nothing beyond its principal's entitlement (whitepaper 5.2, ADR 0011).
    # A delegated mandate is bounded by its parent, which was bounded here.
    if mandate.get("parent_mandate_id") is None:
        _check_entitlement(session, mandate)

    # All checks passed. Evidence first, then state, in one transaction (invariant 3).
    issued_at = int(time.time())
    expires_at = min(issued_at + settings.task_token_ttl_seconds, int(expires.timestamp()))
    if parent_expires is not None:
        expires_at = min(expires_at, parent_expires)
    jti = str(uuid.uuid4())
    m_hash = mandate_hash(mandate)
    claims: dict[str, Any] = {
        "iss": settings.issuer,
        "sub": principal["sub"],
        "client_id": record["agent_id"],
        "aud": settings.audience,
        "mandate_id": mandate["mandate_id"],
        "mandate_hash": m_hash,
        "config_digest": agent.config_digest,
        "corr_id": corr_id,
        "depth": depth,
        "parent_mandate_id": mandate.get("parent_mandate_id"),
        "cnf": {"jkt": jkt},
        "iat": issued_at,
        "exp": expires_at,
        "jti": jti,
    }
    schemas.validate("task_token", claims)
    common: dict[str, Any] = {"principal_sub": principal["sub"], "mandate_id": mandate["mandate_id"], "depth": depth}
    # The signed mandate itself is evidence, so an export shows what was authorised (ADR 0013).
    evidence.append(
        session, corr_id, "mandate_issued", record["agent_id"], **common, mandate=mandate, mandate_hash=m_hash
    )
    session.add(
        MandateRow(
            mandate_id=mandate["mandate_id"],
            mandate_hash=m_hash,
            agent_id=record["agent_id"],
            mandate=mandate,
            accepted_at=now,
        )
    )
    # The identity assertion the token is issued on (R10; ADR 0013).
    asserted = {
        "type": registered["type"],
        "id": workload.id,
        "jkt": jkt,
        "config_digest": agent.config_digest,
        "attester": attester_id,
    }
    evidence.append(session, corr_id, "token_issued", record["agent_id"], **common, identity=asserted)
    session.add(
        TaskRow(
            corr_id=corr_id,
            mandate_id=mandate["mandate_id"],
            agent_id=record["agent_id"],
            token_jti=jti,
            jkt=jkt,
            state="active",
            calls=0,
            depth=depth,
            parent_corr_id=parent_corr_id,
            created_at=now,
            expires_at=datetime.fromtimestamp(expires_at, UTC),
        )
    )
    token = jwt.encode({"alg": "ES256", "kid": signing_key.kid, "typ": TOKEN_TYP}, claims, signing_key)
    session.commit()
    return IssuedTask(corr_id=corr_id, task_token=token, expires_in=expires_at - issued_at, claims=claims)


def bind_bearer_credential(session: Session, workload: WorkloadIdentity, jkt: str, now: datetime) -> bool:
    """Bind a bearer workload credential to the first DPoP key it is presented with (ADR 0006).

    True if this is that key. The binding is kept until the credential expires.
    """
    credential_id = workload.credential_id or ""
    existing = session.get(WorkloadCredentialRow, credential_id)
    if existing is not None:
        return existing.jkt == jkt
    expires = datetime.fromtimestamp(workload.expires_at, UTC) if workload.expires_at else now
    try:
        with session.begin_nested():
            session.add(WorkloadCredentialRow(credential_id=credential_id, jkt=jkt, expires_at=expires))
    except IntegrityError:
        bound = session.get(WorkloadCredentialRow, credential_id)
        return bound is not None and bound.jkt == jkt
    return True


class TokenInvalid(Exception):
    def __init__(self, rule: str, message: str) -> None:
        super().__init__(message)
        self.rule = rule


def verify_task_token(token: str, signing_key: ECKey, settings: Settings) -> dict[str, Any]:
    """Verify a task token's signature, type, issuer, audience, expiry and schema."""
    try:
        decoded = jwt.decode(token, signing_key, algorithms=["ES256"])
        if decoded.header.get("typ") != TOKEN_TYP:
            raise TokenInvalid("task-token-invalid", "wrong token type")
        JWTClaimsRegistry(
            iss={"essential": True, "value": settings.issuer},
            aud={"essential": True, "value": settings.audience},
            exp={"essential": True},
        ).validate(decoded.claims)
        schemas.validate("task_token", decoded.claims)
    except (JoseError, ValueError) as exc:
        raise TokenInvalid("task-token-invalid", f"task token rejected: {exc}") from exc
    return dict(decoded.claims)


def mint_tool_token(
    signing_key: ECKey,
    settings: Settings,
    task_claims: dict[str, Any],
    *,
    audience: str,
    action: str,
    args_digest: str,
    jkt: str,
) -> tuple[str, dict[str, Any]]:
    """Exchange a verified task token for a tool token (RFC 8693 semantics, invariant 4).

    The result is restricted to one tool audience and one action, names the gateway as the
    acting party, is bound to the gateway's tool-sender DPoP key ``jkt`` and lives for seconds.
    The task token itself is never forwarded.
    """
    now = int(time.time())
    claims: dict[str, Any] = {
        "iss": settings.issuer,
        "sub": task_claims["sub"],
        "client_id": task_claims["client_id"],
        "aud": audience,
        "scope": action,
        "act": {"sub": settings.issuer},
        "mandate_id": task_claims["mandate_id"],
        "corr_id": task_claims["corr_id"],
        "args_digest": args_digest,
        "cnf": {"jkt": jkt},
        "iat": now,
        "exp": now + min(settings.tool_token_ttl_seconds, 60),
        "jti": str(uuid.uuid4()),
    }
    schemas.validate("tool_token", claims)
    return jwt.encode({"alg": "ES256", "kid": signing_key.kid, "typ": TOKEN_TYP}, claims, signing_key), claims
