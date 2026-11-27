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
"""Identity registry (whitepaper 5.1, 6.1): agents, tools and trusted principal keys."""

from __future__ import annotations

import copy
import uuid
from typing import Any

from sqlalchemy.orm import Session

from mandatary import evidence, schemas
from mandatary.canonical import digest_of, isoformat, utc_now
from mandatary.db import AgentRow, AttesterRow, PrincipalKeyRow, PrincipalRow, ToolRow
from mandatary.keys import import_key


class RegistryError(Exception):
    def __init__(self, rule: str, message: str, status: int = 422) -> None:
        super().__init__(message)
        self.rule = rule
        self.status = status


def config_digest(config: dict[str, Any]) -> str:
    """The approved configuration digest: the digest of the canonical configuration object."""
    return digest_of(config)


def enrol_agent(session: Session, submitted: dict[str, Any], actor: str) -> tuple[dict[str, Any], str]:
    """Register an agent. The gateway computes the digest; a submitted digest must agree with it."""
    record = copy.deepcopy(submitted)
    config = record.get("config")
    if not isinstance(config, dict):
        raise RegistryError("agent-record-invalid", "config is required")
    digest = config_digest(config)
    if "config_digest" in record and record["config_digest"] != digest:
        raise RegistryError("config-digest-mismatch", f"submitted config_digest does not match computed {digest}")
    record["config_digest"] = digest
    record.setdefault("lineage", []).append(
        {"config_digest": digest, "changed": isoformat(utc_now()), "by": actor, "what": "enrolled"}
    )
    try:
        schemas.validate("agent_record", record)
    except schemas.SchemaError as exc:
        raise RegistryError("agent-record-invalid", str(exc)) from exc
    if session.get(AgentRow, record["agent_id"]) is not None:
        raise RegistryError("agent-exists", f"{record['agent_id']} is already enrolled", status=409)
    corr_id = str(uuid.uuid4())
    evidence.append(session, corr_id, "enrol", record["agent_id"])
    session.add(AgentRow(agent_id=record["agent_id"], config_digest=digest, record=record, created_at=utc_now()))
    session.commit()
    return record, corr_id


def update_config(
    session: Session, agent_id: str, config: dict[str, Any], what: str, actor: str
) -> tuple[dict[str, Any], str]:
    """Register a changed configuration. The agent is suspended until approved again (R2).

    The caller revokes the agent's running tasks: their tokens were issued for the old digest.
    """
    row = session.get(AgentRow, agent_id)
    if row is None:
        raise RegistryError("agent-not-registered", agent_id, status=404)
    digest = config_digest(config)
    if digest == row.config_digest:
        raise RegistryError("config-unchanged", "the configuration is the one already registered", status=409)
    record = copy.deepcopy(row.record)
    record["config"] = config
    record["config_digest"] = digest
    record["lifecycle_state"] = "suspended"
    record.pop("approval", None)
    record.setdefault("lineage", []).append(
        {"config_digest": digest, "changed": isoformat(utc_now()), "by": actor, "what": what}
    )
    try:
        schemas.validate("agent_record", record)
    except schemas.SchemaError as exc:
        raise RegistryError("agent-record-invalid", str(exc)) from exc
    corr_id = str(uuid.uuid4())
    evidence.append(session, corr_id, "enrol", agent_id)
    row.record, row.config_digest = record, digest
    session.commit()
    return record, corr_id


def approve_agent(session: Session, agent_id: str, approved_by: str) -> tuple[dict[str, Any], str]:
    """Approve an agent's current configuration (E-23 approval record)."""
    row = session.get(AgentRow, agent_id)
    if row is None:
        raise RegistryError("agent-not-registered", agent_id, status=404)
    record = copy.deepcopy(row.record)
    record["lifecycle_state"] = "approved"
    record["approval"] = {"approved_by": approved_by, "date": utc_now().date().isoformat()}
    try:
        schemas.validate("agent_record", record)
    except schemas.SchemaError as exc:
        raise RegistryError("agent-record-invalid", str(exc)) from exc
    corr_id = str(uuid.uuid4())
    evidence.append(session, corr_id, "enrol", agent_id)
    row.record = record
    session.commit()
    return record, corr_id


def register_attester(session: Session, name: str, jwk: dict[str, Any]) -> str:
    if "d" in jwk:
        raise RegistryError("attester-key-invalid", "submit the public key only")
    try:
        key = import_key(jwk)
    except ValueError as exc:
        raise RegistryError("attester-key-invalid", str(exc)) from exc
    kid = str(key.kid)
    if session.get(AttesterRow, kid) is not None:
        raise RegistryError("attester-exists", f"key {kid} is already registered", status=409)
    session.add(AttesterRow(kid=kid, name=name, jwk=dict(key.as_dict(private=False)), created_at=utc_now()))
    session.commit()
    return kid


def register_tool(
    session: Session,
    tool_id: str,
    audience: str,
    action: str,
    endpoint: str,
    *,
    impact_tier: int = 1,
    state_changing: bool = False,
    spend_arg: str | None = None,
) -> None:
    """Register one tool action with the attributes the policy decision point reads."""
    if isinstance(impact_tier, bool) or not isinstance(impact_tier, int) or not 1 <= impact_tier <= 4:
        raise RegistryError("tool-record-invalid", "impact_tier must be an integer from 1 to 4")
    if spend_arg is not None and not spend_arg:
        raise RegistryError("tool-record-invalid", "spend_arg must name an argument or be null")
    if session.get(ToolRow, tool_id) is not None:
        raise RegistryError("tool-exists", f"{tool_id} is already registered", status=409)
    session.add(
        ToolRow(
            tool_id=tool_id,
            audience=audience,
            action=action,
            endpoint=endpoint,
            impact_tier=impact_tier,
            state_changing=state_changing,
            spend_arg=spend_arg,
            created_at=utc_now(),
        )
    )
    session.commit()


def register_principal_key(
    session: Session, sub: str, idp: str, jwk: dict[str, Any], entitlement: dict[str, Any]
) -> str:
    """Trust a principal's mandate-signing key. The entitlement belongs to the principal: a further
    key for the same principal must bring the same entitlement (rotation); changing it is
    :func:`set_entitlement`'s job."""
    if "d" in jwk:
        raise RegistryError("principal-key-invalid", "submit the public key only")
    try:
        key = import_key(jwk)
    except ValueError as exc:
        raise RegistryError("principal-key-invalid", str(exc)) from exc
    kid = str(key.kid)
    if session.get(PrincipalKeyRow, kid) is not None:
        raise RegistryError("principal-key-exists", f"key {kid} is already registered", status=409)
    principal = session.get(PrincipalRow, sub)
    now = utc_now()
    if principal is None:
        session.add(PrincipalRow(sub=sub, idp=idp, entitlement=entitlement, created_at=now, updated_at=now))
    elif principal.entitlement != entitlement:
        raise RegistryError(
            "principal-entitlement-conflict",
            f"{sub} already has a different entitlement; change it with PUT /v1/principals/{{sub}}/entitlement",
            status=409,
        )
    session.add(PrincipalKeyRow(kid=kid, sub=sub, idp=idp, jwk=dict(key.as_dict(private=False)), created_at=utc_now()))
    session.commit()
    return kid


def set_entitlement(session: Session, sub: str, entitlement: dict[str, Any]) -> dict[str, Any]:
    """Replace a principal's entitlement. It applies to mandates presented from now on; tasks
    already running keep the mandate they were issued under (ADR 0011)."""
    principal = session.get(PrincipalRow, sub)
    if principal is None:
        raise RegistryError("principal-not-registered", f"no principal {sub}", status=404)
    principal.entitlement = entitlement
    principal.updated_at = utc_now()
    session.commit()
    return {"sub": sub, "idp": principal.idp, "entitlement": entitlement}
