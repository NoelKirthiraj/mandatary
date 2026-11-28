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
"""Relational store. Postgres 16 in deployment; SQLite only for unit tests."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    DateTime,
    Engine,
    ForeignKey,
    Identity,
    Index,
    Integer,
    String,
    UniqueConstraint,
    create_engine,
    false,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.engine import make_url
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker
from sqlalchemy.pool import StaticPool

JSONType = JSON().with_variant(JSONB(), "postgresql")


class Base(DeclarativeBase):
    pass


class AgentRow(Base):
    """Registry: one row per agent. ``record`` is a schema-valid agent_record."""

    __tablename__ = "agents"
    agent_id: Mapped[str] = mapped_column(String(512), primary_key=True)
    config_digest: Mapped[str] = mapped_column(String(80))
    record: Mapped[dict[str, Any]] = mapped_column(JSONType)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class ToolRow(Base):
    """Registry: one row per tool action. A tool absent here cannot be routed to."""

    __tablename__ = "tools"
    tool_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    audience: Mapped[str] = mapped_column(String(512), unique=True)
    action: Mapped[str] = mapped_column(String(128))
    endpoint: Mapped[str] = mapped_column(String(1024))
    # Policy inputs: the tool's impact tier, whether a call changes state, and which argument
    # (if any) carries the amount spent, in CAD.
    impact_tier: Mapped[int] = mapped_column(Integer, default=1, server_default="1")
    state_changing: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    spend_arg: Mapped[str | None] = mapped_column(String(128), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class ToolOutcomeRow(Base):
    """Each tool call's outcome, for the circuit breaker on tool error rates (ADR 0013).

    Operational state, not evidence: the evidence of each outcome is its ``tool_result`` event.
    """

    __tablename__ = "tool_outcomes"
    __table_args__ = (Index("ix_tool_outcomes_tool_at", "tool_id", "at"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tool_id: Mapped[str] = mapped_column(String(256))
    ok: Mapped[bool] = mapped_column(Boolean)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class PrincipalRow(Base):
    """A principal's entitlement: the most any mandate they sign may grant (whitepaper 5.2, ADR 0011)."""

    __tablename__ = "principals"
    sub: Mapped[str] = mapped_column(String(512), primary_key=True)
    idp: Mapped[str] = mapped_column(String(512))
    entitlement: Mapped[dict[str, Any]] = mapped_column(JSONType)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class PrincipalKeyRow(Base):
    """Trust store: public keys allowed to sign mandates, each bound to one principal."""

    __tablename__ = "principal_keys"
    kid: Mapped[str] = mapped_column(String(256), primary_key=True)
    sub: Mapped[str] = mapped_column(String(512))
    idp: Mapped[str] = mapped_column(String(512))
    jwk: Mapped[dict[str, Any]] = mapped_column(JSONType)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class MandateRow(Base):
    """Accepted mandates. A mandate authorizes exactly one task and cannot be presented twice."""

    __tablename__ = "mandates"
    mandate_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    mandate_hash: Mapped[str] = mapped_column(String(80))
    agent_id: Mapped[str] = mapped_column(ForeignKey("agents.agent_id"))
    mandate: Mapped[dict[str, Any]] = mapped_column(JSONType)
    accepted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class TaskRow(Base):
    """One running task per accepted mandate, keyed by correlation identifier."""

    __tablename__ = "tasks"
    corr_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    mandate_id: Mapped[str] = mapped_column(ForeignKey("mandates.mandate_id"), unique=True)
    agent_id: Mapped[str] = mapped_column(ForeignKey("agents.agent_id"))
    token_jti: Mapped[str] = mapped_column(String(64), unique=True)
    jkt: Mapped[str] = mapped_column(String(128))
    # active; closed (by the agent, when done); or killed (revoked by a gateway operation; invariant 7)
    state: Mapped[str] = mapped_column(String(16))
    # The agent's summary when it closed the task. Operational only; not part of the evidence.
    close_summary: Mapped[str | None] = mapped_column(String(2000), nullable=True)
    # Delegation: 0 for a task under a principal's mandate, parent's depth + 1 for a subagent's.
    depth: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    parent_corr_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    # Limit counters: what the task has been allowed to do. Spend is held in cents.
    calls: Mapped[int] = mapped_column(Integer, default=0)
    spend_cents: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0")
    state_changes: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    tools_used: Mapped[list[str]] = mapped_column(JSONType, default=list, server_default=text("'[]'"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class DelegationRow(Base):
    """A child mandate the gateway signed for a parent task, and the limits reserved for it.

    Reservations are taken from the parent's remaining budget when the child mandate is issued,
    so a delegation tree can never collectively exceed its root mandate (ADR 0005).
    """

    __tablename__ = "delegations"
    child_mandate_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    parent_corr_id: Mapped[str] = mapped_column(ForeignKey("tasks.corr_id"), index=True)
    parent_mandate_id: Mapped[str] = mapped_column(String(36))
    child_agent_id: Mapped[str] = mapped_column(String(512))
    mandate: Mapped[dict[str, Any]] = mapped_column(JSONType)
    mandate_hash: Mapped[str] = mapped_column(String(80))
    depth: Mapped[int] = mapped_column(Integer)
    reserved_calls: Mapped[int | None] = mapped_column(Integer, nullable=True)
    reserved_spend_cents: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    reserved_state_changes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class DpopProofRow(Base):
    """DPoP proofs already accepted, by key and jti, kept until they could no longer be fresh."""

    __tablename__ = "dpop_proofs"
    jkt: Mapped[str] = mapped_column(String(128), primary_key=True)
    jti: Mapped[str] = mapped_column(String(128), primary_key=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class AttesterRow(Base):
    """Trust store: systems that may attest an agent's configuration digest (ADR 0006)."""

    __tablename__ = "attesters"
    kid: Mapped[str] = mapped_column(String(256), primary_key=True)
    name: Mapped[str] = mapped_column(String(256))
    jwk: Mapped[dict[str, Any]] = mapped_column(JSONType)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class WorkloadCredentialRow(Base):
    """Bearer workload credentials already presented, and the DPoP key each was first bound to."""

    __tablename__ = "workload_credentials"
    credential_id: Mapped[str] = mapped_column(String(600), primary_key=True)
    jkt: Mapped[str] = mapped_column(String(128))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class ApproverRow(Base):
    """Trust store: people who may sign approval decisions, up to ``max_tier``."""

    __tablename__ = "approvers"
    kid: Mapped[str] = mapped_column(String(256), primary_key=True)
    sub: Mapped[str] = mapped_column(String(512), index=True)
    display_name: Mapped[str] = mapped_column(String(256))
    max_tier: Mapped[int] = mapped_column(Integer)
    jwk: Mapped[dict[str, Any]] = mapped_column(JSONType)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class ApprovalRow(Base):
    """One suspended invocation awaiting sign-off. Operational state; the evidence log is the record.

    It holds the full arguments, which the approver must see, unlike the evidence log, which
    holds only their digest and a type projection.
    """

    __tablename__ = "approvals"
    approval_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    corr_id: Mapped[str] = mapped_column(ForeignKey("tasks.corr_id"), index=True)
    mandate_id: Mapped[str] = mapped_column(String(36))
    agent_id: Mapped[str] = mapped_column(String(512))
    principal_sub: Mapped[str] = mapped_column(String(512))
    tool: Mapped[str] = mapped_column(String(256))
    args: Mapped[dict[str, Any]] = mapped_column(JSONType)
    args_digest: Mapped[str] = mapped_column(String(80))
    rationale: Mapped[str | None] = mapped_column(String(4000), nullable=True)
    decision: Mapped[dict[str, Any]] = mapped_column(JSONType)
    tier: Mapped[int] = mapped_column(Integer)
    min_approver_tier: Mapped[int] = mapped_column(Integer)
    approval_policy_ref: Mapped[str] = mapped_column(String(256))
    # pending, approved, rejected, timeout, killed, or denied (approved but refused on re-check)
    status: Mapped[str] = mapped_column(String(16), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolution: Mapped[dict[str, Any] | None] = mapped_column(JSONType, nullable=True)


class PolicyVersionRow(Base):
    """Every policy version the gateway has run, so each decision's policy_version resolves to text."""

    __tablename__ = "policy_versions"
    version: Mapped[str] = mapped_column(String(160), primary_key=True)
    name: Mapped[str] = mapped_column(String(128))
    files: Mapped[dict[str, str]] = mapped_column(JSONType)
    first_loaded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class SealRow(Base):
    """The gateway-signed seal over a terminal task's chain: its length and last hash (ADR 0007)."""

    __tablename__ = "seals"
    corr_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    seal: Mapped[str] = mapped_column(String(4000))
    count: Mapped[int] = mapped_column(Integer)
    head_hash: Mapped[str] = mapped_column(String(80))
    reason: Mapped[str] = mapped_column(String(16))
    sealed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class SigningKeyRow(Base):
    """Every key the gateway has signed with, public part only, and when it was active."""

    __tablename__ = "signing_keys"
    kid: Mapped[str] = mapped_column(String(256), primary_key=True)
    jwk: Mapped[dict[str, Any]] = mapped_column(JSONType)
    active_from: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    retired_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ForwardedRow(Base):
    """Evidence events a SIEM has accepted. Kept apart from the append-only log it describes."""

    __tablename__ = "forwarded_events"
    event_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    forwarded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class EvidenceRow(Base):
    """Append-only evidence log. ``event`` is a schema-valid evidence_event."""

    __tablename__ = "evidence_events"
    __table_args__ = (UniqueConstraint("corr_id", "seq", name="uq_evidence_corr_seq"),)
    event_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    # Global write order, for forwarding. An identity column on Postgres; SQLite orders by rowid.
    position: Mapped[int | None] = mapped_column(BigInteger, Identity(always=False), nullable=True, index=True)
    corr_id: Mapped[str] = mapped_column(String(36), index=True)
    seq: Mapped[int] = mapped_column(Integer)
    hash: Mapped[str] = mapped_column(String(80))
    event: Mapped[dict[str, Any]] = mapped_column(JSONType)


def make_engine(url: str) -> Engine:
    if url.startswith("sqlite"):
        database = make_url(url).database
        if database and database != ":memory:":
            Path(database).parent.mkdir(parents=True, exist_ok=True)
        kwargs: dict[str, Any] = {"connect_args": {"check_same_thread": False}}
        if url in ("sqlite://", "sqlite:///:memory:"):
            kwargs["poolclass"] = StaticPool
        return create_engine(url, **kwargs)
    return create_engine(url, pool_pre_ping=True)


def make_sessionmaker(engine: Engine) -> sessionmaker[Any]:
    return sessionmaker(engine, expire_on_commit=False)
