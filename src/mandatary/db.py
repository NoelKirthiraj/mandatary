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
    state: Mapped[str] = mapped_column(String(16))
    # Limit counters: what the task has been allowed to do. Spend is held in cents.
    calls: Mapped[int] = mapped_column(Integer, default=0)
    spend_cents: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0")
    state_changes: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    tools_used: Mapped[list[str]] = mapped_column(JSONType, default=list, server_default=text("'[]'"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class PolicyVersionRow(Base):
    """Every policy version the gateway has run, so each decision's policy_version resolves to text."""

    __tablename__ = "policy_versions"
    version: Mapped[str] = mapped_column(String(160), primary_key=True)
    name: Mapped[str] = mapped_column(String(128))
    files: Mapped[dict[str, str]] = mapped_column(JSONType)
    first_loaded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class EvidenceRow(Base):
    """Append-only evidence log. ``event`` is a schema-valid evidence_event."""

    __tablename__ = "evidence_events"
    __table_args__ = (UniqueConstraint("corr_id", "seq", name="uq_evidence_corr_seq"),)
    event_id: Mapped[str] = mapped_column(String(36), primary_key=True)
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
