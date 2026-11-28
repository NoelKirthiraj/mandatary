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
"""Executing an allowed call: charge the limits, exchange the token, call the tool, record it.

Shared by direct invocations and by approved escalations, so both follow the same order:
evidence of the exchange is committed before the tool is contacted (invariant 3), and the
tool receives only the exchanged token (invariant 4).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

import httpx2 as httpx
from joserfc.jwk import ECKey
from opentelemetry import trace
from opentelemetry.trace import Tracer
from sqlalchemy.orm import Session

from mandatary import evidence
from mandatary.canonical import digest_of
from mandatary.config import Settings
from mandatary.db import TaskRow, ToolOutcomeRow, ToolRow
from mandatary.dpop import create_proof
from mandatary.issuer import mint_tool_token
from mandatary.policy import Counters, Invocation, parse_amount
from mandatary.telemetry import TRACER_NAME, task_span


def aware(moment: datetime) -> datetime:
    """Timestamps read back from SQLite lose their zone; they were written in UTC."""
    return moment if moment.tzinfo is not None else moment.replace(tzinfo=UTC)


def redact(args: dict[str, Any]) -> dict[str, Any]:
    """Redacted projection of arguments: names and value types, never values (whitepaper 7.5)."""
    return {key: type(value).__name__ for key, value in sorted(args.items())}


def action_record(tool: str, args: dict[str, Any]) -> dict[str, Any]:
    return {"tool": tool, "args_digest": digest_of(args), "args_redacted": redact(args)}


def build_invocation(tool_id: str, tool: ToolRow | None, args: dict[str, Any]) -> Invocation:
    # An unregistered tool is never in a mandate; the conservative attributes only matter if it were.
    return Invocation(
        tool=tool_id,
        action=tool.action if tool else "unknown",
        args=args,
        impact_tier=tool.impact_tier if tool else 4,
        state_changing=tool.state_changing if tool else True,
        spend_arg=tool.spend_arg if tool else None,
    )


def counters_of(task: TaskRow) -> Counters:
    return Counters(
        calls=task.calls,
        spend_cad=Decimal(task.spend_cents) / 100,
        state_changes=task.state_changes,
        tools_used=frozenset(task.tools_used),
    )


def charge(task: TaskRow, invocation: Invocation) -> None:
    """Count an allowed call against the task's limits. Denied and escalated calls are never charged."""
    task.calls += 1
    if invocation.state_changing:
        task.state_changes += 1
    if invocation.spend_arg is not None:
        amount = parse_amount(invocation.args.get(invocation.spend_arg))
        task.spend_cents += int((amount or Decimal(0)) * 100)
    task.tools_used = sorted({*task.tools_used, invocation.tool})


@dataclass(frozen=True)
class Subject:
    """Who a call is made for, as the evidence and the tool token record it."""

    corr_id: str
    agent_id: str
    principal_sub: str
    mandate_id: str
    depth: int

    def common(self) -> dict[str, Any]:
        return {"principal_sub": self.principal_sub, "mandate_id": self.mandate_id, "depth": self.depth}

    def token_claims(self) -> dict[str, Any]:
        return {
            "sub": self.principal_sub,
            "client_id": self.agent_id,
            "mandate_id": self.mandate_id,
            "corr_id": self.corr_id,
        }


def execute(
    session: Session,
    *,
    settings: Settings,
    signing_key: ECKey,
    sender_key: ECKey,
    tool_client: httpx.Client,
    subject: Subject,
    task: TaskRow,
    tool: ToolRow,
    invocation: Invocation,
    tracer: Tracer | None = None,
) -> tuple[str, Any]:
    """Charge, exchange, record, commit, then call the tool and record the result.

    The caller holds the task row lock and has already recorded the decision in this transaction.
    Limits are charged here, at the exchange, before the tool answers: a call that then fails at
    the tool still counts (ADR 0004).
    """
    record = action_record(invocation.tool, invocation.args)
    charge(task, invocation)
    tool_token, _ = mint_tool_token(
        signing_key,
        settings,
        subject.token_claims(),
        audience=tool.audience,
        action=tool.action,
        args_digest=record["args_digest"],
        jkt=str(sender_key.thumbprint()),
    )
    evidence.append(session, subject.corr_id, "token_exchanged", subject.agent_id, **subject.common(), action=record)
    session.commit()

    with task_span(
        tracer or trace.get_tracer(TRACER_NAME),
        "mandatary.tool.call",
        subject.corr_id,
        {"mandatary.tool": tool.tool_id, "mandatary.tool.audience": tool.audience},
    ) as span:
        status, payload = call_tool(tool_client, tool, tool_token, invocation.args, sender_key)
        span.set_attribute("mandatary.tool_status", status)
    # The outcome is recorded as a status and a digest of the response, never the response (ADR 0003).
    evidence.append(
        session,
        subject.corr_id,
        "tool_result",
        subject.agent_id,
        **subject.common(),
        action=record,
        result={"status": status, "digest": digest_of(payload)},
    )
    # The circuit breaker reads outcomes from here (ADR 0013).
    session.add(ToolOutcomeRow(tool_id=tool.tool_id, ok=status == "ok", at=datetime.now(UTC)))
    session.commit()
    return status, payload


def call_tool(
    client: httpx.Client, tool: ToolRow, tool_token: str, args: dict[str, Any], sender_key: ECKey
) -> tuple[str, Any]:
    """Call a tool with its exchanged token, proving possession of the key it is bound to.

    The task token is not available here by design.
    """
    proof = create_proof(sender_key, "POST", tool.endpoint, tool_token)
    try:
        response = client.post(
            tool.endpoint,
            json={"action": tool.action, "args": args},
            headers={"Authorization": f"DPoP {tool_token}", "DPoP": proof},
        )
    except httpx.HTTPError as exc:
        return "error", {"error": "tool-unreachable", "message": str(exc)}
    try:
        payload: Any = response.json()
    except ValueError:
        payload = {"error": "tool-response-not-json"}
    return ("ok" if response.is_success else "error"), payload
