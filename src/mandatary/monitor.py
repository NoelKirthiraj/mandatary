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
"""Per-agent risk indicators (whitepaper 5.3, 5.5; requirement R11; ADR 0008).

Before each decision the gateway computes deterministic indicators from the evidence. Either one
sets the ``anomaly`` risk signal, which the core policy reads to escalate tier-2 calls
(CORE-ESCALATE-ANOMALY). The signals are inputs to the policy and are recorded in the decision;
they never decide on their own (invariant 2).

- ``deny-burst``: at least ``risk_deny_burst`` of the task's last ``risk_window`` decisions were denials.
- ``call-rate``: the task's tool calls in the last minute exceed ``risk_rate_factor`` times the agent's
  baseline, its average calls per task over its last ``risk_baseline_tasks`` finished tasks; or, before
  the agent has that history, exceed ``risk_max_calls_per_minute``.

A third, tool-wide indicator is the circuit breaker on tool error rates (ASI08; ADR 0013):

- ``tool-error-rate``: of the calls to the tool being invoked, from any agent, in the last
  ``breaker_window_seconds``, at least ``breaker_min_calls`` were made and at least
  ``breaker_error_rate`` of them failed. It sets ``circuit_open``, which the core policy denies
  on (CORE-DENY-CIRCUIT-OPEN), and does not set ``anomaly``.

These are deliberately simple and explainable. They are not statistical anomaly detection.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from mandatary.canonical import parse_time
from mandatary.config import Settings
from mandatary.db import EvidenceRow, TaskRow, ToolOutcomeRow


def circuit_open(session: Session, settings: Settings, tool_id: str, now: datetime) -> bool:
    """Whether the breaker on ``tool_id`` is open: too many of its recent calls failed."""
    since = now - timedelta(seconds=settings.breaker_window_seconds)
    outcomes = list(
        session.scalars(select(ToolOutcomeRow.ok).where(ToolOutcomeRow.tool_id == tool_id, ToolOutcomeRow.at > since))
    )
    if len(outcomes) < settings.breaker_min_calls:
        return False
    return outcomes.count(False) / len(outcomes) >= settings.breaker_error_rate


def risk_signals(
    session: Session, settings: Settings, task: TaskRow, now: datetime, tool: str | None = None
) -> dict[str, Any]:
    events = [
        row.event
        for row in session.scalars(
            select(EvidenceRow).where(EvidenceRow.corr_id == task.corr_id).order_by(EvidenceRow.seq)
        )
    ]
    indicators: list[str] = []

    recent = [e for e in events if e["type"] == "decision"][-settings.risk_window :]
    if sum(1 for e in recent if e["decision"]["result"] == "deny") >= settings.risk_deny_burst:
        indicators.append("deny-burst")

    window_start = now - timedelta(minutes=1)
    rate = sum(1 for e in events if e["type"] == "tool_call" and parse_time(e["ts"]) >= window_start)
    history = list(
        session.scalars(
            select(TaskRow.calls)
            .where(
                TaskRow.agent_id == task.agent_id,
                TaskRow.corr_id != task.corr_id,
                TaskRow.state.in_(("closed", "killed")),
            )
            .order_by(TaskRow.created_at.desc())
            .limit(settings.risk_baseline_tasks)
        )
    )
    if len(history) >= settings.risk_baseline_tasks:
        baseline = sum(history) / len(history)
        if rate > settings.risk_rate_factor * baseline:
            indicators.append("call-rate")
    elif rate > settings.risk_max_calls_per_minute:
        indicators.append("call-rate")

    signals: dict[str, Any] = {"anomaly": bool(indicators), "indicators": indicators}
    if tool is not None:
        tripped = circuit_open(session, settings, tool, now)
        signals["circuit_open"] = tripped
        if tripped:
            indicators.append("tool-error-rate")
    return signals
