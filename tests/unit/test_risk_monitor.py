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
"""Milestone 7: per-agent risk indicators raise the impact tier (R11; ADR 0008).

The gateway computes deterministic indicators from the evidence before each decision. Either one
sets the ``anomaly`` risk signal, so the core policy escalates tier-2 calls:

- **deny burst**: at least ``risk_deny_burst`` of the task's last ``risk_window`` decisions denied;
- **call rate**: the task's calls in the last minute exceed ``risk_rate_factor`` times the agent's
  own baseline (its average calls per task over its last ``risk_baseline_tasks`` finished tasks),
  or exceed ``risk_max_calls_per_minute`` before the agent has that much history.

The signals are inputs to the policy, recorded in the decision; they never decide on their own.
"""

from __future__ import annotations

from mandatary.client import AgentClient
from tests.conftest import World, unsigned_mandate

BOTH = ["invoices.lookup", "payments.initiate"]
LIMITS = {"max_calls": 50, "max_spend_cad": 50000}


def deny_three_times(agent: AgentClient) -> None:
    for n in range(3):  # a payment before any lookup is denied by the pack
        status, _ = agent.invoke("payments.initiate", {"invoice_id": f"INV-{n}", "amount_cad": "10.00"})
        assert status == 403


def test_a_burst_of_denials_escalates_the_next_tier_two_call(world: World) -> None:
    agent = world.task(name="agent", limits={"max_calls": 50, "max_spend_cad": 50000})
    deny_three_times(agent)
    assert agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})[0] == 200  # tier 1: unaffected

    status, body = agent.invoke("payments.initiate", {"invoice_id": "INV-1001", "amount_cad": "10.00"})

    assert status == 202
    assert body["decision"]["rules_fired"] == ["CORE-ESCALATE-ANOMALY"]
    assert body["decision"]["risk_signals"] == {"anomaly": True, "indicators": ["deny-burst"], "circuit_open": False}


def test_without_a_burst_the_same_call_is_allowed(world: World) -> None:
    agent = world.task(name="agent", limits={"max_calls": 50, "max_spend_cad": 50000})
    agent.invoke("payments.initiate", {"invoice_id": "INV-0", "amount_cad": "10.00"})  # one denial only
    agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})
    status, body = agent.invoke("payments.initiate", {"invoice_id": "INV-1001", "amount_cad": "10.00"})
    assert status == 200
    assert body["decision"]["risk_signals"] == {"anomaly": False, "indicators": [], "circuit_open": False}


def test_a_call_rate_above_the_ceiling_escalates(world: World) -> None:
    world.gateway.app.state.gateway.settings.risk_max_calls_per_minute = 4  # type: ignore[attr-defined]
    agent = world.task(name="agent", limits={"max_calls": 50, "max_spend_cad": 50000})
    for n in range(5):
        assert agent.invoke("invoices.lookup", {"invoice_id": f"INV-{n}"})[0] == 200
    status, body = agent.invoke("payments.initiate", {"invoice_id": "INV-1", "amount_cad": "10.00"})
    assert status == 202
    assert body["decision"]["risk_signals"]["indicators"] == ["call-rate"]


def test_the_baseline_is_the_agents_own_history(world: World) -> None:
    settings = world.gateway.app.state.gateway.settings  # type: ignore[attr-defined]
    settings.risk_max_calls_per_minute, settings.risk_rate_factor, settings.risk_baseline_tasks = 1000, 2.0, 3
    agent = world.new_agent(name="steady")
    assert agent.agent_id is not None

    def start() -> AgentClient:
        assert agent.agent_id is not None
        client = world.agent(agent_id=agent.agent_id)
        client.start_task(world.sign(unsigned_mandate(agent_id=agent.agent_id, permitted_tools=BOTH, limits=LIMITS)))
        return client

    for _ in range(3):  # three earlier tasks of one call each: a baseline of 1 call per task
        steady = start()
        steady.invoke("invoices.lookup", {"invoice_id": "INV-1"})
        steady.close("done")
    busy = start()
    for n in range(3):  # 3 calls in a minute: more than twice the baseline
        busy.invoke("invoices.lookup", {"invoice_id": f"INV-{n}"})
    status, body = busy.invoke("payments.initiate", {"invoice_id": "INV-1", "amount_cad": "10.00"})
    assert status == 202
    assert body["decision"]["risk_signals"]["indicators"] == ["call-rate"]


def test_risk_signals_are_recorded_in_every_decision(world: World) -> None:
    agent = world.task(name="agent", limits={"max_calls": 50})
    agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})
    decision = next(e for e in world.admin.evidence(agent.corr_id or "") if e["type"] == "decision")
    assert decision["decision"]["risk_signals"] == {"anomaly": False, "indicators": [], "circuit_open": False}
