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
"""Milestone 6: OpenTelemetry traces linked by correlation identifier.

Every span the gateway emits for a task belongs to one trace whose trace id is the task's
correlation identifier, so a trace and an evidence chain are found by the same id. Spans carry
the decision, the rules fired and the tool, never argument values or credentials.
"""

from __future__ import annotations

import uuid
from datetime import timedelta

from mandatary.canonical import isoformat, utc_now
from tests.conftest import World


def spans_for(world: World, corr_id: str) -> list[object]:
    trace_id = uuid.UUID(corr_id).int
    return [s for s in world.spans.get_finished_spans() if s.context.trace_id == trace_id]


def test_a_tasks_spans_share_a_trace_whose_id_is_its_corr_id(world: World) -> None:
    agent = world.task(name="traced", limits={"max_calls": 10})
    agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})
    agent.invoke("payments.initiate", {"invoice_id": "INV-1001", "amount_cad": "10.00"})
    agent.close("done")
    assert agent.corr_id is not None

    names = [s.name for s in spans_for(world, agent.corr_id)]  # type: ignore[attr-defined]
    assert names.count("mandatary.task.issue") == 1
    assert names.count("mandatary.invoke") == 2
    assert names.count("mandatary.tool.call") == 2  # both calls were allowed (the lookup came first)
    assert names.count("mandatary.task.close") == 1


def test_spans_carry_the_decision_but_never_argument_values(world: World) -> None:
    agent = world.task(name="traced", limits={"max_calls": 10})
    agent.invoke("payments.initiate", {"invoice_id": "INV-1001", "amount_cad": "777.77"})
    assert agent.corr_id is not None
    invoke = next(s for s in spans_for(world, agent.corr_id) if s.name == "mandatary.invoke")  # type: ignore[attr-defined]
    attributes = dict(invoke.attributes)  # type: ignore[attr-defined]
    assert attributes["mandatary.corr_id"] == agent.corr_id
    assert attributes["mandatary.tool"] == "payments.initiate"
    assert attributes["mandatary.decision"] == "deny"
    assert "AP-DENY-PAYMENT-BEFORE-LOOKUP" in attributes["mandatary.rules_fired"]
    assert attributes["mandatary.policy_version"].startswith("bank-ap-reconciler@")
    every_value = " ".join(str(v) for s in world.spans.get_finished_spans() for v in dict(s.attributes or {}).values())
    assert "777.77" not in every_value and "INV-1001" not in every_value
    assert agent.task_token is not None and agent.task_token not in every_value


def test_a_subagents_trace_is_its_own_and_links_to_its_parent(world: World) -> None:
    parent = world.task(name="parent", limits={"max_calls": 10})
    child = world.new_agent(["invoices.lookup"], name="child")
    _, body = parent.delegate(
        {
            "agent_id": child.agent_id,
            "outcome": "part",
            "permitted_tools": ["invoices.lookup"],
            "limits": {"max_calls": 2},
            "expires": isoformat(utc_now() + timedelta(minutes=30)),
        }
    )
    child.start_task(body["mandate"])
    assert child.corr_id is not None and parent.corr_id is not None
    issue = next(s for s in spans_for(world, child.corr_id) if s.name == "mandatary.task.issue")  # type: ignore[attr-defined]
    assert dict(issue.attributes)["mandatary.parent_corr_id"] == parent.corr_id  # type: ignore[attr-defined]
    assert any(link.context.trace_id == uuid.UUID(parent.corr_id).int for link in issue.links)  # type: ignore[attr-defined]
