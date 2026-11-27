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
"""Whitepaper 9.4: approval rate and median time-to-decision by impact tier, and delegation depth.

These make consent fatigue observable: an approver population that approves nearly everything,
quickly, at a high tier is the pattern NIST warns of. They are reported per agent in the E-23
inventory's monitoring block, beside the existing counts. The approval rate is the share of human
decisions that approved (timeouts are not human decisions and are counted separately); the
median runs from escalation to the approver's decision, in seconds, by the tier the request was
routed at.
"""

from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

from mandatary.canonical import isoformat, utc_now
from tests.conftest import World

SCHEMA = json.loads(
    (Path(__file__).resolve().parents[2] / "schemas/exports/e23_inventory.schema.json").read_text("utf-8")
)
BOTH = ["invoices.lookup", "payments.initiate"]


def inventory(world: World) -> dict[str, Any]:
    response = world.gateway.get(
        "/v1/exports/e23-inventory", headers={"Authorization": f"Bearer {world.admin.admin_token}"}
    )
    assert response.status_code == 200, response.text
    return dict(response.json())


def monitoring(world: World, agent_id: str) -> dict[str, Any]:
    models = {m["model_id"]: m for m in inventory(world)["models"]}
    return dict(models[agent_id]["monitoring"])


def escalate(agent: Any, amount: str) -> str:
    status, body = agent.invoke("payments.initiate", {"invoice_id": "INV-1", "amount_cad": amount})
    assert status == 202, body
    return str(body["approval_id"])


def decided_world(world: World) -> str:
    """One agent, three escalations at tier 3: approved after 30 s, rejected after 90 s, one left pending."""
    agent = world.task(name="measured", limits={"max_calls": 20, "max_spend_cad": 60000})
    agent.invoke("invoices.lookup", {"invoice_id": "INV-1"})
    approver = world.approver()
    first = escalate(agent, "12000.00")
    world.clock.advance(30)
    approver.decide(first, "approved")
    second = escalate(agent, "13000.00")
    world.clock.advance(90)
    approver.decide(second, "rejected")
    escalate(agent, "14000.00")  # pending: counted as requested, not in the rate or the median
    assert agent.agent_id is not None
    return agent.agent_id


def test_approvals_are_reported_by_the_tier_they_were_routed_at(world: World) -> None:
    measures = monitoring(world, decided_world(world))
    assert measures["approvals_by_tier"] == {
        "3": {
            "requested": 3,
            "approved": 1,
            "rejected": 1,
            "timeout": 0,
            "killed": 0,
            "pending": 1,
            "approval_rate": 0.5,
            "median_seconds_to_decision": 60.0,
        }
    }


def test_timeouts_are_counted_but_are_not_human_decisions(world: World) -> None:
    agent = world.task(name="timed-out", limits={"max_calls": 20, "max_spend_cad": 60000})
    agent.invoke("invoices.lookup", {"invoice_id": "INV-1"})
    escalate(agent, "12000.00")
    world.clock.advance(901)  # tier 3 times out after 900 s, falling back to deny
    world.sweep()
    assert agent.agent_id is not None
    tier3 = monitoring(world, agent.agent_id)["approvals_by_tier"]["3"]
    assert (tier3["requested"], tier3["timeout"]) == (1, 1)
    assert tier3["approval_rate"] is None and tier3["median_seconds_to_decision"] is None


def test_an_agent_with_no_escalations_reports_no_tiers(world: World) -> None:
    agent = world.task(name="quiet")
    agent.invoke("invoices.lookup", {"invoice_id": "INV-1"})
    assert agent.agent_id is not None
    assert monitoring(world, agent.agent_id)["approvals_by_tier"] == {}


def test_delegation_depth_is_reported_as_a_distribution(world: World) -> None:
    parent = world.task(name="parent", manifest=BOTH, limits={"max_calls": 10})
    child = world.new_agent(["invoices.lookup"], "child")
    status, body = parent.delegate(
        {
            "agent_id": child.agent_id,
            "outcome": "Look up the invoice",
            "permitted_tools": ["invoices.lookup"],
            "limits": {"max_calls": 2},
            "expires": isoformat(utc_now() + timedelta(minutes=30)),
        }
    )
    assert status == 201, body
    child.start_task(body["mandate"])
    assert parent.agent_id is not None and child.agent_id is not None
    assert monitoring(world, parent.agent_id)["delegation_depth"] == {"0": 1}
    assert monitoring(world, child.agent_id)["delegation_depth"] == {"1": 1}


def test_the_inventory_with_the_new_measures_validates_against_its_schema(world: World) -> None:
    decided_world(world)
    errors = list(Draft202012Validator(SCHEMA, format_checker=FormatChecker()).iter_errors(inventory(world)))
    assert errors == []
