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
"""An agent is approved by a named approver before it can act (whitepaper 7.1, R2; ADR 0013).

Enrolment registers a draft. Only ``POST /v1/agents/{id}/approve`` makes it approved, and that
records who approved it, so every agent that ever held a token has an approval record. The
registry also refuses, rather than fails on, a tool whose audience another tool already has.
"""

from __future__ import annotations

import uuid

import pytest

from examples.demo_tools.app import TOOLS
from mandatary.client import GatewayError
from tests.conftest import World, agent_config, agent_record, unsigned_mandate


def fresh_id() -> str:
    return f"spiffe://dev.mandatary/agent/new-{uuid.uuid4().hex[:8]}"


def test_an_enrolled_agent_is_a_draft(world: World) -> None:
    record = agent_record(agent_id=fresh_id())
    record.pop("lifecycle_state")
    enrolled = world.admin.enrol_agent(record)["agent"]
    assert enrolled["lifecycle_state"] == "draft"
    assert "approval" not in enrolled


def test_an_agent_cannot_be_enrolled_already_approved(world: World) -> None:
    with pytest.raises(GatewayError) as refused:
        world.admin.enrol_agent(agent_record(agent_id=fresh_id(), lifecycle_state="approved"))
    assert (refused.value.status, refused.value.body["error"]) == (422, "agent-not-draft")


def test_a_draft_agent_cannot_obtain_a_task_token(world: World) -> None:
    agent_id = fresh_id()
    record = agent_record(agent_id=agent_id, config=agent_config(), lifecycle_state="draft")
    world.admin.enrol_agent(record)
    agent = world.agent(agent_id=agent_id)
    with pytest.raises(GatewayError) as refused:
        agent.start_task(world.sign(unsigned_mandate(agent_id=agent_id)))
    assert refused.value.body["error"] == "agent-not-approved"


def test_approval_records_the_approver_and_lets_the_agent_act(world: World) -> None:
    agent_id = fresh_id()
    world.admin.enrol_agent(agent_record(agent_id=agent_id, lifecycle_state="draft"))
    approved = world.admin.approve_agent(agent_id, "model-risk@example.ca")
    assert approved["lifecycle_state"] == "approved"
    assert approved["approval"]["approved_by"] == "model-risk@example.ca"
    agent = world.agent(agent_id=agent_id)
    agent.start_task(world.sign(unsigned_mandate(agent_id=agent_id)))
    assert agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})[0] == 200


def test_a_second_tool_with_the_same_audience_is_refused_not_a_server_error(world: World) -> None:
    response = world.gateway.post(
        "/v1/tools",
        headers={"Authorization": f"Bearer {world.admin.admin_token}"},
        json={
            "tool_id": "invoices.lookup-copy",
            "audience": TOOLS["invoices.lookup"][0],
            "action": "lookup",
            "endpoint": "http://tools.test/invoke/invoices.lookup-copy",
        },
    )
    assert (response.status_code, response.json()["error"]) == (409, "tool-audience-exists")
