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
"""Milestone 5: mismatch handling when an agent's approved configuration changes (R1, R2).

Registering a new configuration records it in the lineage and suspends the agent until it is
approved again. Its running tasks, and their subagents, are revoked: their tokens were issued for
the old configuration. A token request with the old configuration is a mismatch.
"""

from __future__ import annotations

from datetime import timedelta

import pytest

from mandatary.canonical import isoformat, utc_now
from mandatary.client import GatewayError
from mandatary.registry import config_digest
from tests.conftest import World, agent_config, unsigned_mandate

NEW_CONFIG = {**agent_config(), "system_prompt_digest": "sha256:" + "b" * 64}


def test_changing_the_configuration_records_lineage_and_suspends_the_agent(world: World) -> None:
    agent = world.task(name="changing", limits={"max_calls": 10})
    assert agent.agent_id is not None

    updated = world.admin.update_config(agent.agent_id, NEW_CONFIG, "New system prompt for Q1 close")

    assert updated["config_digest"] == config_digest(NEW_CONFIG)
    assert updated["lifecycle_state"] == "suspended"
    assert [entry["what"] for entry in updated["lineage"]] == ["enrolled", "New system prompt for Q1 close"]
    assert updated["lineage"][-1]["config_digest"] == config_digest(NEW_CONFIG)


def test_running_tasks_and_their_subagents_are_revoked(world: World) -> None:
    parent = world.task(name="changing", limits={"max_calls": 10})
    assert parent.agent_id is not None and parent.corr_id is not None
    child = world.new_agent(["invoices.lookup"], name="child")
    status, body = parent.delegate(
        {
            "agent_id": child.agent_id,
            "outcome": "Look up",
            "permitted_tools": ["invoices.lookup"],
            "limits": {"max_calls": 2},
            "expires": isoformat(utc_now() + timedelta(minutes=30)),
        }
    )
    assert status == 201, body
    child.start_task(body["mandate"])

    world.admin.update_config(parent.agent_id, NEW_CONFIG, "model change")

    for agent in (parent, child):
        status, body = agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})
        assert (status, body["error"]) == (401, "task-not-active")
    revocation = next(e for e in world.admin.evidence(parent.corr_id) if e["type"] == "revocation")
    assert revocation["approval"]["approver"] == "admin"
    assert revocation["approval"]["result"] == "killed"


def test_the_old_configuration_cannot_obtain_a_token(world: World) -> None:
    agent = world.task(name="changing", limits={"max_calls": 10})
    assert agent.agent_id is not None
    world.admin.update_config(agent.agent_id, NEW_CONFIG, "model change")
    world.admin.approve_agent(agent.agent_id, "model-risk@example.ca")
    stale = world.agent(agent_id=agent.agent_id)  # attested for the old configuration
    with pytest.raises(GatewayError) as caught:
        stale.start_task(world.sign(unsigned_mandate(agent_id=agent.agent_id)))
    assert caught.value.body["error"] == "config-digest-mismatch"


def test_the_new_configuration_needs_approval_first(world: World) -> None:
    agent = world.task(name="changing", limits={"max_calls": 10})
    assert agent.agent_id is not None
    world.admin.update_config(agent.agent_id, NEW_CONFIG, "model change")
    fresh = world.agent(agent_id=agent.agent_id, config=NEW_CONFIG)
    with pytest.raises(GatewayError) as caught:
        fresh.start_task(world.sign(unsigned_mandate(agent_id=agent.agent_id)))
    assert caught.value.body["error"] == "agent-not-approved"

    approved = world.admin.approve_agent(agent.agent_id, "model-risk@example.ca")
    assert approved["lifecycle_state"] == "approved"
    assert approved["approval"]["approved_by"] == "model-risk@example.ca"
    again = world.agent(agent_id=agent.agent_id, config=NEW_CONFIG)
    again.start_task(world.sign(unsigned_mandate(agent_id=agent.agent_id)))
    assert again.invoke("invoices.lookup", {"invoice_id": "INV-1001"})[0] == 200


def test_configuration_changes_and_approvals_are_evidenced(world: World) -> None:
    agent = world.task(name="changing", limits={"max_calls": 10})
    assert agent.agent_id is not None
    change = world.admin.update_config(agent.agent_id, NEW_CONFIG, "model change")
    approval = world.admin.approve_agent(agent.agent_id, "model-risk@example.ca")
    assert change["corr_id"] == approval["corr_id"]  # one chain per agent: its lineage (ADR 0013)
    events = world.admin.evidence(change["corr_id"])
    assert [e["registry"]["change"] for e in events] == [
        "agent-enrolled",
        "agent-approved",
        "agent-config-changed",
        "agent-approved",
    ]
    assert {e["agent_id"] for e in events} == {agent.agent_id}


def test_an_unchanged_configuration_is_not_a_change(world: World) -> None:
    agent = world.task(name="steady", limits={"max_calls": 10})
    assert agent.agent_id is not None
    with pytest.raises(GatewayError) as caught:
        world.admin.update_config(agent.agent_id, agent_config(), "no-op")
    assert caught.value.status == 409
    assert agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})[0] == 200
