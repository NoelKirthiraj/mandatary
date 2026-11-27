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
"""Milestone 6: closing a task seals its evidence chain (whitepaper 6.7; ADR 0007).

The agent closes its own task when the work is done. The gateway records ``task_closed``, then
signs a seal over the chain: its length and the hash of its last event. A task that is killed is
sealed the same way. Closing a child returns its unused reservation to its parent.
"""

from __future__ import annotations

import json
from datetime import timedelta
from typing import Any

from joserfc import jws
from joserfc.jwk import KeySet

from mandatary.canonical import isoformat, utc_now
from mandatary.client import AgentClient
from tests.conftest import World

BOTH = ["invoices.lookup", "payments.initiate"]
EXPIRES = isoformat(utc_now() + timedelta(minutes=30))


def evidence_keys(world: World) -> KeySet:
    return KeySet.import_key_set(world.gateway.get("/.well-known/mandatary-evidence-keys.json").json())


def seal_payload(world: World, seal: str) -> dict[str, Any]:
    return dict(json.loads(jws.deserialize_compact(seal, evidence_keys(world)).payload))


def child_of(world: World, parent: AgentClient, **limits: Any) -> AgentClient:
    child = world.new_agent(BOTH, name="child")
    status, body = parent.delegate(
        {
            "agent_id": child.agent_id,
            "outcome": "part of the task",
            "permitted_tools": BOTH,
            "limits": limits,
            "expires": EXPIRES,
        }
    )
    assert status == 201, body
    child.start_task(body["mandate"])
    return child


def test_the_agent_closes_its_task_and_the_chain_is_sealed(world: World) -> None:
    agent = world.task(name="agent", limits={"max_calls": 10})
    agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})

    status, body = agent.close("Invoice INV-1001 reconciled")

    assert (status, body["state"]) == (200, "closed")
    assert agent.corr_id is not None
    events = world.admin.evidence(agent.corr_id)
    assert events[-1]["type"] == "task_closed"
    seal = seal_payload(world, body["seal"])
    assert seal == {
        "corr_id": agent.corr_id,
        "count": len(events),
        "head_hash": events[-1]["hash"],
        "reason": "closed",
        "sealed_at": seal["sealed_at"],
        "iat": seal["iat"],
    }


def test_a_closed_task_cannot_act_and_cannot_close_again(world: World) -> None:
    agent = world.task(name="agent", limits={"max_calls": 10})
    agent.close("done")
    status, body = agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})
    assert (status, body["error"]) == (401, "task-not-active")
    assert agent.close("again")[0] == 401
    assert world.admin.kill(agent.corr_id or "", "too late", expect=409)["error"] == "task-not-active"


def test_a_killed_task_is_sealed_too(world: World) -> None:
    agent = world.task(name="agent", limits={"max_calls": 10})
    world.admin.kill(agent.corr_id or "", "stop")
    seal = world.gateway.get(
        f"/v1/evidence/{agent.corr_id}/seal", headers={"Authorization": f"Bearer {world.admin.admin_token}"}
    ).json()
    assert seal_payload(world, seal["seal"])["reason"] == "killed"


def test_refusals_after_the_seal_are_still_recorded(world: World) -> None:
    agent = world.task(name="agent", limits={"max_calls": 10})
    _, body = agent.close("done")
    sealed_count = seal_payload(world, body["seal"])["count"]
    agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})
    events = world.admin.evidence(agent.corr_id or "")
    assert len(events) == sealed_count + 1
    assert events[-1]["decision"]["rules_fired"] == ["task-not-active"]


def test_a_task_with_running_subagents_cannot_close(world: World) -> None:
    parent = world.task(name="parent", limits={"max_calls": 10})
    child = child_of(world, parent, max_calls=3)
    status, body = parent.close("done")
    assert (status, body["error"]) == (409, "descendants-active")
    child.close("my part is done")
    assert parent.close("done")[0] == 200


def test_closing_a_child_returns_its_unused_reservation(world: World) -> None:
    parent = world.task(name="parent", limits={"max_calls": 10, "max_spend_cad": 5000})
    parent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})
    child = child_of(world, parent, max_calls=5, max_spend_cad=4000)
    child.invoke("invoices.lookup", {"invoice_id": "INV-1002"})
    child.invoke("payments.initiate", {"invoice_id": "INV-1002", "amount_cad": "1000.00"})
    # While the child runs, the parent can spend only what it did not reserve.
    status, body = parent.invoke("payments.initiate", {"invoice_id": "INV-1001", "amount_cad": "1000.01"})
    assert (status, body["decision"]["rules_fired"]) == (403, ["CORE-DENY-SPEND-LIMIT"])

    child.close("done")

    # Now only what the child actually spent (1,000) counts against the parent's 5,000.
    assert parent.invoke("payments.initiate", {"invoice_id": "INV-1001", "amount_cad": "4000.00"})[0] == 200


def test_killing_a_child_returns_its_unused_reservation_too(world: World) -> None:
    parent = world.task(name="parent", limits={"max_calls": 10, "max_spend_cad": 5000})
    parent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})
    child = child_of(world, parent, max_calls=5, max_spend_cad=4000)
    world.admin.kill(child.corr_id or "", "child misbehaved")
    assert parent.invoke("payments.initiate", {"invoice_id": "INV-1001", "amount_cad": "5000.00"})[0] == 200


def test_close_needs_the_agents_own_proof_of_possession(world: World) -> None:
    agent = world.task(name="agent", limits={"max_calls": 10})
    response = world.gateway.post(
        f"/v1/tasks/{agent.corr_id}/close", json={"summary": "x"}, headers={"Authorization": f"DPoP {agent.task_token}"}
    )
    assert response.status_code == 401
    assert agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})[0] == 200
