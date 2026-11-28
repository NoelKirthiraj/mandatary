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
"""A mandate expires with its task (whitepaper 7.2, R3; ADR 0013).

The task ends when its token expires: the earlier of the token lifetime and the mandate's
``expires``. Nothing authorised under the mandate may run after that, including a call a human
approves late, and the gateway, not the agent, ends the task: it records the expiry, returns any
unused reservation to the parent and seals the chain.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from sqlalchemy.orm import Session

from mandatary.canonical import parse_time
from mandatary.db import ApprovalRow, TaskRow
from mandatary.evidence import verify_chain
from tests.conftest import World
from tests.unit.test_approvals import escalate_payment, start
from tests.unit.test_task_close import child_of, seal_payload


def events(world: World, corr_id: str | None) -> list[dict[str, Any]]:
    assert corr_id is not None
    return world.admin.evidence(corr_id)


def task_expiry(world: World, corr_id: str | None) -> Any:
    with Session(world.engine) as session:
        task = session.get(TaskRow, corr_id)
        assert task is not None
        return task.expires_at


def test_an_approval_deadline_never_outlives_the_task(world: World) -> None:
    agent = start(world, impact_tier=4)  # tier 4 waits 3600 s; the task token lives 900 s
    status, body = agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})
    assert status == 202
    deadline = parse_time(body["expires_at"])
    expiry = task_expiry(world, agent.corr_id)
    assert abs((deadline - expiry.replace(tzinfo=deadline.tzinfo)).total_seconds()) <= 1


def test_an_approval_signed_after_the_task_expired_does_not_run_the_call(world: World) -> None:
    agent, approval_id = escalate_payment(world)
    world.clock.advance(901)
    approver = world.approver()
    outcome = approver.decide(approval_id, "approved", expect=409)
    assert outcome["error"] in {"approval-expired", "approval-not-pending"}
    assert world.tool_requests == []
    assert agent.approval_status(approval_id)[1]["status"] == "timeout"


def test_an_approved_call_on_an_expired_task_is_refused_and_recorded(world: World) -> None:
    """Defence in depth: even an approval row whose deadline lies past the task's expiry (one
    written before ADR 0013) cannot run the call once the task has expired."""
    agent, approval_id = escalate_payment(world)
    with Session(world.engine) as session:
        row = session.get(ApprovalRow, approval_id)
        assert row is not None
        row.expires_at = row.expires_at + timedelta(hours=2)
        session.commit()
    world.clock.advance(901)
    outcome = world.approver().decide(approval_id, "approved")
    assert outcome["status"] == "denied"
    assert world.tool_requests == []
    refusal = [e for e in events(world, agent.corr_id) if e["type"] == "decision"][-1]
    assert refusal["decision"]["rules_fired"] == ["task-expired"]


def test_the_sweep_ends_an_expired_task_records_it_and_seals_the_chain(world: World) -> None:
    agent = world.task(name="lapsed", limits={"max_calls": 10})
    agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})
    world.clock.advance(901)
    assert world.sweep_tasks() == 1
    chain = events(world, agent.corr_id)
    assert chain[-1]["type"] == "task_expired"
    assert verify_chain(chain).ok
    seal = world.gateway.get(
        f"/v1/evidence/{agent.corr_id}/seal", headers={"Authorization": f"Bearer {world.admin.admin_token}"}
    )
    assert seal.status_code == 200
    payload = seal_payload(world, seal.json()["seal"])
    assert (payload["reason"], payload["count"]) == ("expired", len(chain))
    with Session(world.engine) as session:
        task = session.get(TaskRow, agent.corr_id)
        assert task is not None and task.state == "expired"


def test_a_task_not_yet_expired_is_left_alone(world: World) -> None:
    agent = world.task(name="running", limits={"max_calls": 10})
    world.clock.advance(60)
    assert world.sweep_tasks() == 0
    assert agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})[0] == 200


def test_an_expired_child_returns_its_unused_reservation_to_the_parent(world: World) -> None:
    parent = world.task(name="parent", limits={"max_calls": 10, "max_spend_cad": 5000})
    child = child_of(world, parent, max_calls=5, max_spend_cad=4000)
    child.invoke("invoices.lookup", {"invoice_id": "INV-1002"})
    with Session(world.engine) as session:  # the child's task lapses first; the parent's runs on
        task = session.get(TaskRow, child.corr_id)
        assert task is not None
        task.expires_at = task.expires_at - timedelta(seconds=600)
        session.commit()
    world.clock.advance(400)
    assert world.sweep_tasks() == 1
    parent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})
    assert parent.invoke("payments.initiate", {"invoice_id": "INV-1001", "amount_cad": "4500.00"})[0] == 200


def test_expired_tasks_are_counted_in_the_inventory(world: World) -> None:
    agent = world.task(name="counted", limits={"max_calls": 10})
    world.clock.advance(901)
    world.sweep_tasks()
    inventory = world.gateway.get(
        "/v1/exports/e23-inventory", headers={"Authorization": f"Bearer {world.admin.admin_token}"}
    ).json()
    model = next(m for m in inventory["models"] if m["model_id"] == agent.agent_id)
    assert model["monitoring"]["tasks"] == {"total": 1, "active": 0, "closed": 0, "killed": 0, "expired": 1}
