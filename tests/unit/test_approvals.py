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
"""Milestone 3: human sign-off (whitepaper 5.4, 6.6; invariant 6).

An escalated call is suspended (202) until an authenticated approver signs a decision. On
approval the gateway re-checks the policy and executes the exact call that was approved.
Timeouts fall back to deny. Every approval outcome is a signed, chained evidence event.
"""

from __future__ import annotations

import json
import time
import uuid
from typing import Any

import pytest
from joserfc import jws
from joserfc.jwk import KeySet
from sqlalchemy.orm import Session

from mandatary.approvals import approval_payload, sign_approval
from mandatary.canonical import parse_time
from mandatary.client import AgentClient, ApproverClient, GatewayError
from mandatary.db import TaskRow
from mandatary.evidence import verify_chain
from mandatary.keys import generate_key, import_key
from tests.conftest import PRINCIPAL, World, agent_config, unsigned_mandate

BOTH = ["invoices.lookup", "payments.initiate"]


def start(world: World, **mandate_overrides: Any) -> AgentClient:
    """Enrol a fresh agent and start one task for it."""
    agent_id = f"spiffe://dev.mandatary/agent/ap-{uuid.uuid4().hex[:8]}"
    config = agent_config(BOTH)
    world.enrol(agent_id=agent_id, config=config, workload_identity={"type": "dev", "id": agent_id})
    agent = world.agent(agent_id=agent_id, config=config)
    mandate = unsigned_mandate(agent_id=agent_id, **{"permitted_tools": BOTH, **mandate_overrides})
    agent.start_task(world.sign(mandate))
    return agent


def escalate_payment(world: World, amount: str = "12000.00", **mandate_overrides: Any) -> tuple[AgentClient, str]:
    """Start a task, look the invoice up, then request a payment the pack escalates (over 10,000 CAD)."""
    agent = start(world, **{"limits": {"max_spend_cad": 30000}, **mandate_overrides})
    assert agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})[0] == 200
    world.tool_requests.clear()
    status, body = agent.invoke(
        "payments.initiate",
        {"invoice_id": "INV-1001", "amount_cad": amount},
        rationale="Invoice INV-1001 is unpaid and matches the purchase order.",
    )
    assert status == 202, body
    return agent, body["approval_id"]


def events(world: World, agent: AgentClient) -> list[dict[str, Any]]:
    assert agent.corr_id is not None
    return world.admin.evidence(agent.corr_id)


def gateway_keys(world: World) -> KeySet:
    return KeySet.import_key_set(world.gateway.get("/.well-known/jwks.json").json())


# Suspension


def test_escalated_call_is_suspended_and_the_tool_is_not_called(world: World) -> None:
    agent, approval_id = escalate_payment(world)
    assert world.tool_requests == []
    status, body = agent.approval_status(approval_id)
    assert (status, body["status"]) == (200, "pending")
    assert body["decision"]["result"] == "escalate"
    assert [e["type"] for e in events(world, agent)][-3:] == ["tool_call", "decision", "escalation"]


def test_escalation_response_names_the_approval_and_its_deadline(world: World) -> None:
    agent = start(world, limits={"max_spend_cad": 30000})
    agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})
    status, body = agent.invoke("payments.initiate", {"invoice_id": "INV-1001", "amount_cad": "12000.00"})
    assert status == 202
    assert body["status"] == "pending"
    assert body["decision"]["rules_fired"] == ["AP-ESCALATE-PAYMENT-OVER-10K"]
    deadline = parse_time(body["expires_at"]) - world.clock.now()
    assert 899 <= deadline.total_seconds() <= 900  # approval/default, tier 3


# Approval


def test_approval_executes_the_exact_call_once_and_the_agent_receives_the_result(world: World) -> None:
    agent, approval_id = escalate_payment(world)
    approver = world.approver()

    outcome = approver.decide(approval_id, "approved")

    assert outcome["status"] == "approved"
    assert len(world.tool_requests) == 1
    sent = world.tool_requests[0]
    assert b'"amount_cad":"12000.00"' in sent.content.replace(b" ", b"")
    status, body = agent.approval_status(approval_id)
    assert (status, body["status"], body["tool_status"]) == (200, "approved", "ok")
    assert body["result"]["data"]["status"] == "initiated"
    approver.decide(approval_id, "approved", expect=409)  # already resolved: not executed twice
    assert len(world.tool_requests) == 1


def test_approval_event_is_signed_by_the_approver_and_chained(world: World) -> None:
    agent, approval_id = escalate_payment(world)
    approver = world.approver()
    approver.decide(approval_id, "approved")
    chain = events(world, agent)

    assert verify_chain(chain).ok
    types = [e["type"] for e in chain]
    assert types[-6:] == ["tool_call", "decision", "escalation", "approval", "token_exchanged", "tool_result"]
    approval = next(e for e in chain if e["type"] == "approval")["approval"]
    assert approval["approver"] == "approver@example.ca"
    assert approval["result"] == "approved"
    verified = jws.deserialize_compact(approval["sig"], import_key(approver.public_jwk()))
    claims = json.loads(verified.payload)
    assert claims["approval_id"] == approval_id
    assert claims["decision"] == "approved"
    assert claims["args_digest"] == chain[-1]["action"]["args_digest"]


def test_rejection_never_reaches_the_tool(world: World) -> None:
    agent, approval_id = escalate_payment(world)
    world.approver().decide(approval_id, "rejected")
    assert world.tool_requests == []
    assert agent.approval_status(approval_id)[1]["status"] == "rejected"
    last = events(world, agent)[-1]
    assert (last["type"], last["approval"]["result"]) == ("approval", "rejected")


def test_approval_rechecks_policy_and_cannot_override_a_limit(world: World) -> None:
    agent = start(world, limits={"max_spend_cad": 15000})
    agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})
    first = agent.invoke("payments.initiate", {"invoice_id": "INV-1001", "amount_cad": "12000.00"})[1]
    second = agent.invoke("payments.initiate", {"invoice_id": "INV-1002", "amount_cad": "11000.00"})[1]
    approver = world.approver()

    approver.decide(first["approval_id"], "approved")
    outcome = approver.decide(second["approval_id"], "approved")

    assert outcome["status"] == "denied"
    assert outcome["decision"]["rules_fired"] == ["CORE-DENY-SPEND-LIMIT"]
    assert agent.approval_status(second["approval_id"])[1]["status"] == "denied"
    assert sum(1 for r in world.tool_requests if b"payments" in r.url.path.encode()) == 1


def test_client_can_wait_for_the_outcome(world: World) -> None:
    agent, approval_id = escalate_payment(world)
    world.approver().decide(approval_id, "approved")
    status, body = agent.wait(approval_id, timeout=5, interval=0.01)
    assert (status, body["status"]) == (200, "approved")


# Timeouts


def test_timeout_falls_back_to_deny_with_a_gateway_signed_event(world: World) -> None:
    agent, approval_id = escalate_payment(world)
    world.clock.advance(901)
    assert world.sweep() == 1

    status, body = agent.approval_status(approval_id)
    assert (status, body["status"]) == (200, "timeout")
    assert world.tool_requests == []
    last = events(world, agent)[-1]
    assert last["type"] == "approval"
    assert last["approval"]["result"] == "timeout"
    assert last["approval"]["approver"] == "system:approval-timeout"
    jws.deserialize_compact(last["approval"]["sig"], gateway_keys(world))  # raises unless gateway-signed
    world.approver().decide(approval_id, "approved", expect=409)
    assert world.tool_requests == []


def test_expired_approval_resolves_on_poll_even_without_a_sweep(world: World) -> None:
    agent, approval_id = escalate_payment(world)
    world.clock.advance(901)
    assert agent.approval_status(approval_id)[1]["status"] == "timeout"


def test_tier_four_uses_its_own_timeout_capped_at_the_tasks_expiry(world: World) -> None:
    """Tier 4 waits up to 3600 s, but never past the task's end (ADR 0013): here the 900 s token."""
    agent = start(world, impact_tier=4)
    status, body = agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})
    assert status == 202
    deadline = parse_time(body["expires_at"]) - world.clock.now()
    assert 895 <= deadline.total_seconds() <= 900


# Routing by tier


def test_approvals_are_routed_by_tier(world: World) -> None:
    tier3, _ = escalate_payment(world)
    tier4 = start(world, impact_tier=4)
    tier4_id = tier4.invoke("invoices.lookup", {"invoice_id": "INV-1001"})[1]["approval_id"]
    junior = world.approver("junior@example.ca", max_tier=3)
    senior = world.approver("senior@example.ca", max_tier=4)

    assert {a["tier"] for a in junior.queue()} == {3}
    assert {a["tier"] for a in senior.queue()} == {3, 4}
    refused = junior.decide(tier4_id, "approved", expect=403)
    assert refused["error"] == "approver-tier-insufficient"
    assert senior.decide(tier4_id, "approved")["status"] == "approved"


def test_queue_entry_gives_the_approver_the_full_context(world: World) -> None:
    agent, approval_id = escalate_payment(world)
    entry = world.approver().get(approval_id)

    assert entry["mandate"]["mandate_id"] == events(world, agent)[0]["mandate_id"]
    assert entry["action"] == {
        "tool": "payments.initiate",
        "args": {"invoice_id": "INV-1001", "amount_cad": "12000.00"},
    }
    assert entry["rationale"] == "Invoice INV-1001 is unpaid and matches the purchase order."
    assert entry["decision"]["rules_fired"] == ["AP-ESCALATE-PAYMENT-OVER-10K"]
    assert [e["type"] for e in entry["evidence"]][-1] == "escalation"
    assert entry["projection"] == {
        "spend_cad": {"before": "0.00", "after": "12000.00", "limit": "30000"},
        "state_changes": {"before": 0, "after": 1, "limit": None},
        "calls": {"before": 1, "after": 2, "limit": None},
    }
    assert entry["tier"] == 3
    assert entry["status"] == "pending"


# Nothing inside an agent runtime can approve (invariant 6)


def test_unregistered_key_cannot_approve(world: World) -> None:
    _, approval_id = escalate_payment(world)
    impostor = ApproverClient("http://testserver", "approver@example.ca", generate_key(), http=world.gateway)
    world.approver()  # the real approver exists, but the impostor does not hold their key
    assert impostor.decide(approval_id, "approved", expect=401)["error"] == "approver-unauthenticated"
    assert world.tool_requests == []


def test_agent_credentials_cannot_approve(world: World) -> None:
    agent, approval_id = escalate_payment(world)
    assert agent.task_token is not None
    response = world.gateway.post(
        f"/v1/approvals/{approval_id}/decision",
        json={"signature": "x.y.z"},
        headers={"Authorization": f"DPoP {agent.task_token}"},
    )
    assert response.status_code == 401
    as_approver = ApproverClient("http://testserver", "agent", agent.agent_key, http=world.gateway)
    assert as_approver.decide(approval_id, "approved", expect=401)["error"] == "approver-unauthenticated"
    assert world.tool_requests == []


def test_signature_must_bind_the_exact_call(world: World) -> None:
    _, approval_id = escalate_payment(world)
    approver = world.approver()
    entry = approver.get(approval_id)
    tampered = approval_payload(
        {**entry, "args_digest": "sha256:" + "0" * 64}, "approved", approver.sub, int(time.time()), "http://testserver"
    )
    result = approver.submit(approval_id, sign_approval(tampered, approver.key), expect=403)
    assert result["error"] == "approval-payload-mismatch"
    assert world.tool_requests == []


def test_signature_for_one_approval_cannot_approve_another(world: World) -> None:
    agent, first = escalate_payment(world)
    second = agent.invoke("payments.initiate", {"invoice_id": "INV-1002", "amount_cad": "11000.00"})[1]["approval_id"]
    approver = world.approver()
    signed = sign_approval(
        approval_payload(approver.get(first), "approved", approver.sub, int(time.time()), "http://testserver"),
        approver.key,
    )
    assert approver.submit(second, signed, expect=403)["error"] == "approval-payload-mismatch"


def test_stale_signature_is_refused(world: World) -> None:
    _, approval_id = escalate_payment(world)
    approver = world.approver()
    old = approval_payload(
        approver.get(approval_id), "approved", approver.sub, int(time.time()) - 600, "http://testserver"
    )
    assert approver.submit(approval_id, sign_approval(old, approver.key), expect=403)["error"] == "approval-stale"


def test_principal_cannot_approve_their_own_task(world: World) -> None:
    _, approval_id = escalate_payment(world)
    self_approver = world.approver(PRINCIPAL["sub"], max_tier=4)
    assert self_approver.decide(approval_id, "approved", expect=403)["error"] == "approver-is-principal"


def test_queue_requires_an_approver_assertion(world: World) -> None:
    escalate_payment(world)
    assert world.gateway.get("/v1/approvals").status_code == 401
    admin_only = {"Authorization": f"Bearer {world.admin.admin_token}"}
    assert world.gateway.get("/v1/approvals", headers=admin_only).status_code == 401


# Kill (invariant 7)


def test_kill_revokes_the_token_and_the_next_call_fails(world: World) -> None:
    agent = start(world)
    assert agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})[0] == 200
    assert agent.corr_id is not None

    world.admin.kill(agent.corr_id, "suspected compromise")

    status, body = agent.invoke("invoices.lookup", {"invoice_id": "INV-1002"})
    assert (status, body["error"]) == (401, "task-not-active")
    chain = events(world, agent)
    assert verify_chain(chain).ok
    revocation = next(e for e in chain if e["type"] == "revocation")
    assert chain.index(revocation) < len(chain) - 1  # the refused call came after it
    assert chain[-1]["decision"]["rules_fired"] == ["task-not-active"]


def test_kill_resolves_pending_approvals_as_killed(world: World) -> None:
    agent, approval_id = escalate_payment(world)
    approver = world.approver()
    assert agent.corr_id is not None
    approver.kill(agent.corr_id, "vendor reported fraud")

    assert agent.approval_status(approval_id)[1]["status"] == "killed"
    assert approver.decide(approval_id, "approved", expect=409)["error"] == "approval-not-pending"
    assert world.tool_requests == []
    chain = events(world, agent)
    revocation = next(e for e in chain if e["type"] == "revocation")
    assert revocation["approval"]["approver"] == "approver@example.ca"
    assert revocation["approval"]["result"] == "killed"
    jws.deserialize_compact(revocation["approval"]["sig"], import_key(approver.public_jwk()))
    killed = [e for e in chain if e["type"] == "approval"]
    assert [e["approval"]["result"] for e in killed] == ["killed"]


def test_agent_cannot_kill_or_unkill(world: World) -> None:
    agent = start(world)
    assert agent.corr_id is not None and agent.task_token is not None
    response = world.gateway.post(
        f"/v1/tasks/{agent.corr_id}/kill",
        json={"reason": "x"},
        headers={"Authorization": f"DPoP {agent.task_token}"},
    )
    assert response.status_code == 401
    assert agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})[0] == 200


def test_killing_twice_is_harmless(world: World) -> None:
    agent = start(world)
    assert agent.corr_id is not None
    world.admin.kill(agent.corr_id, "first")
    assert world.admin.kill(agent.corr_id, "second", expect=409)["error"] == "task-not-active"


# Approval policies


def test_mandate_naming_an_unknown_approval_policy_gets_no_token(world: World) -> None:
    config = agent_config(BOTH)
    world.enrol(config=config)
    agent = world.agent(config=config)
    with pytest.raises(GatewayError) as caught:
        agent.start_task(world.sign(unsigned_mandate(approval_policy_ref="approval/none-such")))
    assert caught.value.body["error"] == "approval-policy-unknown"


def test_approved_call_on_a_task_no_longer_active_is_denied_with_the_reason(world: World) -> None:
    """Kill resolves pending approvals in the same transaction, so this is a defensive path: if a
    task stops being active without its approvals being resolved, approval still executes nothing
    and the evidence names why."""
    agent, approval_id = escalate_payment(world)
    with Session(world.engine) as session:
        task = session.get(TaskRow, agent.corr_id)
        assert task is not None
        task.state = "killed"
        session.commit()

    outcome = world.approver().decide(approval_id, "approved")

    assert outcome["status"] == "denied"
    assert outcome["decision"]["rules_fired"] == ["task-not-active"]
    assert world.tool_requests == []
    last = events(world, agent)[-1]
    assert last["type"] == "decision"
    assert last["decision"] == {
        "result": "deny",
        "policy_version": "approval-checks@m3",
        "rules_fired": ["task-not-active"],
    }


def test_waiting_continues_until_an_approved_call_has_its_result(monkeypatch: pytest.MonkeyPatch) -> None:
    """The approval is committed before the tool is called (invariant 3), so a poll can see
    ``approved`` before the result exists. ``wait`` returns only once the tool has answered."""
    answers = iter(
        [
            (200, {"status": "pending"}),
            (200, {"status": "approved"}),  # approved, the tool not yet answered
            (200, {"status": "approved", "tool_status": "ok", "result": {"data": "done"}}),
        ]
    )
    agent = AgentClient("http://gateway.test", generate_key(), "credential", "sha256:" + "0" * 64)
    monkeypatch.setattr(agent, "approval_status", lambda _approval_id: next(answers))
    status, body = agent.wait("approval-1", timeout=5, interval=0)
    assert (status, body["result"]) == (200, {"data": "done"})


def test_waiting_returns_a_refused_approved_call_at_once(monkeypatch: pytest.MonkeyPatch) -> None:
    agent = AgentClient("http://gateway.test", generate_key(), "credential", "sha256:" + "0" * 64)
    monkeypatch.setattr(agent, "approval_status", lambda _approval_id: (200, {"status": "denied"}))
    assert agent.wait("approval-1", timeout=5, interval=0)[1]["status"] == "denied"
