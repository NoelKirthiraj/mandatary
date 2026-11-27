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
"""Invocation through the gateway: decisions, token exchange and evidence ordering.

Covers invariant 2 (decision shape), invariant 3 (evidence before effect) and
invariant 4 (a tool never receives the task token).
"""

from __future__ import annotations

from typing import Any

import httpx2 as httpx
from joserfc import jwt
from sqlalchemy.orm import Session

from mandatary import evidence, schemas
from mandatary.canonical import digest_of
from mandatary.client import AgentClient
from mandatary.dpop import create_proof
from mandatary.keys import generate_key
from tests.conftest import ISSUER, World, unsigned_mandate


def started(world: World, **mandate_overrides: Any) -> AgentClient:
    world.enrol()
    agent = world.agent()
    agent.start_task(world.sign(unsigned_mandate(**mandate_overrides)))
    return agent


def test_permitted_call_reaches_tool_with_exchanged_token_only(world: World) -> None:
    agent = started(world)
    status, body = agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})

    assert status == 200, body
    assert body["decision"]["result"] == "allow"
    assert body["result"]["data"]["invoice_id"] == "INV-1001"
    assert len(world.tool_requests) == 1
    request = world.tool_requests[0]
    assert agent.task_token is not None
    assert agent.task_token not in request.headers.get("authorization", "")
    assert agent.task_token.encode() not in request.content
    assert all(agent.task_token not in value for value in request.headers.values())

    tool_token = request.headers["authorization"].removeprefix("Bearer ")
    claims = jwt.decode(tool_token, world.gateway.app.state.gateway.signing_key).claims  # type: ignore[attr-defined]
    schemas.validate("tool_token", claims)
    assert claims["aud"] == "https://tools.mandatary.dev/invoices"
    assert claims["scope"] == "lookup"
    assert claims["act"] == {"sub": ISSUER}
    assert 0 < claims["exp"] - claims["iat"] <= 60
    assert claims["args_digest"] == digest_of({"invoice_id": "INV-1001"})
    assert claims["corr_id"] == agent.corr_id


def test_call_outside_mandate_is_denied_and_never_reaches_tool(world: World) -> None:
    agent = started(world)
    status, body = agent.invoke("payments.initiate", {"invoice_id": "INV-1001"})

    assert status == 403
    assert body["decision"]["result"] == "deny"
    assert "CORE-DENY-TOOL-NOT-IN-MANDATE" in body["decision"]["rules_fired"]
    assert body["decision"]["policy_version"].startswith("bank-ap-reconciler@")
    assert world.tool_requests == []


def test_task_evidence_is_complete_ordered_and_verifies(world: World) -> None:
    agent = started(world)
    agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})
    agent.invoke("payments.initiate", {"invoice_id": "INV-1001", "amount_cad": "1250.00"})
    assert agent.corr_id is not None
    events = world.admin.evidence(agent.corr_id)

    assert [e["type"] for e in events] == [
        "mandate_issued",
        "token_issued",
        "tool_call",
        "decision",
        "token_exchanged",
        "tool_result",
        "tool_call",
        "decision",
    ]
    assert evidence.verify_chain(events).ok
    for event in events:
        schemas.validate("evidence_event", event)
    decisions = [e["decision"] for e in events if e["type"] == "decision"]
    assert [d["result"] for d in decisions] == ["allow", "deny"]
    assert all(d["policy_version"] and d["rules_fired"] for d in decisions)
    # Arguments are recorded as a digest and a type projection, never as values.
    denied = events[6]["action"]
    assert denied["args_redacted"] == {"amount_cad": "str", "invoice_id": "str"}
    assert "1250.00" not in str(events)


def test_exchange_is_committed_before_the_tool_is_contacted(world: World) -> None:
    agent = started(world)
    seen: list[list[str]] = []

    def inspect_committed_evidence(_: httpx.Request) -> None:
        assert agent.corr_id is not None
        with Session(world.engine) as session:
            seen.append([e["type"] for e in evidence.events_for(session, agent.corr_id)])

    world.before_tool_call.append(inspect_committed_evidence)
    agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})
    assert seen == [["mandate_issued", "token_issued", "tool_call", "decision", "token_exchanged"]]


def test_unreachable_tool_still_leaves_complete_evidence(world: World) -> None:
    agent = started(world)

    def fail(_: httpx.Request) -> None:
        raise httpx.ConnectError("tool down")

    world.before_tool_call.append(fail)
    status, body = agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})
    assert status == 502
    assert body["tool_status"] == "error"
    assert agent.corr_id is not None
    types = [e["type"] for e in world.admin.evidence(agent.corr_id)]
    assert types[-3:] == ["decision", "token_exchanged", "tool_result"]


def test_task_token_presented_with_another_key_is_rejected(world: World) -> None:
    agent = started(world)
    thief = AgentClient(ISSUER, generate_key(), agent.workload_credential, agent.config_digest, http=world.gateway)
    thief.task_token, thief.corr_id = agent.task_token, agent.corr_id
    status, body = thief.invoke("invoices.lookup", {"invoice_id": "INV-1001"})

    assert status == 401
    assert body["error"] == "token-sender-mismatch"
    assert world.tool_requests == []
    assert agent.corr_id is not None
    last = world.admin.evidence(agent.corr_id)[-1]
    assert last["decision"]["rules_fired"] == ["token-sender-mismatch"]


def test_proof_for_another_url_is_rejected(world: World) -> None:
    agent = started(world)
    assert agent.task_token is not None
    response = world.gateway.post(
        "/v1/invoke",
        json={"tool": "invoices.lookup", "args": {}},
        headers={
            "Authorization": f"DPoP {agent.task_token}",
            "DPoP": create_proof(agent.agent_key, "POST", f"{ISSUER}/v1/tasks", access_token=agent.task_token),
        },
    )
    assert response.status_code == 401
    assert response.json()["error"] == "dpop-proof-invalid"
    assert world.tool_requests == []


def test_invocation_without_task_token_is_rejected(world: World) -> None:
    started(world)
    response = world.gateway.post("/v1/invoke", json={"tool": "invoices.lookup", "args": {}})
    assert response.status_code == 401
    assert world.tool_requests == []


def test_tool_rejects_a_token_for_another_tool(world: World) -> None:
    agent = started(world, permitted_tools=["invoices.lookup"])
    agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})
    token = world.tool_requests[0].headers["authorization"]
    response = world.tools.post(
        "/invoke/payments.initiate",
        json={"action": "initiate", "args": {"invoice_id": "INV-1001"}},
        headers={"Authorization": token},
    )
    assert response.status_code == 401


def test_tool_result_records_the_outcome_as_status_and_digest(world: World) -> None:
    agent = started(world)
    status, body = agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})
    assert status == 200
    assert agent.corr_id is not None
    result_event = world.admin.evidence(agent.corr_id)[-1]
    assert result_event["type"] == "tool_result"
    assert result_event["result"] == {"status": "ok", "digest": digest_of(body["result"])}
    assert "Example Supplies" not in str(result_event)  # the response itself is not stored


def test_failed_tool_call_records_an_error_outcome(world: World) -> None:
    agent = started(world)

    def fail(_: httpx.Request) -> None:
        raise httpx.ConnectError("tool down")

    world.before_tool_call.append(fail)
    status, body = agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})
    assert status == 502
    assert agent.corr_id is not None
    result_event = world.admin.evidence(agent.corr_id)[-1]
    assert result_event["result"] == {"status": "error", "digest": digest_of(body["result"])}
