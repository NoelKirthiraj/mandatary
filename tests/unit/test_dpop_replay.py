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
"""Milestone 4: the DPoP sender constraint (RFC 9449), including a proof replay cache."""

from __future__ import annotations

from mandatary.client import AgentClient
from mandatary.dpop import create_proof
from mandatary.keys import generate_key
from tests.conftest import ISSUER, World, unsigned_mandate


def test_a_captured_proof_cannot_be_replayed(world: World) -> None:
    agent = world.task(name="agent", limits={"max_calls": 10})
    assert agent.task_token is not None
    url = f"{ISSUER}/v1/invoke"
    headers = {
        "Authorization": f"DPoP {agent.task_token}",
        "DPoP": create_proof(agent.agent_key, "POST", url, access_token=agent.task_token),
    }
    body = {"tool": "invoices.lookup", "args": {"invoice_id": "INV-1001"}}
    assert world.gateway.post("/v1/invoke", json=body, headers=headers).status_code == 200

    replay = world.gateway.post("/v1/invoke", json=body, headers=headers)

    assert replay.status_code == 401
    assert replay.json()["error"] == "dpop-proof-replayed"
    assert len(world.tool_requests) == 1
    last = world.admin.evidence(agent.corr_id or "")[-1]
    assert last["decision"]["rules_fired"] == ["dpop-proof-replayed"]


def test_a_token_request_proof_cannot_be_replayed(world: World) -> None:
    agent = world.new_agent(name="agent")
    assert agent.agent_id is not None
    url = f"{ISSUER}/v1/tasks"
    proof = create_proof(agent.agent_key, "POST", url)
    first = world.gateway.post(
        "/v1/tasks",
        json={
            "mandate": world.sign(unsigned_mandate(agent_id=agent.agent_id)),
            "config_digest": agent.config_digest,
            "workload_credential": agent.workload_credential,
            "config_attestation": agent.config_attestation,
        },
        headers={"DPoP": proof},
    )
    assert first.status_code == 201
    second = world.gateway.post(
        "/v1/tasks",
        json={
            "mandate": world.sign(unsigned_mandate(agent_id=agent.agent_id)),
            "config_digest": agent.config_digest,
            "workload_credential": agent.workload_credential,
            "config_attestation": agent.config_attestation,
        },
        headers={"DPoP": proof},
    )
    assert (second.status_code, second.json()["error"]) == (403, "dpop-proof-replayed")


def test_a_task_token_replayed_under_another_key_is_rejected_everywhere(world: World) -> None:
    agent = world.task(name="agent", limits={"max_calls": 10})
    thief = AgentClient(ISSUER, generate_key(), agent.workload_credential, agent.config_digest, http=world.gateway)
    thief.task_token, thief.corr_id = agent.task_token, agent.corr_id
    assert thief.invoke("invoices.lookup", {"invoice_id": "INV-1001"})[1]["error"] == "token-sender-mismatch"
    assert thief.delegate({"agent_id": "x"})[1]["error"] == "token-sender-mismatch"
    assert world.tool_requests == []


def test_fresh_proofs_keep_working(world: World) -> None:
    agent = world.task(name="agent", limits={"max_calls": 10})
    for n in range(3):
        assert agent.invoke("invoices.lookup", {"invoice_id": f"INV-100{n}"})[0] == 200
