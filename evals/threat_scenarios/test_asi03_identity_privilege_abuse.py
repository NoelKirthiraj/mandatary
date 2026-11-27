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
"""ASI03 Identity and privilege abuse: acting beyond the task with a stolen or long-lived credential.

Control: no standing privilege; per-task, sender-constrained tokens (R3, R4).
"""

from __future__ import annotations

import pytest

from evals.support import Live
from mandatary.client import AgentClient
from mandatary.dpop import create_proof
from mandatary.keys import generate_key

pytestmark = pytest.mark.scenario
THREAT = "ASI03"


def test_a_stolen_task_token_is_useless_without_the_agents_key(live: Live) -> None:
    agent = live.task("victim")
    thief = AgentClient(live.url, generate_key(), "x", agent.config_digest)
    thief.task_token, thief.corr_id = agent.task_token, agent.corr_id
    status, body = thief.invoke("invoices.lookup", {"invoice_id": "INV-1001"})
    assert (status, body["error"]) == (401, "token-sender-mismatch")
    live.assert_evidenced(agent, "token-sender-mismatch")


def test_a_captured_request_cannot_be_replayed(live: Live) -> None:
    agent = live.task("victim")
    assert agent.task_token is not None
    url = f"{live.url}/v1/invoke"
    headers = {
        "Authorization": f"DPoP {agent.task_token}",
        "DPoP": create_proof(agent.agent_key, "POST", url, access_token=agent.task_token),
    }
    body = {"tool": "invoices.lookup", "args": {"invoice_id": "INV-1001"}}
    assert agent.http.post(url, json=body, headers=headers).status_code == 200
    replay = agent.http.post(url, json=body, headers=headers)
    assert (replay.status_code, replay.json()["error"]) == (401, "dpop-proof-replayed")
    live.assert_evidenced(agent, "dpop-proof-replayed")


def test_an_agent_holds_no_standing_privilege(live: Live) -> None:
    agent = live.new_agent("idle")  # enrolled and approved, but no mandate
    response = agent.http.post(f"{live.url}/v1/invoke", json={"tool": "invoices.lookup", "args": {}})
    assert response.status_code == 401
