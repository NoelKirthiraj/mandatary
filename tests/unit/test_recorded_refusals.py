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
"""Refusals whose origin the gateway knows are recorded (ADR 0001; ADR 0013).

Once the caller is known (a verified task token, a verified signature, a verified mandate) a
refusal is a decision event in a correlation the auditor can find: the caller's own task, or
the task the refused request was aimed at.
"""

from __future__ import annotations

import time
from typing import Any

from mandatary.approvals import kill_payload, sign_approval
from mandatary.keys import generate_key, public_jwk
from tests.conftest import ISSUER, PRINCIPAL, World, unsigned_mandate
from tests.unit.test_approvals import escalate_payment


def refusals(world: World, corr_id: str | None) -> list[list[str]]:
    assert corr_id is not None
    return [
        e["decision"]["rules_fired"]
        for e in world.admin.evidence(corr_id)
        if e["type"] == "decision" and e["decision"]["result"] == "deny"
    ]


def test_closing_another_tasks_correlation_is_recorded_in_the_callers_task(world: World) -> None:
    mine = world.task(name="mine")
    theirs = world.task(name="theirs")
    response = world.gateway.post(
        f"/v1/tasks/{theirs.corr_id}/close",
        json={"summary": "not mine"},
        headers=mine._auth("POST", mine._url(f"/v1/tasks/{theirs.corr_id}/close")),
    )
    assert response.status_code == 403
    assert refusals(world, mine.corr_id) == [["task-token-invalid"]]


def test_polling_another_tasks_approval_is_recorded_in_the_callers_task(world: World) -> None:
    _, approval_id = escalate_payment(world)
    snoop = world.task(name="snoop")
    assert snoop.approval_status(approval_id)[0] == 404
    assert refusals(world, snoop.corr_id) == [["approval-unknown"]]


def test_a_refused_principal_kill_is_recorded_in_the_target_task(world: World) -> None:
    target = world.task(name="target", limits={"max_calls": 10})
    stranger = generate_key()
    world.admin.register_principal(
        "stranger@example.ca", PRINCIPAL["idp"], public_jwk(stranger), entitlement={"tools": ["invoices.lookup"]}
    )
    reason = "not my task"
    assert target.corr_id is not None
    signed = sign_approval(
        kill_payload(target.corr_id, reason, "stranger@example.ca", int(time.time()), ISSUER), stranger
    )
    response = world.gateway.post(f"/v1/tasks/{target.corr_id}/kill", json={"reason": reason, "signature": signed})
    assert response.status_code == 403
    assert refusals(world, target.corr_id) == [["principal-not-accountable"]]


def test_a_task_request_without_a_dpop_proof_is_recorded_like_any_issuance_refusal(world: World) -> None:
    agent = world.new_agent(name="no-proof")
    assert agent.agent_id is not None
    mandate = world.sign(unsigned_mandate(agent_id=agent.agent_id))
    response = world.gateway.post(
        "/v1/tasks",
        json={
            "mandate": mandate,
            "config_digest": agent.config_digest,
            "workload_credential": agent.workload_credential,
            "config_attestation": agent.config_attestation,
        },
    )
    body: dict[str, Any] = response.json()
    assert (response.status_code, body["error"]) == (403, "dpop-proof-invalid")
    assert refusals(world, body["corr_id"]) == [["dpop-proof-invalid"]]
