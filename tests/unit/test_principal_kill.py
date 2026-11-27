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
"""Milestone 5: the principal on whose authority a task runs can stop it (whitepaper 6.7).

The principal signs the kill with the same registered key they sign mandates with, so the
revocation event is verifiable against the principal trust store.
"""

from __future__ import annotations

import json
import time
from datetime import timedelta
from pathlib import Path
from typing import Any

from joserfc.jwk import ECKey

from mandatary.approvals import kill_payload, sign_approval
from mandatary.canonical import isoformat, utc_now
from mandatary.cli import main
from mandatary.keys import generate_key, public_jwk
from tests.conftest import ISSUER, PRINCIPAL, World

REASON = "I withdraw this mandate"


def principal_kill(world: World, corr_id: str, key: ECKey, sub: str = PRINCIPAL["sub"]) -> tuple[int, dict[str, Any]]:
    """The principal signs a kill with their mandate-signing key, as a principal's client would."""
    signed = sign_approval(kill_payload(corr_id, REASON, sub, int(time.time()), ISSUER), key)
    response = world.gateway.post(f"/v1/tasks/{corr_id}/kill", json={"reason": REASON, "signature": signed})
    return response.status_code, dict(response.json())


def test_the_principal_can_kill_their_own_task(world: World, tmp_path: Path) -> None:
    agent = world.task(name="agent", limits={"max_calls": 10})
    assert agent.corr_id is not None
    status, body = principal_kill(world, agent.corr_id, world.principal_key)

    assert (status, body["killed_by"]) == (200, PRINCIPAL["sub"])
    assert agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})[1]["error"] == "task-not-active"
    revocation = next(e for e in world.admin.evidence(agent.corr_id) if e["type"] == "revocation")
    assert revocation["approval"]["approver"] == PRINCIPAL["sub"]

    auth = {"Authorization": f"Bearer {world.admin.admin_token}"}
    keys = tmp_path / "keys.json"
    keys.write_text(
        json.dumps(
            {
                "approvers": world.gateway.get("/v1/approvers", headers=auth).json()["approvers"],
                "principals": world.gateway.get("/v1/principals", headers=auth).json()["principals"],
                "jwks": world.gateway.get("/.well-known/jwks.json").json(),
            }
        )
    )
    export = tmp_path / "events.json"
    export.write_text(json.dumps({"events": world.admin.evidence(agent.corr_id)}))
    assert main(["verify", "--file", str(export), "--keys", str(keys)]) == 0


def test_another_principal_cannot_kill_it(world: World) -> None:
    agent = world.task(name="agent", limits={"max_calls": 10})
    assert agent.corr_id is not None
    stranger = generate_key()
    world.admin.register_principal(
        "stranger@example.ca", PRINCIPAL["idp"], public_jwk(stranger), entitlement={"tools": ["invoices.lookup"]}
    )
    status, body = principal_kill(world, agent.corr_id, stranger, sub="stranger@example.ca")
    assert (status, body["error"]) == (403, "principal-not-accountable")
    assert agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})[0] == 200


def test_a_kill_signed_by_an_unregistered_key_is_refused(world: World) -> None:
    agent = world.task(name="agent", limits={"max_calls": 10})
    assert agent.corr_id is not None
    status, body = principal_kill(world, agent.corr_id, generate_key())
    assert (status, body["error"]) == (401, "approver-unauthenticated")


def test_the_principal_kill_reaches_every_descendant(world: World) -> None:
    parent = world.task(name="parent", limits={"max_calls": 10})
    assert parent.corr_id is not None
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
    assert principal_kill(world, parent.corr_id, world.principal_key)[1]["descendants_killed"] == 1
    assert child.invoke("invoices.lookup", {"invoice_id": "INV-1001"})[1]["error"] == "task-not-active"
