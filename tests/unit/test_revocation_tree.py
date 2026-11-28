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
"""Milestone 4: revoking a mandate revokes every descendant (invariant 5, whitepaper 6.7)."""

from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from mandatary.canonical import b64url_decode, isoformat, utc_now
from mandatary.cli import main
from mandatary.client import AgentClient, GatewayError
from mandatary.evidence import verify_chain
from tests.conftest import World

BOTH = ["invoices.lookup", "payments.initiate"]


EXPIRES = isoformat(utc_now() + timedelta(minutes=30))  # one expiry for the whole tree


def spawn_unstarted(world: World, parent: AgentClient, name: str, **limits: Any) -> tuple[AgentClient, dict[str, Any]]:
    """Delegate to a fresh child agent; return the child and its gateway-signed mandate."""
    child = world.new_agent(BOTH, name=name)
    status, body = parent.delegate(
        {
            "agent_id": child.agent_id,
            "outcome": f"{name}'s part of the task",
            "permitted_tools": BOTH,
            "limits": {"max_calls": 5, "max_spend_cad": 20000, **limits},
            "expires": EXPIRES,
        }
    )
    assert status == 201, body
    return child, body["mandate"]


def spawn(world: World, parent: AgentClient, name: str, **limits: Any) -> AgentClient:
    child, mandate = spawn_unstarted(world, parent, name, **limits)
    child.start_task(mandate)
    return child


def tree(world: World) -> tuple[AgentClient, AgentClient, AgentClient]:
    root = world.task(name="root", limits={"max_calls": 50, "max_spend_cad": 50000})
    child = spawn(world, root, "child")
    grandchild = spawn(world, child, "grandchild", max_calls=2, max_spend_cad=15000)
    return root, child, grandchild


def lookup(agent: AgentClient) -> tuple[int, dict[str, Any]]:
    return agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})


def test_killing_the_parent_fails_the_childs_next_call(world: World) -> None:
    root, child, grandchild = tree(world)
    assert lookup(child)[0] == 200 and lookup(grandchild)[0] == 200

    outcome = world.admin.kill(root.corr_id or "", "compromised")

    assert outcome["descendants_killed"] == 2
    for agent in (root, child, grandchild):
        status, body = lookup(agent)
        assert (status, body["error"]) == (401, "task-not-active")


def test_killing_a_child_leaves_its_parent_running(world: World) -> None:
    root, child, grandchild = tree(world)
    world.admin.kill(child.corr_id or "", "child misbehaved")
    assert lookup(root)[0] == 200
    assert lookup(child)[0] == 401
    assert lookup(grandchild)[0] == 401


def test_each_descendant_chain_records_a_gateway_signed_cascade(world: World, tmp_path: Path) -> None:
    root, child, grandchild = tree(world)
    world.approver().kill(root.corr_id or "", "vendor fraud")

    for agent, cause in ((child, root.corr_id), (grandchild, child.corr_id)):
        chain = world.admin.evidence(agent.corr_id or "")
        assert verify_chain(chain).ok
        revocation = next(e for e in chain if e["type"] == "revocation")
        assert revocation["approval"]["approver"] == "system:revocation-cascade"
        assert revocation["approval"]["result"] == "killed"
        payload = json.loads(b64url_decode(revocation["approval"]["sig"].split(".")[1]))
        assert payload["caused_by"] == cause
        assert payload["corr_id"] == agent.corr_id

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
    for agent in (root, child, grandchild):
        export = tmp_path / f"{agent.corr_id}.json"
        export.write_text(json.dumps({"events": world.admin.evidence(agent.corr_id or "")}))
        assert main(["verify", "--file", str(export), "--keys", str(keys)]) == 0


def test_cascade_resolves_descendants_pending_approvals(world: World) -> None:
    root = world.task(name="root", limits={"max_calls": 50, "max_spend_cad": 50000})
    child = spawn(world, root, "child")  # 20,000 CAD, nothing reserved below it
    lookup(child)
    status, body = child.invoke("payments.initiate", {"invoice_id": "INV-1001", "amount_cad": "12000.00"})
    assert status == 202
    world.admin.kill(root.corr_id or "", "stop everything")
    assert child.approval_status(body["approval_id"])[1]["status"] == "killed"
    assert world.tool_requests[-1].url.path.endswith("invoices.lookup")  # the payment never ran


def test_a_delegated_mandate_not_yet_used_is_revoked_too(world: World) -> None:
    root = world.task(name="root", limits={"max_calls": 50, "max_spend_cad": 50000})
    unused, mandate = spawn_unstarted(world, root, "unused")
    world.admin.kill(root.corr_id or "", "stop")
    with pytest.raises(GatewayError) as caught:
        unused.start_task(mandate)
    assert caught.value.body["error"] == "mandate-revoked"


def test_killing_a_dead_tree_twice_is_harmless(world: World) -> None:
    root, _, _ = tree(world)
    world.admin.kill(root.corr_id or "", "first")
    assert world.admin.kill(root.corr_id or "", "again", expect=409)["error"] == "task-not-active"
