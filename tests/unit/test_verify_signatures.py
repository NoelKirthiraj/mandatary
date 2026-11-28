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
"""``mandatary verify`` checks approval signatures, not only the hash chain.

The decisive cases rewrite the whole chain, as someone with write access to the log could, so
the chain still verifies: only the signatures reveal the forgery.
"""

from __future__ import annotations

import copy
import json
import time
import uuid
from pathlib import Path
from typing import Any

import pytest

from mandatary.approvals import approval_payload, sign_approval
from mandatary.cli import main
from mandatary.client import AgentClient
from mandatary.evidence import event_hash, verify_chain
from mandatary.keys import generate_key
from tests.conftest import World, agent_config, unsigned_mandate

BOTH = ["invoices.lookup", "payments.initiate"]


def start(world: World, **overrides: Any) -> AgentClient:
    agent_id = f"spiffe://dev.mandatary/agent/v-{uuid.uuid4().hex[:8]}"
    config = agent_config(BOTH)
    world.enrol(agent_id=agent_id, config=config, workload_identity={"type": "dev", "id": agent_id})
    agent = world.agent(agent_id=agent_id, config=config)
    agent.start_task(world.sign(unsigned_mandate(agent_id=agent_id, permitted_tools=BOTH, **overrides)))
    agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})
    return agent


def escalate(agent: AgentClient, amount: str = "12000.00") -> str:
    status, body = agent.invoke("payments.initiate", {"invoice_id": "INV-1001", "amount_cad": amount})
    assert status == 202
    return str(body["approval_id"])


def rechain(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Recompute every link and hash, as an attacker rewriting the log would."""
    out, prev = [], None
    for event in copy.deepcopy(events):
        event["prev_hash"] = prev
        event["hash"] = event_hash(event)
        prev = event["hash"]
        out.append(event)
    assert verify_chain(out).ok
    return out


def keys_file(world: World, tmp_path: Path) -> Path:
    auth = {"Authorization": f"Bearer {world.admin.admin_token}"}
    document = {
        "approvers": world.gateway.get("/v1/approvers", headers=auth).json()["approvers"],
        "principals": world.gateway.get("/v1/principals", headers=auth).json()["principals"],
        "jwks": world.gateway.get("/.well-known/jwks.json").json(),
    }
    path = tmp_path / "keys.json"
    path.write_text(json.dumps(document))
    return path


def verify(events: list[dict[str, Any]], tmp_path: Path, keys: Path | None, *extra: str) -> int:
    export = tmp_path / f"events-{uuid.uuid4().hex[:6]}.json"
    export.write_text(json.dumps({"events": events}))
    return main(["verify", "--file", str(export), *(["--keys", str(keys)] if keys else []), *extra])


@pytest.fixture
def signed_task(world: World) -> tuple[AgentClient, list[dict[str, Any]]]:
    """One task with an approval, a timeout and a kill: all three kinds of signer."""
    agent = start(world, limits={"max_spend_cad": 50000})
    approver = world.approver()
    approver.decide(escalate(agent), "approved")
    escalate(agent, "11000.00")
    world.clock.advance(901)
    assert world.sweep() == 1
    assert agent.corr_id is not None
    world.admin.kill(agent.corr_id, "end of test")
    return agent, world.admin.evidence(agent.corr_id)


def test_intact_signatures_verify(
    world: World, signed_task: tuple[AgentClient, list[dict[str, Any]]], tmp_path: Path, capsys: Any
) -> None:
    _, events = signed_task
    assert verify(events, tmp_path, keys_file(world, tmp_path)) == 0
    # Three approval signatures and the principal's signature on the mandate (ADR 0013).
    assert "4 signatures verified against trusted keys" in capsys.readouterr().out


def test_signatures_are_required_unless_explicitly_skipped(
    signed_task: tuple[AgentClient, list[dict[str, Any]]], tmp_path: Path, capsys: Any
) -> None:
    _, events = signed_task
    assert verify(events, tmp_path, None) == 1
    assert "no trusted keys" in capsys.readouterr().out
    assert verify(events, tmp_path, None, "--skip-signatures") == 0
    assert "NOT checked" in capsys.readouterr().out


def test_approval_forged_with_an_unregistered_key_is_caught(
    world: World, signed_task: tuple[AgentClient, list[dict[str, Any]]], tmp_path: Path, capsys: Any
) -> None:
    _, events = signed_task
    forged = copy.deepcopy(events)
    approval = next(e for e in forged if e["type"] == "approval" and e["approval"]["result"] == "approved")
    entry = {
        "approval_id": str(uuid.uuid4()),
        "corr_id": approval["corr_id"],
        "mandate": {"mandate_id": approval["mandate_id"]},
        "action": {"tool": approval["action"]["tool"]},
        "args_digest": approval["action"]["args_digest"],
    }
    payload = approval_payload(entry, "approved", approval["approval"]["approver"], int(time.time()), "x")
    approval["approval"]["sig"] = sign_approval(payload, generate_key())
    assert verify(rechain(forged), tmp_path, keys_file(world, tmp_path)) == 1
    assert "not a registered approver's key" in capsys.readouterr().out


def test_approval_relabelled_to_another_approver_is_caught(
    world: World, signed_task: tuple[AgentClient, list[dict[str, Any]]], tmp_path: Path, capsys: Any
) -> None:
    _, events = signed_task
    world.approver("someone-else@example.ca")
    relabelled = copy.deepcopy(events)
    approval = next(e for e in relabelled if e["type"] == "approval" and e["approval"]["result"] == "approved")
    approval["approval"]["approver"] = "someone-else@example.ca"
    assert verify(rechain(relabelled), tmp_path, keys_file(world, tmp_path)) == 1
    assert "names someone-else@example.ca as the approver" in capsys.readouterr().out


def test_rejection_rewritten_as_approval_is_caught(world: World, tmp_path: Path, capsys: Any) -> None:
    agent = start(world, limits={"max_spend_cad": 50000})
    world.approver().decide(escalate(agent), "rejected")
    assert agent.corr_id is not None
    events = copy.deepcopy(world.admin.evidence(agent.corr_id))
    approval = next(e for e in events if e["type"] == "approval")
    approval["approval"]["result"] = "approved"
    assert verify(rechain(events), tmp_path, keys_file(world, tmp_path)) == 1
    assert "differs from the recorded 'approved'" in capsys.readouterr().out


def test_signature_moved_onto_different_arguments_is_caught(
    world: World, signed_task: tuple[AgentClient, list[dict[str, Any]]], tmp_path: Path, capsys: Any
) -> None:
    _, events = signed_task
    moved = copy.deepcopy(events)
    approval = next(e for e in moved if e["type"] == "approval" and e["approval"]["result"] == "approved")
    approval["action"]["args_digest"] = "sha256:" + "f" * 64
    assert verify(rechain(moved), tmp_path, keys_file(world, tmp_path)) == 1
    assert "different arguments" in capsys.readouterr().out


def test_timeout_and_admin_kill_must_be_signed_by_the_gateway(
    world: World, signed_task: tuple[AgentClient, list[dict[str, Any]]], tmp_path: Path, capsys: Any
) -> None:
    _, events = signed_task
    approved = next(e for e in events if (e.get("approval") or {}).get("result") == "approved")
    approver_sig = approved["approval"]["sig"]
    tampered = copy.deepcopy(events)
    timeout = next(e for e in tampered if (e.get("approval") or {}).get("result") == "timeout")
    timeout["approval"]["sig"] = approver_sig
    assert verify(rechain(tampered), tmp_path, keys_file(world, tmp_path)) == 1
    assert "not a gateway key" in capsys.readouterr().out
