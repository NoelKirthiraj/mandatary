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
"""Milestone 6 acceptance: ``mandatary verify`` passes an intact export and detects tampering.

An export bundle carries a task's events, its seal and the trusted keys at export time. The
seal closes the gap the hash chain leaves: deleting events from the end of a chain, or rewriting
the whole chain, leaves a chain that verifies but no longer matches the gateway-signed seal.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from mandatary.approvals import sign_approval
from mandatary.cli import main
from mandatary.evidence import event_hash, verify_chain
from mandatary.keys import generate_key
from tests.conftest import World


def rechain(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out, prev = [], None
    for event in copy.deepcopy(events):
        event["prev_hash"] = prev
        event["hash"] = event_hash(event)
        prev = event["hash"]
        out.append(event)
    assert verify_chain(out).ok
    return out


@pytest.fixture
def bundle(world: World) -> dict[str, Any]:
    agent = world.task(name="agent", limits={"max_calls": 10, "max_spend_cad": 50000})
    agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})
    approval_id = agent.invoke("payments.initiate", {"invoice_id": "INV-1001", "amount_cad": "12000.00"})[1][
        "approval_id"
    ]
    world.approver().decide(approval_id, "approved")
    agent.close("Invoice INV-1001 paid")
    response = world.gateway.get(
        f"/v1/evidence/{agent.corr_id}/export", headers={"Authorization": f"Bearer {world.admin.admin_token}"}
    )
    assert response.status_code == 200
    return dict(response.json())


def verify(bundle: dict[str, Any], tmp_path: Path, *extra: str) -> int:
    path = tmp_path / "bundle.json"
    path.write_text(json.dumps(bundle))
    return main(["verify", "--bundle", str(path), *extra])


def test_the_bundle_holds_events_seal_and_keys(bundle: dict[str, Any]) -> None:
    assert set(bundle) >= {"corr_id", "events", "seal", "keys", "exported_at"}
    assert set(bundle["keys"]) >= {"approvers", "principals", "evidence_keys"}
    assert bundle["events"][-1]["type"] == "task_closed"


def test_an_intact_bundle_verifies(bundle: dict[str, Any], tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert verify(bundle, tmp_path) == 0
    out = capsys.readouterr().out
    assert "OK" in out and "seal verified" in out and "signature" in out


def test_a_tampered_event_is_detected(
    bundle: dict[str, Any], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    tampered = copy.deepcopy(bundle)
    decision = next(e for e in tampered["events"] if e["type"] == "decision")
    decision["decision"]["result"] = "allow" if decision["decision"]["result"] != "allow" else "deny"
    assert verify(tampered, tmp_path) == 1
    assert "hash mismatch" in capsys.readouterr().out


def test_deleting_the_last_events_is_detected_by_the_seal(
    bundle: dict[str, Any], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    truncated = copy.deepcopy(bundle)
    truncated["events"] = truncated["events"][:-3]
    assert verify_chain(truncated["events"]).ok  # the chain alone cannot tell
    assert verify(truncated, tmp_path) == 1
    assert "seal" in capsys.readouterr().out


def test_a_rewritten_chain_is_detected_by_the_seal(
    bundle: dict[str, Any], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rewritten = copy.deepcopy(bundle)
    payment = next(
        e for e in rewritten["events"] if e["type"] == "tool_call" and e["action"]["tool"] == "payments.initiate"
    )
    payment["action"]["args_redacted"] = {"invoice_id": "str"}
    rewritten["events"] = rechain(rewritten["events"])
    assert verify(rewritten, tmp_path) == 1
    assert "seal" in capsys.readouterr().out


def test_a_forged_seal_is_detected(bundle: dict[str, Any], tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    forged = copy.deepcopy(bundle)
    forged["events"] = rechain(forged["events"][:-3])
    head = forged["events"][-1]
    payload = {
        "corr_id": forged["corr_id"],
        "count": len(forged["events"]),
        "head_hash": head["hash"],
        "reason": "closed",
        "sealed_at": head["ts"],
        "iat": 0,
    }
    forged["seal"] = sign_approval(payload, generate_key())
    assert verify(forged, tmp_path) == 1
    assert "seal" in capsys.readouterr().out


def test_events_after_the_seal_may_only_be_refusals(
    bundle: dict[str, Any], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    extended = copy.deepcopy(bundle)
    after = copy.deepcopy(extended["events"][2])  # a tool_call, i.e. a state change
    after["seq"] = len(extended["events"])
    extended["events"].append(after)
    extended["events"] = rechain(extended["events"])
    assert verify(extended, tmp_path) == 1
    assert "after the seal" in capsys.readouterr().out


def test_the_seal_served_matches_the_export(world: World, bundle: dict[str, Any]) -> None:
    seal = world.gateway.get(
        f"/v1/evidence/{bundle['corr_id']}/seal", headers={"Authorization": f"Bearer {world.admin.admin_token}"}
    ).json()
    assert seal["seal"] == bundle["seal"]


def test_an_open_task_exports_without_a_seal_and_verify_says_so(
    world: World, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    agent = world.task(name="open", limits={"max_calls": 10})
    response = world.gateway.get(
        f"/v1/evidence/{agent.corr_id}/export", headers={"Authorization": f"Bearer {world.admin.admin_token}"}
    )
    open_bundle = response.json()
    assert open_bundle["seal"] is None
    assert verify(open_bundle, tmp_path) == 0
    assert "not sealed" in capsys.readouterr().out
