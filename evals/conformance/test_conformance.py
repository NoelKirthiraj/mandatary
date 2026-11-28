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
"""Conformance checks: at least one executable check per row of whitepaper Table 3 (section 9.2).

Run against a live gateway. ``python -m evals.conformance.report`` runs them and writes the
conformance report.
"""

from __future__ import annotations

import json
import os
import subprocess
from typing import Any
from urllib.parse import quote

import httpx2 as httpx
import pytest
from jsonschema import Draft202012Validator, FormatChecker

from evals.support import BOTH, Live
from mandatary.canonical import b64url_decode, sha256_digest
from mandatary.client import AgentClient
from mandatary.evidence import verify_chain
from mandatary.schemas import _schema_dir

TOOLS_URL = os.environ.get("MANDATARY_TOOLS_URL", "http://localhost:8081")


def _unverified(token: str) -> dict[str, Any]:
    """A token's claims, read without verifying (the gateway verified it; we only inspect it)."""
    return dict(json.loads(b64url_decode(token.split(".")[1])))


@pytest.mark.conformance(row=1)
def test_row1_no_token_without_a_verified_identity_and_configuration(live: Live) -> None:
    agent = live.new_agent("identity")
    assert agent.agent_id is not None
    good_digest = agent.config_digest
    agent.config_digest = sha256_digest(b"some other configuration")
    assert live.refused_start(agent, live.mandate(agent.agent_id))["error"] == "config-digest-mismatch"
    agent.config_digest = good_digest
    other = live.new_agent("other")
    assert live.refused_start(other, live.mandate(agent.agent_id))["error"] in (
        "workload-identity-mismatch",
        "config-attestation-mismatch",
    )


@pytest.mark.conformance(row=2)
def test_row2_the_inventory_exports_the_e23_fields(live: Live) -> None:
    agent = live.task("inventory")
    inventory = live.admin.http.get(
        f"{live.url}/v1/exports/e23-inventory", headers={"Authorization": f"Bearer {live.admin.admin_token}"}
    ).json()
    schema = json.loads((_schema_dir() / "exports" / "e23_inventory.schema.json").read_text())
    assert list(Draft202012Validator(schema, format_checker=FormatChecker()).iter_errors(inventory)) == []
    entry = next(m for m in inventory["models"] if m["model_id"] == agent.agent_id)
    assert {"owner", "risk_rating", "validation", "approval", "lineage"} <= set(entry)
    aibom = live.admin.http.get(
        f"{live.url}/v1/exports/aibom/{quote(agent.agent_id or '', safe='')}",
        headers={"Authorization": f"Bearer {live.admin.admin_token}"},
    )
    assert aibom.status_code == 200 and aibom.json()["bomFormat"] == "CycloneDX"


@pytest.mark.conformance(row=3)
def test_row3_tokens_are_per_task_short_lived_and_sender_bound(live: Live) -> None:
    agent = live.task("tokens")
    token = _unverified(agent.task_token or "")
    assert token["cnf"] and int(token["exp"]) - int(token["iat"]) <= 900
    assert token["corr_id"] == agent.corr_id and token["mandate_id"]
    idle = live.new_agent("idle")
    assert idle.http.post(f"{live.url}/v1/invoke", json={"tool": "invoices.lookup", "args": {}}).status_code == 401
    tampered = live.mandate(idle.agent_id or "")
    tampered["permitted_tools"] = BOTH
    assert live.refused_start(idle, tampered)["error"] == "mandate-signature-invalid"


@pytest.mark.conformance(row=4)
def test_row4_delegation_only_attenuates(live: Live) -> None:
    parent = live.task("parent")
    child = live.new_agent("child", BOTH)
    status, body = parent.delegate(live.child_request(child, permitted_tools=BOTH))
    assert (status, body["error"]) == (403, "delegation-tools-exceed-parent")
    status, body = parent.delegate(live.child_request(child))
    assert status == 201 and body["mandate"]["parent_mandate_id"]


@pytest.mark.conformance(row=5)
def test_row5_every_invocation_gets_a_versioned_decision(live: Live) -> None:
    agent = live.task("decisions", BOTH, permitted_tools=BOTH, limits={"max_calls": 10, "max_spend_cad": 1000})
    agent.invoke("payments.initiate", {"invoice_id": "INV-1", "amount_cad": "10.00"})
    agent.invoke("invoices.lookup", {"invoice_id": "INV-1"})
    agent.invoke("payments.initiate", {"invoice_id": "INV-1", "amount_cad": "10.00"})
    events = live.events(agent)
    calls = [i for i, e in enumerate(events) if e["type"] == "tool_call"]
    assert len(calls) == 3
    for i in calls:
        decision = events[i + 1]
        assert decision["type"] == "decision"
        assert decision["decision"]["policy_version"] and decision["decision"]["rules_fired"]
    version = events[calls[0] + 1]["decision"]["policy_version"]
    stored = live.admin.http.get(
        f"{live.url}/v1/policies/{version}", headers={"Authorization": f"Bearer {live.admin.admin_token}"}
    )
    assert stored.status_code == 200 and "core.cedar" in stored.json()["files"]


@pytest.mark.conformance(row=6)
def test_row6_approval_is_tiered_and_shows_full_context(live: Live) -> None:
    agent = live.task("approval", BOTH, permitted_tools=BOTH, limits={"max_calls": 10, "max_spend_cad": 50000})
    agent.invoke("invoices.lookup", {"invoice_id": "INV-1"})
    status, body = agent.invoke(
        "payments.initiate", {"invoice_id": "INV-1", "amount_cad": "12000.00"}, rationale="Matches the PO"
    )
    assert status == 202
    entry = live.approver(max_tier=3).get(body["approval_id"])
    assert {"mandate", "action", "rationale", "decision", "evidence", "projection", "tier"} <= set(entry)
    assert entry["tier"] == 3


@pytest.mark.conformance(row=7)
def test_row7_termination_is_out_of_band_and_cascades(live: Live) -> None:
    parent = live.task("parent")
    child = live.new_agent("child")
    child.start_task(parent.delegate(live.child_request(child))[1]["mandate"])
    assert live.approver().kill(parent.corr_id or "", "conformance")["descendants_killed"] == 1
    for agent in (parent, child):
        assert agent.invoke("invoices.lookup", {"invoice_id": "INV-1"})[1]["error"] == "task-not-active"


@pytest.mark.conformance(row=8)
def test_row8_evidence_is_chained_versioned_and_carries_io_digests(live: Live) -> None:
    agent = live.task("evidence")
    prompt, reply = sha256_digest(b"prompt"), sha256_digest(b"reply")
    assert agent.record_model_call("mandatary-scripted", "none", prompt, reply)[0] == 201
    agent.invoke("invoices.lookup", {"invoice_id": "INV-1"})
    agent.close("done")
    events = live.assert_evidenced(agent)
    assert verify_chain(events).ok and all(e["corr_id"] == agent.corr_id for e in events)
    assert any(e["type"] == "model_call" and e["model_io"]["input_digest"] == prompt for e in events)
    assert any(e["type"] == "tool_result" and e["result"]["digest"] for e in events)


@pytest.mark.conformance(row=8)
def test_row8_the_evidence_store_refuses_updates_and_deletes(live: Live) -> None:
    try:
        result = subprocess.run(
            [
                "docker",
                "compose",
                "exec",
                "-T",
                "postgres",
                "psql",
                "-U",
                "mandatary",
                "-d",
                "mandatary",
                "-c",
                "UPDATE evidence_events SET seq = seq",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pytest.skip("the evidence database is not reachable from here")
    assert result.returncode != 0 and "append-only" in result.stderr


@pytest.mark.conformance(row=9)
def test_row9_risk_indicators_raise_the_tier(live: Live) -> None:
    agent = live.task("risk", BOTH, permitted_tools=BOTH, limits={"max_calls": 20, "max_spend_cad": 1000})
    for n in range(3):
        agent.invoke("payments.initiate", {"invoice_id": f"INV-{n}", "amount_cad": "10.00"})
    agent.invoke("invoices.lookup", {"invoice_id": "INV-1"})
    status, body = agent.invoke("payments.initiate", {"invoice_id": "INV-1", "amount_cad": "10.00"})
    assert status == 202
    assert body["decision"]["risk_signals"] == {"anomaly": True, "indicators": ["deny-burst"], "circuit_open": False}


@pytest.mark.conformance(row=10)
def test_row10_the_tool_receives_an_audience_scoped_token_not_the_task_token(live: Live) -> None:
    agent = live.task("exchange")
    assert agent.invoke("invoices.lookup", {"invoice_id": "INV-1"})[0] == 200
    received = httpx.get(f"{TOOLS_URL}/received/invoices.lookup", timeout=10.0).json()
    task = _unverified(agent.task_token or "")
    assert received["aud"] == "https://tools.mandatary.dev/invoices"
    assert received["scope"] == "lookup"
    assert received["lifetime_seconds"] <= 60
    assert received["jti"] != task["jti"] and received["corr_id"] == agent.corr_id
    assert received["act"] == {"sub": live.url}


@pytest.mark.conformance(row=11)
def test_row11_task_state_is_isolated_per_task(live: Live) -> None:
    first = live.task("tenant-a", BOTH, permitted_tools=BOTH, limits={"max_calls": 10, "max_spend_cad": 50000})
    first.invoke("invoices.lookup", {"invoice_id": "INV-1"})
    approval_id = first.invoke("payments.initiate", {"invoice_id": "INV-1", "amount_cad": "12000.00"})[1]["approval_id"]
    second: AgentClient = live.task("tenant-b")
    assert second.approval_status(approval_id)[0] == 404
    own = {"Authorization": f"DPoP {second.task_token}"}
    assert second.http.get(f"{live.url}/v1/evidence/{first.corr_id}", headers=own).status_code == 401
