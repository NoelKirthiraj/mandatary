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
"""Integration tests against `docker compose up` (Postgres, gateway, demo tools).

Run with: MANDATARY_URL=http://localhost:8080 uv run pytest -m integration
"""

from __future__ import annotations

import os
import subprocess
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from typing import Any

import pytest

from mandatary import mandate as mandate_mod
from mandatary.attestation import sign_attestation
from mandatary.canonical import isoformat, utc_now
from mandatary.cli import main as cli_main
from mandatary.client import AdminClient, AgentClient, ApproverClient, GatewayError
from mandatary.evidence import verify_chain
from mandatary.keys import generate_key, public_jwk
from mandatary.registry import config_digest

pytestmark = pytest.mark.integration

URL = os.environ.get("MANDATARY_URL", "")
TOOLS: dict[str, tuple[str, str, dict[str, Any]]] = {
    "invoices.lookup": (
        "https://tools.mandatary.dev/invoices",
        "lookup",
        {"impact_tier": 1, "state_changing": False, "spend_arg": None},
    ),
    "payments.initiate": (
        "https://tools.mandatary.dev/payments",
        "initiate",
        {"impact_tier": 2, "state_changing": True, "spend_arg": "amount_cad"},
    ),
}


def compose(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["docker", "compose", *args], capture_output=True, text=True, check=False)


ATTESTER = generate_key()


@pytest.fixture(scope="module")
def admin() -> AdminClient:
    if not URL:
        pytest.skip("MANDATARY_URL not set")
    token = (
        os.environ.get("MANDATARY_ADMIN_TOKEN")
        or compose("exec", "-T", "gateway", "cat", "/var/lib/mandatary/admin-token").stdout.strip()
    )
    client = AdminClient(URL, token)
    client.register_attester(f"it-pipeline-{uuid.uuid4().hex[:6]}", public_jwk(ATTESTER))
    for tool_id, (audience, action, metadata) in TOOLS.items():
        try:
            client.register_tool(tool_id, audience, action, f"http://tools:8081/invoke/{tool_id}", **metadata)
        except GatewayError as exc:
            if exc.status != 409:
                raise
    return client


def start_task(admin: AdminClient, permitted: list[str], limits: dict[str, Any] | None = None) -> AgentClient:
    agent_id = f"spiffe://dev.mandatary/agent/it-{uuid.uuid4().hex[:8]}"
    config: dict[str, Any] = {
        "system_prompt_digest": "sha256:" + "b" * 64,
        "model": {"provider": "mandatary-scripted", "id": "none"},
        "tool_manifest": sorted(TOOLS),
        "routing_policy_version": "none",
    }
    admin.enrol_agent(
        {
            "agent_id": agent_id,
            "display_name": "Integration test agent",
            "owner": "qa@example.ca",
            "purpose": "Integration testing",
            "risk_tier": "E23:low",
            "lifecycle_state": "draft",
            "config": config,
            "workload_identity": {"type": "dev", "id": agent_id},
            "approval_policy_ref": "approval/default",
        }
    )
    admin.approve_agent(agent_id, "model-risk@example.ca")
    key, principal_key = generate_key(), generate_key()
    sub = f"principal-{uuid.uuid4().hex[:6]}@example.ca"
    admin.register_principal(
        sub, "https://idp.example.ca", public_jwk(principal_key), entitlement={"tools": sorted(TOOLS)}
    )
    now = utc_now()
    mandate = mandate_mod.sign(
        {
            "mandate_id": str(uuid.uuid4()),
            "principal": {"sub": sub, "idp": "https://idp.example.ca", "auth_level": "mfa"},
            "agent_id": agent_id,
            "parent_mandate_id": None,
            "outcome": "Integration test",
            "permitted_tools": permitted,
            "limits": limits or {},
            "impact_tier": 1,
            "approval_policy_ref": "approval/default",
            "not_before": isoformat(now - timedelta(seconds=30)),
            "expires": isoformat(now + timedelta(minutes=10)),
        },
        principal_key,
    )
    agent = AgentClient(
        URL,
        key,
        admin.dev_svid(agent_id, public_jwk(key)),
        config_digest(config),
        agent_id=agent_id,
        config_attestation=sign_attestation(agent_id, config_digest(config), ATTESTER),
    )
    agent.start_task(mandate)
    return agent


def test_walking_skeleton_end_to_end(admin: AdminClient, capsys: pytest.CaptureFixture[str]) -> None:
    agent = start_task(admin, ["invoices.lookup"])
    status, body = agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})
    assert status == 200, body
    assert body["result"]["data"]["invoice_id"] == "INV-1001"
    status, body = agent.invoke("payments.initiate", {"invoice_id": "INV-1001"})
    assert status == 403
    assert "CORE-DENY-TOOL-NOT-IN-MANDATE" in body["decision"]["rules_fired"]

    assert agent.corr_id is not None
    events = admin.evidence(agent.corr_id)
    assert verify_chain(events).ok
    assert cli_main(["verify", agent.corr_id, "--gateway", URL, "--admin-token", admin.admin_token]) == 0
    assert "OK chain verifies: 8 events" in capsys.readouterr().out


def test_evidence_table_refuses_update_and_delete(admin: AdminClient) -> None:
    agent = start_task(admin, ["invoices.lookup"])
    for statement in (
        f"UPDATE evidence_events SET seq = seq WHERE corr_id = '{agent.corr_id}'",
        f"DELETE FROM evidence_events WHERE corr_id = '{agent.corr_id}'",
    ):
        result = compose("exec", "-T", "postgres", "psql", "-U", "mandatary", "-d", "mandatary", "-c", statement)
        assert result.returncode != 0
        assert "append-only" in result.stderr
    assert agent.corr_id is not None
    assert verify_chain(admin.evidence(agent.corr_id)).ok


def test_concurrent_payments_never_exceed_the_spend_limit(admin: AdminClient) -> None:
    agent = start_task(admin, sorted(TOOLS), limits={"max_spend_cad": 1000})
    assert agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})[0] == 200

    def pay(_: int) -> int:
        return agent.invoke("payments.initiate", {"invoice_id": "INV-1001", "amount_cad": "200.00"})[0]

    with ThreadPoolExecutor(max_workers=10) as pool:
        statuses = list(pool.map(pay, range(10)))

    assert sorted(statuses) == [200] * 5 + [403] * 5
    assert agent.corr_id is not None
    events = admin.evidence(agent.corr_id)
    assert verify_chain(events).ok
    allowed = [e for e in events if e["type"] == "decision" and e["decision"]["result"] == "allow"]
    assert len(allowed) == 1 + 5


def test_escalated_payment_waits_for_a_signed_approval(admin: AdminClient) -> None:
    approver_key = generate_key()
    approver_sub = f"approver-{uuid.uuid4().hex[:6]}@example.ca"
    admin.register_approver(approver_sub, "Integration Approver", 3, public_jwk(approver_key))
    approver = ApproverClient(URL, approver_sub, approver_key)
    agent = start_task(admin, sorted(TOOLS), limits={"max_spend_cad": 30000})
    assert agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})[0] == 200
    status, body = agent.invoke("payments.initiate", {"invoice_id": "INV-1001", "amount_cad": "12000.00"})
    assert status == 202
    assert agent.approval_status(body["approval_id"])[1]["status"] == "pending"

    assert approver.decide(body["approval_id"], "approved")["status"] == "approved"

    status, result = agent.wait(body["approval_id"], timeout=10, interval=0.1)
    assert (status, result["status"], result["tool_status"]) == (200, "approved", "ok")
    assert agent.corr_id is not None
    chain = admin.evidence(agent.corr_id)
    assert verify_chain(chain).ok
    assert [e["type"] for e in chain][-4:] == ["escalation", "approval", "token_exchanged", "tool_result"]


def test_kill_stops_a_running_task(admin: AdminClient) -> None:
    agent = start_task(admin, sorted(TOOLS))
    assert agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})[0] == 200
    assert agent.corr_id is not None
    admin.kill(agent.corr_id, "integration test")
    status, body = agent.invoke("invoices.lookup", {"invoice_id": "INV-1002"})
    assert (status, body["error"]) == (401, "task-not-active")


def test_kill_racing_an_approval_never_deadlocks(admin: AdminClient) -> None:
    """Decide, kill and invoke all lock the task row before any approval row (lock order)."""
    approver_key = generate_key()
    approver_sub = f"approver-{uuid.uuid4().hex[:6]}@example.ca"
    admin.register_approver(approver_sub, "Race Approver", 3, public_jwk(approver_key))
    approver = ApproverClient(URL, approver_sub, approver_key)

    for _ in range(8):
        agent = start_task(admin, sorted(TOOLS), limits={"max_spend_cad": 30000})
        assert agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})[0] == 200
        approval_id = agent.invoke("payments.initiate", {"invoice_id": "INV-1001", "amount_cad": "12000.00"})[1][
            "approval_id"
        ]
        assert agent.corr_id is not None
        corr_id = agent.corr_id

        def approve(approval_id: str = approval_id) -> int:
            try:
                approver.decide(approval_id, "approved")
                return 200
            except GatewayError as exc:
                return exc.status

        def kill(corr_id: str = corr_id) -> int:
            try:
                admin.kill(corr_id, "race")
                return 200
            except GatewayError as exc:
                return exc.status

        with ThreadPoolExecutor(max_workers=2) as pool:
            pending_decision, pending_kill = pool.submit(approve), pool.submit(kill)
            decided, killed = pending_decision.result(timeout=30), pending_kill.result(timeout=30)

        assert killed == 200
        assert decided in (200, 409)  # approved before the kill, or refused because the kill won
        final = agent.approval_status(approval_id)[1]["status"]
        assert final == ("approved" if decided == 200 else "killed")
        assert verify_chain(admin.evidence(corr_id)).ok


def test_a_closed_task_exports_and_verifies_with_its_seal(
    admin: AdminClient, capsys: pytest.CaptureFixture[str]
) -> None:
    agent = start_task(admin, sorted(TOOLS))
    assert agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})[0] == 200
    assert agent.close("done")[0] == 200
    assert agent.corr_id is not None
    assert cli_main(["verify", agent.corr_id, "--gateway", URL, "--admin-token", admin.admin_token]) == 0
    assert "seal verified" in capsys.readouterr().out
