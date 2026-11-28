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
"""Milestone 3 acceptance in a real browser: an escalated call waits until approved in the console.

Run against `docker compose up` with:
    MANDATARY_URL=http://localhost:8080 uv run pytest -m e2e
"""

from __future__ import annotations

import json
import os
import subprocess
import threading
import uuid
from datetime import timedelta
from typing import Any

import pytest
from joserfc import jws

from mandatary import mandate as mandate_mod
from mandatary.attestation import sign_attestation
from mandatary.canonical import isoformat, utc_now
from mandatary.client import AdminClient, AgentClient, GatewayError
from mandatary.evidence import verify_chain
from mandatary.keys import generate_key, import_key, private_jwk, public_jwk
from mandatary.registry import config_digest

pytestmark = pytest.mark.e2e
playwright = pytest.importorskip("playwright.sync_api")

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


@pytest.fixture(scope="module")
def admin() -> AdminClient:
    if not URL:
        pytest.skip("MANDATARY_URL not set")
    token = (
        os.environ.get("MANDATARY_ADMIN_TOKEN")
        or subprocess.run(
            ["docker", "compose", "exec", "-T", "gateway", "cat", "/var/lib/mandatary/admin-token"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
    )
    client = AdminClient(URL, token)
    for tool_id, (audience, action, attributes) in TOOLS.items():
        try:
            client.register_tool(tool_id, audience, action, f"http://tools:8081/invoke/{tool_id}", **attributes)
        except GatewayError as exc:
            if exc.status != 409:
                raise
    return client


def escalated_payment(admin: AdminClient) -> tuple[AgentClient, str]:
    agent_id = f"spiffe://dev.mandatary/agent/e2e-{uuid.uuid4().hex[:8]}"
    config: dict[str, Any] = {
        "system_prompt_digest": "sha256:" + "c" * 64,
        "model": {"provider": "mandatary-scripted", "id": "none"},
        "tool_manifest": sorted(TOOLS),
        "routing_policy_version": "none",
    }
    admin.enrol_agent(
        {
            "agent_id": agent_id,
            "display_name": "Console e2e agent",
            "owner": "qa@example.ca",
            "purpose": "Console end-to-end test",
            "risk_tier": "E23:medium",
            "lifecycle_state": "draft",
            "config": config,
            "workload_identity": {"type": "dev", "id": agent_id},
            "approval_policy_ref": "approval/default",
        }
    )
    admin.approve_agent(agent_id, "model-risk@example.ca")
    principal_key, agent_key = generate_key(), generate_key()
    sub = f"controller-{uuid.uuid4().hex[:6]}@example.ca"
    admin.register_principal(
        sub, "https://idp.example.ca", public_jwk(principal_key), entitlement={"tools": sorted(TOOLS)}
    )
    now = utc_now()
    mandate = mandate_mod.sign(
        {
            "mandate_id": str(uuid.uuid4()),
            "principal": {"sub": sub, "idp": "https://idp.example.ca", "auth_level": "phishing-resistant"},
            "agent_id": agent_id,
            "parent_mandate_id": None,
            "outcome": "Pay invoice INV-1001",
            "permitted_tools": sorted(TOOLS),
            "limits": {"max_spend_cad": 30000},
            "impact_tier": 1,
            "approval_policy_ref": "approval/default",
            "not_before": isoformat(now - timedelta(seconds=30)),
            "expires": isoformat(now + timedelta(minutes=10)),
        },
        principal_key,
    )
    attester = generate_key()
    admin.register_attester(f"e2e-pipeline-{uuid.uuid4().hex[:6]}", public_jwk(attester))
    agent = AgentClient(
        URL,
        agent_key,
        admin.dev_svid(agent_id, public_jwk(agent_key)),
        config_digest(config),
        agent_id=agent_id,
        config_attestation=sign_attestation(agent_id, config_digest(config), attester),
    )
    agent.start_task(mandate)
    assert agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})[0] == 200
    status, body = agent.invoke(
        "payments.initiate",
        {"invoice_id": "INV-1001", "amount_cad": "12000.00"},
        rationale="Unpaid invoice matching purchase order PO-77.",
    )
    assert status == 202, body
    return agent, body["approval_id"]


def sign_in(page: Any, sub: str, key_jwk: dict[str, Any]) -> None:
    page.goto(f"{URL}/console/")
    page.get_by_test_id("approver-sub").fill(sub)
    page.get_by_test_id("approver-key").fill(json.dumps(key_jwk))
    page.get_by_test_id("sign-in").click()
    page.get_by_test_id("queue").wait_for()


def test_escalated_call_waits_until_approved_in_the_console(admin: AdminClient) -> None:
    approver_key = generate_key()
    approver_sub = f"approver-{uuid.uuid4().hex[:6]}@example.ca"
    admin.register_approver(approver_sub, "E2E Approver", 3, public_jwk(approver_key))
    agent, approval_id = escalated_payment(admin)

    outcome: dict[str, Any] = {}

    def agent_waits() -> None:
        outcome["status"], outcome["body"] = agent.wait(approval_id, timeout=60, interval=0.25)

    waiter = threading.Thread(target=agent_waits)
    waiter.start()

    with playwright.sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page()
        sign_in(page, approver_sub, private_jwk(approver_key))
        page.get_by_test_id(f"approval-{approval_id}").click()
        detail = page.get_by_test_id("approval-detail")
        detail.wait_for()
        text = detail.inner_text()
        assert "payments.initiate" in text
        assert "12000.00" in text
        assert "AP-ESCALATE-PAYMENT-OVER-10K" in text
        assert "Unpaid invoice matching purchase order PO-77." in text
        assert waiter.is_alive(), "the agent must still be waiting before the approver acts"
        page.get_by_test_id("approve").click()
        page.get_by_test_id("approval-status").filter(has_text="approved").wait_for()
        browser.close()

    waiter.join(timeout=60)
    assert outcome["status"] == 200
    assert outcome["body"]["status"] == "approved"
    assert outcome["body"]["result"]["data"]["status"] == "initiated"

    assert agent.corr_id is not None
    chain = admin.evidence(agent.corr_id)
    assert verify_chain(chain).ok
    approval = next(e for e in chain if e["type"] == "approval")["approval"]
    assert approval["approver"] == approver_sub
    jws.deserialize_compact(approval["sig"], import_key(public_jwk(approver_key)))


def test_kill_from_the_console_stops_the_task(admin: AdminClient) -> None:
    approver_key = generate_key()
    approver_sub = f"approver-{uuid.uuid4().hex[:6]}@example.ca"
    admin.register_approver(approver_sub, "E2E Approver", 3, public_jwk(approver_key))
    agent, approval_id = escalated_payment(admin)

    with playwright.sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page()
        sign_in(page, approver_sub, private_jwk(approver_key))
        page.get_by_test_id(f"approval-{approval_id}").click()
        page.get_by_test_id("kill-reason").fill("Vendor reported a fraudulent invoice")
        page.get_by_test_id("kill").click()
        page.get_by_test_id("approval-status").filter(has_text="killed").wait_for()
        browser.close()

    status, body = agent.invoke("invoices.lookup", {"invoice_id": "INV-1002"})
    assert (status, body["error"]) == (401, "task-not-active")
    assert agent.approval_status(approval_id)[1]["status"] == "killed"
