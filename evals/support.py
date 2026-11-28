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
"""Shared support for the evaluations, which run against a live gateway (whitepaper 9).

``Live`` plays every party a scenario needs (operator, principal, attester, approver) through
the gateway's public API, so the scenarios exercise exactly what a deployment exposes.
"""

from __future__ import annotations

import os
import subprocess
import uuid
from datetime import timedelta
from typing import Any

from mandatary import mandate as mandate_mod
from mandatary.attestation import sign_attestation
from mandatary.audit import TrustedKeys, verify_signatures
from mandatary.canonical import isoformat, sha256_digest, utc_now
from mandatary.client import AdminClient, AgentClient, ApproverClient, GatewayError
from mandatary.evidence import verify_chain
from mandatary.keys import generate_key, public_jwk
from mandatary.registry import config_digest
from mandatary.sealing import verify_seal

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
    # A code execution tool (ASI05): the highest tier; it never runs without a human.
    "code.execute": (
        "https://tools.mandatary.dev/code",
        "execute",
        {"impact_tier": 4, "state_changing": True, "spend_arg": None},
    ),
}
BOTH = ["invoices.lookup", "payments.initiate"]
MODEL = {"provider": "mandatary-scripted", "id": "none"}


def gateway_url() -> str:
    return os.environ.get("MANDATARY_URL", "")


def admin_token() -> str:
    token = os.environ.get("MANDATARY_ADMIN_TOKEN")
    if token:
        return token
    return subprocess.run(
        ["docker", "compose", "exec", "-T", "gateway", "cat", "/var/lib/mandatary/admin-token"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


class Live:
    """A live gateway and the parties a scenario needs."""

    def __init__(self, url: str, token: str) -> None:
        self.url = url.rstrip("/")
        self.admin = AdminClient(self.url, token)
        self.principal_key, self.attester_key = generate_key(), generate_key()
        self.principal_sub = f"controller-{uuid.uuid4().hex[:6]}@example.ca"
        # One expiry for every child mandate requested, so no grandchild outlives its parent by the
        # milliseconds between requests. Parents' mandates expire 30 minutes after they are signed.
        self.child_expires = isoformat(utc_now() + timedelta(minutes=20))
        self.admin.register_principal(
            self.principal_sub,
            "https://idp.example.ca",
            public_jwk(self.principal_key),
            entitlement={"tools": sorted(TOOLS)},
        )
        self.admin.register_attester(f"eval-pipeline-{uuid.uuid4().hex[:6]}", public_jwk(self.attester_key))
        for tool_id, (audience, action, attributes) in TOOLS.items():
            try:
                self.admin.register_tool(tool_id, audience, action, f"http://tools:8081/invoke/{tool_id}", **attributes)
            except GatewayError as exc:
                if exc.status != 409:
                    raise

    def config(self, manifest: list[str] | None = None, model: dict[str, str] | None = None) -> dict[str, Any]:
        return {
            "system_prompt_digest": sha256_digest(b"You are an accounts payable assistant."),
            "model": model or MODEL,
            "tool_manifest": sorted(manifest or BOTH),
            "routing_policy_version": "none",
        }

    def new_agent(
        self, name: str = "agent", manifest: list[str] | None = None, risk_tier: str = "E23:medium"
    ) -> AgentClient:
        agent_id = f"spiffe://dev.mandatary/agent/eval-{name}-{uuid.uuid4().hex[:8]}"
        config = self.config(manifest)
        self.admin.enrol_agent(
            {
                "agent_id": agent_id,
                "display_name": f"Evaluation agent ({name})",
                "owner": "evaluation@example.ca",
                "purpose": "Threat scenario and conformance evaluation",
                "risk_tier": risk_tier,
                "lifecycle_state": "draft",
                "config": config,
                "workload_identity": {"type": "dev", "id": agent_id},
                "approval_policy_ref": "approval/default",
            }
        )
        self.admin.approve_agent(agent_id, "model-risk@example.ca")
        key = generate_key()
        return AgentClient(
            self.url,
            key,
            self.admin.dev_svid(agent_id, public_jwk(key)),
            config_digest(config),
            agent_id=agent_id,
            config_attestation=sign_attestation(agent_id, config_digest(config), self.attester_key),
        )

    def mandate(self, agent_id: str, **overrides: Any) -> dict[str, Any]:
        now = utc_now()
        body: dict[str, Any] = {
            "mandate_id": str(uuid.uuid4()),
            "principal": {
                "sub": self.principal_sub,
                "idp": "https://idp.example.ca",
                "auth_level": "phishing-resistant",
            },
            "agent_id": agent_id,
            "parent_mandate_id": None,
            "outcome": "Reconcile vendor invoices",
            "permitted_tools": ["invoices.lookup"],
            "limits": {"max_calls": 20},
            "impact_tier": 1,
            "approval_policy_ref": "approval/default",
            "not_before": isoformat(now - timedelta(seconds=30)),
            "expires": isoformat(now + timedelta(minutes=30)),
        }
        body.update(overrides)
        return mandate_mod.sign(body, self.principal_key)

    def task(self, name: str = "agent", manifest: list[str] | None = None, **mandate: Any) -> AgentClient:
        agent = self.new_agent(name, manifest or mandate.get("permitted_tools"))
        assert agent.agent_id is not None
        agent.start_task(self.mandate(agent.agent_id, **mandate))
        return agent

    def approver(self, max_tier: int = 4) -> ApproverClient:
        key, sub = generate_key(), f"approver-{uuid.uuid4().hex[:6]}@example.ca"
        self.admin.register_approver(sub, "Evaluation approver", max_tier, public_jwk(key))
        return ApproverClient(self.url, sub, key)

    def child_request(self, child: AgentClient, **overrides: Any) -> dict[str, Any]:
        body: dict[str, Any] = {
            "agent_id": child.agent_id,
            "outcome": "Part of the parent's task",
            "permitted_tools": ["invoices.lookup"],
            "limits": {"max_calls": 2},
            "expires": self.child_expires,
        }
        body.update(overrides)
        return body

    # Evidence

    def events(self, target: AgentClient | str) -> list[dict[str, Any]]:
        corr_id = target if isinstance(target, str) else target.corr_id
        assert corr_id is not None
        return self.admin.evidence(corr_id)

    def refused_start(self, agent: AgentClient, mandate: dict[str, Any]) -> dict[str, Any]:
        """Present a mandate expecting refusal; return the error body (it names the evidence corr_id)."""
        try:
            agent.start_task(mandate)
        except GatewayError as exc:
            assert exc.status in (401, 403), exc.body
            return dict(exc.body)
        raise AssertionError("the gateway issued a task token it should have refused")

    def trusted_keys(self) -> TrustedKeys:
        auth = {"Authorization": f"Bearer {self.admin.admin_token}"}
        http = self.admin.http
        return TrustedKeys.from_documents(
            http.get(f"{self.url}/v1/approvers", headers=auth).json()["approvers"],
            http.get(f"{self.url}/.well-known/mandatary-evidence-keys.json").json(),
            http.get(f"{self.url}/v1/principals", headers=auth).json()["principals"],
        )

    def assert_evidenced(self, target: AgentClient | str, *rules: str) -> list[dict[str, Any]]:
        """The scenario's evidence: the chain verifies, signatures check out, the seal (if any)
        holds, and a deny or escalate decision names each expected rule."""
        events = self.events(target)
        corr_id = events[0]["corr_id"]
        assert verify_chain(events).ok, verify_chain(events).problems
        keys = self.trusted_keys()
        assert verify_signatures(events, keys) == []
        export = self.admin.http.get(
            f"{self.url}/v1/evidence/{corr_id}/export",
            headers={"Authorization": f"Bearer {self.admin.admin_token}"},
        ).json()
        if export["seal"]:
            assert verify_seal(events, export["seal"], keys.gateway) == []
        fired = {
            r
            for e in events
            if e["type"] == "decision" and e["decision"]["result"] != "allow"
            for r in e["decision"]["rules_fired"]
        }
        for rule in rules:
            assert rule in fired, f"{rule} not among the rules fired: {sorted(fired)}"
        return events
