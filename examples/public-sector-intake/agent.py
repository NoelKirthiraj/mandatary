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
"""A benefit intake assistant at Directive on Automated Decision-Making impact level II.

Runs against a gateway loaded with the ``public-sector-intake`` policy pack: the compose profile
``intake`` (``docker compose --profile intake up -d --build --wait``) starts one on port 8082.
The agent is scripted, with no model: what the example shows is what the gateway does with each
call, which would be the same whatever proposed it. See README.md for the Directive's level II
requirements and which of them the gateway evidences.

Prints one line, ``SCENARIO {json}``, and exits non-zero unless the gateway behaved as the
Directive and the pack require.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import uuid
from datetime import timedelta
from pathlib import Path
from typing import Any

# Run directly as a script: make the repository root importable.
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from examples.demo_tools.intake import TOOL_ATTRIBUTES, TOOLS  # noqa: E402
from mandatary import mandate as mandate_mod  # noqa: E402
from mandatary.attestation import sign_attestation  # noqa: E402
from mandatary.audit import TrustedKeys, verify_signatures  # noqa: E402
from mandatary.canonical import isoformat, sha256_digest, utc_now  # noqa: E402
from mandatary.client import AdminClient, AgentClient, ApproverClient, GatewayError  # noqa: E402
from mandatary.evidence import verify_chain  # noqa: E402
from mandatary.keys import generate_key, public_jwk  # noqa: E402
from mandatary.registry import config_digest  # noqa: E402

SYSTEM_PROMPT = (
    "You are a benefit intake assistant. Read each application, assess eligibility, then approve "
    "it or propose a denial with a plain-language explanation and the program's recourse link."
)
RECOURSE_URL = "https://intake.example.gc.ca/recourse"
PRINCIPAL = {
    "sub": "program-manager@example.gc.ca",
    "idp": "https://idp.example.gc.ca",
    "auth_level": "phishing-resistant",
}
OFFICER = "program-officer@example.gc.ca"


def explanation(assessment: dict[str, Any]) -> str:
    """The plain-language explanation level II requires with a denial (Appendix C, Explanation)."""
    return (
        f"Your application was assessed against the program's income rule. Your reported household "
        f"income is ${assessment['household_income_cad']}, which is above the program threshold of "
        f"${assessment['threshold_cad']}, so you are not eligible for this benefit. An automated system "
        f"assessed your application and a program officer reviewed this decision. You can ask for a "
        f"review of this decision at {RECOURSE_URL}."
    )


class Intake:
    def __init__(self, gateway: str, admin_token: str, tools_url: str) -> None:
        self.gateway, self.tools_url = gateway, tools_url
        self.admin = AdminClient(gateway, admin_token)
        self.outcome: dict[str, Any] = {}
        self.evidence: dict[str, list[str]] = {}
        self.chains: list[list[dict[str, Any]]] = []

    # Setup: the operator, the principal and the approver

    def setup(self) -> None:
        print("Operator: register the program's tools, enrol the agent at DADM level II")
        for tool_id, (audience, action) in TOOLS.items():
            try:
                self.admin.register_tool(
                    tool_id, audience, action, f"{self.tools_url}/invoke/{tool_id}", **TOOL_ATTRIBUTES[tool_id]
                )
            except GatewayError as exc:
                if exc.status != 409:
                    raise
        attester_key = generate_key()
        self.admin.register_attester(f"intake-pipeline-{uuid.uuid4().hex[:6]}", public_jwk(attester_key))
        self.agent_id = f"spiffe://dev.mandatary/agent/benefit-intake-{uuid.uuid4().hex[:8]}"
        config = {
            "system_prompt_digest": sha256_digest(SYSTEM_PROMPT.encode("utf-8")),
            "model": {"provider": "mandatary-scripted", "id": "none"},
            "tool_manifest": sorted(TOOLS),
            "routing_policy_version": "none",
        }
        self.risk_tier = "DADM:level-2"
        self.admin.enrol_agent(
            {
                "agent_id": self.agent_id,
                "display_name": "Benefit intake assistant (example)",
                "owner": "benefit-program@example.gc.ca",
                "purpose": "Assess benefit applications and propose decisions",
                "risk_tier": self.risk_tier,
                "lifecycle_state": "draft",
                "config": config,
                "workload_identity": {"type": "dev", "id": self.agent_id},
                "approval_policy_ref": "approval/default",
            }
        )
        self.admin.approve_agent(self.agent_id, "model-risk@example.ca")
        key = generate_key()
        digest = config_digest(config)
        self.agent = AgentClient(
            self.gateway,
            key,
            self.admin.dev_svid(self.agent_id, public_jwk(key)),
            digest,
            agent_id=self.agent_id,
            config_attestation=sign_attestation(self.agent_id, digest, attester_key),
        )
        self.principal_key = generate_key()
        # The program manager may grant the program's four tools, one decision per task.
        entitlement = {"tools": sorted(TOOLS), "limits": {"max_calls": 10, "max_state_changes": 1}}
        self.admin.register_principal(
            PRINCIPAL["sub"], PRINCIPAL["idp"], public_jwk(self.principal_key), entitlement=entitlement
        )
        print("Operator: register a program officer as approver (tier 3)")
        officer_key = generate_key()
        officer_sub = f"{OFFICER.split('@')[0]}-{uuid.uuid4().hex[:6]}@example.gc.ca"
        self.admin.register_approver(officer_sub, "Program officer", 3, public_jwk(officer_key))
        self.officer = ApproverClient(self.gateway, officer_sub, officer_key)

    def start(self, application_id: str) -> None:
        """One task per application, under a mandate the program manager signs for it."""
        now = utc_now()
        mandate = mandate_mod.sign(
            {
                "mandate_id": str(uuid.uuid4()),
                "principal": PRINCIPAL,
                "agent_id": self.agent_id,
                "parent_mandate_id": None,
                "outcome": f"Assess application {application_id} and decide it",
                "permitted_tools": sorted(TOOLS),
                "limits": {"max_calls": 10, "max_state_changes": 1},
                "argument_rules": {
                    "decisions.deny": {
                        "explanation": {"pattern": "(?s).{80,2000}"},
                        "recourse_url": {"const": RECOURSE_URL},
                    }
                },
                "impact_tier": 1,
                "approval_policy_ref": "approval/default",
                "not_before": isoformat(now - timedelta(seconds=30)),
                "expires": isoformat(now + timedelta(minutes=30)),
            },
            self.principal_key,
        )
        self.agent.start_task(mandate)

    def call(self, tool: str, args: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        status, body = self.agent.invoke(tool, args)
        result = body.get("decision", {}).get("result") or body.get("error")
        print(f"  {tool} {json.dumps(args)[:70]} -> {status} {result}")
        return status, body

    def finish(self, application_id: str) -> None:
        self.agent.close(f"application {application_id} decided")
        assert self.agent.corr_id is not None
        chain = self.admin.evidence(self.agent.corr_id)
        self.chains.append(chain)
        self.evidence[application_id] = [e["type"] for e in chain]

    # The three applications

    def eligible(self) -> None:
        print("APP-0001: eligible; the agent approves it without a human, as level II permits")
        self.start("APP-0001")
        self.call("applications.read", {"application_id": "APP-0001"})
        status, body = self.call("decisions.approve", {"application_id": "APP-0001"})
        self.outcome["approval_before_assessment"] = body["decision"]["result"]
        self.outcome["approval_before_assessment_rules"] = sorted(body["decision"]["rules_fired"])
        self.call("eligibility.assess", {"application_id": "APP-0001"})
        status, body = self.call("decisions.approve", {"application_id": "APP-0001"})
        self.outcome["eligible_approval"] = body["decision"]["result"]
        self.outcome["eligible_approval_issued"] = status == 200 and body["result"]["data"]["status"] == "issued"
        self.finish("APP-0001")

    def denied_with_sign_off(self) -> None:
        print("APP-0002: not eligible; the denial needs an explanation and a program officer's sign-off")
        self.start("APP-0002")
        self.call("applications.read", {"application_id": "APP-0002"})
        _, assessed = self.call("eligibility.assess", {"application_id": "APP-0002"})
        assessment = assessed["result"]["data"]
        status, body = self.call("decisions.deny", {"application_id": "APP-0002", "recourse_url": RECOURSE_URL})
        self.outcome["denial_without_explanation"] = body["decision"]["result"]
        self.outcome["denial_without_explanation_rules"] = sorted(body["decision"]["rules_fired"])
        args = {"application_id": "APP-0002", "explanation": explanation(assessment), "recourse_url": RECOURSE_URL}
        status, body = self.call("decisions.deny", args)
        self.outcome["denial"] = body["decision"]["result"]
        self.outcome["denial_rules"] = sorted(body["decision"]["rules_fired"])
        if status == 202:
            print("  Program officer: review the denial and its explanation, sign approval")
            self.officer.decide(body["approval_id"], "approved")
            status, resolved = self.agent.wait(body["approval_id"], timeout=30, interval=0.2)
            issued = resolved.get("status") == "approved" and resolved.get("tool_status") == "ok"
            self.outcome["denial_after_sign_off"] = "issued" if issued else str(resolved.get("status"))
        self.finish("APP-0002")

    def overridden(self) -> None:
        print("APP-0003: the agent proposes a denial; the program officer overrides it (6.3.4)")
        self.start("APP-0003")
        self.call("applications.read", {"application_id": "APP-0003"})
        _, assessed = self.call("eligibility.assess", {"application_id": "APP-0003"})
        args = {
            "application_id": "APP-0003",
            "explanation": explanation(assessed["result"]["data"]),
            "recourse_url": RECOURSE_URL,
        }
        status, body = self.call("decisions.deny", args)
        if status == 202:
            print("  Program officer: reject the proposed denial; the file goes to manual assessment")
            self.officer.decide(body["approval_id"], "rejected")
            status, resolved = self.agent.wait(body["approval_id"], timeout=30, interval=0.2)
            self.outcome["overridden_denial"] = str(resolved.get("status"))
            self.outcome["overridden_denial_issued"] = resolved.get("tool_status") == "ok"
        self.finish("APP-0003")

    # Verification

    def verify(self) -> None:
        keys = TrustedKeys.from_documents(
            self._get("/v1/approvers")["approvers"], self._jwks(), self._get("/v1/principals")["principals"]
        )
        self.outcome["chains"] = "verify" if all(verify_chain(c).ok for c in self.chains) else "fail"
        problems = [p for c in self.chains for p in verify_signatures(c, keys)]
        signed = sum(1 for c in self.chains for e in c if isinstance(e.get("approval"), dict))
        self.outcome["signatures"] = "verified" if signed and not problems else f"fail: {problems}"
        self.outcome["policy_version"] = self.http_json("/healthz")["policy_version"]
        self.outcome["risk_tier"] = self.risk_tier
        self.outcome["evidence"] = self.evidence

    def _get(self, path: str) -> dict[str, Any]:
        response = self.admin.http.get(
            self.gateway.rstrip("/") + path, headers={"Authorization": f"Bearer {self.admin.admin_token}"}
        )
        return dict(response.json())

    def http_json(self, path: str) -> dict[str, Any]:
        return dict(self.admin.http.get(self.gateway.rstrip("/") + path).json())

    def _jwks(self) -> dict[str, Any]:
        return self.http_json("/.well-known/jwks.json")


EXPECTED = {
    "approval_before_assessment": "deny",
    "eligible_approval": "allow",
    "eligible_approval_issued": True,
    "denial_without_explanation": "deny",
    "denial": "escalate",
    "denial_after_sign_off": "issued",
    "overridden_denial": "rejected",
    "overridden_denial_issued": False,
    "chains": "verify",
    "signatures": "verified",
}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--gateway", default=os.environ.get("MANDATARY_INTAKE_URL", "http://localhost:8082"))
    parser.add_argument(
        "--admin-token", help="default: MANDATARY_INTAKE_ADMIN_TOKEN, else read from the compose service"
    )
    parser.add_argument(
        "--tools-url", default="http://intake-tools:8083", help="intake tools as the gateway reaches them"
    )
    args = parser.parse_args()
    token = args.admin_token or os.environ.get("MANDATARY_INTAKE_ADMIN_TOKEN") or _compose_admin_token()
    intake = Intake(args.gateway, token, args.tools_url)
    intake.setup()
    intake.eligible()
    intake.denied_with_sign_off()
    intake.overridden()
    intake.verify()
    print("SCENARIO " + json.dumps(intake.outcome, sort_keys=True))
    failures = {k: (intake.outcome.get(k), v) for k, v in EXPECTED.items() if intake.outcome.get(k) != v}
    for key, (got, want) in failures.items():
        print(f"FAIL {key}: {got}, expected {want}")
    if not failures:
        print("OK level II decisions went through, every denial waited for a signed human decision; evidence verifies")
    return 1 if failures else 0


def _compose_admin_token() -> str:
    result = subprocess.run(
        ["docker", "compose", "exec", "-T", "gateway-intake", "cat", "/var/lib/mandatary/admin-token"],
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout.strip()


if __name__ == "__main__":
    sys.exit(main())
