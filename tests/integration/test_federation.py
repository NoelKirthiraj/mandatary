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
"""Milestone 5 acceptance: each identity adapter against a local issuer, over the network.

The compose stack runs ``mock-idp`` (development only): a SPIFFE trust domain with a bundle
endpoint, and Entra- and Okta-shaped OIDC providers. The gateway in compose trusts them and
fetches their discovery documents, keys and bundle over HTTP. Each test obtains a credential
from mock-idp, as a workload would from SPIRE, Entra or Okta, and must get a task token for the
approved configuration and none for a wrong one.
"""

from __future__ import annotations

import os
import subprocess
import uuid
from datetime import timedelta
from typing import Any

import httpx2 as httpx
import pytest

from mandatary import mandate as mandate_mod
from mandatary.attestation import sign_attestation
from mandatary.canonical import isoformat, utc_now
from mandatary.client import AdminClient, AgentClient, GatewayError
from mandatary.keys import generate_key, import_key, public_jwk
from mandatary.registry import config_digest

pytestmark = pytest.mark.integration

URL = os.environ.get("MANDATARY_URL", "")
IDP = os.environ.get("MANDATARY_MOCK_IDP_URL", "http://localhost:8090")
GATEWAY_APP = "api://mandatary-gateway"
CONFIG: dict[str, Any] = {
    "system_prompt_digest": "sha256:" + "d" * 64,
    "model": {"provider": "mandatary-scripted", "id": "none"},
    "tool_manifest": ["invoices.lookup", "payments.initiate"],
    "routing_policy_version": "none",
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
    return AdminClient(URL, token)


@pytest.fixture(scope="module")
def parties(admin: AdminClient) -> dict[str, Any]:
    principal, attester = generate_key(), generate_key()
    sub = f"controller-{uuid.uuid4().hex[:6]}@example.ca"
    admin.register_principal(
        sub, "https://idp.example.ca", public_jwk(principal), entitlement={"tools": ["invoices.lookup"]}
    )
    admin.register_attester(f"pipeline-{uuid.uuid4().hex[:6]}", public_jwk(attester))
    return {"principal": principal, "sub": sub, "attester": attester}


def issue(path: str, body: dict[str, Any]) -> dict[str, Any]:
    response = httpx.post(f"{IDP}{path}", json=body, timeout=10.0)
    response.raise_for_status()
    return dict(response.json())


def obtain_token(
    admin: AdminClient,
    parties: dict[str, Any],
    identity: dict[str, str],
    credential: str,
    key: Any,
    config: dict[str, Any],
) -> AgentClient:
    agent_id = f"spiffe://dev.mandatary/agent/fed-{uuid.uuid4().hex[:8]}"
    if identity["type"] == "spiffe":
        agent_id = identity["id"]
    admin.enrol_agent(
        {
            "agent_id": agent_id,
            "display_name": "Federated identity test agent",
            "owner": "qa@example.ca",
            "purpose": "Identity federation integration test",
            "risk_tier": "E23:low",
            "lifecycle_state": "draft",
            "config": CONFIG,
            "workload_identity": identity,
            "approval_policy_ref": "approval/default",
        }
    )
    admin.approve_agent(agent_id, "model-risk@example.ca")
    agent = AgentClient(
        URL,
        key,
        credential,
        config_digest(config),
        agent_id=agent_id,
        config_attestation=sign_attestation(agent_id, config_digest(config), parties["attester"]),
    )
    now = utc_now()
    agent.start_task(
        mandate_mod.sign(
            {
                "mandate_id": str(uuid.uuid4()),
                "principal": {"sub": parties["sub"], "idp": "https://idp.example.ca", "auth_level": "mfa"},
                "agent_id": agent_id,
                "parent_mandate_id": None,
                "outcome": "Federation test",
                "permitted_tools": ["invoices.lookup"],
                "limits": {"max_calls": 5},
                "impact_tier": 1,
                "approval_policy_ref": "approval/default",
                "not_before": isoformat(now - timedelta(seconds=30)),
                "expires": isoformat(now + timedelta(minutes=10)),
            },
            parties["principal"],
        )
    )
    return agent


WRONG = {**CONFIG, "model": {"provider": "anthropic", "id": "an-unapproved-model"}}


def spiffe_x509(spiffe_id: str) -> tuple[str, Any]:
    issued = issue("/spiffe/x509-svid", {"spiffe_id": spiffe_id})
    return issued["pem"], import_key(issued["key"])


def spiffe_jwt(spiffe_id: str) -> tuple[str, Any]:
    return issue("/spiffe/jwt-svid", {"spiffe_id": spiffe_id, "audience": URL})["token"], generate_key()


def entra(object_id: str) -> tuple[str, Any]:
    return issue("/entra/token", {"oid": object_id, "audience": GATEWAY_APP})["access_token"], generate_key()


def okta(client_id: str) -> tuple[str, Any]:
    return issue("/okta/token", {"client_id": client_id, "audience": GATEWAY_APP})["access_token"], generate_key()


CASES = [
    ("spiffe-x509", "spiffe", lambda: f"spiffe://example.org/ns/ap/sa/agent-{uuid.uuid4().hex[:6]}", spiffe_x509),
    ("spiffe-jwt", "spiffe", lambda: f"spiffe://example.org/ns/ap/sa/agent-{uuid.uuid4().hex[:6]}", spiffe_jwt),
    ("entra", "entra-fic", lambda: str(uuid.uuid4()), entra),
    ("okta", "okta", lambda: f"0oa{uuid.uuid4().hex[:16]}", okta),
]


@pytest.mark.parametrize(("name", "kind", "new_id", "obtain"), CASES, ids=[c[0] for c in CASES])
def test_adapter_issues_a_token_for_the_approved_configuration(
    admin: AdminClient, parties: dict[str, Any], name: str, kind: str, new_id: Any, obtain: Any
) -> None:
    identity_id = new_id()
    credential, key = obtain(identity_id)
    agent = obtain_token(admin, parties, {"type": kind, "id": identity_id}, credential, key, CONFIG)
    assert agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})[0] == 200


@pytest.mark.parametrize(("name", "kind", "new_id", "obtain"), CASES, ids=[c[0] for c in CASES])
def test_adapter_refuses_a_wrong_configuration_digest(
    admin: AdminClient, parties: dict[str, Any], name: str, kind: str, new_id: Any, obtain: Any
) -> None:
    identity_id = new_id()
    credential, key = obtain(identity_id)
    with pytest.raises(GatewayError) as caught:
        obtain_token(admin, parties, {"type": kind, "id": identity_id}, credential, key, WRONG)
    assert caught.value.body["error"] == "config-digest-mismatch"
