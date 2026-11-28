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
"""Unit-test harness: the real gateway and demo tools, in process, on SQLite. No network."""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import httpx2 as httpx
import pytest
from fastapi.testclient import TestClient
from joserfc.jwk import ECKey
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from sqlalchemy import Engine

from examples.demo_tools.app import TOOL_ATTRIBUTES, TOOLS
from examples.demo_tools.app import create_app as create_tools_app
from mandatary import mandate as mandate_mod
from mandatary.attestation import sign_attestation
from mandatary.canonical import isoformat, utc_now
from mandatary.client import AdminClient, AgentClient, ApproverClient
from mandatary.config import Settings
from mandatary.db import make_engine
from mandatary.gateway import create_app
from mandatary.identity.dev import DevIdentityAdapter
from mandatary.keys import generate_key, public_jwk
from mandatary.registry import config_digest
from tests.idp import Issuers

ISSUER = "http://testserver"
TOOL_HOST = "http://tools.test"
AGENT_ID = "spiffe://dev.mandatary/agent/ap-reconciler"
TOOL_METADATA = TOOL_ATTRIBUTES
# The gateway's application identifier at the enterprise identity providers (token audience).
GATEWAY_APP = "api://mandatary-gateway"
PRINCIPAL = {"sub": "controller@example.ca", "idp": "https://idp.example.ca", "auth_level": "phishing-resistant"}


def agent_config(manifest: list[str] | None = None) -> dict[str, Any]:
    return {
        "system_prompt_digest": "sha256:" + "a" * 64,
        "model": {"provider": "anthropic", "id": "claude-opus-5-5"},
        "tool_manifest": manifest or ["invoices.lookup", "payments.initiate"],
        "routing_policy_version": "none",
    }


def agent_record(agent_id: str = AGENT_ID, config: dict[str, Any] | None = None, **overrides: Any) -> dict[str, Any]:
    record: dict[str, Any] = {
        "agent_id": agent_id,
        "display_name": "Accounts payable reconciler",
        "owner": "ap-team@example.ca",
        "purpose": "Reconcile vendor invoices against the ledger",
        "risk_tier": "E23:medium",
        "lifecycle_state": "draft",
        "config": config or agent_config(),
        "workload_identity": {"type": "dev", "id": agent_id},
        "approval_policy_ref": "approval/default",
    }
    record.update(overrides)
    return record


def unsigned_mandate(agent_id: str = AGENT_ID, **overrides: Any) -> dict[str, Any]:
    now = utc_now()
    mandate: dict[str, Any] = {
        "mandate_id": str(uuid.uuid4()),
        "principal": dict(PRINCIPAL),
        "agent_id": agent_id,
        "parent_mandate_id": None,
        "outcome": "Look up invoice INV-1001 and report its status",
        "permitted_tools": ["invoices.lookup"],
        "limits": {"max_calls": 10},
        "impact_tier": 1,
        "approval_policy_ref": "approval/default",
        "not_before": isoformat(now - timedelta(minutes=1)),
        "expires": isoformat(now + timedelta(hours=1)),
    }
    mandate.update(overrides)
    return mandate


class FakeClock:
    """A controllable clock for approval timeouts. Starts at the real time; moves only when told."""

    def __init__(self) -> None:
        self.current = utc_now()

    def now(self) -> datetime:
        return self.current

    def advance(self, seconds: float) -> None:
        self.current += timedelta(seconds=seconds)


class MockSiem:
    """A SIEM ingestion endpoint that records what it receives, and can be taken down."""

    url = "https://siem.test/ingest"

    def __init__(self) -> None:
        self.batches: list[list[dict[str, Any]]] = []
        self.headers: list[dict[str, str]] = []
        self.down = False

    def handler(self, request: httpx.Request) -> httpx.Response:
        if self.down:
            return httpx.Response(503, json={"error": "unavailable"})
        self.headers.append(dict(request.headers))
        self.batches.append([json.loads(line) for line in request.content.decode().splitlines() if line.strip()])
        return httpx.Response(200, json={"accepted": len(self.batches[-1])})

    @property
    def received(self) -> list[dict[str, Any]]:
        return [record for batch in self.batches for record in batch]


@dataclass
class World:
    """A running gateway with the two demo tools registered and one trusted principal."""

    settings: Settings
    engine: Engine
    gateway: TestClient
    tools: TestClient
    admin: AdminClient
    principal_key: ECKey
    ca: DevIdentityAdapter
    issuers: Issuers
    attester_key: ECKey
    spans: InMemorySpanExporter
    siem: MockSiem
    clock: FakeClock = field(default_factory=FakeClock)
    tool_requests: list[httpx.Request] = field(default_factory=list)
    before_tool_call: list[Callable[[httpx.Request], None]] = field(default_factory=list)

    def approver(self, sub: str = "approver@example.ca", max_tier: int = 3) -> ApproverClient:
        """Register an approver and return a client holding their signing key."""
        key = generate_key()
        self.admin.register_approver(sub, f"Approver {sub}", max_tier, public_jwk(key))
        return ApproverClient(ISSUER, sub, key, http=self.gateway)

    def sweep(self) -> int:
        """Run the approval timeout sweep once at the fake clock's time."""
        return int(self.gateway.app.state.gateway.sweep_expired_approvals())  # type: ignore[attr-defined]

    def sweep_tasks(self) -> int:
        """Run the task expiry sweep once at the fake clock's time."""
        return int(self.gateway.app.state.gateway.sweep_expired_tasks())  # type: ignore[attr-defined]

    def new_agent(self, manifest: list[str] | None = None, name: str = "agent") -> AgentClient:
        """Enrol a fresh agent (unique id) and return its client, with no task started."""
        agent_id = f"spiffe://dev.mandatary/agent/{name}-{uuid.uuid4().hex[:8]}"
        config = agent_config(manifest or ["invoices.lookup", "payments.initiate"])
        self.enrol(agent_id=agent_id, config=config, workload_identity={"type": "dev", "id": agent_id})
        return self.agent(agent_id=agent_id, config=config)

    def task(self, manifest: list[str] | None = None, name: str = "agent", **mandate: Any) -> AgentClient:
        """Enrol a fresh agent and start a task for it under a principal-signed mandate."""
        agent = self.new_agent(manifest, name)
        assert agent.agent_id is not None
        tools = manifest or ["invoices.lookup", "payments.initiate"]
        agent.start_task(self.sign(unsigned_mandate(agent_id=agent.agent_id, **{"permitted_tools": tools, **mandate})))
        return agent

    def enrol(self, **overrides: Any) -> dict[str, Any]:
        """Enrol an agent as a draft and approve it, as the model risk function would."""
        target = overrides.pop("lifecycle_state", "approved")
        enrolled = dict(self.admin.enrol_agent(agent_record(**overrides))["agent"])
        if target == "approved":
            return dict(self.admin.approve_agent(enrolled["agent_id"], "model-risk@example.ca"))
        assert target == "draft", target
        return enrolled

    def enrol_record(self, record: dict[str, Any]) -> dict[str, Any]:
        """Enrol a full agent record as a draft, then approve it."""
        enrolled = dict(self.admin.enrol_agent(record)["agent"])
        return dict(self.admin.approve_agent(enrolled["agent_id"], "model-risk@example.ca"))

    def sign(self, mandate: dict[str, Any], key: ECKey | None = None) -> dict[str, Any]:
        return mandate_mod.sign(mandate, key or self.principal_key)

    def attest(self, agent_id: str, config: dict[str, Any] | None = None, **kwargs: Any) -> str:
        """The deployment system's signed statement of the configuration this agent runs."""
        return sign_attestation(agent_id, config_digest(config or agent_config()), self.attester_key, **kwargs)

    def agent(
        self,
        agent_id: str = AGENT_ID,
        config: dict[str, Any] | None = None,
        key: ECKey | None = None,
        svid_for: str | None = None,
        svid_key: ECKey | None = None,
    ) -> AgentClient:
        """A dev-identity agent client, with a configuration attestation for ``config``."""
        key = key or generate_key()
        svid = self.ca.issue_svid(svid_for or agent_id, str((svid_key or key).thumbprint()), ISSUER)
        return AgentClient(
            base_url=ISSUER,
            agent_key=key,
            workload_credential=svid,
            config_digest=config_digest(config or agent_config()),
            http=self.gateway,
            agent_id=agent_id,
            config_attestation=self.attest(agent_id, config),
        )


@pytest.fixture
def world(tmp_path: Path) -> Iterator[World]:
    issuers = Issuers()
    settings = Settings(
        issuer=ISSUER,
        database_url="sqlite://",
        dev_key_dir=tmp_path / "keys",
        identity_adapters="dev,spiffe,entra-fic,okta",
        spiffe_trust_domain=issuers.spiffe.name,
        spiffe_bundle_url=issuers.spiffe.bundle_url,
        entra_authority=issuers.entra.authority,
        entra_tenant_id=issuers.entra.tenant_id,
        entra_audience=GATEWAY_APP,
        okta_issuer=issuers.okta.issuer,
        okta_audience=GATEWAY_APP,
        siem_url=MockSiem.url,
        siem_token="siem-test-token",
        siem_batch_size=50,
    )
    siem = MockSiem()
    spans = InMemorySpanExporter()
    tracer_provider = TracerProvider()
    tracer_provider.add_span_processor(SimpleSpanProcessor(spans))
    engine = make_engine(settings.database_url)
    holder: dict[str, TestClient] = {}

    tools_app = create_tools_app(ISSUER, jwks_loader=lambda: holder["gateway"].get("/.well-known/jwks.json").json())
    tools_client = TestClient(tools_app)
    requests: list[httpx.Request] = []
    hooks: list[Callable[[httpx.Request], None]] = []

    def route_to_tools(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        for hook in hooks:
            hook(request)
        response = tools_client.request(
            request.method, str(request.url), content=request.content, headers=dict(request.headers)
        )
        return httpx.Response(response.status_code, content=response.content, headers=response.headers)

    tool_http = httpx.Client(transport=httpx.MockTransport(route_to_tools))
    clock = FakeClock()
    app = create_app(
        settings,
        engine=engine,
        tool_client=tool_http,
        create_tables=True,
        clock=clock.now,
        identity_http=issuers.client(),
        tracer_provider=tracer_provider,
        siem_client=httpx.Client(transport=httpx.MockTransport(siem.handler)),
    )
    gateway = TestClient(app)
    holder["gateway"] = gateway
    state = app.state.gateway
    admin = AdminClient(ISSUER, state.admin_token, http=gateway)
    for tool_id, (audience, action) in TOOLS.items():
        admin.register_tool(tool_id, audience, action, f"{TOOL_HOST}/invoke/{tool_id}", **TOOL_METADATA[tool_id])
    principal_key = generate_key()
    admin.register_principal(
        PRINCIPAL["sub"], PRINCIPAL["idp"], public_jwk(principal_key), entitlement={"tools": sorted(TOOLS)}
    )
    attester_key = generate_key()
    admin.register_attester("deploy-pipeline", public_jwk(attester_key))
    yield World(
        settings=settings,
        engine=engine,
        gateway=gateway,
        tools=tools_client,
        admin=admin,
        principal_key=principal_key,
        ca=DevIdentityAdapter.from_dir(settings.dev_key_dir),
        issuers=issuers,
        attester_key=attester_key,
        spans=spans,
        siem=siem,
        clock=clock,
        tool_requests=requests,
        before_tool_call=hooks,
    )
    gateway.close()
    tools_client.close()
