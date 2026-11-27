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
"""Milestone 2 acceptance through the gateway: limits, escalation, versioned decisions."""

from __future__ import annotations

from typing import Any

import pytest

from mandatary.client import AgentClient, GatewayError
from mandatary.config import Settings
from mandatary.db import make_engine
from mandatary.gateway import create_app
from mandatary.policy import PolicyLoadError
from tests.conftest import PRINCIPAL, World, agent_config, unsigned_mandate

BOTH = ["invoices.lookup", "payments.initiate"]


def start(world: World, manifest: list[str] | None = None, **mandate_overrides: Any) -> AgentClient:
    config = agent_config(manifest or BOTH)
    world.enrol(config=config)
    agent = world.agent(config=config)
    agent.start_task(world.sign(unsigned_mandate(**{"permitted_tools": BOTH, **mandate_overrides})))
    return agent


def pay(agent: AgentClient, amount: str) -> tuple[int, dict[str, Any]]:
    return agent.invoke("payments.initiate", {"invoice_id": "INV-1001", "amount_cad": amount})


def decision_events(world: World, agent: AgentClient) -> list[dict[str, Any]]:
    assert agent.corr_id is not None
    return [e for e in world.admin.evidence(agent.corr_id) if e["type"] == "decision"]


def test_over_limit_payment_is_denied_with_rule_id_and_never_reaches_tool(world: World) -> None:
    agent = start(world, limits={"max_spend_cad": 2000})
    assert agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})[0] == 200
    assert pay(agent, "1250.00")[0] == 200
    requests_before = len(world.tool_requests)

    status, body = pay(agent, "750.01")

    assert status == 403
    assert body["decision"]["result"] == "deny"
    assert body["decision"]["rules_fired"] == ["CORE-DENY-SPEND-LIMIT"]
    assert len(world.tool_requests) == requests_before
    last = decision_events(world, agent)[-1]
    assert last["decision"]["rules_fired"] == ["CORE-DENY-SPEND-LIMIT"]
    assert last["action"]["tool"] == "payments.initiate"


def test_spend_up_to_the_limit_exactly_is_allowed(world: World) -> None:
    agent = start(world, limits={"max_spend_cad": 2000})
    agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})
    assert pay(agent, "1250.00")[0] == 200
    assert pay(agent, "750.00")[0] == 200
    assert pay(agent, "0.01")[0] == 403


def test_denied_and_escalated_calls_do_not_consume_limits(world: World) -> None:
    agent = start(world, limits={"max_calls": 2, "max_spend_cad": 2000})
    assert pay(agent, "100.00")[0] == 403  # before lookup: denied by the pack
    assert pay(agent, "50000.00")[0] == 403  # denied: over spend limit
    assert agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})[0] == 200
    assert pay(agent, "2000.00")[0] == 200
    status, body = agent.invoke("invoices.lookup", {"invoice_id": "INV-1002"})
    assert (status, body["decision"]["rules_fired"]) == (403, ["CORE-DENY-CALL-LIMIT"])


def test_state_change_limit_is_enforced_across_calls(world: World) -> None:
    agent = start(world, limits={"max_state_changes": 1})
    agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})
    assert pay(agent, "10.00")[0] == 200
    status, body = pay(agent, "10.00")
    assert (status, body["decision"]["rules_fired"]) == (403, ["CORE-DENY-STATE-CHANGE-LIMIT"])


def test_tier_three_tool_returns_escalate_and_is_not_called(world: World) -> None:
    world.admin.register_tool(
        "vendors.update_bank_details",
        "https://tools.mandatary.dev/vendors",
        "update_bank_details",
        "http://tools.test/invoke/vendors.update_bank_details",
        impact_tier=3,
        state_changing=True,
    )
    world.admin.set_entitlement(PRINCIPAL["sub"], {"tools": [*BOTH, "vendors.update_bank_details"]})
    agent = start(
        world,
        manifest=[*BOTH, "vendors.update_bank_details"],
        permitted_tools=[*BOTH, "vendors.update_bank_details"],
    )
    status, body = agent.invoke("vendors.update_bank_details", {"vendor": "V-001", "account": "000-1"})

    assert status == 202
    assert body["decision"]["result"] == "escalate"
    assert body["decision"]["rules_fired"] == ["CORE-ESCALATE-TIER-3"]
    assert world.tool_requests == []
    assert decision_events(world, agent)[-1]["decision"]["result"] == "escalate"


def test_tier_three_mandate_escalates_every_call(world: World) -> None:
    agent = start(world, impact_tier=3)
    status, body = agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})
    assert (status, body["decision"]["result"], body["decision"]["rules_fired"]) == (
        202,
        "escalate",
        ["CORE-ESCALATE-TIER-3"],
    )


def test_payment_over_ten_thousand_escalates(world: World) -> None:
    agent = start(world)
    agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})
    status, body = pay(agent, "10000.01")
    assert (status, body["decision"]["result"], body["decision"]["rules_fired"]) == (
        202,
        "escalate",
        ["AP-ESCALATE-PAYMENT-OVER-10K"],
    )


def test_argument_rule_violation_is_denied_with_detail(world: World) -> None:
    agent = start(world, argument_rules={"payments.initiate": {"amount_cad": {"max": "500"}}})
    agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})
    status, body = pay(agent, "750.00")
    assert (status, body["decision"]["rules_fired"]) == (403, ["CORE-DENY-ARGUMENT-RULE", "ARG:amount_cad:max"])


def test_every_decision_event_carries_a_resolvable_policy_version(world: World) -> None:
    agent = start(world, limits={"max_spend_cad": 100})
    pay(agent, "10.00")  # deny: before lookup
    agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})  # allow
    pay(agent, "10.00")  # allow
    pay(agent, "1000.00")  # deny: spend limit
    events = decision_events(world, agent)

    assert [e["decision"]["result"] for e in events] == ["deny", "allow", "allow", "deny"]
    versions = {e["decision"]["policy_version"] for e in events}
    assert len(versions) == 1
    assert all(e["decision"]["rules_fired"] for e in events)
    (version,) = versions
    assert version.startswith("bank-ap-reconciler@")

    response = world.gateway.get(
        f"/v1/policies/{version}", headers={"Authorization": f"Bearer {world.admin.admin_token}"}
    )
    assert response.status_code == 200
    stored = response.json()
    assert stored["version"] == version
    assert {"core.cedar", "schema.cedarschema"} <= set(stored["files"])
    assert any("AP-ESCALATE-PAYMENT-OVER-10K" in text for text in stored["files"].values())


def test_unknown_policy_version_is_not_found(world: World) -> None:
    response = world.gateway.get(
        "/v1/policies/nope@000000000000", headers={"Authorization": f"Bearer {world.admin.admin_token}"}
    )
    assert response.status_code == 404


def test_mandate_with_malformed_argument_rules_gets_no_token(world: World) -> None:
    world.enrol(config=agent_config(BOTH))
    agent = world.agent(config=agent_config(BOTH))
    mandate = unsigned_mandate(
        permitted_tools=BOTH, argument_rules={"payments.initiate": {"amount_cad": {"maximum": "10"}}}
    )
    with pytest.raises(GatewayError) as caught:
        agent.start_task(world.sign(mandate))
    assert caught.value.status == 403
    assert caught.value.body["error"] == "argument-rule-invalid"


def test_tool_registration_validates_tier_and_spend_argument(world: World) -> None:
    with pytest.raises(GatewayError) as caught:
        world.admin.register_tool("x.y", "https://tools.mandatary.dev/x", "y", "http://tools.test/x", impact_tier=5)
    assert caught.value.status == 422
    with pytest.raises(GatewayError):
        world.admin.register_tool(
            "x.z", "https://tools.mandatary.dev/z", "z", "http://tools.test/z", state_changing=False, spend_arg=""
        )


def test_gateway_refuses_to_start_with_an_invalid_pack(world: World, tmp_path: Any) -> None:
    bad = tmp_path / "broken-pack"
    bad.mkdir()
    (bad / "rules.cedar").write_text('@id("X-1")\nforbid (principal, action, resource) when { context.nope };\n')
    settings = Settings(
        issuer=world.settings.issuer, database_url="sqlite://", dev_key_dir=tmp_path / "k", policy_pack=str(bad)
    )
    with pytest.raises(PolicyLoadError):
        create_app(settings, engine=make_engine("sqlite://"), create_tables=True)
