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
"""Invariant 1: no task token without a verified mandate, a registry match and a covered manifest."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from datetime import timedelta
from typing import Any

import pytest
from joserfc import jwt
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from mandatary import schemas
from mandatary.canonical import isoformat, utc_now
from mandatary.client import AgentClient, GatewayError
from mandatary.db import TaskRow
from mandatary.identity.dev import DevIdentityAdapter
from mandatary.issuer import ISSUER_CHECKS_VERSION
from mandatary.keys import generate_key, public_jwk
from mandatary.mandate import mandate_hash
from tests.conftest import AGENT_ID, ISSUER, World, agent_config, unsigned_mandate


def task_count(world: World) -> int:
    with Session(world.engine) as session:
        return int(session.scalar(select(func.count()).select_from(TaskRow)) or 0)


def test_valid_request_yields_schema_valid_bound_token(world: World) -> None:
    world.enrol()
    agent = world.agent()
    mandate = world.sign(unsigned_mandate())
    body = agent.start_task(mandate)

    claims = jwt.decode(body["task_token"], world.gateway.app.state.gateway.signing_key).claims  # type: ignore[attr-defined]
    schemas.validate("task_token", claims)
    assert claims["client_id"] == AGENT_ID
    assert claims["sub"] == mandate["principal"]["sub"]
    assert claims["aud"] == ISSUER
    assert claims["cnf"]["jkt"] == agent.agent_key.thumbprint()
    assert claims["mandate_hash"] == mandate_hash(mandate)
    assert claims["exp"] - claims["iat"] <= world.settings.task_token_ttl_seconds
    types = [e["type"] for e in world.admin.evidence(body["corr_id"])]
    assert types == ["mandate_issued", "token_issued"]


Scenario = Callable[[World], tuple[AgentClient, dict[str, Any]]]


def _tampered(world: World) -> tuple[AgentClient, dict[str, Any]]:
    world.enrol()
    mandate = world.sign(unsigned_mandate())
    mandate["permitted_tools"] = ["invoices.lookup", "payments.initiate"]
    return world.agent(), mandate


def _unknown_signer(world: World) -> tuple[AgentClient, dict[str, Any]]:
    world.enrol()
    return world.agent(), world.sign(unsigned_mandate(), key=generate_key())


def _other_principal(world: World) -> tuple[AgentClient, dict[str, Any]]:
    world.enrol()
    mallory = generate_key()
    world.admin.register_principal(
        "mallory@example.ca", "https://idp.example.ca", public_jwk(mallory), entitlement={"tools": ["invoices.lookup"]}
    )
    return world.agent(), world.sign(unsigned_mandate(), key=mallory)


def _expired(world: World) -> tuple[AgentClient, dict[str, Any]]:
    world.enrol()
    past = utc_now() - timedelta(hours=2)
    mandate = unsigned_mandate(not_before=isoformat(past), expires=isoformat(past + timedelta(hours=1)))
    return world.agent(), world.sign(mandate)


def _not_yet_valid(world: World) -> tuple[AgentClient, dict[str, Any]]:
    world.enrol()
    future = utc_now() + timedelta(hours=1)
    mandate = unsigned_mandate(not_before=isoformat(future), expires=isoformat(future + timedelta(hours=1)))
    return world.agent(), world.sign(mandate)


def _subagent(world: World) -> tuple[AgentClient, dict[str, Any]]:
    world.enrol()
    return world.agent(), world.sign(unsigned_mandate(parent_mandate_id=str(uuid.uuid4())))


def _unregistered_agent(world: World) -> tuple[AgentClient, dict[str, Any]]:
    return world.agent(), world.sign(unsigned_mandate())


def _draft_agent(world: World) -> tuple[AgentClient, dict[str, Any]]:
    world.enrol(lifecycle_state="draft")
    return world.agent(), world.sign(unsigned_mandate())


def _wrong_workload(world: World) -> tuple[AgentClient, dict[str, Any]]:
    world.enrol()
    return world.agent(svid_for="spiffe://dev.mandatary/agent/impostor"), world.sign(unsigned_mandate())


def _wrong_config(world: World) -> tuple[AgentClient, dict[str, Any]]:
    world.enrol()
    altered = agent_config()
    altered["model"] = {"provider": "anthropic", "id": "some-other-model"}
    return world.agent(config=altered), world.sign(unsigned_mandate())


def _key_not_bound_to_svid(world: World) -> tuple[AgentClient, dict[str, Any]]:
    world.enrol()
    return world.agent(svid_key=generate_key()), world.sign(unsigned_mandate())


def _svid_from_other_ca(world: World) -> tuple[AgentClient, dict[str, Any]]:
    world.enrol()
    agent = world.agent()
    rogue = DevIdentityAdapter(generate_key())
    agent.workload_credential = rogue.issue_svid(AGENT_ID, str(agent.agent_key.thumbprint()), ISSUER)
    return agent, world.sign(unsigned_mandate())


def _tool_outside_manifest(world: World) -> tuple[AgentClient, dict[str, Any]]:
    config = agent_config(["invoices.lookup"])
    world.enrol(config=config)
    mandate = unsigned_mandate(permitted_tools=["invoices.lookup", "payments.initiate"])
    return world.agent(config=config), world.sign(mandate)


def _tool_not_registered(world: World) -> tuple[AgentClient, dict[str, Any]]:
    config = agent_config(["invoices.lookup", "ledger.write"])
    world.enrol(config=config)
    mandate = unsigned_mandate(permitted_tools=["invoices.lookup", "ledger.write"])
    return world.agent(config=config), world.sign(mandate)


def _schema_invalid(world: World) -> tuple[AgentClient, dict[str, Any]]:
    world.enrol()
    mandate = world.sign(unsigned_mandate())
    mandate["permitted_tools"] = []
    return world.agent(), mandate


REFUSALS: list[tuple[str, Scenario]] = [
    ("mandate-signature-invalid", _tampered),
    ("mandate-signer-unknown", _unknown_signer),
    ("mandate-signer-not-principal", _other_principal),
    ("mandate-expired", _expired),
    ("mandate-not-yet-valid", _not_yet_valid),
    ("mandate-schema-invalid", _schema_invalid),
    ("delegation-not-issued-by-gateway", _subagent),
    ("agent-not-registered", _unregistered_agent),
    ("agent-not-approved", _draft_agent),
    ("workload-identity-mismatch", _wrong_workload),
    ("config-digest-mismatch", _wrong_config),
    ("workload-key-mismatch", _key_not_bound_to_svid),
    ("workload-credential-invalid", _svid_from_other_ca),
    ("tool-not-in-manifest", _tool_outside_manifest),
    ("tool-not-registered", _tool_not_registered),
]


@pytest.mark.parametrize(("rule", "scenario"), REFUSALS, ids=[rule for rule, _ in REFUSALS])
def test_refusal_issues_no_token_and_records_the_rule(world: World, rule: str, scenario: Scenario) -> None:
    agent, mandate = scenario(world)
    with pytest.raises(GatewayError) as caught:
        agent.start_task(mandate)
    assert caught.value.status == 403
    assert caught.value.body["error"] == rule
    assert "task_token" not in caught.value.body
    assert task_count(world) == 0
    events = world.admin.evidence(caught.value.body["corr_id"])
    assert len(events) == 1
    assert events[0]["type"] == "decision"
    assert events[0]["decision"] == {
        "result": "deny",
        "policy_version": ISSUER_CHECKS_VERSION,
        "rules_fired": [rule],
    }


def test_mandate_cannot_be_presented_twice(world: World) -> None:
    world.enrol()
    mandate = world.sign(unsigned_mandate())
    world.agent().start_task(mandate)
    with pytest.raises(GatewayError) as caught:
        world.agent().start_task(mandate)
    assert caught.value.body["error"] == "mandate-replayed"
    assert task_count(world) == 1


def test_missing_dpop_proof_is_refused(world: World) -> None:
    world.enrol()
    agent = world.agent()
    response = world.gateway.post(
        "/v1/tasks",
        json={
            "mandate": world.sign(unsigned_mandate()),
            "config_digest": agent.config_digest,
            "workload_credential": agent.workload_credential,
        },
    )
    # Refused by the issuer like any invalid proof, so the refusal is recorded (ADR 0013).
    assert (response.status_code, response.json()["error"]) == (403, "dpop-proof-invalid")
    assert task_count(world) == 0
