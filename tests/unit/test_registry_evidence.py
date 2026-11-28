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
"""Identity assertions, mandates and registry changes are evidence (R10, R2, 5.5; ADR 0013).

- Every registry change writes a ``registry_change`` event saying what changed, to what (a
  digest of the new record), and who changed it. Changes to one subject (an agent, a tool, a
  principal, an approver, an attester) chain under one correlation, so the chain is the
  subject's lineage and is tamper-evident like any other.
- ``token_issued`` records the identity assertion the token was issued on: the workload identity
  and its type, the key the token is bound to, the configuration digest and the attester.
- ``mandate_issued`` carries the signed mandate itself, so an export bundle shows what was
  authorised and ``mandatary verify`` checks the principal's (or, for a child, the gateway's)
  signature on it offline.
"""

from __future__ import annotations

import copy
import json
import uuid
from pathlib import Path
from typing import Any

import pytest

from mandatary.cli import main
from mandatary.evidence import verify_chain
from mandatary.keys import generate_key, public_jwk
from mandatary.mandate import mandate_hash
from mandatary.registry import registry_corr_id
from tests.conftest import ISSUER, PRINCIPAL, World, agent_config, agent_record
from tests.unit.test_export_and_verify import rechain
from tests.unit.test_task_close import child_of

ADMIN = "admin"


def registry_events(world: World, corr_id: str) -> list[dict[str, Any]]:
    chain = world.admin.evidence(corr_id)
    assert verify_chain(chain).ok
    return chain


def changes(chain: list[dict[str, Any]]) -> list[str]:
    assert all(e["type"] == "registry_change" for e in chain)
    return [e["registry"]["change"] for e in chain]


def test_an_agents_enrolment_config_change_and_approval_are_one_chain(world: World) -> None:
    agent_id = f"spiffe://dev.mandatary/agent/lineage-{uuid.uuid4().hex[:8]}"
    enrolled = world.admin.enrol_agent(agent_record(agent_id=agent_id, lifecycle_state="draft"))
    approved = world.admin.approve_agent(agent_id, "model-risk@example.ca")
    changed = world.admin.update_config(agent_id, agent_config(["invoices.lookup"]), "narrowed the manifest")
    assert enrolled["corr_id"] == approved["corr_id"] == changed["corr_id"]
    chain = registry_events(world, enrolled["corr_id"])
    assert changes(chain) == ["agent-enrolled", "agent-approved", "agent-config-changed"]
    assert [e["agent_id"] for e in chain] == [agent_id] * 3
    assert chain[1]["registry"]["actor"] == "model-risk@example.ca"
    assert chain[2]["registry"]["digest"] == changed["config_digest"]


@pytest.mark.parametrize(
    ("kind", "subject", "change", "register"),
    [
        (
            "tool",
            "ledger.read",
            "tool-registered",
            lambda w: w.admin.register_tool("ledger.read", "https://tools.test/ledger", "read", "http://tools.test/l"),
        ),
        (
            "principal",
            "cfo@example.ca",
            "principal-key-registered",
            lambda w: w.admin.register_principal(
                "cfo@example.ca",
                PRINCIPAL["idp"],
                public_jwk(generate_key()),
                entitlement={"tools": ["invoices.lookup"]},
            ),
        ),
        (
            "approver",
            "a@example.ca",
            "approver-registered",
            lambda w: w.admin.register_approver("a@example.ca", "A", 3, public_jwk(generate_key())),
        ),
    ],
)
def test_every_registration_is_recorded(world: World, kind: str, subject: str, change: str, register: Any) -> None:
    register(world)
    chain = registry_events(world, registry_corr_id(kind, subject))
    assert changes(chain) == [change]
    event = chain[0]
    assert event["agent_id"] == ISSUER and event["registry"]["actor"] == ADMIN
    assert event["registry"]["subject"] == subject
    assert event["registry"]["digest"].startswith("sha256:")


def test_an_attester_registration_is_recorded_under_its_key(world: World) -> None:
    key = generate_key()
    kid = world.admin.register_attester("ci", public_jwk(key))
    assert changes(registry_events(world, registry_corr_id("attester", kid))) == ["attester-registered"]


def test_an_entitlement_change_is_recorded_in_the_principals_chain(world: World) -> None:
    world.admin.set_entitlement(PRINCIPAL["sub"], {"tools": ["invoices.lookup"], "limits": {"max_calls": 5}})
    chain = registry_events(world, registry_corr_id("principal", PRINCIPAL["sub"]))
    assert changes(chain) == ["principal-key-registered", "entitlement-changed"]


def test_the_registry_chains_are_not_task_chains(world: World) -> None:
    """A registry correlation is derived from its subject, so it can be found without a lookup
    table, and it never collides with a task's random correlation identifier."""
    assert registry_corr_id("tool", "invoices.lookup") == registry_corr_id("tool", "invoices.lookup")
    assert registry_corr_id("tool", "x") != registry_corr_id("principal", "x")
    assert uuid.UUID(registry_corr_id("agent", "spiffe://a/b")).version == 5


def test_the_token_issued_event_records_the_identity_assertion(world: World) -> None:
    agent = world.task(name="asserted")
    assert agent.corr_id is not None
    issued = next(e for e in world.admin.evidence(agent.corr_id) if e["type"] == "token_issued")
    identity = issued["identity"]
    assert identity["type"] == "dev" and identity["id"] == agent.agent_id
    assert identity["jkt"] == agent.agent_key.thumbprint()
    assert identity["config_digest"] == agent.config_digest
    assert identity["attester"] == world.attester_key.kid


def test_the_mandate_issued_event_carries_the_signed_mandate(world: World) -> None:
    agent = world.task(name="mandated", limits={"max_calls": 3})
    assert agent.corr_id is not None
    issued = next(e for e in world.admin.evidence(agent.corr_id) if e["type"] == "mandate_issued")
    mandate = issued["mandate"]
    assert mandate["mandate_id"] == issued["mandate_id"]
    assert mandate["limits"] == {"max_calls": 3}
    assert mandate["signature"]["kid"] == world.principal_key.kid
    assert issued["mandate_hash"] == mandate_hash(mandate)


def test_a_child_mandate_is_recorded_in_the_parents_chain_signed_by_the_gateway(world: World) -> None:
    parent = world.task(name="parent", limits={"max_calls": 10})
    child_of(world, parent, max_calls=2)
    assert parent.corr_id is not None
    delegated = [e for e in world.admin.evidence(parent.corr_id) if e["type"] == "mandate_issued"][-1]
    assert delegated["mandate"]["parent_mandate_id"] is not None
    gateway_kids = {k["kid"] for k in world.gateway.get("/.well-known/mandatary-evidence-keys.json").json()["keys"]}
    assert delegated["mandate"]["signature"]["kid"] in gateway_kids


def export(world: World, corr_id: str | None) -> dict[str, Any]:
    response = world.gateway.get(
        f"/v1/evidence/{corr_id}/export", headers={"Authorization": f"Bearer {world.admin.admin_token}"}
    )
    assert response.status_code == 200
    return dict(response.json())


def verify(bundle: dict[str, Any], tmp_path: Path) -> int:
    path = tmp_path / "bundle.json"
    path.write_text(json.dumps(bundle))
    return main(["verify", "--bundle", str(path)])


def test_verify_checks_the_mandate_signature_offline(
    world: World, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    agent = world.task(name="audited", limits={"max_calls": 3})
    agent.close("done")
    bundle = export(world, agent.corr_id)
    assert verify(bundle, tmp_path) == 0
    capsys.readouterr()

    widened = copy.deepcopy(bundle)
    issued = next(e for e in widened["events"] if e["type"] == "mandate_issued")
    issued["mandate"]["limits"] = {"max_calls": 300}  # a log rewriter widens what was authorised
    issued["mandate_hash"] = mandate_hash(issued["mandate"])
    widened["events"] = rechain(widened["events"])
    assert verify(widened, tmp_path) == 1
    assert "mandate" in capsys.readouterr().out


def test_verify_refuses_a_mandate_signed_by_a_key_not_the_principals(
    world: World, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    agent = world.task(name="audited", limits={"max_calls": 3})
    agent.close("done")
    bundle = export(world, agent.corr_id)
    bundle["keys"]["principals"] = []  # the auditor trusts no principal key
    assert verify(bundle, tmp_path) == 1
    assert "mandate" in capsys.readouterr().out
