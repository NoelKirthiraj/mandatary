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
"""Milestone 6 acceptance: the E-23 inventory and CycloneDX AI-BOM exports validate (R13).

The E-23 inventory validates against ``schemas/exports/e23_inventory.schema.json``. The AI-BOM
validates against the official CycloneDX 1.7 schema, as bundled by cyclonedx-python-lib.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import quote

from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator
from jsonschema import Draft202012Validator, FormatChecker

from tests.conftest import World, agent_config

SCHEMA = json.loads(
    (Path(__file__).resolve().parents[2] / "schemas/exports/e23_inventory.schema.json").read_text("utf-8")
)


def admin_get(world: World, path: str) -> Any:
    response = world.gateway.get(path, headers={"Authorization": f"Bearer {world.admin.admin_token}"})
    assert response.status_code == 200, response.text
    return response.json()


def busy_world(world: World) -> tuple[str, str]:
    """One agent with a varied history; one suspended after a configuration change."""
    busy = world.task(name="busy", limits={"max_calls": 10, "max_spend_cad": 50000})
    busy.invoke("payments.initiate", {"invoice_id": "INV-1", "amount_cad": "10.00"})  # deny: before lookup
    busy.invoke("invoices.lookup", {"invoice_id": "INV-1"})  # allow
    approval_id = busy.invoke("payments.initiate", {"invoice_id": "INV-1", "amount_cad": "12000.00"})[1]["approval_id"]
    world.approver().decide(approval_id, "rejected")
    busy.close("done")
    changed = world.task(name="changed", limits={"max_calls": 10})
    assert changed.agent_id is not None and busy.agent_id is not None
    world.admin.update_config(changed.agent_id, {**agent_config(), "routing_policy_version": "v2"}, "new routing")
    return busy.agent_id, changed.agent_id


# E-23 model inventory


def test_e23_inventory_validates_against_its_schema(world: World) -> None:
    busy_world(world)
    inventory = admin_get(world, "/v1/exports/e23-inventory")
    errors = list(Draft202012Validator(SCHEMA, format_checker=FormatChecker()).iter_errors(inventory))
    assert errors == []


def test_e23_inventory_records_owner_rating_approval_lineage_and_monitoring(world: World) -> None:
    busy_id, changed_id = busy_world(world)
    models = {m["model_id"]: m for m in admin_get(world, "/v1/exports/e23-inventory")["models"]}

    busy = models[busy_id]
    assert busy["owner"] == "ap-team@example.ca"
    assert busy["risk_rating"] == "E23:medium"
    assert busy["lifecycle_state"] == "approved"
    assert busy["configuration"]["model"] == {"provider": "anthropic", "id": "claude-opus-5-5"}
    assert busy["monitoring"]["tasks"] == {"total": 1, "active": 0, "closed": 1, "killed": 0, "expired": 0}
    assert busy["monitoring"]["decisions"] == {"allow": 1, "deny": 1, "escalate": 1}
    assert busy["monitoring"]["deny_rate_by_rule"] == {"AP-DENY-PAYMENT-BEFORE-LOOKUP": 1}
    assert busy["monitoring"]["approvals"] == {"approved": 0, "rejected": 1, "timeout": 0, "killed": 0}
    assert busy["monitoring"]["last_activity"] is not None

    changed = models[changed_id]
    assert changed["lifecycle_state"] == "suspended"
    assert changed["approval"]["status"] == "pending"
    assert [entry["what"] for entry in changed["lineage"]] == ["enrolled", "new routing"]
    assert changed["monitoring"]["kills"] == 1


def test_e23_inventory_carries_no_arguments_or_credentials(world: World) -> None:
    busy_world(world)
    text = json.dumps(admin_get(world, "/v1/exports/e23-inventory"))
    for secret in ("12000.00", "INV-1", "BEGIN", '"d":'):
        assert secret not in text


def test_e23_inventory_requires_the_admin(world: World) -> None:
    assert world.gateway.get("/v1/exports/e23-inventory").status_code == 401


# CycloneDX AI bill of materials


def aibom(world: World, agent_id: str) -> dict[str, Any]:
    return dict(admin_get(world, f"/v1/exports/aibom/{quote(agent_id, safe='')}"))


def test_aibom_validates_against_cyclonedx_1_7(world: World) -> None:
    busy_id, _ = busy_world(world)
    document = aibom(world, busy_id)
    assert document["bomFormat"] == "CycloneDX" and document["specVersion"] == "1.7"
    error = JsonStrictValidator(SchemaVersion.V1_7).validate_str(json.dumps(document))
    assert error is None, error


def test_aibom_describes_the_model_prompt_tools_and_policy(world: World) -> None:
    busy_id, _ = busy_world(world)
    document = aibom(world, busy_id)
    assert document["metadata"]["component"]["bom-ref"] == busy_id
    components = {c["bom-ref"]: c for c in document["components"]}

    model = next(c for c in components.values() if c["type"] == "machine-learning-model")
    assert model["name"] == "claude-opus-5-5"
    assert model["supplier"]["name"] == "anthropic"

    prompt = next(c for c in components.values() if c["type"] == "data" and c["name"] == "system-prompt")
    assert prompt["hashes"] == [{"alg": "SHA-256", "content": "a" * 64}]

    policy = next(c for c in components.values() if c["type"] == "data" and c["name"] == "policy")
    assert policy["version"].startswith("bank-ap-reconciler@")

    services = {s["name"]: s for s in document["services"]}
    assert set(services) == {"invoices.lookup", "payments.initiate"}
    assert services["payments.initiate"]["endpoints"] == ["https://tools.mandatary.dev/payments"]

    refs = {d["ref"]: set(d.get("dependsOn", [])) for d in document["dependencies"]}
    assert refs[busy_id] >= {model["bom-ref"], prompt["bom-ref"], policy["bom-ref"]}


def test_aibom_for_an_unknown_agent_is_not_found(world: World) -> None:
    response = world.gateway.get(
        "/v1/exports/aibom/" + quote("spiffe://dev.mandatary/agent/none", safe=""),
        headers={"Authorization": f"Bearer {world.admin.admin_token}"},
    )
    assert response.status_code == 404
