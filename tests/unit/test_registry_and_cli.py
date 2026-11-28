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
"""Registry enrolment, schema round-trips, admin authentication and the CLI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from mandatary import mandate as mandate_mod
from mandatary import schemas
from mandatary.canonical import canonical_bytes
from mandatary.cli import main
from mandatary.client import GatewayError
from mandatary.keys import generate_key, private_jwk, public_jwk
from mandatary.registry import config_digest
from tests.conftest import World, agent_config, agent_record, unsigned_mandate


def test_canonical_form_is_sorted_and_compact() -> None:
    assert canonical_bytes({"b": 1, "a": [True, None, "é"]}) == '{"a":[true,null,"é"],"b":1}'.encode()


def test_enrolment_computes_digest_and_records_lineage(world: World) -> None:
    response = world.admin.enrol_agent(agent_record())
    stored = response["agent"]
    schemas.validate("agent_record", stored)
    assert stored["config_digest"] == config_digest(agent_config())
    assert stored["lineage"][-1]["what"] == "enrolled"
    assert [e["registry"]["change"] for e in world.admin.evidence(response["corr_id"])] == ["agent-enrolled"]


def test_enrolment_rejects_a_digest_that_does_not_match(world: World) -> None:
    with pytest.raises(GatewayError) as caught:
        world.admin.enrol_agent(agent_record(config_digest="sha256:" + "0" * 64))
    assert caught.value.body["error"] == "config-digest-mismatch"


def test_enrolment_rejects_unknown_fields(world: World) -> None:
    with pytest.raises(GatewayError) as caught:
        world.admin.enrol_agent(agent_record(standing_privileges=["*"]))
    assert caught.value.body["error"] == "agent-record-invalid"


def test_agent_can_be_enrolled_once(world: World) -> None:
    world.enrol()
    with pytest.raises(GatewayError) as caught:
        world.enrol()
    assert caught.value.status == 409


def test_admin_endpoints_require_the_admin_token(world: World) -> None:
    assert world.gateway.post("/v1/agents", json=agent_record()).status_code == 401
    wrong = {"Authorization": "Bearer not-the-token"}
    assert world.gateway.get("/v1/evidence/x", headers=wrong).status_code == 401


def test_mandate_signature_round_trips() -> None:
    key = generate_key()
    signed = mandate_mod.sign(unsigned_mandate(), key)
    schemas.validate("task_mandate", signed)
    mandate_mod.verify(signed, key)
    with pytest.raises(mandate_mod.MandateSignatureError):
        mandate_mod.verify({**signed, "outcome": "Pay every invoice"}, key)


def test_cli_verify_accepts_an_intact_export_and_rejects_a_tampered_one(
    world: World, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    world.enrol()
    agent = world.agent()
    agent.start_task(world.sign(unsigned_mandate()))
    agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})
    assert agent.corr_id is not None
    events = world.admin.evidence(agent.corr_id)
    export = tmp_path / "events.json"
    export.write_text(json.dumps({"events": events}))
    # A bare events file has no keys: the mandate's signature is reported unchecked, not passed.
    assert main(["verify", agent.corr_id, "--file", str(export), "--skip-signatures"]) == 0
    assert "OK chain verifies: 6 events" in capsys.readouterr().out
    assert main(["verify", agent.corr_id, "--file", str(export)]) == 1
    assert "no trusted keys" in capsys.readouterr().out

    events[3]["decision"]["result"] = "allow-everything"
    export.write_text(json.dumps({"events": events}))
    assert main(["verify", agent.corr_id, "--file", str(export), "--skip-signatures"]) == 1
    assert "FAIL" in capsys.readouterr().out


def test_cli_signs_mandates_the_gateway_accepts(
    world: World, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    key_file = tmp_path / "principal.jwk"
    key_file.write_text(json.dumps(private_jwk(world.principal_key)))
    unsigned_file = tmp_path / "mandate.json"
    unsigned_file.write_text(json.dumps(unsigned_mandate()))
    assert main(["mandate", "sign", str(unsigned_file), "--key", str(key_file)]) == 0
    signed = json.loads(capsys.readouterr().out)
    world.enrol()
    assert "task_token" in world.agent().start_task(signed)


def test_dev_svid_endpoint_binds_identity_to_key_and_requires_admin(world: World) -> None:
    key = generate_key()
    svid = world.admin.dev_svid("spiffe://dev.mandatary/agent/ap-reconciler", public_jwk(key))
    identity = world.ca.verify(svid, world.settings.audience)
    assert identity.id == "spiffe://dev.mandatary/agent/ap-reconciler"
    assert identity.jkt == key.thumbprint()
    with pytest.raises(GatewayError) as caught:
        world.admin.dev_svid("spiffe://elsewhere.example/agent/x", public_jwk(key))
    assert caught.value.body["error"] == "workload-id-invalid"
    response = world.gateway.post("/v1/dev/svid", json={"workload_id": "x", "jwk": public_jwk(key)})
    assert response.status_code == 401
