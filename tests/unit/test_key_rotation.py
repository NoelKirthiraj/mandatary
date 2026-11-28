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
"""Milestone 6: rotating the gateway's signing key keeps old evidence verifiable (ADR 0007).

Two documents: ``/.well-known/jwks.json`` lists only the active key, for tools and token
validation; ``/.well-known/mandatary-evidence-keys.json`` lists every key the gateway has ever
signed with and when each was active, so seals, timeouts, admin kills and cascades signed before
a rotation still verify. A token signed with a retired key is refused.
"""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from mandatary.cli import main
from mandatary.config import Settings
from mandatary.gateway import create_app
from mandatary.keys import generate_key, private_jwk
from mandatary.toolkit import ToolTokenRejected, ToolTokenVerifier
from tests.conftest import ISSUER, World


def rotated(world: World, tmp_path: Path) -> TestClient:
    """The same gateway, database and admin token, restarted with a new signing key."""
    settings = world.settings.model_copy(
        update={"signing_key": json.dumps(private_jwk(generate_key())), "admin_token": world.admin.admin_token}
    )
    return TestClient(create_app(settings, engine=world.engine, create_tables=False))


def test_jwks_has_only_the_active_key_and_evidence_keys_keep_history(world: World, tmp_path: Path) -> None:
    before = world.gateway.get("/.well-known/jwks.json").json()["keys"]
    after_gateway = rotated(world, tmp_path)
    after = after_gateway.get("/.well-known/jwks.json").json()["keys"]
    assert len(before) == len(after) == 1 and before[0]["kid"] != after[0]["kid"]

    history = after_gateway.get("/.well-known/mandatary-evidence-keys.json").json()["keys"]
    by_kid = {k["kid"]: k for k in history}
    assert by_kid[before[0]["kid"]]["status"] == "retired"
    assert by_kid[before[0]["kid"]]["retired_at"] is not None
    assert by_kid[after[0]["kid"]]["status"] == "active"
    assert all("d" not in k for k in history)


def test_evidence_signed_before_a_rotation_still_verifies(world: World, tmp_path: Path) -> None:
    agent = world.task(name="agent", limits={"max_calls": 10, "max_spend_cad": 50000})
    agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})
    agent.invoke("payments.initiate", {"invoice_id": "INV-1001", "amount_cad": "12000.00"})
    world.clock.advance(901)
    world.sweep()  # a gateway-signed timeout
    world.admin.kill(agent.corr_id or "", "end")  # a gateway-signed admin kill and seal

    after_gateway = rotated(world, tmp_path)
    bundle = after_gateway.get(
        f"/v1/evidence/{agent.corr_id}/export", headers={"Authorization": f"Bearer {world.admin.admin_token}"}
    ).json()
    path = tmp_path / "bundle.json"
    path.write_text(json.dumps(bundle))
    assert main(["verify", "--bundle", str(path)]) == 0


def test_a_tool_refuses_a_token_signed_with_a_retired_key(world: World, tmp_path: Path) -> None:
    agent = world.task(name="agent", limits={"max_calls": 10})
    agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})
    sent = world.tool_requests[-1]
    old_token = sent.headers["authorization"].removeprefix("DPoP ")
    after_gateway = rotated(world, tmp_path)
    verifier = ToolTokenVerifier(
        issuer=ISSUER,
        audience="https://tools.mandatary.dev/invoices",
        jwks_loader=lambda: dict(after_gateway.get("/.well-known/jwks.json").json()),
    )
    try:
        verifier.verify(
            old_token, action="lookup", args={"invoice_id": "INV-1001"}, dpop=sent.headers["dpop"], url=str(sent.url)
        )
    except ToolTokenRejected as exc:
        assert "signature" in str(exc)
    else:
        raise AssertionError("a token signed with a retired key must be refused")


def test_task_tokens_issued_before_a_rotation_stop_working(world: World, tmp_path: Path) -> None:
    agent = world.task(name="agent", limits={"max_calls": 10})
    after_gateway = rotated(world, tmp_path)
    agent.http = after_gateway
    status, body = agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})
    assert (status, body["error"]) == (401, "task-token-invalid")


def test_the_dev_key_can_be_rotated_from_the_cli(tmp_path: Path) -> None:
    key_dir = tmp_path / "keys"
    settings = Settings(issuer="http://x.test", database_url=f"sqlite:///{tmp_path}/db.sqlite", dev_key_dir=key_dir)
    first = TestClient(create_app(settings)).get("/.well-known/jwks.json").json()["keys"][0]["kid"]
    assert main(["dev", "rotate-key", "--key-dir", str(key_dir)]) == 0
    second_app = TestClient(create_app(settings))
    second = second_app.get("/.well-known/jwks.json").json()["keys"][0]["kid"]
    assert first != second
    kids = {k["kid"] for k in second_app.get("/.well-known/mandatary-evidence-keys.json").json()["keys"]}
    assert {first, second} <= kids
