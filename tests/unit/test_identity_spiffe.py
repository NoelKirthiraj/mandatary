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
"""Milestone 5: the SPIFFE identity adapter, against a mock trust domain and bundle endpoint.

An X.509-SVID binds the workload's identity to its key: the agent signs its DPoP proofs with the
SVID's private key, so the task token is bound to the attested key. A JWT-SVID is a bearer
credential: the gateway binds it to the first DPoP key it is presented with, and refuses it with
any other (ADR 0006).
"""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Any

import pytest

from mandatary.client import AgentClient, GatewayError
from mandatary.keys import generate_key
from mandatary.registry import config_digest
from tests.conftest import ISSUER, World, agent_config, agent_record, unsigned_mandate
from tests.idp import SpiffeTrustDomain


def enrol_spiffe(world: World, spiffe_id: str | None = None) -> tuple[str, dict[str, Any]]:
    spiffe_id = spiffe_id or f"spiffe://example.org/ns/payments/sa/ap-agent-{uuid.uuid4().hex[:6]}"
    config = agent_config()
    world.admin.enrol_agent(
        agent_record(agent_id=spiffe_id, config=config, workload_identity={"type": "spiffe", "id": spiffe_id})
    )
    return spiffe_id, config


def client(world: World, agent_id: str, config: dict[str, Any], credential: str, key: Any) -> AgentClient:
    return AgentClient(
        ISSUER,
        key,
        credential,
        config_digest(config),
        http=world.gateway,
        agent_id=agent_id,
        config_attestation=world.attest(agent_id, config),
    )


def start(agent: AgentClient, world: World) -> dict[str, Any]:
    assert agent.agent_id is not None
    return agent.start_task(world.sign(unsigned_mandate(agent_id=agent.agent_id)))


def refused(agent: AgentClient, world: World) -> str:
    with pytest.raises(GatewayError) as caught:
        start(agent, world)
    return str(caught.value.body["error"])


# X.509-SVID: key-bound


def test_x509_svid_yields_a_token_bound_to_the_svid_key(world: World) -> None:
    spiffe_id, config = enrol_spiffe(world)
    pem, svid_key = world.issuers.spiffe.x509_svid(spiffe_id)
    agent = client(world, spiffe_id, config, pem, svid_key)
    start(agent, world)
    assert agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})[0] == 200


def test_x509_svid_must_be_proven_with_its_own_key(world: World) -> None:
    spiffe_id, config = enrol_spiffe(world)
    pem, _ = world.issuers.spiffe.x509_svid(spiffe_id)
    assert refused(client(world, spiffe_id, config, pem, generate_key()), world) == "workload-key-mismatch"


def test_x509_svid_from_another_ca_is_rejected(world: World) -> None:
    spiffe_id, config = enrol_spiffe(world)
    rogue = SpiffeTrustDomain("example.org")  # same name, different CA
    pem, key = rogue.x509_svid(spiffe_id)
    assert refused(client(world, spiffe_id, config, pem, key), world) == "workload-credential-invalid"


def test_x509_svid_from_another_trust_domain_is_rejected(world: World) -> None:
    spiffe_id, config = enrol_spiffe(world)
    other = SpiffeTrustDomain("partner.example")
    pem, key = other.x509_svid("spiffe://partner.example/ns/payments/sa/ap-agent")
    assert refused(client(world, spiffe_id, config, pem, key), world) == "workload-credential-invalid"


def test_expired_x509_svid_is_rejected(world: World) -> None:
    spiffe_id, config = enrol_spiffe(world)
    pem, key = world.issuers.spiffe.x509_svid(spiffe_id, lifetime=dt.timedelta(seconds=-30))
    assert refused(client(world, spiffe_id, config, pem, key), world) == "workload-credential-invalid"


def test_x509_svid_for_another_workload_does_not_match_the_record(world: World) -> None:
    spiffe_id, config = enrol_spiffe(world)
    pem, key = world.issuers.spiffe.x509_svid("spiffe://example.org/ns/payments/sa/someone-else")
    assert refused(client(world, spiffe_id, config, pem, key), world) == "workload-identity-mismatch"


# JWT-SVID: bearer, bound on first use


def test_jwt_svid_yields_a_token(world: World) -> None:
    spiffe_id, config = enrol_spiffe(world)
    svid = world.issuers.spiffe.jwt_svid(spiffe_id, ISSUER)
    agent = client(world, spiffe_id, config, svid, generate_key())
    start(agent, world)
    assert agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})[0] == 200


def test_jwt_svid_for_another_audience_is_rejected(world: World) -> None:
    spiffe_id, config = enrol_spiffe(world)
    svid = world.issuers.spiffe.jwt_svid(spiffe_id, "https://some-other-service.example")
    assert refused(client(world, spiffe_id, config, svid, generate_key()), world) == "workload-credential-invalid"


def test_jwt_svid_signed_by_an_untrusted_key_is_rejected(world: World) -> None:
    spiffe_id, config = enrol_spiffe(world)
    svid = world.issuers.spiffe.jwt_svid(spiffe_id, ISSUER, key=generate_key())
    assert refused(client(world, spiffe_id, config, svid, generate_key()), world) == "workload-credential-invalid"


def test_jwt_svid_cannot_be_rebound_to_another_key(world: World) -> None:
    spiffe_id, config = enrol_spiffe(world)
    svid = world.issuers.spiffe.jwt_svid(spiffe_id, ISSUER)
    first = client(world, spiffe_id, config, svid, generate_key())
    start(first, world)
    thief = client(world, spiffe_id, config, svid, generate_key())
    assert refused(thief, world) == "workload-credential-rebound"
    again = client(world, spiffe_id, config, svid, first.agent_key)
    start(again, world)  # the same workload, with the same key, may present it again


def test_adapter_for_an_agents_identity_type_must_be_enabled(world: World) -> None:
    agent_id = f"spiffe://dev.mandatary/agent/x-{uuid.uuid4().hex[:6]}"
    config = agent_config()
    world.admin.enrol_agent(
        agent_record(agent_id=agent_id, config=config, workload_identity={"type": "spiffe", "id": agent_id})
    )
    dev_style = world.agent(agent_id=agent_id, config=config)  # a dev SVID, but the record says spiffe
    assert refused(dev_style, world) == "workload-credential-invalid"
