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
"""Milestone 5: the Entra and Okta workload identity adapters, against mock OIDC providers.

Each adapter discovers the provider's keys, checks issuer, audience, expiry and token age, and
accepts only application (workload) tokens, never a person's. A token carrying ``cnf.jkt`` is
bound to that DPoP key; one without is bound to the first DPoP key it is presented with.
"""

from __future__ import annotations

import time
import uuid
from typing import Any

import pytest

from mandatary.client import AgentClient, GatewayError
from mandatary.keys import generate_key
from mandatary.registry import config_digest
from tests.conftest import GATEWAY_APP, ISSUER, World, agent_config, agent_record, unsigned_mandate
from tests.idp import EntraTenant, OktaAuthServer


def enrol(world: World, identity_type: str, identity_id: str) -> tuple[str, dict[str, Any]]:
    agent_id = f"spiffe://dev.mandatary/agent/{identity_type}-{uuid.uuid4().hex[:6]}"
    config = agent_config()
    world.admin.enrol_agent(
        agent_record(agent_id=agent_id, config=config, workload_identity={"type": identity_type, "id": identity_id})
    )
    return agent_id, config


def attempt(world: World, agent_id: str, config: dict[str, Any], token: str, key: Any = None) -> AgentClient:
    agent = AgentClient(
        ISSUER,
        key or generate_key(),
        token,
        config_digest(config),
        http=world.gateway,
        agent_id=agent_id,
        config_attestation=world.attest(agent_id, config),
    )
    agent.start_task(world.sign(unsigned_mandate(agent_id=agent_id)))
    return agent


def refusal(world: World, agent_id: str, config: dict[str, Any], token: str, key: Any = None) -> str:
    with pytest.raises(GatewayError) as caught:
        attempt(world, agent_id, config, token, key)
    return str(caught.value.body["error"])


# Microsoft Entra ID (workload identity federation, app-only tokens)

OID = "3f5e2a10-7c4b-4d8e-9f1a-0b2c3d4e5f60"


def test_entra_app_token_yields_a_task_token(world: World) -> None:
    agent_id, config = enrol(world, "entra-fic", OID)
    agent = attempt(world, agent_id, config, world.issuers.entra.app_token(OID, GATEWAY_APP))
    assert agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})[0] == 200
    assert any(url.endswith("/.well-known/openid-configuration") for url in world.issuers.requests)


@pytest.mark.parametrize(
    ("make", "rule"),
    [
        (lambda e: e.app_token(OID, "api://some-other-app"), "workload-credential-invalid"),
        (lambda e: e.app_token(OID, GATEWAY_APP, idtyp="user", scp="User.Read"), "workload-credential-invalid"),
        (
            lambda e: e.app_token(OID, GATEWAY_APP, tid="00000000-0000-4000-8000-0000000000bb"),
            "workload-credential-invalid",
        ),
        (lambda e: e.app_token("someone-else", GATEWAY_APP), "workload-identity-mismatch"),
        (
            lambda e: EntraTenant("00000000-0000-4000-8000-0000000000bb").app_token(OID, GATEWAY_APP),
            "workload-credential-invalid",
        ),
        (
            lambda e: e.token({"aud": GATEWAY_APP, "oid": OID, "idtyp": "app", "tid": e.tenant_id}, lifetime=-60),
            "workload-credential-invalid",
        ),
    ],
    ids=["wrong-audience", "user-token", "wrong-tenant-claim", "other-workload", "other-tenant-issuer", "expired"],
)
def test_entra_tokens_other_than_this_workloads_app_token_are_rejected(world: World, make: Any, rule: str) -> None:
    agent_id, config = enrol(world, "entra-fic", OID)
    assert refusal(world, agent_id, config, make(world.issuers.entra)) == rule


def test_entra_token_older_than_the_maximum_age_is_rejected(world: World) -> None:
    agent_id, config = enrol(world, "entra-fic", OID)
    old = int(time.time()) - world.settings.workload_token_max_age_seconds - 60
    token = world.issuers.entra.app_token(OID, GATEWAY_APP, iat=old, nbf=old)
    assert refusal(world, agent_id, config, token) == "workload-credential-invalid"


def test_entra_key_rotation_is_picked_up(world: World) -> None:
    agent_id, config = enrol(world, "entra-fic", OID)
    attempt(world, agent_id, config, world.issuers.entra.app_token(OID, GATEWAY_APP))
    world.issuers.entra.rotate()
    attempt(world, agent_id, config, world.issuers.entra.app_token(OID, GATEWAY_APP))


def test_entra_bearer_token_is_bound_to_its_first_dpop_key(world: World) -> None:
    agent_id, config = enrol(world, "entra-fic", OID)
    token = world.issuers.entra.app_token(OID, GATEWAY_APP)
    attempt(world, agent_id, config, token)
    assert refusal(world, agent_id, config, token, generate_key()) == "workload-credential-rebound"


# Okta (client credentials, optionally DPoP-bound)

CLIENT = "0oa8mandataryagent1"


def test_okta_client_token_yields_a_task_token(world: World) -> None:
    agent_id, config = enrol(world, "okta", CLIENT)
    agent = attempt(world, agent_id, config, world.issuers.okta.client_token(CLIENT, GATEWAY_APP))
    assert agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})[0] == 200


@pytest.mark.parametrize(
    ("make", "rule"),
    [
        (lambda o: o.client_token(CLIENT, "api://some-other-app"), "workload-credential-invalid"),
        (lambda o: o.client_token(CLIENT, GATEWAY_APP, sub="person@example.ca"), "workload-credential-invalid"),
        (
            lambda o: OktaAuthServer(server_id="aus1other").client_token(CLIENT, GATEWAY_APP),
            "workload-credential-invalid",
        ),
        (lambda o: o.client_token("0oa8someoneelse", GATEWAY_APP), "workload-identity-mismatch"),
    ],
    ids=["wrong-audience", "user-token", "other-auth-server", "other-client"],
)
def test_okta_tokens_other_than_this_clients_are_rejected(world: World, make: Any, rule: str) -> None:
    agent_id, config = enrol(world, "okta", CLIENT)
    assert refusal(world, agent_id, config, make(world.issuers.okta)) == rule


def test_okta_dpop_bound_token_must_be_proven_with_its_bound_key(world: World) -> None:
    agent_id, config = enrol(world, "okta", CLIENT)
    key = generate_key()
    bound = world.issuers.okta.client_token(CLIENT, GATEWAY_APP, cnf={"jkt": key.thumbprint()})
    attempt(world, agent_id, config, bound, key)
    other = world.issuers.okta.client_token(CLIENT, GATEWAY_APP, cnf={"jkt": key.thumbprint()})
    assert refusal(world, agent_id, config, other, generate_key()) == "workload-key-mismatch"


def test_token_from_a_provider_the_gateway_does_not_trust_is_rejected(world: World) -> None:
    agent_id, config = enrol(world, "okta", CLIENT)
    entra_token = world.issuers.entra.app_token(CLIENT, GATEWAY_APP)
    assert refusal(world, agent_id, config, entra_token) == "workload-credential-invalid"
