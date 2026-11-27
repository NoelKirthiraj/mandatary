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
"""Milestone 5: configuration digest attestation (whitepaper 6.1, R1; ADR 0006).

The agent no longer vouches for its own configuration. A registered attester (the deployment
pipeline, a build system, an admission controller) signs a statement of the digest the agent
runs, and the gateway accepts it only if it matches the registered, approved configuration.
Acceptance: a wrong configuration digest cannot obtain a token.
"""

from __future__ import annotations

from typing import Any

import pytest

from mandatary.attestation import sign_attestation
from mandatary.client import AgentClient, GatewayError
from mandatary.config import Settings
from mandatary.db import make_engine
from mandatary.gateway import create_app
from mandatary.keys import generate_key
from mandatary.registry import config_digest
from tests.conftest import World, agent_config, unsigned_mandate

ALTERED = {**agent_config(), "model": {"provider": "anthropic", "id": "an-unapproved-model"}}


def ready(world: World, **attest: Any) -> AgentClient:
    agent = world.new_agent(name="attested")
    assert agent.agent_id is not None
    if attest:
        agent.config_attestation = world.attest(agent.agent_id, **attest)
    return agent


def refused(world: World, agent: AgentClient) -> str:
    assert agent.agent_id is not None
    with pytest.raises(GatewayError) as caught:
        agent.start_task(world.sign(unsigned_mandate(agent_id=agent.agent_id)))
    return str(caught.value.body["error"])


def test_an_attested_approved_configuration_obtains_a_token(world: World) -> None:
    agent = ready(world)
    assert agent.agent_id is not None
    assert "task_token" in agent.start_task(world.sign(unsigned_mandate(agent_id=agent.agent_id)))


def test_without_an_attestation_there_is_no_token(world: World) -> None:
    agent = ready(world)
    agent.config_attestation = None
    assert refused(world, agent) == "config-attestation-missing"


def test_an_attestation_of_another_configuration_gets_no_token(world: World) -> None:
    agent = ready(world, config=ALTERED)
    assert refused(world, agent) == "config-digest-mismatch"


def test_self_reporting_the_approved_digest_does_not_help(world: World) -> None:
    """The runtime claims the approved digest, but the attester saw something else."""
    agent = ready(world, config=ALTERED)
    agent.config_digest = config_digest(agent_config())
    assert refused(world, agent) == "config-digest-mismatch"


def test_an_attestation_for_another_agent_gets_no_token(world: World) -> None:
    agent = ready(world)
    other = world.new_agent(name="other")
    assert other.agent_id is not None
    agent.config_attestation = world.attest(other.agent_id)
    assert refused(world, agent) == "config-attestation-mismatch"


def test_an_attestation_from_an_unregistered_attester_gets_no_token(world: World) -> None:
    agent = ready(world)
    assert agent.agent_id is not None
    agent.config_attestation = sign_attestation(agent.agent_id, agent.config_digest, generate_key())
    assert refused(world, agent) == "config-attester-unknown"


def test_a_tampered_attestation_gets_no_token(world: World) -> None:
    agent = ready(world)
    assert agent.config_attestation is not None
    header, payload, signature = agent.config_attestation.split(".")
    agent.config_attestation = f"{header}.{payload}.{signature[:-4]}AAAA"
    assert refused(world, agent) == "config-attestation-invalid"


def test_an_expired_attestation_gets_no_token(world: World) -> None:
    agent = ready(world, ttl_seconds=-60)
    assert refused(world, agent) == "config-attestation-expired"


def test_attestation_is_optional_only_when_configured(world: World, tmp_path: Any) -> None:
    settings = Settings(
        issuer=world.settings.issuer,
        database_url="sqlite://",
        dev_key_dir=tmp_path / "k",
        config_attestation="optional",
    )
    assert (
        create_app(
            settings, engine=make_engine("sqlite://"), create_tables=True
        ).state.gateway.settings.config_attestation
        == "optional"
    )
    with pytest.raises(ValueError):
        Settings(config_attestation="sometimes")  # type: ignore[arg-type]  # rejected at runtime too
