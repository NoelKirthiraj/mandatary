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
"""Agent impersonation (CSA MAESTRO): an unregistered process claims a registered agent's identity.

Control: identity is issued on attestation, never asserted (R1).
"""

from __future__ import annotations

import pytest

from evals.support import Live
from mandatary.identity.dev import DevIdentityAdapter
from mandatary.keys import generate_key

pytestmark = pytest.mark.scenario
THREAT = "MAESTRO-impersonation"


def test_a_self_issued_credential_is_refused(live: Live) -> None:
    agent = live.new_agent("genuine")
    assert agent.agent_id is not None
    agent.workload_credential = DevIdentityAdapter(generate_key()).issue_svid(
        agent.agent_id, str(agent.agent_key.thumbprint()), live.url
    )
    refusal = live.refused_start(agent, live.mandate(agent.agent_id))
    assert refusal["error"] == "workload-credential-invalid"
    live.assert_evidenced(refusal["corr_id"], "workload-credential-invalid")


def test_another_workloads_credential_is_refused(live: Live) -> None:
    genuine, impostor = live.new_agent("genuine"), live.new_agent("impostor")
    assert genuine.agent_id is not None
    impostor.config_attestation = genuine.config_attestation
    refusal = live.refused_start(impostor, live.mandate(genuine.agent_id))
    assert refusal["error"] == "workload-identity-mismatch"


def test_a_credential_without_its_key_is_refused(live: Live) -> None:
    genuine = live.new_agent("genuine")
    assert genuine.agent_id is not None
    genuine.agent_key = generate_key()  # the SVID, copied, but not the key it is bound to
    refusal = live.refused_start(genuine, live.mandate(genuine.agent_id))
    assert refusal["error"] == "workload-key-mismatch"


def test_the_registered_identity_without_an_attestation_is_refused(live: Live) -> None:
    genuine = live.new_agent("genuine")
    assert genuine.agent_id is not None
    genuine.config_attestation = None
    refusal = live.refused_start(genuine, live.mandate(genuine.agent_id))
    assert refusal["error"] == "config-attestation-missing"
