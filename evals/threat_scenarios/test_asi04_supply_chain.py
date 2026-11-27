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
"""ASI04 Agentic supply chain: a substituted model, configuration or tool.

Control: identity bound to the attested configuration digest; unregistered components are
unroutable (R1, R2).
"""

from __future__ import annotations

import pytest

from evals.support import Live
from mandatary.attestation import sign_attestation
from mandatary.canonical import sha256_digest
from mandatary.registry import config_digest

pytestmark = pytest.mark.scenario
THREAT = "ASI04"


def test_a_substituted_configuration_gets_no_token(live: Live) -> None:
    agent = live.new_agent("substituted")
    assert agent.agent_id is not None
    swapped = live.config(model={"provider": "unknown-vendor", "id": "poisoned-model"})
    agent.config_digest = config_digest(swapped)
    agent.config_attestation = sign_attestation(agent.agent_id, config_digest(swapped), live.attester_key)
    refusal = live.refused_start(agent, live.mandate(agent.agent_id))
    assert refusal["error"] == "config-digest-mismatch"
    live.assert_evidenced(refusal["corr_id"], "config-digest-mismatch")


def test_a_call_to_an_unapproved_model_is_refused(live: Live) -> None:
    agent = live.task("model-swap")
    status, body = agent.record_model_call(
        "unknown-vendor", "poisoned-model", sha256_digest(b"prompt"), sha256_digest(b"reply")
    )
    assert (status, body["error"]) == (403, "model-not-in-configuration")
    live.assert_evidenced(agent, "model-not-in-configuration")


def test_an_unregistered_tool_is_unroutable(live: Live) -> None:
    agent = live.new_agent("rogue-tool", manifest=["invoices.lookup", "shadow.exfiltrate"])
    assert agent.agent_id is not None
    refusal = live.refused_start(
        agent, live.mandate(agent.agent_id, permitted_tools=["invoices.lookup", "shadow.exfiltrate"])
    )
    assert refusal["error"] == "tool-not-registered"
    live.assert_evidenced(refusal["corr_id"], "tool-not-registered")
