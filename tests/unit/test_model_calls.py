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
"""Milestone 7: recording model invocations (whitepaper 5.5, 7.5; R10; ADR 0008).

The runtime reports each model call's input and output digests with its task token. The gateway
records a ``model_call`` event carrying them, so poisoned context is detectable afterwards, and
refuses a call to any model other than the one in the agent's approved configuration.
"""

from __future__ import annotations

from mandatary.canonical import digest_of
from tests.conftest import World

PROMPT = digest_of({"messages": ["Look up invoice INV-1001"]})
REPLY = digest_of({"content": "calling invoices.lookup"})


def test_a_model_call_is_recorded_with_its_digests(world: World) -> None:
    agent = world.task(name="agent", limits={"max_calls": 10})
    status, body = agent.record_model_call("anthropic", "claude-opus-5-5", PROMPT, REPLY)
    assert status == 201, body
    event = world.admin.evidence(agent.corr_id or "")[-1]
    assert event["type"] == "model_call"
    assert event["model_io"] == {
        "provider": "anthropic",
        "model": "claude-opus-5-5",
        "input_digest": PROMPT,
        "output_digest": REPLY,
    }


def test_a_model_other_than_the_registered_one_is_refused(world: World) -> None:
    agent = world.task(name="agent", limits={"max_calls": 10})
    status, body = agent.record_model_call("anthropic", "some-unapproved-model", PROMPT, REPLY)
    assert (status, body["error"]) == (403, "model-not-in-configuration")
    last = world.admin.evidence(agent.corr_id or "")[-1]
    assert last["type"] == "decision"
    assert last["decision"] == {
        "result": "deny",
        "policy_version": "model-checks@m7",
        "rules_fired": ["model-not-in-configuration"],
    }
    assert last["model_io"]["model"] == "some-unapproved-model"


def test_digests_must_be_sha256(world: World) -> None:
    agent = world.task(name="agent", limits={"max_calls": 10})
    assert agent.record_model_call("anthropic", "claude-opus-5-5", "the prompt itself", REPLY)[0] == 422


def test_model_calls_need_an_active_task(world: World) -> None:
    agent = world.task(name="agent", limits={"max_calls": 10})
    agent.close("done")
    assert agent.record_model_call("anthropic", "claude-opus-5-5", PROMPT, REPLY)[0] == 401


def test_model_calls_do_not_consume_tool_limits(world: World) -> None:
    agent = world.task(name="agent", limits={"max_calls": 1})
    for _ in range(3):
        assert agent.record_model_call("anthropic", "claude-opus-5-5", PROMPT, REPLY)[0] == 201
    assert agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})[0] == 200
