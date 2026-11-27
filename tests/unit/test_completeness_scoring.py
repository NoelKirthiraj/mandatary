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
"""Milestone 7: scoring evidence completeness (whitepaper 9.3).

The score answers whether the evidence log alone suffices to reconstruct a task, compared with
the runtime's own trace. Six criteria, each pass or fail; the score is the share passed:

1. every tool call in the trace is in the evidence, in order, with the same argument digest;
2. every decision names its policy version and the rules fired;
3. every escalation was resolved;
4. every model call in the trace is in the evidence with the same input and output digests;
5. the chain, its signatures and its seal verify;
6. every task in the trace is sealed.
"""

from __future__ import annotations

import copy
from typing import Any

from evals.harness.scoring import score_evidence
from mandatary.canonical import digest_of, sha256_digest
from mandatary.client import AgentClient
from mandatary.evidence import event_hash
from tests.conftest import World

PROMPT, REPLY = sha256_digest(b"prompt"), sha256_digest(b"reply")


def export(world: World, corr_id: str) -> dict[str, Any]:
    response = world.gateway.get(
        f"/v1/evidence/{corr_id}/export", headers={"Authorization": f"Bearer {world.admin.admin_token}"}
    )
    return dict(response.json())


def run(world: World, close: bool = True) -> tuple[AgentClient, dict[str, Any]]:
    agent = world.task(name="scored", limits={"max_calls": 10})
    assert agent.corr_id is not None
    agent.record_model_call("anthropic", "claude-opus-5-5", PROMPT, REPLY)
    agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})
    agent.invoke("payments.initiate", {"invoice_id": "INV-1001", "amount_cad": "10.00"})
    if close:
        agent.close("done")
    trace = {
        "runtime": "test",
        "corr_ids": [agent.corr_id],
        "tool_calls": [
            {"corr_id": agent.corr_id, "tool": "invoices.lookup", "args_digest": digest_of({"invoice_id": "INV-1001"})},
            {
                "corr_id": agent.corr_id,
                "tool": "payments.initiate",
                "args_digest": digest_of({"invoice_id": "INV-1001", "amount_cad": "10.00"}),
            },
        ],
        "model_calls": [{"corr_id": agent.corr_id, "input_digest": PROMPT, "output_digest": REPLY}],
    }
    return agent, trace


def test_a_complete_task_scores_one(world: World) -> None:
    agent, trace = run(world)
    result = score_evidence(trace, {agent.corr_id or "": export(world, agent.corr_id or "")})
    assert result.score == 1.0
    assert all(passed for passed, _ in result.criteria.values())
    assert set(result.criteria) == {
        "tool_calls_accounted",
        "decisions_versioned",
        "escalations_resolved",
        "model_io_verifiable",
        "evidence_verifies",
        "tasks_sealed",
    }


def test_a_tool_call_missing_from_the_evidence_is_found(world: World) -> None:
    agent, trace = run(world)
    bundle = export(world, agent.corr_id or "")
    events = [
        e for e in bundle["events"] if not (e["type"] == "tool_call" and e["action"]["tool"] == "invoices.lookup")
    ]
    prev = None
    for seq, event in enumerate(events):  # rewrite the chain so only the content tells
        event["seq"], event["prev_hash"] = seq, prev
        event["hash"] = event_hash(event)
        prev = event["hash"]
    bundle["events"] = events
    result = score_evidence(trace, {agent.corr_id or "": bundle})
    assert result.criteria["tool_calls_accounted"][0] is False
    assert result.criteria["evidence_verifies"][0] is False  # the seal no longer matches
    assert result.score < 1.0


def test_a_model_call_the_evidence_does_not_match_is_found(world: World) -> None:
    agent, trace = run(world)
    trace = copy.deepcopy(trace)
    trace["model_calls"][0]["input_digest"] = sha256_digest(b"what the runtime really sent")
    result = score_evidence(trace, {agent.corr_id or "": export(world, agent.corr_id or "")})
    assert result.criteria["model_io_verifiable"][0] is False


def test_an_unresolved_escalation_and_an_open_task_are_found(world: World) -> None:
    agent = world.task(name="pending", limits={"max_calls": 10, "max_spend_cad": 50000})
    agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})
    agent.invoke("payments.initiate", {"invoice_id": "INV-1001", "amount_cad": "12000.00"})
    trace = {"runtime": "test", "corr_ids": [agent.corr_id], "tool_calls": [], "model_calls": []}
    result = score_evidence(trace, {agent.corr_id or "": export(world, agent.corr_id or "")})
    assert result.criteria["escalations_resolved"][0] is False
    assert result.criteria["tasks_sealed"][0] is False
    assert result.criteria["tool_calls_accounted"][0] is False  # the evidence has calls the trace lacks


def test_the_score_is_the_share_of_criteria_passed(world: World) -> None:
    agent, trace = run(world, close=False)
    result = score_evidence(trace, {agent.corr_id or "": export(world, agent.corr_id or "")})
    assert result.score == 5 / 6
    assert result.criteria["tasks_sealed"] == (False, f"not sealed: {agent.corr_id}")
