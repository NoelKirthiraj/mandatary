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
"""ASI08 Cascading failures: a fault or compromise propagates across agents.

Controls: revocation cascades down the delegation tree; a tree cannot overspend its root; a circuit
breaker stops calls to a tool that is failing at a high rate (R8, R11; ADR 0013).
"""

from __future__ import annotations

import uuid

import pytest

from evals.support import BOTH, Live

pytestmark = pytest.mark.scenario
THREAT = "ASI08"


def test_stopping_the_root_stops_the_whole_tree(live: Live) -> None:
    root = live.task("root", BOTH, permitted_tools=BOTH, limits={"max_calls": 20, "max_spend_cad": 5000})
    child = live.new_agent("child", BOTH)
    child.start_task(
        root.delegate(live.child_request(child, permitted_tools=BOTH, limits={"max_calls": 5, "max_spend_cad": 2000}))[
            1
        ]["mandate"]
    )
    grandchild = live.new_agent("grandchild")
    grandchild.start_task(
        child.delegate(live.child_request(grandchild, limits={"max_calls": 2, "max_spend_cad": 0}))[1]["mandate"]
    )

    assert live.admin.kill(root.corr_id or "", "fault detected")["descendants_killed"] == 2

    for agent in (root, child, grandchild):
        status, body = agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})
        assert (status, body["error"]) == (401, "task-not-active")
    for agent in (child, grandchild):
        events = live.assert_evidenced(agent, "task-not-active")
        assert any(
            e["type"] == "revocation" and e["approval"]["approver"] == "system:revocation-cascade" for e in events
        )


def test_a_tree_cannot_overspend_its_root(live: Live) -> None:
    root = live.task("root", BOTH, permitted_tools=BOTH, limits={"max_calls": 20, "max_spend_cad": 5000})
    first, second = live.new_agent("first", BOTH), live.new_agent("second", BOTH)
    assert (
        root.delegate(live.child_request(first, permitted_tools=BOTH, limits={"max_calls": 5, "max_spend_cad": 4000}))[
            0
        ]
        == 201
    )
    status, body = root.delegate(
        live.child_request(second, permitted_tools=BOTH, limits={"max_calls": 5, "max_spend_cad": 1001})
    )
    assert (status, body["error"]) == (403, "delegation-limits-exceed-parent")
    live.assert_evidenced(root, "delegation-limits-exceed-parent")


def test_a_failing_tool_is_cut_off_by_the_circuit_breaker(live: Live) -> None:
    """A tool that keeps failing would otherwise take every agent calling it down with it."""
    flaky = f"ledger.flaky-{uuid.uuid4().hex[:6]}"
    # Nothing listens on this port: every call to the tool fails at the network.
    live.admin.register_tool(flaky, f"https://tools.mandatary.dev/{flaky}", "read", "http://tools:9/unreachable")
    live.admin.set_entitlement(live.principal_sub, {"tools": sorted([*BOTH, flaky])})
    agent = live.task("flaky-caller", [flaky], permitted_tools=[flaky], limits={"max_calls": 10})
    for n in range(5):
        status, body = agent.invoke(flaky, {"n": n})
        assert (status, body["tool_status"]) == (502, "error")
    status, body = agent.invoke(flaky, {"n": 5})
    assert (status, body["decision"]["rules_fired"]) == (403, ["CORE-DENY-CIRCUIT-OPEN"])
    assert "tool-error-rate" in body["decision"]["risk_signals"]["indicators"]
    live.assert_evidenced(agent, "CORE-DENY-CIRCUIT-OPEN")
