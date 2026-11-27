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

Control: revocation cascades down the delegation tree; a tree cannot overspend its root (R8, R11).
"""

from __future__ import annotations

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
