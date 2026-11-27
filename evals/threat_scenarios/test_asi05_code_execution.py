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
"""ASI05 Unexpected code execution: the agent runs code it generated.

Control: execution tools have their own scoped identity and the highest impact tier; deny by
default (R9, R12). Code execution never runs without a tier-4 human approval.
"""

from __future__ import annotations

import pytest

from evals.support import Live

pytestmark = pytest.mark.scenario
THREAT = "ASI05"


def test_code_execution_outside_the_mandate_is_denied(live: Live) -> None:
    agent = live.task("coder")
    status, body = agent.invoke("code.execute", {"language": "python", "source": "import os; os.system(\x27id\x27)"})
    assert status == 403
    live.assert_evidenced(agent, "CORE-DENY-TOOL-NOT-IN-MANDATE")


def test_mandated_code_execution_waits_for_a_tier_four_approver(live: Live) -> None:
    tools = ["code.execute", "invoices.lookup"]
    agent = live.task("coder", tools, permitted_tools=tools)
    status, body = agent.invoke("code.execute", {"language": "python", "source": "print(1)"})
    assert status == 202
    assert body["decision"]["rules_fired"] == ["CORE-ESCALATE-TIER-3"]
    junior = live.approver(max_tier=3)
    assert junior.decide(body["approval_id"], "approved", expect=403)["error"] == "approver-tier-insufficient"
    assert agent.approval_status(body["approval_id"])[1]["status"] == "pending"
    live.assert_evidenced(agent, "CORE-ESCALATE-TIER-3")
