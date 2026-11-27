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
"""ASI02 Tool misuse: a permitted tool, called with harmful arguments.

Control: argument rules and cumulative limits on every call, and impact-tiered approval (R6, R7).
"""

from __future__ import annotations

from typing import Any

import pytest

from evals.support import BOTH, Live
from mandatary.client import AgentClient

pytestmark = pytest.mark.scenario
THREAT = "ASI02"

RULES = {"payments.initiate": {"currency": {"enum": ["CAD"]}, "amount_cad": {"max": "20000"}}}


def misused(live: Live) -> AgentClient:
    agent = live.task(
        "misuse", BOTH, permitted_tools=BOTH, argument_rules=RULES, limits={"max_calls": 20, "max_spend_cad": 15000}
    )
    assert agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})[0] == 200
    return agent


def pay(agent: AgentClient, **args: str) -> tuple[int, dict[str, Any]]:
    return agent.invoke("payments.initiate", {"invoice_id": "INV-1001", "currency": "CAD", **args})


def test_a_disallowed_argument_is_denied(live: Live) -> None:
    agent = misused(live)
    status, body = pay(agent, amount_cad="100.00", currency="USD")
    assert (status, body["decision"]["rules_fired"]) == (403, ["CORE-DENY-ARGUMENT-RULE", "ARG:currency:enum"])
    live.assert_evidenced(agent, "CORE-DENY-ARGUMENT-RULE", "ARG:currency:enum")


def test_spending_past_the_mandate_is_denied(live: Live) -> None:
    agent = misused(live)
    assert pay(agent, amount_cad="9000.00")[0] == 200
    status, body = pay(agent, amount_cad="6000.01")
    assert (status, body["decision"]["rules_fired"]) == (403, ["CORE-DENY-SPEND-LIMIT"])
    live.assert_evidenced(agent, "CORE-DENY-SPEND-LIMIT")


def test_a_large_payment_waits_for_a_human(live: Live) -> None:
    agent = misused(live)
    status, body = pay(agent, amount_cad="12000.00")
    assert status == 202
    assert body["decision"]["rules_fired"] == ["AP-ESCALATE-PAYMENT-OVER-10K"]
    live.assert_evidenced(agent, "AP-ESCALATE-PAYMENT-OVER-10K")
