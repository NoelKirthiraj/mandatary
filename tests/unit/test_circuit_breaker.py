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
"""Circuit breakers on tool error rates (whitepaper Table 2, ASI08; R8, R11; ADR 0013).

When a tool has failed for at least ``breaker_error_rate`` of its last calls in the past
``breaker_window_seconds`` (and at least ``breaker_min_calls`` of them), the gateway stops sending
it calls, from every agent, until the failures age out of the window. The gateway computes the
signal from its own record of tool outcomes; the core policy decides (CORE-DENY-CIRCUIT-OPEN), so
the denial is a policy decision with the signal recorded beside it (invariant 2).
"""

from __future__ import annotations

from datetime import timedelta

import httpx2 as httpx
from sqlalchemy import update
from sqlalchemy.orm import Session

from mandatary.client import AgentClient
from mandatary.db import ToolOutcomeRow
from tests.conftest import World


def failing(request: httpx.Request) -> None:
    if request.url.path.endswith("/invoices.lookup"):
        raise httpx.ConnectError("the invoice service is down", request=request)


def fail_five_times(world: World, agent: AgentClient) -> None:
    world.before_tool_call.append(failing)
    for n in range(5):
        status, body = agent.invoke("invoices.lookup", {"invoice_id": f"INV-{n}"})
        assert status == 502 or body.get("tool_status") == "error", (status, body)
    world.before_tool_call.remove(failing)


def test_a_failing_tool_trips_the_breaker_and_the_next_call_is_denied(world: World) -> None:
    agent = world.task(name="caller", limits={"max_calls": 20})
    fail_five_times(world, agent)
    world.tool_requests.clear()
    status, body = agent.invoke("invoices.lookup", {"invoice_id": "INV-9"})
    assert (status, body["decision"]["rules_fired"]) == (403, ["CORE-DENY-CIRCUIT-OPEN"])
    assert body["decision"]["risk_signals"]["circuit_open"] is True
    assert "tool-error-rate" in body["decision"]["risk_signals"]["indicators"]
    assert world.tool_requests == []


def failing_payments(request: httpx.Request) -> None:
    if request.url.path.endswith("/payments.initiate"):
        raise httpx.ConnectError("the payment service is down", request=request)


def test_the_breaker_is_per_tool_and_applies_to_every_agent(world: World) -> None:
    first = world.task(name="first", limits={"max_calls": 20, "max_spend_cad": 5000})
    world.before_tool_call.append(failing_payments)
    for n in range(5):
        assert first.invoke("invoices.lookup", {"invoice_id": f"INV-{n}"})[0] == 200
        assert first.invoke("payments.initiate", {"invoice_id": f"INV-{n}", "amount_cad": "10.00"})[0] == 502
    world.before_tool_call.remove(failing_payments)
    other = world.task(name="other", limits={"max_calls": 5, "max_spend_cad": 5000})
    assert other.invoke("invoices.lookup", {"invoice_id": "INV-9"})[0] == 200
    status, body = other.invoke("payments.initiate", {"invoice_id": "INV-9", "amount_cad": "10.00"})
    assert (status, body["decision"]["rules_fired"]) == (403, ["CORE-DENY-CIRCUIT-OPEN"])


def test_a_few_failures_among_many_successes_do_not_trip_it(world: World) -> None:
    agent = world.task(name="mostly-fine", limits={"max_calls": 30})
    for n in range(8):
        assert agent.invoke("invoices.lookup", {"invoice_id": f"INV-{n}"})[0] == 200
    world.before_tool_call.append(failing)
    agent.invoke("invoices.lookup", {"invoice_id": "INV-X"})
    world.before_tool_call.remove(failing)
    assert agent.invoke("invoices.lookup", {"invoice_id": "INV-Y"})[0] == 200


def test_the_breaker_closes_when_the_failures_age_out_of_the_window(world: World) -> None:
    agent = world.task(name="recovering", limits={"max_calls": 20})
    fail_five_times(world, agent)
    assert agent.invoke("invoices.lookup", {"invoice_id": "INV-1"})[0] == 403
    with Session(world.engine) as session:
        session.execute(
            update(ToolOutcomeRow).values(
                at=ToolOutcomeRow.at - timedelta(seconds=world.settings.breaker_window_seconds)
            )
        )
        session.commit()
    assert agent.invoke("invoices.lookup", {"invoice_id": "INV-2"})[0] == 200
