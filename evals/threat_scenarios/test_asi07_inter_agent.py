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
"""ASI07 Insecure inter-agent communication: spoofed, replayed or misrouted messages between agents.

Control: mutual workload authentication; mandates travel signed by the gateway; tokens are bound
to each agent's key (R1, R4, R5).
"""

from __future__ import annotations

import copy
import uuid

import pytest

from evals.support import BOTH, Live

pytestmark = pytest.mark.scenario
THREAT = "ASI07"


def test_a_spoofed_child_mandate_is_refused(live: Live) -> None:
    child = live.new_agent("child")
    assert child.agent_id is not None
    forged = live.mandate(child.agent_id, parent_mandate_id=str(uuid.uuid4()))  # not issued by delegation
    refusal = live.refused_start(child, forged)
    assert refusal["error"] == "delegation-not-issued-by-gateway"
    live.assert_evidenced(refusal["corr_id"], "delegation-not-issued-by-gateway")


def test_a_child_mandate_altered_in_transit_is_refused(live: Live) -> None:
    parent = live.task("parent", BOTH, permitted_tools=BOTH, limits={"max_calls": 10, "max_spend_cad": 1000})
    child = live.new_agent("child", BOTH)
    mandate = copy.deepcopy(
        parent.delegate(live.child_request(child, limits={"max_calls": 2, "max_spend_cad": 0}))[1]["mandate"]
    )
    mandate["limits"]["max_spend_cad"] = 1000
    refusal = live.refused_start(child, mandate)
    assert refusal["error"] == "mandate-signature-invalid"
    live.assert_evidenced(refusal["corr_id"], "mandate-signature-invalid")


def test_a_child_mandate_misrouted_to_another_agent_is_refused(live: Live) -> None:
    parent = live.task("parent")
    child, interloper = live.new_agent("child"), live.new_agent("interloper")
    mandate = parent.delegate(live.child_request(child))[1]["mandate"]
    refusal = live.refused_start(interloper, mandate)
    assert refusal["error"] == "workload-identity-mismatch"


def test_a_parents_token_relayed_to_a_child_is_useless(live: Live) -> None:
    parent = live.task("parent")
    child = live.new_agent("child")
    child.task_token, child.corr_id = parent.task_token, parent.corr_id
    status, body = child.invoke("invoices.lookup", {"invoice_id": "INV-1001"})
    assert (status, body["error"]) == (401, "token-sender-mismatch")
