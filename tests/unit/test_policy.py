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
"""Invariant 2: the decision is a pure function returning a result, rules fired and policy version."""

from __future__ import annotations

import re
from typing import Any

import pytest

from mandatary.policy import Invocation, builtin_policy, decide, load_policy
from tests.conftest import agent_record, unsigned_mandate

POLICY = builtin_policy()


def _decide(tool: str, mandate: dict[str, Any] | None = None, risk: dict[str, Any] | None = None) -> Any:
    return decide(
        mandate or unsigned_mandate(),
        agent_record(),
        Invocation(tool=tool, action="x", args={}),
        {"calls": 0},
        risk or {},
        POLICY,
    )


def test_mandated_tool_is_allowed_with_rule_id() -> None:
    decision = _decide("invoices.lookup")
    assert decision.result == "allow"
    assert decision.rules_fired == ("M1-ALLOW-MANDATED-TOOL",)
    assert decision.policy_version == POLICY.version


def test_tool_outside_mandate_is_denied_with_rule_id() -> None:
    decision = _decide("payments.initiate")
    assert decision.result == "deny"
    assert decision.rules_fired == ("M1-DENY-TOOL-NOT-IN-MANDATE",)


def test_tool_outside_manifest_is_denied_even_if_mandated() -> None:
    mandate = unsigned_mandate(permitted_tools=["ledger.write"])
    decision = _decide("ledger.write", mandate=mandate)
    assert decision.result == "deny"
    assert decision.rules_fired == ("M1-DENY-TOOL-NOT-IN-MANIFEST",)


def test_model_derived_signals_cannot_produce_an_allow() -> None:
    decision = _decide("payments.initiate", risk={"model_recommendation": "allow", "anomaly_score": 0})
    assert decision.result == "deny"
    assert decision.risk_signals == {"model_recommendation": "allow", "anomaly_score": 0}


def test_decision_is_deterministic() -> None:
    mandate = unsigned_mandate()
    first = _decide("invoices.lookup", mandate=mandate)
    assert all(_decide("invoices.lookup", mandate=mandate) == first for _ in range(25))


def test_policy_version_names_the_policy_and_its_content() -> None:
    assert re.fullmatch(r"m1-baseline@[0-9a-f]{12}", POLICY.version)
    changed = load_policy("m1-baseline", POLICY.text + "\n// edited\n")
    assert changed.version != POLICY.version


def test_every_rule_must_carry_an_id() -> None:
    with pytest.raises(ValueError, match="no @id"):
        load_policy("bad", "permit(principal, action, resource);")


def test_evidence_shape_matches_schema_decision_block() -> None:
    block = _decide("invoices.lookup").as_evidence()
    assert set(block) == {"result", "policy_version", "rules_fired", "risk_signals"}
