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
"""The core policy every pack includes (invariant 2): membership, limits, argument rules, tiers.

``decide`` is called directly: these tests make no HTTP calls and touch no database.
"""

from __future__ import annotations

import re
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from mandatary.policy import (
    Counters,
    Decision,
    Invocation,
    PolicyLoadError,
    core_policy,
    decide,
    load_pack,
)
from tests.conftest import agent_record, unsigned_mandate

CORE = core_policy()
LOOKUP = Invocation(tool="invoices.lookup", action="lookup", args={"invoice_id": "INV-1001"})


def payment(amount: Any = "1250.00", tier: int = 2, **extra: Any) -> Invocation:
    args = {"invoice_id": "INV-1001", **({"amount_cad": amount} if amount is not None else {}), **extra}
    return Invocation(
        tool="payments.initiate",
        action="initiate",
        args=args,
        impact_tier=tier,
        state_changing=True,
        spend_arg="amount_cad",
    )


def mandate(**overrides: Any) -> dict[str, Any]:
    base = {"permitted_tools": ["invoices.lookup", "payments.initiate"], "limits": {}}
    return unsigned_mandate(**{**base, **overrides})


def run(
    invocation: Invocation,
    *,
    m: dict[str, Any] | None = None,
    counters: Counters | None = None,
    risk: dict[str, Any] | None = None,
    agent: dict[str, Any] | None = None,
) -> Decision:
    return decide(
        m or mandate(),
        agent or agent_record(),
        invocation,
        counters or Counters(),
        risk or {},
        CORE,
    )


# Membership (carried over from milestone 1, renamed CORE-*)


def test_mandated_tool_is_allowed() -> None:
    decision = run(LOOKUP)
    assert (decision.result, decision.rules_fired) == ("allow", ("CORE-ALLOW-MANDATED-TOOL",))
    assert decision.policy_version == CORE.version


def test_tool_outside_mandate_is_denied() -> None:
    decision = run(LOOKUP, m=mandate(permitted_tools=["payments.initiate"]))
    assert (decision.result, decision.rules_fired) == ("deny", ("CORE-DENY-TOOL-NOT-IN-MANDATE",))


def test_tool_outside_manifest_is_denied_even_if_mandated() -> None:
    other = Invocation(tool="ledger.write", action="write", args={})
    decision = run(other, m=mandate(permitted_tools=["ledger.write"]))
    assert (decision.result, decision.rules_fired) == ("deny", ("CORE-DENY-TOOL-NOT-IN-MANIFEST",))


# Cumulative limits. Counters hold what has already been allowed; a call is denied if it would
# take a counter past its limit. Reaching the limit exactly is allowed.


def test_call_limit_allows_the_last_call_and_denies_the_next() -> None:
    m = mandate(limits={"max_calls": 3})
    assert run(LOOKUP, m=m, counters=Counters(calls=2)).result == "allow"
    decision = run(LOOKUP, m=m, counters=Counters(calls=3))
    assert (decision.result, decision.rules_fired) == ("deny", ("CORE-DENY-CALL-LIMIT",))


def test_over_limit_payment_is_denied_with_rule_id() -> None:
    m = mandate(limits={"max_spend_cad": 5000})
    spent = Counters(calls=1, spend_cad=Decimal("4000.00"), tools_used=frozenset({"invoices.lookup"}))
    assert run(payment("1000.00"), m=m, counters=spent).result == "allow"
    decision = run(payment("1000.01"), m=m, counters=spent)
    assert (decision.result, decision.rules_fired) == ("deny", ("CORE-DENY-SPEND-LIMIT",))


def test_state_change_limit_counts_only_state_changing_tools() -> None:
    m = mandate(limits={"max_state_changes": 1})
    used = Counters(calls=5, state_changes=1)
    assert run(LOOKUP, m=m, counters=used).result == "allow"
    decision = run(payment(), m=m, counters=used)
    assert (decision.result, decision.rules_fired) == ("deny", ("CORE-DENY-STATE-CHANGE-LIMIT",))


def test_absent_limits_do_not_constrain() -> None:
    lots = Counters(calls=10_000, spend_cad=Decimal("1e9"), state_changes=10_000)
    assert run(payment("999999.99"), counters=lots).result == "allow"


@pytest.mark.parametrize("amount", [None, "", "twelve", "-5.00", "NaN", "1e3", 12.5, True, "1.00001"])
def test_spend_tool_with_missing_or_malformed_amount_is_denied(amount: Any) -> None:
    decision = run(payment(amount))
    assert decision.result == "deny"
    assert "CORE-DENY-SPEND-AMOUNT-INVALID" in decision.rules_fired


def test_amount_may_be_an_integer_or_a_decimal_string() -> None:
    assert run(payment(1250)).result == "allow"
    assert run(payment("1250.5")).result == "allow"


def test_several_breaches_are_all_reported() -> None:
    m = mandate(limits={"max_calls": 1, "max_spend_cad": 100})
    decision = run(payment("500.00"), m=m, counters=Counters(calls=1))
    assert decision.result == "deny"
    assert set(decision.rules_fired) == {"CORE-DENY-CALL-LIMIT", "CORE-DENY-SPEND-LIMIT"}


# Argument rules from the mandate. Violations deny with CORE-DENY-ARGUMENT-RULE plus one
# ARG:<argument>:<operator> entry per violated constraint.


def rules(**per_arg: dict[str, Any]) -> dict[str, Any]:
    return {"payments.initiate": per_arg}


def test_argument_rules_satisfied_allow() -> None:
    m = mandate(argument_rules=rules(amount_cad={"max": "2000.00"}, currency={"enum": ["CAD"]}))
    assert run(payment("1250.00", currency="CAD"), m=m).result == "allow"


@pytest.mark.parametrize(
    ("constraint", "args", "detail"),
    [
        ({"amount_cad": {"max": "1000"}}, {"amount_cad": "1250.00"}, "ARG:amount_cad:max"),
        ({"amount_cad": {"min": "2000"}}, {"amount_cad": "1250.00"}, "ARG:amount_cad:min"),
        ({"currency": {"enum": ["CAD"]}}, {"currency": "USD"}, "ARG:currency:enum"),
        ({"invoice_id": {"const": "INV-1001"}}, {"invoice_id": "INV-9999"}, "ARG:invoice_id:const"),
        ({"invoice_id": {"pattern": "INV-[0-9]{4}"}}, {"invoice_id": "INV-1001; DROP"}, "ARG:invoice_id:pattern"),
        ({"currency": {"enum": ["CAD"]}}, {}, "ARG:currency:required"),
    ],
)
def test_argument_rule_violation_is_denied_with_detail(
    constraint: dict[str, Any], args: dict[str, Any], detail: str
) -> None:
    base = {"invoice_id": "INV-1001", "amount_cad": "1250.00"}
    invocation = Invocation(
        tool="payments.initiate",
        action="initiate",
        args={**base, **args},
        impact_tier=2,
        state_changing=True,
        spend_arg="amount_cad",
    )
    decision = run(invocation, m=mandate(argument_rules=rules(**constraint)))
    assert decision.result == "deny"
    assert decision.rules_fired == ("CORE-DENY-ARGUMENT-RULE", detail)


def test_argument_rules_for_other_tools_do_not_apply() -> None:
    m = mandate(argument_rules={"invoices.lookup": {"invoice_id": {"const": "INV-0001"}}})
    assert run(payment(), m=m).result == "allow"


# Impact tiers. The effective tier is the higher of the mandate's tier and the tool's tier.
# Tier 3 and above escalates. An anomaly signal escalates tier 2. Deny outranks escalate.


def test_tier_three_action_returns_escalate() -> None:
    decision = run(payment(tier=3))
    assert (decision.result, decision.rules_fired) == ("escalate", ("CORE-ESCALATE-TIER-3",))


def test_tier_three_mandate_escalates_every_call() -> None:
    decision = run(LOOKUP, m=mandate(impact_tier=3))
    assert (decision.result, decision.rules_fired) == ("escalate", ("CORE-ESCALATE-TIER-3",))


def test_tier_two_action_is_allowed_without_approval() -> None:
    assert run(payment(tier=2)).result == "allow"


def test_anomaly_signal_escalates_tier_two_but_not_tier_one() -> None:
    decision = run(payment(tier=2), risk={"anomaly": True})
    assert (decision.result, decision.rules_fired) == ("escalate", ("CORE-ESCALATE-ANOMALY",))
    assert run(LOOKUP, risk={"anomaly": True}).result == "allow"


def test_deny_outranks_escalate() -> None:
    m = mandate(limits={"max_spend_cad": 100})
    decision = run(payment("500.00", tier=3), m=m)
    assert (decision.result, decision.rules_fired) == ("deny", ("CORE-DENY-SPEND-LIMIT",))


def test_model_derived_signals_cannot_turn_a_deny_into_anything_else() -> None:
    m = mandate(permitted_tools=["invoices.lookup"])
    decision = run(payment(), m=m, risk={"anomaly": False, "model_recommendation": "allow"})
    assert decision.result == "deny"
    assert decision.risk_signals == {"anomaly": False, "model_recommendation": "allow"}


# Purity, versioning and loading.


def test_decision_is_deterministic() -> None:
    m = mandate(limits={"max_spend_cad": 5000})
    first = run(payment(), m=m)
    assert all(run(payment(), m=m) == first for _ in range(25))


def test_policy_version_is_name_and_content_digest() -> None:
    assert re.fullmatch(r"core@[0-9a-f]{12}", CORE.version)
    assert set(CORE.files) >= {"core.cedar", "schema.cedarschema"}


def test_any_file_change_changes_the_version(tmp_path: Path) -> None:
    pack = tmp_path / "pack-a"
    pack.mkdir()
    (pack / "rules.cedar").write_text('@id("A-1")\nforbid (principal, action, resource) when { false };\n')
    first = load_pack(pack)
    (pack / "rules.cedar").write_text('@id("A-1")\nforbid (principal, action, resource) when { 1 == 2 };\n')
    second = load_pack(pack)
    assert first.version.startswith("pack-a@")
    assert first.version != second.version
    assert first.files["rules.cedar"] != second.files["rules.cedar"]


def test_policies_are_validated_against_the_cedar_schema(tmp_path: Path) -> None:
    pack = tmp_path / "bad"
    pack.mkdir()
    (pack / "rules.cedar").write_text(
        '@id("BAD-1")\nforbid (principal, action, resource) when { context.no_such_attribute };\n'
    )
    with pytest.raises(PolicyLoadError, match="schema"):
        load_pack(pack)


def test_every_rule_needs_a_unique_id(tmp_path: Path) -> None:
    pack = tmp_path / "noid"
    pack.mkdir()
    (pack / "rules.cedar").write_text("forbid (principal, action, resource) when { false };\n")
    with pytest.raises(PolicyLoadError, match="@id"):
        load_pack(pack)
    (pack / "rules.cedar").write_text(
        '@id("CORE-ALLOW-MANDATED-TOOL")\nforbid (principal, action, resource) when { false };\n'
    )
    with pytest.raises(PolicyLoadError, match="duplicate"):
        load_pack(pack)


def test_decision_block_has_the_schema_fields() -> None:
    assert set(run(LOOKUP).as_evidence()) == {"result", "policy_version", "rules_fired", "risk_signals"}
