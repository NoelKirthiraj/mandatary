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
"""The argument rule vocabulary a mandate may use: max, min, enum, const, pattern.

Rules fail closed: a constrained argument that is missing, or of a type the operator cannot
compare, is a violation.
"""

from __future__ import annotations

from typing import Any

import pytest

from mandatary.argument_rules import ArgumentRuleError, evaluate, validate_rules


def test_no_rules_means_no_violations() -> None:
    assert evaluate({}, {"anything": 1}) == []


def test_numeric_bounds_compare_as_decimals() -> None:
    rules = {"amount_cad": {"min": "10", "max": "1000.00"}}
    assert evaluate(rules, {"amount_cad": "1000"}) == []
    assert evaluate(rules, {"amount_cad": 10}) == []
    assert evaluate(rules, {"amount_cad": "1000.01"}) == ["ARG:amount_cad:max"]
    assert evaluate(rules, {"amount_cad": "9.99"}) == ["ARG:amount_cad:min"]


@pytest.mark.parametrize("value", ["ten", True, None, [1], {"v": 1}, 10.5])
def test_numeric_bounds_reject_non_decimal_values(value: Any) -> None:
    assert evaluate({"amount_cad": {"max": "1000"}}, {"amount_cad": value}) == ["ARG:amount_cad:max"]


def test_enum_and_const_compare_exactly() -> None:
    rules = {"currency": {"enum": ["CAD"]}, "vendor": {"const": "V-001"}}
    assert evaluate(rules, {"currency": "CAD", "vendor": "V-001"}) == []
    assert evaluate(rules, {"currency": "cad", "vendor": "V-001 "}) == ["ARG:currency:enum", "ARG:vendor:const"]


def test_pattern_must_match_the_whole_value() -> None:
    rules = {"invoice_id": {"pattern": "INV-[0-9]{4}"}}
    assert evaluate(rules, {"invoice_id": "INV-1001"}) == []
    assert evaluate(rules, {"invoice_id": "xINV-1001"}) == ["ARG:invoice_id:pattern"]
    assert evaluate(rules, {"invoice_id": 1001}) == ["ARG:invoice_id:pattern"]


def test_missing_constrained_argument_is_one_violation() -> None:
    rules = {"currency": {"enum": ["CAD"], "const": "CAD"}}
    assert evaluate(rules, {}) == ["ARG:currency:required"]


def test_violations_are_sorted_for_determinism() -> None:
    rules = {"b": {"const": 1}, "a": {"const": 1}}
    assert evaluate(rules, {"a": 2, "b": 2}) == ["ARG:a:const", "ARG:b:const"]


@pytest.mark.parametrize(
    "rules",
    [
        {"amount_cad": {"maximum": "10"}},
        {"amount_cad": {"max": "ten"}},
        {"amount_cad": {"max": 10.5}},
        {"currency": {"enum": "CAD"}},
        {"currency": {"enum": []}},
        {"invoice_id": {"pattern": "("}},
        {"invoice_id": "INV-1001"},
        {"invoice_id": {}},
    ],
)
def test_malformed_rules_are_rejected(rules: dict[str, Any]) -> None:
    with pytest.raises(ArgumentRuleError):
        validate_rules({"payments.initiate": rules})


def test_well_formed_rules_validate() -> None:
    validate_rules(
        {
            "payments.initiate": {
                "amount_cad": {"min": "0.01", "max": 5000},
                "currency": {"enum": ["CAD"]},
                "invoice_id": {"pattern": "INV-[0-9]{4}"},
                "vendor": {"const": "V-001"},
            }
        }
    )
