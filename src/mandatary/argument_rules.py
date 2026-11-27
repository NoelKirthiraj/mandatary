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
"""Argument rules carried in a task mandate (whitepaper 7.2).

``argument_rules`` maps a tool id to ``{argument: {operator: operand}}``. Operators:

- ``max`` / ``min``: inclusive decimal bounds. Operands and values are integers or decimal
  strings such as ``"1250.00"``. Floats are refused: money is never a binary fraction.
- ``enum``: the value equals one of a non-empty list.
- ``const``: the value equals the operand exactly.
- ``pattern``: the value is a string that the regular expression matches in full.

Evaluation fails closed: a constrained argument that is absent is the violation
``ARG:<argument>:required``; a value an operator cannot compare violates that operator.
"""

from __future__ import annotations

import re
from decimal import Decimal, InvalidOperation
from typing import Any

OPERATORS = frozenset({"max", "min", "enum", "const", "pattern"})
_DECIMAL = re.compile(r"-?[0-9]+(\.[0-9]+)?")


class ArgumentRuleError(ValueError):
    """A mandate's argument rules are malformed."""


def as_decimal(value: Any) -> Decimal | None:
    """An integer or decimal string as a Decimal; anything else (floats, booleans) as None."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return Decimal(value)
    if isinstance(value, str) and _DECIMAL.fullmatch(value):
        try:
            return Decimal(value)
        except InvalidOperation:
            return None
    return None


def validate_rules(argument_rules: Any) -> None:
    """Raise :class:`ArgumentRuleError` unless every rule uses a known operator correctly."""
    if not isinstance(argument_rules, dict):
        raise ArgumentRuleError("argument_rules must be an object keyed by tool id")
    for tool, per_arg in argument_rules.items():
        if not isinstance(per_arg, dict):
            raise ArgumentRuleError(f"{tool}: rules must be an object keyed by argument name")
        for arg, constraint in per_arg.items():
            where = f"{tool}.{arg}"
            if not isinstance(constraint, dict) or not constraint:
                raise ArgumentRuleError(f"{where}: a constraint must be a non-empty object")
            unknown = set(constraint) - OPERATORS
            if unknown:
                raise ArgumentRuleError(f"{where}: unknown operators {sorted(unknown)}")
            for bound in ("max", "min"):
                if bound in constraint and as_decimal(constraint[bound]) is None:
                    raise ArgumentRuleError(f"{where}: {bound} must be an integer or decimal string")
            if "enum" in constraint and (not isinstance(constraint["enum"], list) or not constraint["enum"]):
                raise ArgumentRuleError(f"{where}: enum must be a non-empty list")
            if "pattern" in constraint:
                if not isinstance(constraint["pattern"], str):
                    raise ArgumentRuleError(f"{where}: pattern must be a string")
                try:
                    re.compile(constraint["pattern"])
                except re.error as exc:
                    raise ArgumentRuleError(f"{where}: pattern does not compile: {exc}") from exc


def _violates(operator: str, operand: Any, value: Any) -> bool:
    if operator in ("max", "min"):
        number, bound = as_decimal(value), as_decimal(operand)
        if number is None or bound is None:
            return True
        return number > bound if operator == "max" else number < bound
    if operator == "enum":
        return not any(type(value) is type(choice) and value == choice for choice in operand)
    if operator == "const":
        return not (type(value) is type(operand) and value == operand)
    if operator == "pattern":
        return not (isinstance(value, str) and re.fullmatch(operand, value) is not None)
    return True


def evaluate(rules: dict[str, Any], args: dict[str, Any]) -> list[str]:
    """Return the sorted violations of one tool's rules by ``args``. Pure and deterministic."""
    violations: list[str] = []
    for arg, constraint in rules.items():
        if arg not in args:
            violations.append(f"ARG:{arg}:required")
            continue
        violations.extend(
            f"ARG:{arg}:{operator}"
            for operator, operand in constraint.items()
            if _violates(operator, operand, args[arg])
        )
    return sorted(violations)
