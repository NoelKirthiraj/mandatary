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
"""Attenuating delegation (whitepaper 6.5; invariant 5; ADR 0005).

A parent agent asks, with its own task token, for a mandate for a subordinate agent. The gateway
checks the child gets no more than the parent has: a subset of its tools, an expiry no later,
an impact tier no lower, the same approval policy, argument rules at least as strict, and limits
that fit inside what the parent has left. It reserves those limits out of the parent's budget and
signs the child mandate itself. The child then presents it through normal task issuance.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from typing import Any

from joserfc.jwk import ECKey
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from mandatary import evidence, schemas
from mandatary import mandate as mandate_mod
from mandatary.argument_rules import ArgumentRuleError, as_decimal, validate_rules
from mandatary.canonical import isoformat, parse_time, utc_now
from mandatary.config import Settings
from mandatary.db import DelegationRow, MandateRow, TaskRow
from mandatary.execution import Subject, counters_of
from mandatary.policy import Counters

DELEGATION_CHECKS_VERSION = "delegation-checks@m4"
LIMIT_KEYS = ("max_calls", "max_spend_cad", "max_state_changes")


class DelegationRefused(Exception):
    def __init__(self, rule: str, message: str) -> None:
        super().__init__(message)
        self.rule = rule


@dataclass(frozen=True)
class Reserved:
    calls: int = 0
    spend_cents: int = 0
    state_changes: int = 0


def reserved_by_children(session: Session, corr_id: str) -> Reserved:
    """What this task has set aside for the subagents it delegated to."""
    row = session.execute(
        select(
            func.coalesce(func.sum(DelegationRow.reserved_calls), 0),
            func.coalesce(func.sum(DelegationRow.reserved_spend_cents), 0),
            func.coalesce(func.sum(DelegationRow.reserved_state_changes), 0),
        ).where(DelegationRow.parent_corr_id == corr_id)
    ).one()
    return Reserved(int(row[0] or 0), int(row[1] or 0), int(row[2] or 0))


def effective_counters(session: Session, task: TaskRow) -> Counters:
    """A task's counters for policy decisions: what it used, plus what it reserved for children."""
    own = counters_of(task)
    held = reserved_by_children(session, task.corr_id)
    return Counters(
        calls=own.calls + held.calls,
        spend_cad=own.spend_cad + Decimal(held.spend_cents) / 100,
        state_changes=own.state_changes + held.state_changes,
        tools_used=own.tools_used,
    )


def _cents(value: Any) -> int | None:
    """An amount in CAD as integer cents. Mandate limits are JSON numbers; requests may use decimal strings."""
    if isinstance(value, bool):
        return None
    if isinstance(value, float):
        try:
            amount: Decimal | None = Decimal(str(value))
        except InvalidOperation:
            return None
    else:
        amount = as_decimal(value)
    if amount is None or amount < 0:
        return None
    exponent = amount.as_tuple().exponent
    if not isinstance(exponent, int) or exponent < -2:
        return None
    return int(amount * 100)


def _json_amount(cents: int) -> int | float:
    return cents // 100 if cents % 100 == 0 else float(Decimal(cents) / 100)


def _at_least_as_strict(parent: dict[str, Any], child: dict[str, Any]) -> bool:
    """Every constraint the parent has, the child has, with an operand no looser."""
    for op, operand in parent.items():
        if op not in child:
            return False
        mine = child[op]
        if op in ("max", "min"):
            p, c = as_decimal(operand), as_decimal(mine)
            if p is None or c is None or (c > p if op == "max" else c < p):
                return False
        elif op == "enum":
            if not isinstance(mine, list) or any(choice not in operand for choice in mine):
                return False
        elif mine != operand:  # const, pattern: identical only
            return False
    return True


def _check(condition: bool, rule: str, message: str) -> None:
    if not condition:
        raise DelegationRefused(rule, message)


def delegate(
    session: Session,
    *,
    settings: Settings,
    signing_key: ECKey,
    approval_policies: set[str],
    parent_task: TaskRow,
    parent_mandate: dict[str, Any],
    request: dict[str, Any],
) -> tuple[dict[str, Any], Reserved]:
    """Check, record and sign a child mandate. The caller holds the parent task's row lock."""
    subject = Subject(
        parent_task.corr_id,
        parent_task.agent_id,
        parent_mandate["principal"]["sub"],
        parent_mandate["mandate_id"],
        parent_task.depth,
    )
    try:
        child, reserved = _attenuate(session, settings, approval_policies, parent_task, parent_mandate, request)
    except DelegationRefused as refusal:
        evidence.append(
            session,
            parent_task.corr_id,
            "decision",
            parent_task.agent_id,
            **subject.common(),
            decision={"result": "deny", "policy_version": DELEGATION_CHECKS_VERSION, "rules_fired": [refusal.rule]},
        )
        session.commit()
        raise
    signed = mandate_mod.sign(child, signing_key)
    schemas.validate("task_mandate", signed)
    # Evidence first: the parent's chain records the child mandate, then the reservation exists.
    evidence.append(
        session,
        parent_task.corr_id,
        "mandate_issued",
        parent_task.agent_id,
        principal_sub=subject.principal_sub,
        mandate_id=signed["mandate_id"],
        depth=parent_task.depth + 1,
        mandate=signed,
        mandate_hash=mandate_mod.mandate_hash(signed),
    )
    session.add(
        DelegationRow(
            child_mandate_id=signed["mandate_id"],
            parent_corr_id=parent_task.corr_id,
            parent_mandate_id=parent_mandate["mandate_id"],
            child_agent_id=signed["agent_id"],
            mandate=signed,
            mandate_hash=mandate_mod.mandate_hash(signed),
            depth=parent_task.depth + 1,
            reserved_calls=reserved.calls if "max_calls" in signed["limits"] else None,
            reserved_spend_cents=reserved.spend_cents if "max_spend_cad" in signed["limits"] else None,
            reserved_state_changes=reserved.state_changes if "max_state_changes" in signed["limits"] else None,
            revoked=False,
            created_at=utc_now(),
        )
    )
    session.commit()
    return signed, reserved


def _attenuate(
    session: Session,
    settings: Settings,
    approval_policies: set[str],
    parent_task: TaskRow,
    parent: dict[str, Any],
    request: dict[str, Any],
) -> tuple[dict[str, Any], Reserved]:
    required = ("agent_id", "outcome", "permitted_tools", "limits", "expires")
    _check(
        isinstance(request, dict) and all(k in request for k in required) and isinstance(request.get("limits"), dict),
        "delegation-request-invalid",
        f"a delegation request needs {', '.join(required)}",
    )
    unknown = set(request) - {*required, "impact_tier", "argument_rules", "approval_policy_ref"}
    _check(not unknown, "delegation-request-invalid", f"unknown fields {sorted(unknown)}")
    _check(
        parent_task.depth + 1 <= settings.max_delegation_depth,
        "delegation-depth-exceeded",
        f"delegation is limited to depth {settings.max_delegation_depth}",
    )
    tools = request["permitted_tools"]
    _check(
        isinstance(tools, list) and bool(tools) and set(tools) <= set(parent["permitted_tools"]),
        "delegation-tools-exceed-parent",
        "the child may be permitted only tools its parent is permitted",
    )
    try:
        expires = parse_time(str(request["expires"]))
    except ValueError as exc:
        raise DelegationRefused("delegation-request-invalid", f"expires: {exc}") from exc
    _check(
        expires <= parse_time(parent["expires"]),
        "delegation-expiry-exceeds-parent",
        "the child cannot outlive its parent",
    )
    _check(expires > utc_now(), "delegation-request-invalid", "the child mandate would already have expired")
    tier = request.get("impact_tier", parent["impact_tier"])
    _check(
        isinstance(tier, int) and not isinstance(tier, bool) and parent["impact_tier"] <= tier <= 4,
        "delegation-tier-below-parent",
        "the child's impact tier cannot be lower than its parent's",
    )
    approval_ref = request.get("approval_policy_ref", parent["approval_policy_ref"])
    _check(
        approval_ref == parent["approval_policy_ref"] and approval_ref in approval_policies,
        "delegation-approval-policy-differs",
        "the child is governed by its parent's approval policy",
    )

    parent_rules = {t: r for t, r in (parent.get("argument_rules") or {}).items() if t in tools}
    if "argument_rules" in request:
        rules = request["argument_rules"]
        try:
            validate_rules(rules)
        except ArgumentRuleError as exc:
            raise DelegationRefused("argument-rule-invalid", str(exc)) from exc
        for tool, per_arg in parent_rules.items():
            for arg, constraint in per_arg.items():
                _check(
                    _at_least_as_strict(constraint, (rules.get(tool) or {}).get(arg) or {}),
                    "delegation-argument-rules-weaker",
                    f"{tool}.{arg}: the child's rule is looser than its parent's",
                )
    else:
        rules = parent_rules

    # Limits: every limit the parent has, the child must have, within what the parent has left.
    parent_limits, wanted = parent.get("limits") or {}, request["limits"]
    used, held = counters_of(parent_task), reserved_by_children(session, parent_task.corr_id)
    limits: dict[str, Any] = {}
    reserved = {"max_calls": 0, "max_spend_cad": 0, "max_state_changes": 0}
    for key in LIMIT_KEYS:
        if key not in wanted:
            _check(key not in parent_limits, "delegation-limits-exceed-parent", f"the parent's {key} must be passed on")
            continue
        if key == "max_spend_cad":
            amount = _cents(wanted[key])
            _check(amount is not None, "delegation-request-invalid", "max_spend_cad must be a decimal amount")
            assert amount is not None
            if key in parent_limits:
                parent_cents = _cents(parent_limits[key]) or 0
                left = parent_cents - int(used.spend_cad * 100) - held.spend_cents
                _check(
                    amount <= left, "delegation-limits-exceed-parent", f"{key}: the parent has {left / 100:.2f} left"
                )
            limits[key], reserved[key] = _json_amount(amount), amount
        else:
            count = wanted[key]
            _check(
                isinstance(count, int) and not isinstance(count, bool) and count >= 0,
                "delegation-request-invalid",
                f"{key} must be a non-negative integer",
            )
            if key in parent_limits:
                spent = used.calls + held.calls if key == "max_calls" else used.state_changes + held.state_changes
                left = int(parent_limits[key]) - spent
                _check(count <= left, "delegation-limits-exceed-parent", f"{key}: the parent has {left} left")
            limits[key], reserved[key] = count, count

    child = {
        "mandate_id": str(uuid.uuid4()),
        "principal": dict(parent["principal"]),
        "agent_id": request["agent_id"],
        "parent_mandate_id": parent["mandate_id"],
        "outcome": request["outcome"],
        "permitted_tools": list(tools),
        "argument_rules": rules,
        "limits": limits,
        "impact_tier": tier,
        "approval_policy_ref": approval_ref,
        "not_before": isoformat(utc_now()),
        "expires": isoformat(expires),
    }
    try:
        schemas.validate("task_mandate", {**child, "signature": {"alg": "ES256", "kid": "x", "sig": "x"}})
    except schemas.SchemaError as exc:
        raise DelegationRefused("delegation-request-invalid", str(exc)) from exc
    return child, Reserved(reserved["max_calls"], reserved["max_spend_cad"], reserved["max_state_changes"])


def release_reservation(session: Session, task: TaskRow) -> None:
    """When a child task ends, shrink its reservation to what it (and its own children) used,
    returning the rest to its parent (ADR 0005, 0007)."""
    delegation = session.get(DelegationRow, task.mandate_id)
    if delegation is None:
        return
    used = effective_counters(session, task)
    if delegation.reserved_calls is not None:
        delegation.reserved_calls = min(delegation.reserved_calls, used.calls)
    if delegation.reserved_spend_cents is not None:
        delegation.reserved_spend_cents = min(delegation.reserved_spend_cents, int(used.spend_cad * 100))
    if delegation.reserved_state_changes is not None:
        delegation.reserved_state_changes = min(delegation.reserved_state_changes, used.state_changes)


def child_tasks(session: Session, corr_id: str) -> list[TaskRow]:
    return list(session.scalars(select(TaskRow).where(TaskRow.parent_corr_id == corr_id).with_for_update()))


def revoke_unused(session: Session, corr_id: str) -> None:
    """Revoke every child mandate a task issued, used or not, so none can start a task later."""
    for row in session.scalars(select(DelegationRow).where(DelegationRow.parent_corr_id == corr_id)):
        row.revoked = True


def parent_of(session: Session, mandate_id: str) -> tuple[DelegationRow, TaskRow, MandateRow] | None:
    delegation = session.get(DelegationRow, mandate_id)
    if delegation is None:
        return None
    task = session.get(TaskRow, delegation.parent_corr_id)
    parent_mandate = session.get(MandateRow, delegation.parent_mandate_id)
    if task is None or parent_mandate is None:
        return None
    return delegation, task, parent_mandate
