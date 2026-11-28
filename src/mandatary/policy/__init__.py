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
"""Policy decision point (whitepaper 5.3, 7.4; invariant 2).

:func:`decide` is a pure function of (mandate, agent record, invocation, limit counters,
risk signals, policy). It performs no I/O and reads no clock. It evaluates in two steps:

1. Cedar action ``invoke``: any forbid denies; otherwise a permit allows.
2. Only if allowed, Cedar action ``require_approval``: any permit turns the result into
   ``escalate``. Deny therefore always outranks escalate.

Argument rules and amounts are evaluated here, in Python, and handed to Cedar as context,
because Cedar cannot iterate over rules supplied by a mandate. Risk signals, including any a
model derives, reach Cedar only as attributes a policy may consult.

A policy pack is a directory of ``.cedar`` files. Every pack includes the core policy and is
validated against the Cedar schema. Its version is ``<name>@<digest>`` over every file.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from decimal import Decimal
from importlib import resources
from pathlib import Path
from typing import Any, Literal

import cedarpy

from mandatary.argument_rules import as_decimal
from mandatary.argument_rules import evaluate as evaluate_argument_rules
from mandatary.canonical import digest_of

Result = Literal["allow", "deny", "escalate"]
EVALUATION_ERROR_RULE = "policy-evaluation-error"
DEFAULT_DENY_RULE = "default-deny"
CORE_FILES = ("core.cedar", "schema.cedarschema", "core-approval.json")
PACK_APPROVAL_FILE = "approval.json"
FALLBACKS = frozenset({"deny"})
ARGUMENT_RULE_ID = "CORE-DENY-ARGUMENT-RULE"
# Cedar decimals hold four fractional digits and about 9.2e14; amounts beyond this are invalid.
MAX_AMOUNT = Decimal("900000000000000")


class PolicyLoadError(ValueError):
    """A policy pack could not be loaded: unreadable, unannotated, duplicated or schema-invalid."""


@dataclass(frozen=True)
class TierRule:
    """How an escalation at one tier is handled."""

    timeout_seconds: int
    fallback: str
    min_approver_tier: int


@dataclass(frozen=True)
class ApprovalPolicy:
    """Per-tier timeout, fallback and approver tier, named by a mandate's approval_policy_ref."""

    ref: str
    tiers: dict[int, TierRule]

    def routing_tier(self, effective_tier: int) -> int:
        """Escalations are routed at the call's effective tier, but never below 3."""
        return max(3, min(4, effective_tier))

    def for_tier(self, tier: int) -> TierRule:
        return self.tiers[self.routing_tier(tier)]


@dataclass(frozen=True)
class Policy:
    """An immutable, versioned policy set: core plus one pack, with its approval policies."""

    name: str
    version: str
    files: dict[str, str] = field(compare=False)
    policy_set: Any = field(repr=False, compare=False)
    schema: Any = field(repr=False, compare=False)
    approval_policies: dict[str, ApprovalPolicy] = field(default_factory=dict, compare=False)


@dataclass(frozen=True)
class Invocation:
    """One call, with the attributes the tool registry holds for the tool."""

    tool: str
    action: str
    args: dict[str, Any]
    impact_tier: int = 1
    state_changing: bool = False
    spend_arg: str | None = None


@dataclass(frozen=True)
class Counters:
    """What the task has already been allowed to do."""

    calls: int = 0
    spend_cad: Decimal = Decimal(0)
    state_changes: int = 0
    tools_used: frozenset[str] = frozenset()


@dataclass(frozen=True)
class Decision:
    result: Result
    rules_fired: tuple[str, ...]
    policy_version: str
    risk_signals: dict[str, Any]

    def as_evidence(self) -> dict[str, Any]:
        return {
            "result": self.result,
            "policy_version": self.policy_version,
            "rules_fired": list(self.rules_fired),
            "risk_signals": dict(self.risk_signals),
        }


def parse_amount(value: Any) -> Decimal | None:
    """A spend amount in CAD: a non-negative integer or decimal string with at most two places."""
    amount = as_decimal(value)
    if amount is None or amount < 0 or amount > MAX_AMOUNT:
        return None
    exponent = amount.as_tuple().exponent
    if not isinstance(exponent, int) or exponent < -2:
        return None
    return amount


# Loading


def _approval_policies(name: str, text: str, source: str) -> dict[str, ApprovalPolicy]:
    try:
        raw = json.loads(text)
    except ValueError as exc:
        raise PolicyLoadError(f"{name}: {source} is not valid JSON (approval policies): {exc}") from exc
    if not isinstance(raw, dict):
        raise PolicyLoadError(f"{name}: {source} must be an object of approval policies")
    out: dict[str, ApprovalPolicy] = {}
    for ref, tiers in raw.items():
        where = f"{name}: approval policy {ref}"
        if not isinstance(tiers, dict) or set(tiers) != {"3", "4"}:
            raise PolicyLoadError(f"{where} must define tiers 3 and 4 exactly")
        rules: dict[int, TierRule] = {}
        for tier_key, rule in tiers.items():
            tier = int(tier_key)
            if not isinstance(rule, dict) or set(rule) != {"timeout_seconds", "fallback", "min_approver_tier"}:
                raise PolicyLoadError(f"{where} tier {tier}: needs timeout_seconds, fallback and min_approver_tier")
            timeout, fallback, minimum = rule["timeout_seconds"], rule["fallback"], rule["min_approver_tier"]
            if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout <= 0:
                raise PolicyLoadError(f"{where} tier {tier}: timeout_seconds must be a positive integer")
            if fallback not in FALLBACKS:
                raise PolicyLoadError(f"{where} tier {tier}: fallback must be one of {sorted(FALLBACKS)}")
            if isinstance(minimum, bool) or not isinstance(minimum, int) or not tier <= minimum <= 4:
                raise PolicyLoadError(f"{where} tier {tier}: min_approver_tier must be from {tier} to 4")
            rules[tier] = TierRule(timeout, fallback, minimum)
        out[ref] = ApprovalPolicy(ref, rules)
    return out


def _core_files() -> dict[str, str]:
    package = resources.files("mandatary.policy")
    return {name: package.joinpath(name).read_text("utf-8") for name in CORE_FILES}


def _build(name: str, files: dict[str, str]) -> Policy:
    schema_text = files["schema.cedarschema"]
    texts = [files[n] for n in sorted(files) if n.endswith(".cedar") and n != "core.cedar"]
    policy_text = "\n".join([files["core.cedar"], *texts])
    try:
        parsed = json.loads(cedarpy.policies_to_json_str(policy_text))
    except (ValueError, RuntimeError) as exc:
        raise PolicyLoadError(f"{name}: Cedar parse error: {exc}") from exc
    renamed: dict[str, Any] = {}
    positional: dict[str, str] = {}
    for position, body in parsed["staticPolicies"].items():
        rule_id = body.get("annotations", {}).get("id")
        if not rule_id:
            raise PolicyLoadError(f"{name}: every policy needs an @id annotation ({position} has none)")
        if rule_id in renamed:
            raise PolicyLoadError(f"{name}: duplicate @id {rule_id}")
        renamed[rule_id] = body
        positional[position] = rule_id
    validation = cedarpy.validate_policies(policy_text, schema_text)
    if not validation.validation_passed:
        problems = [str(e) for e in validation.errors]
        for position, rule_id in positional.items():
            problems = [p.replace(f"`{position}`", f"`{rule_id}`") for p in problems]
        raise PolicyLoadError(f"{name}: policies do not validate against the Cedar schema: {problems}")
    parsed["staticPolicies"] = renamed
    approval_policies = _approval_policies(name, files["core-approval.json"], "core-approval.json")
    if PACK_APPROVAL_FILE in files:
        added = _approval_policies(name, files[PACK_APPROVAL_FILE], PACK_APPROVAL_FILE)
        clash = sorted(set(added) & set(approval_policies))
        if clash:
            raise PolicyLoadError(f"{name}: approval.json redefines core approval policies {clash}")
        approval_policies.update(added)
    version = f"{name}@{digest_of(files)[7:19]}"
    return Policy(
        name=name,
        version=version,
        files=dict(files),
        policy_set=cedarpy.PolicySet.from_json_str(json.dumps(parsed)),
        schema=cedarpy.Schema.from_str(schema_text),
        approval_policies=approval_policies,
    )


def core_policy() -> Policy:
    """The core policy alone, named ``core``."""
    return _build("core", _core_files())


def load_pack(directory: Path) -> Policy:
    """Load the pack in ``directory`` (its ``*.cedar`` files) on top of the core policy."""
    directory = Path(directory)
    if not directory.is_dir():
        raise PolicyLoadError(f"policy pack {directory} is not a directory")
    files = _core_files()
    for path in sorted(directory.glob("*.cedar")):
        if path.name in files:
            raise PolicyLoadError(f"{directory.name}: {path.name} would shadow a core file")
        files[path.name] = path.read_text("utf-8")
    approval = directory / PACK_APPROVAL_FILE
    if approval.is_file():
        files[PACK_APPROVAL_FILE] = approval.read_text("utf-8")
    return _build(directory.name, files)


def policies_dir() -> Path:
    """``MANDATARY_POLICY_DIR``, the copy inside an installed wheel, or the repository's ``policies/``."""
    override = os.environ.get("MANDATARY_POLICY_DIR")
    if override:
        return Path(override)
    here = Path(__file__).resolve()
    packaged = here.parents[1] / "_data" / "policies"
    for candidate in (packaged, *(parent / "policies" for parent in here.parents)):
        if candidate.is_dir() and any(candidate.glob("*/*.cedar")):
            return candidate
    raise PolicyLoadError("policies/ directory not found; set MANDATARY_POLICY_DIR")


def resolve_pack(name_or_path: str) -> Policy:
    """Load a pack by directory path, or by name under :func:`policies_dir`."""
    if name_or_path == "core":
        return core_policy()
    path = Path(name_or_path)
    return load_pack(path if path.is_dir() else policies_dir() / name_or_path)


# Deciding


def effective_tier(mandate: dict[str, Any], invocation: Invocation) -> int:
    """The higher of the mandate's impact tier and the tool's."""
    return max(int(mandate["impact_tier"]), invocation.impact_tier)


def _decimal(value: Decimal) -> dict[str, Any]:
    return {"__extn": {"fn": "decimal", "arg": f"{value:.4f}"}}


def _uid(kind: str, ident: str) -> str:
    return f"{kind}::{json.dumps(ident)}"


def _context(
    mandate: dict[str, Any],
    agent_record: dict[str, Any],
    invocation: Invocation,
    counters: Counters,
    risk_signals: dict[str, Any],
    violations: list[str],
) -> dict[str, Any]:
    spends = invocation.spend_arg is not None
    amount = parse_amount(invocation.args.get(invocation.spend_arg)) if invocation.spend_arg else Decimal(0)
    charged = amount if amount is not None else Decimal(0)
    limits_in = mandate.get("limits") or {}
    limits: dict[str, Any] = {}
    if "max_calls" in limits_in:
        limits["max_calls"] = int(limits_in["max_calls"])
    if "max_spend_cad" in limits_in:
        limits["max_spend_cad"] = _decimal(Decimal(str(limits_in["max_spend_cad"])))
    if "max_state_changes" in limits_in:
        limits["max_state_changes"] = int(limits_in["max_state_changes"])
    risk: dict[str, Any] = {}
    if isinstance(risk_signals.get("anomaly"), bool):
        risk["anomaly"] = risk_signals["anomaly"]
    if isinstance(risk_signals.get("circuit_open"), bool):
        risk["circuit_open"] = risk_signals["circuit_open"]
    return {
        "mandate": {
            "mandate_id": mandate["mandate_id"],
            "permitted_tools": list(mandate["permitted_tools"]),
            "impact_tier": int(mandate["impact_tier"]),
            "limits": limits,
        },
        "agent": {
            "agent_id": agent_record["agent_id"],
            "tool_manifest": list(agent_record["config"]["tool_manifest"]),
            "risk_tier": agent_record["risk_tier"],
        },
        "invocation": {
            "tool": invocation.tool,
            "action": invocation.action,
            "impact_tier": invocation.impact_tier,
            "state_changing": invocation.state_changing,
            "spends": spends,
            "amount_valid": amount is not None,
            "amount_cad": _decimal(charged),
        },
        "counters": {
            "calls": counters.calls,
            "spend_cad": _decimal(counters.spend_cad),
            "state_changes": counters.state_changes,
            "tools_used": sorted(counters.tools_used),
        },
        "projected": {
            "calls": counters.calls + 1,
            "spend_cad": _decimal(min(counters.spend_cad + charged, MAX_AMOUNT)),
            "state_changes": counters.state_changes + (1 if invocation.state_changing else 0),
        },
        "argument_rules": {"satisfied": not violations, "violations": violations},
        "effective_tier": effective_tier(mandate, invocation),
        "risk": risk,
    }


def _evaluate(policy: Policy, action: str, principal: str, resource: str, context: dict[str, Any]) -> Any:
    request = {
        "principal": _uid("Agent", principal),
        "action": _uid("Action", action),
        "resource": _uid("Tool", resource),
        "context": context,
    }
    return cedarpy.is_authorized(request, policy.policy_set, [], schema=policy.schema)


def decide(
    mandate: dict[str, Any],
    agent_record: dict[str, Any],
    invocation: Invocation,
    counters: Counters,
    risk_signals: dict[str, Any],
    policy: Policy,
) -> Decision:
    """Evaluate one invocation. Pure and deterministic; see the module docstring."""
    rules = (mandate.get("argument_rules") or {}).get(invocation.tool, {})
    violations = evaluate_argument_rules(rules, invocation.args)
    context = _context(mandate, agent_record, invocation, counters, risk_signals, violations)
    agent_id = agent_record["agent_id"]

    def decision(result: Result, rules_fired: tuple[str, ...]) -> Decision:
        return Decision(result, rules_fired, policy.version, risk_signals)

    invoke = _evaluate(policy, "invoke", agent_id, invocation.tool, context)
    if invoke.diagnostics.errors:
        return decision("deny", (EVALUATION_ERROR_RULE,))
    reasons = tuple(sorted(invoke.diagnostics.reasons))
    if invoke.decision != cedarpy.Decision.Allow:
        if not reasons:
            return decision("deny", (DEFAULT_DENY_RULE,))
        detail = tuple(violations) if ARGUMENT_RULE_ID in reasons else ()
        return decision("deny", reasons + detail)
    approval = _evaluate(policy, "require_approval", agent_id, invocation.tool, context)
    if approval.diagnostics.errors:
        return decision("deny", (EVALUATION_ERROR_RULE,))
    if approval.decision == cedarpy.Decision.Allow:
        return decision("escalate", tuple(sorted(approval.diagnostics.reasons)))
    return decision("allow", reasons)
