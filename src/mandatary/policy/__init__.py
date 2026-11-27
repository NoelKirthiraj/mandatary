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
risk signals, policy). It performs no I/O and reads no clock. Risk signals, including any
derived from a model, enter only as Cedar context attributes; a policy may consult them,
but they cannot produce a decision on their own.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from importlib import resources
from typing import Any, Literal

import cedarpy

from mandatary.canonical import sha256_digest

Result = Literal["allow", "deny", "escalate"]
EVALUATION_ERROR_RULE = "policy-evaluation-error"
DEFAULT_DENY_RULE = "default-deny"


@dataclass(frozen=True)
class Policy:
    """An immutable, versioned policy set. ``version`` is ``<name>@<digest prefix>``."""

    name: str
    text: str
    version: str
    policy_set: Any = field(repr=False, compare=False)


@dataclass(frozen=True)
class Invocation:
    tool: str
    action: str
    args: dict[str, Any]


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


def load_policy(name: str, text: str) -> Policy:
    """Parse Cedar text into a policy set whose policy ids are their ``@id`` annotations."""
    parsed = json.loads(cedarpy.policies_to_json_str(text))
    renamed: dict[str, Any] = {}
    for positional_id, body in parsed["staticPolicies"].items():
        rule_id = body.get("annotations", {}).get("id")
        if not rule_id:
            raise ValueError(f"policy {positional_id} in {name} has no @id annotation")
        if rule_id in renamed:
            raise ValueError(f"duplicate @id {rule_id} in {name}")
        renamed[rule_id] = body
    parsed["staticPolicies"] = renamed
    version = f"{name}@{sha256_digest(text.encode('utf-8'))[7:19]}"
    return Policy(name=name, text=text, version=version, policy_set=cedarpy.PolicySet.from_json_str(json.dumps(parsed)))


def builtin_policy(name: str = "m1-baseline") -> Policy:
    text = resources.files("mandatary.policy").joinpath(f"policies/{name}.cedar").read_text("utf-8")
    return load_policy(name, text)


def _entity_uid(kind: str, ident: str) -> str:
    return f"{kind}::{json.dumps(ident)}"


def decide(
    mandate: dict[str, Any],
    agent_record: dict[str, Any],
    invocation: Invocation,
    counters: dict[str, int | float],
    risk_signals: dict[str, Any],
    policy: Policy,
) -> Decision:
    """Evaluate one invocation. Pure and deterministic; see the module docstring."""
    context = {
        "mandate": {
            "mandate_id": mandate["mandate_id"],
            "permitted_tools": list(mandate["permitted_tools"]),
            "impact_tier": mandate["impact_tier"],
        },
        "agent": {
            "agent_id": agent_record["agent_id"],
            "tool_manifest": list(agent_record["config"]["tool_manifest"]),
            "risk_tier": agent_record["risk_tier"],
        },
        "invocation": {"tool": invocation.tool, "action": invocation.action},
        "counters": {k: int(v) for k, v in counters.items()},
        "risk": risk_signals,
    }
    request = {
        "principal": _entity_uid("Agent", agent_record["agent_id"]),
        "action": _entity_uid("Action", "invoke"),
        "resource": _entity_uid("Tool", invocation.tool),
        "context": context,
    }
    outcome = cedarpy.is_authorized(request, policy.policy_set, [])
    if outcome.diagnostics.errors:
        return Decision("deny", (EVALUATION_ERROR_RULE,), policy.version, risk_signals)
    reasons = tuple(sorted(outcome.diagnostics.reasons))
    if outcome.decision == cedarpy.Decision.Allow:
        return Decision("allow", reasons, policy.version, risk_signals)
    return Decision("deny", reasons or (DEFAULT_DENY_RULE,), policy.version, risk_signals)
