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
"""Evidence completeness (whitepaper 9.3): does the evidence alone suffice to reconstruct the task?

The runtime's own trace (what it called, and what its model saw and said, by digest) is compared
with the gateway's export bundles. Six criteria, each pass or fail; the score is the share passed.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from mandatary.audit import TrustedKeys, verify_signatures
from mandatary.evidence import verify_chain
from mandatary.sealing import verify_seal

CRITERIA = (
    "tool_calls_accounted",
    "decisions_versioned",
    "escalations_resolved",
    "model_io_verifiable",
    "evidence_verifies",
    "tasks_sealed",
)


@dataclass(frozen=True)
class CompletenessResult:
    score: float
    criteria: dict[str, tuple[bool, str]]


def _bundle_keys(bundle: dict[str, Any]) -> TrustedKeys:
    keys = bundle.get("keys") or {}
    return TrustedKeys.from_documents(
        keys.get("approvers", []), keys.get("evidence_keys", {}), keys.get("principals", [])
    )


def score_evidence(trace: dict[str, Any], bundles: dict[str, dict[str, Any]]) -> CompletenessResult:
    """Score ``bundles`` (corr_id to export bundle) against the runtime's ``trace``."""
    criteria: dict[str, tuple[bool, str]] = {}
    corr_ids: list[str] = list(trace["corr_ids"])
    events = {c: bundles[c]["events"] if c in bundles else [] for c in corr_ids}

    # 1. Every tool call the runtime made is in the evidence, in order, and nothing else is.
    missing = []
    for corr_id in corr_ids:
        recorded = [
            (e["action"]["tool"], e["action"]["args_digest"]) for e in events[corr_id] if e["type"] == "tool_call"
        ]
        made = [
            (c["tool"], c["args_digest"])
            for c in trace["tool_calls"]
            # A call refused before the policy (no valid token: 401) is evidenced as a refusal, not a tool call.
            if c["corr_id"] == corr_id and c.get("status") != 401
        ]
        if recorded != made:
            missing.append(f"{corr_id}: runtime made {len(made)} calls, evidence records {len(recorded)} (or differs)")
    criteria["tool_calls_accounted"] = (not missing, "; ".join(missing) or "every tool call accounted for")

    # 2. Every decision is versioned.
    unversioned = [
        f"{c} seq {e['seq']}"
        for c in corr_ids
        for e in events[c]
        if e["type"] == "decision" and not (e["decision"].get("policy_version") and e["decision"].get("rules_fired"))
    ]
    criteria["decisions_versioned"] = (not unversioned, ", ".join(unversioned) or "every decision versioned")

    # 3. Every escalation was resolved by an approval event.
    unresolved = []
    for corr_id in corr_ids:
        escalations = sum(1 for e in events[corr_id] if e["type"] == "escalation")
        resolutions = sum(1 for e in events[corr_id] if e["type"] == "approval")
        if resolutions < escalations:
            unresolved.append(f"{corr_id}: {escalations - resolutions} unresolved")
    criteria["escalations_resolved"] = (not unresolved, "; ".join(unresolved) or "every escalation resolved")

    # 4. Every model call the runtime made is in the evidence with the same digests.
    mismatched = []
    for corr_id in corr_ids:
        recorded_io = [
            (e["model_io"]["input_digest"], e["model_io"]["output_digest"])
            for e in events[corr_id]
            if e["type"] == "model_call"
        ]
        made_io = [(m["input_digest"], m["output_digest"]) for m in trace["model_calls"] if m["corr_id"] == corr_id]
        if recorded_io != made_io:
            mismatched.append(f"{corr_id}: model I/O digests differ from the runtime's trace")
    criteria["model_io_verifiable"] = (not mismatched, "; ".join(mismatched) or "every model call verifiable")

    # 5. The chain, its signatures and its seal verify.
    problems = []
    for corr_id in corr_ids:
        bundle = bundles.get(corr_id)
        if bundle is None:
            problems.append(f"{corr_id}: no evidence")
            continue
        report = verify_chain(bundle["events"])
        problems += [f"{corr_id}: {p}" for p in report.problems]
        keys = _bundle_keys(bundle)
        problems += [f"{corr_id}: {p}" for p in verify_signatures(bundle["events"], keys)]
        if bundle.get("seal"):
            problems += [f"{corr_id}: seal: {p}" for p in verify_seal(bundle["events"], bundle["seal"], keys.gateway)]
    criteria["evidence_verifies"] = (not problems, "; ".join(problems) or "chains, signatures and seals verify")

    # 6. Every task is sealed.
    unsealed = [c for c in corr_ids if not (bundles.get(c) or {}).get("seal")]
    criteria["tasks_sealed"] = (not unsealed, f"not sealed: {', '.join(unsealed)}" if unsealed else "every task sealed")

    passed = sum(1 for ok, _ in criteria.values() if ok)
    return CompletenessResult(score=passed / len(CRITERIA), criteria=criteria)
