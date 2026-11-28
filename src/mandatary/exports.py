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
"""Registry and evidence exports (whitepaper 5.1, 5.5, 9.4; requirement R13).

- The **E-23 model inventory**: every agent with its owner, risk rating, approval, validation,
  configuration, lineage and operational measures from the evidence log. It conforms to
  ``schemas/exports/e23_inventory.schema.json``.
- A **CycloneDX 1.7 AI bill of materials** per agent: the model, the system prompt and retrieval
  corpus as hashed data, the routing and gateway policies, and the tools it may call as services.

Neither export carries argument values, tool results or key material.
"""

from __future__ import annotations

import statistics
import uuid
from collections import Counter
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from mandatary import __version__
from mandatary.canonical import isoformat, utc_now
from mandatary.config import Settings
from mandatary.db import AgentRow, ApprovalRow, EvidenceRow, TaskRow, ToolRow
from mandatary.execution import aware
from mandatary.policy import Policy

CYCLONEDX_VERSION = "1.7"


def _approvals_by_tier(session: Session, agent_id: str) -> dict[str, dict[str, Any]]:
    """Whitepaper 9.4: approval rate and median time-to-decision, by the tier a request was routed at.

    The rate is the share of human decisions that approved; timeouts and kills are not human
    decisions. An approval the policy re-check then refused (``denied``) was still approved by the
    human. The median runs from escalation to decision, in seconds, over human decisions only.
    """
    tiers: dict[int, dict[str, Any]] = {}
    for row in session.scalars(select(ApprovalRow).where(ApprovalRow.agent_id == agent_id)):
        tier = tiers.setdefault(
            row.tier,
            {"requested": 0, "approved": 0, "rejected": 0, "timeout": 0, "killed": 0, "pending": 0, "_seconds": []},
        )
        tier["requested"] += 1
        status = "approved" if row.status == "denied" else row.status
        tier[status] += 1
        if status in ("approved", "rejected") and row.resolved_at is not None:
            tier["_seconds"].append((aware(row.resolved_at) - aware(row.created_at)).total_seconds())
    out: dict[str, dict[str, Any]] = {}
    for number, tier in sorted(tiers.items()):
        seconds = tier.pop("_seconds")
        decided = tier["approved"] + tier["rejected"]
        tier["approval_rate"] = round(tier["approved"] / decided, 4) if decided else None
        tier["median_seconds_to_decision"] = float(statistics.median(seconds)) if seconds else None
        out[str(number)] = tier
    return out


def _events_by_agent(session: Session) -> dict[str, list[dict[str, Any]]]:
    """The evidence log read once, grouped by agent, so the inventory is linear in its size."""
    grouped: dict[str, list[dict[str, Any]]] = {}
    for event in session.scalars(select(EvidenceRow.event)):
        grouped.setdefault(str(event.get("agent_id")), []).append(event)
    return grouped


def _monitoring(session: Session, agent_id: str, events: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    states = Counter(
        dict(
            session.execute(
                select(TaskRow.state, func.count()).where(TaskRow.agent_id == agent_id).group_by(TaskRow.state)
            ).all()
        )
    )
    depth = session.scalar(select(func.max(TaskRow.depth)).where(TaskRow.agent_id == agent_id))
    depths = session.execute(
        select(TaskRow.depth, func.count()).where(TaskRow.agent_id == agent_id).group_by(TaskRow.depth)
    ).all()
    decisions: Counter[str] = Counter()
    denials: Counter[str] = Counter()
    approvals: Counter[str] = Counter()
    kills = 0
    last: str | None = None
    if events is None:
        events = _events_by_agent(session).get(agent_id, [])
    for event in events:
        last = max(last, event["ts"]) if last else event["ts"]
        if event["type"] == "decision":
            decisions[event["decision"]["result"]] += 1
            if event["decision"]["result"] == "deny":
                denials.update(event["decision"]["rules_fired"])
        elif event["type"] == "approval":
            approvals[event["approval"]["result"]] += 1
        elif event["type"] == "revocation":
            kills += 1
    return {
        "tasks": {
            "total": sum(states.values()),
            "active": states.get("active", 0),
            "closed": states.get("closed", 0),
            "killed": states.get("killed", 0),
            "expired": states.get("expired", 0),
        },
        "decisions": {k: decisions.get(k, 0) for k in ("allow", "deny", "escalate")},
        "deny_rate_by_rule": dict(sorted(denials.items())),
        "approvals": {k: approvals.get(k, 0) for k in ("approved", "rejected", "timeout", "killed")},
        "kills": kills,
        "max_delegation_depth": int(depth or 0),
        "delegation_depth": {str(d): int(n) for d, n in sorted(depths)},
        "approvals_by_tier": _approvals_by_tier(session, agent_id),
        "last_activity": last,
    }


def e23_inventory(session: Session, settings: Settings, policy: Policy) -> dict[str, Any]:
    models = []
    by_agent = _events_by_agent(session)
    for row in session.scalars(select(AgentRow).order_by(AgentRow.agent_id)):
        record = row.record
        config = record["config"]
        approval = record.get("approval") or {}
        model: dict[str, Any] = {
            "model_id": record["agent_id"],
            "name": record["display_name"],
            "owner": record["owner"],
            "purpose": record["purpose"],
            "risk_rating": record["risk_tier"],
            "lifecycle_state": record["lifecycle_state"],
            "approval": {"status": "approved" if record["lifecycle_state"] == "approved" else "pending", **approval},
            "validation": record.get("validation") or {"status": "pending"},
            "configuration": {
                "digest": record["config_digest"],
                "model": config["model"],
                "tool_manifest": config["tool_manifest"],
                "system_prompt_digest": config["system_prompt_digest"],
                "routing_policy_version": config["routing_policy_version"],
                **({"retrieval_corpus": config["retrieval_corpus"]} if "retrieval_corpus" in config else {}),
            },
            "workload_identity": record["workload_identity"],
            "lineage": record.get("lineage", []),
            "monitoring": _monitoring(session, record["agent_id"], by_agent.get(record["agent_id"], [])),
        }
        models.append(model)
    return {
        "generated_at": isoformat(utc_now()),
        "gateway": settings.issuer,
        "policy_version": policy.version,
        "models": models,
    }


def _hex(digest: str) -> str:
    return digest.removeprefix("sha256:")


def aibom(session: Session, settings: Settings, policy: Policy, agent_id: str) -> dict[str, Any] | None:
    row = session.get(AgentRow, agent_id)
    if row is None:
        return None
    record, config = row.record, row.record["config"]
    model_ref, prompt_ref, policy_ref = f"{agent_id}#model", f"{agent_id}#system-prompt", f"{agent_id}#policy"
    routing_ref = f"{agent_id}#routing-policy"
    model_info = config["model"]
    model: dict[str, Any] = {
        "type": "machine-learning-model",
        "bom-ref": model_ref,
        "name": model_info["id"],
        "supplier": {"name": model_info["provider"]},
    }
    if model_info.get("version"):
        model["version"] = model_info["version"]
    components: list[dict[str, Any]] = [
        model,
        {
            "type": "data",
            "bom-ref": prompt_ref,
            "name": "system-prompt",
            "description": "The agent's approved system prompt, recorded by digest only",
            "hashes": [{"alg": "SHA-256", "content": _hex(config["system_prompt_digest"])}],
        },
        {
            "type": "data",
            "bom-ref": routing_ref,
            "name": "routing-policy",
            "version": config["routing_policy_version"],
        },
        {
            "type": "data",
            "bom-ref": policy_ref,
            "name": "policy",
            "version": policy.version,
            "description": f"Gateway policy pack {policy.name} (Cedar), enforced on every call",
        },
    ]
    refs = [model_ref, prompt_ref, routing_ref, policy_ref]
    corpus = config.get("retrieval_corpus")
    if corpus:
        corpus_ref = f"{agent_id}#retrieval-corpus"
        components.append(
            {
                "type": "data",
                "bom-ref": corpus_ref,
                "name": corpus.get("id", "retrieval-corpus"),
                **({"version": corpus["version"]} if corpus.get("version") else {}),
            }
        )
        refs.append(corpus_ref)
    services = []
    for tool_id in config["tool_manifest"]:
        tool = session.get(ToolRow, tool_id)
        service: dict[str, Any] = {"bom-ref": f"{agent_id}#tool:{tool_id}", "name": tool_id, "authenticated": True}
        if tool is not None:
            service["endpoints"] = [tool.audience]
            service["properties"] = [
                {"name": "mandatary:impact_tier", "value": str(tool.impact_tier)},
                {"name": "mandatary:state_changing", "value": str(tool.state_changing).lower()},
            ]
        services.append(service)
        refs.append(service["bom-ref"])
    return {
        "bomFormat": "CycloneDX",
        "specVersion": CYCLONEDX_VERSION,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": isoformat(utc_now()),
            "tools": {"components": [{"type": "application", "name": "mandatary", "version": __version__}]},
            "component": {
                "type": "application",
                "bom-ref": agent_id,
                "name": record["display_name"],
                "description": record["purpose"],
                "version": record["config_digest"],
                "properties": [
                    {"name": "mandatary:owner", "value": record["owner"]},
                    {"name": "mandatary:risk_tier", "value": record["risk_tier"]},
                    {"name": "mandatary:lifecycle_state", "value": record["lifecycle_state"]},
                    {"name": "mandatary:workload_identity", "value": record["workload_identity"]["id"]},
                ],
            },
        },
        "components": components,
        "services": services,
        "dependencies": [{"ref": agent_id, "dependsOn": refs}] + [{"ref": r} for r in refs],
    }
