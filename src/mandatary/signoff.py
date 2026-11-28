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
"""Human sign-off service (whitepaper 5.4, 6.6, 6.7; invariants 6 and 7).

- An escalated call becomes a pending approval, routed by tier, with a deadline from the
  mandate's approval policy. The agent hears 202 and polls.
- An approver's signed decision resolves it. On approval the gateway re-checks the policy
  against the task's current counters and, unless that now denies, executes the exact call.
- A pending approval past its deadline resolves to its fallback, deny, by a gateway-signed event.
- Kill revokes a running task from outside the agent and resolves its pending approvals.

Every resolution is an ``approval`` evidence event carrying a signature, written before the
state it records changes. A signed attempt that is refused (wrong call, stale, insufficient
tier, self-approval) is recorded as a ``decision`` event labelled ``approval-checks@m3``.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from decimal import Decimal
from typing import Any

import httpx2 as httpx
from joserfc.jwk import ECKey
from opentelemetry.trace import Tracer
from sqlalchemy import select
from sqlalchemy.orm import Session

from mandatary import evidence
from mandatary.approvals import (
    ADMIN_APPROVER,
    CASCADE_APPROVER,
    TIMEOUT_APPROVER,
    ApprovalSignatureError,
    approval_payload,
    check_fresh,
    kill_payload,
    sign_approval,
    signer_kid,
    verify_signed_payload,
)
from mandatary.canonical import isoformat, utc_now
from mandatary.config import Settings
from mandatary.db import AgentRow, ApprovalRow, ApproverRow, MandateRow, PrincipalKeyRow, TaskRow, ToolRow
from mandatary.delegation import child_tasks, effective_counters, release_reservation, revoke_unused
from mandatary.execution import Subject, action_record, aware, build_invocation, execute
from mandatary.keys import generate_key, import_key
from mandatary.monitor import risk_signals
from mandatary.policy import Decision, Invocation, Policy, decide, effective_tier, parse_amount
from mandatary.sealing import seal

APPROVAL_CHECKS_VERSION = "approval-checks@m3"


class SignoffError(Exception):
    def __init__(self, status: int, rule: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.rule = rule


@dataclass
class Signoff:
    settings: Settings
    signing_key: ECKey
    policy: Policy
    tool_client: httpx.Client
    clock: Callable[[], datetime]
    tracer: Tracer | None = None
    # The gateway's DPoP key for calling tools (ADR 0013); never the signing key.
    tool_sender_key: ECKey = field(default_factory=generate_key)

    # Opening

    def open(
        self,
        session: Session,
        *,
        subject: Subject,
        mandate: dict[str, Any],
        invocation: Invocation,
        decision: Decision,
        rationale: str | None,
    ) -> ApprovalRow:
        """Record the escalation and suspend the call. The caller commits."""
        approval_policy = self.policy.approval_policies[mandate["approval_policy_ref"]]
        tier = approval_policy.routing_tier(effective_tier(mandate, invocation))
        rule = approval_policy.for_tier(tier)
        now = self.clock()
        # The approval cannot outlive the task: a mandate expires with its task (7.2; ADR 0013).
        task = session.get(TaskRow, subject.corr_id)
        deadline = now + timedelta(seconds=rule.timeout_seconds)
        if task is not None:
            deadline = min(deadline, aware(task.expires_at))
        row = ApprovalRow(
            approval_id=str(uuid.uuid4()),
            corr_id=subject.corr_id,
            mandate_id=subject.mandate_id,
            agent_id=subject.agent_id,
            principal_sub=subject.principal_sub,
            tool=invocation.tool,
            args=invocation.args,
            args_digest=action_record(invocation.tool, invocation.args)["args_digest"],
            rationale=rationale,
            decision=decision.as_evidence(),
            tier=tier,
            min_approver_tier=rule.min_approver_tier,
            approval_policy_ref=approval_policy.ref,
            status="pending",
            created_at=now,
            expires_at=deadline,
        )
        evidence.append(
            session,
            subject.corr_id,
            "escalation",
            subject.agent_id,
            **subject.common(),
            action=action_record(invocation.tool, invocation.args),
            decision=decision.as_evidence(),
        )
        session.add(row)
        return row

    # Reading

    def lock(self, session: Session, approval_id: str) -> ApprovalRow:
        row = session.get(ApprovalRow, approval_id, with_for_update=True)
        if row is None:
            raise SignoffError(404, "approval-unknown", approval_id)
        self.expire_if_due(session, row)
        return row

    def entry(self, session: Session, row: ApprovalRow, *, with_evidence: bool) -> dict[str, Any]:
        """What an approver is shown: mandate, proposed call, rationale, policy evaluation,
        evidence to this point and the projected state change."""
        mandate = session.get(MandateRow, row.mandate_id)
        agent = session.get(AgentRow, row.agent_id)
        task = session.get(TaskRow, row.corr_id)
        tool = session.get(ToolRow, row.tool)
        assert mandate is not None and agent is not None and task is not None
        out: dict[str, Any] = {
            "approval_id": row.approval_id,
            "corr_id": row.corr_id,
            "status": row.status,
            "tier": row.tier,
            "approval_policy_ref": row.approval_policy_ref,
            "created_at": isoformat(aware(row.created_at)),
            "expires_at": isoformat(aware(row.expires_at)),
            "agent": {k: agent.record[k] for k in ("agent_id", "display_name", "owner", "purpose", "risk_tier")},
            "mandate": mandate.mandate,
            "action": {"tool": row.tool, "args": row.args},
            "args_digest": row.args_digest,
            "rationale": row.rationale,
            "decision": row.decision,
            "projection": _projection(task, mandate.mandate, build_invocation(row.tool, tool, row.args)),
        }
        if row.resolution:
            out["resolution"] = {k: v for k, v in row.resolution.items() if k != "result"}
        if with_evidence:
            out["evidence"] = evidence.events_for(session, row.corr_id)
        return out

    def outcome(self, row: ApprovalRow) -> dict[str, Any]:
        """What the agent is told when it polls."""
        out: dict[str, Any] = {
            "approval_id": row.approval_id,
            "corr_id": row.corr_id,
            "status": row.status,
            "decision": row.decision,
            "expires_at": isoformat(aware(row.expires_at)),
        }
        resolution = row.resolution or {}
        if "decision" in resolution:
            out["decision"] = resolution["decision"]
        for key in ("tool_status", "result"):
            if key in resolution:
                out[key] = resolution[key]
        return out

    def queue(self, session: Session, approver: ApproverRow) -> list[dict[str, Any]]:
        self.sweep(session)
        rows = session.scalars(
            select(ApprovalRow)
            .where(ApprovalRow.status == "pending", ApprovalRow.min_approver_tier <= approver.max_tier)
            .order_by(ApprovalRow.created_at)
        )
        return [self.entry(session, row, with_evidence=False) for row in rows]

    # Timeouts

    def expire_if_due(self, session: Session, row: ApprovalRow) -> bool:
        if row.status != "pending" or aware(row.expires_at) > self.clock():
            return False
        self._time_out(session, row)
        return True

    def _time_out(self, session: Session, row: ApprovalRow) -> None:
        payload = approval_payload(
            self._entry_for_signing(row), "timeout", TIMEOUT_APPROVER, int(time.time()), self.settings.issuer
        )
        self._resolve(session, row, "timeout", TIMEOUT_APPROVER, sign_approval(payload, self.signing_key))

    def sweep(self, session: Session) -> int:
        due = session.scalars(
            select(ApprovalRow.approval_id).where(
                ApprovalRow.status == "pending", ApprovalRow.expires_at <= self.clock()
            )
        ).all()
        count = 0
        for approval_id in due:
            row = session.get(ApprovalRow, approval_id, with_for_update=True)
            if row is not None and self.expire_if_due(session, row):
                count += 1
        session.commit()
        return count

    # Deciding

    def decide(self, session: Session, approval_id: str, signature: str) -> dict[str, Any]:
        approver = self._approver_for(session, signature)
        try:
            payload = verify_signed_payload(signature, import_key(approver.jwk))
        except ApprovalSignatureError as exc:
            raise SignoffError(401, exc.rule, str(exc)) from exc
        # Lock order is task, then approval, everywhere (invoke, kill, decide), so a kill racing
        # an approval cannot deadlock against it.
        corr_id = session.scalar(select(ApprovalRow.corr_id).where(ApprovalRow.approval_id == approval_id))
        if corr_id is None:
            raise SignoffError(404, "approval-unknown", approval_id)
        task = session.get(TaskRow, corr_id, with_for_update=True)
        assert task is not None
        row = self.lock(session, approval_id)
        if row.status != "pending":
            session.commit()  # keep a timeout resolved just now
            raise SignoffError(409, "approval-not-pending", f"approval is {row.status}")
        verdict = payload.get("decision")
        expected = approval_payload(
            self._entry_for_signing(row), str(verdict), approver.sub, payload.get("iat", 0), self.settings.issuer
        )
        if verdict not in ("approved", "rejected") or payload != expected:
            self._refuse(session, row, "approval-payload-mismatch")
        try:
            check_fresh(payload)
        except ApprovalSignatureError:
            self._refuse(session, row, "approval-stale")
        if approver.max_tier < row.min_approver_tier:
            self._refuse(session, row, "approver-tier-insufficient")
        if approver.sub == row.principal_sub:
            self._refuse(session, row, "approver-is-principal")

        self._resolve(session, row, str(verdict), approver.sub, signature)
        if verdict == "rejected":
            session.commit()
            return self.outcome(row)
        return self._execute_approved(session, row, task)

    def _execute_approved(self, session: Session, row: ApprovalRow, task: TaskRow) -> dict[str, Any]:
        """Run an approved call. The caller holds the task lock, then the approval lock."""
        mandate = session.get(MandateRow, row.mandate_id)
        agent = session.get(AgentRow, row.agent_id)
        tool = session.get(ToolRow, row.tool)
        assert mandate is not None and agent is not None
        subject = Subject(row.corr_id, row.agent_id, row.principal_sub, row.mandate_id, task.depth)
        invocation = build_invocation(row.tool, tool, row.args)
        refusal: dict[str, Any] | None = None
        if task.state != "active":
            refusal = _check_refusal("task-not-active")
        elif aware(task.expires_at) <= self.clock():
            refusal = _check_refusal("task-expired")
        elif tool is None:
            refusal = _check_refusal("tool-not-registered")
        else:
            counters = effective_counters(session, task)
            signals = risk_signals(session, self.settings, task, utc_now(), row.tool)
            recheck = decide(mandate.mandate, agent.record, invocation, counters, signals, self.policy)
            if recheck.result == "deny":
                refusal = recheck.as_evidence()  # approval never overrides a deny
        if refusal is not None or tool is None:
            # Record the decision that refused the approved call, naming the rule that caused it.
            refusal = refusal or _check_refusal("tool-not-registered")
            evidence.append(
                session,
                row.corr_id,
                "decision",
                row.agent_id,
                **subject.common(),
                action=action_record(row.tool, row.args),
                decision=refusal,
            )
            row.status = "denied"
            row.resolution = {**(row.resolution or {}), "decision": refusal}
            session.commit()
            return self.outcome(row)
        status, result = execute(
            session,
            settings=self.settings,
            signing_key=self.signing_key,
            sender_key=self.tool_sender_key,
            tool_client=self.tool_client,
            subject=subject,
            task=task,
            tool=tool,
            invocation=invocation,
            tracer=self.tracer,
        )
        row.resolution = {**(row.resolution or {}), "tool_status": status, "result": result}
        session.commit()
        return self.outcome(row)

    # Kill

    def kill(self, session: Session, corr_id: str, reason: str, signature: str | None, admin: bool) -> dict[str, Any]:
        if admin:
            actor = ADMIN_APPROVER
            sig = sign_approval(
                kill_payload(corr_id, reason, actor, int(time.time()), self.settings.issuer), self.signing_key
            )
        else:
            if not signature:
                raise SignoffError(401, "approver-unauthenticated", "an admin token or a signed kill is required")
            signer_sub, signer_jwk, is_principal = self._kill_signer(session, signature)
            try:
                payload = verify_signed_payload(signature, import_key(signer_jwk))
                check_fresh(payload)
            except ApprovalSignatureError as exc:
                raise SignoffError(401 if exc.rule == "approver-unauthenticated" else 403, exc.rule, str(exc)) from exc
            if payload != kill_payload(corr_id, reason, signer_sub, payload.get("iat", 0), self.settings.issuer):
                raise SignoffError(403, "approval-payload-mismatch", "the signed kill names a different task or reason")
            if is_principal:
                owner = session.get(TaskRow, corr_id)
                owner_mandate = session.get(MandateRow, owner.mandate_id) if owner else None
                if owner_mandate is None or owner_mandate.mandate["principal"]["sub"] != signer_sub:
                    if owner is not None and owner_mandate is not None:
                        # A verified signer aimed at a known task: the refusal is that task's evidence.
                        evidence.append(
                            session,
                            owner.corr_id,
                            "decision",
                            owner.agent_id,
                            principal_sub=owner_mandate.mandate["principal"]["sub"],
                            mandate_id=owner.mandate_id,
                            depth=owner.depth,
                            decision=_check_refusal("principal-not-accountable"),
                        )
                        session.commit()
                    raise SignoffError(
                        403, "principal-not-accountable", "only the task's own principal may kill it this way"
                    )
            actor, sig = signer_sub, signature
        task = session.get(TaskRow, corr_id, with_for_update=True)
        if task is None:
            raise SignoffError(404, "correlation-unknown", corr_id)
        if task.state != "active":
            raise SignoffError(409, "task-not-active", f"task is {task.state}")
        mandate = session.get(MandateRow, task.mandate_id)
        assert mandate is not None
        subject = Subject(corr_id, task.agent_id, mandate.mandate["principal"]["sub"], task.mandate_id, task.depth)
        killed = {"approver": actor, "result": "killed", "ts": isoformat(self.clock()), "sig": sig}
        # Evidence first, then the revocation takes effect (invariants 3 and 7).
        evidence.append(session, corr_id, "revocation", task.agent_id, **subject.common(), approval=killed)
        task.state = "killed"
        pending = session.scalars(
            select(ApprovalRow).where(ApprovalRow.corr_id == corr_id, ApprovalRow.status == "pending").with_for_update()
        ).all()
        for row in pending:
            self._resolve(session, row, "killed", actor, sig)
        descendants = self._cascade(session, corr_id)
        release_reservation(session, task)
        seal(session, corr_id, "killed", self.signing_key, self.clock())
        session.commit()
        return {
            "corr_id": corr_id,
            "state": task.state,
            "killed_by": actor,
            "approvals_killed": len(pending),
            "descendants_killed": descendants,
        }

    def _cascade(self, session: Session, corr_id: str) -> int:
        """Revoke every descendant of a killed task (invariant 5): unused child mandates, and the
        running tasks of children and their children. Each descendant's chain records a revocation
        signed by the gateway, naming the ancestor whose kill caused it. Locks go parent, then child."""
        revoke_unused(session, corr_id)
        killed = 0
        for child in child_tasks(session, corr_id):
            if child.state == "active":
                mandate = session.get(MandateRow, child.mandate_id)
                assert mandate is not None
                subject = Subject(
                    child.corr_id, child.agent_id, mandate.mandate["principal"]["sub"], child.mandate_id, child.depth
                )
                payload = kill_payload(
                    child.corr_id,
                    f"ancestor task {corr_id} was killed",
                    CASCADE_APPROVER,
                    int(time.time()),
                    self.settings.issuer,
                    caused_by=corr_id,
                )
                sig = sign_approval(payload, self.signing_key)
                block = {"approver": CASCADE_APPROVER, "result": "killed", "ts": isoformat(self.clock()), "sig": sig}
                evidence.append(
                    session, child.corr_id, "revocation", child.agent_id, **subject.common(), approval=block
                )
                child.state = "killed"
                pending = session.scalars(
                    select(ApprovalRow)
                    .where(ApprovalRow.corr_id == child.corr_id, ApprovalRow.status == "pending")
                    .with_for_update()
                ).all()
                for row in pending:
                    self._resolve(session, row, "killed", CASCADE_APPROVER, sig)
                killed += 1
                deeper = self._cascade(session, child.corr_id)
                killed += deeper
                release_reservation(session, child)
                seal(session, child.corr_id, "killed", self.signing_key, self.clock())
            else:
                killed += self._cascade(session, child.corr_id)
        return killed

    # Expiry

    def expire_tasks(self, session: Session) -> int:
        """End every active task whose token has expired (ADR 0013). Returns how many.

        The gateway records the expiry, times out any approval still pending, returns the unused
        reservation to the parent and seals the chain. Deepest first, so a child ends before
        its parent; the lock order is task, then approvals.
        """
        now = self.clock()
        due = (
            session.execute(
                select(TaskRow.corr_id)
                .where(TaskRow.state == "active", TaskRow.expires_at <= now)
                .order_by(TaskRow.depth.desc())
            )
            .scalars()
            .all()
        )
        count = 0
        for corr_id in due:
            task = session.get(TaskRow, corr_id, with_for_update=True)
            if task is None or task.state != "active" or aware(task.expires_at) > now:
                continue
            pending = session.scalars(
                select(ApprovalRow)
                .where(ApprovalRow.corr_id == corr_id, ApprovalRow.status == "pending")
                .with_for_update()
            ).all()
            for row in pending:
                self._time_out(session, row)
            mandate = session.get(MandateRow, task.mandate_id)
            assert mandate is not None
            subject = Subject(corr_id, task.agent_id, mandate.mandate["principal"]["sub"], task.mandate_id, task.depth)
            evidence.append(session, corr_id, "task_expired", task.agent_id, **subject.common())
            task.state = "expired"
            release_reservation(session, task)
            seal(session, corr_id, "expired", self.signing_key, now)
            session.commit()
            count += 1
        return count

    # Close

    def close(self, session: Session, task: TaskRow, summary: str | None) -> dict[str, Any]:
        """The agent ends its own task. The caller holds the task lock (task, then approvals)."""
        if session.scalar(
            select(TaskRow.corr_id).where(TaskRow.parent_corr_id == task.corr_id, TaskRow.state == "active")
        ):
            raise SignoffError(409, "descendants-active", "close every subagent's task first")
        if session.scalar(
            select(ApprovalRow.approval_id).where(ApprovalRow.corr_id == task.corr_id, ApprovalRow.status == "pending")
        ):
            raise SignoffError(409, "approvals-pending", "the task has calls awaiting approval")
        mandate = session.get(MandateRow, task.mandate_id)
        assert mandate is not None
        subject = Subject(task.corr_id, task.agent_id, mandate.mandate["principal"]["sub"], task.mandate_id, task.depth)
        # Evidence first, then the state change, then the seal over the finished chain.
        evidence.append(session, task.corr_id, "task_closed", task.agent_id, **subject.common())
        task.state = "closed"
        task.close_summary = summary
        release_reservation(session, task)
        token = seal(session, task.corr_id, "closed", self.signing_key, self.clock())
        session.commit()
        return {"corr_id": task.corr_id, "state": "closed", "seal": token}

    # Internals

    def _kill_signer(self, session: Session, signature: str) -> tuple[str, dict[str, Any], bool]:
        """Who signed a kill: a registered approver, or a registered principal (by mandate key)."""
        try:
            kid = signer_kid(signature)
        except ApprovalSignatureError as exc:
            raise SignoffError(401, exc.rule, str(exc)) from exc
        approver = session.get(ApproverRow, kid)
        if approver is not None:
            return approver.sub, approver.jwk, False
        principal = session.get(PrincipalKeyRow, kid)
        if principal is not None:
            return principal.sub, principal.jwk, True
        raise SignoffError(
            401, "approver-unauthenticated", "the signing key is not a registered approver's or principal's"
        )

    def _approver_for(self, session: Session, signature: str) -> ApproverRow:
        try:
            kid = signer_kid(signature)
        except ApprovalSignatureError as exc:
            raise SignoffError(401, exc.rule, str(exc)) from exc
        approver = session.get(ApproverRow, kid)
        if approver is None:
            raise SignoffError(401, "approver-unauthenticated", "the signing key is not a registered approver's")
        return approver

    def _depth(self, session: Session, row: ApprovalRow) -> int:
        task = session.get(TaskRow, row.corr_id)
        return task.depth if task is not None else 0

    def _entry_for_signing(self, row: ApprovalRow) -> dict[str, Any]:
        return {
            "approval_id": row.approval_id,
            "corr_id": row.corr_id,
            "mandate": {"mandate_id": row.mandate_id},
            "action": {"tool": row.tool},
            "args_digest": row.args_digest,
        }

    def _resolve(self, session: Session, row: ApprovalRow, result: str, approver: str, sig: str) -> None:
        now = self.clock()
        block = {"approver": approver, "result": result, "ts": isoformat(now), "sig": sig}
        evidence.append(
            session,
            row.corr_id,
            "approval",
            row.agent_id,
            principal_sub=row.principal_sub,
            mandate_id=row.mandate_id,
            depth=self._depth(session, row),
            action=action_record(row.tool, row.args),
            approval=block,
        )
        row.status = result
        row.resolved_at = now
        row.resolution = {"approver": approver, "result_by": result}

    def _refuse(self, session: Session, row: ApprovalRow, rule: str) -> None:
        evidence.append(
            session,
            row.corr_id,
            "decision",
            row.agent_id,
            principal_sub=row.principal_sub,
            mandate_id=row.mandate_id,
            depth=self._depth(session, row),
            action=action_record(row.tool, row.args),
            decision=_check_refusal(rule),
        )
        session.commit()
        raise SignoffError(403, rule, f"approval refused: {rule}")


def _check_refusal(rule: str) -> dict[str, Any]:
    """A deny made by the sign-off service itself, outside the policy decision point (ADR 0001)."""
    return {"result": "deny", "policy_version": APPROVAL_CHECKS_VERSION, "rules_fired": [rule]}


def _projection(task: TaskRow, mandate: dict[str, Any], invocation: Invocation) -> dict[str, Any]:
    limits = mandate.get("limits") or {}
    spend_before = Decimal(task.spend_cents) / 100
    amount = parse_amount(invocation.args.get(invocation.spend_arg)) if invocation.spend_arg else Decimal(0)
    spend_after = spend_before + (amount or Decimal(0))

    def limit(key: str) -> Any:
        return str(limits[key]) if key == "max_spend_cad" and key in limits else limits.get(key)

    return {
        "spend_cad": {"before": f"{spend_before:.2f}", "after": f"{spend_after:.2f}", "limit": limit("max_spend_cad")},
        "state_changes": {
            "before": task.state_changes,
            "after": task.state_changes + (1 if invocation.state_changing else 0),
            "limit": limit("max_state_changes"),
        },
        "calls": {"before": task.calls, "after": task.calls + 1, "limit": limit("max_calls")},
    }
