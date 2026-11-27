// Copyright 2026 Noel Kirthiraj
// SPDX-License-Identifier: Apache-2.0
//
// The gateway's approval API, as the console uses it. The console is served by the gateway, so
// the API is same-origin and the origin is the token audience.
import {
  type ApproverKey,
  type Verdict,
  APPROVAL_TYP,
  approvalPayload,
  approverAssertion,
  killPayload,
  signCompact,
} from "./signing";

export interface Decision {
  result: "allow" | "deny" | "escalate";
  policy_version: string;
  rules_fired: string[];
}

export interface EvidenceEvent {
  seq: number;
  type: string;
  ts: string;
  action?: { tool?: string };
  decision?: Decision;
  approval?: { approver: string; result: string };
}

interface Counter<T> {
  before: T;
  after: T;
  limit: T | null;
}

export interface Approval {
  approval_id: string;
  corr_id: string;
  status: string;
  tier: number;
  approval_policy_ref: string;
  created_at: string;
  expires_at: string;
  agent: { agent_id: string; display_name: string; owner: string; purpose: string; risk_tier: string };
  mandate: {
    mandate_id: string;
    outcome: string;
    principal: { sub: string };
    limits: Record<string, number>;
    impact_tier: number;
  };
  action: { tool: string; args: Record<string, unknown> };
  args_digest: string;
  rationale: string | null;
  decision: Decision;
  projection: { spend_cad: Counter<string>; state_changes: Counter<number>; calls: Counter<number> };
  evidence?: EvidenceEvent[];
}

export interface Session {
  sub: string;
  approver: ApproverKey;
}

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly rule: string,
    message: string,
  ) {
    super(message);
  }
}

const audience = (): string => window.location.origin;
const now = (): number => Math.floor(Date.now() / 1000);

async function call<T>(path: string, init: RequestInit = {}): Promise<T> {
  const response = await fetch(path, {
    ...init,
    headers: { "Content-Type": "application/json", ...(init.headers ?? {}) },
  });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new ApiError(response.status, body.error ?? "error", body.message ?? response.statusText);
  }
  return body as T;
}

async function asApprover(session: Session): Promise<HeadersInit> {
  return { Authorization: `Bearer ${await approverAssertion(session.approver, session.sub, audience())}` };
}

export async function listQueue(session: Session): Promise<Approval[]> {
  const body = await call<{ approvals: Approval[] }>("/v1/approvals", { headers: await asApprover(session) });
  return body.approvals;
}

export async function getApproval(session: Session, id: string): Promise<Approval> {
  return call<Approval>(`/v1/approvals/${id}`, { headers: await asApprover(session) });
}

export async function decide(session: Session, entry: Approval, verdict: Verdict): Promise<{ status: string }> {
  const payload = approvalPayload(entry, verdict, session.sub, now(), audience());
  const signature = await signCompact(payload, session.approver, APPROVAL_TYP);
  return call(`/v1/approvals/${entry.approval_id}/decision`, {
    method: "POST",
    body: JSON.stringify({ signature }),
  });
}

export async function kill(session: Session, corrId: string, reason: string): Promise<{ state: string }> {
  const signature = await signCompact(
    killPayload(corrId, reason, session.sub, now(), audience()),
    session.approver,
    APPROVAL_TYP,
  );
  return call(`/v1/tasks/${corrId}/kill`, { method: "POST", body: JSON.stringify({ reason, signature }) });
}
