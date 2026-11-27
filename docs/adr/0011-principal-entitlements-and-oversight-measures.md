# ADR 0011: Principal entitlements and per-tier oversight measures

Status: accepted, milestone 8
Date: 2026-11-27

## Context

A review of the implementation against the whitepaper before v0.1.0 found two claims the code did not back.

- **Principal entitlements.** Sections 5.2 and 6.2 say the issuer confirms that a mandate requests nothing the principal's own entitlement does not include, and R5 bounds the effective permission at every hop by the intersection of the grant and the delegating principal's entitlement. The gateway enforced that bound from agent to subagent (the parent mandate) but had no notion of what a principal may grant: any registered principal could grant any tool in the agent's manifest, with any limits.
- **Oversight measures.** Section 9.4 asks for the approval rate and median time-to-decision by impact tier, to make consent fatigue observable, and the distribution of delegation depth. The E-23 inventory reported approval counts and the maximum depth only.

## Decision

1. **Every principal has an entitlement.** `POST /v1/principals` requires `entitlement: {tools, limits?}`, where `limits` may set ceilings on `max_calls`, `max_spend_cad` and `max_state_changes`. It is stored per principal subject (`principals` table, migration 0007), not per key: a further key for the same subject must bring the same entitlement (key rotation), and `PUT /v1/principals/{sub}/entitlement` changes it. `GET /v1/principals` lists it with each key.
2. **The issuer refuses a root mandate beyond it.** After the manifest and tool-registry checks, a mandate whose permitted tools are not all in the signer's entitlement is refused with `principal-entitlement-exceeded`; one whose limit exceeds a ceiling, or omits a limit that has a ceiling (no limit is unbounded), with `principal-limit-exceeded`. Both are recorded as `issuer-checks@m1` decisions, as other issuance refusals are (ADR 0001). A delegated mandate is not checked again: it is bounded by its parent, which was bounded here.
3. **Fail closed.** A principal with no entitlement may grant nothing. Principals registered before migration 0007 have none, so their mandates are refused until an entitlement is set.
4. **Entitlement changes apply to the next mandate.** A task already running keeps the mandate it was issued under, as it does when an agent's manifest changes; stopping running tasks is a kill.
5. **Oversight measures by tier.** Each agent's monitoring block in the E-23 inventory adds `approvals_by_tier`, keyed by the tier the request was routed at: requested, approved, rejected, timeout, killed and pending counts, the approval rate (approved over human decisions; timeouts and kills are not human decisions) and the median seconds from escalation to decision over human decisions. An approval later refused by the policy re-check counts as approved, because the human approved. It also adds `delegation_depth`, the agent's tasks by depth. `max_delegation_depth` stays. The inventory schema is extended to match.

## Consequences

- Invariant 1 in `CLAUDE.md` lists three conditions for issuing a task token; the entitlement check is a fourth, for root mandates.
- Every caller that registers a principal now states what that principal may grant: the test fixtures, the examples, the evaluation harness and `scripts/demo.sh`.
- Entitlements are registered by the gateway's administrator. In an institutional deployment they would come from the identity provider or an entitlement system; that integration, like verifying the principal's authentication assurance (ADR 0006), is not part of this release.
- The approval-rate and time-to-decision measures make consent fatigue visible; they do not prevent it (whitepaper section 10).
