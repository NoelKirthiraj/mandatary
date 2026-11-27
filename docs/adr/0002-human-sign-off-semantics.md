# ADR 0002: Human sign-off semantics

Status: accepted, milestone 3
Date: 2026-11-27

## Context

Sections 5.4 and 6.6 of the whitepaper say that on escalate the gateway suspends the invocation, routes an approval request by impact tier with a timeout and fallback, and records the approver's decision as a signed evidence event. They leave open how suspension works over HTTP, what happens between approval and execution, who may approve, and what a fallback may be. Invariant 2 fixes the inputs of a policy decision; invariant 6 forbids anything inside an agent runtime from marking an action approved.

## Decision

1. **Suspension is asynchronous.** An escalated invocation returns 202 with an `approval_id` and a deadline. The agent polls `GET /v1/invoke/{approval_id}` with its task token and a DPoP proof. Holding the agent's HTTP request open would tie approval latency, which may be an hour, to connection lifetimes.
2. **The gateway executes the approved call.** It stores the exact arguments with the approval. On approval it executes that call once, through the normal exchange path. The agent cannot substitute different arguments after approval, and the signature binds their digest.
3. **Approval does not enter the policy decision.** Before executing, the gateway re-evaluates the policy with the task's current counters. A deny now, such as a spend limit reached by another call while this one waited, prevails over the approval and is recorded as a `decision` event. A re-check that escalates again, which is the expected case, is satisfied by the approval and is not recorded a second time. Approval is therefore never an input to the pure decision function.
4. **Approvers are registered keys.** An approver is registered with a public key and the highest tier they may approve. Each decision is an ES256 JWS over a payload naming the approval, task, mandate, tool, argument digest, decision, approver and gateway. That JWS is the `sig` of the `approval` evidence event. The queue is read with a one-minute assertion signed by the same key. In the console the key is held in WebCrypto, non-extractable and only for the session. An approver may not approve a task whose principal they are.
5. **Fallback is deny only.** Approval policies (core `approval/default`, or a pack's `approval.json`) set a timeout, fallback and minimum approver tier for tiers 3 and 4. The only fallback offered is `deny`: an unanswered request never proceeds. Escalations from rules at tier 2 are routed at tier 3.
6. **Every resolution is signed.** Decisions no human makes are signed by the gateway's key: timeouts, as approver `system:approval-timeout`, and admin kills. A refused but authenticated approval attempt (wrong call, stale, insufficient tier, self-approval) is recorded as a `decision` event labelled `approval-checks@m3`, following ADR 0001.
7. **Kill is a gateway operation.** The admin or any registered approver may kill a running task. The `revocation` event is written first; the task's state then changes and every pending approval resolves as `killed`. The next call with the task token fails with `task-not-active`. Revocation of descendant tasks arrives with delegation in milestone 4.

## Consequences

An auditor can check every approval against the approver's registered key and see the exact call it authorized; `mandatary verify` does this by default and fails on any signature that does not check out. Approvals cannot override limits or policy. The agent needs to poll, which `AgentClient.wait()` wraps. Principal-initiated kill needs an authenticated principal session and is deferred to milestone 5.
