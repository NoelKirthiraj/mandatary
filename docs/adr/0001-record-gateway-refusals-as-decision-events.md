# ADR 0001: Record gateway refusals as decision events

Status: accepted, milestone 1
Date: 2026-11-27

## Context

Section 6 of the whitepaper describes decision events as the output of the policy decision point. The gateway also refuses requests before the policy decision point runs, for reasons the policy cannot judge: a mandate signature that does not verify, a workload identity or configuration digest that does not match the registry, a manifest that does not cover the mandate, or a DPoP proof bound to a different key. Requirement R10 asks that every identity assertion and access decision be recorded. Threat scenarios in section 9.1 (replayed token, impersonation, forged mandate) need evidence that the refusal happened and why.

The evidence_event schema has no event type for a refusal outside the policy decision point, and CLAUDE.md forbids adding fields without an ADR.

## Decision

The gateway records each such refusal as a `decision` event with `result: "deny"`, `rules_fired` naming the failed check (for example `mandate-signature-invalid` or `token-sender-mismatch`) and `policy_version: "issuer-checks@m1"`.

- A refused token request is recorded under a fresh correlation identifier, returned to the caller in the error body. No task, mandate or token record is created.
- A refused invocation whose task token verifies is recorded in that task's correlation.
- A request whose task token does not verify is not recorded, because nothing in it can be trusted, including its correlation identifier.

No schema change is needed. Invariant 2 is unaffected: these checks run before the policy decision point and never produce an allow.

## Consequences

An auditor can find every refused request with a verifiable origin, with the failed check named. The `issuer-checks@<milestone>` label tells these events apart from Cedar decisions, whose `policy_version` is `<policy name>@<digest>`. The check identifiers are part of the public contract from milestone 1 and are listed in the README.
