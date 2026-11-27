# CLAUDE.md

## What this repository is

Mandatary is an Apache 2.0 reference implementation of an agent identity, authorization and evidence gateway for Canadian regulated industries and the broader public sector. Copyright is held by Noel Kirthiraj. Mandatary is the open reference; commercial policy packs, attestation and hosted offerings are built around it in separate private repositories. Every source file carries the Apache 2.0 header with that copyright line. The specification is docs/whitepaper.md. Read it before writing code. PLAN.md holds the milestones and their acceptance criteria; update its status table when a milestone is done.

The gateway sits between any agent runtime and any model, tool or data source. It has five components: identity registry, mandate and token issuer, policy decision point, human sign-off service and evidence log. Everything else is an adapter, an example or a test.

## Non-goals

Not a credential vault. Not an agent-quality evaluation harness. Not an MCP gateway product. Not a policy library for what agents should do. No Kubernetes. No multi-tenant SaaS.

## Invariants (never violate these; tests assert them)

1. No code path issues a task token without (a) a mandate whose signature verifies, (b) an agent record in the registry whose workload identity and configuration digest match the caller, (c) every permitted tool in the mandate present in the agent's registered manifest, and (d) for a root mandate, every permitted tool and limit within the signing principal's registered entitlement (a delegated mandate is bounded by its parent instead).
2. A policy decision is a pure function of (mandate, agent record, invocation, limit counters, risk signals, policy version). It returns allow, deny or escalate plus rules_fired and policy_version. Model-derived signals are inputs, never the decision.
3. Every state change (token issued, decision, approval, exchange, revocation, task closed) writes an evidence event, hash-chained within its correlation, BEFORE the change takes effect or the response is returned.
4. A tool never receives the task token. Downstream calls use an RFC 8693 exchanged token with aud = that tool, scope = that action, exp measured in seconds.
5. Delegation only attenuates: a subagent mandate is rejected if its tools, limits or expiry exceed its parent's. Revoking a mandate revokes every descendant.
6. Human approval is a signed evidence event from an authenticated approver via the approval service. Nothing inside an agent runtime can mark an action approved.
7. Kill (revocation of a running task) is a gateway operation that does not depend on the agent's cooperation.

## Data model

The five objects are defined in schemas/ as JSON Schema: agent_record, task_mandate, task_token, tool_token, evidence_event. Every API must round-trip them against these schemas. Do not add fields without an ADR in docs/adr/.

## Stack

Python 3.12, FastAPI, SQLAlchemy 2 + Alembic on Postgres 16, Cedar via cedarpy, joserfc (JWT, JWS, DPoP, token exchange), py-spiffe, OpenTelemetry, pytest, uv, Docker Compose. Console is React + Vite, minimal.

## Conventions

- Type hints on every function. mypy strict passes.
- Unit tests make no network calls. Integration tests run against Docker Compose.
- Every example in examples/ runs in CI against the real gateway, never a mock.
- Secrets only from environment variables or the dev adapter's generated keys. Never commit a key.
- Never put client names, client data or anything from any private repository into this repository. Policy packs and attestation templates live elsewhere.
- Canadian spelling in docs and user-facing strings (authorization is accepted as the protocol term).
- One ADR per deviation from docs/whitepaper.md, in docs/adr/NNNN-title.md.
- Commit messages: imperative mood, one line, reference the milestone (M1, M2, ...).

## Working method

- From milestone 2 onward: write the tests encoding the acceptance criteria first, show the list, stop, then make them pass after review.
- Before marking a milestone done, run the full test suite and the demo script.
- Keep PLAN.md's status table current.
