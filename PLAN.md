# PLAN.md

Specification: docs/whitepaper.md. Standing instructions: CLAUDE.md.

## Status

| # | Milestone | Status | Notes |
| --- | --- | --- | --- |
| 1 | Walking skeleton | done (2026-11-27) | Demo and integration tests pass against Compose on Postgres 16; 53 unit tests; mypy strict. Tool tokens are already minted per call (exchange endpoint and DPoP replay cache in M4). ADR 0001. |
| 2 | Policy and limits | done (2026-11-27) | Core policy plus policies/bank-ap-reconciler, validated against a Cedar schema; two-step decision (invoke, then require_approval); argument rules evaluated in the pure decide; counters locked per decision (concurrency test on Postgres); policy versions stored and served. Escalate returns 403 until M3. |
| 3 | Human sign-off | done (2026-11-27) | 202 + poll suspension; gateway executes the exact approved call after a policy re-check; approver keys with max_tier, signed decisions (ES256 JWS) as approval event sig; deny-only fallback; kill by admin or approver. Console at /console, Playwright e2e in CI. ADR 0002. Principal-initiated kill deferred to M5. |
| 4 | Exchange and delegation | done (2026-11-27) | Per-tool exchange stays inside the gateway with RFC 8693 semantics, no public endpoint (ADR 0005); tools verify with ToolTokenVerifier (JWKS, rotation, replay); DPoP replay cache; delegation by gateway-signed child mandates with limits reserved from the parent; revocation cascades to every descendant with gateway-signed events; three runtime examples share one scenario, identical in scripted mode. Reservations return on task close in M6. |
| 5 | Identity federation | done (2026-11-27) | Adapters in src/mandatary/identity/ (spiffe: X.509-SVID key-bound, JWT-SVID via py-spiffe; entra-fic; okta incl. DPoP-bound tokens); bearer credentials bound to first DPoP key; configuration digest attestation by registered attesters, required by default; config change suspends the agent and revokes its tasks; principal-initiated kill. Tested against in-process mock issuers and the mock-idp compose service, not real SPIRE/Entra/Okta. ADR 0006. |
| 6 | Evidence and exports | done (2026-11-27) | Agent closes its own task; gateway-signed seals on close and kill, checked by verify (truncation, rewrite, post-seal state changes); offline export bundles; reservations return on close or kill; E-23 inventory (own schema, OSFI has none); CycloneDX 1.7 AI-BOM validated against the official schema; SIEM NDJSON forwarder, at least once; trace id = corr_id; signing-key history (jwks = active only, evidence keys = all). ADR 0007. |
| 7 | Threat scenarios and conformance | done (2026-11-27) | evals/threat_scenarios (ASI01-ASI10 + MAESTRO impersonation, 32 tests); evals/conformance (12 checks over all 11 Table 3 rows) and report generator, attached to releases by CI; evals/harness Inspect completeness task, 1.0 for all three runtimes in scripted mode. Added model-call recording (runtime-reported digests) and deterministic risk indicators (deny burst, call rate vs agent baseline). Live runs do not yet report model calls. ADR 0008. |
| 8 | Public-sector scenario and release | done (2026-11-27) | Released as v0.1.0: wheel, source distribution, gateway SBOM, conformance and completeness reports attached to the GitHub release by release.yml and ci.yml. version 0.1.0, CHANGELOG, CITATION.cff, SECURITY.md, ADR index, README.fr.md, wheel carries schemas/ and policies/ (tested installed outside a checkout), gateway SBOM (scripts/sbom.py, CycloneDX 1.7), release workflow; examples/public-sector-intake at DADM level II on its own gateway (compose profile intake), escalating every denial (ADR 0009); ITSP.10.033 identifiers from the GC AI Security RMF Appendix B in the conformance report and docs/compliance-map.md (ADR 0010); conformance row 6 corrected to the 2025-06-24 Directive; principal entitlements enforced at issuance and per-tier approval measures in the inventory (ADR 0011); remaining whitepaper departures recorded (ADR 0012); pre-release review fixes (ADR 0013): approvals capped at task expiry, expired tasks ended and sealed, agents enrolled as drafts, registry changes, identity assertions and mandates in the evidence and checked by verify, DPoP-bound tool tokens, circuit breaker on tool error rates, more refusals recorded. Whitepaper v1.1 in docs/whitepaper.md cites the repository (v1.0 is on SSRN). |

Post-M3 review fixes (2026-11-27): `tool_result` events record the tool's status and a response digest (ADR 0003); `mandatary verify` checks approval and revocation signatures against trusted keys and fails on a forged, relabelled or moved approval; decide locks the task before the approval, the same order as invoke and kill, with a concurrent kill-versus-approve test on Postgres; limits are charged at exchange (ADR 0004); an approved call on a task no longer active records `task-not-active`.

## Milestones and acceptance criteria

### M1 Walking skeleton
Scope: registry with one agent and two tools; dev identity adapter (generated keypair); mandate verification with a local signing key; task token issuance; one Cedar policy (allow listed tools, deny otherwise); evidence event on every call with hash chaining; examples/claude-agent-sdk calling one tool through the gateway; docker-compose.yml with gateway and Postgres; scripts/demo.sh; `mandatary verify <corr_id>` CLI.
Accept when: `docker compose up` then `scripts/demo.sh` runs enrol, mandate, token, call, verify end to end; chain verifies; README documents the curl sequence.

### M2 Policy and limits
Scope: Cedar schema; policies/bank-ap-reconciler; argument rules; cumulative limits (calls, spend, state changes); impact tiers; escalate decision; policy versioning; policy unit tests.
Accept when: over-limit payment denied with rule id; tier-3 action returns escalate; every decision event has policy_version and rules_fired; policy tests green.

### M3 Human sign-off
Scope: approval queue; routing by tier; console; timeouts with fallback disposition; kill switch; approval as signed evidence event.
Accept when: escalated call suspends until approved in console; timeout falls back to deny; kill revokes the token and the next call fails; approval event is signed and chained.

### M4 Exchange and delegation
Scope: RFC 8693 exchange per tool; DPoP sender constraint; tool-side validation against gateway JWKS; subagent attenuation with depth and parent links; revocation tree; examples/openai-agents and examples/google-adk.
Accept when: tool receives only an audience-scoped token; replayed task token under another key is rejected; superset subagent mandate rejected; revoking parent fails child's next call; all three runtime examples pass the same scenario.

### M5 Identity federation
Scope: adapters/identity/spiffe, entra, okta; configuration digest attestation; mismatch handling.
Accept when: wrong config digest cannot obtain a token; each adapter has an integration test against a local or mocked issuer.

### M6 Evidence and exports
Scope: verify CLI; seal on task close; E-23 inventory export; CycloneDX AIBOM export; SIEM forwarder; OpenTelemetry traces linked by corr_id.
Accept when: verify passes and detects a tampered event; exports validate against their schemas.

### M7 Threat scenarios and conformance
Scope: evals/threat-scenarios (one per OWASP ASI01-ASI10 plus impersonation); evals/conformance (one test per compliance-map row); evals/harness Inspect task scoring evidence completeness; CI runs all against the live gateway.
Accept when: all scenarios blocked and evidenced; conformance report generated on release; completeness score reported for the three example agents.

### M8 Public-sector scenario and release
Scope: examples/public-sector-intake at DADM level 2; README.fr.md; ITSP.10.033 identifiers in docs/compliance-map.md; ADRs; tag v0.1.0.
Accept when: release artefacts published; whitepaper cites the repository.
