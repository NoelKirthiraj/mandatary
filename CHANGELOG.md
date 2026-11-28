# Changelog

All notable changes to Mandatary are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Before 1.0.0, a minor version may change the API, the schemas or the evidence format; each such change is recorded here and, where it departs from the whitepaper, in an ADR.

## [0.1.0] - 2026-11-27

The first public release: a runnable reference implementation of the gateway specified in [`docs/whitepaper.md`](docs/whitepaper.md). It is a reference, not a product, and is not production-ready.

### Added

- **M1 Walking skeleton.** Identity registry, signed task mandates, task tokens, a Cedar policy decision point, a hash-chained evidence log, one demonstration tool, `scripts/demo.sh` and `mandatary verify`. Gateway refusals are recorded as decision events (ADR 0001).
- **M2 Policy and limits.** Policy packs validated against a Cedar schema, with `policies/bank-ap-reconciler` as the example; cumulative limits locked per decision; argument rules evaluated inside the pure decision; impact tiers; escalation. Policy versions are stored and served.
- **M3 Human sign-off.** An approval queue routed by impact tier, the approver console at `/console`, timeouts with a deny-only fallback, the kill switch, and approvals signed by the approver's key and checked by `mandatary verify` (ADR 0002). Tool outcomes are recorded as a status and a digest (ADR 0003); limits are charged when the token is exchanged (ADR 0004).
- **M4 Exchange and delegation.** Per-tool tokens exchanged inside the gateway with RFC 8693 semantics and checked by tools with `ToolTokenVerifier`; a DPoP replay cache; delegation by gateway-signed child mandates that only attenuate, with limits reserved from the parent; revocation of every descendant (ADR 0005). Runtime examples for the Claude Agent SDK, the OpenAI Agents SDK and Google ADK share one scenario.
- **M5 Identity federation.** SPIFFE (X.509-SVID and JWT-SVID), Microsoft Entra federated identity credentials and Okta workload identity; bearer credentials bound to their first DPoP key; configuration digest attestation by registered attesters; suspension and revocation on configuration change; principal-initiated kill (ADR 0006).
- **M6 Evidence and exports.** Agents close their own tasks; gateway-signed seals on close and kill; offline export bundles; an E-23 model inventory export; a CycloneDX 1.7 AI-BOM per agent; an at-least-once SIEM forwarder; OpenTelemetry tracing keyed on the correlation identifier; signing-key history (ADR 0007).
- **M7 Threat scenarios and conformance.** Threat scenarios for OWASP ASI01 to ASI10 and impersonation; a conformance check for each row of whitepaper Table 3 and a report generated from them; an evidence-completeness score; model-call recording; deterministic risk indicators (ADR 0008).
- **M8 Public-sector scenario.** `examples/public-sector-intake`: a benefit intake assistant at Directive on Automated Decision-Making impact level II, with its own policy pack and a compose profile (`intake`) that runs it against a second gateway. Approvals go through on policy alone; every denial needs an explanation, the recourse link and a program officer's signed decision; a rejected denial is recorded as a human override. Its README accounts for each Appendix C requirement (ADR 0009).
- **ITSP.10.033 identifiers.** Each row of the conformance report, and `docs/compliance-map.md`, gives the ITSP.10.033 controls that the GC AI Security Risk Management Framework's Appendix B lists for the activities covering that row, and names the expectations the framework leaves without an identifier (ADR 0010).
- **Principal entitlements.** Each principal is registered with the tools they may grant and optional ceilings on a mandate's limits; the issuer refuses a root mandate beyond them (`principal-entitlement-exceeded`, `principal-limit-exceeded`). A principal with no entitlement may grant nothing (ADR 0011).
- **Oversight measures by tier.** The E-23 inventory reports, per agent and per approval tier, the approval rate and median time from escalation to decision, and the distribution of delegation depth (whitepaper 9.4, ADR 0011).
- **Whitepaper v1.1** (`docs/whitepaper.md`; version 1.0 is published on SSRN). It cites this repository, corrects Table 3's Directive on Automated Decision-Making entry for human approval to the 2025-06-24 version (a human final decision at levels III and IV, not "Levels II to IV intervention"; ADR 0009) and points to the ITSP.10.033 identifiers in `docs/compliance-map.md`.
- **Pre-release review fixes** (ADR 0013). An approved call can no longer run after its task's mandate has expired: approval deadlines are capped at the task's expiry and an approved call on an expired task is refused (`task-expired`). The gateway ends expired tasks itself, records `task_expired`, returns unused reservations and seals the chain. Agents are enrolled as drafts and must be approved. Every registry change is a `registry_change` event, chained per subject. `token_issued` records the identity assertion, `mandate_issued` carries the signed mandate, and `mandatary verify` checks the mandate's signature offline. Tool tokens are bound by DPoP to a gateway key. A circuit breaker denies calls to a tool failing at a high rate (`CORE-DENY-CIRCUIT-OPEN`). More refusals are recorded, a duplicate tool audience returns 409, and the inventory export reads the evidence log once instead of once per agent.
- **Release.** A wheel and source distribution that carry the JSON schemas and policy packs, so an installed gateway runs without a repository checkout; a CycloneDX SBOM of the gateway's own runtime dependencies; `CITATION.cff`, `SECURITY.md`, an index of the ADRs and a French README. The release workflow publishes these with the conformance and completeness reports.

### Known limitations

- Identity federation is tested against in-process mock issuers and the `mock-idp` development service, not against real SPIRE, Entra or Okta deployments.
- The development stack generates its own signing keys and trusts the mock identity provider. Neither is suitable outside development.
- Runtime examples run with live models report their tool calls but not yet their model calls, so model-call evidence is complete only in scripted mode.
- OSFI publishes no machine-readable format for the E-23 inventory; the export uses the project's own schema, `schemas/exports/e23_inventory.schema.json`.
- Which framework activity covers which Table 3 row is the author's reading, recorded in ADR 0010; it has not been confirmed by the Treasury Board Secretariat or the Canadian Centre for Cyber Security.
- No container image or PyPI package is published.
- Four departures from the whitepaper are recorded in ADR 0012: the evidence log shares the gateway's database (mitigated by seals, export bundles and the SIEM copy); tool records carry no argument schema or provenance attestation; approvers authenticate with registered keys, not through the identity provider; and no monitoring rule revokes a task (indicators escalate to a human instead).
- Principals' authentication assurance (`auth_level`) is not verified against the identity provider, and entitlements are set by the gateway administrator rather than drawn from an entitlement system (ADR 0006, ADR 0011).
- `deny_rate_by_rule` in the E-23 inventory is a count of denials per rule; divide by `decisions.deny` for the rate whitepaper 9.4 names.
- Breaking for tools written against earlier development builds: `ToolTokenVerifier.verify` now requires the request's DPoP proof, method and URL (ADR 0013).
- Breaking for existing development databases: principals registered before migration 0007 have no entitlement, so their mandates are refused until `PUT /v1/principals/{sub}/entitlement` sets one.

[0.1.0]: https://github.com/NoelKirthiraj/mandatary/releases/tag/v0.1.0
