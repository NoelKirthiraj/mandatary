# Architecture decision records

Each record documents one deviation from, or interpretation of, [the whitepaper](../whitepaper.md) that the implementation needed, as [`CLAUDE.md`](../../CLAUDE.md) requires. Records are numbered in order and are never renumbered; a decision that is reversed gets a new record that supersedes the old one.

| ADR | Decision | Status |
| --- | --- | --- |
| [0001](0001-record-gateway-refusals-as-decision-events.md) | Record gateway refusals as decision events | accepted, milestone 1 |
| [0002](0002-human-sign-off-semantics.md) | Human sign-off semantics | accepted, milestone 3 |
| [0003](0003-record-tool-outcomes-as-digests.md) | Record tool outcomes as a status and a digest | accepted, before milestone 4 |
| [0004](0004-charge-limits-at-exchange.md) | Charge limits when the token is exchanged, not when the tool answers | accepted, before milestone 4 |
| [0005](0005-delegation-and-exchange.md) | Delegation by gateway-signed child mandates; per-tool exchange stays inside the gateway | accepted, milestone 4 |
| [0006](0006-workload-identity-federation-and-config-attestation.md) | Workload identity federation, bearer credential binding and configuration attestation | accepted, milestone 5 |
| [0007](0007-seals-exports-forwarding-and-key-history.md) | Seals, exports, SIEM forwarding, tracing and signing-key history | accepted, milestone 6 |
| [0008](0008-model-calls-risk-indicators-and-evaluation.md) | Recording model calls, deterministic risk indicators, and the evaluation suite | accepted, milestone 7 |
| [0009](0009-directive-level-ii-and-the-public-sector-intake-example.md) | Directive level II in the conformance report and the public-sector intake example | accepted, milestone 8 |
| [0010](0010-itsp-10-033-identifiers-from-the-framework-appendix.md) | ITSP.10.033 identifiers taken from the framework's Appendix B | accepted, milestone 8 |
| [0011](0011-principal-entitlements-and-oversight-measures.md) | Principal entitlements and per-tier oversight measures | accepted, milestone 8 |
| [0012](0012-known-limitations-of-v0-1-0.md) | Known departures from the whitepaper in v0.1.0 | accepted, milestone 8 |
| [0013](0013-review-fixes-before-v0-1-0.md) | Fixes from the pre-release review of v0.1.0 | accepted, milestone 8 |

To add a record, copy the structure of the latest one, take the next number, set `Status:` on the third line, and add a row here. `tests/unit/test_release.py` checks that the numbers have no gaps and that this index lists every record with its title and status.
