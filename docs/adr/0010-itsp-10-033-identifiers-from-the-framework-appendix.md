# ADR 0010: ITSP.10.033 identifiers taken from the framework's Appendix B

Status: accepted, milestone 8
Date: 2026-11-27

## Context

Whitepaper section 8 says the federal framework maps its activities to ITSP.10.033 control identifiers and that those identifiers are to be inserted from the framework's appendices in the implementation's compliance documentation. The GC AI Security Risk Management Framework (page modified 2026-11-18) has one place that does this: Appendix B, where each of its 31 activities (G1 to G3, D1 to D10, P1 to P7, V1 to V5, O1 to O6) lists its "Applicable ITSP.10.033 control(s)". The framework's body (sections 1 and 2, Tables 3 to 5) names ITSP.10.033 but gives no identifiers. Table 3's rows are not Appendix B activities, so each row needs a reading of which activities cover it.

## Decision

A row cites the Appendix B activities whose text covers its control. Its identifiers are exactly the union of those activities' controls; none is chosen from the catalogue directly. Where the framework states an expectation only in its body, the row names the section and says it has no identifier, rather than supplying one. Every identifier is confirmed, with its title, in ITSP.10.033 (first release, effective March 31, 2026).

| Row | Activities | Why |
| --- | --- | --- |
| 1 Agent identity | P2 | P2 covers "non-human identities": service accounts, APIs and AI agents with managed identities and scoped permissions. The per-agent workload identity bound to a short-lived credential is in section 2.5, unmapped. |
| 2 Registry exports | D1, G3, O2, O6 | D1 is the AI inventory; G3 the AI bill of materials; O2 the version control and traceability of models, prompts and configurations, which the configuration digest implements; O6 the documentation of model updates. |
| 3 Mandate and tokens | P2, P6, D4 | P2 revalidates authorization before state-changing actions; P6 calls for token-based authentication, least-privilege authorization and "API gateways or AI gateways as enforcement points"; D4 defines AI authority levels (advise, draft for approval, execute). Short-lived credentials are in section 2.1.3, unmapped. |
| 4 Delegation | P2 | P2: "Limit delegated permissions to the approved access of the originating user or agent." Verifying each agent in agent-to-agent interactions is in section 2.1.3, unmapped. |
| 5 Policy decision | P6, D4 | P6 centralizes authorization and policy enforcement at the gateway; D4 sets the authority levels and output validation the policy encodes. |
| 6 Human approval | D9, D4 | D9 defines override and human-in-the-loop mechanisms and who approves them; D4 requires deciding how outputs are validated before use, including human review. |
| 7 Kill switch | D9 | D9: mechanisms for authorized personnel to "override, pause or disable" an AI system, and suspending automated decisions. The kill switch, rollback and fallback of section 2.7 have no identifier. Rollback of a model or configuration is O2's, and outside the gateway. |
| 8 Evidence log | D10, V1 | D10 is logging of inputs, outputs and anomalies; V1 auditability. |
| 9 Risk indicators | V2, D8 | V2 is risk-based monitoring and anomaly detection; D8 the risk metrics that set its thresholds. |
| 10 Tool tokens | P6 | The row's control (exchanged, audience-scoped tokens; the task token never reaches a tool) is P6's least-privilege API authorization. The framework column's "isolated execution" is section 2.5, unmapped, and is the runtime's. |
| 11 Memory isolation | P7 | P7 covers access controls for persistent agent memory. Isolating memory by user and task is section 2.5, unmapped. |

The data lives in `evals/conformance/rows.py`; the conformance report and `docs/compliance-map.md` are built from it, and `tests/unit/test_compliance_map.py` holds the framework's Appendix B values and the catalogue titles so a change to either is caught.

## Consequences

- An auditor can trace every identifier to an Appendix B activity and from there to the catalogue. The choice of activities is the author's reading, stated per row above, and is not the framework's or a regulator's confirmation.
- Six expectations the framework states (workload identity, short-lived credentials, mutual agent verification, the kill switch, isolated execution, memory isolation) have no identifier in it. They remain gaps in the framework's own mapping, recorded as such.
- Appendix B activities the rows do not cite (for example G1, D2, P1, V3) are institutional controls the gateway does not implement.
