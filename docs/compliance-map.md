# Compliance map

This document gives the ITSP.10.033 control identifiers for each row of whitepaper Table 3, as section 8 of [the whitepaper](whitepaper.md) requires. The conformance report (`python -m evals.conformance.report`) carries the same identifiers, from the same source: `evals/conformance/rows.py`. `tests/unit/test_compliance_map.py` checks that this document, the report and that file agree.

## Sources

- **Government of Canada Artificial Intelligence Security Risk Management Framework,** Appendix B, "Implementation considerations and guidance": page modified 2026-11-18. Each Appendix B activity lists its "Applicable ITSP.10.033 control(s)".
- **ITSP.10.033, Security and privacy controls and assurance activities catalogue,** Canadian Centre for Cyber Security: first release, effective March 31, 2026. Used for the control titles and to confirm that every identifier exists.

## How the identifiers were chosen

A row cites the Appendix B activities whose text covers the row's control, and its identifiers are exactly the controls those activities list. No identifier is chosen independently of the framework. Where the framework states an expectation in its body text without any identifier, the row says so rather than supplying one. Which activity covers which row is the author's reading, not the framework's or a regulator's; [ADR 0010](adr/0010-itsp-10-033-identifiers-from-the-framework-appendix.md) records the reasoning for each row.

## Controls by row

| Row | Control | Framework expectation | Appendix B activities | ITSP.10.033 controls | Not mapped by the framework |
| --- | --- | --- | --- | --- | --- |
| 1 | Unique verifiable agent identity bound to workload and configuration digest | Non-person entity identity; workload identity federation | P2 | AC-01, IA-02, IA-03, IA-05 | The framework states a unique workload identity for each agent and tool, bound to a short-lived credential, in section 2.5 with no ITSP.10.033 identifier. |
| 2 | Register exports owner, risk rating, validation, approval, lineage | AI bill of materials; change tracking | D1, G3, O2, O6 | CM-02, CM-03, CM-05, CM-08, PL-02, PM-05, RA-02, SA-01, SA-04, SI-12, SR-04 |  |
| 3 | Signed mandate; no standing privilege; per-task short-lived sender-bound tokens | Short-lived credentials; least agency | P2, P6, D4 | AC-01, AC-03, AC-04, AC-06, IA-02, IA-03, IA-05, IA-07, PL-02, RA-05, SA-03, SC-07 | The framework states short-lived credentials for service-to-service access in section 2.1.3 with no ITSP.10.033 identifier. |
| 4 | Attenuating delegation; intersection of grant and entitlement | Delegation bounded by originating user; mutual agent verification | P2 | AC-01, IA-02, IA-03, IA-05 | The framework states verifying the identity of each agent in agent-to-agent interactions in section 2.1.3 with no ITSP.10.033 identifier. |
| 5 | Deterministic versioned policy decision at every invocation | Least agency; untrusted tool output; approval above threshold | P6, D4 | AC-03, AC-04, AC-06, IA-05, IA-07, PL-02, RA-05, SA-03, SC-07 |  |
| 6 | Impact-tiered human approval with full context | Human-in-the-loop and override; outputs as recommendations | D9, D4 | IR-04, IR-05, IR-06, PL-02, SA-03 |  |
| 7 | Out-of-band termination with cascading revocation | Kill switch, rollback, fallback | D9 | IR-04, IR-05, IR-06 | The framework states a kill switch, rollback and fallback in section 2.7 with no ITSP.10.033 identifier. |
| 8 | Append-only hash-chained evidence with correlation, policy version, approvals, I/O digests | Logging of inputs, outputs, events; audit trails | D10, V1 | AU-02, AU-06, AU-12, PT-01 |  |
| 9 | Per-agent baselines and risk indicators | Key risk indicators scaled to risk | V2, D8 | AU-06, CA-06, SI-04, SI-13 |  |
| 10 | Exchanged audience-scoped tool tokens; task token never released | Isolated execution | P6 | AC-03, AC-04, AC-06, IA-05, IA-07, RA-05, SC-07 | The framework states isolated execution environments in section 2.5 with no ITSP.10.033 identifier. |
| 11 | Memory isolated per principal and task | Memory isolation by user and task | P7 | AC-03, AC-04, AC-06, IA-02, IA-07, SC-07 | The framework states isolating agent memory by user and task in section 2.5 with no ITSP.10.033 identifier. |

## Appendix B activities cited

| Activity | Title | ITSP.10.033 controls |
| --- | --- | --- |
| G3 | Define risk-based procurement requirements for AI bills of materials (AIBOMs) and model integrity assurance | RA-02, SA-01, SA-04, SR-04 |
| D1 | Develop and maintain an inventory of AI tools and services | CM-08, PM-05 |
| D4 | Define security requirements and business needs of AI tools and processes | PL-02, SA-03 |
| D8 | Define AI risk metrics to measure, monitor and evaluate risks associated with AI tools and systems | CA-06 |
| D9 | Define incident response procedures and override mechanisms related to identified AI risks | IR-04, IR-05, IR-06 |
| D10 | Establish comprehensive logging of inputs, outputs and anomalies in alignment with GC Event Logging Guidance | AU-02, AU-06, AU-12 |
| P2 | Identify and implement appropriate access management controls for AI tools and systems | IA-02, IA-03, IA-05, AC-01 |
| P6 | Implement security controls for application programming interfaces (APIs) connected to AI tools and systems | AC-03, AC-04, AC-06, IA-05, IA-07, SC-07, RA-05 |
| P7 | Identify, manage and mitigate weaknesses associated with retrieval mechanisms used by AI tools and systems | AC-03, AC-04, AC-06, IA-02, IA-07, SC-07 |
| V1 | Apply explainability and auditability measures based on the use case, applicable requirements and model capabilities | AU-12, PT-01 |
| V2 | Implement risk-based monitoring and anomaly detection for AI system behaviour | AU-06, SI-04, SI-13 |
| O2 | Develop and implement change management procedures for AI tools and systems | CM-02, CM-03, CM-05, SI-12 |
| O6 | Document model updates | CM-08, PL-02 |

## Control titles

From ITSP.10.033.

- AC-01 Access control policy and procedures
- AC-03 Access enforcement
- AC-04 Information flow enforcement
- AC-06 Least privilege
- AU-02 Event logging
- AU-06 Audit record review, analysis, and reporting
- AU-12 Audit record generation
- CA-06 Authorization
- CM-02 Baseline configuration
- CM-03 Configuration change control
- CM-05 Access restrictions for change
- CM-08 System component inventory
- IA-02 Identification and authentication (organizational users)
- IA-03 Device identification and authentication
- IA-05 Authenticator management
- IA-07 Cryptographic module authentication
- IR-04 Incident handling
- IR-05 Incident monitoring
- IR-06 Incident reporting
- PL-02 System security and privacy plans
- PM-05 System and program inventory
- PT-01 Personal information handling and transparency policy and procedures
- RA-02 Security categorization
- RA-05 Vulnerability monitoring and scanning
- SA-01 System and services acquisition policy and procedures
- SA-03 System development lifecycle
- SA-04 Acquisition process
- SC-07 Boundary protection
- SI-04 System monitoring
- SI-12 Information management and retention
- SI-13 Predictable failure prevention
- SR-04 Provenance

## The Directive on Automated Decision-Making column

Row 6 of the conformance report gives the Directive's requirement as "Human final decision at levels III and IV; human intervention where appropriate at I and II". Whitepaper version 1.0 (SSRN) said "Levels II to IV intervention" in Table 3, but the Directive (version modified 2025-06-24), Appendix C, "Ensuring human involvement", lets a level I or II system make decisions without direct human involvement, with humans able to intervene where appropriate; a human final decision is required at levels III and IV. [ADR 0009](adr/0009-directive-level-ii-and-the-public-sector-intake-example.md) records the correction, which whitepaper version 1.1 adopts. The [public-sector intake example](../examples/public-sector-intake/README.md) shows a level II system against each Appendix C requirement.
