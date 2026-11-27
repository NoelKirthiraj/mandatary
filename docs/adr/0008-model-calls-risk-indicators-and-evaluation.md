# ADR 0008: Recording model calls, deterministic risk indicators, and the evaluation suite

Status: accepted, milestone 7
Date: 2026-11-27

## Context

Milestone 7 evaluates the architecture against the threats in Table 2, the controls in Table 3 and the evidence-completeness measure of section 9.3. Two of those had nothing to evaluate:

- **Model calls.** The gateway mediated tool calls only. ASI06 (memory and context poisoning) relies on model input digests in the evidence, and completeness requires every model input and output digest to be verifiable against the runtime's trace.
- **Risk indicators.** Requirement R11 and Table 3 row 9 call for per-agent baselines and indicators that raise the impact tier. The policy accepted an `anomaly` signal, but nothing computed one.

## Decision

1. **The runtime reports model calls; the gateway does not proxy them.** `POST /v1/model-calls`, with the task token and a DPoP proof, carries the provider, the model and the SHA-256 digests of the input and output. The gateway records a `model_call` event with them in the task's chain. It refuses, and records as a `decision` labelled `model-checks@m7`, a call to any model other than the one in the agent's approved configuration (`model-not-in-configuration`). This also catches a swapped model under ASI04. Model calls do not consume tool limits. Proxying model traffic was rejected: it would make the gateway an AI gateway, which is a non-goal, and would need provider-specific streaming.
2. **Risk indicators are deterministic and computed from the evidence.** Before each decision the gateway computes two indicators.
   - **`deny-burst`:** 3 denials among the task's last 10 decisions.
   - **`call-rate`:** the task's tool calls in the last minute exceed 3 times the agent's baseline, which is its average calls per task over its last 3 finished tasks. Before that history exists, the indicator fires above 30 calls a minute.

   Either sets the `anomaly` risk signal, and the core policy escalates tier-2 calls (`CORE-ESCALATE-ANOMALY`). The signals are recorded in every decision. They are inputs to the policy and never decide on their own (invariant 2). All thresholds are settings (`MANDATARY_RISK_*`). This is explainable, not statistical anomaly detection, and the conformance report says so.
3. **The evaluation suite runs against a live gateway** and lives in `evals/`.
   - **Threat scenarios:** one file per OWASP ASI01 to ASI10 threat, plus MAESTRO impersonation. Each asserts the attack was blocked or held for a human, and that the evidence chain, signatures and seal verify with the expected rule recorded.
   - **Conformance checks:** at least one per row of Table 3. `python -m evals.conformance.report` writes the conformance report, mapping each row to E-23, the federal framework, DADM, the NIST tenets and OWASP. A row passes only if it has checks and every one passed.
   - **Evidence completeness:** an Inspect task. Each sample runs a runtime example, which writes its own trace, and the scorer judges the evidence bundles against it on six criteria. Scripted runs report one model call per step under the registered `mandatary-scripted` model, so the model-I/O criterion is exercised without a provider.
4. **CI runs all of it** on every push, against the Compose stack. On release tags it attaches the conformance and completeness reports to the GitHub release.

## Consequences

Every row of Table 3 and every threat in Table 2 now has an executable check. Live runs of the example agents do not yet report model calls: each SDK needs its own hooks, which are not written. The completeness score for live runs therefore covers tool calls and evidence integrity but not model I/O. Row 11 (memory isolation) is checked only for the state the gateway holds; the runtime's own memory is the runtime's responsibility. The ITSP.10.033 identifiers in the report's federal-framework column are still to be inserted (whitepaper section 8). Milestone 8 inserted them; see ADR 0010.
