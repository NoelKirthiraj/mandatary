# Evaluations

Whitepaper section 9: the implementation produces its own evidence of conformance. Every evaluation here runs against a live gateway.

```sh
docker compose up -d --wait
export MANDATARY_URL=http://localhost:8080
uv sync --all-extras
uv run pytest evals/threat_scenarios -m scenario          # one file per threat
uv run python -m evals.conformance.report --out reports   # conformance-report.md and .json
uv run python -m evals.harness.completeness --out reports # completeness-report.json (Inspect)
```

- **`threat_scenarios/`**: one scenario file per OWASP Top 10 for Agentic Applications threat (ASI01 to ASI10), plus agent impersonation from the CSA MAESTRO model. Each test attempts the attack and asserts that it was blocked or held for a human. It also asserts that the expected rule is recorded and that the evidence chain, its signatures and its seal verify. Red teams can extend it: `Live` in `support.py` plays every party (operator, principal, attester, approver) through the public API.
- **`conformance/`**: at least one executable check per row of whitepaper Table 3, and the report generator. A row passes only if it has checks and every one passed. A skipped check is a gap. Scope notes say what a row does not cover.
- **`harness/`**: evidence completeness as an Inspect task. Each sample runs one runtime example, which writes its own trace. The scorer judges the evidence alone against it on six criteria:
  - every tool call accounted for;
  - every decision versioned;
  - every escalation resolved;
  - every model call verifiable;
  - the chain, signatures and seal verify;
  - every task sealed.

CI runs all three on every push and attaches the reports to each release.
