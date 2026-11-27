# Mandatary

An open reference implementation of agent identity, authorization and evidence for Canadian regulated industries and the broader public sector.

Mandatary is a gateway that sits between agent runtimes and the tools they call. Every agent is a registered principal with a verifiable identity. Every task runs under a signed, time-bounded mandate. Every tool call is checked by a deterministic policy decision point outside the model. Every decision, approval and action is written to an append-only evidence log that an auditor can replay. The design is mapped to OSFI Guideline E-23, the Government of Canada AI Security Risk Management Framework and the Directive on Automated Decision-Making, with a crosswalk to United States and European Union instruments.

The specification is the working paper in [`docs/whitepaper.md`](docs/whitepaper.md). Read it first.

## Status

Milestone 1, the walking skeleton, is in progress. Nothing here is production-ready. See [`PLAN.md`](PLAN.md) for the milestones, their acceptance criteria and current status.

| Milestone | What it delivers | Status |
| --- | --- | --- |
| 1 Walking skeleton | Registry, signed mandate, task token, policy decision, evidence log, one tool, `scripts/demo.sh`, `mandatary verify` | in progress |
| 2 Policy and limits | Cedar policies, cumulative limits, argument rules | planned |
| 3 Human sign-off | Impact-tiered approvals, kill switch | planned |
| 4 Exchange and delegation | RFC 8693 per-tool tokens, attenuating delegation to subagents | planned |
| 5 Identity federation | SPIFFE, Entra and Okta workload identity | planned |
| 6 Evidence and exports | Hash-chained log, E-23 inventory export, replay | planned |
| 7 Threat scenarios and conformance | OWASP ASI01 to ASI10 suite, conformance report | planned |
| 8 Public-sector scenario and release | Directive on ADM scenario, v1.0 release | planned |

## Repository layout

```
CLAUDE.md        purpose, invariants, conventions for anyone (or any agent) working on the code
PLAN.md          milestones and acceptance criteria
docs/            the whitepaper and figures
schemas/         JSON Schema for the five record types (agent record, task mandate, task token, tool token, evidence event)
```

Schema identifiers are published under `https://mandatary.ca/schemas/`.

## Invariants

The seven invariants in `CLAUDE.md` are the contract and the tests assert them. In short: no task token without a verified mandate and a matching registry record; a policy decision is a pure function that returns allow, deny or escalate with its rules and policy version, and model-derived signals are inputs, never the decision; every state change writes a hash-chained evidence event before it takes effect; tools receive exchanged per-tool tokens, never the task token; delegation only attenuates and revocation reaches every descendant; approval is a signed event from an authenticated approver outside any runtime; kill is a gateway operation that does not depend on the agent's cooperation.

## Licence

Apache License 2.0. Copyright 2026 Noel Kirthiraj. See [`LICENSE`](LICENSE).

The whitepaper in `docs/` is licensed separately under CC BY-NC-ND 4.0.

## Author

Noel Kirthiraj, Toronto. noel@kirthiraj.com
