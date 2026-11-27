# Mandatary

An open reference implementation of agent identity, authorization and evidence for Canadian regulated industries and the broader public sector.

Mandatary is a gateway that sits between agent runtimes and the tools they call. Every agent is a registered principal with a verifiable identity. Every task runs under a signed, time-bounded mandate. Every tool call is checked by a deterministic policy decision point outside the model. Every decision, approval and action is written to an append-only evidence log that an auditor can replay. The design is mapped to OSFI Guideline E-23, the Government of Canada AI Security Risk Management Framework and the Directive on Automated Decision-Making, with a crosswalk to United States and European Union instruments.

The specification is the working paper in [`docs/whitepaper.md`](docs/whitepaper.md). Read it first.

## Status

Milestone 1, the walking skeleton, is done. Nothing here is production-ready: the gateway runs only with the dev identity adapter, which generates its own keys. See [`PLAN.md`](PLAN.md) for the milestones, their acceptance criteria and current status.

| Milestone | What it delivers | Status |
| --- | --- | --- |
| 1 Walking skeleton | Registry, signed mandate, task token, policy decision, evidence log, one tool, `scripts/demo.sh`, `mandatary verify` | done |
| 2 Policy and limits | Cedar policies, cumulative limits, argument rules | planned |
| 3 Human sign-off | Impact-tiered approvals, kill switch | planned |
| 4 Exchange and delegation | RFC 8693 per-tool tokens, attenuating delegation to subagents | planned |
| 5 Identity federation | SPIFFE, Entra and Okta workload identity | planned |
| 6 Evidence and exports | Hash-chained log, E-23 inventory export, replay | planned |
| 7 Threat scenarios and conformance | OWASP ASI01 to ASI10 suite, conformance report | planned |
| 8 Public-sector scenario and release | Directive on ADM scenario, v1.0 release | planned |

## Quick start

You need Docker with Compose, `curl` and `jq`. [`uv`](https://docs.astral.sh/uv/) is needed only to run the tests and the Python example.

```sh
docker compose up -d --wait     # Postgres 16, the gateway on :8080, two demo tools
scripts/demo.sh                 # enrol, mandate, token, call, verify
```

The demo enrols an agent, has a principal sign a mandate that permits `invoices.lookup` only, obtains a task token, makes one call the mandate permits and one it does not, then verifies the task's evidence chain. It ends like this:

```
== 9. Verify the task's evidence chain independently of the gateway
    0 mandate_issued
    1 token_issued
    2 tool_call        invoices.lookup
    3 decision         invoices.lookup allow M1-ALLOW-MANDATED-TOOL
    4 token_exchanged  invoices.lookup
    5 tool_result      invoices.lookup
    6 tool_call        payments.initiate
    7 decision         payments.initiate deny M1-DENY-TOOL-NOT-IN-MANDATE
OK chain verifies: 8 events in correlation 27841f68-e914-40b2-9d48-109f0d96199d
```

For a real agent, see [`examples/claude-agent-sdk`](examples/claude-agent-sdk): a Claude Agent SDK agent whose only tools are calls through the gateway.

## The curl sequence

This is what `scripts/demo.sh` does. Keys, mandate signatures and DPoP proofs are made with the `mandatary` CLI. The demo runs it in the compose `cli` container (`docker compose run --rm -T cli ...`); with uv installed, `uv run mandatary ...` works the same way. `$ADMIN` is the admin token. With the dev adapter it is generated on first start: `docker compose exec -T gateway cat /var/lib/mandatary/admin-token`.

**1. Register tools.** A tool absent from the registry cannot be permitted or routed to.

```sh
curl -X POST localhost:8080/v1/tools -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
  -d '{"tool_id":"invoices.lookup","audience":"https://tools.mandatary.dev/invoices","action":"lookup",
       "endpoint":"http://tools:8081/invoke/invoices.lookup"}'
```

**2. Trust a principal's signing key.**

```sh
mandatary dev keygen --out principal.jwk      # prints the public JWK
curl -X POST localhost:8080/v1/principals -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
  -d '{"sub":"controller@example.ca","idp":"https://idp.example.ca","jwk":<public JWK>}'
```

**3. Enrol the agent.** The gateway computes the configuration digest from `config` and records it, with a lineage entry and an `enrol` evidence event.

```sh
curl -X POST localhost:8080/v1/agents -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
  -d @agent_record.json          # an agent_record without config_digest; see schemas/agent_record.schema.json
```

**4. Provision the workload credential.** With the dev adapter, the operator obtains an SVID that binds the agent's workload identity to its key, as SPIRE registration would. Milestone 5 replaces this with SPIFFE, Entra and Okta.

```sh
mandatary dev keygen --out agent.jwk
curl -X POST localhost:8080/v1/dev/svid -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
  -d '{"workload_id":"spiffe://dev.mandatary/agent/ap-reconciler","jwk":<agent public JWK>}'
```

**5. The principal signs a mandate** (`schemas/task_mandate.schema.json`; the signature is a detached ES256 JWS over the canonical JSON of the other members).

```sh
mandatary mandate sign mandate.json --key principal.jwk > signed-mandate.json
```

**6. The agent requests a task token**, presenting the mandate, its workload credential, its current configuration digest and a DPoP proof made with the key the credential is bound to.

```sh
curl -X POST localhost:8080/v1/tasks -H 'Content-Type: application/json' \
  -H "DPoP: $(mandatary dev dpop --key agent.jwk --url http://localhost:8080/v1/tasks)" \
  -d '{"mandate":<signed mandate>,"config_digest":"sha256:...","workload_credential":"<SVID>"}'
# -> {"task_token":"...","token_type":"DPoP","expires_in":900,"corr_id":"..."}
```

**7. The agent invokes a tool through the gateway.** On allow, the gateway mints a tool token for that tool's audience and that action, valid for 30 seconds, and calls the tool with it. The task token never leaves the gateway.

```sh
curl -X POST localhost:8080/v1/invoke -H 'Content-Type: application/json' \
  -H "Authorization: DPoP $TOKEN" \
  -H "DPoP: $(mandatary dev dpop --key agent.jwk --url http://localhost:8080/v1/invoke --token $TOKEN)" \
  -d '{"tool":"invoices.lookup","args":{"invoice_id":"INV-1001"}}'
# 200 {"decision":{"result":"allow","rules_fired":["M1-ALLOW-MANDATED-TOOL"],...},"result":{...}}
# 403 {"decision":{"result":"deny","rules_fired":["M1-DENY-TOOL-NOT-IN-MANDATE"],...}}
```

**8. Verify the evidence chain.** `mandatary verify` fetches the task's events and checks every schema, sequence number, link and hash itself. `--file` verifies an exported JSON file offline.

```sh
mandatary verify <corr_id> --gateway http://localhost:8080 --admin-token $ADMIN -v
```

## Refusals

When the gateway refuses a request before the policy decision point runs, it records a `decision` event with `policy_version` `issuer-checks@m1` and the failed check in `rules_fired` ([ADR 0001](docs/adr/0001-record-gateway-refusals-as-decision-events.md)). Token issuance checks run in this order: `mandate-schema-invalid`, `mandate-signer-unknown`, `mandate-signer-not-principal`, `mandate-signature-invalid`, `mandate-not-yet-valid`, `mandate-expired`, `delegation-not-supported`, `mandate-replayed`, `workload-credential-invalid`, `dpop-proof-invalid`, `workload-key-mismatch`, `agent-not-registered`, `agent-not-approved`, `workload-identity-mismatch`, `config-digest-mismatch`, `tool-not-in-manifest`, `tool-not-registered`. Invocation checks: `task-not-active`, `dpop-proof-invalid`, `token-sender-mismatch`, `task-token-invalid`, `agent-config-changed`.

## Development

```sh
uv sync --all-extras
uv run pytest                                              # unit tests, no network
uv run mypy                                                # strict
uv run ruff check . && uv run ruff format --check .
MANDATARY_URL=http://localhost:8080 uv run pytest -m integration   # against docker compose
```

## Repository layout

```
CLAUDE.md        purpose, invariants, conventions for anyone (or any agent) working on the code
PLAN.md          milestones and acceptance criteria
docs/            the whitepaper, figures and ADRs
schemas/         JSON Schema for the five record types (agent record, task mandate, task token, tool token, evidence event)
src/mandatary/   the gateway: registry, issuer, policy decision point, evidence log, identity adapters, CLI
alembic/         database migrations
examples/        demo tools and the Claude Agent SDK example
scripts/demo.sh  the end-to-end walkthrough
tests/           unit tests (no network) and integration tests (against docker compose)
```

Schema identifiers are published under `https://mandatary.ca/schemas/`.

## Invariants

The seven invariants in `CLAUDE.md` are the contract and the tests assert them. In short: no task token without a verified mandate and a matching registry record; a policy decision is a pure function that returns allow, deny or escalate with its rules and policy version, and model-derived signals are inputs, never the decision; every state change writes a hash-chained evidence event before it takes effect; tools receive exchanged per-tool tokens, never the task token; delegation only attenuates and revocation reaches every descendant; approval is a signed event from an authenticated approver outside any runtime; kill is a gateway operation that does not depend on the agent's cooperation.

## Licence

Apache License 2.0. Copyright 2026 Noel Kirthiraj. See [`LICENSE`](LICENSE).

The whitepaper in `docs/` is licensed separately under CC BY-NC-ND 4.0.

## Author

Noel Kirthiraj, Toronto. noel@kirthiraj.com
