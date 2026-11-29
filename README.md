# Mandatary

[Français](README.fr.md)

An open reference implementation of agent identity, authorization and evidence for Canadian regulated industries and the broader public sector.

Mandatary is a gateway that sits between agent runtimes and the tools they call. Every agent is a registered principal with a verifiable identity. Every task runs under a signed, time-bounded mandate. Every tool call is checked by a deterministic policy decision point outside the model. Every decision, approval and action is written to an append-only evidence log that an auditor can replay. The design is mapped to OSFI Guideline E-23, the Government of Canada AI Security Risk Management Framework and the Directive on Automated Decision-Making, with a crosswalk to United States and European Union instruments.

The specification is the working paper in [`docs/whitepaper.md`](docs/whitepaper.md). Read it first. The Markdown is version 1.1, the current specification; [`docs/whitepaper.pdf`](docs/whitepaper.pdf) is version 1.0, as submitted to SSRN.

## Status

This is release 0.1.0. All eight milestones are done: the walking skeleton, policy and limits, human sign-off, exchange and delegation, identity federation, evidence and exports, threat scenarios and conformance, and the public-sector scenario. Nothing here is production-ready. The development stack generates its own keys and trusts a mock identity provider. See [`PLAN.md`](PLAN.md) for the milestones, their acceptance criteria and current status.

| Milestone | What it delivers | Status |
| --- | --- | --- |
| 1 Walking skeleton | Registry, signed mandate, task token, policy decision, evidence log, one tool, `scripts/demo.sh`, `mandatary verify` | done |
| 2 Policy and limits | Cedar schema and policy packs, cumulative limits, argument rules, impact tiers, escalate | done |
| 3 Human sign-off | Approval queue routed by tier, approver console, timeouts with fallback, kill switch, signed approval events | done |
| 4 Exchange and delegation | Per-tool exchanged tokens checked by tools, DPoP replay cache, attenuating delegation to subagents, revocation of every descendant, OpenAI Agents SDK and Google ADK examples | done |
| 5 Identity federation | SPIFFE, Entra and Okta workload identity, configuration digest attestation, suspension on configuration change, principal-initiated kill | done |
| 6 Evidence and exports | Task close and seals, offline verification bundles, E-23 inventory, CycloneDX AI-BOM, SIEM forwarding, OpenTelemetry, signing-key history | done |
| 7 Threat scenarios and conformance | OWASP ASI01 to ASI10 and impersonation scenarios, a conformance check per compliance row and its report, evidence-completeness score, model-call recording, risk indicators | done |
| 8 Public-sector scenario and release | Directive on ADM scenario, v0.1.0 release | done |

## Quick start

You need Docker with Compose, `curl` and `jq`. [`uv`](https://docs.astral.sh/uv/) is needed only to run the tests and the Python example.

```sh
docker compose up -d --wait     # Postgres 16, the gateway on :8080, two demo tools, mock-idp on :8090
scripts/demo.sh                 # enrol, mandate, token, call, verify
```

The demo enrols an agent and an approver. A principal signs a mandate permitting both demo tools up to 15,000 CAD, and the agent obtains a task token. Under the `bank-ap-reconciler` policy pack, the agent's calls are:
- denied by a pack rule (a payment before the invoice lookup);
- allowed (the lookup, then a 1,250 CAD payment);
- suspended until the approver signs (a 12,000 CAD payment), then executed;
- denied by the spend limit (a 14,000 CAD payment).

The agent then delegates the lookup to a subagent, with an attenuated mandate the gateway signs. The approver kills the parent task, and the next call from both the agent and the subagent fails. Both chains are verified at the end, signatures included:

```
== 18. Verify both evidence chains independently of the gateway, signatures included
    0 mandate_issued
    1 token_issued
    2 tool_call        payments.initiate
    3 decision         payments.initiate deny AP-DENY-PAYMENT-BEFORE-LOOKUP
    ...
   13 decision         payments.initiate escalate AP-ESCALATE-PAYMENT-OVER-10K
   14 escalation       payments.initiate escalate AP-ESCALATE-PAYMENT-OVER-10K
   15 approval         payments.initiate approved by approver@example.ca
   16 token_exchanged  payments.initiate
   17 tool_result      payments.initiate ok
   18 tool_call        payments.initiate
   19 decision         payments.initiate deny CORE-DENY-SPEND-LIMIT
   20 mandate_issued   mandate ecf4e008-8781-4738-ba11-85957369b625 depth 1
   21 revocation       killed by approver@example.ca
   22 decision         deny task-not-active
OK chain verifies: 23 events in correlation 77b1b58f-...; 2 signatures verified against trusted keys
    0 mandate_issued   mandate ecf4e008-8781-4738-ba11-85957369b625 depth 1
    ...
    6 revocation       killed by system:revocation-cascade
    7 decision         deny task-not-active
OK chain verifies: 8 events in correlation d20f419b-...; 1 signature verified against trusted keys
```

The approver console is at <http://localhost:8080/console/>. Sign in with an approver's identifier and private JWK: the demo leaves one in the `cli` container's `/demo` volume, or register your own with `POST /v1/approvers`.

Upgrading a stack started before milestone 2? Tools registered then lack their policy attributes. Run `docker compose down -v` once to start clean. Migrations apply automatically when the gateway starts.

For real agents, see the three runtime examples. Each one's only tools are calls through the gateway, and all three run the same scenario: a lookup allowed and a payment denied, a delegation to a subagent, then a kill.
- [`examples/claude-agent-sdk`](examples/claude-agent-sdk)
- [`examples/openai-agents`](examples/openai-agents)
- [`examples/google-adk`](examples/google-adk)

Each runs with a live model when that provider's key is set, and in scripted mode without one. In scripted mode their outcomes are identical, and CI checks that.

## The curl sequence

This is what `scripts/demo.sh` does. Keys, mandate signatures and DPoP proofs are made with the `mandatary` CLI. The demo runs it in the compose `cli` container (`docker compose run --rm -T cli ...`); with uv installed, `uv run mandatary ...` works the same way. `$ADMIN` is the admin token. With the dev adapter it is generated on first start: `docker compose exec -T gateway cat /var/lib/mandatary/admin-token`.

**1. Register tools.** A tool absent from the registry cannot be permitted or routed to. The registry also holds what the policy decision point needs to know about the tool: its impact tier (1 to 4), whether a call changes state, and which argument, if any, is an amount spent in CAD.

```sh
curl -X POST localhost:8080/v1/tools -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
  -d '{"tool_id":"payments.initiate","audience":"https://tools.mandatary.dev/payments","action":"initiate",
       "endpoint":"http://tools:8081/invoke/payments.initiate",
       "impact_tier":2,"state_changing":true,"spend_arg":"amount_cad"}'
```

**2. Trust a principal's signing key, with their entitlement.** The entitlement is the most any mandate they sign may grant: the tools, and optional ceilings on `max_calls`, `max_spend_cad` and `max_state_changes`. A mandate beyond it is refused at issuance ([ADR 0011](docs/adr/0011-principal-entitlements-and-oversight-measures.md)); `PUT /v1/principals/{sub}/entitlement` changes it.

```sh
mandatary dev keygen --out principal.jwk      # prints the public JWK
curl -X POST localhost:8080/v1/principals -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
  -d '{"sub":"controller@example.ca","idp":"https://idp.example.ca","jwk":<public JWK>,
       "entitlement":{"tools":["invoices.lookup","payments.initiate"],"limits":{"max_spend_cad":25000}}}'
```

**3. Enrol the agent and approve it.** The gateway computes the configuration digest from `config` and records the agent as a `draft`, with a lineage entry. It cannot obtain a token until a named approver approves its configuration ([ADR 0013](docs/adr/0013-review-fixes-before-v0-1-0.md)). Each registry change is a `registry_change` evidence event, chained per agent, so the chain is the agent's lineage.

```sh
curl -X POST localhost:8080/v1/agents -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
  -d @agent_record.json          # an agent_record without config_digest; see schemas/agent_record.schema.json
curl -X POST "localhost:8080/v1/agents/$AGENT_ID/approve" -H "Authorization: Bearer $ADMIN" \
  -H 'Content-Type: application/json' -d '{"approved_by":"model-risk@example.ca"}'
```

**4. Provision the workload credential and attest the configuration.** With the dev adapter, the operator obtains an SVID that binds the agent's workload identity to its key, as SPIRE registration would. In a deployment, the credential comes from SPIFFE, Entra or Okta instead; see [Identity](#identity). A registered attester, typically the deployment pipeline, then signs the digest of the configuration it deployed. The agent does not vouch for its own configuration.

```sh
mandatary dev keygen --out agent.jwk
curl -X POST localhost:8080/v1/dev/svid -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
  -d '{"workload_id":"spiffe://dev.mandatary/agent/ap-reconciler","jwk":<agent public JWK>}'
mandatary dev keygen --out attester.jwk
curl -X POST localhost:8080/v1/attesters -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
  -d '{"name":"deploy-pipeline","jwk":<attester public JWK>}'
mandatary dev attest --key attester.jwk --agent-id spiffe://dev.mandatary/agent/ap-reconciler --config-digest sha256:...
```

**5. The principal signs a mandate** (`schemas/task_mandate.schema.json`; the signature is a detached ES256 JWS over the canonical JSON of the other members). Its `limits` and `argument_rules` bound what the task may do; see [Policy](#policy).

```sh
mandatary mandate sign mandate.json --key principal.jwk > signed-mandate.json
```

**6. The agent requests a task token**, presenting the mandate, its workload credential, its configuration digest with the attester's statement of it, and a DPoP proof made with the key the credential is bound to.

```sh
curl -X POST localhost:8080/v1/tasks -H 'Content-Type: application/json' \
  -H "DPoP: $(mandatary dev dpop --key agent.jwk --url http://localhost:8080/v1/tasks)" \
  -d '{"mandate":<signed mandate>,"config_digest":"sha256:...","workload_credential":"<SVID>",
       "config_attestation":"<attester statement>"}'
# -> {"task_token":"...","token_type":"DPoP","expires_in":900,"corr_id":"..."}
```

**7. The agent invokes a tool through the gateway.** On allow, the gateway mints a tool token for that tool's audience and that action, valid for 30 seconds and bound by DPoP to a key the gateway holds for calling tools, and calls the tool with it. The task token never leaves the gateway.

```sh
curl -X POST localhost:8080/v1/invoke -H 'Content-Type: application/json' \
  -H "Authorization: DPoP $TOKEN" \
  -H "DPoP: $(mandatary dev dpop --key agent.jwk --url http://localhost:8080/v1/invoke --token $TOKEN)" \
  -d '{"tool":"invoices.lookup","args":{"invoice_id":"INV-1001"}}'
# 200 {"decision":{"result":"allow","rules_fired":["CORE-ALLOW-MANDATED-TOOL"],"policy_version":"bank-ap-reconciler@..."},"result":{...}}
# 403 {"decision":{"result":"deny","rules_fired":["CORE-DENY-SPEND-LIMIT"],...}}
# 202 {"status":"pending","approval_id":"...","expires_at":"...","decision":{"result":"escalate",...}}
```

**8. Sign off a suspended call.** The agent polls `GET /v1/invoke/{approval_id}` (task token and a DPoP proof for that URL) until an approver resolves it. An approver works in the console, or with the CLI:

```sh
curl -X POST localhost:8080/v1/approvers -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
  -d '{"sub":"approver@example.ca","display_name":"AP Approver","max_tier":3,"jwk":<approver public JWK>}'
mandatary approver decide <approval_id> approved --key approver.jwk --sub approver@example.ca --gateway http://localhost:8080
mandatary approver kill <corr_id> --reason "suspected compromise" --key approver.jwk --sub approver@example.ca
```

**9. Delegate to a subagent.** The agent asks for an attenuated mandate for a subagent with its own task token. The gateway refuses anything wider than the parent's mandate, reserves the child's limits from the parent's remaining budget, and signs the child mandate itself. The subagent presents it at `POST /v1/tasks` like any mandate. See [Delegation](#delegation).

```sh
curl -X POST localhost:8080/v1/delegations -H 'Content-Type: application/json' \
  -H "Authorization: DPoP $TOKEN" \
  -H "DPoP: $(mandatary dev dpop --key agent.jwk --url http://localhost:8080/v1/delegations --token $TOKEN)" \
  -d '{"mandate":{"agent_id":"spiffe://dev.mandatary/agent/lookup-helper","outcome":"Look up INV-1004",
       "permitted_tools":["invoices.lookup"],"limits":{"max_calls":2,"max_spend_cad":0},"expires":"..."}}'
# -> {"mandate":{...,"parent_mandate_id":"...","signature":{"kid":"<gateway key>",...}},"reserved":{...}}
```

**10. Close the task.** When the work is done the agent closes its own task. The gateway records `task_closed` and seals the chain; see [Evidence](#evidence).

```sh
curl -X POST localhost:8080/v1/tasks/$CORR_ID/close -H 'Content-Type: application/json' \
  -H "Authorization: DPoP $TOKEN" \
  -H "DPoP: $(mandatary dev dpop --key agent.jwk --url http://localhost:8080/v1/tasks/$CORR_ID/close --token $TOKEN)" \
  -d '{"summary":"Invoice INV-1001 reconciled"}'
# -> {"corr_id":"...","state":"closed","seal":"<gateway-signed JWS>"}
```

**11. Verify the evidence.** `mandatary verify` fetches the task's events and checks every schema, sequence number, link and hash itself. It also checks every approval and revocation signature against trusted keys: the approver's registered key (`GET /v1/approvers`), or the gateway's published key for timeouts and admin kills. Each signature must bind its event's task, approver, decision and argument digest. This catches a forged or relabelled approval even if the whole chain has been rewritten. `--file` verifies an exported JSON file offline, with `--keys` naming a file of trusted keys (`{"approvers": [...], "principals": [...], "jwks": {...}}`). The signed mandate is part of the evidence, so verify also checks its signature: the principal's registered key for a root mandate, a gateway key for a child mandate. Verification fails if signed events are present and no keys are given, unless you pass `--skip-signatures`.

```sh
mandatary verify <corr_id> --gateway http://localhost:8080 --admin-token $ADMIN -v
```

## Policy

Every invocation is decided by Cedar, outside the model, as a pure function of the mandate, the agent record, the invocation, the task's limit counters, risk signals and the policy version (invariant 2). The gateway runs one policy pack, set by `MANDATARY_POLICY_PACK` (default `bank-ap-reconciler`). A pack is a directory of `.cedar` files under [`policies/`](policies). It always includes the core policy ([`core.cedar`](src/mandatary/policy/core.cedar)), and every rule is validated against the [Cedar schema](src/mandatary/policy/schema.cedarschema) when the gateway starts; a pack that fails validation stops the gateway from starting.

Decisions are made in two steps. First, Cedar action `invoke`: any forbid denies, otherwise a permit allows. Then, only for a call that would be allowed, action `require_approval`: any permit turns the result into `escalate`. Deny therefore always outranks escalate. Every rule carries an `@id`, and every rule that fired is reported in `rules_fired`.

- **Limits.** The mandate's `max_calls`, `max_spend_cad` and `max_state_changes` bound what the task is allowed to do. A call that would take a counter past its limit is denied (`CORE-DENY-CALL-LIMIT`, `CORE-DENY-SPEND-LIMIT`, `CORE-DENY-STATE-CHANGE-LIMIT`). Only allowed calls count. They are charged when the tool token is issued, before the tool answers, so a call that fails at the tool still counts ([ADR 0004](docs/adr/0004-charge-limits-at-exchange.md)). Counters are locked for the duration of each decision, so concurrent calls cannot share a remaining budget. A spend amount must be a non-negative integer or decimal string with at most two places (`CORE-DENY-SPEND-AMOUNT-INVALID`).
- **Argument rules.** `argument_rules` maps a tool to per-argument constraints: `max`, `min`, `enum`, `const`, `pattern`. A violation denies with `CORE-DENY-ARGUMENT-RULE` plus one `ARG:<argument>:<operator>` entry per violated constraint. A constrained argument that is missing is `ARG:<argument>:required`. A mandate with malformed rules gets no token (`argument-rule-invalid`).
- **Impact tiers.** The effective tier is the higher of the mandate's `impact_tier` and the tool's. Tier 3 and above escalates (`CORE-ESCALATE-TIER-3`). An `anomaly` risk signal escalates tier 2 (`CORE-ESCALATE-ANOMALY`). Risk signals are inputs a rule may read; they cannot decide on their own. Until milestone 3 adds the approval service, an escalated call returns 403 with `"result": "escalate"` and the tool is not called.
- **Versions.** A policy version is `<pack>@<digest>` over every file in the set: core, schema and pack. The gateway stores each version's text before its first decision, so `GET /v1/policies/{version}` (admin) returns exactly what decided any recorded call.
- **Pack tests.** A pack's `cases.json` lists invocations and their expected result and rules; `uv run pytest tests/unit/test_policy_packs.py` runs every pack's cases. The example pack, [`bank-ap-reconciler`](policies/bank-ap-reconciler), adds three rules: no payment before an invoice lookup (`AP-DENY-PAYMENT-BEFORE-LOOKUP`), approval for payments over 10,000 CAD (`AP-ESCALATE-PAYMENT-OVER-10K`) and approval for any state change by an agent rated `E23:high` (`AP-ESCALATE-HIGH-RISK-STATE-CHANGE`). Its thresholds are illustrative.

## Human sign-off

An escalated call is suspended, not refused ([ADR 0002](docs/adr/0002-human-sign-off-semantics.md)).

- **Queue and routing.** The gateway opens an approval routed at the call's tier, at least tier 3. Only approvers registered with a `max_tier` at or above the approval policy's `min_approver_tier` see or can decide it. The approver is shown the mandate, the proposed call and its full arguments, the agent's rationale, the policy evaluation, the evidence so far, and the call's effect on each limit.
- **Signed decisions.** An approver signs each decision with their key: an ES256 JWS binding the approval, the task, the tool and the argument digest. The signature is the credential. Nothing an agent holds can produce one, and a principal cannot approve their own task. On approval the gateway re-checks the policy against current counters and then executes exactly the approved call, once. A deny on re-check prevails.
- **Timeouts.** Each approval policy sets a timeout, fallback and minimum approver tier for tiers 3 and 4. Core's `approval/default` allows 900 seconds at tier 3 and 3,600 at tier 4. The only fallback is deny. A deadline never falls after the task's own expiry, and an approved call on an expired task is refused (`task-expired`). A background sweep, and any read of the approval, resolves it once its deadline passes. A pack may add policies in `approval.json`; a mandate names one in `approval_policy_ref`.
- **Kill.** `POST /v1/tasks/{corr_id}/kill`, by the admin or with an approver's signed kill, revokes a running task without the agent's cooperation. The agent's next call fails, and any pending approvals are resolved as killed.
- **Tool outcomes.** Each `tool_result` event records the tool's status and a digest of its response, never the response itself ([ADR 0003](docs/adr/0003-record-tool-outcomes-as-digests.md)).
- **Evidence.** Every outcome is an `approval` event whose `sig` verifies under the approver's registered key or, for timeouts and admin kills, the gateway's published key. A kill also writes a `revocation` event before it takes effect.

## Identity

Every agent has exactly one identity, bound to its workload and its approved configuration (R1, [ADR 0006](docs/adr/0006-workload-identity-federation-and-config-attestation.md)).

- **Adapters.** The agent record's `workload_identity.type` chooses the adapter that verifies the credential. A gateway enables any of them with `MANDATARY_IDENTITY_ADAPTERS`:
  - **`spiffe`:** an **X.509-SVID** is the recommended credential: its chain is verified to the trust domain's bundle, and the agent proves possession with the SVID's own key. A **JWT-SVID** is also accepted. The bundle comes from `MANDATARY_SPIFFE_BUNDLE_URL` for trust domain `MANDATARY_SPIFFE_TRUST_DOMAIN`.
  - **`entra-fic`:** an Entra ID app-only access token, from workload identity federation, for the gateway's audience. The identity is the service principal's `oid`. Configure `MANDATARY_ENTRA_TENANT_ID`, `MANDATARY_ENTRA_AUDIENCE` and optionally `MANDATARY_ENTRA_AUTHORITY`.
  - **`okta`:** an Okta client-credentials access token. The identity is the client ID. A DPoP-bound Okta token must be proven with its key. Configure `MANDATARY_OKTA_ISSUER` and `MANDATARY_OKTA_AUDIENCE`.
  - **`dev`:** the local development CA.
- **Bearer credentials.** JWT-SVIDs and provider tokens without a key binding are bound to the first DPoP key they're presented with, and refused with any other. They're also refused once older than `MANDATARY_WORKLOAD_TOKEN_MAX_AGE_SECONDS`, default 600. This is weaker than an X.509-SVID; prefer key-bound credentials where you can.
- **Configuration attestation.** A registered attester signs the configuration digest the agent runs. The gateway refuses a token if the statement is missing, unregistered, invalid, expired, for another agent, or for a digest other than the registered and approved one. It's required by default (`MANDATARY_CONFIG_ATTESTATION`).
- **Configuration changes.** `POST /v1/agents/{id}/config` records the new configuration in the lineage, suspends the agent, and revokes its running tasks and their subagents. `POST /v1/agents/{id}/approve` approves it again.
- **Task expiry.** A task ends when its token expires, at the earlier of `MANDATARY_TASK_TOKEN_TTL_SECONDS` and the mandate's `expires`; a child task ends no later than its parent. The background sweep records `task_expired`, returns any unused reservation to the parent and seals the chain.
- **Principal kill.** A principal can kill a task running under their mandate by signing the kill with their mandate-signing key.
- **Local issuers.** The Compose stack runs `mock-idp` on port 8090, a stand-in for SPIRE, Entra and Okta. The gateway trusts it so the federated flows can be exercised end to end. It issues credentials to anyone who asks: development only.

## Delegation

A subagent gets its authority only from its parent, and never more than its parent has (invariant 5, [ADR 0005](docs/adr/0005-delegation-and-exchange.md)).

- **Attenuation.** A child mandate may name only tools its parent has. It cannot outlive the parent, lower the impact tier, change the approval policy, or loosen an argument rule; omitted argument rules are inherited. It must carry every limit the parent has, within what the parent has left. Each violation is refused with a named rule, recorded in the parent's chain with `policy_version` `delegation-checks@m4`. Depth is capped by `MANDATARY_MAX_DELEGATION_DEPTH`, default 3.
- **Reservation.** A child's limits are reserved from the parent's budget when the child mandate is issued, and the parent's own decisions count them as used. A delegation tree cannot collectively overspend its root mandate.
- **Issuance.** The gateway signs the child mandate with its own key. The subagent presents it at `POST /v1/tasks` and must still match its own registry record (invariant 1). A mandate that names a parent is accepted only if the gateway issued it, it hasn't been revoked, and the parent task is still active. The child's task token carries `depth` and `parent_mandate_id`.
- **Revocation.** Killing a task revokes every child mandate it issued and kills every running descendant. Each descendant's chain records a revocation signed by the gateway (`system:revocation-cascade`) naming the ancestor that caused it.
- **Evidence.** The parent's chain records each child mandate (`mandate_issued` with the child's mandate id and depth). The child's chain begins with the same mandate id.

## Tokens

- **Task tokens** are DPoP-bound (RFC 9449) to the agent's key. Every proof is checked for method, URL, freshness and the token hash, and a proof presented twice is refused (`dpop-proof-replayed`).
- **Tool tokens** come from an exchange inside the gateway with RFC 8693 semantics. The task token is the subject and the gateway the acting party. The token names one tool audience and one action, is bound to the argument digest and to the gateway's tool-sender DPoP key (`cnf.jkt`), and lives 30 seconds. There is no public exchange endpoint, because every tool call goes through the policy decision point.
- **Tool-side checks.** A tool checks each token with `mandatary.toolkit.ToolTokenVerifier`. It checks the signature against the gateway's JWKS, fetching it again once when a new key appears. It also checks audience, scope, the 60-second lifetime and the arguments, refuses a replayed token, and requires a DPoP proof for its own method and URL from the key the token is bound to. Pass `dpop`, `method` and `url` to `verify`; behind a proxy that rewrites the host, pass the registered endpoint.

## Evidence

- **Seals.** When a task is closed, killed or expires, the gateway signs a seal over its chain: how many events it holds and the hash of the last ([ADR 0007](docs/adr/0007-seals-exports-forwarding-and-key-history.md)). The hash chain shows an event was altered. The seal shows events were deleted from the end, or the chain was rewritten wholesale. Calls refused after the seal are still recorded after it.
- **Verification.** `mandatary verify <corr_id>` fetches the task's export from the gateway. `mandatary verify --bundle export.json` checks an export offline. Both check every schema, link and hash, every approval, kill and timeout signature, and the seal. `--keys` substitutes your own trusted keys for those in the bundle.
- **Exports.** `GET /v1/evidence/{corr_id}/export` returns a task's events, seal and trusted keys. `GET /v1/exports/e23-inventory` is the OSFI E-23 model inventory, with each agent's owner, risk rating, approval, validation, configuration, lineage and operational measures ([schema](schemas/exports/e23_inventory.schema.json)). `GET /v1/exports/aibom/{agent_id}` is a CycloneDX 1.7 AI bill of materials for one agent.
- **SIEM.** Set `MANDATARY_SIEM_URL` (and `MANDATARY_SIEM_TOKEN`) to forward every evidence event as newline-delimited JSON, at least once and in write order. A SIEM outage delays forwarding, but loses nothing and never blocks a request.
- **Tracing.** With the standard `OTEL_EXPORTER_OTLP_ENDPOINT` set, the gateway exports OpenTelemetry spans. A task's trace id is its correlation id, so a trace and its evidence chain are found by the same id. Spans never carry argument values or tokens.
- **Key rotation.** `/.well-known/jwks.json` publishes only the active signing key. `/.well-known/mandatary-evidence-keys.json` publishes every key the gateway has used, with dates, so evidence signed before a rotation still verifies. `mandatary dev rotate-key` rotates the development key.

## Evaluation

The implementation produces its own evidence of conformance (whitepaper section 9; [`evals/`](evals), [ADR 0008](docs/adr/0008-model-calls-risk-indicators-and-evaluation.md)). Everything runs against a live gateway, in CI on every push, and the reports are attached to each release.

- **Threat scenarios.** One per OWASP agentic threat, ASI01 to ASI10, plus agent impersonation. Each attempts the attack and asserts that it was blocked or held for a human, that the expected rule was recorded, and that the evidence verifies.
- **Conformance.** At least one executable check per row of the whitepaper's compliance table. `python -m evals.conformance.report` writes the conformance report, mapping each row to E-23, the GC AI Security Risk Management Framework, the Directive on Automated Decision-Making, the NIST tenets and OWASP, with the ITSP.10.033 control identifiers the framework's Appendix B gives for each row ([`docs/compliance-map.md`](docs/compliance-map.md), [ADR 0010](docs/adr/0010-itsp-10-033-identifiers-from-the-framework-appendix.md)).
- **Evidence completeness.** An Inspect task runs each runtime example and scores whether the evidence alone reconstructs what the runtime did: tool calls, decisions, escalations, model I/O digests, integrity and seals.
- **Model calls.** A runtime reports each model invocation by digest (`POST /v1/model-calls`). A reported call to a model other than the agent's approved one is refused. The gateway does not proxy model calls, so a call the runtime does not report is not checked ([ADR 0008](docs/adr/0008-model-calls-risk-indicators-and-evaluation.md)).
- **Risk indicators.** A burst of denials, or a call rate above the agent's own baseline, sets the `anomaly` signal and escalates tier-2 calls to a human. The thresholds are `MANDATARY_RISK_*` settings. A circuit breaker denies calls to a tool while at least half of its calls in the last five minutes failed (`CORE-DENY-CIRCUIT-OPEN`; `MANDATARY_BREAKER_*` settings).
- **Public-sector example.** [`examples/public-sector-intake`](examples/public-sector-intake) is a benefit intake assistant at Directive on Automated Decision-Making impact level II, against its own gateway (`docker compose --profile intake up`). Approvals go through on policy alone, as level II permits; every denial needs an explanation and a program officer's signed decision ([ADR 0009](docs/adr/0009-directive-level-ii-and-the-public-sector-intake-example.md)). Its README lists each Appendix C requirement and whether the gateway or the department meets it.

## Refusals

When the gateway refuses a request before the policy decision point runs, it records a `decision` event with `policy_version` `issuer-checks@m1` and the failed check in `rules_fired` ([ADR 0001](docs/adr/0001-record-gateway-refusals-as-decision-events.md)). Token issuance checks run in this order: `mandate-schema-invalid`, `mandate-signer-unknown`, `mandate-signer-not-principal`, `delegation-not-issued-by-gateway`, `mandate-revoked`, `mandate-signature-invalid`, `argument-rule-invalid`, `approval-policy-unknown`, `mandate-not-yet-valid`, `mandate-expired`, `mandate-replayed`, `agent-not-registered`, `identity-adapter-not-enabled`, `workload-credential-invalid`, `dpop-proof-invalid`, `workload-key-mismatch`, `workload-credential-rebound`, `dpop-proof-replayed`, `agent-not-approved`, `workload-identity-mismatch`, `config-attestation-missing`, `config-attester-unknown`, `config-attestation-invalid`, `config-attestation-mismatch`, `config-attestation-expired`, `config-digest-mismatch`, `tool-not-in-manifest`, `tool-not-registered`, `principal-entitlement-exceeded`, `principal-limit-exceeded`. Invocation checks: `task-not-active`, `dpop-proof-invalid`, `token-sender-mismatch`, `dpop-proof-replayed`, `task-token-invalid`, `agent-config-changed`; polling another task's approval records `approval-unknown` in the caller's task. A refused principal kill is recorded in the target task as `principal-not-accountable`. A call to a model outside the agent's configuration is recorded with `policy_version` `model-checks@m7`: `model-not-in-configuration`. Refused approval attempts are recorded with `policy_version` `approval-checks@m3`: `approval-payload-mismatch`, `approval-stale`, `approver-tier-insufficient`, `approver-is-principal`, and `task-expired` for an approved call whose task has ended.

## Development

```sh
uv sync --all-extras
uv run pytest                                              # unit tests, no network
scripts/typecheck.sh                                       # mypy strict, each example separately
uv run ruff check . && uv run ruff format --check .
MANDATARY_URL=http://localhost:8080 uv run pytest -m integration   # against docker compose
MANDATARY_INTAKE_URL=http://localhost:8082 uv run pytest -m integration tests/integration/test_public_sector_intake.py   # docker compose --profile intake
uv run playwright install chromium && MANDATARY_URL=http://localhost:8080 uv run pytest -m e2e   # the console, in a browser
(cd console && npm ci && npm run typecheck && npm test)              # console signing tests
```

## Repository layout

```
CLAUDE.md        purpose, invariants, conventions for anyone (or any agent) working on the code
PLAN.md          milestones and acceptance criteria
docs/            the whitepaper, figures and ADRs
schemas/         JSON Schema for the five record types (agent record, task mandate, task token, tool token, evidence event)
src/mandatary/   the gateway: registry, issuer, policy decision point, evidence log, identity adapters, CLI
policies/        policy packs (the bank-ap-reconciler and public-sector-intake examples) and their test cases
alembic/         database migrations
console/         the approver console (React, Vite), served by the gateway at /console
examples/        demo tools, mock-idp, the shared scenario, the Claude, OpenAI and Google runtime examples, and the public-sector intake example
scripts/demo.sh  the end-to-end walkthrough
tests/           unit tests (no network) and integration tests (against docker compose)
evals/           threat scenarios, conformance checks and report, evidence-completeness harness
```

Schema identifiers are published under `https://mandatary.ca/schemas/`.

## Invariants

The seven invariants in `CLAUDE.md` are the contract and the tests assert them. In short: no task token without a verified mandate and a matching registry record; a policy decision is a pure function that returns allow, deny or escalate with its rules and policy version, and model-derived signals are inputs, never the decision; every state change writes a hash-chained evidence event before it takes effect; tools receive exchanged per-tool tokens, never the task token; delegation only attenuates and revocation reaches every descendant; approval is a signed event from an authenticated approver outside any runtime; kill is a gateway operation that does not depend on the agent's cooperation.

## Licence

Apache License 2.0. Copyright 2026 Noel Kirthiraj. See [`LICENSE`](LICENSE).

The whitepaper in `docs/` is licensed separately under CC BY-NC-ND 4.0.

## Author

Noel Kirthiraj, Toronto. noel@kirthiraj.com
