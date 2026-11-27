# ADR 0003: Record tool outcomes as a status and a digest

Status: accepted, before milestone 4
Date: 2026-11-27

## Context

The `tool_result` event recorded the action (tool, argument digest, redacted arguments) but not the outcome. An auditor replaying a chain could see that a 12,000 CAD payment was approved, exchanged and sent, but not whether the tool succeeded, which is the first thing they will ask. Section 7.5 of the whitepaper already says model and tool outputs are stored as digests so the record can be checked against the runtime's own trace. The evidence_event schema had no field for it, and CLAUDE.md requires an ADR for a schema change.

## Decision

Add an optional `result` object to `schemas/evidence_event.schema.json`, required on `tool_result` events written by the gateway:

```json
"result": {"status": "ok" | "error", "digest": "sha256:<hex>"}
```

- `status` is `ok` if the tool answered with a 2xx response, and `error` otherwise, including when the tool could not be reached.
- `digest` is the SHA-256 of the canonical JSON of the tool's response body. For an unreachable or non-JSON tool, it is the digest of the error object the gateway returned to the agent in its place.

The response itself is not stored. Like arguments, it may carry regulated data, and the evidence log must not become a second store of it. The agent, and the approval service for an approved call, still receive the full response.

## Consequences

An auditor can tell from the chain alone whether each executed call succeeded, and can match the digest against the tool's or the runtime's own log. The field is additive: chains written before this change still verify, and `tool_result` events in them simply lack `result`. `mandatary verify -v` prints the status.
