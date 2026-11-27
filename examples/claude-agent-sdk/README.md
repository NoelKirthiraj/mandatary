# Claude Agent SDK example

A Claude Agent SDK agent whose only tools are calls through the Mandatary gateway. It is asked to look up invoice INV-1001 and pay it. Its mandate permits the lookup only, so the gateway allows the lookup and denies the payment, whatever the model decides. The agent has no built-in tools (`tools=[]`), so the gateway is its only way to act.

The script plays three parts in turn: the operator who enrols the agent and provisions its workload credential, the principal who signs the mandate, and the agent runtime.

## Run

```sh
docker compose up -d --wait
uv sync --all-extras
uv run python examples/claude-agent-sdk/agent.py            # live if ANTHROPIC_API_KEY is set, else scripted
uv run python examples/claude-agent-sdk/agent.py --mode live
uv run python examples/claude-agent-sdk/agent.py --mode scripted
```

The admin token is read from `MANDATARY_ADMIN_TOKEN` or, failing that, from the gateway container.

## Modes

- **live**: Claude (`claude-opus-5-5`) runs the task through the SDK. This needs an Anthropic credential and incurs model usage.
- **scripted**: no model. A fixed sequence (lookup, then payment) calls the same SDK tool handlers, which make the same real calls to the real gateway. The agent is enrolled with model provider `mandatary-scripted`, so the registry and evidence log show which mode ran. CI uses this mode on every push and runs live mode on release tags when an `ANTHROPIC_API_KEY` secret is configured.

The script exits non-zero unless the lookup was allowed, no payment was allowed, and the task's evidence chain verifies. In scripted mode it also requires the payment to have been denied.
