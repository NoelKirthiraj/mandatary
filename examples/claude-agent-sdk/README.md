# Claude Agent SDK example

A Claude Agent SDK agent whose only tools are calls through the Mandatary gateway. The agent has no built-in tools (`tools=[]`), so the gateway is its only way to act. It runs the scenario shared by all three runtime examples ([`examples/scenario.py`](../scenario.py)):
1. The agent's mandate permits the invoice lookup only, so the lookup is allowed and the payment is denied, whatever the model decides.
2. The agent delegates the lookup to a subagent. A request to delegate the payment tool as well is refused.
3. The parent is killed, and the subagent's next call fails.
4. Both evidence chains verify, signatures included.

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

The script prints one `SCENARIO {json}` line, identical across the three runtimes in scripted mode. It exits non-zero unless the gateway enforced the mandate, the delegation and the kill, and the evidence verifies. CI runs all three examples in scripted mode on every push, and in live mode on release tags for each provider whose key is configured.
