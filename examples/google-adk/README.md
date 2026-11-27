# Google ADK example

A Google Agent Development Kit agent whose only tools are calls through the Mandatary gateway. It runs the scenario shared by all three runtime examples ([`examples/scenario.py`](../scenario.py)):
1. The agent's mandate permits the invoice lookup only, so the lookup is allowed and the payment is denied, whatever the model decides.
2. The agent delegates the lookup to a subagent. A request to delegate the payment tool as well is refused.
3. The parent is killed, and the subagent's next call fails.
4. Both evidence chains verify, signatures included.

```sh
docker compose up -d --wait
uv sync --all-extras
uv run python examples/google-adk/agent.py --mode scripted   # no model, no key
GOOGLE_API_KEY=... GOOGLE_ADK_MODEL=<gemini model> uv run python examples/google-adk/agent.py --mode live
```

Live mode needs `GOOGLE_ADK_MODEL`, the Gemini model to use; the example does not pick one for you. Scripted mode invokes the functions the ADK `FunctionTool` objects wrap, with no model, and records the model as `mandatary-scripted` in the registry. The script prints one `SCENARIO {json}` line and exits non-zero unless the gateway enforced the mandate, the delegation and the kill.
