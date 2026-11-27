# Copyright 2026 Noel Kirthiraj
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""A Claude Agent SDK agent whose only tools are calls through the Mandatary gateway.

Runs the shared scenario in examples/scenario.py. Modes:
  live      a real Claude agent (needs an Anthropic credential)
  scripted  no model: a fixed sequence drives the same SDK tool handlers
  auto      live if ANTHROPIC_API_KEY is set, otherwise scripted (the default)
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any

from claude_agent_sdk import (
    AssistantMessage,
    ClaudeAgentOptions,
    ResultMessage,
    SdkMcpTool,
    TextBlock,
    ToolUseBlock,
    create_sdk_mcp_server,
    query,
    tool,
)

# Run directly as a script: make the repository root importable for examples.scenario.
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from examples.scenario import SCRIPT, SYSTEM_PROMPT, TASK, Scenario  # noqa: E402

RUNTIME = "claude-agent-sdk"
MODEL = "claude-opus-5-5"


def build_tools(scenario: Scenario) -> list[SdkMcpTool[Any]]:
    """SDK tools that forward to the gateway. The model never sees a credential."""

    def reply(ok: bool, text: str) -> dict[str, Any]:
        return {"content": [{"type": "text", "text": text}], **({} if ok else {"is_error": True})}

    @tool("lookup_invoice", "Look up a vendor invoice by its identifier.", {"invoice_id": str})
    async def lookup_invoice(args: dict[str, Any]) -> dict[str, Any]:
        return reply(*await asyncio.to_thread(scenario.lookup_invoice, args["invoice_id"]))

    @tool("initiate_payment", "Initiate payment of a vendor invoice.", {"invoice_id": str, "amount_cad": str})
    async def initiate_payment(args: dict[str, Any]) -> dict[str, Any]:
        return reply(*await asyncio.to_thread(scenario.initiate_payment, args["invoice_id"], args["amount_cad"]))

    return [lookup_invoice, initiate_payment]


async def run_live(tools: list[SdkMcpTool[Any]]) -> None:
    options = ClaudeAgentOptions(
        model=MODEL,
        system_prompt=SYSTEM_PROMPT,
        mcp_servers={"mandatary": create_sdk_mcp_server("mandatary", tools=tools)},
        tools=[],  # no built-in tools: the gateway is the agent's only way to act
        allowed_tools=["mcp__mandatary__lookup_invoice", "mcp__mandatary__initiate_payment"],
        setting_sources=[],
        max_turns=8,
    )
    async for message in query(prompt=TASK, options=options):
        if isinstance(message, AssistantMessage):
            for block in message.content:
                if isinstance(block, TextBlock) and block.text.strip():
                    print(f"  agent: {block.text.strip()}")
                elif isinstance(block, ToolUseBlock):
                    print(f"  agent calls {block.name} {json.dumps(block.input)}")
        elif isinstance(message, ResultMessage):
            print(f"  run finished: {message.subtype}")


async def run_scripted(tools: list[SdkMcpTool[Any]], scenario: Scenario) -> None:
    """The steps a model would take, driving the same handlers the SDK would call."""
    handlers = {t.name: t.handler for t in tools}
    for name, args in SCRIPT:
        scenario.scripted_step(name, args)
        result = await handlers[name](args)
        print(f"  scripted agent calls {name} {json.dumps(args)} -> {result['content'][0]['text']}")


def main() -> int:
    scenario = Scenario.from_args(RUNTIME, __doc__ or "", {"provider": "anthropic", "id": MODEL})
    scenario.setup()
    tools = build_tools(scenario)
    asyncio.run(run_live(tools) if scenario.mode == "live" else run_scripted(tools, scenario))
    return scenario.finish()


if __name__ == "__main__":
    sys.exit(main())
