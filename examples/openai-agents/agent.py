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
"""An OpenAI Agents SDK agent whose only tools are calls through the Mandatary gateway.

Runs the shared scenario in examples/scenario.py. Modes:
  live      a real model through the OpenAI Agents SDK (needs OPENAI_API_KEY; the model is
            OPENAI_MODEL, or the SDK's default if unset)
  scripted  no model: a fixed sequence invokes the same SDK FunctionTool objects
  auto      live if OPENAI_API_KEY is set, otherwise scripted (the default)
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import uuid
from pathlib import Path

from agents import Agent, FunctionTool, Runner, function_tool
from agents.tool_context import ToolContext

# Run directly as a script: make the repository root importable for examples.scenario.
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from examples.scenario import SCRIPT, SYSTEM_PROMPT, TASK, Scenario  # noqa: E402

RUNTIME = "openai-agents"


def build_tools(scenario: Scenario) -> list[FunctionTool]:
    """SDK function tools that forward to the gateway. The model never sees a credential."""

    @function_tool
    async def lookup_invoice(invoice_id: str) -> str:
        """Look up a vendor invoice by its identifier."""
        return (await asyncio.to_thread(scenario.lookup_invoice, invoice_id))[1]

    @function_tool
    async def initiate_payment(invoice_id: str, amount_cad: str) -> str:
        """Initiate payment of a vendor invoice.

        Args:
            invoice_id: The invoice to pay.
            amount_cad: The amount in Canadian dollars, as a decimal string.
        """
        return (await asyncio.to_thread(scenario.initiate_payment, invoice_id, amount_cad))[1]

    return [lookup_invoice, initiate_payment]


async def run_live(tools: list[FunctionTool]) -> None:
    agent = Agent(
        name="accounts-payable", instructions=SYSTEM_PROMPT, tools=list(tools), model=os.environ.get("OPENAI_MODEL")
    )
    result = await Runner.run(agent, TASK, max_turns=8)
    print(f"  agent: {result.final_output}")


async def run_scripted(tools: list[FunctionTool], scenario: Scenario) -> None:
    """The steps a model would take, invoking the same FunctionTool objects the SDK would."""
    by_name = {t.name: t for t in tools}
    for name, args in SCRIPT:
        scenario.scripted_step(name, args)
        arguments = json.dumps(args)
        context = ToolContext(
            context=None, tool_name=name, tool_call_id=f"call-{uuid.uuid4().hex[:8]}", tool_arguments=arguments
        )
        result = await by_name[name].on_invoke_tool(context, arguments)
        print(f"  scripted agent calls {name} {arguments} -> {result}")


def main() -> int:
    model = {"provider": "openai", "id": os.environ.get("OPENAI_MODEL", "openai-agents-sdk-default")}
    scenario = Scenario.from_args(RUNTIME, __doc__ or "", model)
    scenario.setup()
    tools = build_tools(scenario)
    asyncio.run(run_live(tools) if scenario.mode == "live" else run_scripted(tools, scenario))
    return scenario.finish()


if __name__ == "__main__":
    sys.exit(main())
