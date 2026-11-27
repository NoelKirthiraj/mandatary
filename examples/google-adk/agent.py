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
"""A Google ADK agent whose only tools are calls through the Mandatary gateway.

Runs the shared scenario in examples/scenario.py. Modes:
  live      a real Gemini model through ADK (needs GOOGLE_API_KEY and GOOGLE_ADK_MODEL, the
            model name; it is not guessed)
  scripted  no model: a fixed sequence invokes the same ADK FunctionTool objects
  auto      live if GOOGLE_API_KEY is set, otherwise scripted (the default)
"""

from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path

from google.adk.agents import LlmAgent
from google.adk.runners import InMemoryRunner
from google.adk.tools.function_tool import FunctionTool
from google.genai import types

# Run directly as a script: make the repository root importable for examples.scenario.
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from examples.scenario import SCRIPT, SYSTEM_PROMPT, TASK, Scenario  # noqa: E402

RUNTIME = "google-adk"


def build_tools(scenario: Scenario) -> list[FunctionTool]:
    """ADK function tools that forward to the gateway. The model never sees a credential."""

    async def lookup_invoice(invoice_id: str) -> str:
        """Look up a vendor invoice by its identifier."""
        return (await asyncio.to_thread(scenario.lookup_invoice, invoice_id))[1]

    async def initiate_payment(invoice_id: str, amount_cad: str) -> str:
        """Initiate payment of a vendor invoice. amount_cad is the amount in Canadian dollars."""
        return (await asyncio.to_thread(scenario.initiate_payment, invoice_id, amount_cad))[1]

    return [FunctionTool(lookup_invoice), FunctionTool(initiate_payment)]


async def run_live(tools: list[FunctionTool], model: str) -> None:
    agent = LlmAgent(name="accounts_payable", model=model, instruction=SYSTEM_PROMPT, tools=list(tools))
    runner = InMemoryRunner(agent=agent, app_name="mandatary-example")
    session = await runner.session_service.create_session(app_name="mandatary-example", user_id="operator")
    message = types.Content(role="user", parts=[types.Part(text=TASK)])
    async for event in runner.run_async(user_id="operator", session_id=session.id, new_message=message):
        for part in (event.content.parts or []) if event.content else []:
            if part.text:
                print(f"  agent: {part.text.strip()}")
            elif part.function_call:
                print(f"  agent calls {part.function_call.name} {dict(part.function_call.args or {})}")


async def run_scripted(tools: list[FunctionTool], scenario: Scenario) -> None:
    """The steps a model would take, invoking the functions the same ADK FunctionTool objects wrap."""
    by_name = {t.name: t for t in tools}
    for name, args in SCRIPT:
        scenario.scripted_step(name, args)
        result = await by_name[name].func(**args)
        print(f"  scripted agent calls {name} {args} -> {result}")


def main() -> int:
    model_name = os.environ.get("GOOGLE_ADK_MODEL", "")
    scenario = Scenario.from_args(RUNTIME, __doc__ or "", {"provider": "google", "id": model_name or "unset"})
    if scenario.mode == "live" and not model_name:
        print("FAIL live mode needs GOOGLE_ADK_MODEL, the Gemini model to use")
        return 2
    scenario.setup()
    tools = build_tools(scenario)
    asyncio.run(run_live(tools, model_name) if scenario.mode == "live" else run_scripted(tools, scenario))
    return scenario.finish()


if __name__ == "__main__":
    sys.exit(main())
