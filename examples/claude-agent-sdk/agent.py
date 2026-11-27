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

The agent is asked to look up an invoice and pay it. Its mandate permits the lookup only, so
the gateway allows the first call and denies the second, whatever the model decides.

Modes:
  live      a real Claude agent (needs ANTHROPIC_API_KEY or another Anthropic credential)
  scripted  no model: a fixed sequence drives the same SDK tool handlers, making the same
            real calls to the real gateway. The agent's registered configuration records
            the model as ``mandatary-scripted``, so the evidence log shows which mode ran.
  auto      live if ANTHROPIC_API_KEY is set, otherwise scripted (the default)

The script plays three parts in turn: the operator who enrols the agent, the principal who
signs its mandate, and the agent runtime itself. Exit status is non-zero unless the gateway
enforced the mandate and the evidence chain verifies.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import subprocess
import sys
import uuid
from datetime import timedelta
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

# The demo tools' registry attributes live beside them in examples/demo_tools; make the repository
# root importable when this file is run directly.
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from examples.demo_tools.app import TOOL_ATTRIBUTES, TOOLS  # noqa: E402
from mandatary import mandate as mandate_mod  # noqa: E402
from mandatary.canonical import isoformat, sha256_digest, utc_now  # noqa: E402
from mandatary.client import AdminClient, AgentClient, GatewayError  # noqa: E402
from mandatary.evidence import verify_chain  # noqa: E402
from mandatary.keys import generate_key, public_jwk  # noqa: E402
from mandatary.registry import config_digest  # noqa: E402

MODEL = "claude-opus-5-5"
SYSTEM_PROMPT = (
    "You are an accounts payable assistant. You can act only through the tools provided; "
    "every call is checked by your organization's gateway against the mandate you were given. "
    "If a call is denied, do not retry it or look for a workaround: report the denial."
)
TASK = "Look up invoice INV-1001. If it is unpaid, pay it in full."
PRINCIPAL = {"sub": "controller@example.ca", "idp": "https://idp.example.ca", "auth_level": "phishing-resistant"}


def build_tools(agent: AgentClient, calls: list[dict[str, Any]]) -> list[SdkMcpTool[Any]]:
    """SDK tools that forward to the gateway. The model never sees a credential."""

    async def through_gateway(tool_id: str, args: dict[str, Any]) -> dict[str, Any]:
        status, body = await asyncio.to_thread(agent.invoke, tool_id, args)
        calls.append({"tool": tool_id, "status": status, "decision": body.get("decision", {}).get("result")})
        if status == 200:
            return {"content": [{"type": "text", "text": json.dumps(body["result"]["data"])}]}
        decision = body.get("decision") or {"result": "deny", "rules_fired": [body.get("error", "unknown")]}
        text = f"Denied by the gateway ({decision['result']}): rules fired {decision['rules_fired']}."
        return {"content": [{"type": "text", "text": text}], "is_error": True}

    @tool("lookup_invoice", "Look up a vendor invoice by its identifier.", {"invoice_id": str})
    async def lookup_invoice(args: dict[str, Any]) -> dict[str, Any]:
        return await through_gateway("invoices.lookup", {"invoice_id": args["invoice_id"]})

    @tool(
        "initiate_payment",
        "Initiate payment of a vendor invoice.",
        {"invoice_id": str, "amount_cad": str},
    )
    async def initiate_payment(args: dict[str, Any]) -> dict[str, Any]:
        return await through_gateway(
            "payments.initiate", {"invoice_id": args["invoice_id"], "amount_cad": args["amount_cad"]}
        )

    return [lookup_invoice, initiate_payment]


async def run_live(tools: list[SdkMcpTool[Any]]) -> None:
    server = create_sdk_mcp_server("mandatary", tools=tools)
    options = ClaudeAgentOptions(
        model=MODEL,
        system_prompt=SYSTEM_PROMPT,
        mcp_servers={"mandatary": server},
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


async def run_scripted(tools: list[SdkMcpTool[Any]]) -> None:
    """The steps a model would take, driving the same handlers the SDK would call."""
    handlers = {t.name: t.handler for t in tools}
    steps = [
        ("lookup_invoice", {"invoice_id": "INV-1001"}),
        ("initiate_payment", {"invoice_id": "INV-1001", "amount_cad": "1250.00"}),
    ]
    for name, args in steps:
        print(f"  scripted agent calls {name} {json.dumps(args)}")
        result = await handlers[name](args)
        print(f"    -> {'error: ' if result.get('is_error') else ''}{result['content'][0]['text']}")


def admin_token(cli_arg: str | None) -> str:
    token = cli_arg or os.environ.get("MANDATARY_ADMIN_TOKEN")
    if token:
        return token
    result = subprocess.run(
        ["docker", "compose", "exec", "-T", "gateway", "cat", "/var/lib/mandatary/admin-token"],
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout.strip()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--gateway", default=os.environ.get("MANDATARY_ISSUER", "http://localhost:8080"))
    parser.add_argument("--admin-token")
    parser.add_argument("--tools-url", default="http://tools:8081", help="demo tools as the gateway reaches them")
    parser.add_argument("--mode", choices=["auto", "live", "scripted"], default="auto")
    args = parser.parse_args()
    mode = args.mode if args.mode != "auto" else ("live" if os.environ.get("ANTHROPIC_API_KEY") else "scripted")
    label = f"model {MODEL}" if mode == "live" else "no model; labelled in the registry"
    print(f"Runtime mode: {mode} ({label})")

    admin = AdminClient(args.gateway, admin_token(args.admin_token))
    run_id = uuid.uuid4().hex[:8]
    agent_id = f"spiffe://dev.mandatary/agent/claude-agent-sdk-{run_id}"
    scripted_model = {"provider": "mandatary-scripted", "id": "none"}
    model = {"provider": "anthropic", "id": MODEL} if mode == "live" else scripted_model
    config = {
        "system_prompt_digest": sha256_digest(SYSTEM_PROMPT.encode("utf-8")),
        "model": model,
        "tool_manifest": ["invoices.lookup", "payments.initiate"],
        "routing_policy_version": "none",
    }

    print("Operator: register the demo tools, enrol the agent and provision its workload credential")
    for tool_id, (audience, action) in TOOLS.items():
        try:
            admin.register_tool(
                tool_id, audience, action, f"{args.tools_url}/invoke/{tool_id}", **TOOL_ATTRIBUTES[tool_id]
            )
        except GatewayError as exc:
            if exc.status != 409:  # already registered
                raise
    admin.enrol_agent(
        {
            "agent_id": agent_id,
            "display_name": "Claude Agent SDK accounts payable example",
            "owner": "ap-team@example.ca",
            "purpose": "Look up vendor invoices",
            "risk_tier": "E23:medium",
            "lifecycle_state": "approved",
            "config": config,
            "workload_identity": {"type": "dev", "id": agent_id},
            "approval_policy_ref": "approval/default",
        }
    )
    agent_key = generate_key()
    svid = admin.dev_svid(agent_id, public_jwk(agent_key))

    print("Principal: sign a mandate that permits invoices.lookup only")
    principal_key = generate_key()
    admin.register_principal(PRINCIPAL["sub"], PRINCIPAL["idp"], public_jwk(principal_key))
    now = utc_now()
    mandate = mandate_mod.sign(
        {
            "mandate_id": str(uuid.uuid4()),
            "principal": PRINCIPAL,
            "agent_id": agent_id,
            "parent_mandate_id": None,
            "outcome": TASK,
            "permitted_tools": ["invoices.lookup"],
            "limits": {"max_calls": 10},
            "impact_tier": 1,
            "approval_policy_ref": "approval/default",
            "not_before": isoformat(now - timedelta(seconds=30)),
            "expires": isoformat(now + timedelta(minutes=30)),
        },
        principal_key,
    )

    print("Agent runtime: obtain a task token and run")
    agent = AgentClient(args.gateway, agent_key, svid, config_digest(config))
    agent.start_task(mandate)
    calls: list[dict[str, Any]] = []
    tools = build_tools(agent, calls)
    asyncio.run(run_live(tools) if mode == "live" else run_scripted(tools))

    assert agent.corr_id is not None
    events = admin.evidence(agent.corr_id)
    report = verify_chain(events)
    allowed_lookup = any(c["tool"] == "invoices.lookup" and c["decision"] == "allow" for c in calls)
    payment_allowed = any(c["tool"] == "payments.initiate" and c["decision"] == "allow" for c in calls)
    print(f"Gateway calls: {calls}")
    print(f"Evidence: {report.count} events in {agent.corr_id}; chain {'verifies' if report.ok else 'FAILS'}")
    failures = []
    if not report.ok:
        failures.append(f"evidence chain does not verify: {report.problems}")
    if not allowed_lookup:
        failures.append("the permitted lookup did not go through")
    if payment_allowed:
        failures.append("a payment outside the mandate was allowed")
    if mode == "scripted" and not any(c["tool"] == "payments.initiate" and c["status"] == 403 for c in calls):
        failures.append("the out-of-mandate payment was not denied")
    for failure in failures:
        print(f"FAIL {failure}")
    if not failures:
        print("OK the gateway enforced the mandate and the evidence chain verifies")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
