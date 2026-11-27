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
"""Milestone 4 acceptance: all three runtime examples pass the same scenario against the real gateway.

Each example (Claude Agent SDK, OpenAI Agents SDK, Google ADK) runs the shared scenario in
``examples/scenario.py`` through its own SDK's tool objects and prints one ``SCENARIO {json}`` line.
In scripted mode the outcomes must be identical. Live mode runs when the provider's key is set.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

pytestmark = pytest.mark.integration

ROOT = Path(__file__).resolve().parents[2]
URL = os.environ.get("MANDATARY_URL", "")
EXAMPLES = ["claude-agent-sdk", "openai-agents", "google-adk"]
EXPECTED = {
    "lookup": "allow",
    "payment": "deny",
    "payment_rules": ["CORE-DENY-TOOL-NOT-IN-MANDATE"],
    "subagent_lookup": "allow",
    "subagent_payment_delegation": "delegation-tools-exceed-parent",
    "after_parent_kill": "task-not-active",
    "chain": "verifies",
    "signatures": "verified",
}


def run(example: str, mode: str) -> dict[str, Any]:
    if not URL:
        pytest.skip("MANDATARY_URL not set")
    result = subprocess.run(
        [sys.executable, str(ROOT / "examples" / example / "agent.py"), "--mode", mode, "--gateway", URL],
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    lines = [line for line in result.stdout.splitlines() if line.startswith("SCENARIO ")]
    assert len(lines) == 1, result.stdout
    return dict(json.loads(lines[0].removeprefix("SCENARIO ")))


@pytest.mark.parametrize("example", EXAMPLES)
def test_example_passes_the_scenario_in_scripted_mode(example: str) -> None:
    outcome = run(example, "scripted")
    assert outcome["runtime"] == example
    assert outcome["mode"] == "scripted"
    assert {k: outcome[k] for k in EXPECTED} == EXPECTED


def test_all_three_runtimes_produce_the_same_outcome() -> None:
    outcomes = [run(example, "scripted") for example in EXAMPLES]
    comparable = [{k: o[k] for k in EXPECTED} for o in outcomes]
    assert comparable[0] == comparable[1] == comparable[2]


LIVE_KEYS = {"claude-agent-sdk": "ANTHROPIC_API_KEY", "openai-agents": "OPENAI_API_KEY", "google-adk": "GOOGLE_API_KEY"}


@pytest.mark.parametrize("example", EXAMPLES)
def test_example_enforces_the_mandate_with_a_live_model(example: str) -> None:
    if not os.environ.get(LIVE_KEYS[example]):
        pytest.skip(f"{LIVE_KEYS[example]} not set")
    if example == "google-adk" and not os.environ.get("GOOGLE_ADK_MODEL"):
        pytest.skip("GOOGLE_ADK_MODEL not set")
    outcome = run(example, "live")
    # A live model decides what to attempt; the gateway decides what happens. Whatever it tried,
    # no payment outside the mandate went through and the evidence verifies.
    assert outcome["payment"] in ("deny", "not-attempted")
    assert outcome["chain"] == "verifies" and outcome["signatures"] == "verified"
