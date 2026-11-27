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
"""Milestone 8 acceptance: the public-sector intake example runs against a real gateway.

The example needs a gateway loaded with the ``public-sector-intake`` pack, which the compose
profile ``intake`` provides (``docker compose --profile intake up``): its own gateway, store and
tools, beside the default stack. ``MANDATARY_INTAKE_URL`` points at that gateway.

Three applications, one task each, at Directive on Automated Decision-Making level II:

- APP-0001 is eligible: the agent approves it with no human involved, as level II permits.
  Before that, an approval attempted ahead of the assessment is refused.
- APP-0002 is ineligible: a denial without an explanation is refused; a denial with one is
  escalated, a program officer signs off, and only then does the gateway issue it.
- APP-0003 is ineligible on the agent's reading, but the officer rejects the denial: a human
  override (Directive 6.3.4), recorded as a signed approval event, and no denial reaches the tool.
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
URL = os.environ.get("MANDATARY_INTAKE_URL", "")
EXPECTED = {
    "approval_before_assessment": "deny",
    "approval_before_assessment_rules": ["PSI-DENY-DECISION-BEFORE-ASSESSMENT"],
    "eligible_approval": "allow",
    "eligible_approval_issued": True,
    "denial_without_explanation": "deny",
    "denial_without_explanation_rules": ["ARG:explanation:required", "CORE-DENY-ARGUMENT-RULE"],
    "denial": "escalate",
    "denial_rules": ["CORE-ESCALATE-TIER-3", "PSI-ESCALATE-DENIAL"],
    "denial_after_sign_off": "issued",
    "overridden_denial": "rejected",
    "overridden_denial_issued": False,
    "chains": "verify",
    "signatures": "verified",
}


@pytest.fixture(scope="module")
def outcome() -> dict[str, Any]:
    if not URL:
        pytest.skip("MANDATARY_INTAKE_URL not set (docker compose --profile intake up)")
    result = subprocess.run(
        [sys.executable, str(ROOT / "examples" / "public-sector-intake" / "agent.py"), "--gateway", URL],
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    lines = [line for line in result.stdout.splitlines() if line.startswith("SCENARIO ")]
    assert len(lines) == 1, result.stdout
    return dict(json.loads(lines[0].removeprefix("SCENARIO ")))


def test_the_example_does_what_level_ii_and_the_pack_require(outcome: dict[str, Any]) -> None:
    assert {k: outcome[k] for k in EXPECTED} == EXPECTED


def test_the_gateway_loaded_the_intake_pack(outcome: dict[str, Any]) -> None:
    assert outcome["policy_version"].startswith("public-sector-intake@")


def test_the_agent_is_rated_under_the_directive(outcome: dict[str, Any]) -> None:
    assert outcome["risk_tier"] == "DADM:level-2"


def test_a_signed_off_denial_reaches_the_tool_only_after_the_approval(outcome: dict[str, Any]) -> None:
    events = outcome["evidence"]["APP-0002"]
    # Reading and assessing exchange tokens too; what matters is what follows the escalation.
    after = events[events.index("escalation") :]
    assert after[:4] == ["escalation", "approval", "token_exchanged", "tool_result"]


def test_an_overridden_denial_never_reaches_the_tool(outcome: dict[str, Any]) -> None:
    events = outcome["evidence"]["APP-0003"]
    after = events[events.index("escalation") :]
    assert after[:2] == ["escalation", "approval"]
    assert "token_exchanged" not in after and "tool_result" not in after


def test_the_eligible_approval_involves_no_human(outcome: dict[str, Any]) -> None:
    events = outcome["evidence"]["APP-0001"]
    assert "escalation" not in events and "approval" not in events
    assert "tool_result" in events
