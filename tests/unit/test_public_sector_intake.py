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
"""Milestone 8: the public-sector intake example at Directive on Automated Decision-Making level II.

The policy cases live in ``policies/public-sector-intake/cases.json`` and run in
``test_policy_packs.py``; the example itself runs against a real gateway in
``tests/integration/test_public_sector_intake.py``. These tests cover what the example claims
about the Directive (version modified 2025-06-24), and the conformance row that cites it.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from evals.conformance.rows import ROWS
from examples.demo_tools.app import TOOLS as BANK_TOOLS

ROOT = Path(__file__).resolve().parents[2]
EXAMPLE = ROOT / "examples" / "public-sector-intake"
PACK = ROOT / "policies" / "public-sector-intake"

# Appendix C of the Directive, every requirement row, as the Directive names them.
APPENDIX_C = (
    "Notice",
    "Explanation",
    "Peer review",
    "Gender-based Analysis Plus",
    "Training",
    "Ensuring human involvement",
    "Approval for the system to operate",
)


def readme() -> str:
    return (EXAMPLE / "README.md").read_text("utf-8")


def test_the_example_and_its_pack_exist() -> None:
    for name in ("agent.py", "README.md"):
        assert (EXAMPLE / name).is_file(), name
    assert (ROOT / "examples" / "demo_tools" / "intake.py").is_file()
    assert (PACK / "rules.cedar").is_file()
    cases = json.loads((PACK / "cases.json").read_text("utf-8"))["cases"]
    assert len(cases) >= 10


def test_the_pack_cites_the_directive_for_each_rule() -> None:
    rules = (PACK / "rules.cedar").read_text("utf-8")
    ids = re.findall(r'@id\("([^"]+)"\)', rules)
    assert sorted(ids) == ["PSI-DENY-DECISION-BEFORE-ASSESSMENT", "PSI-ESCALATE-DENIAL"]
    assert "Directive on Automated Decision-Making" in rules
    assert "6.3.13" in rules or "Appendix C" in rules


def test_the_readme_accounts_for_every_level_ii_requirement() -> None:
    text = readme()
    assert "2025-06-24" in text  # the version of the Directive read
    table = [line for line in text.splitlines() if line.startswith("| ")]
    for requirement in APPENDIX_C:
        rows = [line for line in table if line.startswith(f"| {requirement} ")]
        assert len(rows) == 1, requirement
        # Each row says who meets it: the gateway (with the evidence it leaves) or the department.
        assert "Gateway" in rows[0] or "Department" in rows[0], rows[0]


def test_the_readme_says_escalating_denials_exceeds_level_ii() -> None:
    text = readme()
    assert "exceeds" in text and "Level II" in text
    assert "Level III" in text  # where a human final decision becomes mandatory


def test_the_intake_tools_are_separate_from_the_bank_demo_tools() -> None:
    from examples.demo_tools.intake import TOOLS

    assert set(TOOLS) == {"applications.read", "eligibility.assess", "decisions.approve", "decisions.deny"}
    assert not set(TOOLS) & set(BANK_TOOLS)


def test_conformance_row_6_states_the_directive_accurately() -> None:
    """At level II the Directive lets the system decide; a human final decision is required at III and IV."""
    row = next(r for r in ROWS if r.number == 6)
    assert "Levels II to IV" not in row.dadm
    assert "III" in row.dadm and "IV" in row.dadm
