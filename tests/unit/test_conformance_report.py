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
"""Milestone 7: building the conformance report from check results (whitepaper 9.2).

A row passes only if it has checks and every one passed. A skipped check is a gap, not a pass,
and the report is conformant only when every row passes.
"""

from __future__ import annotations

from evals.conformance.report import CheckResult, build_report, render_markdown
from evals.conformance.rows import ROWS

META = {"gateway_version": "0.0.1", "policy_version": "bank-ap-reconciler@abc", "commit": "deadbee", "ref": "v0.1.0"}


def all_passing() -> dict[int, list[CheckResult]]:
    return {
        row.number: [CheckResult(f"evals/conformance/test_conformance.py::row{row.number}", "passed")] for row in ROWS
    }


def test_every_row_passing_is_conformant() -> None:
    report = build_report(ROWS, all_passing(), META)
    assert report["conformant"] is True
    assert [r["status"] for r in report["rows"]] == ["pass"] * len(ROWS)
    assert report["rows"][0]["obligations"]["owasp"] == "ASI03, ASI04, ASI10"
    assert report["meta"] == META


def test_a_failing_check_fails_its_row_and_the_report() -> None:
    results = all_passing()
    results[5].append(CheckResult("evals/conformance/test_conformance.py::row5b", "failed"))
    report = build_report(ROWS, results, META)
    assert report["conformant"] is False
    assert report["rows"][4]["status"] == "fail"


def test_a_row_with_no_checks_or_only_skips_is_a_gap() -> None:
    results = all_passing()
    del results[2]
    results[8] = [CheckResult("evals/conformance/test_conformance.py::row8", "skipped")]
    report = build_report(ROWS, results, META)
    assert report["conformant"] is False
    statuses = {r["row"]: r["status"] for r in report["rows"]}
    assert (statuses[2], statuses[8]) == ("not-checked", "skipped")


def test_scope_notes_are_carried_into_the_report() -> None:
    report = build_report(ROWS, all_passing(), META)
    row11 = next(r for r in report["rows"] if r["row"] == 11)
    assert "runtime's responsibility" in row11["scope_note"]


def test_the_markdown_report_lists_every_row_with_its_status() -> None:
    markdown = render_markdown(build_report(ROWS, all_passing(), META))
    assert markdown.startswith("# Mandatary conformance report")
    assert "v0.1.0" in markdown and "bank-ap-reconciler@abc" in markdown
    for row in ROWS:
        assert row.control in markdown
    assert markdown.count("| pass |") == len(ROWS)
