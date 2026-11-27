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
"""Milestone 8: ITSP.10.033 identifiers for each row of whitepaper Table 3 (whitepaper section 8).

The identifiers come from the GC AI Security Risk Management Framework, Appendix B, where each
activity lists its "Applicable ITSP.10.033 control(s)" (page modified 2026-11-18). A row cites
the activities whose text covers its control; its identifiers are exactly those activities'
controls, so none is invented here. Where the framework states an expectation in its body
without any identifier, the row says so. Every identifier is checked against the catalogue,
ITSP.10.033 first release, effective March 31, 2026.
"""

from __future__ import annotations

import re
from pathlib import Path

from evals.conformance.report import CheckResult, build_report, render_markdown
from evals.conformance.rows import APPENDIX_B, CATALOGUE, ROWS, Row

ROOT = Path(__file__).resolve().parents[2]

# Appendix B, as published: activity code -> its "Applicable ITSP.10.033 control(s)", in the
# framework's order. Only the activities the rows cite are listed.
FRAMEWORK = {
    "G3": ("RA-02", "SA-01", "SA-04", "SR-04"),
    "D1": ("CM-08", "PM-05"),
    "D4": ("PL-02", "SA-03"),
    "D8": ("CA-06",),
    "D9": ("IR-04", "IR-05", "IR-06"),
    "D10": ("AU-02", "AU-06", "AU-12"),
    "P2": ("IA-02", "IA-03", "IA-05", "AC-01"),
    "P6": ("AC-03", "AC-04", "AC-06", "IA-05", "IA-07", "SC-07", "RA-05"),
    "P7": ("AC-03", "AC-04", "AC-06", "IA-02", "IA-07", "SC-07"),
    "V1": ("AU-12", "PT-01"),
    "V2": ("AU-06", "SI-04", "SI-13"),
    "O2": ("CM-02", "CM-03", "CM-05", "SI-12"),
    "O6": ("CM-08", "PL-02"),
}

# Which Appendix B activities each Table 3 row cites.
ROW_ACTIVITIES = {
    1: ("P2",),
    2: ("D1", "G3", "O2", "O6"),
    3: ("P2", "P6", "D4"),
    4: ("P2",),
    5: ("P6", "D4"),
    6: ("D9", "D4"),
    7: ("D9",),
    8: ("D10", "V1"),
    9: ("V2", "D8"),
    10: ("P6",),
    11: ("P7",),
}

# Expectations the framework states in its body with no identifier: row -> the section it is in.
UNMAPPED = {
    1: "2.5",  # a unique workload identity for each agent and tool, bound to a short-lived credential
    3: "2.1.3",  # prefer short-lived credentials
    4: "2.1.3",  # verify the identity of each agent in agent-to-agent interactions
    7: "2.7",  # kill switch, rollback and fallback
    10: "2.5",  # isolated execution environments
    11: "2.5",  # isolate agent memory by user and task
}

# ITSP.10.033 titles, as the catalogue gives them.
TITLES = {
    "AC-01": "Access control policy and procedures",
    "AC-03": "Access enforcement",
    "AC-04": "Information flow enforcement",
    "AC-06": "Least privilege",
    "AU-02": "Event logging",
    "AU-06": "Audit record review, analysis, and reporting",
    "AU-12": "Audit record generation",
    "CA-06": "Authorization",
    "CM-02": "Baseline configuration",
    "CM-03": "Configuration change control",
    "CM-05": "Access restrictions for change",
    "CM-08": "System component inventory",
    "IA-02": "Identification and authentication (organizational users)",
    "IA-03": "Device identification and authentication",
    "IA-05": "Authenticator management",
    "IA-07": "Cryptographic module authentication",
    "IR-04": "Incident handling",
    "IR-05": "Incident monitoring",
    "IR-06": "Incident reporting",
    "PL-02": "System security and privacy plans",
    "PM-05": "System and program inventory",
    "PT-01": "Personal information handling and transparency policy and procedures",
    "RA-02": "Security categorization",
    "RA-05": "Vulnerability monitoring and scanning",
    "SA-01": "System and services acquisition policy and procedures",
    "SA-03": "System development lifecycle",
    "SA-04": "Acquisition process",
    "SC-07": "Boundary protection",
    "SI-04": "System monitoring",
    "SI-12": "Information management and retention",
    "SI-13": "Predictable failure prevention",
    "SR-04": "Provenance",
}


def row(number: int) -> Row:
    return next(r for r in ROWS if r.number == number)


def test_appendix_b_is_recorded_as_published() -> None:
    assert {code: a.controls for code, a in APPENDIX_B.items()} == FRAMEWORK
    for activity in APPENDIX_B.values():
        assert activity.title  # the framework's title for the activity


def test_each_row_cites_the_activities_that_cover_it() -> None:
    assert {r.number: r.itsp_activities for r in ROWS} == ROW_ACTIVITIES


def test_a_rows_identifiers_are_exactly_its_activities_controls() -> None:
    for r in ROWS:
        expected = sorted({c for code in ROW_ACTIVITIES[r.number] for c in FRAMEWORK[code]})
        assert list(r.itsp_controls) == expected, r.number


def test_expectations_the_framework_leaves_unmapped_are_named_not_filled_in() -> None:
    for number, section in UNMAPPED.items():
        note = row(number).itsp_note
        assert f"section {section}" in note and "no ITSP.10.033 identifier" in note, number
    for r in ROWS:
        if r.number not in UNMAPPED:
            assert r.itsp_note == "", r.number


def test_every_identifier_is_in_the_catalogue_with_its_title() -> None:
    used = {c for r in ROWS for c in r.itsp_controls}
    assert {c: CATALOGUE[c] for c in used} == {c: TITLES[c] for c in used}
    assert all(re.fullmatch(r"[A-Z]{2}-\d{2}(\(\d{2}\))?", c) for c in CATALOGUE)


def test_the_conformance_report_carries_the_identifiers() -> None:
    meta = {"gateway_version": "0.1.0", "policy_version": "p@1", "commit": "c", "ref": "r"}
    results = {r.number: [CheckResult(f"row{r.number}", "passed")] for r in ROWS}
    report = build_report(ROWS, results, meta)
    row8 = next(r for r in report["rows"] if r["row"] == 8)
    assert row8["itsp"] == {
        "activities": ["D10", "V1"],
        "controls": ["AU-02", "AU-06", "AU-12", "PT-01"],
        "note": "",
    }
    markdown = render_markdown(report)
    assert "ITSP.10.033" in markdown
    assert "AU-02, AU-06, AU-12, PT-01" in markdown


def test_the_compliance_map_lists_every_row_with_its_identifiers_and_sources() -> None:
    text = (ROOT / "docs" / "compliance-map.md").read_text("utf-8")
    assert "2026-11-18" in text  # the framework page read
    assert "March 31, 2026" in text  # the catalogue edition
    assert "not yet inserted" not in text
    lines = [line for line in text.splitlines() if line.startswith("| ")]
    for r in ROWS:
        matching = [line for line in lines if line.startswith(f"| {r.number} |")]
        assert len(matching) == 1, r.number
        for code in r.itsp_activities:
            assert code in matching[0], (r.number, code)
        for control in r.itsp_controls:
            assert control in matching[0], (r.number, control)
    for control, title in TITLES.items():
        assert f"{control} {title}" in text, control
