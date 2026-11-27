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
"""The conformance report (whitepaper 9.2): every row of Table 3, its obligations, and its checks.

    MANDATARY_URL=http://localhost:8080 python -m evals.conformance.report --out reports/

runs the conformance checks against the live gateway and writes ``conformance-report.json`` and
``conformance-report.md``. It exits non-zero unless every row passed. A row passes only if it
has checks and all of them passed; a skipped or missing check is reported as a gap.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx2 as httpx
import pytest

from evals.conformance.rows import ROWS, Row
from mandatary import __version__
from mandatary.canonical import isoformat, utc_now

HERE = Path(__file__).resolve().parent


@dataclass(frozen=True)
class CheckResult:
    nodeid: str
    outcome: str  # passed, failed, skipped


def _status(results: list[CheckResult]) -> str:
    if not results:
        return "not-checked"
    if any(r.outcome == "failed" for r in results):
        return "fail"
    if all(r.outcome == "passed" for r in results):
        return "pass"
    return "skipped"


def build_report(rows: tuple[Row, ...], results: dict[int, list[CheckResult]], meta: dict[str, str]) -> dict[str, Any]:
    entries = []
    for row in rows:
        checks = results.get(row.number, [])
        entries.append(
            {
                "row": row.number,
                "control": row.control,
                "component": row.component,
                "obligations": {
                    "e23": row.e23,
                    "gc_rmf": row.gc_rmf,
                    "dadm": row.dadm,
                    "nist": row.nist,
                    "owasp": row.owasp,
                },
                "status": _status(checks),
                "checks": [{"check": c.nodeid, "outcome": c.outcome} for c in checks],
                "scope_note": row.scope_note,
                "itsp": {
                    "activities": list(row.itsp_activities),
                    "controls": list(row.itsp_controls),
                    "note": row.itsp_note,
                },
            }
        )
    return {
        "title": "Mandatary conformance report",
        "generated_at": isoformat(utc_now()),
        "meta": meta,
        "conformant": all(e["status"] == "pass" for e in entries),
        "rows": entries,
    }


def render_markdown(report: dict[str, Any]) -> str:
    meta = report["meta"]
    lines = [
        "# Mandatary conformance report",
        "",
        f"Generated {report['generated_at']} for {meta.get('ref', 'an unreleased build')} "
        f"(commit {meta.get('commit', 'unknown')}), gateway {meta.get('gateway_version', '?')}, "
        f"policy {meta.get('policy_version', '?')}.",
        "",
        f"**Result: {'conformant' if report['conformant'] else 'not conformant'}.** Each row of whitepaper "
        "Table 3 is checked against a running gateway; a row passes only if every check for it passed.",
        "",
        "| Row | Control | E-23 | GC AI Security RMF | DADM | NIST | OWASP | Status |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for row in report["rows"]:
        o = row["obligations"]
        lines.append(
            f"| {row['row']} | {row['control']} | {o['e23']} | {o['gc_rmf']} | {o['dadm']} | {o['nist']} | "
            f"{o['owasp']} | {row['status']} |"
        )
    notes = [r for r in report["rows"] if r["scope_note"]]
    if notes:
        lines += ["", "## Scope notes", ""]
        lines += [f"- **Row {r['row']}.** {r['scope_note']}" for r in notes]
    lines += [
        "",
        "## ITSP.10.033 controls",
        "",
        "From the GC AI Security Risk Management Framework, Appendix B (see docs/compliance-map.md).",
        "",
        "| Row | Appendix B activities | ITSP.10.033 controls |",
        "| --- | --- | --- |",
    ]
    for row in report["rows"]:
        itsp = row["itsp"]
        note = f" {itsp['note']}" if itsp["note"] else ""
        lines.append(f"| {row['row']} | {', '.join(itsp['activities'])} | {', '.join(itsp['controls'])}{note} |")
    lines += ["", "## Checks", ""]
    for row in report["rows"]:
        for check in row["checks"]:
            lines.append(f"- Row {row['row']}: `{check['check']}`: {check['outcome']}")
    return "\n".join(lines) + "\n"


class _Collector:
    """A pytest plugin that records each conformance check's outcome by row."""

    def __init__(self) -> None:
        self.results: dict[int, list[CheckResult]] = {}

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        if report.when != "call" and not (report.when == "setup" and report.outcome == "skipped"):
            return
        row = getattr(report, "conformance_row", None)
        if row is not None:
            self.results.setdefault(row, []).append(CheckResult(report.nodeid, report.outcome))

    @pytest.hookimpl(hookwrapper=True)
    def pytest_runtest_makereport(self, item: pytest.Item, call: pytest.CallInfo[None]) -> Any:
        outcome = yield
        marker = item.get_closest_marker("conformance")
        if marker is not None:
            outcome.get_result().conformance_row = marker.kwargs["row"]


def _meta() -> dict[str, str]:
    def git(*args: str) -> str:
        try:
            return subprocess.run(["git", *args], capture_output=True, text=True, check=True).stdout.strip()
        except (OSError, subprocess.CalledProcessError):
            return "unknown"

    return {
        "gateway_version": __version__,
        "gateway": os.environ.get("MANDATARY_URL", ""),
        "policy_version": os.environ.get("MANDATARY_POLICY_VERSION", ""),
        "commit": git("rev-parse", "--short", "HEAD"),
        "ref": os.environ.get("GITHUB_REF_NAME") or git("describe", "--tags", "--always"),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", default="reports", help="directory for conformance-report.json and .md")
    args = parser.parse_args(argv)
    collector = _Collector()
    pytest.main(
        [str(HERE / "test_conformance.py"), "-q", "-p", "no:cacheprovider", "-m", "conformance"], plugins=[collector]
    )
    meta = _meta()
    if not meta["policy_version"] and meta["gateway"]:
        try:
            meta["policy_version"] = httpx.get(f"{meta['gateway'].rstrip('/')}/healthz", timeout=5).json()[
                "policy_version"
            ]
        except Exception:  # the report still renders without it
            meta["policy_version"] = "unknown"
    report = build_report(ROWS, collector.results, meta)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "conformance-report.json").write_text(json.dumps(report, indent=2) + "\n", "utf-8")
    (out / "conformance-report.md").write_text(render_markdown(report), "utf-8")
    print(f"{'conformant' if report['conformant'] else 'NOT conformant'}: {out / 'conformance-report.md'}")
    return 0 if report["conformant"] else 1


if __name__ == "__main__":
    sys.exit(main())
