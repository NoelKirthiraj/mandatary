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
"""Milestone 7 acceptance: the evidence-completeness score is reported for the three example agents.

Runs the Inspect task in ``evals/harness/completeness.py`` against the live gateway. Each sample
runs one runtime example in scripted mode, which writes its own trace; the scorer judges the
evidence alone against it.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from evals.harness.completeness import RUNTIMES, run_completeness
from evals.support import Live

pytestmark = pytest.mark.completeness


def test_completeness_is_scored_and_reported_for_all_three_runtimes(live: Live, tmp_path: Path) -> None:
    report_path = tmp_path / "completeness-report.json"
    report = run_completeness(gateway=live.url, admin_token=live.admin.admin_token, out=report_path)

    assert json.loads(report_path.read_text()) == report
    scored = {entry["runtime"]: entry for entry in report["results"]}
    assert set(scored) == set(RUNTIMES) == {"claude-agent-sdk", "openai-agents", "google-adk"}
    for runtime, entry in scored.items():
        assert entry["score"] == 1.0, (runtime, entry["criteria"])
        assert entry["mode"] == "scripted"
        assert entry["tasks"] >= 2  # the agent's task and its subagent's
    assert report["mean_score"] == 1.0
    assert report["inspect_log"]
