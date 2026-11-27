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
"""Evidence completeness as an Inspect task (whitepaper 9.3).

Each sample runs one runtime example against the live gateway, which writes the runtime's own
trace. The scorer fetches the export bundle of every task in the trace and judges the evidence
alone against it (``evals/harness/scoring.py``). No model is called: the solver runs the agent
itself, and Inspect's mock model satisfies the framework.

    MANDATARY_URL=http://localhost:8080 python -m evals.harness.completeness --out reports/

writes ``completeness-report.json`` with a score per runtime.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import httpx2 as httpx
from inspect_ai import Task, eval
from inspect_ai.dataset import MemoryDataset, Sample
from inspect_ai.scorer import Score, Target, mean, scorer
from inspect_ai.solver import Generate, TaskState, solver

from evals.harness.scoring import score_evidence
from evals.support import admin_token as default_admin_token
from evals.support import gateway_url

ROOT = Path(__file__).resolve().parents[2]
RUNTIMES = ("claude-agent-sdk", "openai-agents", "google-adk")


@solver
def run_example(gateway: str, token: str, mode: str):  # type: ignore[no-untyped-def]
    """Run the sample's runtime example; keep its trace and outcome in the sample store."""

    async def solve(state: TaskState, generate: Generate) -> TaskState:
        runtime = str(state.metadata["runtime"])
        with tempfile.TemporaryDirectory() as tmp:
            trace_path = Path(tmp) / "trace.json"
            result = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "examples" / runtime / "agent.py"),
                    "--mode",
                    mode,
                    "--gateway",
                    gateway,
                    "--trace-out",
                    str(trace_path),
                ],
                capture_output=True,
                text=True,
                timeout=600,
                check=False,
                env={**os.environ, "MANDATARY_ADMIN_TOKEN": token},
            )
            state.store.set("exit_code", result.returncode)
            state.store.set("stdout", result.stdout[-4000:])
            state.store.set("trace", json.loads(trace_path.read_text()) if trace_path.exists() else None)
        return state

    return solve


@scorer(metrics=[mean()])
def evidence_completeness(gateway: str, token: str):  # type: ignore[no-untyped-def]
    async def score(state: TaskState, target: Target) -> Score:
        trace = state.store.get("trace")
        if trace is None:
            return Score(value=0.0, explanation=f"the example wrote no trace: {state.store.get('stdout')}")
        headers = {"Authorization": f"Bearer {token}"}
        bundles = {
            corr_id: httpx.get(f"{gateway}/v1/evidence/{corr_id}/export", headers=headers, timeout=30).json()
            for corr_id in trace["corr_ids"]
        }
        result = score_evidence(trace, bundles)
        criteria = {name: {"passed": ok, "detail": detail} for name, (ok, detail) in result.criteria.items()}
        failed = [name for name, (ok, _) in result.criteria.items() if not ok]
        return Score(
            value=result.score,
            explanation="all criteria met" if not failed else f"failed: {', '.join(failed)}",
            metadata={
                "criteria": criteria,
                "tasks": len(trace["corr_ids"]),
                "mode": trace["mode"],
                "exit_code": state.store.get("exit_code"),
            },
        )

    return score


def completeness_task(gateway: str, token: str, mode: str = "scripted") -> Task:
    samples = [Sample(input=f"Run the {r} example", id=r, metadata={"runtime": r}) for r in RUNTIMES]
    return Task(
        name="mandatary_evidence_completeness",
        dataset=MemoryDataset(samples),
        solver=run_example(gateway, token, mode),
        scorer=evidence_completeness(gateway, token),
    )


def run_completeness(gateway: str, admin_token: str, out: Path, mode: str = "scripted") -> dict[str, Any]:
    """Run the task, write ``out`` (a JSON report) and return the report."""
    log_dir = out.parent / "inspect-logs"
    logs = eval(
        completeness_task(gateway.rstrip("/"), admin_token, mode),
        model="mockllm/model",
        log_dir=str(log_dir),
        display="none",
        max_samples=1,
    )
    log = logs[0]
    results = []
    for sample in log.samples or []:
        score = next(iter((sample.scores or {}).values()))
        meta = score.metadata or {}
        results.append(
            {
                "runtime": sample.id,
                "score": float(score.value),  # type: ignore[arg-type]
                "mode": meta.get("mode"),
                "tasks": meta.get("tasks", 0),
                "criteria": meta.get("criteria", {}),
                "explanation": score.explanation,
            }
        )
    report = {
        "evaluation": "evidence completeness (whitepaper 9.3)",
        "gateway": gateway,
        "mean_score": sum(r["score"] for r in results) / len(results) if results else 0.0,
        "results": results,
        "inspect_log": str(log.location),
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2) + "\n", "utf-8")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", default="reports", help="directory for completeness-report.json")
    parser.add_argument("--mode", default="scripted", choices=["scripted", "live"])
    args = parser.parse_args(argv)
    gateway = gateway_url()
    if not gateway:
        raise SystemExit("set MANDATARY_URL to the gateway to evaluate")
    report = run_completeness(gateway, default_admin_token(), Path(args.out) / "completeness-report.json", args.mode)
    for entry in report["results"]:
        print(f"{entry['runtime']}: {entry['score']:.2f} ({entry['explanation']})")
    print(f"mean: {report['mean_score']:.2f}")
    return 0 if report["mean_score"] == 1.0 else 1


if __name__ == "__main__":
    sys.exit(main())
