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
"""The rows of whitepaper Table 3 (controls and obligations), which the conformance checks cover.

Each check in ``test_conformance.py`` is marked ``@pytest.mark.conformance(row=N)``. The report
lists every row with its obligations and whether its checks passed. The ITSP.10.033 identifiers
are not yet inserted (whitepaper section 8); the GC framework column names the expectation.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Row:
    number: int
    control: str
    component: str
    e23: str
    gc_rmf: str
    dadm: str
    nist: str
    owasp: str
    scope_note: str = field(default="")


ROWS: tuple[Row, ...] = (
    Row(
        1,
        "Unique verifiable agent identity bound to workload and configuration digest",
        "Registry, issuer",
        "Inventory: identification, owner",
        "Non-person entity identity; workload identity federation",
        "Accountability",
        "1",
        "ASI03, ASI04, ASI10",
    ),
    Row(
        2,
        "Register exports owner, risk rating, validation, approval, lineage",
        "Registry",
        "Minimum inventory; lineage",
        "AI bill of materials; change tracking",
        "AIA inputs",
        "9",
        "ASI04",
    ),
    Row(
        3,
        "Signed mandate; no standing privilege; per-task short-lived sender-bound tokens",
        "Issuer",
        "Use within approved scope",
        "Short-lived credentials; least agency",
        "Scope",
        "3, 4, 6",
        "ASI03",
    ),
    Row(
        4,
        "Attenuating delegation; intersection of grant and entitlement",
        "Issuer",
        "Scope and approval",
        "Delegation bounded by originating user; mutual agent verification",
        "n/a",
        "2",
        "ASI03, ASI07",
    ),
    Row(
        5,
        "Deterministic versioned policy decision at every invocation",
        "Policy decision point",
        "Risk-proportionate controls",
        "Least agency; untrusted tool output; approval above threshold",
        "Impact-level requirements",
        "7, 8",
        "ASI01, ASI02, ASI05",
    ),
    Row(
        6,
        "Impact-tiered human approval with full context",
        "Human sign-off",
        "Governance and oversight",
        "Human-in-the-loop and override; outputs as recommendations",
        "Levels II to IV intervention",
        "5",
        "ASI09",
    ),
    Row(
        7,
        "Out-of-band termination with cascading revocation",
        "Human sign-off, issuer",
        "Retirement and contingency",
        "Kill switch, rollback, fallback",
        "Recourse",
        "4, 10",
        "ASI08, ASI10",
    ),
    Row(
        8,
        "Append-only hash-chained evidence with correlation, policy version, approvals, I/O digests",
        "Evidence log",
        "Monitoring; audit evidence",
        "Logging of inputs, outputs, events; audit trails",
        "Record keeping",
        "10",
        "ASI06, ASI09",
    ),
    Row(
        9,
        "Per-agent baselines and risk indicators",
        "Evidence log",
        "Ongoing monitoring",
        "Key risk indicators scaled to risk",
        "Ongoing testing",
        "9",
        "ASI06, ASI10",
        "Deterministic indicators (deny burst, call rate against the agent's own baseline) set the anomaly "
        "signal; no statistical or model-based anomaly detection.",
    ),
    Row(
        10,
        "Exchanged audience-scoped tool tokens; task token never released",
        "Issuer",
        "Third-party controls",
        "Isolated execution",
        "n/a",
        "3, 4",
        "ASI03, ASI05",
    ),
    Row(
        11,
        "Memory isolated per principal and task",
        "Runtime guidance",
        "Data controls",
        "Memory isolation by user and task",
        "Privacy",
        "n/a",
        "ASI06",
        "The gateway isolates task state (tokens, approvals, evidence) per task; isolating the agent "
        "runtime's own memory is the runtime's responsibility and is not checked here.",
    ),
)
