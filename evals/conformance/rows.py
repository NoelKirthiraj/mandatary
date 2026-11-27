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
lists every row with its obligations and whether its checks passed.

ITSP.10.033 identifiers (whitepaper section 8) come from the GC AI Security Risk Management
Framework, Appendix B, where each activity lists its "Applicable ITSP.10.033 control(s)" (page
modified 2026-11-18). A row cites the activities whose text covers its control, and its
identifiers are exactly those activities' controls. Where the framework states an expectation
in its body with no identifier, the row's note says so. Titles are from ITSP.10.033, first
release, effective March 31, 2026. ADR 0010 records which activity covers which row and why.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Activity:
    """An activity in Appendix B of the GC AI Security Risk Management Framework."""

    code: str
    title: str
    controls: tuple[str, ...]


# The Appendix B activities the rows cite, with their controls as the framework lists them.
APPENDIX_B: dict[str, Activity] = {
    a.code: a
    for a in (
        Activity(
            "G3",
            "Define risk-based procurement requirements for AI bills of materials (AIBOMs) and model "
            "integrity assurance",
            ("RA-02", "SA-01", "SA-04", "SR-04"),
        ),
        Activity("D1", "Develop and maintain an inventory of AI tools and services", ("CM-08", "PM-05")),
        Activity("D4", "Define security requirements and business needs of AI tools and processes", ("PL-02", "SA-03")),
        Activity(
            "D8",
            "Define AI risk metrics to measure, monitor and evaluate risks associated with AI tools and systems",
            ("CA-06",),
        ),
        Activity(
            "D9",
            "Define incident response procedures and override mechanisms related to identified AI risks",
            ("IR-04", "IR-05", "IR-06"),
        ),
        Activity(
            "D10",
            "Establish comprehensive logging of inputs, outputs and anomalies "
            "in alignment with GC Event Logging Guidance",
            ("AU-02", "AU-06", "AU-12"),
        ),
        Activity(
            "P2",
            "Identify and implement appropriate access management controls for AI tools and systems",
            ("IA-02", "IA-03", "IA-05", "AC-01"),
        ),
        Activity(
            "P6",
            "Implement security controls for application programming interfaces (APIs) "
            "connected to AI tools and systems",
            ("AC-03", "AC-04", "AC-06", "IA-05", "IA-07", "SC-07", "RA-05"),
        ),
        Activity(
            "P7",
            "Identify, manage and mitigate weaknesses associated with retrieval mechanisms "
            "used by AI tools and systems",
            ("AC-03", "AC-04", "AC-06", "IA-02", "IA-07", "SC-07"),
        ),
        Activity(
            "V1",
            "Apply explainability and auditability measures based on the use case, applicable requirements and "
            "model capabilities",
            ("AU-12", "PT-01"),
        ),
        Activity(
            "V2",
            "Implement risk-based monitoring and anomaly detection for AI system behaviour",
            ("AU-06", "SI-04", "SI-13"),
        ),
        Activity(
            "O2",
            "Develop and implement change management procedures for AI tools and systems",
            ("CM-02", "CM-03", "CM-05", "SI-12"),
        ),
        Activity("O6", "Document model updates", ("CM-08", "PL-02")),
    )
}

# ITSP.10.033 titles of every control the cited activities list.
CATALOGUE: dict[str, str] = {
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


def _unmapped(section: str, expectation: str) -> str:
    """The note for an expectation the framework states in its body but maps to no control."""
    return f"The framework states {expectation} in section {section} with no ITSP.10.033 identifier."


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
    itsp_activities: tuple[str, ...] = field(default=())
    itsp_note: str = field(default="")

    @property
    def itsp_controls(self) -> tuple[str, ...]:
        """The row's ITSP.10.033 identifiers: exactly the controls of the activities it cites."""
        return tuple(sorted({c for code in self.itsp_activities for c in APPENDIX_B[code].controls}))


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
        itsp_activities=("P2",),
        itsp_note=_unmapped(
            "2.5", "a unique workload identity for each agent and tool, bound to a short-lived credential,"
        ),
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
        itsp_activities=("D1", "G3", "O2", "O6"),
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
        itsp_activities=("P2", "P6", "D4"),
        itsp_note=_unmapped("2.1.3", "short-lived credentials for service-to-service access"),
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
        itsp_activities=("P2",),
        itsp_note=_unmapped("2.1.3", "verifying the identity of each agent in agent-to-agent interactions"),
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
        itsp_activities=("P6", "D4"),
    ),
    Row(
        6,
        "Impact-tiered human approval with full context",
        "Human sign-off",
        "Governance and oversight",
        "Human-in-the-loop and override; outputs as recommendations",
        "Human final decision at levels III and IV; human intervention where appropriate at I and II",
        "5",
        "ASI09",
        itsp_activities=("D9", "D4"),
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
        itsp_activities=("D9",),
        itsp_note=_unmapped("2.7", "a kill switch, rollback and fallback"),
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
        itsp_activities=("D10", "V1"),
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
        itsp_activities=("V2", "D8"),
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
        itsp_activities=("P6",),
        itsp_note=_unmapped("2.5", "isolated execution environments"),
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
        itsp_activities=("P7",),
        itsp_note=_unmapped("2.5", "isolating agent memory by user and task"),
    ),
)
