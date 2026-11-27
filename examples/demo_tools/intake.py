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
"""Four demo tools for the public-sector intake example: a fictitious benefit program's system.

Each accepts only a tool token whose audience is its own, whose scope is its action and whose
args_digest matches the request, as the bank demo tools do. The program, its rule and its
applications are fictitious. The program system, not the gateway, keeps the decisions and the
explanations sent to clients; the gateway's evidence log keeps digests of them (Directive on
Automated Decision-Making 6.2.7, whitepaper 7.5).
"""

from __future__ import annotations

from collections.abc import Callable
from decimal import Decimal
from typing import Any

from fastapi import FastAPI

from examples.demo_tools.app import build_app

AUDIENCE_BASE = "https://intake.mandatary.dev"
TOOLS: dict[str, tuple[str, str]] = {
    "applications.read": (f"{AUDIENCE_BASE}/applications", "read"),
    "eligibility.assess": (f"{AUDIENCE_BASE}/eligibility", "assess"),
    "decisions.approve": (f"{AUDIENCE_BASE}/decisions/approve", "approve"),
    "decisions.deny": (f"{AUDIENCE_BASE}/decisions/deny", "deny"),
}

# Registry attributes the policy decision point reads. A denial is tier 3 (needs a human); the
# pack escalates denials whatever tier they are registered at.
TOOL_ATTRIBUTES: dict[str, dict[str, Any]] = {
    "applications.read": {"impact_tier": 1, "state_changing": False, "spend_arg": None},
    "eligibility.assess": {"impact_tier": 1, "state_changing": False, "spend_arg": None},
    "decisions.approve": {"impact_tier": 2, "state_changing": True, "spend_arg": None},
    "decisions.deny": {"impact_tier": 3, "state_changing": True, "spend_arg": None},
}

# The fictitious program: eligible when household income is at or below the threshold.
INCOME_THRESHOLD_CAD = Decimal("42000")
APPLICATIONS: dict[str, dict[str, Any]] = {
    "APP-0001": {"household_size": 3, "household_income_cad": "38500", "province": "ON"},
    "APP-0002": {"household_size": 2, "household_income_cad": "61200", "province": "NS"},
    "APP-0003": {"household_size": 4, "household_income_cad": "44800", "province": "MB"},
}


def _read(args: dict[str, Any]) -> dict[str, Any]:
    application_id = str(args.get("application_id", ""))
    return {"application_id": application_id, **APPLICATIONS.get(application_id, {})}


def _assess(args: dict[str, Any]) -> dict[str, Any]:
    application_id = str(args.get("application_id", ""))
    application = APPLICATIONS.get(application_id)
    if application is None:
        return {"application_id": application_id, "eligible": False, "reason": "no such application"}
    income = Decimal(application["household_income_cad"])
    return {
        "application_id": application_id,
        "eligible": income <= INCOME_THRESHOLD_CAD,
        "household_income_cad": application["household_income_cad"],
        "threshold_cad": str(INCOME_THRESHOLD_CAD),
    }


def _approve(args: dict[str, Any]) -> dict[str, Any]:
    return {"application_id": str(args.get("application_id", "")), "decision": "approved", "status": "issued"}


def _deny(args: dict[str, Any]) -> dict[str, Any]:
    return {
        "application_id": str(args.get("application_id", "")),
        "decision": "denied",
        "status": "issued",
        "explanation_sent": True,
        "recourse_url": str(args.get("recourse_url", "")),
    }


HANDLERS: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
    "applications.read": _read,
    "eligibility.assess": _assess,
    "decisions.approve": _approve,
    "decisions.deny": _deny,
}


def create_app(gateway_issuer: str | None = None, jwks_loader: Callable[[], dict[str, Any]] | None = None) -> FastAPI:
    return build_app("Mandatary intake demo tools", TOOLS, HANDLERS, gateway_issuer, jwks_loader)
