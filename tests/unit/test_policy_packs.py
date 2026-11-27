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
"""Data-driven policy tests: every ``policies/<pack>/cases.json`` is decided by core plus that pack."""

from __future__ import annotations

import json
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from mandatary.policy import Counters, Invocation, decide, load_pack
from tests.conftest import agent_config, agent_record, unsigned_mandate

POLICIES = Path(__file__).resolve().parents[2] / "policies"
PACKS = sorted(p for p in POLICIES.iterdir() if (p / "cases.json").is_file())


def _cases() -> list[tuple[Path, dict[str, Any], dict[str, Any]]]:
    out: list[tuple[Path, dict[str, Any], dict[str, Any]]] = []
    for pack in PACKS:
        spec = json.loads((pack / "cases.json").read_text("utf-8"))
        out.extend((pack, spec["defaults"], case) for case in spec["cases"])
    return out


CASES = _cases()


def test_the_example_pack_exists_and_has_cases() -> None:
    assert POLICIES / "bank-ap-reconciler" in PACKS
    assert len([c for c in CASES if c[0].name == "bank-ap-reconciler"]) >= 10


@pytest.mark.parametrize("pack", PACKS, ids=[p.name for p in PACKS])
def test_pack_loads_and_validates(pack: Path) -> None:
    policy = load_pack(pack)
    assert policy.version.startswith(f"{pack.name}@")


@pytest.mark.parametrize(("pack", "defaults", "case"), CASES, ids=[f"{p.name}: {c['name']}" for p, _, c in CASES])
def test_case(pack: Path, defaults: dict[str, Any], case: dict[str, Any]) -> None:
    mandate = unsigned_mandate(**{**defaults["mandate"], **case.get("mandate", {})})
    agent_overrides = {**defaults["agent"], **case.get("agent", {})}
    agent = agent_record(
        config=agent_config(agent_overrides.pop("tool_manifest")),
        **agent_overrides,
    )
    tool = {**defaults["tools"], **case.get("tools", {})}[case["tool"]]
    invocation = Invocation(
        tool=case["tool"],
        action=tool["action"],
        args=case["args"],
        impact_tier=tool["impact_tier"],
        state_changing=tool["state_changing"],
        spend_arg=tool["spend_arg"],
    )
    raw = {**defaults["counters"], **case.get("counters", {})}
    counters = Counters(
        calls=raw["calls"],
        spend_cad=Decimal(raw["spend_cad"]),
        state_changes=raw["state_changes"],
        tools_used=frozenset(raw["tools_used"]),
    )
    risk = {**defaults["risk"], **case.get("risk", {})}

    decision = decide(mandate, agent, invocation, counters, risk, load_pack(pack))

    assert decision.result == case["expect"]["result"]
    assert sorted(decision.rules_fired) == sorted(case["expect"]["rules_fired"])
