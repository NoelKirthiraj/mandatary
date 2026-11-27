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
"""Approval policies: per-tier timeouts, fallback and approver tier, versioned with the pack.

An approval policy lives in a pack's ``approval.json`` (core ships ``approval/default``) and
is named by the mandate's ``approval_policy_ref``. The tier an escalation is routed at is the
call's effective tier, but never below 3.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from mandatary.policy import PolicyLoadError, core_policy, load_pack


def test_core_ships_the_default_approval_policy() -> None:
    default = core_policy().approval_policies["approval/default"]
    assert default.for_tier(3).timeout_seconds == 900
    assert default.for_tier(4).timeout_seconds == 3600
    assert default.for_tier(3).fallback == "deny"
    assert default.for_tier(3).min_approver_tier == 3
    assert default.for_tier(4).min_approver_tier == 4


def test_escalations_below_tier_three_are_routed_at_tier_three() -> None:
    default = core_policy().approval_policies["approval/default"]
    assert default.routing_tier(2) == 3
    assert default.routing_tier(3) == 3
    assert default.routing_tier(4) == 4


def _pack(tmp_path: Path, approval: object) -> Path:
    pack = tmp_path / "pack-b"
    pack.mkdir(exist_ok=True)
    (pack / "rules.cedar").write_text('@id("B-1")\nforbid (principal, action, resource) when { false };\n')
    (pack / "approval.json").write_text(json.dumps(approval))
    return pack


def test_a_pack_may_add_approval_policies_and_they_change_its_version(tmp_path: Path) -> None:
    quick = {
        "approval/quick": {
            "3": {"timeout_seconds": 60, "fallback": "deny", "min_approver_tier": 3},
            "4": {"timeout_seconds": 120, "fallback": "deny", "min_approver_tier": 4},
        }
    }
    first = load_pack(_pack(tmp_path, quick))
    assert first.approval_policies["approval/quick"].for_tier(3).timeout_seconds == 60
    assert "approval/default" in first.approval_policies
    quick["approval/quick"]["3"]["timeout_seconds"] = 90
    second = load_pack(_pack(tmp_path, quick))
    assert first.version != second.version
    assert "approval.json" in second.files


@pytest.mark.parametrize(
    "bad",
    [
        {
            "approval/x": {
                "3": {"timeout_seconds": 60, "fallback": "allow", "min_approver_tier": 3},
                "4": {"timeout_seconds": 60, "fallback": "deny", "min_approver_tier": 4},
            }
        },
        {
            "approval/x": {
                "3": {"timeout_seconds": 0, "fallback": "deny", "min_approver_tier": 3},
                "4": {"timeout_seconds": 60, "fallback": "deny", "min_approver_tier": 4},
            }
        },
        {
            "approval/x": {
                "3": {"timeout_seconds": 60, "fallback": "deny", "min_approver_tier": 2},
                "4": {"timeout_seconds": 60, "fallback": "deny", "min_approver_tier": 4},
            }
        },
        {"approval/x": {"3": {"timeout_seconds": 60, "fallback": "deny", "min_approver_tier": 3}}},
        {
            "approval/default": {
                "3": {"timeout_seconds": 60, "fallback": "deny", "min_approver_tier": 3},
                "4": {"timeout_seconds": 60, "fallback": "deny", "min_approver_tier": 4},
            }
        },
        ["not", "an", "object"],
    ],
    ids=["fallback-allow", "zero-timeout", "approver-below-tier", "missing-tier-4", "redefines-default", "not-object"],
)
def test_malformed_approval_policies_stop_the_pack_loading(tmp_path: Path, bad: object) -> None:
    with pytest.raises(PolicyLoadError, match="approval"):
        load_pack(_pack(tmp_path, bad))
