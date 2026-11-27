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
"""The gateway side of the vectors the console's tests also check (console/src/signing.test.ts)."""

from __future__ import annotations

import json
from pathlib import Path

from mandatary.approvals import approval_payload
from mandatary.keys import thumbprint

VECTORS = json.loads(
    (Path(__file__).resolve().parents[2] / "console/src/fixtures/approval-vectors.json").read_text("utf-8")
)


def test_thumbprint_vector() -> None:
    assert thumbprint(VECTORS["thumbprint"]["jwk"]) == VECTORS["thumbprint"]["expected"]


def test_approval_payload_vector() -> None:
    v = VECTORS["payload"]
    assert approval_payload(v["entry"], v["decision"], v["approver"], v["iat"], v["audience"]) == v["expected"]
