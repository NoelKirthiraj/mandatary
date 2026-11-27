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
"""Milestone 8: the wheel published with v0.1.0 works on its own, outside the repository.

The JSON schemas, the core policy and the example policy pack ship inside the package, so an
installed gateway validates records and loads its policy without a checkout. Builds and installs
offline from uv's cache; run with ``pytest -m build``.
"""

from __future__ import annotations

import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

pytestmark = pytest.mark.build

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module")
def wheel(tmp_path_factory: pytest.TempPathFactory) -> Path:
    out = tmp_path_factory.mktemp("dist")
    subprocess.run(["uv", "build", "--wheel", "--out-dir", str(out), str(ROOT)], check=True, capture_output=True)
    (built,) = out.glob("mandatary-0.1.0-*.whl")
    return built


def test_the_wheel_carries_the_schemas_and_policies(wheel: Path) -> None:
    names = set(zipfile.ZipFile(wheel).namelist())
    for schema in ("agent_record", "task_mandate", "task_token", "tool_token", "evidence_event"):
        assert f"mandatary/_data/schemas/{schema}.schema.json" in names
    assert "mandatary/_data/schemas/exports/e23_inventory.schema.json" in names
    assert "mandatary/_data/policies/bank-ap-reconciler/rules.cedar" in names
    assert "mandatary/policy/core.cedar" in names


def test_an_installed_wheel_validates_and_loads_policy_outside_the_repository(wheel: Path, tmp_path: Path) -> None:
    venv = tmp_path / "venv"
    subprocess.run(["uv", "venv", "--python", sys.executable, str(venv)], check=True, capture_output=True)
    python = venv / "bin" / "python"
    subprocess.run(["uv", "pip", "install", "--python", str(python), str(wheel)], check=True, capture_output=True)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    check = subprocess.run(
        [
            str(python),
            "-c",
            "from mandatary import schemas, policy\n"
            "try:\n    schemas.validate('task_mandate', {})\nexcept schemas.SchemaError: pass\n"
            "print(policy.resolve_pack('bank-ap-reconciler').version)\n"
            "import mandatary; print(mandatary.__version__)",
        ],
        cwd=elsewhere,
        capture_output=True,
        text=True,
        check=False,
        env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path)},
    )
    assert check.returncode == 0, check.stderr
    pack_version, version = check.stdout.split()
    assert pack_version.startswith("bank-ap-reconciler@") and version == "0.1.0"
