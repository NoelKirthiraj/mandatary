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
"""Milestone 8: what v0.1.0 ships with: version, changelog, citation, security policy, ADR index,
French README, the gateway's own SBOM, and the release workflow that publishes them."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path
from typing import Any

import yaml
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

from mandatary import __version__
from tests.conftest import World

ROOT = Path(__file__).resolve().parents[2]
VERSION = "0.1.0"
REPO = "https://github.com/NoelKirthiraj/mandatary"


def read(path: str) -> str:
    return (ROOT / path).read_text("utf-8")


# Version


def test_the_version_is_the_same_everywhere(world: World) -> None:
    assert tomllib.loads(read("pyproject.toml"))["project"]["version"] == VERSION
    assert __version__ == VERSION
    assert json.loads(read("console/package.json"))["version"] == VERSION
    assert world.gateway.get("/healthz").json()["version"] == VERSION


# Changelog


def test_the_changelog_has_a_dated_entry_for_this_version() -> None:
    changelog = read("CHANGELOG.md")
    match = re.search(rf"^## \[{re.escape(VERSION)}\] - (\d{{4}}-\d{{2}}-\d{{2}})$", changelog, re.MULTILINE)
    assert match, "CHANGELOG.md needs a '## [0.1.0] - YYYY-MM-DD' heading"
    section = changelog[match.end() :].split("\n## [", 1)[0]
    for milestone in ("M1", "M2", "M3", "M4", "M5", "M6", "M7"):
        assert milestone in section
    assert "### Known limitations" in section
    assert f"[{VERSION}]: {REPO}/releases/tag/v{VERSION}" in changelog


# Citation


def test_citation_file_cites_the_software_and_the_paper() -> None:
    cff = yaml.safe_load(read("CITATION.cff"))
    assert cff["cff-version"] == "1.2.0"
    assert cff["version"] == VERSION
    assert cff["repository-code"] == REPO
    assert cff["license"] == "Apache-2.0"
    assert {"family-names": "Kirthiraj", "given-names": "Noel"}.items() <= cff["authors"][0].items()
    paper = cff["preferred-citation"]
    assert paper["type"] == "report"
    assert "Reference Architecture for Agent Identity" in paper["title"]
    assert "email" not in json.dumps(cff)  # no contact details beyond what the paper itself publishes


# Security policy


def test_security_policy_explains_private_reporting() -> None:
    policy = read("SECURITY.md")
    assert f"{REPO}/security/advisories/new" in policy
    assert "## Supported versions" in policy and VERSION.rsplit(".", 1)[0] in policy
    assert "## Scope" in policy
    assert "mock-idp" in policy  # development components are named as out of scope


# ADR index


def adrs() -> list[Path]:
    return sorted((ROOT / "docs/adr").glob("[0-9][0-9][0-9][0-9]-*.md"))


def test_adrs_are_numbered_without_gaps() -> None:
    numbers = [int(p.name[:4]) for p in adrs()]
    assert numbers == list(range(1, len(numbers) + 1))


def test_the_adr_index_lists_every_adr_with_its_title_and_status() -> None:
    index = read("docs/adr/README.md")
    for path in adrs():
        text = path.read_text("utf-8")
        title = text.splitlines()[0].removeprefix("# ").split(": ", 1)[1]
        status = re.search(r"^Status: (.+)$", text, re.MULTILINE)
        assert status, f"{path.name} has no Status line"
        assert f"[{path.name[:4]}]({path.name})" in index, path.name
        assert title in index, title
        assert status.group(1) in index, status.group(1)


# French README


def headings(text: str) -> list[str]:
    return [line for line in text.splitlines() if line.startswith("## ")]


def test_readme_fr_mirrors_the_english_readme() -> None:
    english, french = read("README.md"), read("README.fr.md")
    assert "[Français](README.fr.md)" in english
    assert "[English](README.md)" in french
    assert len(headings(french)) == len(headings(english))
    for phrase in ("Licence", "Jalon", "passerelle", "mandat", "preuve"):
        assert phrase.lower() in french.lower(), phrase
    assert "docs/whitepaper.md" in french


# The gateway's own software bill of materials


def test_the_gateway_sbom_validates_and_lists_runtime_dependencies_only() -> None:
    from scripts.sbom import gateway_sbom

    sbom = gateway_sbom(ROOT / "uv.lock")
    assert JsonStrictValidator(SchemaVersion.V1_7).validate_str(json.dumps(sbom)) is None
    assert sbom["metadata"]["component"]["name"] == "mandatary"
    assert sbom["metadata"]["component"]["version"] == VERSION
    names = {c["name"] for c in sbom["components"]}
    assert {"fastapi", "cedarpy", "joserfc", "sqlalchemy", "spiffe"} <= names
    assert not names & {"pytest", "mypy", "ruff", "playwright", "inspect-ai", "claude-agent-sdk"}
    purls = {c["purl"] for c in sbom["components"]}
    assert any(p.startswith("pkg:pypi/fastapi@") for p in purls)
    assert all(c.get("hashes") for c in sbom["components"])


# Release workflow


def workflow() -> dict[Any, Any]:
    return dict(yaml.safe_load(read(".github/workflows/release.yml")))


def test_the_release_workflow_runs_on_version_tags_and_publishes_the_artefacts() -> None:
    wf = workflow()
    triggers = wf["on"] if "on" in wf else wf[True]  # YAML 1.1 reads a bare "on" key as True
    assert triggers["push"]["tags"] == ["v*"]
    steps = " ".join(json.dumps(step) for job in wf["jobs"].values() for step in job["steps"])
    for needed in ("uv build", "scripts/sbom.py", "gh release create", "CHANGELOG.md", "dist/"):
        assert needed in steps, needed
    assert "--prerelease" not in steps  # v0.1.0 is a release, not a pre-release
    assert any(job.get("permissions", {}).get("contents") == "write" for job in wf["jobs"].values())
