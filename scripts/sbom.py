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
"""The gateway's own software bill of materials, as CycloneDX 1.7 JSON, from uv.lock.

Only what an installed gateway runs with: the project's runtime dependencies and everything they
pull in, on any platform CPython 3.12 runs on. Development tools, the examples' SDKs and the
evaluation harness are left out. Every component is pinned to the locked version, with the
locked hash of its source distribution (or of its only wheel), and every locked distribution file
is listed with its own hash as an external reference.

Usage: ``uv run python scripts/sbom.py [--lock uv.lock] [--out dist/mandatary-<version>.cdx.json]``.
The output is deterministic for a given lock file.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import tomllib
import uuid
from pathlib import Path
from typing import Any

from packaging.markers import Marker

PROJECT = "mandatary"
ROOT = Path(__file__).resolve().parents[1]

# CPython 3.12 on the platforms the gateway can be installed on. A dependency whose marker
# matches none of them (a backport for older Pythons, say) is not part of the gateway.
ENVIRONMENTS: list[dict[str, str]] = [
    {
        "python_version": "3.12",
        "python_full_version": "3.12.0",
        "implementation_name": "cpython",
        "platform_python_implementation": "CPython",
        "sys_platform": sys_platform,
        "platform_system": system,
        "os_name": os_name,
        "platform_machine": machine,
        "extra": "",
    }
    for sys_platform, system, os_name, machines in (
        ("linux", "Linux", "posix", ("x86_64", "aarch64")),
        ("darwin", "Darwin", "posix", ("x86_64", "arm64")),
        ("win32", "Windows", "nt", ("AMD64", "ARM64")),
    )
    for machine in machines
]


def _applies(marker: str | None) -> bool:
    return marker is None or any(Marker(marker).evaluate(env) for env in ENVIRONMENTS)


def _purl(name: str, version: str) -> str:
    return f"pkg:pypi/{name}@{version}"


def _hash(value: str) -> dict[str, str]:
    alg, _, content = value.partition(":")
    if alg != "sha256":
        raise ValueError(f"unexpected hash algorithm in uv.lock: {alg}")
    return {"alg": "SHA-256", "content": content}


def _component(package: dict[str, Any]) -> dict[str, Any]:
    name, version = package["name"], package["version"]
    files = ([package["sdist"]] if "sdist" in package else []) + list(package.get("wheels", []))
    if not files:
        raise ValueError(f"{name} {version} has no locked distribution, so it cannot be hashed")
    # The component's hash is the source distribution's, or the wheel's when there is only one.
    # A package published only as several platform wheels has no single artefact; its component
    # hash is then the first locked wheel's, and every wheel is listed with its own hash below.
    primary = files[0]
    return {
        "type": "library",
        "bom-ref": _purl(name, version),
        "name": name,
        "version": version,
        "purl": _purl(name, version),
        "hashes": [_hash(primary["hash"])],
        "externalReferences": [{"type": "distribution", "url": f["url"], "hashes": [_hash(f["hash"])]} for f in files],
    }


def gateway_sbom(lock_path: Path) -> dict[str, Any]:
    """Build the CycloneDX 1.7 document for the gateway's runtime dependencies in ``lock_path``."""
    raw = lock_path.read_bytes()
    packages: dict[tuple[str, str], dict[str, Any]] = {}
    by_name: dict[str, list[dict[str, Any]]] = {}
    for package in tomllib.loads(raw.decode("utf-8"))["package"]:
        packages[(package["name"], package["version"])] = package
        by_name.setdefault(package["name"], []).append(package)

    def resolve(dep: dict[str, Any]) -> dict[str, Any]:
        candidates = by_name[dep["name"]]
        if "version" in dep:
            return packages[(dep["name"], dep["version"])]
        if len(candidates) != 1:
            raise ValueError(f"uv.lock has several versions of {dep['name']} and the dependency names none")
        return candidates[0]

    (project,) = by_name[PROJECT]
    seen: dict[str, dict[str, Any]] = {}
    edges: dict[str, set[str]] = {}

    def visit(package: dict[str, Any], deps: list[dict[str, Any]]) -> str:
        ref = _purl(package["name"], package["version"])
        edges.setdefault(ref, set())
        for dep in deps:
            if not _applies(dep.get("marker")):
                continue
            child = resolve(dep)
            child_ref = _purl(child["name"], child["version"])
            edges[ref].add(child_ref)
            extras = dep.get("extra", [])
            key = f"{child_ref}[{','.join(sorted(extras))}]"
            if key in seen:
                continue
            seen[key] = child
            child_deps = list(child.get("dependencies", []))
            for extra in extras:
                child_deps += child.get("optional-dependencies", {}).get(extra, [])
            visit(child, child_deps)
        return ref

    root_ref = visit(project, list(project.get("dependencies", [])))
    components = {_purl(p["name"], p["version"]): p for p in seen.values()}

    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, hashlib.sha256(raw).hexdigest())}",
        "version": 1,
        "metadata": {
            "tools": {"components": [{"type": "application", "name": "mandatary scripts/sbom.py"}]},
            "component": {
                "type": "application",
                "bom-ref": root_ref,
                "name": PROJECT,
                "version": project["version"],
                "purl": root_ref,
                "licenses": [{"license": {"id": "Apache-2.0"}}],
            },
        },
        "components": [_component(components[ref]) for ref in sorted(components)],
        "dependencies": [{"ref": ref, "dependsOn": sorted(edges[ref])} for ref in sorted(edges)],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--lock", type=Path, default=ROOT / "uv.lock")
    parser.add_argument("--out", type=Path, help="default: dist/mandatary-<version>.cdx.json")
    args = parser.parse_args()
    sbom = gateway_sbom(args.lock)
    out: Path = args.out or ROOT / "dist" / f"{PROJECT}-{sbom['metadata']['component']['version']}.cdx.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(sbom, indent=2) + "\n", "utf-8")
    print(f"{out}: {len(sbom['components'])} components")


if __name__ == "__main__":
    main()
