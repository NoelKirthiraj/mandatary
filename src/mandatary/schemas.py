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
"""Validation against the five JSON Schemas in ``schemas/``."""

from __future__ import annotations

import json
import os
from functools import cache
from pathlib import Path
from typing import Any, Literal

from jsonschema import Draft202012Validator, FormatChecker

SchemaName = Literal["agent_record", "task_mandate", "task_token", "tool_token", "evidence_event"]


class SchemaError(ValueError):
    """A record does not conform to its schema."""

    def __init__(self, name: str, errors: list[str]) -> None:
        super().__init__(f"{name}: " + "; ".join(errors))
        self.name = name
        self.errors = errors


def _schema_dir() -> Path:
    override = os.environ.get("MANDATARY_SCHEMA_DIR")
    if override:
        return Path(override)
    here = Path(__file__).resolve()
    packaged = here.parent / "_data" / "schemas"  # an installed wheel
    for candidate in (packaged, *(parent / "schemas" for parent in here.parents)):
        if (candidate / "task_mandate.schema.json").is_file():
            return candidate
    raise FileNotFoundError("schemas/ directory not found; set MANDATARY_SCHEMA_DIR")


@cache
def _validator(name: SchemaName) -> Draft202012Validator:
    schema = json.loads((_schema_dir() / f"{name}.schema.json").read_text("utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, format_checker=FormatChecker())


def validate(name: SchemaName, record: Any) -> None:
    """Raise :class:`SchemaError` unless ``record`` conforms to schema ``name``."""
    errors = sorted(
        (f"{'/'.join(str(p) for p in e.absolute_path) or '<root>'}: {e.message}")
        for e in _validator(name).iter_errors(record)
    )
    if errors:
        raise SchemaError(name, errors)
