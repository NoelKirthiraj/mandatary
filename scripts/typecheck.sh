#!/usr/bin/env bash
# Copyright 2026 Noel Kirthiraj
# SPDX-License-Identifier: Apache-2.0
#
# mypy strict over the package, tests and migrations, then each runtime example on its own
# (they are all scripts named agent.py, which mypy cannot check in one run).
set -euo pipefail
cd "$(dirname "$0")/.."
uv run --all-extras mypy
for example in examples/*/agent.py; do
  uv run --all-extras mypy "$example"
done
