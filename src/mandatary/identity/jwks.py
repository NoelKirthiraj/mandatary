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
"""Fetching and caching an issuer's published documents (OIDC discovery, JWKS, SPIFFE bundles)."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from typing import Any

import httpx2 as httpx

from mandatary.identity import IdentityError


def fetch_json(http: httpx.Client, url: str) -> dict[str, Any]:
    try:
        response = http.get(url, timeout=10.0)
        response.raise_for_status()
        document = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise IdentityError("workload-credential-invalid", f"could not fetch {url}: {exc}") from exc
    if not isinstance(document, dict):
        raise IdentityError("workload-credential-invalid", f"{url} did not return a JSON object")
    return document


class Refreshing:
    """A document fetched once, and again when a credential names a key not in it (rotation),
    at most once per ``interval`` seconds."""

    def __init__(self, load: Callable[[], dict[str, Any]], interval: float = 10.0) -> None:
        self._load, self._interval = load, interval
        self._document: dict[str, Any] | None = None
        self._last_refresh: float | None = None
        self._lock = threading.Lock()

    def get(self, wanted_kid: str | None = None) -> dict[str, Any]:
        with self._lock:
            if self._document is None:
                self._document = self._load()
            kids = {k.get("kid") for k in self._document.get("keys", [])}
            now = time.monotonic()
            due = self._last_refresh is None or now - self._last_refresh >= self._interval
            if wanted_kid is not None and wanted_kid not in kids and due:
                self._last_refresh = now
                self._document = self._load()
            return self._document
