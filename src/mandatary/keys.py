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
"""Key generation and loading.

Production keys come from the environment (``MANDATARY_SIGNING_KEY``). The dev adapter
generates keys into ``MANDATARY_DEV_KEY_DIR`` on first use; that directory is gitignored.
"""

from __future__ import annotations

import contextlib
import json
import os
import secrets
from pathlib import Path
from typing import Any

from joserfc.jwk import ECKey

GATEWAY_KEY_FILE = "gateway-signing.jwk"
ADMIN_TOKEN_FILE = "admin-token"


def generate_key() -> ECKey:
    """Generate a P-256 key (ES256) with an RFC 7638 thumbprint as its ``kid``."""
    return ECKey.generate_key("P-256", private=True, auto_kid=True)


def private_jwk(key: ECKey) -> dict[str, Any]:
    return dict(key.as_dict(private=True))


def public_jwk(key: ECKey) -> dict[str, Any]:
    return dict(key.as_dict(private=False))


def import_key(jwk: dict[str, Any]) -> ECKey:
    key = ECKey.import_key(jwk)
    if "kid" not in jwk:
        key = ECKey.import_key({**jwk, "kid": key.thumbprint()})
    return key


def thumbprint(jwk: dict[str, Any]) -> str:
    """RFC 7638 SHA-256 thumbprint of a public JWK."""
    return str(ECKey.import_key(jwk).thumbprint())


def _write_private(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)


def load_or_create_key(path: Path) -> ECKey:
    """Load a private JWK from ``path``, generating it (mode 0600) if absent."""
    if not path.exists():
        with contextlib.suppress(FileExistsError):  # another process created it first
            _write_private(path, json.dumps(private_jwk(generate_key())))
    return import_key(json.loads(path.read_text("utf-8")))


def load_signing_key(env_value: str | None, key_dir: Path) -> ECKey:
    if env_value:
        return import_key(json.loads(env_value))
    return load_or_create_key(key_dir / GATEWAY_KEY_FILE)


def load_admin_token(env_value: str | None, key_dir: Path) -> str:
    if env_value:
        return env_value
    path = key_dir / ADMIN_TOKEN_FILE
    if not path.exists():
        with contextlib.suppress(FileExistsError):
            _write_private(path, secrets.token_urlsafe(32))
    return path.read_text("utf-8").strip()
