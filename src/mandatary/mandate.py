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
"""Task mandate signatures (whitepaper 7.2).

The signature is a JWS with a detached payload (RFC 7515 appendix F). The payload is the
canonical JSON of the mandate without its ``signature`` member. ``signature.sig`` holds
the compact serialization with the payload segment empty: ``<header>..<signature>``.
"""

from __future__ import annotations

import copy
from typing import Any

from joserfc import jws
from joserfc.errors import JoseError
from joserfc.jwk import ECKey

from mandatary.canonical import b64url, canonical_bytes, digest_of


class MandateSignatureError(Exception):
    pass


def signing_input(mandate: dict[str, Any]) -> bytes:
    return canonical_bytes({k: v for k, v in mandate.items() if k != "signature"})


def sign(mandate: dict[str, Any], key: ECKey) -> dict[str, Any]:
    """Return a copy of ``mandate`` with a detached ES256 signature by ``key``."""
    unsigned = {k: v for k, v in copy.deepcopy(mandate).items() if k != "signature"}
    compact = jws.serialize_compact({"alg": "ES256", "kid": key.kid}, signing_input(unsigned), key)
    header, _, sig = compact.split(".")
    return {**unsigned, "signature": {"alg": "ES256", "kid": key.kid, "sig": f"{header}..{sig}"}}


def verify(mandate: dict[str, Any], key: ECKey) -> None:
    """Raise :class:`MandateSignatureError` unless the detached signature verifies under ``key``."""
    signature = mandate.get("signature") or {}
    detached = signature.get("sig", "")
    parts = detached.split(".")
    if len(parts) != 3 or parts[1] != "":
        raise MandateSignatureError("signature is not a detached compact JWS")
    compact = f"{parts[0]}.{b64url(signing_input(mandate))}.{parts[2]}"
    try:
        result = jws.deserialize_compact(compact, key, algorithms=["ES256"])
    except (JoseError, ValueError) as exc:
        raise MandateSignatureError(f"signature does not verify: {exc}") from exc
    header = result.protected
    if header.get("alg") != signature.get("alg") or header.get("kid") != signature.get("kid"):
        raise MandateSignatureError("signature header does not match signature.alg and signature.kid")


def mandate_hash(mandate: dict[str, Any]) -> str:
    """Digest of the complete signed mandate, carried in the task token."""
    return digest_of(mandate)
