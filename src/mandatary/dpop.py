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
"""DPoP proofs (RFC 9449): the sender constraint on task tokens and tool tokens.

A proof is checked for signature, ``typ``, ``htm``, ``htu``, ``iat`` freshness and ``ath``. The
gateway keeps a ``jti`` replay cache for task-token proofs (milestone 4); a tool token is
single-use, so the tool's token replay cache covers its proofs (ADR 0013).
"""

from __future__ import annotations

import hashlib
import time
import uuid
from typing import Any

from joserfc import jws, jwt
from joserfc.errors import JoseError
from joserfc.jwk import ECKey

from mandatary.canonical import b64url
from mandatary.keys import import_key, public_jwk

DPOP_TYP = "dpop+jwt"


class DPoPError(Exception):
    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.rule = "dpop-proof-invalid"


def access_token_hash(access_token: str) -> str:
    return str(b64url(hashlib.sha256(access_token.encode("ascii")).digest()))


def create_proof(key: ECKey, method: str, url: str, access_token: str | None = None) -> str:
    """Create a DPoP proof for one request."""
    claims: dict[str, Any] = {"htm": method.upper(), "htu": url, "iat": int(time.time()), "jti": str(uuid.uuid4())}
    if access_token is not None:
        claims["ath"] = access_token_hash(access_token)
    header = {"typ": DPOP_TYP, "alg": "ES256", "jwk": public_jwk(key)}
    return jwt.encode(header, claims, key)


def proof_jti(proof: str) -> str:
    """The ``jti`` of a proof that :func:`verify_proof` has already accepted."""
    claims = jwt.decode(proof, import_key(jws.extract_compact(proof.encode("ascii")).protected["jwk"])).claims
    return str(claims["jti"])


def verify_proof(
    proof: str, method: str, url: str, max_age: int, access_token: str | None = None, now: float | None = None
) -> str:
    """Verify a DPoP proof and return the thumbprint of its key."""
    try:
        header = jws.extract_compact(proof.encode("ascii")).protected
    except (JoseError, ValueError, UnicodeError) as exc:
        raise DPoPError(f"malformed DPoP proof: {exc}") from exc
    if header.get("typ") != DPOP_TYP or header.get("alg") != "ES256" or not isinstance(header.get("jwk"), dict):
        raise DPoPError("DPoP proof header must carry typ dpop+jwt, alg ES256 and a public jwk")
    jwk = header["jwk"]
    if "d" in jwk:
        raise DPoPError("DPoP proof jwk must be a public key")
    try:
        key = import_key(jwk)
        claims = jwt.decode(proof, key, algorithms=["ES256"]).claims
    except (JoseError, ValueError) as exc:
        raise DPoPError(f"DPoP proof signature invalid: {exc}") from exc
    if claims.get("htm") != method.upper() or claims.get("htu") != url:
        raise DPoPError("DPoP proof is for a different method or URL")
    iat = claims.get("iat")
    if not isinstance(iat, int) or abs((time.time() if now is None else now) - iat) > max_age:
        raise DPoPError("DPoP proof is stale or from the future")
    if not isinstance(claims.get("jti"), str):
        raise DPoPError("DPoP proof has no jti")
    if access_token is not None and claims.get("ath") != access_token_hash(access_token):
        raise DPoPError("DPoP proof is not bound to this access token")
    return str(key.thumbprint())
