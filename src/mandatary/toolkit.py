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
"""Helpers for tool authors: validate the exchanged tool token the gateway sends."""

from __future__ import annotations

from typing import Any

from joserfc import jwt
from joserfc.errors import JoseError
from joserfc.jwk import KeySet
from joserfc.jwt import JWTClaimsRegistry

from mandatary import schemas
from mandatary.canonical import digest_of

MAX_TOOL_TOKEN_LIFETIME = 60


class ToolTokenRejected(Exception):
    pass


def verify_tool_token(
    token: str, jwks: dict[str, Any], *, issuer: str, audience: str, action: str, args: dict[str, Any]
) -> dict[str, Any]:
    """Accept a tool token only for this tool, this action and exactly these arguments."""
    try:
        decoded = jwt.decode(token, KeySet.import_key_set(jwks), algorithms=["ES256"])  # type: ignore[arg-type]
        JWTClaimsRegistry(
            iss={"essential": True, "value": issuer},
            aud={"essential": True, "value": audience},
            exp={"essential": True},
        ).validate(decoded.claims)
        schemas.validate("tool_token", decoded.claims)
    except (JoseError, ValueError) as exc:
        raise ToolTokenRejected(str(exc)) from exc
    claims = dict(decoded.claims)
    if claims["scope"] != action:
        raise ToolTokenRejected(f"token scope {claims['scope']!r} does not permit {action!r}")
    if claims["exp"] - claims["iat"] > MAX_TOOL_TOKEN_LIFETIME:
        raise ToolTokenRejected("token lifetime exceeds 60 seconds")
    if claims.get("args_digest") != digest_of(args):
        raise ToolTokenRejected("arguments differ from those the gateway authorized")
    return claims
