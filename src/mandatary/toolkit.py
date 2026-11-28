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
"""For tool authors: accept only the exchanged tool token the gateway sends (invariant 4).

A tool behind Mandatary checks each request's token against the gateway's published JWKS with
:class:`ToolTokenVerifier`. It accepts a token only if the gateway signed it, it names this tool
(audience) and this action (scope), it is for exactly these arguments, it lives at most
60 seconds, it has not been presented before, and the request carries a DPoP proof for this
method and URL from the key the token is bound to (``cnf.jkt``, ADR 0013).

Pass the URL the gateway calls, which is the endpoint registered for the tool. Behind a proxy
that rewrites the host, pass the registered endpoint rather than the URL the tool sees.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from typing import Any

import httpx2 as httpx
from joserfc import jws, jwt
from joserfc.errors import ExpiredTokenError, JoseError
from joserfc.jwk import KeySet
from joserfc.jwt import JWTClaimsRegistry

from mandatary import schemas
from mandatary.canonical import digest_of
from mandatary.dpop import DPoPError, verify_proof

MAX_TOOL_TOKEN_LIFETIME = 60
DPOP_MAX_AGE = 60
CLOCK_SKEW = 30


class ToolTokenRejected(Exception):
    pass


class ToolTokenVerifier:
    """Verifies tool tokens for one tool audience. Thread-safe; keep one per tool.

    The gateway's keys are fetched once, and again when a token names a key not yet seen (key
    rotation), at most once per ``refresh_interval`` seconds. Accepted token ids are remembered
    until the tokens expire, so a captured token cannot be replayed.
    """

    def __init__(
        self,
        *,
        issuer: str,
        audience: str,
        jwks_url: str | None = None,
        jwks_loader: Callable[[], dict[str, Any]] | None = None,
        refresh_interval: float = 10.0,
    ) -> None:
        if jwks_loader is None:
            url = jwks_url or issuer.rstrip("/") + "/.well-known/jwks.json"

            def fetch() -> dict[str, Any]:
                response = httpx.get(url, timeout=5.0)
                response.raise_for_status()
                document: dict[str, Any] = response.json()
                return document

            jwks_loader = fetch
        self.issuer, self.audience = issuer, audience
        self._load, self._interval = jwks_loader, refresh_interval
        self._keys: KeySet | None = None
        self._last_unknown_refresh: float | None = None
        self._seen: dict[str, int] = {}
        self._lock = threading.Lock()

    def _keyset(self, kid: str | None) -> KeySet:
        with self._lock:
            if self._keys is None:
                self._keys = KeySet.import_key_set(self._load())  # type: ignore[arg-type]
            known = {k.kid for k in self._keys.keys}
            now = time.monotonic()
            due = self._last_unknown_refresh is None or now - self._last_unknown_refresh >= self._interval
            if kid not in known and due:
                self._last_unknown_refresh = now
                self._keys = KeySet.import_key_set(self._load())  # type: ignore[arg-type]
            return self._keys

    def verify(
        self,
        token: str,
        *,
        action: str,
        args: dict[str, Any],
        dpop: str | None,
        url: str,
        method: str = "POST",
        now: float | None = None,
    ) -> dict[str, Any]:
        try:
            kid = jws.extract_compact(token.encode("ascii")).protected.get("kid")
        except (JoseError, ValueError, UnicodeError) as exc:
            raise ToolTokenRejected(f"malformed token: {exc}") from exc
        keys = self._keyset(kid if isinstance(kid, str) else None)
        if kid not in {k.kid for k in keys.keys}:
            raise ToolTokenRejected("signature: the token is not signed by a gateway key")
        try:
            decoded = jwt.decode(token, keys, algorithms=["ES256"])
        except (JoseError, ValueError) as exc:
            raise ToolTokenRejected(f"signature does not verify: {exc}") from exc
        claims = dict(decoded.claims)
        try:
            JWTClaimsRegistry(
                iss={"essential": True, "value": self.issuer},
                aud={"essential": True, "value": self.audience},
                exp={"essential": True},
                leeway=CLOCK_SKEW,
            ).validate(claims)
        except ExpiredTokenError as exc:
            raise ToolTokenRejected("the token has expired") from exc
        except JoseError as exc:
            raise ToolTokenRejected(f"aud/iss: the token is not for this tool: {exc}") from exc
        try:
            schemas.validate("tool_token", claims)
        except schemas.SchemaError as exc:
            raise ToolTokenRejected(f"not a tool token: {exc}") from exc
        if claims["scope"] != action:
            raise ToolTokenRejected(f"scope: the token permits {claims['scope']!r}, not {action!r}")
        if claims["exp"] - claims["iat"] > MAX_TOOL_TOKEN_LIFETIME:
            raise ToolTokenRejected("the token lives longer than 60 seconds")
        if claims.get("args_digest") != digest_of(args):
            raise ToolTokenRejected("the arguments differ from those the gateway authorized")
        if not dpop:
            raise ToolTokenRejected("DPoP: the request carries no proof of possession")
        try:
            jkt = verify_proof(dpop, method, url, DPOP_MAX_AGE, access_token=token, now=now)
        except DPoPError as exc:
            raise ToolTokenRejected(f"DPoP: {exc}") from exc
        if jkt != claims["cnf"]["jkt"]:
            raise ToolTokenRejected("the DPoP proof is not from the key the token is bound to")
        with self._lock:
            now = int(time.time())
            self._seen = {jti: exp for jti, exp in self._seen.items() if exp + CLOCK_SKEW >= now}
            if claims["jti"] in self._seen:
                raise ToolTokenRejected("the token has been replayed")
            self._seen[claims["jti"]] = int(claims["exp"])
        return claims


def verify_tool_token(
    token: str,
    jwks: dict[str, Any],
    *,
    issuer: str,
    audience: str,
    action: str,
    args: dict[str, Any],
    dpop: str | None,
    url: str,
    method: str = "POST",
) -> dict[str, Any]:
    """One-off check against a JWKS document, without replay protection. Prefer ToolTokenVerifier."""
    return ToolTokenVerifier(issuer=issuer, audience=audience, jwks_loader=lambda: jwks).verify(
        token, action=action, args=args, dpop=dpop, url=url, method=method
    )
