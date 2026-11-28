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
"""Milestone 4: tool-side validation against the gateway's JWKS (whitepaper 6.4; invariant 4).

A tool accepts a token only if the gateway signed it, it names this tool and this action, it is
for exactly these arguments, it lives at most 60 seconds, and it has not been used before.
"""

from __future__ import annotations

import time
from typing import Any

import pytest
from joserfc import jwt

from mandatary.canonical import digest_of
from mandatary.config import Settings
from mandatary.dpop import create_proof
from mandatary.issuer import mint_tool_token
from mandatary.keys import generate_key, public_jwk
from mandatary.toolkit import ToolTokenRejected, ToolTokenVerifier

ISSUER = "http://gateway.test"
AUDIENCE = "https://tools.mandatary.dev/payments"
ARGS = {"invoice_id": "INV-1001", "amount_cad": "1250.00"}
TASK = {
    "sub": "controller@example.ca",
    "client_id": "spiffe://dev.mandatary/agent/x",
    "mandate_id": "9c8b7a6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d",
    "corr_id": "2b4f9a50-7e1e-4a8b-8f3a-5d6c7e8f9a0b",
}


class Jwks:
    """A JWKS document the verifier fetches; counts fetches so refresh behaviour is visible."""

    def __init__(self, *keys: Any) -> None:
        self.keys = list(keys)
        self.fetches = 0

    def __call__(self) -> dict[str, Any]:
        self.fetches += 1
        return {"keys": [{**public_jwk(k), "alg": "ES256", "use": "sig"} for k in self.keys]}


URL = "http://tools.test/invoke/payments.initiate"
SENDER = generate_key()


def mint(key: Any, *, audience: str = AUDIENCE, action: str = "initiate", args: dict[str, Any] = ARGS) -> str:
    settings = Settings(issuer=ISSUER)
    return mint_tool_token(
        key, settings, TASK, audience=audience, action=action, args_digest=_digest(args), jkt=SENDER.thumbprint()
    )[0]


def checked(check: ToolTokenVerifier, token: str, *, action: str, args: dict[str, Any]) -> dict[str, Any]:
    """Present the token as the gateway does: with a DPoP proof from the key it is bound to."""
    return check.verify(token, action=action, args=args, dpop=create_proof(SENDER, "POST", URL, token), url=URL)


def _digest(args: dict[str, Any]) -> str:
    return digest_of(args)


def verifier(jwks: Jwks) -> ToolTokenVerifier:
    return ToolTokenVerifier(issuer=ISSUER, audience=AUDIENCE, jwks_loader=jwks)


def test_a_valid_token_is_accepted_once() -> None:
    gateway = generate_key()
    check = verifier(Jwks(gateway))
    token = mint(gateway)
    claims = checked(check, token, action="initiate", args=ARGS)
    assert claims["aud"] == AUDIENCE and claims["scope"] == "initiate"
    assert claims["act"] == {"sub": ISSUER}
    with pytest.raises(ToolTokenRejected, match="replayed"):
        checked(check, token, action="initiate", args=ARGS)


@pytest.mark.parametrize(
    ("make", "action", "args", "reason"),
    [
        (lambda g: mint(generate_key()), "initiate", ARGS, "signature"),
        (lambda g: mint(g, audience="https://tools.mandatary.dev/invoices"), "initiate", ARGS, "aud"),
        (lambda g: mint(g, action="lookup"), "initiate", ARGS, "scope"),
        (lambda g: mint(g), "initiate", {**ARGS, "amount_cad": "99999.00"}, "arguments"),
    ],
    ids=["foreign-key", "other-tool", "other-action", "other-arguments"],
)
def test_tokens_for_anything_else_are_rejected(make: Any, action: str, args: dict[str, Any], reason: str) -> None:
    gateway = generate_key()
    with pytest.raises(ToolTokenRejected, match=reason):
        checked(verifier(Jwks(gateway)), make(gateway), action=action, args=args)


def test_an_expired_token_is_rejected() -> None:
    gateway = generate_key()
    now = int(time.time())
    claims = {
        **TASK,
        "iss": ISSUER,
        "aud": AUDIENCE,
        "scope": "initiate",
        "act": {"sub": ISSUER},
        "args_digest": _digest(ARGS),
        "cnf": {"jkt": SENDER.thumbprint()},
        "iat": now - 120,
        "exp": now - 60,
        "jti": "j1",
    }
    token = jwt.encode({"alg": "ES256", "kid": gateway.kid, "typ": "at+jwt"}, claims, gateway)
    with pytest.raises(ToolTokenRejected, match="expired"):
        checked(verifier(Jwks(gateway)), token, action="initiate", args=ARGS)


def test_a_long_lived_token_is_rejected() -> None:
    gateway = generate_key()
    now = int(time.time())
    claims = {
        **TASK,
        "iss": ISSUER,
        "aud": AUDIENCE,
        "scope": "initiate",
        "act": {"sub": ISSUER},
        "args_digest": _digest(ARGS),
        "cnf": {"jkt": SENDER.thumbprint()},
        "iat": now,
        "exp": now + 3600,
        "jti": "j2",
    }
    token = jwt.encode({"alg": "ES256", "kid": gateway.kid, "typ": "at+jwt"}, claims, gateway)
    with pytest.raises(ToolTokenRejected, match="60 seconds"):
        checked(verifier(Jwks(gateway)), token, action="initiate", args=ARGS)


def test_the_task_token_itself_is_never_accepted_by_a_tool() -> None:
    gateway = generate_key()
    now = int(time.time())
    task_claims = {
        **TASK,
        "iss": ISSUER,
        "aud": ISSUER,
        "client_id": TASK["client_id"],
        "iat": now,
        "exp": now + 900,
        "jti": "t1",
        "cnf": {"jkt": "x"},
        "depth": 0,
    }
    task_token = jwt.encode({"alg": "ES256", "kid": gateway.kid, "typ": "at+jwt"}, task_claims, gateway)
    with pytest.raises(ToolTokenRejected):
        checked(verifier(Jwks(gateway)), task_token, action="initiate", args=ARGS)


def test_a_rotated_gateway_key_is_picked_up_once_without_refetching_every_call() -> None:
    old, new = generate_key(), generate_key()
    jwks = Jwks(old)
    check = verifier(jwks)
    checked(check, mint(old), action="initiate", args=ARGS)
    checked(check, mint(old), action="initiate", args=ARGS)
    assert jwks.fetches == 1
    jwks.keys = [new]
    checked(check, mint(new), action="initiate", args=ARGS)  # unknown kid: one refresh
    assert jwks.fetches == 2
    with pytest.raises(ToolTokenRejected):
        checked(check, mint(generate_key()), action="initiate", args=ARGS)
    assert jwks.fetches <= 3  # refreshes for unknown keys are rate-limited
