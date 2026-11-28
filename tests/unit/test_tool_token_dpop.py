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
"""Tool tokens are sender-constrained too (whitepaper 5.2, R4; ADR 0013).

The gateway holds a DPoP key of its own, separate from its signing key. Each tool token carries
``cnf.jkt`` for that key, and the gateway presents it as ``Authorization: DPoP`` with a proof for
the exact request. A tool accepts the token only with a proof from the bound key, for its own
method and URL, bound to this token, so a token copied out of a log or a proxy is useless.
"""

from __future__ import annotations

import time
from typing import Any

import pytest

from mandatary.canonical import digest_of
from mandatary.config import Settings
from mandatary.dpop import create_proof
from mandatary.issuer import mint_tool_token
from mandatary.keys import generate_key, public_jwk
from mandatary.toolkit import ToolTokenRejected, ToolTokenVerifier
from tests.conftest import World

ISSUER = "http://gateway.test"
AUDIENCE = "https://tools.mandatary.dev/payments"
URL = "http://tools.test/invoke/payments.initiate"
ARGS = {"invoice_id": "INV-1001", "amount_cad": "1250.00"}
TASK = {
    "sub": "controller@example.ca",
    "client_id": "spiffe://dev.mandatary/agent/x",
    "mandate_id": "9c8b7a6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d",
    "corr_id": "2b4f9a50-7e1e-4a8b-8f3a-5d6c7e8f9a0b",
}
SIGNING = generate_key()
SENDER = generate_key()


def verifier() -> ToolTokenVerifier:
    return ToolTokenVerifier(
        issuer=ISSUER, audience=AUDIENCE, jwks_loader=lambda: {"keys": [{**public_jwk(SIGNING), "alg": "ES256"}]}
    )


def mint() -> str:
    token, claims = mint_tool_token(
        SIGNING,
        Settings(issuer=ISSUER),
        TASK,
        audience=AUDIENCE,
        action="initiate",
        args_digest=digest_of(ARGS),
        jkt=str(SENDER.thumbprint()),
    )
    assert claims["cnf"] == {"jkt": SENDER.thumbprint()}
    return token


def check(token: str, proof: str | None, url: str = URL, method: str = "POST") -> dict[str, Any]:
    return verifier().verify(token, action="initiate", args=ARGS, dpop=proof, method=method, url=url)


def test_a_token_with_a_proof_from_the_bound_key_is_accepted() -> None:
    token = mint()
    assert check(token, create_proof(SENDER, "POST", URL, token))["scope"] == "initiate"


def test_a_token_without_a_proof_is_refused() -> None:
    with pytest.raises(ToolTokenRejected, match="DPoP"):
        check(mint(), None)


def test_a_proof_from_another_key_is_refused() -> None:
    token = mint()
    with pytest.raises(ToolTokenRejected, match="bound"):
        check(token, create_proof(generate_key(), "POST", URL, token))


def test_a_proof_for_another_url_is_refused() -> None:
    token = mint()
    with pytest.raises(ToolTokenRejected, match="DPoP"):
        check(token, create_proof(SENDER, "POST", "http://tools.test/invoke/other", token))


def test_a_proof_for_another_token_is_refused() -> None:
    token = mint()
    with pytest.raises(ToolTokenRejected, match="DPoP"):
        check(token, create_proof(SENDER, "POST", URL, mint()))


def test_a_stale_proof_is_refused() -> None:
    token = mint()
    stale = create_proof(SENDER, "POST", URL, token)
    with pytest.raises(ToolTokenRejected, match="DPoP"):
        verifier().verify(
            token, action="initiate", args=ARGS, dpop=stale, method="POST", url=URL, now=time.time() + 600
        )


def test_the_gateway_sends_tool_calls_with_a_dpop_proof_from_its_own_key(world: World) -> None:
    agent = world.task(name="caller")
    assert agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})[0] == 200
    request = world.tool_requests[-1]
    scheme, _, token = request.headers["Authorization"].partition(" ")
    assert scheme == "DPoP" and request.headers.get("DPoP")
    gateway = world.gateway.app.state.gateway  # type: ignore[attr-defined]
    assert gateway.tool_sender_key.thumbprint() != gateway.signing_key.thumbprint()
