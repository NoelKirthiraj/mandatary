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
"""Two demo tools behind the gateway: an invoice lookup and a payment initiation.

Each accepts only a tool token whose audience is its own, whose scope is its action and
whose args_digest matches the request. The data is fictitious.
"""

from __future__ import annotations

import os
from collections import deque
from collections.abc import Callable
from typing import Annotated, Any

import httpx2 as httpx
from fastapi import FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, Field

from mandatary.toolkit import ToolTokenRejected, ToolTokenVerifier

AUDIENCE_BASE = "https://tools.mandatary.dev"
TOOLS: dict[str, tuple[str, str]] = {
    "invoices.lookup": (f"{AUDIENCE_BASE}/invoices", "lookup"),
    "payments.initiate": (f"{AUDIENCE_BASE}/payments", "initiate"),
}

# Registry attributes the policy decision point reads for each demo tool.
TOOL_ATTRIBUTES: dict[str, dict[str, Any]] = {
    "invoices.lookup": {"impact_tier": 1, "state_changing": False, "spend_arg": None},
    "payments.initiate": {"impact_tier": 2, "state_changing": True, "spend_arg": "amount_cad"},
}


class ToolCall(BaseModel):
    action: str
    args: dict[str, Any] = Field(default_factory=dict)


def _lookup(args: dict[str, Any]) -> dict[str, Any]:
    invoice_id = str(args.get("invoice_id", ""))
    return {"invoice_id": invoice_id, "vendor": "Example Supplies Ltd.", "amount_cad": "1250.00", "status": "unpaid"}


def _initiate(args: dict[str, Any]) -> dict[str, Any]:
    return {"payment_id": "pay-demo-0001", "invoice_id": str(args.get("invoice_id", "")), "status": "initiated"}


HANDLERS: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
    "invoices.lookup": _lookup,
    "payments.initiate": _initiate,
}


def create_app(gateway_issuer: str | None = None, jwks_loader: Callable[[], dict[str, Any]] | None = None) -> FastAPI:
    return build_app("Mandatary demo tools", TOOLS, HANDLERS, gateway_issuer, jwks_loader)


def build_app(
    title: str,
    tools: dict[str, tuple[str, str]],
    handlers: dict[str, Callable[[dict[str, Any]], dict[str, Any]]],
    gateway_issuer: str | None = None,
    jwks_loader: Callable[[], dict[str, Any]] | None = None,
) -> FastAPI:
    """A tool server that accepts only exchanged tool tokens: audience, scope and args_digest checked."""
    issuer = gateway_issuer or os.environ.get("MANDATARY_ISSUER", "http://localhost:8080")
    jwks_url = os.environ.get("MANDATARY_JWKS_URL", issuer.rstrip("/") + "/.well-known/jwks.json")

    def fetch_jwks() -> dict[str, Any]:
        response = httpx.get(jwks_url, timeout=5.0)
        response.raise_for_status()
        result: dict[str, Any] = response.json()
        return result

    load_jwks = jwks_loader or fetch_jwks
    verifiers = {
        tool_id: ToolTokenVerifier(issuer=issuer, audience=audience, jwks_loader=load_jwks)
        for tool_id, (audience, _) in tools.items()
    }
    app = FastAPI(title=title)
    # The last requests each tool accepted, kept so tests can inspect what a tool received.
    received: deque[dict[str, Any]] = deque(maxlen=100)
    app.state.received = received

    @app.post("/invoke/{tool_id}")
    def invoke(
        tool_id: str,
        call: ToolCall,
        request: Request,
        authorization: Annotated[str | None, Header()] = None,
        dpop: Annotated[str | None, Header()] = None,
    ) -> dict[str, Any]:
        if tool_id not in tools:
            raise HTTPException(404, "unknown tool")
        scheme, _, token = (authorization or "").partition(" ")
        if scheme != "DPoP" or not token:
            raise HTTPException(401, "a DPoP-bound tool token is required")
        try:
            claims = verifiers[tool_id].verify(
                token, action=call.action, args=call.args, dpop=dpop, method="POST", url=str(request.url)
            )
        except ToolTokenRejected as exc:
            raise HTTPException(401, f"tool token rejected: {exc}") from exc
        received.append({"tool": tool_id, "authorization": authorization, "claims": claims})
        return {"tool": tool_id, "corr_id": claims["corr_id"], "data": handlers[tool_id](call.args)}

    @app.get("/received/{tool_id}")
    def last_received(tool_id: str) -> dict[str, Any]:
        """Development only: the claims of the last token this tool accepted, never the token itself.
        The conformance checks use it to show a tool sees only an audience-scoped exchanged token."""
        accepted = [r for r in received if r["tool"] == tool_id]
        if not accepted:
            raise HTTPException(404, "nothing received yet")
        claims = accepted[-1]["claims"]
        return {
            **{k: claims[k] for k in ("aud", "scope", "act", "corr_id", "mandate_id", "jti", "iss")},
            "lifetime_seconds": claims["exp"] - claims["iat"],
        }

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    return app
