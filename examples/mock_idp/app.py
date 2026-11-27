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
"""mock-idp: local stand-ins for SPIRE, Entra ID and Okta. Development and testing only.

It publishes what the gateway's identity adapters fetch (a SPIFFE bundle endpoint, OIDC discovery
documents and key sets) and hands out credentials to anyone who asks: X.509- and JWT-SVIDs for
trust domain example.org, Entra-shaped app tokens and Okta-shaped client-credentials tokens. It
performs no attestation of the caller whatsoever. Never point a real gateway at it.
"""

from __future__ import annotations

import os
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel

from examples.mock_idp.issuers import Issuers
from mandatary.keys import private_jwk


class X509Request(BaseModel):
    spiffe_id: str


class JwtSvidRequest(BaseModel):
    spiffe_id: str
    audience: str


class EntraRequest(BaseModel):
    oid: str
    audience: str


class OktaRequest(BaseModel):
    client_id: str
    audience: str


def create_app(public_url: str | None = None) -> FastAPI:
    """``public_url`` is the origin the gateway reaches this service at; it appears in every issuer URL."""
    base = (public_url or os.environ.get("MOCK_IDP_PUBLIC_URL", "http://mock-idp:8090")).rstrip("/")
    issuers = Issuers(base)
    app = FastAPI(title="mock-idp (development only)")

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/spiffe/x509-svid")
    def x509_svid(body: X509Request) -> dict[str, Any]:
        pem, key = issuers.spiffe.x509_svid(body.spiffe_id)
        return {"pem": pem, "key": private_jwk(key)}

    @app.post("/spiffe/jwt-svid")
    def jwt_svid(body: JwtSvidRequest) -> dict[str, str]:
        return {"token": issuers.spiffe.jwt_svid(body.spiffe_id, body.audience)}

    @app.post("/entra/token")
    def entra_token(body: EntraRequest) -> dict[str, Any]:
        token = issuers.entra.app_token(body.oid, body.audience)
        return {"access_token": token, "token_type": "Bearer", "expires_in": 3600}

    @app.post("/okta/token")
    def okta_token(body: OktaRequest) -> dict[str, Any]:
        token = issuers.okta.client_token(body.client_id, body.audience)
        return {"access_token": token, "token_type": "Bearer", "expires_in": 3600}

    @app.get("/{path:path}")
    def published(path: str, request: Request) -> Any:
        document = issuers.documents().get(f"{base}/{path}")
        if document is None:
            raise HTTPException(404, "not found")
        return document()

    return app
