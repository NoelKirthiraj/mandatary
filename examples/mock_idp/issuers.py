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
"""Mock identity issuers: a SPIFFE trust domain, and Entra- and Okta-shaped OIDC providers.

Development and testing only. They issue credentials shaped like SPIRE's SVIDs and like Entra's
and Okta's workload access tokens, and serve the discovery documents, key sets and trust bundle
the gateway's adapters fetch. Unit tests serve them through an httpx MockTransport (no network);
the compose ``mock-idp`` service serves them over HTTP (``examples/mock_idp/app.py``).
"""

from __future__ import annotations

import base64
import datetime as dt
import json
import time
import uuid
from typing import Any

import httpx2 as httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from joserfc import jwt
from joserfc.jwk import ECKey

from mandatary.keys import generate_key, public_jwk


def _ec_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def ec_to_jwk(key: ec.EllipticCurvePrivateKey) -> ECKey:
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    imported = ECKey.import_key(pem)
    return ECKey.import_key({**imported.as_dict(private=True), "kid": imported.thumbprint()})


class SpiffeTrustDomain:
    """A SPIFFE trust domain with an X.509 CA and JWT-SVID signing keys, and its bundle endpoint."""

    def __init__(self, name: str = "example.org", bundle_url: str | None = None) -> None:
        self.name = name
        self.ca_key = _ec_key()
        now = dt.datetime.now(dt.UTC)
        subject = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, f"SPIFFE {name}")])
        self.ca_cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(self.ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(self.ca_key.public_key()), critical=False)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
            .add_extension(
                x509.SubjectAlternativeName([x509.UniformResourceIdentifier(f"spiffe://{name}")]), critical=False
            )
            .sign(self.ca_key, hashes.SHA256())
        )
        self.jwt_key = generate_key()
        self.bundle_url = bundle_url or f"https://spiffe.test/{name}/bundle"

    def x509_svid(
        self, spiffe_id: str, lifetime: dt.timedelta = dt.timedelta(hours=1), ca_key: Any = None, ca_cert: Any = None
    ) -> tuple[str, ECKey]:
        """An X.509-SVID: the PEM chain, and the workload's private key as a JWK (its DPoP key)."""
        key = _ec_key()
        now = dt.datetime.now(dt.UTC)
        issuer = (ca_cert or self.ca_cert).subject
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([]))
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=1))
            .not_valid_after(now + lifetime)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(True, False, True, False, False, False, False, False, False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(spiffe_id)]), critical=True)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key((ca_key or self.ca_key).public_key()), critical=False
            )
            .sign(ca_key or self.ca_key, hashes.SHA256())
        )
        pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
        return pem, ec_to_jwk(key)

    def jwt_svid(self, spiffe_id: str, audience: str, lifetime: int = 300, key: ECKey | None = None) -> str:
        now = int(time.time())
        claims = {"sub": spiffe_id, "aud": [audience], "iat": now, "exp": now + lifetime, "jti": str(uuid.uuid4())}
        signer = key or self.jwt_key
        return jwt.encode({"alg": "ES256", "kid": signer.kid, "typ": "JWT"}, claims, signer)

    def bundle(self) -> dict[str, Any]:
        """The trust bundle in SPIFFE bundle format (a JWKS with x509-svid and jwt-svid keys)."""
        der = self.ca_cert.public_bytes(serialization.Encoding.DER)
        ca_jwk = ec_to_jwk(self.ca_key)
        x509_key = {**public_jwk(ca_jwk), "use": "x509-svid", "x5c": [base64.b64encode(der).decode()]}
        jwt_key = {**public_jwk(self.jwt_key), "use": "jwt-svid", "alg": "ES256"}
        return {"keys": [x509_key, jwt_key], "spiffe_sequence": 1}


class OidcIssuer:
    """An OIDC provider issuing workload access tokens shaped like Entra's or Okta's."""

    def __init__(self, issuer: str) -> None:
        self.issuer = issuer.rstrip("/")
        self.keys = [generate_key()]
        self.jwks_uri = f"{self.issuer}/keys"
        self.fetches = 0

    @property
    def key(self) -> ECKey:
        return self.keys[-1]

    def rotate(self) -> None:
        self.keys.append(generate_key())

    def discovery(self) -> dict[str, Any]:
        return {"issuer": self.issuer, "jwks_uri": self.jwks_uri, "token_endpoint": f"{self.issuer}/token"}

    def jwks(self) -> dict[str, Any]:
        self.fetches += 1
        return {"keys": [{**public_jwk(k), "alg": "ES256", "use": "sig"} for k in self.keys]}

    def token(self, claims: dict[str, Any], *, lifetime: int = 3600, key: ECKey | None = None) -> str:
        now = int(time.time())
        body = {"iss": self.issuer, "iat": now, "nbf": now, "exp": now + lifetime, **claims}
        signer = key or self.key
        return jwt.encode({"alg": "ES256", "kid": signer.kid, "typ": "JWT"}, body, signer)


class EntraTenant(OidcIssuer):
    """Microsoft Entra ID v2 endpoints for one tenant, under a mock authority."""

    def __init__(
        self, tenant_id: str = "8a1f0c9e-0000-4000-8000-0000000000aa", authority: str = "https://login.entra.test"
    ) -> None:
        self.tenant_id, self.authority = tenant_id, authority.rstrip("/")
        super().__init__(f"{self.authority}/{tenant_id}/v2.0")
        self.jwks_uri = f"{self.authority}/{tenant_id}/discovery/v2.0/keys"

    def app_token(self, object_id: str, audience: str, **extra: Any) -> str:
        """An app-only access token, as a workload identity federation exchange would return it."""
        claims = {
            "aud": audience,
            "tid": self.tenant_id,
            "oid": object_id,
            "sub": object_id,
            "azp": str(uuid.uuid4()),
            "idtyp": "app",
            "ver": "2.0",
            "uti": uuid.uuid4().hex,
            **extra,
        }
        return self.token(claims)


class OktaAuthServer(OidcIssuer):
    """An Okta custom authorization server."""

    def __init__(self, org: str = "https://example.okta.test", server_id: str = "aus1mandatary") -> None:
        super().__init__(f"{org}/oauth2/{server_id}")
        self.jwks_uri = f"{self.issuer}/v1/keys"

    def client_token(self, client_id: str, audience: str, **extra: Any) -> str:
        """A client-credentials access token: subject and client are the same application."""
        claims = {
            "aud": audience,
            "sub": client_id,
            "cid": client_id,
            "scp": ["mandatary.agent"],
            "jti": f"AT.{uuid.uuid4().hex}",
            "ver": 1,
            **extra,
        }
        return self.token(claims)


class Issuers:
    """Every mock issuer, routed by URL."""

    def __init__(self, base_url: str | None = None) -> None:
        """Default URLs are test-only hostnames; ``base_url`` serves everything under one origin."""
        if base_url is None:
            self.spiffe = SpiffeTrustDomain()
            self.entra = EntraTenant()
            self.okta = OktaAuthServer()
        else:
            base = base_url.rstrip("/")
            self.spiffe = SpiffeTrustDomain(bundle_url=f"{base}/spiffe/bundle")
            self.entra = EntraTenant(authority=f"{base}/entra")
            self.okta = OktaAuthServer(org=f"{base}/okta")
        self.requests: list[str] = []

    def documents(self) -> dict[str, Any]:
        """URL to document producer, for everything a relying party fetches."""
        return {
            self.spiffe.bundle_url: self.spiffe.bundle,
            f"{self.entra.issuer}/.well-known/openid-configuration": self.entra.discovery,
            self.entra.jwks_uri: self.entra.jwks,
            f"{self.okta.issuer}/.well-known/openid-configuration": self.okta.discovery,
            self.okta.jwks_uri: self.okta.jwks,
        }

    def handler(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url).split("?")[0]
        self.requests.append(url)
        routes = self.documents()
        if url not in routes:
            return httpx.Response(404, json={"error": "not found"})
        return httpx.Response(
            200, content=json.dumps(routes[url]()).encode(), headers={"content-type": "application/json"}
        )

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self.handler))
