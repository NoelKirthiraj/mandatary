// Copyright 2026 Noel Kirthiraj
// SPDX-License-Identifier: Apache-2.0
//
// The console signs approval decisions in the browser. These tests pin the format the gateway
// verifies: ES256 compact JWS, RFC 7638 thumbprint kids, and the exact approval payload.
import { describe, expect, it } from "vitest";
import vectors from "./fixtures/approval-vectors.json";
import { approvalPayload, approverAssertion, importApproverKey, signCompact, thumbprint } from "./signing";

const b64urlDecode = (s: string): Uint8Array<ArrayBuffer> =>
  Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4)), (c) =>
    c.charCodeAt(0),
  );
const decodeJson = (s: string): unknown => JSON.parse(new TextDecoder().decode(b64urlDecode(s)));

async function freshKey(): Promise<JsonWebKey> {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  return crypto.subtle.exportKey("jwk", pair.privateKey);
}

describe("thumbprint", () => {
  it("matches the gateway's RFC 7638 thumbprint", async () => {
    expect(await thumbprint(vectors.thumbprint.jwk)).toBe(vectors.thumbprint.expected);
  });
});

describe("approvalPayload", () => {
  it("builds exactly the payload the gateway expects", () => {
    const v = vectors.payload;
    expect(approvalPayload(v.entry, v.decision as "approved", v.approver, v.iat, v.audience)).toEqual(v.expected);
  });
});

describe("signCompact", () => {
  it("produces an ES256 compact JWS that verifies under the public key", async () => {
    const jwk = await freshKey();
    const approver = await importApproverKey(jwk);
    const token = await signCompact({ hello: "world" }, approver, "mandatary-approval+jws");
    const [header, payload, signature] = token.split(".");
    expect(decodeJson(header)).toEqual({ alg: "ES256", kid: approver.kid, typ: "mandatary-approval+jws" });
    expect(decodeJson(payload)).toEqual({ hello: "world" });
    const sig = b64urlDecode(signature);
    expect(sig.length).toBe(64);
    const { d: _d, key_ops: _ops, ...publicJwk } = jwk;
    const verifier = await crypto.subtle.importKey("jwk", publicJwk, { name: "ECDSA", namedCurve: "P-256" }, false, [
      "verify",
    ]);
    const ok = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      verifier,
      sig,
      new TextEncoder().encode(`${header}.${payload}`),
    );
    expect(ok).toBe(true);
  });

  it("does not keep the private key extractable", async () => {
    const approver = await importApproverKey(await freshKey());
    expect(approver.key.extractable).toBe(false);
  });

  it("refuses a public-only key", async () => {
    const { d: _d, ...publicJwk } = await freshKey();
    await expect(importApproverKey(publicJwk)).rejects.toThrow(/private/);
  });
});

describe("approverAssertion", () => {
  it("is a short-lived JWT naming the approver and the gateway", async () => {
    const approver = await importApproverKey(await freshKey());
    const token = await approverAssertion(approver, "approver@example.ca", "http://localhost:8080", 1795800000);
    const [header, payload] = token.split(".");
    expect(decodeJson(header)).toMatchObject({ alg: "ES256", kid: approver.kid, typ: "mandatary-approver+jwt" });
    const claims = decodeJson(payload) as Record<string, unknown>;
    expect(claims).toMatchObject({ sub: "approver@example.ca", aud: "http://localhost:8080", iat: 1795800000 });
    expect(claims.exp).toBe(1795800060);
    expect(typeof claims.jti).toBe("string");
  });
});
