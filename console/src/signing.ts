// Copyright 2026 Noel Kirthiraj
// SPDX-License-Identifier: Apache-2.0
//
// Approval signatures, made in the browser with WebCrypto. The private key is imported as
// non-extractable and kept only in memory for the session. Formats match the gateway's
// mandatary.approvals module: ES256 compact JWS, RFC 7638 thumbprints as key ids.

export interface ApproverKey {
  key: CryptoKey;
  kid: string;
}

export type Verdict = "approved" | "rejected";

export interface SignableEntry {
  approval_id: string;
  corr_id: string;
  mandate: { mandate_id: string };
  action: { tool: string };
  args_digest: string;
}

export const APPROVAL_TYP = "mandatary-approval+jws";
export const ASSERTION_TYP = "mandatary-approver+jwt";

const encoder = new TextEncoder();

function b64url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

const b64urlJson = (value: unknown): string => b64url(encoder.encode(JSON.stringify(value)));

/** RFC 7638 SHA-256 thumbprint of a P-256 public key. */
export async function thumbprint(jwk: JsonWebKey): Promise<string> {
  const canonical = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y });
  return b64url(new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(canonical))));
}

/** Import an approver's private JWK for signing. It cannot be read back out. */
export async function importApproverKey(jwk: JsonWebKey): Promise<ApproverKey> {
  if (jwk.kty !== "EC" || jwk.crv !== "P-256") throw new Error("the approver key must be a P-256 EC key");
  if (!jwk.d) throw new Error("this is a public key; the console needs the approver's private key");
  const key = await crypto.subtle.importKey(
    "jwk",
    { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y, d: jwk.d },
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  );
  return { key, kid: await thumbprint(jwk) };
}

/** Sign ``payload`` as an ES256 compact JWS. */
export async function signCompact(payload: unknown, approver: ApproverKey, typ: string): Promise<string> {
  const input = `${b64urlJson({ alg: "ES256", kid: approver.kid, typ })}.${b64urlJson(payload)}`;
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    approver.key,
    encoder.encode(input),
  );
  return `${input}.${b64url(new Uint8Array(signature))}`;
}

/** The payload an approver signs for one approval: exactly what the gateway checks. */
export function approvalPayload(entry: SignableEntry, decision: Verdict, approver: string, iat: number, aud: string) {
  return {
    approval_id: entry.approval_id,
    corr_id: entry.corr_id,
    mandate_id: entry.mandate.mandate_id,
    tool: entry.action.tool,
    args_digest: entry.args_digest,
    decision,
    approver,
    iat,
    aud,
  };
}

export function killPayload(corrId: string, reason: string, approver: string, iat: number, aud: string) {
  return { action: "kill", corr_id: corrId, reason, approver, iat, aud };
}

/** A one-minute bearer assertion for reading the queue. */
export async function approverAssertion(
  approver: ApproverKey,
  sub: string,
  aud: string,
  iat: number = Math.floor(Date.now() / 1000),
): Promise<string> {
  return signCompact({ sub, aud, iat, exp: iat + 60, jti: crypto.randomUUID() }, approver, ASSERTION_TYP);
}
