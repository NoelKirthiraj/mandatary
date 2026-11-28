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
"""mandatary command line: chain verification and the dev adapter's crypto helpers.

The crypto helpers exist so the HTTP API can be driven with curl. They print to stdout.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

import httpx2 as httpx

from mandatary import mandate as mandate_mod
from mandatary.attestation import sign_attestation
from mandatary.audit import TrustedKeys, mandate_events, signed_events, verify_signatures
from mandatary.client import ApproverClient, GatewayError
from mandatary.dpop import create_proof
from mandatary.evidence import verify_chain
from mandatary.identity.dev import DevIdentityAdapter
from mandatary.keys import (
    ADMIN_TOKEN_FILE,
    GATEWAY_KEY_FILE,
    generate_key,
    import_key,
    load_or_create_key,
    private_jwk,
    public_jwk,
)
from mandatary.registry import config_digest
from mandatary.sealing import seal_reason, verify_seal


def _read_json(path: str) -> Any:
    text = sys.stdin.read() if path == "-" else Path(path).read_text("utf-8")
    return json.loads(text)


def _admin_token(explicit: str | None, key_dir: Path) -> str:
    if explicit:
        return explicit
    if os.environ.get("MANDATARY_ADMIN_TOKEN"):
        return str(os.environ["MANDATARY_ADMIN_TOKEN"])
    path = key_dir / ADMIN_TOKEN_FILE
    if path.exists():
        return path.read_text("utf-8").strip()
    raise SystemExit("admin token required: --admin-token, MANDATARY_ADMIN_TOKEN or the dev key directory")


def _fetch(url: str, token: str) -> Any:
    response = httpx.get(url, headers={"Authorization": f"Bearer {token}"}, timeout=30.0)
    if response.status_code != 200:
        raise SystemExit(f"FAIL could not fetch {url}: {response.status_code} {response.text}")
    return response.json()


def _bundle_keys(bundle: dict[str, Any]) -> TrustedKeys:
    keys = bundle.get("keys") or {}
    return TrustedKeys.from_documents(
        keys.get("approvers", []), keys.get("evidence_keys", {}), keys.get("principals", [])
    )


def cmd_verify(args: argparse.Namespace) -> int:
    keys: TrustedKeys | None = None
    seal: str | None = None
    sealed_check = False
    if args.bundle or not args.file:
        if args.bundle:
            bundle = _read_json(args.bundle)
        else:
            if not args.corr_id:
                raise SystemExit("give a corr_id, --bundle or --file")
            token = _admin_token(args.admin_token, Path(args.key_dir))
            bundle = _fetch(f"{args.gateway.rstrip('/')}/v1/evidence/{args.corr_id}/export", token)
        events = bundle["events"]
        seal, sealed_check = bundle.get("seal"), True
        if args.keys:
            keys = TrustedKeys.from_file(Path(args.keys).read_text("utf-8"))
        elif not args.skip_signatures:
            keys = _bundle_keys(bundle)
    elif args.file:
        loaded = _read_json(args.file)
        events = loaded["events"] if isinstance(loaded, dict) else loaded
        if args.keys:
            keys = TrustedKeys.from_file(Path(args.keys).read_text("utf-8"))
    if args.corr_id and events and events[0].get("corr_id") != args.corr_id:
        print(f"FAIL events belong to {events[0].get('corr_id')}, not {args.corr_id}")
        return 1
    report = verify_chain(events)
    signed = signed_events(events) + mandate_events(events)
    if signed and keys is not None and not args.skip_signatures:
        report.problems.extend(verify_signatures(events, keys))
    elif signed and not args.skip_signatures:
        report.problems.append(
            f"{len(signed)} signed events, but no trusted keys to check them: give --keys, or --skip-signatures"
        )
    seal_note = ""
    if sealed_check and seal:
        if keys is None:
            report.problems.append("the task is sealed, but there are no trusted keys to check the seal")
        else:
            seal_problems = verify_seal(events, seal, keys.gateway)
            report.problems.extend(f"seal: {p}" for p in seal_problems)
            seal_note = f"; seal verified ({seal_reason(seal)})"
    elif sealed_check:
        seal_note = "; not sealed (the task is still running)"
    if args.verbose:
        for event in events:
            decision = event.get("decision")
            suffix = f" {decision['result']} {','.join(decision['rules_fired'])}" if decision else ""
            if approval := event.get("approval"):
                suffix += f" {approval['result']} by {approval['approver']}"
            if result := event.get("result"):
                suffix += f" {result['status']}"
            if event.get("depth") and (event.get("type") == "mandate_issued" or event.get("seq") == 0):
                suffix += f" mandate {event.get('mandate_id')} depth {event['depth']}"
            tool = event.get("action", {}).get("tool")
            print(f"  {event.get('seq'):>3} {event.get('type'):<16}{(' ' + tool) if tool else ''}{suffix}")
    if report.ok:
        if not signed:
            signatures = "no signed events"
        elif args.skip_signatures:
            signatures = f"{len(signed)} signatures NOT checked (--skip-signatures)"
        else:
            signatures = f"{len(signed)} signature{'s' if len(signed) != 1 else ''} verified against trusted keys"
        print(f"OK chain verifies: {report.count} events in correlation {report.corr_id}; {signatures}{seal_note}")
        return 0
    print(f"FAIL evidence does not verify for correlation {report.corr_id}:")
    for problem in report.problems:
        print(f"  - {problem}")
    return 1


def cmd_keygen(args: argparse.Namespace) -> int:
    key = generate_key()
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(private_jwk(key), handle)
    print(json.dumps(public_jwk(key)))
    return 0


def _load_private(path: str) -> Any:
    return import_key(_read_json(path))


def cmd_public_jwk(args: argparse.Namespace) -> int:
    print(json.dumps(public_jwk(_load_private(args.key))))
    return 0


def cmd_svid(args: argparse.Namespace) -> int:
    agent_key = _load_private(args.key)
    adapter = DevIdentityAdapter.from_dir(Path(args.key_dir))
    print(adapter.issue_svid(args.id, str(agent_key.thumbprint()), args.audience, args.ttl))
    return 0


def cmd_dpop(args: argparse.Namespace) -> int:
    print(create_proof(_load_private(args.key), args.method, args.url, access_token=args.token))
    return 0


def cmd_sign_mandate(args: argparse.Namespace) -> int:
    print(json.dumps(mandate_mod.sign(_read_json(args.mandate), _load_private(args.key))))
    return 0


def cmd_attest(args: argparse.Namespace) -> int:
    print(sign_attestation(args.agent_id, args.config_digest, _load_private(args.key), ttl_seconds=args.ttl))
    return 0


def cmd_rotate_key(args: argparse.Namespace) -> int:
    """Retire the dev gateway signing key and generate a new one; the gateway records both."""
    key_dir = Path(args.key_dir)
    current = key_dir / GATEWAY_KEY_FILE
    if not current.exists():
        raise SystemExit(f"no gateway key in {key_dir}")
    old = import_key(json.loads(current.read_text("utf-8")))
    retired = key_dir / "retired"
    retired.mkdir(parents=True, exist_ok=True)
    current.rename(retired / f"gateway-signing-{old.kid}.jwk")
    new = load_or_create_key(current)
    print(json.dumps({"retired": old.kid, "active": new.kid}))
    return 0


def cmd_config_digest(args: argparse.Namespace) -> int:
    print(config_digest(_read_json(args.config)))
    return 0


def _approver(args: argparse.Namespace) -> ApproverClient:
    return ApproverClient(args.gateway, args.sub, _load_private(args.key), audience=args.audience or args.gateway)


def cmd_approver_decide(args: argparse.Namespace) -> int:
    try:
        outcome = _approver(args).decide(args.approval_id, args.decision)
    except GatewayError as exc:
        print(json.dumps(exc.body))
        return 1
    print(json.dumps(outcome))
    return 0


def cmd_approver_kill(args: argparse.Namespace) -> int:
    try:
        outcome = _approver(args).kill(args.corr_id, args.reason)
    except GatewayError as exc:
        print(json.dumps(exc.body))
        return 1
    print(json.dumps(outcome))
    return 0


def build_parser() -> argparse.ArgumentParser:
    default_gateway = os.environ.get("MANDATARY_URL", "http://localhost:8080")
    default_key_dir = os.environ.get("MANDATARY_DEV_KEY_DIR", ".mandatary")
    parser = argparse.ArgumentParser(prog="mandatary", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    verify = sub.add_parser("verify", help="verify the evidence chain of one correlation")
    verify.add_argument("corr_id", nargs="?")
    verify.add_argument("--gateway", default=default_gateway)
    verify.add_argument("--admin-token")
    verify.add_argument("--key-dir", default=default_key_dir)
    verify.add_argument("--bundle", help="verify an export bundle (events, seal and keys) offline")
    verify.add_argument("--file", help="verify a bare events JSON file (no seal) instead of fetching")
    verify.add_argument(
        "--keys",
        help='trusted keys file {"approvers": [...], "jwks": {...}}; by default fetched from the gateway',
    )
    verify.add_argument(
        "--skip-signatures", action="store_true", help="check the hash chain only, not approval signatures"
    )
    verify.add_argument("-v", "--verbose", action="store_true")
    verify.set_defaults(func=cmd_verify)

    dev = sub.add_parser("dev", help="dev identity adapter helpers (never for production)")
    dev_sub = dev.add_subparsers(dest="dev_command", required=True)
    keygen = dev_sub.add_parser("keygen", help="generate a P-256 key; writes the private JWK, prints the public")
    keygen.add_argument("--out", required=True)
    keygen.set_defaults(func=cmd_keygen)
    pub = dev_sub.add_parser("public-jwk", help="print the public JWK of a private key file")
    pub.add_argument("--key", required=True)
    pub.set_defaults(func=cmd_public_jwk)
    svid = dev_sub.add_parser("svid", help="issue a dev JWT SVID bound to an agent key")
    svid.add_argument("--key", required=True, help="the agent's private JWK file")
    svid.add_argument("--id", required=True, help="workload id, e.g. spiffe://dev.mandatary/agent/x")
    svid.add_argument("--audience", default=default_gateway)
    svid.add_argument("--key-dir", default=default_key_dir)
    svid.add_argument("--ttl", type=int, default=3600)
    svid.set_defaults(func=cmd_svid)
    rotate = dev_sub.add_parser("rotate-key", help="retire the dev gateway signing key and generate a new one")
    rotate.add_argument("--key-dir", default=default_key_dir)
    rotate.set_defaults(func=cmd_rotate_key)
    attest = dev_sub.add_parser("attest", help="sign a configuration attestation, as a deployment pipeline would")
    attest.add_argument("--key", required=True, help="the attester's private JWK file")
    attest.add_argument("--agent-id", required=True)
    attest.add_argument("--config-digest", required=True)
    attest.add_argument("--ttl", type=int, default=3600)
    attest.set_defaults(func=cmd_attest)
    dpop = dev_sub.add_parser("dpop", help="create a DPoP proof for one request")
    dpop.add_argument("--key", required=True)
    dpop.add_argument("--method", default="POST")
    dpop.add_argument("--url", required=True)
    dpop.add_argument("--token", help="access token to bind with ath")
    dpop.set_defaults(func=cmd_dpop)

    mandate = sub.add_parser("mandate", help="task mandates")
    mandate_sub = mandate.add_subparsers(dest="mandate_command", required=True)
    sign = mandate_sub.add_parser("sign", help="sign a mandate with a principal key; prints the signed mandate")
    sign.add_argument("mandate", help="mandate JSON file, or - for stdin")
    sign.add_argument("--key", required=True)
    sign.set_defaults(func=cmd_sign_mandate)

    approver = sub.add_parser("approver", help="sign approval decisions and kills, as the console does")
    approver_sub = approver.add_subparsers(dest="approver_command", required=True)
    for name, helptext in (("decide", "approve or reject a pending approval"), ("kill", "kill a running task")):
        command = approver_sub.add_parser(name, help=helptext)
        if name == "decide":
            command.add_argument("approval_id")
            command.add_argument("decision", choices=["approved", "rejected"])
            command.set_defaults(func=cmd_approver_decide)
        else:
            command.add_argument("corr_id")
            command.add_argument("--reason", required=True)
            command.set_defaults(func=cmd_approver_kill)
        command.add_argument("--key", required=True, help="the approver's private JWK file")
        command.add_argument("--sub", required=True, help="the approver's identifier")
        command.add_argument("--gateway", default=default_gateway)
        command.add_argument("--audience", help="the gateway's public URL (its issuer), if it differs from --gateway")

    digest = sub.add_parser("config-digest", help="print the configuration digest of an agent config")
    digest.add_argument("config", help="config JSON file, or - for stdin")
    digest.set_defaults(func=cmd_config_digest)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    result: int = args.func(args)
    return result


if __name__ == "__main__":
    raise SystemExit(main())
