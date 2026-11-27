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
"""Sealing a terminal task's evidence chain (whitepaper 6.7; ADR 0007).

When a task is closed or killed, the gateway signs a seal: the correlation identifier, how many
events the chain holds, and the hash of the last. The hash chain proves no event was altered;
the seal proves none was removed from the end and that the chain was not rewritten wholesale.

The seal is a checkpoint, not a lock. Calls refused after it (a closed task's token presented
again) are still recorded, after the sealed prefix. Anything else after the seal is a finding.
"""

from __future__ import annotations

import json
import time
from datetime import datetime
from typing import Any

from joserfc import jws
from joserfc.errors import JoseError
from joserfc.jwk import ECKey
from sqlalchemy import select
from sqlalchemy.orm import Session

from mandatary.canonical import isoformat
from mandatary.db import EvidenceRow, SealRow
from mandatary.keys import import_key

SEAL_TYP = "mandatary-seal+jws"


def seal(session: Session, corr_id: str, reason: str, signing_key: ECKey, now: datetime) -> str:
    """Seal ``corr_id``'s chain as it stands in this transaction. The caller commits."""
    session.flush()
    head = session.execute(
        select(EvidenceRow.seq, EvidenceRow.hash)
        .where(EvidenceRow.corr_id == corr_id)
        .order_by(EvidenceRow.seq.desc())
        .limit(1)
    ).one()
    payload = {
        "corr_id": corr_id,
        "count": head.seq + 1,
        "head_hash": head.hash,
        "reason": reason,
        "sealed_at": isoformat(now),
        "iat": int(time.time()),
    }
    header = {"alg": "ES256", "kid": signing_key.kid, "typ": SEAL_TYP}
    token = jws.serialize_compact(header, json.dumps(payload, separators=(",", ":")).encode("utf-8"), signing_key)
    session.add(
        SealRow(corr_id=corr_id, seal=token, count=head.seq + 1, head_hash=head.hash, reason=reason, sealed_at=now)
    )
    return token


def stored_seal(session: Session, corr_id: str) -> str | None:
    row = session.get(SealRow, corr_id)
    return row.seal if row else None


def _is_refusal(event: dict[str, Any]) -> bool:
    decision = event.get("decision") or {}
    return event.get("type") == "decision" and decision.get("result") == "deny"


def verify_seal(events: list[dict[str, Any]], token: str, gateway_keys: dict[str, dict[str, Any]]) -> list[str]:
    """Problems with ``events`` against their seal; empty if the seal holds.

    ``gateway_keys`` maps kid to public JWK for every key the gateway has signed with.
    """
    try:
        header = jws.extract_compact(token.encode("ascii")).protected
    except (JoseError, ValueError, UnicodeError) as exc:
        return [f"seal is malformed: {exc}"]
    jwk = gateway_keys.get(str(header.get("kid")))
    if jwk is None or header.get("typ") != SEAL_TYP:
        return [f"seal is not signed by a gateway key (kid {header.get('kid')})"]
    try:
        payload = json.loads(jws.deserialize_compact(token, import_key(jwk), algorithms=["ES256"]).payload)
    except (JoseError, ValueError) as exc:
        return [f"seal signature does not verify: {exc}"]
    corr_id = events[0].get("corr_id") if events else None
    if payload.get("corr_id") != corr_id:
        return [f"seal is for correlation {payload.get('corr_id')}, not {corr_id}"]
    count = payload.get("count")
    if not isinstance(count, int) or count > len(events):
        return [f"seal covers {count} events but the chain has {len(events)}: events are missing"]
    if events[count - 1].get("hash") != payload.get("head_hash"):
        return [f"event {count - 1} is not the event the seal covers: the chain was rewritten"]
    return [
        f"event {e.get('seq')} ({e.get('type')}) was added after the seal and is not a refusal"
        for e in events[count:]
        if not _is_refusal(e)
    ]


def seal_reason(token: str) -> str:
    """The sealed reason (closed or killed), read without verifying; for display only."""
    try:
        return str(json.loads(jws.extract_compact(token.encode("ascii")).payload).get("reason", "?"))
    except (JoseError, ValueError, UnicodeError):
        return "?"
