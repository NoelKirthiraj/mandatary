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
"""Append-only evidence log, hash-chained within each correlation (whitepaper 7.5).

Invariant 3: callers append the event in the same transaction as the state change it
records, and append it first, so the change cannot be committed without its evidence.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from mandatary import schemas
from mandatary.canonical import digest_of, isoformat, utc_now
from mandatary.db import EvidenceRow


def event_hash(event: dict[str, Any]) -> str:
    """Hash of an event: the digest of its canonical form without the ``hash`` field."""
    return digest_of({k: v for k, v in event.items() if k != "hash"})


def _lock_correlation(session: Session, corr_id: str) -> None:
    """Serialize appends within one correlation so sequence numbers cannot fork."""
    if session.get_bind().dialect.name == "postgresql":
        session.execute(text("SELECT pg_advisory_xact_lock(hashtext(:c))"), {"c": corr_id})


def append(session: Session, corr_id: str, event_type: str, agent_id: str, **fields: Any) -> dict[str, Any]:
    """Append one event to ``corr_id``'s chain within the caller's transaction.

    The caller commits. Raises :class:`mandatary.schemas.SchemaError` if the event would
    not conform to the evidence_event schema, so nothing malformed is ever stored.
    """
    _lock_correlation(session, corr_id)
    last = session.execute(
        select(EvidenceRow.seq, EvidenceRow.hash)
        .where(EvidenceRow.corr_id == corr_id)
        .order_by(EvidenceRow.seq.desc())
        .limit(1)
    ).first()
    event: dict[str, Any] = {
        "event_id": str(uuid.uuid4()),
        "corr_id": corr_id,
        "seq": 0 if last is None else last.seq + 1,
        "prev_hash": None if last is None else last.hash,
        "ts": isoformat(utc_now()),
        "type": event_type,
        "agent_id": agent_id,
        **{k: v for k, v in fields.items() if v is not None},
    }
    event["hash"] = event_hash(event)
    schemas.validate("evidence_event", event)
    session.add(
        EvidenceRow(event_id=event["event_id"], corr_id=corr_id, seq=event["seq"], hash=event["hash"], event=event)
    )
    session.flush()
    return event


def events_for(session: Session, corr_id: str) -> list[dict[str, Any]]:
    rows = session.scalars(select(EvidenceRow).where(EvidenceRow.corr_id == corr_id).order_by(EvidenceRow.seq))
    return [dict(row.event) for row in rows]


@dataclass
class ChainReport:
    """Result of verifying one correlation's chain."""

    corr_id: str | None
    count: int
    problems: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.count > 0 and not self.problems


def verify_chain(events: list[dict[str, Any]]) -> ChainReport:
    """Verify schema conformance, sequence, hash links and per-event hashes.

    This needs nothing from the gateway beyond the events themselves, so an auditor can
    run it on an export.
    """
    corr_id = events[0].get("corr_id") if events else None
    report = ChainReport(corr_id=corr_id, count=len(events))
    if not events:
        report.problems.append("no events")
        return report
    prev: str | None = None
    for index, event in enumerate(events):
        where = f"event {index}"
        try:
            schemas.validate("evidence_event", event)
        except schemas.SchemaError as exc:
            report.problems.append(f"{where}: schema: {exc}")
        if event.get("corr_id") != corr_id:
            report.problems.append(f"{where}: corr_id {event.get('corr_id')} differs from {corr_id}")
        if event.get("seq") != index:
            report.problems.append(f"{where}: seq {event.get('seq')} expected {index}")
        if event.get("prev_hash") != prev:
            report.problems.append(f"{where}: prev_hash does not match the hash of event {index - 1}")
        recomputed = event_hash(event)
        if event.get("hash") != recomputed:
            report.problems.append(f"{where}: hash mismatch (content altered)")
        prev = event.get("hash")
    return report
