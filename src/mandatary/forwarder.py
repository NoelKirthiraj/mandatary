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
"""Forwarding the evidence log to a SIEM (whitepaper 5.6; ADR 0007).

Events are sent in the order written, as newline-delimited JSON, to an HTTP ingestion endpoint
(Splunk HEC, Elastic, Sentinel or a log shipper accepts this shape). Each record wraps the event
with ``@timestamp``, ``source`` and ``gateway``. Delivery is at least once: an event is marked
forwarded only after the SIEM accepts its batch, so an outage delays forwarding but loses nothing.
Forwarding runs beside the request path and never blocks it.
"""

from __future__ import annotations

import json
import logging
from typing import Any

import httpx2 as httpx
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from mandatary.canonical import utc_now
from mandatary.config import Settings
from mandatary.db import EvidenceRow, ForwardedRow

logger = logging.getLogger(__name__)


def ordered_events(session: Session, *, unforwarded: bool = False, limit: int | None = None) -> list[EvidenceRow]:
    """Evidence rows in write order (identity column on Postgres, rowid on SQLite)."""
    query = select(EvidenceRow)
    if unforwarded:
        query = query.where(
            ~select(ForwardedRow.event_id).where(ForwardedRow.event_id == EvidenceRow.event_id).exists()
        )
    if session.get_bind().dialect.name == "sqlite":
        query = query.order_by(text("evidence_events.rowid"))
    else:
        query = query.order_by(EvidenceRow.position)
    if limit is not None:
        query = query.limit(limit)
    return list(session.scalars(query))


def record(settings: Settings, event: dict[str, Any]) -> dict[str, Any]:
    return {"@timestamp": event["ts"], "source": "mandatary", "gateway": settings.issuer, "event": event}


def forward_once(session: Session, settings: Settings, http: httpx.Client) -> int:
    """Send one batch of unforwarded events. Returns how many the SIEM accepted (0 if none or on failure)."""
    if not settings.siem_url:
        return 0
    rows = ordered_events(session, unforwarded=True, limit=settings.siem_batch_size)
    if not rows:
        return 0
    body = "\n".join(json.dumps(record(settings, row.event), separators=(",", ":")) for row in rows) + "\n"
    headers = {"Content-Type": "application/x-ndjson"}
    if settings.siem_token:
        headers["Authorization"] = f"Bearer {settings.siem_token}"
    try:
        response = http.post(settings.siem_url, content=body.encode("utf-8"), headers=headers, timeout=10.0)
    except httpx.HTTPError as exc:
        logger.warning("SIEM unreachable, will retry: %s", exc)
        return 0
    if not response.is_success:
        logger.warning("SIEM refused a batch (%s), will retry", response.status_code)
        return 0
    now = utc_now()
    session.add_all(ForwardedRow(event_id=row.event_id, forwarded_at=now) for row in rows)
    session.commit()
    return len(rows)
