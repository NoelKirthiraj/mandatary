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
"""DPoP proof replay cache (RFC 9449 section 11.1).

A proof is accepted once per key. Its ``jti`` is remembered until the proof could no longer
pass the freshness check, so the cache stays small.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import delete
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from mandatary.db import DpopProofRow
from mandatary.dpop import proof_jti


def remember(session: Session, proof: str, jkt: str, now: datetime, max_age_seconds: int) -> bool:
    """Record a verified proof. False if this key has presented this proof before."""
    jti = proof_jti(proof)
    if session.get(DpopProofRow, (jkt, jti)) is not None:
        return False
    try:
        with session.begin_nested():
            session.add(DpopProofRow(jkt=jkt, jti=jti, expires_at=now + timedelta(seconds=2 * max_age_seconds)))
    except IntegrityError:
        return False  # a concurrent request presented the same proof first
    return True


def purge(session: Session, now: datetime) -> int:
    """Forget proofs that could no longer be fresh. The caller commits."""
    result = session.execute(delete(DpopProofRow).where(DpopProofRow.expires_at < now))
    return int(getattr(result, "rowcount", 0) or 0)
