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
"""M6 seals, signing key history, SIEM forwarding

Revision ID: 0006
Revises: 0005
Create Date: 2026-11-27 08:46:22.648878
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:

    op.create_table(
        "forwarded_events",
        sa.Column("event_id", sa.String(length=36), nullable=False),
        sa.Column("forwarded_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("event_id"),
    )
    op.create_table(
        "seals",
        sa.Column("corr_id", sa.String(length=36), nullable=False),
        sa.Column("seal", sa.String(length=4000), nullable=False),
        sa.Column("count", sa.Integer(), nullable=False),
        sa.Column("head_hash", sa.String(length=80), nullable=False),
        sa.Column("reason", sa.String(length=16), nullable=False),
        sa.Column("sealed_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("corr_id"),
    )
    op.create_table(
        "signing_keys",
        sa.Column("kid", sa.String(length=256), nullable=False),
        sa.Column("jwk", sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"), nullable=False),
        sa.Column("active_from", sa.DateTime(timezone=True), nullable=False),
        sa.Column("retired_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("kid"),
    )
    # Global write order for SIEM forwarding. Postgres fills it for existing rows; identity columns
    # are never null there. (The model declares it nullable because SQLite ignores Identity.)
    op.add_column("evidence_events", sa.Column("position", sa.BigInteger(), sa.Identity(always=False), nullable=False))
    op.create_index(op.f("ix_evidence_events_position"), "evidence_events", ["position"], unique=False)
    op.add_column("tasks", sa.Column("close_summary", sa.String(length=2000), nullable=True))


def downgrade() -> None:

    op.drop_column("tasks", "close_summary")
    op.drop_index(op.f("ix_evidence_events_position"), table_name="evidence_events")
    op.drop_column("evidence_events", "position")
    op.drop_table("signing_keys")
    op.drop_table("seals")
    op.drop_table("forwarded_events")
