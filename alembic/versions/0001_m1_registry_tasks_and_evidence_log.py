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
"""M1 registry, tasks and evidence log

Revision ID: 0001
Revises:
Create Date: 2026-11-26 23:57:21.267184
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0001"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APPEND_ONLY_FUNCTION = """
CREATE OR REPLACE FUNCTION mandatary_evidence_append_only() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'evidence_events is append-only (% refused)', TG_OP;
END;
$$ LANGUAGE plpgsql
"""


def upgrade() -> None:
    op.create_table(
        "agents",
        sa.Column("agent_id", sa.String(length=512), nullable=False),
        sa.Column("config_digest", sa.String(length=80), nullable=False),
        sa.Column(
            "record", sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"), nullable=False
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("agent_id"),
    )
    op.create_table(
        "evidence_events",
        sa.Column("event_id", sa.String(length=36), nullable=False),
        sa.Column("corr_id", sa.String(length=36), nullable=False),
        sa.Column("seq", sa.Integer(), nullable=False),
        sa.Column("hash", sa.String(length=80), nullable=False),
        sa.Column(
            "event", sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"), nullable=False
        ),
        sa.PrimaryKeyConstraint("event_id"),
        sa.UniqueConstraint("corr_id", "seq", name="uq_evidence_corr_seq"),
    )
    op.create_index(op.f("ix_evidence_events_corr_id"), "evidence_events", ["corr_id"], unique=False)
    op.create_table(
        "principal_keys",
        sa.Column("kid", sa.String(length=256), nullable=False),
        sa.Column("sub", sa.String(length=512), nullable=False),
        sa.Column("idp", sa.String(length=512), nullable=False),
        sa.Column("jwk", sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("kid"),
    )
    op.create_table(
        "tools",
        sa.Column("tool_id", sa.String(length=256), nullable=False),
        sa.Column("audience", sa.String(length=512), nullable=False),
        sa.Column("action", sa.String(length=128), nullable=False),
        sa.Column("endpoint", sa.String(length=1024), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("tool_id"),
        sa.UniqueConstraint("audience"),
    )
    op.create_table(
        "mandates",
        sa.Column("mandate_id", sa.String(length=36), nullable=False),
        sa.Column("mandate_hash", sa.String(length=80), nullable=False),
        sa.Column("agent_id", sa.String(length=512), nullable=False),
        sa.Column(
            "mandate", sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"), nullable=False
        ),
        sa.Column("accepted_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["agent_id"],
            ["agents.agent_id"],
        ),
        sa.PrimaryKeyConstraint("mandate_id"),
    )
    op.create_table(
        "tasks",
        sa.Column("corr_id", sa.String(length=36), nullable=False),
        sa.Column("mandate_id", sa.String(length=36), nullable=False),
        sa.Column("agent_id", sa.String(length=512), nullable=False),
        sa.Column("token_jti", sa.String(length=64), nullable=False),
        sa.Column("jkt", sa.String(length=128), nullable=False),
        sa.Column("state", sa.String(length=16), nullable=False),
        sa.Column("calls", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["agent_id"],
            ["agents.agent_id"],
        ),
        sa.ForeignKeyConstraint(
            ["mandate_id"],
            ["mandates.mandate_id"],
        ),
        sa.PrimaryKeyConstraint("corr_id"),
        sa.UniqueConstraint("mandate_id"),
        sa.UniqueConstraint("token_jti"),
    )

    if op.get_bind().dialect.name == "postgresql":
        # The evidence log is append-only in the database as well as in the application.
        op.execute(APPEND_ONLY_FUNCTION)
        op.execute(
            "CREATE TRIGGER evidence_events_append_only BEFORE UPDATE OR DELETE ON evidence_events "
            "FOR EACH ROW EXECUTE FUNCTION mandatary_evidence_append_only()"
        )


def downgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        op.execute("DROP TRIGGER IF EXISTS evidence_events_append_only ON evidence_events")
        op.execute("DROP FUNCTION IF EXISTS mandatary_evidence_append_only()")
    op.drop_table("tasks")
    op.drop_table("mandates")
    op.drop_table("tools")
    op.drop_table("principal_keys")
    op.drop_index(op.f("ix_evidence_events_corr_id"), table_name="evidence_events")
    op.drop_table("evidence_events")
    op.drop_table("agents")
