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
"""M2 tool policy attributes, limit counters and policy versions

Revision ID: 0002
Revises: 0001
Create Date: 2026-11-27 06:07:29.002875
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "policy_versions",
        sa.Column("version", sa.String(length=160), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column(
            "files", sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"), nullable=False
        ),
        sa.Column("first_loaded_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("version"),
    )
    op.add_column("tasks", sa.Column("spend_cents", sa.BigInteger(), server_default="0", nullable=False))
    op.add_column("tasks", sa.Column("state_changes", sa.Integer(), server_default="0", nullable=False))
    op.add_column(
        "tasks",
        sa.Column(
            "tools_used",
            sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"),
            server_default=sa.text("'[]'"),
            nullable=False,
        ),
    )
    op.add_column("tools", sa.Column("impact_tier", sa.Integer(), server_default="1", nullable=False))
    op.add_column("tools", sa.Column("state_changing", sa.Boolean(), server_default=sa.false(), nullable=False))
    op.add_column("tools", sa.Column("spend_arg", sa.String(length=128), nullable=True))


def downgrade() -> None:
    op.drop_column("tools", "spend_arg")
    op.drop_column("tools", "state_changing")
    op.drop_column("tools", "impact_tier")
    op.drop_column("tasks", "tools_used")
    op.drop_column("tasks", "state_changes")
    op.drop_column("tasks", "spend_cents")
    op.drop_table("policy_versions")
