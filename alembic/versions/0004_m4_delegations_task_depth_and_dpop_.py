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
"""M4 delegations, task depth and DPoP replay cache

Revision ID: 0004
Revises: 0003
Create Date: 2026-11-27 07:33:11.171309
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:

    op.create_table(
        "dpop_proofs",
        sa.Column("jkt", sa.String(length=128), nullable=False),
        sa.Column("jti", sa.String(length=128), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("jkt", "jti"),
    )
    op.create_index(op.f("ix_dpop_proofs_expires_at"), "dpop_proofs", ["expires_at"], unique=False)
    op.create_table(
        "delegations",
        sa.Column("child_mandate_id", sa.String(length=36), nullable=False),
        sa.Column("parent_corr_id", sa.String(length=36), nullable=False),
        sa.Column("parent_mandate_id", sa.String(length=36), nullable=False),
        sa.Column("child_agent_id", sa.String(length=512), nullable=False),
        sa.Column(
            "mandate", sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"), nullable=False
        ),
        sa.Column("mandate_hash", sa.String(length=80), nullable=False),
        sa.Column("depth", sa.Integer(), nullable=False),
        sa.Column("reserved_calls", sa.Integer(), nullable=True),
        sa.Column("reserved_spend_cents", sa.BigInteger(), nullable=True),
        sa.Column("reserved_state_changes", sa.Integer(), nullable=True),
        sa.Column("revoked", sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["parent_corr_id"],
            ["tasks.corr_id"],
        ),
        sa.PrimaryKeyConstraint("child_mandate_id"),
    )
    op.create_index(op.f("ix_delegations_parent_corr_id"), "delegations", ["parent_corr_id"], unique=False)
    op.add_column("tasks", sa.Column("depth", sa.Integer(), server_default="0", nullable=False))
    op.add_column("tasks", sa.Column("parent_corr_id", sa.String(length=36), nullable=True))
    op.create_index(op.f("ix_tasks_parent_corr_id"), "tasks", ["parent_corr_id"], unique=False)


def downgrade() -> None:

    op.drop_index(op.f("ix_tasks_parent_corr_id"), table_name="tasks")
    op.drop_column("tasks", "parent_corr_id")
    op.drop_column("tasks", "depth")
    op.drop_index(op.f("ix_delegations_parent_corr_id"), table_name="delegations")
    op.drop_table("delegations")
    op.drop_index(op.f("ix_dpop_proofs_expires_at"), table_name="dpop_proofs")
    op.drop_table("dpop_proofs")
