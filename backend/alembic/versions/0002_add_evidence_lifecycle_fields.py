"""Add evidence preservation and deregistration lifecycle fields.

Revision ID: 0002_evidence_lifecycle
Revises: 0001_initial
Create Date: 2026-08-31 00:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

from app.core.encryption import EncryptedText


revision: str = "0002_evidence_lifecycle"
down_revision: Union[str, None] = "0001_initial"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "evidence_items",
        sa.Column("processing_copy_path", sa.String(length=512), nullable=True),
    )
    op.add_column(
        "evidence_items",
        sa.Column("manifest_path", sa.String(length=512), nullable=True),
    )
    op.add_column(
        "evidence_items",
        sa.Column(
            "is_read_only",
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
    )
    op.add_column(
        "evidence_items",
        sa.Column("preserved_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "evidence_items",
        sa.Column("deregistered_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "evidence_items",
        sa.Column("deregistration_reason", EncryptedText(), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("evidence_items", "deregistration_reason")
    op.drop_column("evidence_items", "deregistered_at")
    op.drop_column("evidence_items", "preserved_at")
    op.drop_column("evidence_items", "is_read_only")
    op.drop_column("evidence_items", "manifest_path")
    op.drop_column("evidence_items", "processing_copy_path")