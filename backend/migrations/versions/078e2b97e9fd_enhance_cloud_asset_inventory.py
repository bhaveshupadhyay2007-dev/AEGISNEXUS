"""enhance cloud asset inventory

Revision ID: 078e2b97e9fd
Revises: cd809bcded6b
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "078e2b97e9fd"
down_revision: Union[str, Sequence[str], None] = "cd809bcded6b"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Add nullable columns first to preserve existing records.
    op.add_column(
        "cloud_assets",
        sa.Column("account_id", sa.String(length=255), nullable=True),
    )

    op.add_column(
        "cloud_assets",
        sa.Column("owner", sa.String(length=255), nullable=True),
    )

    op.add_column(
        "cloud_assets",
        sa.Column("tags", sa.JSON(), nullable=True),
    )

    op.add_column(
        "cloud_assets",
        sa.Column("metadata", sa.JSON(), nullable=True),
    )

    op.add_column(
        "cloud_assets",
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
    )

    # Backfill existing records.
    op.execute(
        sa.text(
            """UPDATE cloud_assets
            SET tags = '{}'
            WHERE tags IS NULL"""
        )
    )

    op.execute(
        sa.text(
            '''UPDATE cloud_assets
            SET "metadata" = '{}'
            WHERE "metadata" IS NULL'''
        )
    )

    op.execute(
        sa.text(
            """UPDATE cloud_assets
            SET last_seen_at = CURRENT_TIMESTAMP
            WHERE last_seen_at IS NULL"""
        )
    )

    # Enforce non-null constraints after backfilling.
    op.alter_column(
        "cloud_assets",
        "tags",
        existing_type=sa.JSON(),
        nullable=False,
    )

    op.alter_column(
        "cloud_assets",
        "metadata",
        existing_type=sa.JSON(),
        nullable=False,
    )

    op.alter_column(
        "cloud_assets",
        "last_seen_at",
        existing_type=sa.DateTime(timezone=True),
        nullable=False,
    )

    op.create_index(
        op.f("ix_cloud_assets_account_id"),
        "cloud_assets",
        ["account_id"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index(
        op.f("ix_cloud_assets_account_id"),
        table_name="cloud_assets",
    )

    op.drop_column("cloud_assets", "last_seen_at")
    op.drop_column("cloud_assets", "metadata")
    op.drop_column("cloud_assets", "tags")
    op.drop_column("cloud_assets", "owner")
    op.drop_column("cloud_assets", "account_id")
