"""add posture score to risk snapshots

Revision ID: 20bbef1b146f
Revises: 21041073c4c7
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "20bbef1b146f"
down_revision: Union[str, Sequence[str], None] = "21041073c4c7"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "risk_snapshots",
        sa.Column("posture_score", sa.Float(), nullable=True),
    )

    op.execute(
        "UPDATE risk_snapshots SET posture_score = 0.0 "
        "WHERE posture_score IS NULL"
    )

    op.alter_column(
        "risk_snapshots",
        "posture_score",
        existing_type=sa.Float(),
        nullable=False,
    )


def downgrade() -> None:
    op.drop_column("risk_snapshots", "posture_score")
