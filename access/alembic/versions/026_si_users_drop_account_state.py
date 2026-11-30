"""a user no longer holds an account state nor a last login

Revision ID: 026_si_users_drop_account_state
Revises: 025_si_users_accounts
Create Date: 2026-11-29

An account's enabled state and last login are those its review's connector
gives for that account, kept on the review entry (BUG-165). The person's
copies, `si_users.account_enabled` and `si_users.last_login_at`, have had no
reader nor writer since, and go.
"""
from alembic import op
import sqlalchemy as sa

revision = "026_si_users_drop_account_state"
down_revision = "025_si_users_accounts"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_column("si_users", "account_enabled")
    op.drop_column("si_users", "last_login_at")


def downgrade() -> None:
    op.add_column("si_users", sa.Column("last_login_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("si_users", sa.Column("account_enabled", sa.Boolean(), nullable=True))
