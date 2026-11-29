"""a user holds the accounts Pilot gives them

Revision ID: 025_si_users_accounts
Revises: 024_status_contract_words
Create Date: 2026-11-29

`si_users.comptes` lists the accounts Pilot's directory holds for the person,
`[{perimetre, compte, role}]`. Read-only in Access, they match an account of a
review to its user by its name on the review's perimeter (a GitHub login
carries no address).
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

revision = "025_si_users_accounts"
down_revision = "024_status_contract_words"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("si_users", sa.Column("comptes", JSONB, nullable=False, server_default=sa.text("'[]'::jsonb")))


def downgrade() -> None:
    op.drop_column("si_users", "comptes")
