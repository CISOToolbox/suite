"""a person of the directory holds their accounts

Revision ID: 020_personnel_accounts
Revises: 019_personnel_contract_type
Create Date: 2026-11-29

`personnel.comptes` lists a person's accounts, `[{perimetre, compte, role}]`:
a perimeter (GitHub, an application…), the account name on it and an optional
role. They are broadcast with the person; Compliance reads them for its
evidence collectors (GH-04) and Access to match the accounts of a review.
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

revision = "020_personnel_accounts"
down_revision = "019_personnel_contract_type"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("personnel", sa.Column("comptes", JSONB, nullable=False, server_default=sa.text("'[]'::jsonb")))


def downgrade() -> None:
    op.drop_column("personnel", "comptes")
