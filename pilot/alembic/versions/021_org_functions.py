"""functions of the organisation, held by people of the directory

Revision ID: 021_org_functions
Revises: 020_personnel_accounts
Create Date: 2026-11-30

A function ("CISO", "IT department") can own an asset or a perimeter, or be
responsible for an action or a measure, in place of a person. The modules
reference it as `fn:<id>` and notify every person holding it.
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID

revision = "021_org_functions"
down_revision = "020_personnel_accounts"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "org_functions",
        sa.Column("id", UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("nom", sa.String(255), nullable=False, unique=True),
        sa.Column("description", sa.Text, nullable=False, server_default=sa.text("''")),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("NOW()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("NOW()")),
    )
    op.create_table(
        "org_function_members",
        sa.Column("function_id", UUID(as_uuid=True), sa.ForeignKey("org_functions.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("personnel_id", UUID(as_uuid=True), sa.ForeignKey("personnel.id", ondelete="CASCADE"), primary_key=True),
    )


def downgrade() -> None:
    op.drop_table("org_function_members")
    op.drop_table("org_functions")
