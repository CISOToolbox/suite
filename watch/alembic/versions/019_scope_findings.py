"""Findings of a contextual watch.

Revision ID: 019_scope_findings
Revises: 018_alert_status_auto_closed
Create Date: 2026-12-16

`scope_findings`: facts about the environment established while triaging
an alert, kept with the watch beside its Markdown context. The analysis of
the alerts reads them as part of the context; the extraction of the
technologies does not. A finding is proposed by the AI from the triage note,
edited by the user, then saved (src/routes/findings.py). `alert_id` is the
alert it was written for, NULL once that alert is gone.
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import UUID

revision = "019_scope_findings"
down_revision = "018_alert_status_auto_closed"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "scope_findings",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("scope_id", UUID(as_uuid=True), sa.ForeignKey("scopes.id", ondelete="CASCADE"),
                  nullable=False, index=True),
        sa.Column("text", sa.Text(), nullable=False),
        sa.Column("alert_id", UUID(as_uuid=True), sa.ForeignKey("alerts.id", ondelete="SET NULL"),
                  nullable=True),
        sa.Column("created_by_email", sa.String(320), nullable=False, server_default=sa.text("''")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("scope_findings")
