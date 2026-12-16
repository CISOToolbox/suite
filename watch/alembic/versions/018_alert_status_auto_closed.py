"""Alerts closed automatically by the contextual analysis of a watch.

Revision ID: 018_alert_status_auto_closed
Revises: 017_target_origin
Create Date: 2026-12-16

`alert_statuses.auto_closed_by`: the contextual watch whose analysis found
the alert not applicable and dismissed it, for a user who had not triaged
it (src/context_triage.py). NULL for a status a user set. The row is
deleted, and the alert untriaged again, when the verdict no longer holds.
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import UUID

revision = "018_alert_status_auto_closed"
down_revision = "017_target_origin"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("alert_statuses", sa.Column(
        "auto_closed_by", UUID(as_uuid=True),
        sa.ForeignKey("scopes.id", ondelete="SET NULL"), nullable=True))


def downgrade() -> None:
    op.drop_column("alert_statuses", "auto_closed_by")
