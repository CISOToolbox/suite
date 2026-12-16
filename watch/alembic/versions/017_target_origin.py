"""Where a technology of a watch comes from.

Revision ID: 017_target_origin
Revises: 016_scope_vuln_context
Create Date: 2026-12-16

`watch_targets.origin`:
- "manual": added or edited by hand. The extraction of a contextual watch
  neither changes nor removes it;
- "extracted": derived from the context of a contextual watch, replaced by
  the next extraction;
- "excluded": removed by hand from a contextual watch. The row stays,
  disabled, so that the extraction does not bring it back; restoring it
  deletes the row.

Existing technologies of a contextual watch were derived from its context;
every other one was added by hand.
"""
import sqlalchemy as sa
from alembic import op

revision = "017_target_origin"
down_revision = "016_scope_vuln_context"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("watch_targets", sa.Column("origin", sa.String(10), nullable=False,
                                             server_default=sa.text("'manual'")))
    op.execute(
        "UPDATE watch_targets SET origin = 'extracted' "
        "WHERE scope_id IN (SELECT id FROM scopes WHERE kind = 'contextual')"
    )


def downgrade() -> None:
    op.execute("DELETE FROM watch_targets WHERE origin = 'excluded'")
    op.drop_column("watch_targets", "origin")
