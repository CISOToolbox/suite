"""Kinds of watch, contextual vulnerability watch.

Revision ID: 016_scope_vuln_context
Revises: 015_scope_owner_set_null
Create Date: 2026-12-15

A scope now has one kind, fixed at creation (`scopes.kind`):
- "vuln": technologies listed by hand, vulnerability digest;
- "threat": threat brief written from `threat_prompt`;
- "contextual": a Markdown description of the environment (`vuln_context`)
  from which the AI derives the technologies to watch
  (`context_extracted_hash` = the context they were derived from; the
  extraction runs in the background: `context_extraction_started_at` while
  it runs, `context_extraction_error` if it failed), then
  judges each matched alert in it. Such an analysis belongs to one
  (alert, scope) pair, hence `alert_analyses.scope_id`, NULL for the
  generic analysis.

Existing scopes: one with a threat prompt and technologies did both watches;
it is split. It stays a "vuln" watch with its technologies, and a new
"threat" watch, named "<name> — threats", takes the prompt, the threat
cadence and a copy of the recipients. Its past threat digests stay in the
history of the original scope. One with a prompt and no technology becomes a
"threat" watch; every other one a "vuln" watch.

Downgrade drops the columns; the split watches stay separate.
"""
import uuid

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import UUID

revision = "016_scope_vuln_context"
down_revision = "015_scope_owner_set_null"
branch_labels = None
depends_on = None

# Copied as is to the threat watch split off a scope (every column of a scope
# at revision 015 but id, name, digest_enabled and the timestamps).
_COPIED = ("owner_id", "description", "digest_hour", "digest_minute", "digest_timezone",
           "digest_severity_min", "digest_include_kev", "digest_cvss_min", "digest_epss_min",
           "threat_digest_enabled", "threat_digest_frequency", "threat_digest_weekday",
                   "threat_digest_hour", "threat_digest_minute", "threat_digest_timezone",
                   "threat_prompt", "threat_search_window_days")


def upgrade() -> None:
    op.add_column("scopes", sa.Column("kind", sa.String(20), nullable=False,
                                      server_default=sa.text("'vuln'")))
    op.add_column("scopes", sa.Column("vuln_context", sa.Text(), nullable=False,
                                      server_default=sa.text("''")))
    op.add_column("scopes", sa.Column("context_extracted_hash", sa.String(64), nullable=False,
                                      server_default=sa.text("''")))
    op.add_column("scopes", sa.Column("context_extraction_started_at", sa.DateTime(timezone=True),
                                      nullable=True))
    op.add_column("scopes", sa.Column("context_extraction_error", sa.Text(), nullable=False,
                                      server_default=sa.text("''")))
    op.add_column("alert_analyses", sa.Column(
        "scope_id", UUID(as_uuid=True),
        sa.ForeignKey("scopes.id", ondelete="CASCADE"), nullable=True))
    op.create_index("ix_alert_analyses_scope_id", "alert_analyses", ["scope_id"])

    bind = op.get_bind()
    with_prompt = bind.execute(sa.text(
        "SELECT s.id, EXISTS (SELECT 1 FROM watch_targets t WHERE t.scope_id = s.id) "
        "FROM scopes s WHERE btrim(s.threat_prompt) <> ''")).all()
    for scope_id, has_targets in with_prompt:
        if not has_targets:
            bind.execute(sa.text("UPDATE scopes SET kind = 'threat' WHERE id = :id"), {"id": scope_id})
            continue
        copy_id = uuid.uuid4()
        cols = ", ".join(_COPIED)
        bind.execute(sa.text(
            f"INSERT INTO scopes (id, name, kind, digest_enabled, {cols}, created_at, updated_at) "
            f"SELECT :copy, left(name, 189) || ' — threats', 'threat', false, {cols}, now(), now() "
            f"FROM scopes WHERE id = :id"), {"copy": copy_id, "id": scope_id})
        bind.execute(sa.text(
            "INSERT INTO scope_recipients (scope_id, email, name, added_at, added_by_email) "
            "SELECT :copy, email, name, added_at, added_by_email FROM scope_recipients "
            "WHERE scope_id = :id"), {"copy": copy_id, "id": scope_id})
        bind.execute(sa.text("UPDATE scopes SET threat_prompt = '' WHERE id = :id"), {"id": scope_id})


def downgrade() -> None:
    op.drop_index("ix_alert_analyses_scope_id", table_name="alert_analyses")
    op.drop_column("alert_analyses", "scope_id")
    op.drop_column("scopes", "context_extraction_error")
    op.drop_column("scopes", "context_extraction_started_at")
    op.drop_column("scopes", "context_extracted_hash")
    op.drop_column("scopes", "vuln_context")
    op.drop_column("scopes", "kind")
