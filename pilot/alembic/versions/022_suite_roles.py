"""suite roles: rights per module defined once, held by users, with overrides

Revision ID: 022_suite_roles
Revises: 021_org_functions
Create Date: 2026-12-06

A suite role gives a right on each module; a user holds any number of them
and gets the highest per module. `users.permission_overrides` holds the
user's own right on a module, replacing the roles' ("" = no access).
`users.permissions` stays the effective right the modules read.

Every right set so far was set by hand on the user: it becomes an override,
so nobody's rights change with the upgrade.
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB, UUID

revision = "022_suite_roles"
down_revision = "021_org_functions"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "suite_roles",
        sa.Column("id", UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("name", sa.String(255), nullable=False, unique=True),
        sa.Column("description", sa.Text, nullable=False, server_default=sa.text("''")),
        sa.Column("permissions", JSONB, nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("NOW()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("NOW()")),
    )
    op.create_table(
        "user_suite_roles",
        sa.Column("user_id", UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("role_id", UUID(as_uuid=True), sa.ForeignKey("suite_roles.id", ondelete="CASCADE"), primary_key=True),
    )
    op.add_column("users", sa.Column("permission_overrides", JSONB, nullable=False,
                                     server_default=sa.text("'{}'::jsonb")))
    # Only the non-empty entries: an empty one never gave access, and as an
    # override it would mean "no access" against a future role.
    op.execute(
        "UPDATE users SET permission_overrides = COALESCE("
        "(SELECT jsonb_object_agg(key, value) FROM jsonb_each(permissions) "
        " WHERE jsonb_typeof(value) = 'string' AND value <> '\"\"'::jsonb), '{}'::jsonb)"
    )


def downgrade() -> None:
    op.drop_column("users", "permission_overrides")
    op.drop_table("user_suite_roles")
    op.drop_table("suite_roles")
