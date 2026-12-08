"""Pilot's own right joins the suite roles and overrides

Revision ID: 023_pilot_right_in_roles
Revises: 022_suite_roles
Create Date: 2026-12-06

`users.role` (viewer < user < admin) is now computed from the suite roles
and the user's overrides, like the right on each module; `pending` stays an
account state. Every approved account's role was set by hand: it becomes the
"pilot" override, so nobody's right changes with the upgrade.

A Pilot reader now reads Pilot only: the modules it read through its global
role become "viewer" overrides of its own, so it keeps them.

Overrides 022 copied from a value off its module's ladder are settled first,
for the user screen cannot show them: a read-only name (reader, triager, a
viewer where the ladder had none) read the module, and becomes "viewer"; any
other value goes. The user screen never offered one: only an API call could
have set it, and such a value may have granted a right (a module uses the
raw value when nothing changed upstream) — check for any before upgrading.
The ladders are written out here, as they stand at this revision.
"""
from alembic import op

revision = "023_pilot_right_in_roles"
down_revision = "022_suite_roles"
branch_labels = None
depends_on = None

# The modules a global viewer could read: all of them, each with a "viewer" rung.
_READER_MODULES = ("risk", "vendor", "compliance", "audit", "asset", "access", "surface", "appsec", "watch")

_READER_IN = "(" + ", ".join(f"'{m}'" for m in _READER_MODULES) + ")"

# (right, role) pairs an override may hold, "" being no access on a module.
_LADDERS = """
            ('risk', 'viewer'),
            ('risk', 'editor'),
            ('risk', 'admin'),
            ('risk', ''),
            ('vendor', 'viewer'),
            ('vendor', 'manager'),
            ('vendor', 'control'),
            ('vendor', 'admin'),
            ('vendor', ''),
            ('compliance', 'viewer'),
            ('compliance', 'editor'),
            ('compliance', 'admin'),
            ('compliance', ''),
            ('audit', 'viewer'),
            ('audit', 'editor'),
            ('audit', 'admin'),
            ('audit', ''),
            ('asset', 'viewer'),
            ('asset', 'contributor'),
            ('asset', 'admin'),
            ('asset', ''),
            ('access', 'viewer'),
            ('access', 'manager'),
            ('access', 'control'),
            ('access', 'admin'),
            ('access', ''),
            ('surface', 'viewer'),
            ('surface', 'triager'),
            ('surface', 'admin'),
            ('surface', ''),
            ('appsec', 'viewer'),
            ('appsec', 'triager'),
            ('appsec', 'admin'),
            ('appsec', ''),
            ('watch', 'viewer'),
            ('watch', 'editor'),
            ('watch', 'admin'),
            ('watch', ''),
            ('pilot', 'viewer'),
            ('pilot', 'user'),
            ('pilot', 'admin')
        """


def upgrade() -> None:
    op.execute(
        """
        UPDATE users SET permission_overrides = COALESCE((
            SELECT jsonb_object_agg(o.key, CASE WHEN l.role IS NULL THEN to_jsonb('viewer'::text) ELSE o.value END)
            FROM jsonb_each(permission_overrides) AS o
            LEFT JOIN (VALUES""" + _LADDERS + """) AS l(module, role)
              ON o.key = l.module AND o.value = to_jsonb(l.role)
            WHERE l.role IS NOT NULL
               OR (o.key IN """ + _READER_IN + """ AND o.value #>> '{}' IN ('viewer', 'reader', 'triager'))
        ), '{}'::jsonb)
        """
    )
    op.execute(
        "UPDATE users SET permission_overrides = permission_overrides || jsonb_build_object('pilot', role) "
        "WHERE role IN ('viewer', 'user', 'admin') AND NOT permission_overrides ? 'pilot'"
    )
    # A Pilot reader no longer reads every module by its global role (the
    # modules are handed "user", src/suite_roles.module_global_role): each
    # module it read without a right of its own becomes a "viewer" override,
    # in the effective right too.
    for module in _READER_MODULES:
        op.execute(
            "UPDATE users SET "
            f"permission_overrides = permission_overrides || jsonb_build_object('{module}', 'viewer'), "
            f"permissions = permissions || jsonb_build_object('{module}', 'viewer') "
            f"WHERE role = 'viewer' AND NOT permission_overrides ? '{module}' AND NOT permissions ? '{module}'"
        )
    op.execute(
        "UPDATE users SET modules = COALESCE((SELECT jsonb_agg(k ORDER BY k) FROM jsonb_each_text(permissions) AS e(k, v) WHERE v <> ''), '[]'::jsonb) "
        "WHERE role = 'viewer'"
    )


def downgrade() -> None:
    # `users.role` still holds the effective right: dropping the key loses
    # nothing the previous revision read. Roles keep a "pilot" right it
    # ignores; readers keep their "viewer" overrides, which grant what their
    # global role grants there.
    op.execute("UPDATE users SET permission_overrides = permission_overrides - 'pilot'")
