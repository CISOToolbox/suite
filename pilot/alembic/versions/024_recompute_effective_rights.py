"""recompute every account's effective rights from its roles and overrides

Revision ID: 024_recompute_effective_rights
Revises: 023_pilot_right_in_roles
Create Date: 2026-12-08

`users.permissions`, `users.modules` and `users.role` are the effective
rights the token and the internal status hand the modules; they are written
whenever an account or a role changes. 023 settled the overrides but left
these as they were, so a right set off a ladder before the suite roles (an
API call could set any value) stayed in force, unseen in the user screen,
until the account next changed. Every account is recomputed here, with the
rule of src/suite_roles.py and the ladders as they stand at this revision.

An account whose role is NULL acted as a writer ("user" is the column's
default): unless its roles or overrides already set its Pilot right, it gets
that as its override first.
"""
import json

import sqlalchemy as sa
from alembic import op

revision = "024_recompute_effective_rights"
down_revision = "023_pilot_right_in_roles"
branch_labels = None
depends_on = None

_LADDERS = {
    "risk": ("viewer", "editor", "admin"),
    "vendor": ("viewer", "manager", "control", "admin"),
    "compliance": ("viewer", "editor", "admin"),
    "audit": ("viewer", "editor", "admin"),
    "asset": ("viewer", "contributor", "admin"),
    "access": ("viewer", "manager", "control", "admin"),
    "surface": ("viewer", "triager", "admin"),
    "appsec": ("viewer", "triager", "admin"),
    "watch": ("viewer", "editor", "admin"),
    "pilot": ("viewer", "user", "admin"),
}


def _json(value):
    # A raw jsonb column comes back as text through asyncpg.
    return json.loads(value) if isinstance(value, str) else (value or {})


def _effective(role_rights, overrides):
    perms = {}
    for rights in role_rights:
        for key, role in (rights or {}).items():
            ladder = _LADDERS.get(key, ())
            if role in ladder and (key not in perms or ladder.index(role) > ladder.index(perms[key])):
                perms[key] = role
    for key, role in (overrides or {}).items():
        if key not in _LADDERS:
            continue
        if role == "":
            perms.pop(key, None)
        elif role in _LADDERS[key]:
            perms[key] = role
    return perms


def upgrade() -> None:
    bind = op.get_bind()
    roles = {rid: _json(perms) for rid, perms in bind.execute(sa.text("SELECT id, permissions FROM suite_roles"))}
    held = {}
    for user_id, role_id in bind.execute(sa.text("SELECT user_id, role_id FROM user_suite_roles")):
        held.setdefault(user_id, []).append(roles.get(role_id) or {})
    users = bind.execute(sa.text("SELECT id, role, permission_overrides FROM users")).all()
    for user_id, role, overrides in users:
        overrides = _json(overrides)
        if role is None and "pilot" not in overrides and not any("pilot" in r for r in held.get(user_id, [])):
            overrides = {**overrides, "pilot": "user"}
            bind.execute(sa.text("UPDATE users SET permission_overrides = CAST(:o AS jsonb) WHERE id = :id"),
                         {"o": json.dumps(overrides), "id": user_id})
        perms = _effective(held.get(user_id, []), overrides)
        pilot = perms.pop("pilot", "") or "viewer"
        bind.execute(
            sa.text("UPDATE users SET permissions = CAST(:p AS jsonb), modules = CAST(:m AS jsonb), "
                    "role = :r WHERE id = :id"),
            {"p": json.dumps(perms), "m": json.dumps(sorted(perms)),
             "r": role if role == "pending" else pilot, "id": user_id},
        )


def downgrade() -> None:
    # A recomputation: nothing to undo.
    pass
