"""Suite roles and the effective right of a user on each module (FEAT-80).

A suite role gives a right on each module, and on Pilot itself; a user holds
any number of them.
Per module, the user gets the highest right their roles give, on that
module's ladder; an override of their own then replaces it, up or down, ""
meaning no access. The result is written to ``User.permissions``, the field
the token and the internal status hand the modules: they need not know where
a right comes from, and a change reaches them at their next request.

Pilot's own right is the account's ``User.role`` (viewer < user < admin),
which the token and the modules have always read: it is materialised there,
an approved account with no Pilot right being a viewer. ``pending`` is not a
right but an account awaiting approval: it stays until an admin approves it,
whatever its roles give.

``effective_permissions`` is the only place the rule is written.
"""

from __future__ import annotations

import uuid
from typing import Iterable

from fastapi import HTTPException
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from src.models import SuiteRole, User, UserSuiteRole

# Each module's ladder, lowest first — the same table as every module's
# auth_common.MODULE_ROLES and the user screen's _MODULE_ROLES
# (tests/test_suite_contracts.py keeps the three equal).
MODULE_ROLES: dict[str, tuple[str, ...]] = {
    "risk": ("viewer", "editor", "admin"),
    "vendor": ("viewer", "manager", "control", "admin"),
    "compliance": ("viewer", "editor", "admin"),
    "audit": ("viewer", "editor", "admin"),
    "asset": ("viewer", "contributor", "admin"),
    "access": ("viewer", "manager", "control", "admin"),
    "surface": ("viewer", "triager", "admin"),
    "appsec": ("viewer", "triager", "admin"),
    "watch": ("viewer", "editor", "admin"),
}

# Pilot's own ladder: what ``User.role`` holds for an approved account.
PILOT_LADDER: tuple[str, ...] = ("viewer", "user", "admin")
PILOT_DEFAULT = "viewer"

# What the modules make of a global role "viewer": read access to every module
# (auth_common._get_module_role), from before rights were set per module. A
# Pilot reader reads Pilot only — its module rights come from its roles and
# overrides, where "no access" must mean it — so the modules are handed
# "user" instead, a global role that grants nothing of its own.
def module_global_role(role: str | None) -> str:
    """The global role a module token and the internal status carry."""
    return "user" if role == "viewer" else (role or "")


# The modules a global "viewer" could read: those with a "viewer" rung.
READER_MODULES: tuple[str, ...] = tuple(m for m, ladder in MODULE_ROLES.items() if "viewer" in ladder)


def reader_overrides(permissions: dict | None, overrides: dict | None) -> dict[str, str]:
    """For an account that was a global viewer before ``module_global_role``:
    the "viewer" overrides that keep the modules it read without a right of
    its own, so nobody loses access when the fallback goes."""
    perms, over = permissions or {}, overrides or {}
    return {m: "viewer" for m in READER_MODULES if m not in perms and m not in over}


def settle_legacy_rights(permissions: dict | None) -> dict[str, str]:
    """Rights set by hand before the suite roles, as overrides: a value on
    its module's ladder is kept; a read-only name off it (reader, triager)
    read the module, and becomes "viewer"; any other value — never offered
    by the user screen, set only through the API, and possibly granting a
    right — is dropped, as migration 023 does."""
    out: dict[str, str] = {}
    for module, role in (permissions or {}).items():
        ladder = MODULE_ROLES.get(module, ())
        if not isinstance(role, str) or not role:
            continue
        if role in ladder:
            out[module] = role
        elif role in ("viewer", "reader", "triager") and "viewer" in ladder:
            out[module] = "viewer"
    return out


# Every right a role or an override sets: the modules, and Pilot.
RIGHTS: dict[str, tuple[str, ...]] = {**MODULE_ROLES, "pilot": PILOT_LADDER}


def check_rights(raw: object, *, allow_none: bool) -> dict[str, str]:
    """``raw`` as a {module: role} map, every role on its module's ladder.

    ``allow_none``: an override may say "" (no access); a role leaves the
    module out instead, and an empty value there is simply dropped.
    Raises ValueError with the reason.
    """
    if not isinstance(raw, dict):
        raise ValueError("expected an object {module: role}")
    out: dict[str, str] = {}
    for module, role in raw.items():
        if module not in RIGHTS:
            raise ValueError(f"unknown module: {module}")
        if role is None:
            role = ""
        if not isinstance(role, str):
            raise ValueError(f"{module}: the role must be a string")
        if role == "":
            if allow_none:
                out[module] = ""
            continue
        if role not in RIGHTS[module]:
            raise ValueError(f"{module}: unknown role {role!r} (one of {', '.join(RIGHTS[module])})")
        out[module] = role
    return out


def effective_permissions(role_rights: Iterable[dict], overrides: dict | None) -> tuple[dict[str, str], dict[str, str]]:
    """The effective right per module, and where each comes from.

    Returns ``(permissions, sources)``: ``permissions`` holds the modules the
    user has access to; ``sources`` says ``"role"`` or ``"override"`` for
    each module either touches (an override to no access is in ``sources``
    and not in ``permissions``). A value off its ladder is ignored, never
    trusted: stored data written before a ladder changed grants nothing.
    """
    perms: dict[str, str] = {}
    for rights in role_rights:
        for module, role in (rights or {}).items():
            ladder = RIGHTS.get(module, ())
            if role not in ladder:
                continue
            if module not in perms or ladder.index(role) > ladder.index(perms[module]):
                perms[module] = role
    sources = {m: "role" for m in perms}
    for module, role in (overrides or {}).items():
        if module not in RIGHTS:
            continue
        if role == "":
            perms.pop(module, None)
        elif role in RIGHTS[module]:
            perms[module] = role
        else:
            continue
        sources[module] = "override"
    return perms, sources


async def roles_by_user(db: AsyncSession, user_ids: Iterable[uuid.UUID] | None = None) -> dict[uuid.UUID, list[SuiteRole]]:
    """The suite roles each user holds (every user when ``user_ids`` is None)."""
    q = select(UserSuiteRole.user_id, SuiteRole).join(SuiteRole, SuiteRole.id == UserSuiteRole.role_id)
    if user_ids is not None:
        ids = list(user_ids)
        if not ids:
            return {}
        q = q.where(UserSuiteRole.user_id.in_(ids))
    out: dict[uuid.UUID, list[SuiteRole]] = {}
    for user_id, role in (await db.execute(q.order_by(SuiteRole.name))).all():
        out.setdefault(user_id, []).append(role)
    return out


def apply_effective(user: User, roles: list[SuiteRole]) -> None:
    """Write the user's effective right: per module, the module list that
    follows it, and Pilot's in ``role`` unless the account awaits approval."""
    perms, _ = effective_permissions([r.permissions for r in roles], user.permission_overrides)
    pilot = perms.pop("pilot", "") or PILOT_DEFAULT
    user.permissions = perms
    user.modules = sorted(perms)
    if user.role != "pending":
        user.role = pilot


async def recompute(db: AsyncSession, user_ids: Iterable[uuid.UUID]) -> None:
    """Recompute and store the effective right of these users (not committed)."""
    ids = list(set(user_ids))
    if not ids:
        return
    await db.flush()
    held = await roles_by_user(db, ids)
    # populate_existing: an account already in the session (the acting admin,
    # loaded to authenticate the request) is read again, under lock_rights.
    q = select(User).where(User.id.in_(ids)).execution_options(populate_existing=True)
    for user in (await db.execute(q)).scalars().all():
        apply_effective(user, held.get(user.id, []))


# pg_advisory_xact_lock key serialising every change of rights.
_RIGHTS_LOCK = 0x5375_6974_6541_646D  # "SuiteAdm"

# Written in Pilot's backup since the effective rights follow roles and
# overrides with Pilot's own right among them (src/routes/backups.py).
RIGHTS_FORMAT = 2


async def lock_rights(db: AsyncSession) -> None:
    """Serialise the changes of rights until the transaction ends.

    Each change reads roles and overrides, then writes the effective right
    it computed: two at once (a role edited while it is assigned, two edits
    of one account) would each miss the other, and nothing would reconcile
    them afterwards. Admin operations, rare: one at a time costs nothing.
    Taken before reading what the change depends on. (SQLite, used by the
    tests, serialises writes by itself.)"""
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        await db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": _RIGHTS_LOCK})


def visible_modules(user: User | None, module_ids: Iterable[str]) -> list[str]:
    """The modules whose data Pilot shows this account (its module list,
    dashboard cards, deadlines): every one to an admin, or with
    authentication disabled; otherwise those it holds a right on — none for
    an account without any, a Pilot reader by default."""
    ids = list(module_ids)
    if user is None or user.role == "admin":
        return ids
    held = set(user.modules or [])
    return [m for m in ids if m in held]


# The `module` of Pilot's own items in the caches (project actions,
# connector measures): Pilot content, readable by every account.
PILOT_SOURCE = "pilot"


def can_read_module(user: User | None, module: str) -> bool:
    """May this account see the data Pilot holds or relays for `module`?
    The modules check nothing when Pilot reads with its service token, so
    Pilot checks here: a right on the module, any; an admin, or with
    authentication disabled, every module; Pilot's own items, everyone."""
    if user is None or user.role == "admin" or module == PILOT_SOURCE:
        return True
    return module in (user.modules or [])


def can_write_module(user: User | None, module: str) -> bool:
    """May this account change, through Pilot, what `module` holds? Pilot
    writes with its service token, past the module's checks: it takes a
    right above the module's read-only rung. Pilot's own items follow the
    Pilot right alone (require_writer)."""
    if user is None or user.role == "admin" or module == PILOT_SOURCE:
        return True
    ladder = MODULE_ROLES.get(module, ())
    role = (user.permissions or {}).get(module, "")
    if role not in ladder:
        return False
    return ladder.index(role) > (0 if ladder[0] == "viewer" else -1)


def require_module_write(user: User | None, module: str) -> None:
    if not can_write_module(user, module):
        raise HTTPException(status_code=403, detail=f"No write right on module '{module}'")


def _active_admins():
    return (select(func.count()).select_from(User)
            .where(User.role == "admin", User.deletion_requested_at.is_(None)))


async def count_admins(db: AsyncSession) -> int:
    """Approved administrators able to sign in."""
    return int((await db.execute(_active_admins())).scalar() or 0)


async def keep_an_admin(db: AsyncSession, before: int) -> None:
    """Refuse a change that leaves the suite without an administrator, from
    wherever it comes (an override, a role edited, deleted or withdrawn, a
    suspension): nobody left could undo it through the UI. ``before`` is
    ``count_admins`` taken before the change; a suite that had none (auth
    disabled, a test) is not held to it. Rolls back and raises 409."""
    if before <= 0:
        return
    await db.flush()
    # Under lock_rights (reentrant): two administrators demoting each other
    # at once would otherwise each count the other as remaining.
    await lock_rights(db)
    if await count_admins(db) == 0:
        await db.rollback()
        raise HTTPException(status_code=409, detail="Refused: this would leave the suite without an administrator.")


async def holders(db: AsyncSession, role_id: uuid.UUID) -> list[uuid.UUID]:
    return list((await db.execute(select(UserSuiteRole.user_id).where(UserSuiteRole.role_id == role_id))).scalars().all())
