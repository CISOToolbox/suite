"""Migrations 022 to 024 (suite roles, Pilot's right, recomputed rights) on a
real PostgreSQL: their SQL uses jsonb operators SQLite does not have, so the
rest of the suite never runs it.

Skipped unless PILOT_PG_TEST_URL names an empty, throwaway database
(postgresql+asyncpg://…): the test migrates it from scratch and writes to it.
"""
from __future__ import annotations

import asyncio
import json
import os
import uuid
from pathlib import Path

import pytest

PG_URL = os.getenv("PILOT_PG_TEST_URL", "")
pytestmark = pytest.mark.skipif(not PG_URL, reason="PILOT_PG_TEST_URL not set")

PILOT = Path(__file__).resolve().parents[2]

# Rights set by hand before the suite roles, and what each account must hold
# afterwards: (role, permissions) -> (role, overrides, permissions).
ACCOUNTS = {
    "ada@medsecure.example": (("admin", {}),
                              ("admin", {"pilot": "admin"}, {})),
    # A right off a ladder (any value, set through the API) is dropped from
    # the overrides AND from the effective right; a read-only name off the
    # ladder becomes viewer.
    "bob@medsecure.example": (("user", {"access": "editor", "risk": "triager", "vendor": "manager"}),
                              ("user", {"pilot": "user", "risk": "viewer", "vendor": "manager"},
                               {"risk": "viewer", "vendor": "manager"})),
    # A reader keeps every module it read by its global role, not the ones it
    # had a right of its own on, "no access" included.
    "cid@medsecure.example": (("viewer", {"risk": "editor", "audit": ""}),
                              ("viewer",
                               {"pilot": "viewer", "risk": "editor", "vendor": "viewer", "compliance": "viewer",
                                "asset": "viewer", "access": "viewer", "surface": "viewer", "appsec": "viewer",
                                "watch": "viewer"},
                               {"risk": "editor", "vendor": "viewer", "compliance": "viewer", "asset": "viewer",
                                "access": "viewer", "surface": "viewer", "appsec": "viewer", "watch": "viewer"})),
    # NULL acted as the column's default, a writer.
    "dee@medsecure.example": ((None, {"watch": "editor"}),
                              ("user", {"pilot": "user", "watch": "editor"}, {"watch": "editor"})),
    "eve@medsecure.example": (("pending", {"risk": "viewer"}),
                              ("pending", {"risk": "viewer"}, {"risk": "viewer"})),
    # Accounts given a suite role between 023 and 024 (below): its Pilot
    # admin wins, an override to no access holds, a NULL role defers to it.
    "fay@medsecure.example": (("user", {}),
                              ("admin", {"risk": ""}, {})),
    "gus@medsecure.example": ((None, {}),
                              ("admin", {}, {"risk": "editor"})),
}
ROLE = {"pilot": "admin", "risk": "editor"}


def _alembic(action: str, target: str) -> None:
    from alembic import command
    from alembic.config import Config
    # No ini file: alembic/env.py would apply its logging configuration to
    # the whole test session. The URL comes from DATABASE_URL.
    cfg = Config()
    cfg.set_main_option("script_location", str(PILOT / "alembic"))
    getattr(command, action)(cfg, target)


async def _schema(at_021: bool) -> None:
    """The current schema, built as a deployment builds a fresh database
    (create_all, then alembic stamped); with ``at_021``, minus what 022 adds:
    the schema as revision 021 left it, for the tables 022 to 024 touch."""
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import create_async_engine
    from src.models import Base
    engine = create_async_engine(PG_URL)
    try:
        async with engine.begin() as conn:
            await conn.execute(text("DROP SCHEMA public CASCADE"))
            await conn.execute(text("CREATE SCHEMA public"))
            await conn.run_sync(Base.metadata.create_all)
            # tests/conftest.py swaps JSONB for JSON for SQLite, in the shared
            # metadata: put back the type a deployment has.
            for table, column in (await conn.execute(text(
                    "SELECT table_name, column_name FROM information_schema.columns "
                    "WHERE table_schema = 'public' AND data_type = 'json'"))).all():
                await conn.execute(text(f'ALTER TABLE "{table}" ALTER COLUMN "{column}" TYPE jsonb USING "{column}"::jsonb'))
            if at_021:
                await conn.execute(text("DROP TABLE user_suite_roles, suite_roles"))
                await conn.execute(text("ALTER TABLE users DROP COLUMN permission_overrides"))
    finally:
        await engine.dispose()


async def _sql(statements: list[tuple[str, dict]], fetch: str | None = None):
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import create_async_engine
    engine = create_async_engine(PG_URL)
    try:
        async with engine.begin() as conn:
            for sql, params in statements:
                await conn.execute(text(sql), params)
            if fetch:
                return (await conn.execute(text(fetch))).all()
    finally:
        await engine.dispose()


def test_rights_survive_the_upgrade(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", PG_URL)
    asyncio.run(_schema(at_021=True))
    _alembic("stamp", "021_org_functions")
    asyncio.run(_sql([
        ("INSERT INTO users (id, email, provider, provider_id, role, modules, permissions) "
         "VALUES (:id, :email, 'local', :email, :role, CAST(:modules AS jsonb), CAST(:perms AS jsonb))",
         {"id": uuid.uuid4(), "email": email, "role": role,
          "modules": json.dumps(sorted(m for m, r in perms.items() if r)), "perms": json.dumps(perms)})
        for email, ((role, perms), _) in ACCOUNTS.items()
    ]))
    _alembic("upgrade", "023_pilot_right_in_roles")
    rid = uuid.uuid4()
    asyncio.run(_sql([
        ("INSERT INTO suite_roles (id, name, permissions) VALUES (:id, 'Leads', CAST(:p AS jsonb))",
         {"id": rid, "p": json.dumps(ROLE)}),
        ("UPDATE users SET permission_overrides = '{\"risk\": \"\"}'::jsonb WHERE email = 'fay@medsecure.example'", {}),
        ("INSERT INTO user_suite_roles (user_id, role_id) SELECT id, :rid FROM users "
         "WHERE email IN ('fay@medsecure.example', 'gus@medsecure.example')", {"rid": rid}),
    ]))
    _alembic("upgrade", "head")
    rows = asyncio.run(_sql([], fetch="SELECT email, role, permission_overrides, permissions, modules FROM users"))
    got = {email: (role, _j(over), _j(perms), _j(mods)) for email, role, over, perms, mods in rows}
    for email, (_, (role, overrides, permissions)) in ACCOUNTS.items():
        assert got[email][:3] == (role, overrides, permissions), email
        assert got[email][3] == sorted(permissions), email


def _j(value):
    return json.loads(value) if isinstance(value, str) else value


def test_two_cells_of_one_role_edited_at_once_are_both_kept():
    """Two administrators each set a cell of the same role at the same time:
    lock_rights serialises them, and the second merges into what the first
    committed instead of the map both read."""
    from types import SimpleNamespace
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
    from src.models import SuiteRole
    from src.routes.suite_roles import update_suite_role

    async def run() -> list[dict]:
        await _schema(at_021=False)
        engine = create_async_engine(PG_URL)
        sessions = async_sessionmaker(engine, expire_on_commit=False)
        lost = []
        try:
            for _ in range(10):
                async with sessions() as db:
                    role = SuiteRole(name=f"R-{uuid.uuid4()}", permissions={})
                    db.add(role)
                    await db.commit()

                async def set_cell(module: str) -> None:
                    async with sessions() as db:
                        await update_suite_role(role.id, {"permissions_set": {module: "viewer"}},
                                                SimpleNamespace(state=SimpleNamespace()), None, db)

                await asyncio.gather(set_cell("risk"), set_cell("audit"))
                async with sessions() as db:
                    stored = (await db.get(SuiteRole, role.id)).permissions
                if stored != {"risk": "viewer", "audit": "viewer"}:
                    lost.append(stored)
        finally:
            await engine.dispose()
        return lost

    assert asyncio.run(run()) == []
