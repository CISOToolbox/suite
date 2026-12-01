"""FEAT-76 — changing the directory source (local ↔ Pilot) carries the owner
references over: by the person's email, by the function's name."""
from __future__ import annotations

import os
import sys

import pytest_asyncio

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from sqlalchemy import JSON, select  # noqa: E402
from sqlalchemy.dialects.postgresql import JSONB as _JSONB  # noqa: E402
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402

from src.directory_common import rebase_refs  # noqa: E402
from src.directory_refs_common import Directory  # noqa: E402
from src.models import Base, Project  # noqa: E402

for _t in Base.metadata.tables.values():
    for _c in _t.columns:
        if _c.server_default is not None:
            _sd = str(getattr(_c.server_default, "arg", "")).lower()
            if any(k in _sd for k in ("gen_random_uuid", "now(", "::jsonb")):
                _c.server_default = None
        if isinstance(_c.type, _JSONB):
            _c.type = JSON()

LOCAL = Directory([{"id": "a1b2c3", "email": "alice@medsecure.example", "prenom": "Alice", "nom": "Martin"},
                   {"id": "d4e5f6", "email": "only.local@medsecure.example", "prenom": "Only", "nom": "Local"}],
                  [{"id": "fl1", "nom": "CISO", "members": ["a1b2c3"]}, {"id": "fl2", "nom": "Local board", "members": []}])
PILOT = Directory([{"id": "uuid-alice", "email": "Alice@medsecure.example", "prenom": "Alice", "nom": "Martin"}],
                  [{"id": "fp1", "nom": "ciso", "members": ["uuid-alice"]}])


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    async with engine.begin() as c:
        await c.run_sync(Base.metadata.create_all)
    async with async_sessionmaker(engine, expire_on_commit=False)() as s:
        for name, owner in (("a", "pp:a1b2c3"), ("b", "fn:fl1"), ("c", "pp:d4e5f6"), ("d", "fn:fl2"),
                            ("e", "pp:gone"), ("f", "Free text")):
            s.add(Project(name=name, responsible=owner))
        await s.commit()
        yield s
    await engine.dispose()


async def test_the_references_follow_to_the_new_directory(db):
    n = await rebase_refs(db, LOCAL, PILOT, [(Project, "responsible")])
    await db.commit()
    got = {p.name: p.responsible for p in (await db.execute(select(Project))).scalars()}
    assert got == {
        "a": "pp:uuid-alice",                      # same person, by email (any case)
        "b": "fn:fp1",                             # same function, by name (any case)
        "c": "only.local@medsecure.example",       # unknown in Pilot: kept readable
        "d": "Local board",
        "e": "pp:gone",                            # unreadable before: left as is
        "f": "Free text",                          # not a reference: untouched
    }
    assert n == 4


async def test_carrying_over_twice_changes_nothing_more(db):
    await rebase_refs(db, LOCAL, PILOT, [(Project, "responsible")])
    await db.commit()
    assert await rebase_refs(db, PILOT, PILOT, [(Project, "responsible")]) == 0
