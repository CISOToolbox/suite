"""FEAT-76 — a person's window sets the functions they hold. The functions
are the organisation's, not HR's: a person fed by Access keeps their identity
read-only but their functions are set in Pilot."""
from __future__ import annotations

import os
import sys

import pytest
import pytest_asyncio
from fastapi import HTTPException

os.environ.setdefault("SERVICE_TOKEN", "svc-token-for-tests-0123456789abcdef")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from sqlalchemy import JSON, select  # noqa: E402
from sqlalchemy.dialects.postgresql import JSONB as _JSONB  # noqa: E402
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402

from src.models import Base, OrgFunction, OrgFunctionMember, Personnel  # noqa: E402
from src.routes import directory as d  # noqa: E402

for _t in Base.metadata.tables.values():
    for _c in _t.columns:
        if _c.server_default is not None:
            _sd = str(getattr(_c.server_default, "arg", "")).lower()
            if any(k in _sd for k in ("gen_random_uuid", "now(", "::jsonb")):
                _c.server_default = None
        if isinstance(_c.type, _JSONB):
            _c.type = JSON()


@pytest_asyncio.fixture
async def db(monkeypatch):
    async def push(db, payload, exclude_module=None):
        return None
    monkeypatch.setattr(d, "_push_personnel_to_modules", push)
    engine = create_async_engine("sqlite+aiosqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    async with engine.begin() as c:
        await c.run_sync(Base.metadata.create_all)
    async with async_sessionmaker(engine, expire_on_commit=False)() as s:
        s.add(Personnel(email="a.durand@medsecure.example", nom="Durand", prenom="Alice", statut="actif", comptes=[]))
        s.add(Personnel(email="hr@medsecure.example", nom="Hr", prenom="Fed", statut="actif", comptes=[], sync_source="access"))
        s.add(OrgFunction(nom="CISO", description=""))
        s.add(OrgFunction(nom="DPO", description=""))
        await s.commit()
        yield s
    await engine.dispose()


async def _ids(db):
    people = {p.email: p.id for p in (await db.execute(select(Personnel))).scalars()}
    fns = {f.nom: f.id for f in (await db.execute(select(OrgFunction))).scalars()}
    return people, fns


async def _held(db, person_id):
    rows = (await db.execute(select(OrgFunctionMember).where(OrgFunctionMember.personnel_id == person_id))).scalars().all()
    return {r.function_id for r in rows}


async def test_the_window_sets_the_functions_held(db):
    people, fns = await _ids(db)
    pid = people["a.durand@medsecure.example"]
    await d.update_personnel(pid, {"functions": [str(fns["CISO"]), str(fns["DPO"])]}, user=None, db=db)
    assert await _held(db, pid) == {fns["CISO"], fns["DPO"]}
    await d.update_personnel(pid, {"functions": [str(fns["DPO"])]}, user=None, db=db)
    assert await _held(db, pid) == {fns["DPO"]}


async def test_a_person_fed_by_access_gets_functions_but_keeps_their_identity(db):
    people, fns = await _ids(db)
    pid = people["hr@medsecure.example"]
    await d.update_personnel(pid, {"functions": [str(fns["CISO"])], "comptes": []}, user=None, db=db)
    assert await _held(db, pid) == {fns["CISO"]}
    with pytest.raises(HTTPException) as e:
        await d.update_personnel(pid, {"functions": [], "nom": "Other"}, user=None, db=db)
    assert e.value.status_code == 403


async def test_a_new_person_comes_with_their_functions(db):
    _, fns = await _ids(db)
    out = await d.create_personnel({"email": "new@medsecure.example", "nom": "New", "prenom": "N",
                                    "functions": [str(fns["CISO"])]}, user=None, db=db)
    people, _ = await _ids(db)
    assert out["email"] == "new@medsecure.example"
    assert await _held(db, people["new@medsecure.example"]) == {fns["CISO"]}


async def test_an_unknown_function_is_refused(db):
    people, _ = await _ids(db)
    for bad in (["nope"], ["00000000-0000-0000-0000-000000000000"], "CISO"):
        with pytest.raises(HTTPException) as e:
            await d.update_personnel(people["a.durand@medsecure.example"], {"functions": bad}, user=None, db=db)
        assert e.value.status_code == 400
