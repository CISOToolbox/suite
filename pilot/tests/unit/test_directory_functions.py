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


# BUG-167 — the modules receive the functions a person holds, all of them.

@pytest.fixture
def pushed(monkeypatch):
    sent: list[dict] = []

    async def push(db, payload, exclude_module=None):
        sent.extend(payload if isinstance(payload, list) else [payload])
    monkeypatch.setattr(d, "_push_personnel_to_modules", push)
    return sent


async def test_the_modules_receive_every_function_held_in_name_order(db, pushed):
    people, fns = await _ids(db)
    pid = people["a.durand@medsecure.example"]
    await d.update_personnel(pid, {"functions": [str(fns["DPO"]), str(fns["CISO"])]}, user=None, db=db)
    assert pushed[-1]["personnel"]["fonction"] == "CISO, DPO"
    listed = {p["email"]: p["fonction"] for p in await d._module_dicts(db, list((await db.execute(select(Personnel))).scalars()))}
    assert listed["a.durand@medsecure.example"] == "CISO, DPO"


async def test_without_functions_the_text_entered_before_stays(db, pushed):
    people, _ = await _ids(db)
    p = await db.get(Personnel, people["a.durand@medsecure.example"])
    p.fonction = "Head of IT"
    await db.commit()
    assert (await d._module_dict(db, p))["fonction"] == "Head of IT"
    # The admin view keeps the free text as it is (the functions are listed apart).
    assert d._to_dict(p)["fonction"] == "Head of IT"


async def test_a_function_change_reaches_its_holders_past_and_present(db, pushed):
    from src.routes import functions as fr
    people, fns = await _ids(db)
    alice, fed = people["a.durand@medsecure.example"], people["hr@medsecure.example"]
    await fr.update_function(fns["CISO"], {"members": [str(alice)]}, user=None, db=db)
    assert {p["personnel"]["email"]: p["personnel"]["fonction"] for p in pushed} == {"a.durand@medsecure.example": "CISO"}
    pushed.clear()
    await fr.update_function(fns["CISO"], {"nom": "RSSI", "members": [str(fed)]}, user=None, db=db)
    got = {p["personnel"]["email"]: p["personnel"]["fonction"] for p in pushed}
    assert got == {"a.durand@medsecure.example": "", "hr@medsecure.example": "RSSI"}
    pushed.clear()
    await fr.delete_function(fns["CISO"], user=None, db=db)
    assert {p["personnel"]["email"]: p["personnel"]["fonction"] for p in pushed} == {"hr@medsecure.example": ""}


async def test_the_text_entered_before_does_not_come_back_once_functions_are_held(db, pushed):
    from src.routes import functions as fr
    people, fns = await _ids(db)
    pid = people["a.durand@medsecure.example"]
    p = await db.get(Personnel, pid)
    p.fonction = "RSSI"
    await db.commit()
    await d.update_personnel(pid, {"functions": [str(fns["CISO"])]}, user=None, db=db)
    await d.update_personnel(pid, {"functions": []}, user=None, db=db)
    assert pushed[-1]["personnel"]["fonction"] == ""
    # Same through the function's window, and a deleted function.
    p.fonction = "RSSI"
    await db.commit()
    await fr.update_function(fns["DPO"], {"members": [str(pid)]}, user=None, db=db)
    p.fonction = "RSSI"                                 # the delete clears it on its own
    await db.commit()
    await fr.delete_function(fns["DPO"], user=None, db=db)
    assert pushed[-1]["personnel"]["fonction"] == ""


async def test_no_function_given_or_held_keeps_the_text_entered_before(db, pushed):
    people, _ = await _ids(db)
    pid = people["a.durand@medsecure.example"]
    p = await db.get(Personnel, pid)
    p.fonction = "Head of IT"
    await db.commit()
    await d.update_personnel(pid, {"functions": []}, user=None, db=db)
    assert pushed[-1]["personnel"]["fonction"] == "Head of IT"


async def test_a_new_function_reaches_its_holders(db, pushed):
    from src.routes import functions as fr
    people, _ = await _ids(db)
    await fr.create_function({"nom": "Head of IT", "members": [str(people["a.durand@medsecure.example"])]}, user=None, db=db)
    assert pushed[-1]["personnel"]["fonction"] == "Head of IT"


def test_the_joined_names_keep_whole_names_within_the_column():
    names = ["B" * 200, "A" * 100]
    assert d._joined(names) == "A" * 100
    assert d._joined(["DPO", "ciso"]) == "ciso, DPO"
    assert d._joined(["Z" * 300]) == "Z" * 255
