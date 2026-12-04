"""FEAT-74 lot 4 — Pilot's directory holds each person's accounts (a
perimeter, an account name, an optional role), checked like Compliance's,
read from the CSV import and broadcast with the person. A person fed by
Access keeps their identity read-only, but their accounts are entered here
and broadcast to Access too."""
from __future__ import annotations

import io
import os
import sys

import pytest
import pytest_asyncio
from fastapi import HTTPException, UploadFile

os.environ.setdefault("SERVICE_TOKEN", "svc-token-for-tests-0123456789abcdef")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from sqlalchemy import JSON, select  # noqa: E402
from sqlalchemy.dialects.postgresql import JSONB as _JSONB  # noqa: E402
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402
from starlette.datastructures import Headers  # noqa: E402

from src.models import Base, Personnel  # noqa: E402
from src.routes import directory as d  # noqa: E402

for _t in Base.metadata.tables.values():
    for _c in _t.columns:
        if _c.server_default is not None:
            _sd = str(getattr(_c.server_default, "arg", "")).lower()
            if any(k in _sd for k in ("gen_random_uuid", "now(", "::jsonb")):
                _c.server_default = None
        if isinstance(_c.type, _JSONB):
            _c.type = JSON()

GH = {"perimetre": "GitHub", "compte": "a-durand", "role": ""}


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    async with engine.begin() as c:
        await c.run_sync(Base.metadata.create_all)
    async with async_sessionmaker(engine, expire_on_commit=False)() as s:
        s.add(Personnel(email="a.durand@medsecure.example", nom="Durand", prenom="Alice", statut="actif", comptes=[]))
        s.add(Personnel(email="hr@medsecure.example", nom="Hr", prenom="Fed", statut="actif", comptes=[],
                        sync_source="access"))
        await s.commit()
        yield s
    await engine.dispose()


@pytest.fixture
def pushed(monkeypatch):
    sent: list = []

    async def push(db, payload, exclude_module=None):
        sent.append((payload, exclude_module))
    monkeypatch.setattr(d, "_push_personnel_to_modules", push)
    return sent


async def _person(db, email):
    db.expunge_all()
    return (await db.execute(select(Personnel).where(Personnel.email == email))).scalar_one()


def test_an_account_is_checked_like_compliance():
    assert d._accounts([{"perimetre": " GitHub ", "compte": "a-durand"}]) == [GH]
    for bad in ([{"perimetre": "GitHub"}], [{"perimetre": "Git, Hub", "compte": "x"}],
                [{"perimetre": "A - B", "compte": "x"}], [GH, {**GH, "compte": "A-DURAND"}], "GitHub", [GH] * 101):
        with pytest.raises(HTTPException) as e:
            d._accounts(bad)
        assert e.value.status_code == 422


async def test_accounts_are_entered_and_broadcast_with_the_person(db, pushed):
    p = await _person(db, "a.durand@medsecure.example")
    out = await d.update_personnel(p.id, {"comptes": [GH]}, user=None, db=db)
    assert out["comptes"] == [GH]
    assert (await _person(db, "a.durand@medsecure.example")).comptes == [GH]
    assert pushed[-1][0]["personnel"]["comptes"] == [GH]


async def test_an_account_belongs_to_one_person(db, pushed):
    p = await _person(db, "a.durand@medsecure.example")
    await d.update_personnel(p.id, {"comptes": [GH]}, user=None, db=db)
    with pytest.raises(HTTPException) as e:
        await d.create_personnel({"email": "b@medsecure.example", "nom": "B", "comptes": [{**GH, "compte": "A-Durand"}]},
                                 user=None, db=db)
    assert e.value.status_code == 409


async def test_a_person_fed_by_access_takes_accounts_here_and_access_hears_of_them(db, pushed):
    p = await _person(db, "hr@medsecure.example")
    with pytest.raises(HTTPException) as e:
        await d.update_personnel(p.id, {"nom": "Other", "comptes": [GH]}, user=None, db=db)
    assert e.value.status_code == 403
    out = await d.update_personnel(p.id, {"comptes": [GH]}, user=None, db=db)
    assert (out["nom"], out["comptes"], out["sync_source"]) == ("Hr", [GH], "access")
    assert pushed[-1][1] is None                         # broadcast to every module, Access included


def _csv(text: str) -> UploadFile:
    return UploadFile(io.BytesIO(text.encode()), filename="people.csv", headers=Headers({"content-type": "text/csv"}))


async def test_the_csv_import_adds_accounts_to_a_person_already_there_and_broadcasts_them(db, pushed):
    res = await d.import_csv(_csv(
        "email;nom;perimetre;compte;role_compte\n"
        "a.durand@medsecure.example;Changed;GitHub;a-durand;\n"
        "a.durand@medsecure.example;;ERP;adurand;viewer\n"
        "new@medsecure.example;New;GitHub;newbie;\n"
        "new@medsecure.example;;GitHub;a-durand;\n"           # Alice's: left out
        "bad@medsecure.example;Bad;Git, Hub;x;\n"), user=None, db=db)
    assert res == {"imported": 1, "accounts": 3, "unreadable": 2}
    alice = await _person(db, "a.durand@medsecure.example")
    assert (alice.nom, alice.comptes) == ("Durand", [GH, {"perimetre": "ERP", "compte": "adurand", "role": "viewer"}])
    assert [a["compte"] for a in (await _person(db, "new@medsecure.example")).comptes] == ["newbie"]
    broadcast = pushed[-1][0]
    assert sorted(x["personnel"]["email"] for x in broadcast) == ["a.durand@medsecure.example", "new@medsecure.example"]


async def test_an_export_with_a_login_column_still_creates_its_people(db, pushed):
    res = await d.import_csv(_csv("email;nom;login\nhr.export@medsecure.example;Export;jdoe\n"), user=None, db=db)
    assert (res["imported"], res["unreadable"]) == (1, 0)
    assert (await _person(db, "hr.export@medsecure.example")).comptes == []


def _template_lines() -> list[str]:
    """The lines of the CSV template the directory offers, read from the
    frontend source so the test follows the file a user downloads."""
    import json
    import re
    src = open(os.path.join(os.path.dirname(__file__), "..", "..", "app", "ts", "Pilot_app.ts"), encoding="utf-8").read()
    body = src.split("window._dirCsvTemplate = function() {", 1)[1].split("];", 1)[0]
    return [json.loads(s) for s in re.findall(r'"(?:[^"\\]|\\.)*"', body.split("[", 1)[1])]


async def test_the_csv_template_imports_whole(db, pushed):
    lines = _template_lines()
    assert all(len(line.split(";")) == len(lines[0].split(";")) for line in lines)   # every line fills every column
    res = await d.import_csv(UploadFile(io.BytesIO(("\ufeff" + "\r\n".join(lines) + "\n").encode()), filename="t.csv",
                                        headers=Headers({"content-type": "text/csv"})), user=None, db=db)
    assert res == {"imported": 3, "accounts": 2, "unreadable": 0}
    lucas = await _person(db, "lucas.martin@medsecure.example")
    assert (lucas.prenom, lucas.statut, lucas.type_contrat, lucas.manager_email) == ("Lucas", "actif", "externe",
                                                                                     "claire.dubois@medsecure.example")
    assert [(a["perimetre"], a["compte"], a["role"]) for a in lucas.comptes] == [("GitHub", "lmartin", "maintainer"),
                                                                                ("Active Directory", "l.martin", "")]
    julie = await _person(db, "julie.petit@medsecure.example")
    assert (julie.statut, julie.type_contrat, julie.date_depart) == ("inactif", "stagiaire", "2026-08-31")
    claire = await _person(db, "claire.dubois@medsecure.example")
    assert (claire.nom, claire.fonction, claire.departement, claire.site, claire.telephone, claire.comptes) == (
        "Dubois", "CISO", "Security", "Lyon", "01 23 45 67 89", [])
