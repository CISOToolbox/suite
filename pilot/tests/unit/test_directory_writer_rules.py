"""FEAT-78 — an account with the user role edits the directory, within guard
rails: the directory is the suite's (every module sends a person's notices to
their address), so moving an address and deleting a person who has a Pilot
account stay an administrator's, and every address is one the suite would let
sign in (ALLOWED_EMAIL_DOMAINS)."""
from __future__ import annotations

import io
import os
import sys
from types import SimpleNamespace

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

from src.models import Base, Personnel, User  # noqa: E402
from src.routes import auth as auth_routes  # noqa: E402
from src.routes import directory as d  # noqa: E402

for _t in Base.metadata.tables.values():
    for _c in _t.columns:
        if _c.server_default is not None:
            _sd = str(getattr(_c.server_default, "arg", "")).lower()
            if any(k in _sd for k in ("gen_random_uuid", "now(", "::jsonb")):
                _c.server_default = None
        if isinstance(_c.type, _JSONB):
            _c.type = JSON()

USER = SimpleNamespace(role="user")
ADMIN = SimpleNamespace(role="admin")


@pytest_asyncio.fixture
async def db(monkeypatch):
    monkeypatch.setattr(auth_routes, "_ALLOWED_EMAIL_DOMAINS", ("medsecure.example",))
    engine = create_async_engine("sqlite+aiosqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    async with engine.begin() as c:
        await c.run_sync(Base.metadata.create_all)
    async with async_sessionmaker(engine, expire_on_commit=False)() as s:
        s.add(Personnel(email="ciso@medsecure.example", nom="Ciso", prenom="Clara", statut="actif", comptes=[]))
        s.add(Personnel(email="temp@medsecure.example", nom="Temp", prenom="Tom", statut="actif", comptes=[]))
        s.add(User(email="ciso@medsecure.example", name="Clara Ciso", provider="oidc", provider_id="x",
                   role="admin", modules=[], ai_enabled="false"))
        await s.commit()
        yield s
    await engine.dispose()


@pytest.fixture(autouse=True)
def quiet(monkeypatch):
    async def push(db, payload, exclude_module=None):
        return None
    monkeypatch.setattr(d, "_push_personnel_to_modules", push)


async def _person(db, email):
    db.expunge_all()
    return (await db.execute(select(Personnel).where(Personnel.email == email))).scalar_one()


async def test_a_user_edits_a_person_but_not_their_address(db):
    p = await _person(db, "ciso@medsecure.example")
    out = await d.update_personnel(p.id, {"departement": "Security", "email": "ciso@medsecure.example"}, user=USER, db=db)
    assert out["departement"] == "Security"                     # the same address sent back is no change
    with pytest.raises(HTTPException) as e:
        await d.update_personnel(p.id, {"email": "clara@gmail.com"}, user=USER, db=db)
    assert e.value.status_code == 403
    assert (await _person(db, "ciso@medsecure.example")).email == "ciso@medsecure.example"


async def test_an_address_stored_in_capitals_does_not_block_a_user(db):
    p = await _person(db, "temp@medsecure.example")
    p.email = "Temp@MedSecure.example"                          # an older row, kept as it was typed
    await db.commit()
    out = await d.update_personnel(p.id, {"departement": "IT", "email": "temp@medsecure.example"}, user=USER, db=db)
    assert out["departement"] == "IT"


async def test_an_admin_moves_an_address_within_the_allowed_domains(db):
    p = await _person(db, "temp@medsecure.example")
    with pytest.raises(HTTPException) as e:
        await d.update_personnel(p.id, {"email": "tom@gmail.com"}, user=ADMIN, db=db)
    assert e.value.status_code == 422
    out = await d.update_personnel(p.id, {"email": "Tom@MedSecure.example"}, user=ADMIN, db=db)
    assert out["email"] == "tom@medsecure.example"


async def test_a_user_creates_people_of_the_organisation_only(db):
    with pytest.raises(HTTPException) as e:
        await d.create_personnel({"email": "someone@gmail.com", "nom": "Out"}, user=USER, db=db)
    assert e.value.status_code == 422
    out = await d.create_personnel({"email": "new@medsecure.example", "nom": "New"}, user=USER, db=db)
    assert out["email"] == "new@medsecure.example"


async def test_a_user_deletes_a_person_without_an_account_only(db):
    with pytest.raises(HTTPException) as e:
        await d.delete_personnel((await _person(db, "ciso@medsecure.example")).id, user=USER, db=db)
    assert e.value.status_code == 403
    await d.delete_personnel((await _person(db, "temp@medsecure.example")).id, user=USER, db=db)
    await d.delete_personnel((await _person(db, "ciso@medsecure.example")).id, user=ADMIN, db=db)
    db.expunge_all()
    assert (await db.execute(select(Personnel))).scalars().all() == []


async def test_the_import_leaves_out_an_address_outside_the_organisation(db):
    csv = "email;nom\nout@gmail.com;Out\nin@medsecure.example;In\n"
    res = await d.import_csv(UploadFile(io.BytesIO(csv.encode()), filename="p.csv", headers=Headers({"content-type": "text/csv"})),
                             user=None, db=db)
    assert res == {"imported": 1, "accounts": 0, "dated": 0, "unreadable": 1, "ignored_dates": []}
    db.expunge_all()
    emails = {u.email for u in (await db.execute(select(User))).scalars().all()}
    assert "out@gmail.com" not in emails and "in@medsecure.example" in emails
