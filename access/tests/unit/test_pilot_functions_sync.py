"""BUG-167 — the functions Pilot sends reach the users Access knows: a change,
several functions, and one removed in Pilot, by the push and by the sync."""
import json
import os
import sys
import uuid

import pytest
import pytest_asyncio

os.environ.setdefault("MODULE_NAME", "access")
os.environ.setdefault("JWT_SECRET", "test-secret-that-is-long-enough-32ch")
os.environ.setdefault("SERVICE_TOKEN", "svc-token-for-tests-0123456789abcdef")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from sqlalchemy import JSON, select  # noqa: E402
from sqlalchemy.dialects.postgresql import JSONB as _JSONB  # noqa: E402
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402
from starlette.requests import Request  # noqa: E402

from src.models import Base, Project, SiUser  # noqa: E402
from src.routes import internal, si_users  # noqa: E402

for _t in Base.metadata.tables.values():
    for _c in _t.columns:
        if _c.server_default is not None:
            _sd = str(getattr(_c.server_default, "arg", "")).lower()
            if any(k in _sd for k in ("gen_random_uuid", "now(", "::jsonb")):
                _c.server_default = None
        if isinstance(_c.type, _JSONB):
            _c.type = JSON()

A = uuid.uuid4()
EMAIL = "p.leroy@medsecure.example"


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    async with engine.begin() as c:
        await c.run_sync(Base.metadata.create_all)
    async with async_sessionmaker(engine, expire_on_commit=False)() as s:
        s.add(Project(id=A, name="MedSecure"))
        s.add(SiUser(project_id=A, id="USR-001", sort_order=1, nom="Leroy", prenom="Paul", email=EMAIL,
                     fonction="Developer", statut="actif", type_compte="interne", sync_source="pilot"))
        await s.commit()
        yield s
    await engine.dispose()


@pytest.fixture(autouse=True)
def _token(monkeypatch):
    monkeypatch.setattr(internal, "SERVICE_TOKEN", os.environ["SERVICE_TOKEN"])


def _person(fonction):
    return {"email": EMAIL, "nom": "Leroy", "prenom": "Paul", "fonction": fonction, "statut": "actif"}


def _push(body):
    raw = json.dumps(body).encode()

    async def receive():
        return {"type": "http.request", "body": raw, "more_body": False}
    return Request({"type": "http", "method": "POST", "path": "/api/internal/personnel-sync", "query_string": b"",
                    "headers": [(b"x-service-token", os.environ["SERVICE_TOKEN"].encode()),
                                (b"content-type", b"application/json")], "client": ("127.0.0.1", 1)}, receive)


async def _fonction(db):
    db.expunge_all()
    return (await db.execute(select(SiUser.fonction).where(SiUser.email == EMAIL))).scalar_one()


@pytest.mark.asyncio
async def test_the_push_changes_and_clears_the_function(db):
    await internal.personnel_sync(_push({"action": "upsert", "personnel": _person("CISO, DPO")}), db=db)
    assert await _fonction(db) == "CISO, DPO"
    await internal.personnel_sync(_push({"action": "upsert", "personnel": _person("")}), db=db)
    assert await _fonction(db) == ""


@pytest.mark.asyncio
async def test_a_push_without_the_key_or_on_an_access_owned_row_keeps_the_function(db):
    await internal.personnel_sync(_push({"action": "upsert", "personnel": {k: v for k, v in _person("x").items() if k != "fonction"}}), db=db)
    assert await _fonction(db) == "Developer"
    for source in ("hr_generic", "connector"):
        su = (await db.execute(select(SiUser).where(SiUser.email == EMAIL))).scalar_one()
        su.sync_source, su.fonction = source, "Developer"
        await db.commit()
        await internal.personnel_sync(_push({"action": "upsert", "personnel": _person("")}), db=db)
        assert await _fonction(db) == "Developer"


@pytest.mark.asyncio
async def test_a_push_keeps_the_function_typed_on_a_row_it_takes_over(db):
    su = (await db.execute(select(SiUser).where(SiUser.email == EMAIL))).scalar_one()
    su.sync_source, su.fonction = "", "Typed in Access"
    await db.commit()
    await internal.personnel_sync(_push({"action": "upsert", "personnel": _person("")}), db=db)
    assert await _fonction(db) == "Typed in Access"
    await internal.personnel_sync(_push({"action": "upsert", "personnel": _person("")}), db=db)
    assert await _fonction(db) == ""


@pytest.mark.asyncio
async def test_the_sync_changes_and_clears_the_function(db, monkeypatch):
    sent = {"people": [_person("CISO, DPO")]}

    class _Resp:
        is_success = True
        status_code = 200

        def json(self):
            return sent["people"]

    class _Client:
        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def get(self, *a, **k):
            return _Resp()

    async def project(project_id, user, db, require_perm=None):
        return await db.get(Project, project_id)
    monkeypatch.setattr(si_users, "PILOT_URL", "http://pilot:8000")
    monkeypatch.setattr(si_users, "SERVICE_TOKEN", os.environ["SERVICE_TOKEN"])
    monkeypatch.setattr(si_users.httpx, "AsyncClient", _Client)
    monkeypatch.setattr(si_users, "get_project_or_404", project)

    out = await si_users.sync_si_users_from_pilot(A, user=None, db=db)
    assert out["updated"] == 1 and await _fonction(db) == "CISO, DPO"
    sent["people"] = [_person("")]
    await si_users.sync_si_users_from_pilot(A, user=None, db=db)
    assert await _fonction(db) == ""
    # A row typed in Access that Pilot takes over is not emptied on that first pass.
    su = (await db.execute(select(SiUser).where(SiUser.email == EMAIL))).scalar_one()
    su.sync_source, su.fonction = "", "Typed in Access"
    await db.commit()
    await si_users.sync_si_users_from_pilot(A, user=None, db=db)
    assert await _fonction(db) == "Typed in Access"
    # Taken over, the row is Pilot's: its function follows Pilot from then on.
    await si_users.sync_si_users_from_pilot(A, user=None, db=db)
    assert await _fonction(db) == ""
