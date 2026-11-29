"""FEAT-74 lot 3b — Access aligned on Pilot's directory: a deleted account
in Pilot (its entry renamed under .invalid) marks the person inactif without
changing the address Access matches accounts by; nobody is created who has
already left; Access gives Pilot a departure date once the contract end is
past."""
import json
import os
import sys
import uuid
from datetime import date, timedelta
from types import SimpleNamespace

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
from src.routes import internal  # noqa: E402
from src.routes.directory_proxy import departure_for_pilot  # noqa: E402

for _t in Base.metadata.tables.values():
    for _c in _t.columns:
        if _c.server_default is not None:
            _sd = str(getattr(_c.server_default, "arg", "")).lower()
            if any(k in _sd for k in ("gen_random_uuid", "now(", "::jsonb")):
                _c.server_default = None
        if isinstance(_c.type, _JSONB):
            _c.type = JSON()

A, B = uuid.uuid4(), uuid.uuid4()


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    async with engine.begin() as c:
        await c.run_sync(Base.metadata.create_all)
    async with async_sessionmaker(engine, expire_on_commit=False)() as s:
        s.add_all([Project(id=A, name="MedSecure"), Project(id=B, name="Other")])
        s.add(SiUser(project_id=A, id="USR-001", sort_order=1, nom="Leroy", prenom="Paul", email="p.leroy@medsecure.example",
                     statut="actif", type_compte="externe", sync_source="pilot"))
        await s.commit()
        yield s
    await engine.dispose()


def _push(body):
    raw = json.dumps(body).encode()

    async def receive():
        return {"type": "http.request", "body": raw, "more_body": False}
    return Request({"type": "http", "method": "POST", "path": "/api/internal/personnel-sync", "query_string": b"",
                    "headers": [(b"x-service-token", os.environ["SERVICE_TOKEN"].encode()),
                                (b"content-type", b"application/json")], "client": ("127.0.0.1", 1)}, receive)


async def _users(db):
    db.expunge_all()
    return (await db.execute(select(SiUser).order_by(SiUser.project_id, SiUser.email))).scalars().all()


@pytest.fixture(autouse=True)
def _token(monkeypatch):
    monkeypatch.setattr(internal, "SERVICE_TOKEN", os.environ["SERVICE_TOKEN"])


@pytest.mark.asyncio
async def test_a_deleted_account_in_pilot_marks_the_person_inactif_and_keeps_the_address(db):
    retired = "p.leroy@medsecure.example.deleted-0123456789ab.invalid"
    await internal.personnel_sync(_push({"action": "upsert", "old_email": "p.leroy@medsecure.example",
                                         "personnel": {"email": retired, "nom": "Leroy", "prenom": "Paul",
                                                       "statut": "inactif", "type_contrat": ""}}), db=db)
    users = await _users(db)
    assert [(u.project_id, u.email, u.statut, u.type_compte) for u in users] == [
        (A, "p.leroy@medsecure.example", "inactif", "externe")]          # nobody created in B, contract kept


@pytest.mark.asyncio
async def test_nobody_is_created_who_has_already_left(db):
    await internal.personnel_sync(_push({"action": "upsert", "personnel": {
        "email": "gone@medsecure.example", "nom": "Gone", "statut": "inactif", "type_contrat": "interne"}}), db=db)
    assert [u.email for u in await _users(db)] == ["p.leroy@medsecure.example"]
    await internal.personnel_sync(_push({"action": "upsert", "personnel": {
        "email": "new@medsecure.example", "nom": "New", "statut": "recrutement", "type_contrat": "stagiaire"}}), db=db)
    news = [(u.project_id, u.statut, u.type_compte) for u in await _users(db) if u.email == "new@medsecure.example"]
    assert sorted(news, key=str) == sorted([(A, "recrutement", "stagiaire"), (B, "recrutement", "stagiaire")], key=str)


def test_access_gives_a_departure_date_once_the_contract_end_is_past():
    past = (date.today() - timedelta(days=3)).isoformat()
    ahead = (date.today() + timedelta(days=30)).isoformat()
    assert departure_for_pilot(SimpleNamespace(statut="inactif", date_fin_contrat=past)) == past
    assert departure_for_pilot(SimpleNamespace(statut="inactif", date_fin_contrat=ahead)) == ""   # not a departure yet
    assert departure_for_pilot(SimpleNamespace(statut="actif", date_fin_contrat=past)) == ""
    assert departure_for_pilot(SimpleNamespace(statut="inactif", date_fin_contrat="")) == ""


@pytest.mark.asyncio
async def test_a_deleted_account_reaches_a_row_an_awareness_connector_marked_but_not_an_hr_one(db):
    db.add(SiUser(project_id=B, id="USR-001", sort_order=1, nom="Leroy", email="p.leroy@medsecure.example",
                  statut="actif", type_compte="interne", sync_source="hr_generic"))
    row = (await db.execute(select(SiUser).where(SiUser.project_id == A))).scalars().one()
    row.sync_source = "connector"                                        # PSAT matched it
    await db.commit()
    await internal.personnel_sync(_push({"action": "upsert", "old_email": "p.leroy@medsecure.example", "personnel": {
        "email": "p.leroy@medsecure.example.deleted-0123456789ab.invalid", "statut": "inactif"}}), db=db)
    by_project = {u.project_id: (u.statut, u.sync_source) for u in await _users(db)}
    assert by_project == {A: ("inactif", "connector"), B: ("actif", "hr_generic")}


def test_access_reads_the_contract_end_as_a_date():
    past = (date.today() - timedelta(days=3)).isoformat()
    assert departure_for_pilot(SimpleNamespace(statut="inactif", date_fin_contrat=past + "T00:00")) == past
    assert departure_for_pilot(SimpleNamespace(statut="inactif", date_fin_contrat="31/12/2025")) == ""


class _Resp:
    is_success = True

    def __init__(self, data):
        self._data = data

    def json(self):
        return self._data


@pytest.mark.asyncio
async def test_reading_pilot_again_catches_a_lost_deletion_and_creates_nobody_who_left(db, monkeypatch):
    import httpx
    from src.routes import si_users as su_routes
    seen = {}

    class _Client:
        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def get(self, url, params=None, headers=None):
            seen["params"] = params
            return _Resp([{"email": "p.leroy@medsecure.example.deleted-0123456789ab.invalid", "statut": "inactif"},
                          {"email": "gone@medsecure.example", "statut": "inactif"}])

    async def project(*a, **k):
        return await db.get(Project, A)
    monkeypatch.setattr(httpx, "AsyncClient", _Client)
    monkeypatch.setattr(su_routes, "PILOT_URL", "http://pilot:8080")
    monkeypatch.setattr(su_routes, "SERVICE_TOKEN", "svc")
    monkeypatch.setattr(su_routes, "get_project_or_404", project)
    res = await su_routes.sync_si_users_from_pilot(A, user=None, db=db)
    assert seen["params"] == {"include_inactive": "true"}
    assert (res["updated"], res["created"], res["departed"]) == (1, 0, 1)
    assert [(u.email, u.statut) for u in await _users(db)] == [("p.leroy@medsecure.example", "inactif")]


@pytest.mark.asyncio
async def test_reading_pilot_again_leaves_a_row_the_hr_connector_owns(db, monkeypatch):
    import httpx
    from src.routes import si_users as su_routes
    row = (await db.execute(select(SiUser).where(SiUser.project_id == A))).scalars().one()
    row.sync_source = "hr_generic"
    await db.commit()

    class _Client:
        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def get(self, url, params=None, headers=None):
            return _Resp([{"email": "p.leroy@medsecure.example", "statut": "inactif", "nom": "X"}])

    async def project(*a, **k):
        return await db.get(Project, A)
    monkeypatch.setattr(httpx, "AsyncClient", _Client)
    monkeypatch.setattr(su_routes, "PILOT_URL", "http://pilot:8080")
    monkeypatch.setattr(su_routes, "SERVICE_TOKEN", "svc")
    monkeypatch.setattr(su_routes, "get_project_or_404", project)
    await su_routes.sync_si_users_from_pilot(A, user=None, db=db)
    u = (await _users(db))[0]
    assert (u.statut, u.nom, u.sync_source) == ("actif", "Leroy", "hr_generic")
