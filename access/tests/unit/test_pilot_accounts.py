"""FEAT-74 lot 4 — Access keeps the accounts Pilot's directory gives a person,
read-only, even on a row the HR connector holds, and a review matches an
account with no address (a GitHub login) to its user by its name on the
review's perimeter."""
import io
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

from fastapi import UploadFile  # noqa: E402
from sqlalchemy import JSON, select  # noqa: E402
from sqlalchemy.dialects.postgresql import JSONB as _JSONB  # noqa: E402
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402
from starlette.datastructures import Headers  # noqa: E402
from starlette.requests import Request  # noqa: E402

from src.models import Application, Base, Project, Review, ReviewEntry, SiUser  # noqa: E402
from src.routes import internal, reviews  # noqa: E402
from src.routes.projects import _enforce_blob_locks  # noqa: E402
from src.routes.si_users import account_index, pilot_accounts  # noqa: E402

for _t in Base.metadata.tables.values():
    for _c in _t.columns:
        if _c.server_default is not None:
            _sd = str(getattr(_c.server_default, "arg", "")).lower()
            if any(k in _sd for k in ("gen_random_uuid", "now(", "::jsonb")):
                _c.server_default = None
        if isinstance(_c.type, _JSONB):
            _c.type = JSON()

A = uuid.uuid4()
GH = {"perimetre": "GitHub", "compte": "a-durand", "role": ""}


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    async with engine.begin() as c:
        await c.run_sync(Base.metadata.create_all)
    async with async_sessionmaker(engine, expire_on_commit=False)() as s:
        s.add(Project(id=A, name="MedSecure"))
        s.add(SiUser(project_id=A, id="USR-001", sort_order=1, nom="Durand", prenom="Alice", email="a.durand@medsecure.example",
                     statut="actif", type_compte="interne", sync_source="pilot", comptes=[]))
        s.add(SiUser(project_id=A, id="USR-002", sort_order=2, nom="Leroy", prenom="Paul", email="p.leroy@medsecure.example",
                     statut="actif", type_compte="externe", sync_source="hr_generic", comptes=[]))
        await s.commit()
        yield s
    await engine.dispose()


@pytest.fixture(autouse=True)
def _token(monkeypatch):
    monkeypatch.setattr(internal, "SERVICE_TOKEN", os.environ["SERVICE_TOKEN"])


def _push(body):
    raw = json.dumps(body).encode()

    async def receive():
        return {"type": "http.request", "body": raw, "more_body": False}
    return Request({"type": "http", "method": "POST", "path": "/api/internal/personnel-sync", "query_string": b"",
                    "headers": [(b"x-service-token", os.environ["SERVICE_TOKEN"].encode()),
                                (b"content-type", b"application/json")], "client": ("127.0.0.1", 1)}, receive)


async def _user(db, email):
    db.expunge_all()
    return (await db.execute(select(SiUser).where(SiUser.email == email))).scalars().one()


def test_the_accounts_pilot_sends_are_capped_and_none_means_none():
    assert pilot_accounts({"email": "x"}) is None
    assert pilot_accounts({"comptes": [GH, {"perimetre": "ERP"}, "x", {"perimetre": " Git\nHub ", "compte": "b" * 300}]}) == [
        GH, {"perimetre": "Git Hub", "compte": "b" * 255, "role": ""}]


@pytest.mark.asyncio
async def test_pilot_accounts_reach_a_pilot_row_and_an_hr_row_whose_identity_stays(db):
    for email in ("a.durand@medsecure.example", "p.leroy@medsecure.example"):
        await internal.personnel_sync(_push({"action": "upsert", "personnel": {
            "email": email, "nom": "Changed", "statut": "actif", "comptes": [GH] if email[0] == "a" else [{**GH, "compte": "pleroy"}]}}), db=db)
    alice, paul = await _user(db, "a.durand@medsecure.example"), await _user(db, "p.leroy@medsecure.example")
    assert (alice.nom, alice.comptes) == ("Changed", [GH])
    assert (paul.nom, paul.sync_source, paul.comptes) == ("Leroy", "hr_generic", [{**GH, "compte": "pleroy"}])
    await internal.personnel_sync(_push({"action": "upsert", "personnel": {"email": "a.durand@medsecure.example", "statut": "actif"}}), db=db)
    assert (await _user(db, "a.durand@medsecure.example")).comptes == [GH]        # a Pilot that sends none: kept


@pytest.mark.asyncio
async def test_a_person_created_from_pilot_comes_with_their_accounts(db):
    await internal.personnel_sync(_push({"action": "upsert", "personnel": {
        "email": "new@medsecure.example", "nom": "New", "statut": "recrutement", "comptes": [{**GH, "compte": "newbie"}]}}), db=db)
    assert (await _user(db, "new@medsecure.example")).comptes == [{**GH, "compte": "newbie"}]


def test_an_account_two_users_hold_matches_neither():
    u1, u2 = SiUser(id="U1", comptes=[GH]), SiUser(id="U2", comptes=[{**GH, "compte": "shared"}])
    u3 = SiUser(id="U3", comptes=[{**GH, "perimetre": "github", "compte": "Shared"}])
    index = account_index([u1, u2, u3], "GITHUB")
    assert set(index) == {"a-durand"} and index["a-durand"] is u1
    assert account_index([u1], "ERP") == {}


@pytest.mark.asyncio
async def test_a_review_matches_a_login_to_its_user_on_the_reviews_perimeter(db, monkeypatch):
    alice = await _user(db, "a.durand@medsecure.example")
    alice.comptes = [GH]
    db.add_all([Application(project_id=A, id="APP-001", nom="GitHub"), Application(project_id=A, id="APP-002", nom="ERP"),
                Review(project_id=A, id="REV-001", application_id="APP-001"), Review(project_id=A, id="REV-002", application_id="APP-002")])
    await db.commit()

    async def project(*a, **k):
        return await db.get(Project, A)
    monkeypatch.setattr(reviews, "get_project_or_404", project)

    async def imported(review_id):
        f = UploadFile(io.BytesIO(b"login;roles\nA-Durand;admin\nghost;read\n"), filename="r.csv",
                       headers=Headers({"content-type": "text/csv"}))
        res = await reviews.import_csv(A, review_id, f, user=None, db=db)
        rows = (await db.execute(select(ReviewEntry).where(ReviewEntry.review_id == review_id)
                                 .order_by(ReviewEntry.sort_order))).scalars().all()
        return res["matched"], [e.si_user_id for e in rows]
    assert await imported("REV-001") == (1, ["USR-001", None])
    assert await imported("REV-002") == (0, [None, None])                 # another perimeter: no match


def test_the_project_save_keeps_the_accounts_pilot_gave():
    stored = {"reviews": [], "si_users": [{"id": "USR-001", "sync_source": "hr_generic", "comptes": [GH]}]}
    data = {"reviews": [], "si_users": [{"id": "USR-001", "comptes": []}, {"id": "USR-009", "comptes": [GH]}]}
    out = _enforce_blob_locks(stored, data, closer="x")
    assert [u["comptes"] for u in out["si_users"]] == [[GH], []]         # only Pilot gives accounts


def test_a_github_account_goes_by_its_login_and_its_no_reply_address():
    from src.routes.si_users import account_names
    assert account_names("AirLoren@users.noreply.github.com") == ["airloren@users.noreply.github.com", "airloren"]
    assert account_names("12345+AirLoren@users.noreply.github.com") == ["12345+airloren@users.noreply.github.com", "airloren"]
    assert account_names("a.durand@medsecure.example", {"login": "A-Durand"}) == ["a-durand", "a.durand@medsecure.example"]
    assert account_names("x@users.noreply.github.com.evil.example") == ["x@users.noreply.github.com.evil.example"]


@pytest.mark.asyncio
async def test_a_connector_member_with_a_private_address_matches_by_login(db):
    from types import SimpleNamespace
    from src.plugins.base import SyncResult, UserRecord
    alice = await _user(db, "a.durand@medsecure.example")
    alice.comptes = [{**GH, "compte": "AirLoren"}]
    db.add_all([Application(project_id=A, id="APP-001", nom="GitHub"), Review(project_id=A, id="REV-001", application_id="APP-001")])
    await db.commit()

    class _GitHub:
        async def sync(self, config, filters):
            return SyncResult(users=[
                UserRecord(email="AirLoren@users.noreply.github.com", raw_data={"login": "AirLoren"}),
                UserRecord(email="public@else.example", raw_data={"login": "airloren"}),   # its login, even with an address
                UserRecord(email="ghost@users.noreply.github.com", raw_data={"login": "ghost"})])
    pc = SimpleNamespace(id="PLG-001", plugin_type="github_org", label="GitHub", group_filters=[], last_sync_at=None, last_sync_status="")
    project, review = await db.get(Project, A), await db.get(Review, (A, "REV-001"))
    await reviews._run_connector_import(project, review, pc, _GitHub, {}, db)
    rows = (await db.execute(select(ReviewEntry).order_by(ReviewEntry.sort_order))).scalars().all()
    assert [e.si_user_id for e in rows] == ["USR-001", "USR-001", None]


@pytest.mark.asyncio
async def test_a_person_access_feeds_gets_only_accounts_back_and_is_created_nowhere(db):
    other = uuid.uuid4()
    db.add(Project(id=other, name="Other"))
    await db.commit()
    for email in ("p.leroy@medsecure.example", "a.durand@medsecure.example"):   # an HR row, and a Pilot one
        await internal.personnel_sync(_push({"action": "upsert", "personnel": {
            "email": email, "nom": "Changed", "statut": "inactif", "sync_source": "access",
            "comptes": [{**GH, "compte": email[:6]}]}}), db=db)
    db.expunge_all()
    rows = (await db.execute(select(SiUser).order_by(SiUser.email))).scalars().all()
    assert [(r.project_id, r.nom, r.statut, r.comptes) for r in rows] == [
        (A, "Durand", "actif", [{**GH, "compte": "a.dura"}]), (A, "Leroy", "actif", [{**GH, "compte": "p.lero"}])]
