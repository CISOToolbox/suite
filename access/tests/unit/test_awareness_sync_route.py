"""The awareness-sync route, end to end on SQLite: a user with a PSAT history
whom the payload no longer carries ends up with every campaign untracked and a
recomputed badge; an incomplete, legacy or empty payload says nothing about
absent users."""
import os
import uuid
from types import SimpleNamespace

import pytest
import pytest_asyncio

os.environ.setdefault("SERVICE_TOKEN", "test-service-token")
os.environ.setdefault("JWT_SECRET", "test-secret")
os.environ.setdefault("DATABASE_URL", "sqlite+aiosqlite://")

from sqlalchemy import JSON, select  # noqa: E402
from sqlalchemy.dialects.postgresql import JSONB as _JSONB  # noqa: E402
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402

from src.models import Base, Project, SiUser  # noqa: E402
from src.routes import internal as _internal  # noqa: E402

for _t in Base.metadata.tables.values():
    for _c in _t.columns:
        if _c.server_default is not None:
            _sd = str(getattr(_c.server_default, "arg", "")).lower()
            if any(k in _sd for k in ("gen_random_uuid", "now(", "::jsonb")):
                _c.server_default = None
        if isinstance(_c.type, _JSONB):
            _c.type = JSON()

_engine = create_async_engine(
    "sqlite+aiosqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool,
)
_Session = async_sessionmaker(_engine, class_=AsyncSession, expire_on_commit=False)

pytestmark = pytest.mark.asyncio

OVERDUE = {"completed": False, "due_date": "2026-01-31", "completion_date": "",
           "tracked": True}


class _Request(SimpleNamespace):
    async def json(self):
        return self.body


async def _sync(db, users, complete=True):
    body = {"users": users}
    if complete is not None:
        body["complete"] = complete
    req = _Request(headers={"X-Service-Token": _internal.SERVICE_TOKEN}, body=body,
                   client=None, url=SimpleNamespace(path="/api/internal/awareness-sync"))
    return await _internal.awareness_sync(req, db)


async def _seed(db):
    pid = uuid.uuid4()
    db.add(Project(id=pid, name="MedSecure"))
    db.add_all([
        SiUser(project_id=pid, id="U1", email="gone@medsecure.example", sensibilisation=False,
               sensibilisation_justification="PSAT: 0/1 training(s) completed",
               sensibilisation_date="2026-01-01", sensibilisation_history={"Phishing": OVERDUE}),
        SiUser(project_id=pid, id="U2", email="sent@medsecure.example", sensibilisation=False,
               sensibilisation_justification="PSAT", sensibilisation_date="2026-01-01",
               sensibilisation_history={"GDPR": OVERDUE}),
        SiUser(project_id=pid, id="U3", email="manual@medsecure.example"),
    ])
    await db.commit()


async def _users(db):
    return {u.id: u for u in (await db.execute(select(SiUser))).scalars().all()}


@pytest_asyncio.fixture
async def db():
    async with _engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with _Session() as session:
        yield session
    async with _engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)


async def test_a_user_missing_from_the_payload_is_no_longer_tracked(db):
    await _seed(db)
    out = await _sync(db, [{"email": "sent@medsecure.example", "trainings": [
        {"campaign": "GDPR", "completed": False, "due_date": "2026-01-31", "overdue": True}]}])
    assert out["matched"] == 1
    users = await _users(db)
    assert users["U1"].sensibilisation_history["Phishing"]["tracked"] is False
    assert users["U1"].sensibilisation is True
    assert users["U2"].sensibilisation_history["GDPR"]["tracked"] is True
    assert users["U2"].sensibilisation is False
    assert users["U3"].sensibilisation_history == {}


async def test_a_legacy_or_empty_payload_leaves_absent_users_alone(db):
    await _seed(db)
    await _sync(db, [{"email": "sent@medsecure.example", "completed": True,
                      "completion_date": "2026-02-01"}])
    await _sync(db, [])
    users = await _users(db)
    assert users["U1"].sensibilisation_history["Phishing"]["tracked"] is True
    assert users["U1"].sensibilisation is False
    assert users["U2"].sensibilisation_history["GDPR"]["tracked"] is True


async def test_an_incomplete_payload_leaves_absent_users_alone(db):
    await _seed(db)
    sent = [{"email": "sent@medsecure.example", "trainings": []}]
    await _sync(db, sent, complete=False)
    await _sync(db, sent, complete=None)
    users = await _users(db)
    assert users["U1"].sensibilisation_history["Phishing"]["tracked"] is True
    assert users["U1"].sensibilisation is False


async def test_a_legacy_payload_matching_nobody_leaves_absent_users_alone(db):
    await _seed(db)
    await _sync(db, [{"email": "unknown@medsecure.example", "completed": True,
                      "completion_date": "2026-02-01"}])
    users = await _users(db)
    assert users["U1"].sensibilisation_history["Phishing"]["tracked"] is True


async def test_a_malformed_history_does_not_break_the_sync(db):
    await _seed(db)
    pid = (await _users(db))["U1"].project_id
    db.add_all([
        SiUser(project_id=pid, id="U4", email="list@medsecure.example",
               sensibilisation_history=["not", "a", "dict"]),
        SiUser(project_id=pid, id="U5", email="odd@medsecure.example",
               sensibilisation_history={"Odd": "x", "Phishing": dict(OVERDUE)}),
    ])
    await db.commit()
    await _sync(db, [{"email": "sent@medsecure.example", "trainings": []}])
    users = await _users(db)
    assert users["U5"].sensibilisation_history == {
        "Phishing": {**OVERDUE, "tracked": False}}
    assert users["U1"].sensibilisation_history["Phishing"]["tracked"] is False
