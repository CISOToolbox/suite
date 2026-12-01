"""FEAT-76 — changing the directory source carries the owner references over,
and is refused while Pilot cannot be read and references point into it."""
import os
import sys
import uuid

import pytest
import pytest_asyncio
from fastapi import HTTPException

os.environ.setdefault("MODULE_NAME", "access")
os.environ.setdefault("JWT_SECRET", "test-secret-that-is-long-enough-32ch")
os.environ.setdefault("SERVICE_TOKEN", "svc-token-for-tests-0123456789abcdef")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from sqlalchemy import JSON, select  # noqa: E402
from sqlalchemy.dialects.postgresql import JSONB as _JSONB  # noqa: E402
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402

from src import directory_common  # noqa: E402
from src.directory_refs_common import Directory, DirectoryUnavailable  # noqa: E402
from src.models import AppSettings, Application, Base  # noqa: E402
from src.routes import directory_proxy as dp  # noqa: E402

for _t in Base.metadata.tables.values():
    for _c in _t.columns:
        if _c.server_default is not None:
            _sd = str(getattr(_c.server_default, "arg", "")).lower()
            if any(k in _sd for k in ("gen_random_uuid", "now(", "::jsonb")):
                _c.server_default = None
        if isinstance(_c.type, _JSONB):
            _c.type = JSON()

PILOT = Directory([{"id": "uuid-alice", "email": "alice@medsecure.example", "prenom": "Alice", "nom": "Martin"}],
                  [{"id": "fp1", "nom": "CISO", "members": ["uuid-alice"]}])
LOCAL = Directory([{"id": "a1b2c3", "email": "alice@medsecure.example", "prenom": "Alice", "nom": "Martin"}], [])


@pytest_asyncio.fixture
async def db(monkeypatch):
    monkeypatch.setattr(directory_common, "REF_TARGETS", [(Application, "owner_email")])
    monkeypatch.setattr(dp, "REF_TARGETS", directory_common.REF_TARGETS)
    engine = create_async_engine("sqlite+aiosqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    async with engine.begin() as c:
        await c.run_sync(Base.metadata.create_all)
    async with async_sessionmaker(engine, expire_on_commit=False)() as s:
        pid = uuid.uuid4()
        s.add(AppSettings(key="directory_source", value="pilot"))
        s.add(Application(project_id=pid, id="APP-1", nom="ERP", owner_email="pp:uuid-alice", reviewers=[]))
        s.add(Application(project_id=pid, id="APP-2", nom="CRM", owner_email="fn:fp1", reviewers=[]))
        await s.commit()
        yield s
    await engine.dispose()


async def _state(db):
    db.expunge_all()
    src = (await db.get(AppSettings, "directory_source")).value
    owners = {a.id: a.owner_email for a in (await db.execute(select(Application))).scalars()}
    return src, owners


@pytest.mark.asyncio
async def test_leaving_an_unreadable_pilot_is_refused(db, monkeypatch):
    async def down(_db):
        raise DirectoryUnavailable("down")
    monkeypatch.setattr(dp, "load_directory", down)
    with pytest.raises(HTTPException) as e:
        await dp.set_source({"source": "local"}, user=None, db=db)
    assert e.value.status_code == 503
    assert await _state(db) == ("pilot", {"APP-1": "pp:uuid-alice", "APP-2": "fn:fp1"})


@pytest.mark.asyncio
async def test_the_references_are_carried_to_the_local_directory(db, monkeypatch):
    async def load(session):
        return PILOT if await dp._get_directory_source(session) == "pilot" else LOCAL
    monkeypatch.setattr(dp, "load_directory", load)
    out = await dp.set_source({"source": "local"}, user=None, db=db)
    assert out["references_carried_over"] == 2
    # the person by email; the function, unknown locally, kept by its name
    assert await _state(db) == ("local", {"APP-1": "pp:a1b2c3", "APP-2": "CISO"})
    # and back: the name becomes Pilot's function again
    out = await dp.set_source({"source": "pilot"}, user=None, db=db)
    assert await _state(db) == ("pilot", {"APP-1": "pp:uuid-alice", "APP-2": "fn:fp1"})
