"""BUG-165 — an account's enabled state and last login are the connector's,
for that account: they stay on the review entry and never reach the person,
whose other accounts they say nothing of."""
import os
import sys
import uuid
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
import pytest_asyncio

os.environ.setdefault("MODULE_NAME", "access")
os.environ.setdefault("JWT_SECRET", "test-secret-that-is-long-enough-32ch")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from sqlalchemy import JSON, select  # noqa: E402
from sqlalchemy.dialects.postgresql import JSONB as _JSONB  # noqa: E402
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402

from src.models import Application, Base, Project, Review, ReviewEntry, SiUser  # noqa: E402
from src.plugins.base import SyncResult, UserRecord  # noqa: E402
from src.routes import reviews  # noqa: E402

for _t in Base.metadata.tables.values():
    for _c in _t.columns:
        if _c.server_default is not None:
            _sd = str(getattr(_c.server_default, "arg", "")).lower()
            if any(k in _sd for k in ("gen_random_uuid", "now(", "::jsonb")):
                _c.server_default = None
        if isinstance(_c.type, _JSONB):
            _c.type = JSON()

A = uuid.uuid4()


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    async with engine.begin() as c:
        await c.run_sync(Base.metadata.create_all)
    async with async_sessionmaker(engine, expire_on_commit=False)() as s:
        s.add(Project(id=A, name="MedSecure"))
        s.add(SiUser(project_id=A, id="USR-001", sort_order=1, nom="Durand", prenom="Alice",
                     email="a.durand@medsecure.example", statut="actif", type_compte="interne"))
        s.add_all([Application(project_id=A, id="APP-001", nom="ERP"), Review(project_id=A, id="REV-001", application_id="APP-001")])
        await s.commit()
        yield s
    await engine.dispose()


@pytest.mark.asyncio
async def test_a_connector_state_stays_on_the_entry_and_never_reaches_the_person(db):
    class _Directory:
        async def sync(self, config, filters):
            return SyncResult(users=[UserRecord(email="a.durand@medsecure.example", account_enabled=False,
                                                last_login_at=datetime(2026, 1, 5, tzinfo=timezone.utc))])
    pc = SimpleNamespace(id="PLG-001", plugin_type="entra_id", label="Entra", group_filters=[], last_sync_at=None, last_sync_status="")
    await reviews._run_connector_import(await db.get(Project, A), await db.get(Review, (A, "REV-001")), pc, _Directory, {}, db)
    await reviews._run_connector_import(await db.get(Project, A), await db.get(Review, (A, "REV-001")), pc, _Directory, {}, db)
    db.expunge_all()
    entry = (await db.execute(select(ReviewEntry))).scalars().one()
    person = await db.get(SiUser, (A, "USR-001"))
    assert (entry.si_user_id, entry.account_enabled, entry.last_login_at.date().isoformat()) == ("USR-001", False, "2026-01-05")
    assert person is not None
    assert not {"account_enabled", "last_login_at"} & set(SiUser.__table__.columns.keys())   # BUG-166: dropped
