"""Migration 016 on a real PostgreSQL: the kinds of watch given to existing
scopes, and the split of a scope that did both watches. Its SQL (btrim, a
data migration) is not run by the SQLite tests.

Skipped unless WATCH_PG_TEST_URL names an empty, throwaway database
(postgresql+asyncpg://…): the test rebuilds its schema and writes to it.
"""
from __future__ import annotations

import asyncio
import os
import sys
import uuid
from pathlib import Path

import pytest

PG_URL = os.getenv("WATCH_PG_TEST_URL", "")
pytestmark = pytest.mark.skipif(not PG_URL, reason="WATCH_PG_TEST_URL not set")

WATCH = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(WATCH))


def _alembic(action: str, target: str) -> None:
    from alembic import command
    from alembic.config import Config
    # No ini file: alembic/env.py would apply its logging configuration to
    # the whole test session. The URL comes from DATABASE_URL.
    cfg = Config()
    cfg.set_main_option("script_location", str(WATCH / "alembic"))
    getattr(command, action)(cfg, target)


async def _sql(statements, fetch: str | None = None):
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import create_async_engine
    engine = create_async_engine(PG_URL)
    try:
        async with engine.begin() as conn:
            for sql, params in statements:
                await conn.execute(text(sql), params)
            if fetch:
                return (await conn.execute(text(fetch))).all()
    finally:
        await engine.dispose()


async def _schema_at_015() -> None:
    """The current schema as a deployment builds it (create_all), minus what
    016 adds."""
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import create_async_engine
    from src.models import Base
    engine = create_async_engine(PG_URL)
    try:
        async with engine.begin() as conn:
            await conn.execute(text("DROP SCHEMA public CASCADE"))
            await conn.execute(text("CREATE SCHEMA public"))
            await conn.run_sync(Base.metadata.create_all)
            await conn.execute(text("DROP TABLE scope_findings"))                        # 019
            await conn.execute(text("ALTER TABLE alert_statuses DROP COLUMN auto_closed_by"))  # 018
            await conn.execute(text("ALTER TABLE watch_targets DROP COLUMN origin"))     # 017
            await conn.execute(text("ALTER TABLE alert_analyses DROP COLUMN scope_id"))
            await conn.execute(text("ALTER TABLE scopes DROP COLUMN kind, DROP COLUMN vuln_context, "
                                    "DROP COLUMN context_extracted_hash, "
                                    "DROP COLUMN context_extraction_started_at, "
                                    "DROP COLUMN context_extraction_error"))
    finally:
        await engine.dispose()


def test_existing_scopes_get_their_kind(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", PG_URL)
    asyncio.run(_schema_at_015())
    _alembic("stamp", "015_scope_owner_set_null")
    owner = uuid.uuid4()
    both, threat_only, vuln_only = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    statements = [("INSERT INTO users (id, email, provider, provider_id, role) "
                   "VALUES (:id, 'ciso@medsecure.example', 'local', 'ciso', 'user')", {"id": owner})]
    for sid, name, prompt in ((both, "Both", "ransomware"), (threat_only, "Threats", "phishing"),
                              (vuln_only, "Vulns", "  ")):
        statements.append((
            "INSERT INTO scopes (id, owner_id, name, description, threat_prompt, threat_digest_frequency, "
            "digest_severity_min, created_at, updated_at) "
            "VALUES (:id, :owner, :name, 'MedSecure', :prompt, 'daily', 'high', now(), now())",
            {"id": sid, "owner": owner, "name": name, "prompt": prompt}))
    for sid in (both, vuln_only):
        statements.append(("INSERT INTO watch_targets (id, scope_id, kind, value, created_at, updated_at) "
                           "VALUES (:id, :sid, 'keyword', 'openshift', now(), now())",
                           {"id": uuid.uuid4(), "sid": sid}))
    statements.append(("INSERT INTO scope_recipients (scope_id, email, name, added_at, added_by_email) "
                       "VALUES (:sid, 'soc@medsecure.example', 'SOC', now(), '')", {"sid": both}))
    asyncio.run(_sql(statements))

    _alembic("upgrade", "head")

    rows = asyncio.run(_sql([], fetch=(
        "SELECT s.name, s.kind, s.threat_prompt, s.threat_digest_frequency, s.digest_enabled, "
        "s.digest_severity_min, s.owner_id, "
        "(SELECT count(*) FROM watch_targets t WHERE t.scope_id = s.id), "
        "(SELECT string_agg(email, ',') FROM scope_recipients r WHERE r.scope_id = s.id) "
        "FROM scopes s ORDER BY s.name")))
    got = {r[0]: r[1:] for r in rows}
    assert got["Both"] == ("vuln", "", "daily", True, "high", owner, 1, "soc@medsecure.example")
    assert got["Both — threats"] == ("threat", "ransomware", "daily", False, "high", owner, 0,
                                     "soc@medsecure.example")
    assert got["Threats"][:2] == ("threat", "phishing")
    assert got["Vulns"][0] == "vuln"
    assert len(got) == 4

    _alembic("downgrade", "015_scope_owner_set_null")
    _alembic("upgrade", "head")


async def _schema_at_016() -> None:
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import create_async_engine
    from src.models import Base
    engine = create_async_engine(PG_URL)
    try:
        async with engine.begin() as conn:
            await conn.execute(text("DROP SCHEMA public CASCADE"))
            await conn.execute(text("CREATE SCHEMA public"))
            await conn.run_sync(Base.metadata.create_all)
            await conn.execute(text("DROP TABLE scope_findings"))                        # 019
            await conn.execute(text("ALTER TABLE alert_statuses DROP COLUMN auto_closed_by"))  # 018
            await conn.execute(text("ALTER TABLE watch_targets DROP COLUMN origin"))
    finally:
        await engine.dispose()


def test_017_the_technologies_of_a_contextual_watch_were_extracted(monkeypatch):
    """Migration 017: the technologies of a contextual watch were derived
    from its context, every other one was added by hand."""
    monkeypatch.setenv("DATABASE_URL", PG_URL)
    asyncio.run(_schema_at_016())
    _alembic("stamp", "016_scope_vuln_context")
    owner, ctx, vuln = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    statements = [("INSERT INTO users (id, email, provider, provider_id, role) "
                   "VALUES (:id, 'ciso@medsecure.example', 'local', 'ciso', 'user')", {"id": owner})]
    for sid, kind in ((ctx, "contextual"), (vuln, "vuln")):
        statements.append(("INSERT INTO scopes (id, owner_id, name, description, kind, created_at, updated_at) "
                           "VALUES (:id, :owner, :kind, 'MedSecure', :kind, now(), now())",
                           {"id": sid, "owner": owner, "kind": kind}))
        statements.append(("INSERT INTO watch_targets (id, scope_id, kind, value, created_at, updated_at) "
                           "VALUES (:id, :sid, 'keyword', 'openshift', now(), now())",
                           {"id": uuid.uuid4(), "sid": sid}))
    asyncio.run(_sql(statements))

    _alembic("upgrade", "head")
    rows = asyncio.run(_sql([], fetch=(
        "SELECT s.kind, t.origin FROM watch_targets t JOIN scopes s ON s.id = t.scope_id ORDER BY s.kind")))
    assert [tuple(r) for r in rows] == [("contextual", "extracted"), ("vuln", "manual")]

    # Downgrade: an excluded technology would come back as an active one.
    asyncio.run(_sql([("UPDATE watch_targets SET origin = 'excluded', enabled = false "
                       "WHERE scope_id = :sid", {"sid": ctx})]))
    _alembic("downgrade", "016_scope_vuln_context")
    rows = asyncio.run(_sql([], fetch="SELECT count(*) FROM watch_targets"))
    assert rows[0][0] == 1
    _alembic("upgrade", "head")


def test_018_an_automatic_dismissal_names_its_watch(monkeypatch):
    """Migration 018: ``alert_statuses.auto_closed_by``, cleared when the
    watch is deleted."""
    monkeypatch.setenv("DATABASE_URL", PG_URL)
    asyncio.run(_schema_at_016())
    _alembic("stamp", "016_scope_vuln_context")
    _alembic("upgrade", "head")
    owner, scope, alert = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    asyncio.run(_sql([
        ("INSERT INTO users (id, email, provider, provider_id, role) "
         "VALUES (:id, 'ciso@medsecure.example', 'local', 'ciso', 'user')", {"id": owner}),
        ("INSERT INTO scopes (id, owner_id, name, description, kind, created_at, updated_at) "
         "VALUES (:id, :owner, 'Ctx', '', 'contextual', now(), now())", {"id": scope, "owner": owner}),
        ("INSERT INTO alerts (id, source, external_id, title, summary, severity, cvss_vector, kev_listed, "
         "references_json, affected_json, raw_json, ingested_at) VALUES (:id, 'nvd', 'CVE-2026-1', 't', '', "
         "'high', '', false, '[]', '[]', '{}', now())", {"id": alert}),
        ("INSERT INTO alert_statuses (alert_id, user_id, status, note, auto_closed_by, updated_at) "
         "VALUES (:a, :u, 'dismissed', 'n/a', :s, now())", {"a": alert, "u": owner, "s": scope}),
        ("DELETE FROM scopes WHERE id = :s", {"s": scope}),
    ]))
    rows = asyncio.run(_sql([], fetch="SELECT status, auto_closed_by FROM alert_statuses"))
    assert [tuple(r) for r in rows] == [("dismissed", None)]
    _alembic("downgrade", "017_target_origin")
    _alembic("upgrade", "head")


def test_019_findings_follow_their_watch_and_outlive_their_alert(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", PG_URL)
    asyncio.run(_schema_at_016())
    _alembic("stamp", "016_scope_vuln_context")
    _alembic("upgrade", "head")
    owner, scope, alert, finding = uuid.uuid4(), uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    asyncio.run(_sql([
        ("INSERT INTO users (id, email, provider, provider_id, role) "
         "VALUES (:id, 'ciso@medsecure.example', 'local', 'ciso', 'user')", {"id": owner}),
        ("INSERT INTO scopes (id, owner_id, name, description, kind, created_at, updated_at) "
         "VALUES (:id, :owner, 'Ctx', '', 'contextual', now(), now())", {"id": scope, "owner": owner}),
        ("INSERT INTO alerts (id, source, external_id, title, summary, severity, cvss_vector, kev_listed, "
         "references_json, affected_json, raw_json, ingested_at) VALUES (:id, 'nvd', 'CVE-2026-1', 't', '', "
         "'high', '', false, '[]', '[]', '{}', now())", {"id": alert}),
        ("INSERT INTO scope_findings (id, scope_id, text, alert_id, created_at, updated_at) "
         "VALUES (:id, :s, 'XML import unused.', :a, now(), now())", {"id": finding, "s": scope, "a": alert}),
        ("DELETE FROM alerts WHERE id = :a", {"a": alert}),
    ]))
    rows = asyncio.run(_sql([], fetch="SELECT text, alert_id, created_by_email FROM scope_findings"))
    assert [tuple(r) for r in rows] == [("XML import unused.", None, "")]
    asyncio.run(_sql([("DELETE FROM scopes WHERE id = :s", {"s": scope})]))
    rows = asyncio.run(_sql([], fetch="SELECT count(*) FROM scope_findings"))
    assert rows[0][0] == 0
    _alembic("downgrade", "018_alert_status_auto_closed")
    _alembic("upgrade", "head")
