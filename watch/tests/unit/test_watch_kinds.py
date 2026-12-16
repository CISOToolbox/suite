"""Kinds of watch (migration 016): a watch is a vulnerability watch
(technologies by hand), a threat watch (threat prompt) or a contextual watch
(Markdown context the AI derives the technologies from), fixed at creation.
Each kind keeps to its own fields and digest.
"""
import asyncio
import json
import os
import sys
import uuid
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from sqlalchemy import event, select
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.pool import StaticPool

os.environ.setdefault("MODULE_NAME", "watch")
os.environ.setdefault("JWT_SECRET", "test-secret")

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from src import context_extraction, digest  # noqa: E402
from src.models import Alert, AlertMatch, Base, Scope, User, WatchTarget  # noqa: E402
from src.routes import scopes, targets  # noqa: E402

_CONTEXT = "# Telemonitoring\n\nOpenShift 4.20 on bare metal, Keycloak for SSO. No Service Mesh."


@compiles(JSONB, "sqlite")
def _jsonb_on_sqlite(_type, _compiler, **_kw):
    return "JSON"


def _run(coro):
    return asyncio.run(coro)


_FACTORY = {}


async def _session():
    """A session on a fresh in-memory database; its factory is kept in
    _FACTORY["last"] for the background extraction."""
    engine = create_async_engine("sqlite+aiosqlite://", poolclass=StaticPool,
                                 connect_args={"check_same_thread": False})

    @event.listens_for(engine.sync_engine, "connect")
    def _fks(dbapi_conn, _record):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    names = ("users", "scopes", "scope_recipients", "watch_targets", "alerts", "alert_matches",
             "alert_statuses", "alert_analyses", "scope_findings")
    async with engine.begin() as conn:
        await conn.run_sync(lambda c: Base.metadata.create_all(
            c, tables=[Base.metadata.tables[n] for n in names]))
    _FACTORY["last"] = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    return _FACTORY["last"]()


async def _extract(scope_id, caller, db):
    """Start the extraction through the route and wait for it, as the
    screen does by polling."""
    started = await scopes.extract_products(scope_id, None, caller, db)
    assert started.context_extracting
    await asyncio.gather(*list(context_extraction._running))
    db.expire_all()
    return (await db.execute(select(WatchTarget).where(WatchTarget.scope_id == scope_id))).scalars().all()


def _caller(user, ai="true", role="user"):
    return SimpleNamespace(id=user.id, email=user.email, name="", role=role, ai_enabled=ai)


@pytest.fixture(autouse=True)
def quiet(monkeypatch):
    async def _noop(*_a, **_k):
        return None
    monkeypatch.setattr(scopes, "log_action", _noop)
    monkeypatch.setattr(targets, "log_action", _noop)
    monkeypatch.setattr(scopes, "require_edit_role", lambda _u: None)
    monkeypatch.setattr(targets, "require_edit_role", lambda _u: None)


async def _owner(db):
    owner = User(id=uuid.uuid4(), email="ciso@medsecure.example", name="CISO",
                 provider="local", provider_id="ciso", role="user")
    db.add(owner)
    await db.commit()
    return owner


# ── Fields by kind ──────────────────────────────────────────────

@pytest.mark.parametrize("kind, fields, ok", [
    ("vuln", {}, True),
    ("vuln", {"threat_prompt": "ransomware"}, False),
    ("vuln", {"vuln_context": _CONTEXT}, False),
    ("threat", {"threat_prompt": "ransomware"}, True),
    ("threat", {"vuln_context": _CONTEXT}, False),
    ("contextual", {"vuln_context": _CONTEXT}, True),
    ("contextual", {"threat_prompt": "ransomware"}, False),
])
def test_each_kind_keeps_to_its_fields(kind, fields, ok):
    async def go():
        db = await _session()
        caller = _caller(await _owner(db))
        body = scopes.ScopeCreate(name="MedSecure", kind=kind, **fields)
        if ok:
            made = await scopes.create_scope(body, None, caller, db)
            assert made.kind == kind
            update = scopes.ScopeUpdate(**{k: v + " (v2)" for k, v in fields.items()})
            await scopes.update_scope(made.id, update, None, caller, db)
            return
        with pytest.raises(HTTPException) as e:
            await scopes.create_scope(body, None, caller, db)
        assert e.value.status_code == 422
        base = {"vuln_context": _CONTEXT} if kind == "contextual" else {}
        made = await scopes.create_scope(scopes.ScopeCreate(name="MedSecure", kind=kind, **base), None, caller, db)
        with pytest.raises(HTTPException) as e:
            await scopes.update_scope(made.id, scopes.ScopeUpdate(**fields), None, caller, db)
        assert e.value.status_code == 422
    _run(go())


@pytest.mark.parametrize("given, kept", [
    ("4.20", ">=4.20,<4.21"), ("==2.14", ">=2.14,<2.15"), ("v4", ">=4,<5"), ("4.20.36", "4.20.36"),
    ("==4.20.36", "==4.20.36"), (">=2.4,<2.5", ">=2.4,<2.5"), ("", ""),
])
def test_a_bare_release_line_becomes_its_range(given, kept):
    reply = json.dumps({"products": [{"kind": "keyword", "value": "openshift", "version_constraint": given}]})
    assert context_extraction.parse_products(reply)[0]["version_constraint"] == kept


def test_keywords_differing_only_by_case_are_one():
    reply = json.dumps({"products": [{"kind": "keyword", "value": "Keycloak"},
                                     {"kind": "keyword", "value": "keycloak"}]})
    assert len(context_extraction.parse_products(reply)) == 1


@pytest.mark.parametrize("reply", ["Sorry, I cannot.", '{"products": [{"kind": "keyword", "value": "open',
                                   '{"products": []}'])
def test_a_reply_without_products_keeps_the_technologies(llm, monkeypatch, reply):
    async def go():
        db = await _session()
        owner, scope, _alert = await _contextual_watch(db)
        sid, caller = scope.id, _caller(owner)
        before = {t.value for t in await _extract(sid, caller, db)}
        scope = await db.get(Scope, sid)
        extracted = scope.context_extracted_hash
        scope.vuln_context = _CONTEXT + "\n- Grafana for dashboards"
        await db.commit()

        async def broken(*_a, **_k):
            return reply
        monkeypatch.setattr(context_extraction, "call_llm_text", broken)
        after = {t.value for t in await _extract(sid, caller, db)}
        assert after == before == {"openshift", "keycloak"}
        scope = await db.get(Scope, sid)
        assert scope.context_extracted_hash == extracted and context_extraction.products_stale(scope)
        assert scope.context_extraction_error.startswith("no technologies extracted")
        assert scope.context_extraction_started_at is None
    _run(go())


def test_a_contextual_watch_keeps_a_context():
    async def go():
        db = await _session()
        owner = await _owner(db)
        with pytest.raises(HTTPException) as e:
            await scopes.create_scope(scopes.ScopeCreate(name="W", kind="contextual"), None, _caller(owner), db)
        assert e.value.status_code == 422
        made = await scopes.create_scope(scopes.ScopeCreate(name="W", kind="contextual", vuln_context=_CONTEXT),
                                         None, _caller(owner), db)
        with pytest.raises(HTTPException) as e:
            await scopes.update_scope(made.id, scopes.ScopeUpdate(vuln_context="  "), None, _caller(owner), db)
        assert e.value.status_code == 422
    _run(go())


def test_a_backup_from_before_the_kinds_is_restored_as_the_migration_does():
    from src.scope_kinds import settle_legacy_scopes
    both, threat, vuln, current = (str(uuid.uuid4()) for _ in range(4))
    scopes_rows = [
        {"id": both, "name": "Both", "threat_prompt": "ransomware", "digest_enabled": True},
        {"id": threat, "name": "Threats", "threat_prompt": "phishing"},
        {"id": vuln, "name": "Vulns", "threat_prompt": " "},
        {"id": current, "name": "Contextual", "kind": "contextual", "threat_prompt": ""},
    ]
    targets_rows = [{"scope_id": both}, {"scope_id": vuln}]
    recipients_rows = [{"scope_id": both, "email": "soc@medsecure.example"}]
    got, recipients = settle_legacy_scopes(scopes_rows, targets_rows, recipients_rows)
    by_name = {r["name"]: r for r in got}
    assert by_name["Both"]["kind"] == "vuln" and by_name["Both"]["threat_prompt"] == ""
    split = by_name["Both — threats"]
    assert (split["kind"], split["threat_prompt"], split["digest_enabled"]) == ("threat", "ransomware", False)
    assert by_name["Threats"]["kind"] == "threat" and by_name["Vulns"]["kind"] == "vuln"
    assert by_name["Contextual"]["kind"] == "contextual"
    assert sorted(r["scope_id"] for r in recipients) == sorted([both, split["id"]])


def test_a_backup_from_before_the_origins_is_restored_as_the_migration_does():
    from src.scope_kinds import settle_legacy_targets
    ctx, vuln = str(uuid.uuid4()), str(uuid.uuid4())
    rows = settle_legacy_targets(
        [{"id": ctx, "kind": "contextual"}, {"id": vuln, "kind": "vuln"}],
        [{"scope_id": ctx, "value": "a"}, {"scope_id": vuln, "value": "b"},
         {"scope_id": ctx, "value": "c", "origin": "excluded"}])
    assert [r["origin"] for r in rows] == ["extracted", "manual", "excluded"]


def test_an_unknown_kind_is_refused():
    with pytest.raises(ValueError):
        scopes.ScopeCreate(name="MedSecure", kind="other")


def test_a_threat_watch_takes_no_technology():
    async def go():
        db = await _session()
        owner = await _owner(db)
        scope = Scope(id=uuid.uuid4(), owner_id=owner.id, name="W", description="", kind="threat")
        db.add(scope)
        await db.commit()
        with pytest.raises(HTTPException) as e:
            await targets.create_target(scope.id, targets.WatchTargetCreate(kind="keyword", value="openshift"),
                                        None, _caller(owner), db)
        assert e.value.status_code == 422
    _run(go())


# ── Digests by kind ─────────────────────────────────────────────

def _due_scope(kind):
    return SimpleNamespace(kind=kind, digest_enabled=True, digest_hour=7, digest_minute=0,
                           digest_timezone="UTC", threat_digest_enabled=True,
                           threat_digest_frequency="daily", threat_digest_weekday=0,
                           threat_digest_hour=7, threat_digest_minute=0, threat_digest_timezone="UTC",
                           threat_prompt="ransomware")


@pytest.mark.parametrize("kind, vuln, threat", [
    ("vuln", True, False), ("contextual", True, False), ("threat", False, True),
])
def test_each_kind_sends_its_own_digest(kind, vuln, threat):
    now = datetime(2026, 12, 15, 7, 1, tzinfo=timezone.utc)
    scope = _due_scope(kind)
    assert digest._is_due(scope, now) is vuln
    assert digest._is_threat_due(scope, now) is threat


@pytest.mark.parametrize("kind, asked", [("vuln", "threat"), ("threat", "vuln"), ("contextual", "threat")])
def test_a_forced_send_of_the_other_kind_is_refused(kind, asked):
    with pytest.raises(ValueError):
        _run(digest.force_send_digest_for_scope(None, _due_scope(kind), asked))


# ── Technologies derived from the context ───────────────────────

def test_the_reply_is_reduced_to_valid_distinct_products():
    reply = json.dumps({"products": [
        {"kind": "cpe", "value": "cpe:2.3:a:redhat:openshift_container_platform:*:*:*:*:*:*:*:*",
         "label": "OpenShift", "version_constraint": ">=4.20,<4.21"},
        {"kind": "keyword", "value": "Keycloak", "label": "Keycloak"},
        {"kind": "keyword", "value": "Keycloak", "label": "duplicate"},
        {"kind": "cpe", "value": "not a cpe"},
        {"kind": "shell", "value": "rm -rf /"},
        "junk",
    ]})
    got = context_extraction.parse_products("```json\n" + reply + "\n```")
    assert [(p["kind"], p["label"]) for p in got] == [("cpe", "OpenShift"), ("keyword", "Keycloak")]
    assert got[0]["version_constraint"] == ">=4.20,<4.21"
    for bad in ("No products here.", '{"products": [{"kind": "cpe", "value": "cpe:2.3:a:redhat:op', "[]"):
        with pytest.raises(context_extraction.ExtractionError):
            context_extraction.parse_products(bad)


class _Llm:
    def __init__(self, products):
        self.products = products
        self.calls = []

    async def __call__(self, _db, system, user_prompt, provider, model, max_tokens, **_kw):
        self.calls.append({"system": system, "user": user_prompt})
        return json.dumps({"products": self.products})


@pytest.fixture
def llm(monkeypatch):
    monkeypatch.setattr(context_extraction, "async_session", lambda: _FACTORY["last"]())
    fake = _Llm([{"kind": "keyword", "value": "openshift", "label": "OpenShift"},
                 {"kind": "keyword", "value": "keycloak", "label": "Keycloak"}])
    monkeypatch.setattr(context_extraction, "call_llm_text", fake)

    async def _provider(_db):
        return "anthropic", "test-model"
    monkeypatch.setattr(context_extraction, "_runtime_provider_model", _provider)
    return fake


async def _contextual_watch(db):
    owner = await _owner(db)
    scope = Scope(id=uuid.uuid4(), owner_id=owner.id, name="Telemonitoring", description="",
                  kind="contextual", vuln_context=_CONTEXT)
    alert = Alert(id=uuid.uuid4(), source="nvd", external_id="CVE-2026-2000", title="Keycloak flaw",
                  summary="A flaw in Keycloak.", severity="high", cvss_score=8.0, cvss_vector="",
                  kev_listed=False, references_json=[], affected_json=[], raw_json={})
    db.add_all([scope, alert])
    await db.commit()
    return owner, scope, alert


def test_the_context_becomes_the_watch_technologies(llm):
    async def go():
        db = await _session()
        owner, scope, alert = await _contextual_watch(db)
        sid, caller = scope.id, _caller(owner)
        assert context_extraction.products_stale(scope)
        made = await _extract(sid, caller, db)
        assert {t.value for t in made} == {"openshift", "keycloak"}
        assert llm.calls[0]["user"] == _CONTEXT.strip()
        scope = await db.get(Scope, sid)
        assert not context_extraction.products_stale(scope)
        assert scope.context_extraction_started_at is None and scope.context_extraction_error == ""
        # The new technologies are matched against recent alerts at once.
        matched = (await db.execute(select(AlertMatch.match_value))).scalars().all()
        assert matched == ["keycloak"]

        # The context changes: stale until extracted again; a product no
        # longer described goes, with its matches.
        scope.vuln_context = _CONTEXT.replace("Keycloak for SSO", "Okta for SSO")
        await db.commit()
        assert context_extraction.products_stale(scope)
        llm.products = [{"kind": "keyword", "value": "openshift", "label": "OpenShift"},
                        {"kind": "keyword", "value": "okta", "label": "Okta"}]
        again = await _extract(sid, caller, db)
        assert {t.value for t in again} == {"openshift", "okta"}
        assert (await db.execute(select(AlertMatch))).scalars().all() == []
        kept = next(t for t in again if t.value == "openshift")
        assert kept.id == next(t.id for t in made if t.value == "openshift")
    _run(go())


def test_a_running_extraction_is_not_started_twice(llm):
    async def go():
        db = await _session()
        owner, scope, _alert = await _contextual_watch(db)
        sid, caller = scope.id, _caller(owner)
        scope.context_extraction_started_at = datetime.now(timezone.utc)
        await db.commit()
        await scopes.extract_products(scope.id, None, caller, db)
        assert not context_extraction._running and llm.calls == []
        # One that started long ago was killed by a restart: it no longer counts.
        scope.context_extraction_started_at = datetime(2026, 1, 1, tzinfo=timezone.utc)
        await db.commit()
        assert not context_extraction.extraction_running(scope)
        await _extract(sid, caller, db)
        assert len(llm.calls) == 1
    _run(go())


@pytest.mark.parametrize("case", ["no_ai", "not_owner", "not_contextual", "no_context"])
def test_extraction_is_refused(llm, case):
    async def go():
        db = await _session()
        owner, scope, _alert = await _contextual_watch(db)
        caller = _caller(owner)
        status = 422
        if case == "no_ai":
            caller, status = _caller(owner, ai="false"), 403
        elif case == "not_owner":
            caller, status = SimpleNamespace(id=uuid.uuid4(), email="x@medsecure.example", name="",
                                             role="user", ai_enabled="true"), 403
        elif case == "not_contextual":
            scope.kind = "vuln"
        else:
            scope.vuln_context = ""
        await db.commit()
        with pytest.raises(HTTPException) as e:
            await scopes.extract_products(scope.id, None, caller, db)
        assert e.value.status_code == status
    _run(go())
    assert llm.calls == []


# ── Retouches by hand of a contextual watch (migration 017) ─────

def _by_value(rows):
    return {t.value: t for t in rows}


def test_the_extraction_keeps_the_retouches_by_hand(llm):
    """Edited, added or removed by hand: the next extraction changes none of it."""
    async def go():
        db = await _session()
        owner, scope, _alert = await _contextual_watch(db)
        sid, caller = scope.id, _caller(owner)
        made = _by_value(await _extract(sid, caller, db))
        assert {t.origin for t in made.values()} == {"extracted"}
        keycloak_id, openshift_id = made["keycloak"].id, made["openshift"].id

        await targets.update_target(sid, keycloak_id, targets.WatchTargetUpdate(version_constraint="==26.1"),
                                    None, caller, db)
        await targets.remove_target(sid, openshift_id, None, caller, db)
        await targets.create_target(sid, targets.WatchTargetCreate(kind="keyword", value="nginx", label="Nginx"),
                                    None, caller, db)

        llm.products = [{"kind": "keyword", "value": "openshift", "label": "OpenShift"},
                        {"kind": "keyword", "value": "keycloak", "label": "Keycloak IAM"},
                        {"kind": "keyword", "value": "okta", "label": "Okta"}]
        after = _by_value(await _extract(sid, caller, db))
        assert set(after) == {"openshift", "keycloak", "nginx", "okta"}
        # Removed by hand: still excluded, disabled.
        assert after["openshift"].origin == "excluded" and not after["openshift"].enabled
        # Edited by hand: neither its version nor its label is overwritten.
        assert after["keycloak"].origin == "manual"
        assert after["keycloak"].version_constraint == "==26.1" and after["keycloak"].label == "Keycloak"
        # Added by hand: kept although the context does not name it.
        assert after["nginx"].origin == "manual"
        assert after["okta"].origin == "extracted"

        # Restored: the next extraction derives it again.
        await targets.restore_target(sid, openshift_id, None, caller, db)
        assert openshift_id not in {t.id for t in await _extract(sid, caller, db) if t.origin == "excluded"}
        again = _by_value(await _extract(sid, caller, db))
        assert again["openshift"].origin == "extracted" and again["openshift"].enabled
    _run(go())


def test_an_excluded_technology_loses_its_matches_and_can_be_added_back(llm):
    async def go():
        db = await _session()
        owner, scope, _alert = await _contextual_watch(db)
        sid, caller = scope.id, _caller(owner)
        made = _by_value(await _extract(sid, caller, db))
        assert (await db.execute(select(AlertMatch))).scalars().all()          # keycloak matched
        await targets.remove_target(sid, made["keycloak"].id, None, caller, db)
        assert (await db.execute(select(AlertMatch))).scalars().all() == []
        for bad in (lambda: targets.update_target(sid, made["keycloak"].id, targets.WatchTargetUpdate(label="x"),
                                                  None, caller, db),
                    lambda: targets.remove_target(sid, made["keycloak"].id, None, caller, db)):
            with pytest.raises(HTTPException) as e:
                await bad()
            assert e.value.status_code == 422
        # Added back by hand: the same row, the owner's now, matched again.
        back = await targets.create_target(sid, targets.WatchTargetCreate(kind="keyword", value="keycloak"),
                                           None, caller, db)
        assert back.id == made["keycloak"].id and back.origin == "manual" and back.enabled
        assert (await db.execute(select(AlertMatch.match_value))).scalars().all() == ["keycloak"]
    _run(go())


def test_a_new_value_rekeys_the_technology_and_excludes_the_derived_one(llm):
    async def go():
        db = await _session()
        owner, scope, _alert = await _contextual_watch(db)
        sid, caller = scope.id, _caller(owner)
        made = _by_value(await _extract(sid, caller, db))
        out = await targets.update_target(
            sid, made["openshift"].id, targets.WatchTargetUpdate(kind="cpe",
                value="cpe:2.3:a:redhat:openshift_container_platform:*:*:*:*:*:*:*:*"), None, caller, db)
        assert out.kind == "cpe" and out.origin == "manual"
        rows = _by_value((await db.execute(select(WatchTarget))).scalars().all())
        # The extraction would bring the old key back: it is excluded.
        assert rows["openshift"].origin == "excluded"
        after = _by_value(await _extract(sid, caller, db))
        assert after["openshift"].origin == "excluded"
        assert after["cpe:2.3:a:redhat:openshift_container_platform:*:*:*:*:*:*:*:*"].origin == "manual"
        # Re-keyed onto a technology already there: refused.
        with pytest.raises(HTTPException) as e:
            await targets.update_target(sid, out.id, targets.WatchTargetUpdate(kind="keyword", value="keycloak"),
                                        None, caller, db)
        assert e.value.status_code == 409
    _run(go())


def test_the_matches_follow_a_new_value(llm):
    async def go():
        db = await _session()
        owner, scope, _alert = await _contextual_watch(db)
        sid, caller = scope.id, _caller(owner)
        made = _by_value(await _extract(sid, caller, db))
        await targets.update_target(sid, made["openshift"].id, targets.WatchTargetUpdate(value="keycloak flaw"),
                                    None, caller, db)
        values = sorted((await db.execute(select(AlertMatch.match_value))).scalars().all())
        assert values == ["keycloak", "keycloak flaw"]
    _run(go())


def test_a_vulnerability_watch_deletes_for_good():
    async def go():
        db = await _session()
        owner = await _owner(db)
        scope = Scope(id=uuid.uuid4(), owner_id=owner.id, name="W", description="", kind="vuln")
        db.add(scope)
        await db.commit()
        sid, caller = scope.id, _caller(owner)
        made = await targets.create_target(sid, targets.WatchTargetCreate(kind="keyword", value="openshift"),
                                           None, caller, db)
        assert made.origin == "manual"
        await targets.remove_target(sid, made.id, None, caller, db)
        assert (await db.execute(select(WatchTarget))).scalars().all() == []
        made = await targets.create_target(sid, targets.WatchTargetCreate(kind="keyword", value="openshift"),
                                           None, caller, db)
        with pytest.raises(HTTPException) as e:
            await targets.restore_target(sid, made.id, None, caller, db)
        assert e.value.status_code == 422
        # A vulnerability watch has no extraction: an edit leaves it "manual".
        out = await targets.update_target(sid, made.id, targets.WatchTargetUpdate(value="openshift 4"),
                                          None, caller, db)
        assert out.value == "openshift 4" and out.origin == "manual"
        assert [t.value for t in (await db.execute(select(WatchTarget))).scalars().all()] == ["openshift 4"]
    _run(go())
