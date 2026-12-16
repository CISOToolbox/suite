"""Contextual vulnerability watch: a watch of kind "contextual" describes
its environment in Markdown, the AI derives the technologies to watch from
it, judges each matched alert in it, and the digest and the triage use its
verdict. The other kinds keep to their own fields.
"""
import asyncio
import html
import json
import os
import pathlib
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

from src import analysis, digest  # noqa: E402
from src.models import (  # noqa: E402
    Alert, AlertAnalysis, AlertMatch, AlertStatus, Base, Scope, User, WatchTarget,
)
from src.routes import alerts as alert_routes, scopes  # noqa: E402

_ROOT = pathlib.Path(__file__).resolve().parents[2]
_CONTEXT = ("Telemonitoring servers not exposed to the Internet, administration through a "
            "VPN only. No XML import feature in use.")


@compiles(JSONB, "sqlite")
def _jsonb_on_sqlite(_type, _compiler, **_kw):
    return "JSON"


def _run(coro):
    return asyncio.run(coro)


async def _session():
    engine = create_async_engine("sqlite+aiosqlite://", poolclass=StaticPool,
                                 connect_args={"check_same_thread": False})

    @event.listens_for(engine.sync_engine, "connect")
    def _fks(dbapi_conn, _record):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    names = ("users", "scopes", "scope_recipients", "watch_targets", "alerts",
             "alert_matches", "alert_statuses", "alert_analyses", "scope_findings")
    async with engine.begin() as conn:
        await conn.run_sync(lambda c: Base.metadata.create_all(
            c, tables=[Base.metadata.tables[n] for n in names]))
    return async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)()


class _Llm:
    """Stands in for the provider: records each call, answers ``reply``."""

    def __init__(self, reply):
        self.reply = reply
        self.calls = []

    async def __call__(self, _db, system, user_prompt, provider, model, max_tokens, **_kw):
        self.calls.append({"system": system, "user": json.loads(user_prompt)})
        return json.dumps(self.reply)


_VERDICT = {"executive_summary": "XML parser flaw.", "contextual_impact": "not_applicable",
            "decision": "no_action", "justification": "The XML import is not used.",
            "mitigation": "none published", "deadline": "", "verification": "",
            "confidence": "high"}


@pytest.fixture
def llm(monkeypatch):
    fake = _Llm(dict(_VERDICT))
    monkeypatch.setattr(analysis, "call_llm_text", fake)

    async def _provider(_db):
        return "anthropic", "test-model"
    monkeypatch.setattr(analysis, "_runtime_provider_model", _provider)
    return fake


async def _world(db, context=_CONTEXT):
    """A scope watching two technologies, an alert matched by the first."""
    owner = User(id=uuid.uuid4(), email="ciso@medsecure.example", name="CISO",
                 provider="local", provider_id="ciso", role="user")
    scope = Scope(id=uuid.uuid4(), owner_id=owner.id, name="Telemonitoring",
                  description="", kind="contextual", vuln_context=context)
    parser = WatchTarget(id=uuid.uuid4(), scope_id=scope.id, kind="keyword", value="libxml2",
                         label="XML parser")
    proxy = WatchTarget(id=uuid.uuid4(), scope_id=scope.id, kind="keyword", value="caddy",
                        label="Reverse proxy")
    alert = Alert(id=uuid.uuid4(), source="nvd", external_id="CVE-2026-1000",
                  title="libxml2 XXE", summary="An XXE in libxml2.", severity="high",
                  cvss_score=8.1, cvss_vector="", kev_listed=False,
                  references_json=[], affected_json=[], raw_json={})
    for rows in ([owner, alert], [scope], [parser, proxy]):   # no relationships: FK order by hand
        db.add_all(rows)
        await db.flush()
    db.add(AlertMatch(id=uuid.uuid4(), alert_id=alert.id, target_id=parser.id,
                      scope_id=scope.id, match_kind="keyword", match_value="libxml2"))
    await db.commit()
    return SimpleNamespace(owner=owner, scope=scope, parser=parser, proxy=proxy, alert=alert)


# ── The prompt ──────────────────────────────────────────────────

@pytest.mark.parametrize("language, rule", [
    ("en", "Use the whole\ncontext, not only what it says about the matched technology"),
    ("fr", "Tiens compte de tout le\ncontexte, pas seulement de ce qu'il dit de la technologie touchée"),
])
def test_the_ai_gets_the_context_and_every_technology(llm, language, rule):
    async def go():
        db = await _session()
        w = await _world(db)
        await analysis.generate_or_get_contextual(db, w.alert, w.scope, None, language=language)
    _run(go())
    call, = llm.calls
    assert rule in call["system"]
    assert call["user"]["implementation_context"] == _CONTEXT
    assert call["user"]["advisory"]["id"] == "CVE-2026-1000"
    techs = {t["value"]: t["matched"] for t in call["user"]["watched_technologies"]}
    assert techs == {"libxml2": True, "caddy": False}


def test_the_verdict_is_stored_on_a_row_of_the_scope(llm):
    async def go():
        db = await _session()
        w = await _world(db)
        row = await analysis.generate_or_get_contextual(db, w.alert, w.scope, None)
        return w, row
    w, row = _run(go())
    assert row.scope_id == w.scope.id
    assert row.sections["contextual_impact"] == "not_applicable"
    assert row.sections["decision"] == "no_action"
    assert row.sections["justification"] == "The XML import is not used."


@pytest.mark.parametrize("impact, decision", [("critical", "maybe"), ("", ""), (None, None)])
def test_a_verdict_off_its_list_asks_for_a_check(llm, impact, decision):
    llm.reply.update(contextual_impact=impact, decision=decision)

    async def go():
        db = await _session()
        w = await _world(db)
        return await analysis.generate_or_get_contextual(db, w.alert, w.scope, None)
    row = _run(go())
    assert (row.sections["contextual_impact"], row.sections["decision"]) == ("to_verify", "to_verify")


def test_an_unparsable_reply_asks_for_a_check(llm, monkeypatch):
    async def prose(*_a, **_k):
        return "I think it is fine."
    monkeypatch.setattr(analysis, "call_llm_text", prose)

    async def go():
        db = await _session()
        w = await _world(db)
        return await analysis.generate_or_get_contextual(db, w.alert, w.scope, None)
    row = _run(go())
    assert row.sections["decision"] == "to_verify"
    assert row.sections["executive_summary"] == "I think it is fine."


# ── The cache ───────────────────────────────────────────────────

def test_cached_until_the_context_or_the_technologies_change(llm):
    async def go():
        db = await _session()
        w = await _world(db)
        first = await analysis.generate_or_get_contextual(db, w.alert, w.scope, None)
        again = await analysis.generate_or_get_contextual(db, w.alert, w.scope, None)
        assert again.id == first.id and len(llm.calls) == 1

        w.scope.vuln_context = _CONTEXT + " The XML import is now in use."
        await db.commit()
        await analysis.generate_or_get_contextual(db, w.alert, w.scope, None)
        assert len(llm.calls) == 2

        db.add(WatchTarget(id=uuid.uuid4(), scope_id=w.scope.id, kind="keyword", value="postgresql"))
        await db.commit()
        await analysis.generate_or_get_contextual(db, w.alert, w.scope, None)
        assert len(llm.calls) == 3

        w.proxy.enabled = False
        await db.commit()
        await analysis.generate_or_get_contextual(db, w.alert, w.scope, None)
        assert len(llm.calls) == 4
    _run(go())


def test_two_scopes_with_the_same_context_each_get_their_analysis(llm):
    async def go():
        db = await _session()
        w = await _world(db)
        twin = Scope(id=uuid.uuid4(), owner_id=w.owner.id, name="Twin", description="",
                     kind="contextual", vuln_context=_CONTEXT)
        db.add(twin)
        await db.flush()
        for value, label in (("libxml2", "XML parser"), ("caddy", "Reverse proxy")):
            target = WatchTarget(id=uuid.uuid4(), scope_id=twin.id, kind="keyword", value=value, label=label)
            db.add(target)
            await db.flush()
            if value == "libxml2":
                db.add(AlertMatch(id=uuid.uuid4(), alert_id=w.alert.id, target_id=target.id,
                                  scope_id=twin.id, match_kind="keyword", match_value=value))
        await db.commit()
        mine = await analysis.generate_or_get_contextual(db, w.alert, w.scope, None)
        theirs = await analysis.generate_or_get_contextual(db, w.alert, twin, None)
        assert {mine.scope_id, theirs.scope_id} == {w.scope.id, twin.id}
        assert len(llm.calls) == 2
    _run(go())


def test_force_replaces_the_cached_analysis(llm):
    async def go():
        db = await _session()
        w = await _world(db)
        first = await analysis.generate_or_get_contextual(db, w.alert, w.scope, None)
        llm.reply["justification"] = "Second opinion."
        second = await analysis.generate_or_get_contextual(db, w.alert, w.scope, None, force=True)
        generic = await analysis.generate_or_get(db, w.alert, None)
        again = await analysis.generate_or_get(db, w.alert, None, force=True)
        rows = (await db.execute(select(AlertAnalysis))).scalars().all()
        assert second.id != first.id and second.sections["justification"] == "Second opinion."
        assert again.id != generic.id
        assert {r.id for r in rows} == {second.id, again.id}
    _run(go())


def test_generic_and_contextual_analyses_stay_apart(llm):
    async def go():
        db = await _session()
        w = await _world(db)
        contextual = await analysis.generate_or_get_contextual(db, w.alert, w.scope, None)
        generic = await analysis.generate_or_get(db, w.alert, None)
        assert generic.id != contextual.id and generic.scope_id is None
        assert len(llm.calls) == 2
        assert "implementation_context" not in llm.calls[1]["user"]
        assert (await analysis.cached_contextual(db, w.alert, w.scope, "en")).id == contextual.id
    _run(go())


# ── The routes ──────────────────────────────────────────────────

def _caller(user, ai="true", role="user"):
    return SimpleNamespace(id=user.id, email=user.email, name="", role=role, ai_enabled=ai)


@pytest.fixture
def quiet(monkeypatch):
    async def _noop(*_a, **_k):
        return None
    monkeypatch.setattr(alert_routes, "log_action", _noop)
    monkeypatch.setattr(scopes, "log_action", _noop)


def test_contextual_analysis_on_demand(llm, quiet):
    async def go():
        db = await _session()
        w = await _world(db)
        caller = _caller(w.owner)
        assert await alert_routes.get_alert_analysis(w.alert.id, "en", w.scope.id, caller, db) is None
        made = await alert_routes.analyze_alert(w.alert.id, None, "en", w.scope.id, False, caller, db)
        got = await alert_routes.get_alert_analysis(w.alert.id, "en", w.scope.id, caller, db)
        detail = await alert_routes.get_alert(w.alert.id, caller, db)
        return w, made, got, detail
    w, made, got, detail = _run(go())
    assert made.scope_id == w.scope.id and got.content_hash == made.content_hash
    assert made.sections["decision"] == "no_action"
    assert detail.context_scope_ids == [w.scope.id]


def test_analysis_needs_ai_access_admins_included(llm, quiet):
    async def go():
        db = await _session()
        w = await _world(db)
        with pytest.raises(HTTPException) as e:
            await alert_routes.analyze_alert(w.alert.id, None, "en", w.scope.id, False,
                                             _caller(w.owner, ai="false"), db)
        assert e.value.status_code == 403
        await alert_routes.analyze_alert(w.alert.id, None, "en", w.scope.id, False,
                                         _caller(w.owner, ai="false", role="admin"), db)
    _run(go())
    assert len(llm.calls) == 1


@pytest.mark.parametrize("case", ["no_context", "not_contextual", "not_visible", "not_matched", "unknown"])
def test_contextual_analysis_of_another_scope_is_not_found(llm, quiet, case):
    async def go():
        db = await _session()
        w = await _world(db)
        caller = _caller(w.owner)
        scope_id = w.scope.id
        if case == "no_context":
            w.scope.vuln_context = ""
        elif case == "not_contextual":
            w.scope.kind = "vuln"
        elif case == "not_visible":
            stranger = User(id=uuid.uuid4(), email="other@medsecure.example", name="",
                            provider="local", provider_id="other", role="user")
            db.add(stranger)
            await db.flush()
            other = Scope(id=uuid.uuid4(), owner_id=stranger.id, name="Other",
                          description="", kind="contextual", vuln_context=_CONTEXT)
            db.add(other)
            await db.flush()
            theirs = WatchTarget(id=uuid.uuid4(), scope_id=other.id, kind="keyword", value="libxml2")
            db.add(theirs)
            await db.flush()
            db.add(AlertMatch(id=uuid.uuid4(), alert_id=w.alert.id, target_id=theirs.id,
                              scope_id=other.id, match_kind="keyword", match_value="libxml2"))
            scope_id = other.id
        elif case == "not_matched":
            other = Scope(id=uuid.uuid4(), owner_id=w.owner.id, name="Other",
                          description="", kind="contextual", vuln_context=_CONTEXT)
            db.add(other)
            scope_id = other.id
        else:
            scope_id = uuid.uuid4()
        await db.commit()
        for call in (alert_routes.get_alert_analysis(w.alert.id, "en", scope_id, caller, db),
                     alert_routes.analyze_alert(w.alert.id, None, "en", scope_id, False, caller, db)):
            with pytest.raises(HTTPException) as e:
                await call
            assert e.value.status_code == 404
        if case in ("no_context", "not_contextual"):
            assert (await alert_routes.get_alert(w.alert.id, caller, db)).context_scope_ids == []
    _run(go())
    assert llm.calls == []


def test_closing_with_the_justification_is_traced(llm, quiet, monkeypatch):
    """Allowed only as a dismissal standing on the current contextual
    analysis of a scope the caller sees, which proposes no action; traced."""
    logged = []

    async def log(_db, _user, _request, action, target, details):
        logged.append((action, details))
    monkeypatch.setattr(alert_routes, "log_action", log)

    def body(status="dismissed", scope_id=None):
        return alert_routes.AlertStatusUpdate(status=status, note="Edited justification.",
                                              from_analysis=True, analysis_scope_id=scope_id)

    async def refused(db, w, caller, update):
        with pytest.raises(HTTPException) as e:
            await alert_routes.update_alert_status(w.alert.id, update, None, caller, db)
        assert e.value.status_code == 422

    async def go():
        db = await _session()
        w = await _world(db)
        caller = _caller(w.owner)
        await refused(db, w, caller, body(scope_id=w.scope.id))          # no analysis yet
        await analysis.generate_or_get_contextual(db, w.alert, w.scope, None)
        await refused(db, w, caller, body())                              # no scope named
        await refused(db, w, caller, body(status="ack", scope_id=w.scope.id))
        await refused(db, w, caller, body(scope_id=uuid.uuid4()))
        w.scope.vuln_context = _CONTEXT + " The XML import is now used."   # the verdict is stale
        await db.commit()
        await refused(db, w, caller, body(scope_id=w.scope.id))
        w.scope.vuln_context = _CONTEXT
        await db.commit()
        await alert_routes.update_alert_status(w.alert.id, body(scope_id=w.scope.id), None, caller, db)
        return w, (await db.execute(select(AlertStatus))).scalar_one()
    w, row = _run(go())
    assert (row.status, row.note) == ("dismissed", "Edited justification.")
    assert logged == [("alert.status", {"status": "dismissed", "from_analysis": True,
                                        "analysis_scope_id": str(w.scope.id)})]


# ── The scope's context needs AI access ─────────────────────────

def test_setting_the_context_needs_ai_access(quiet, monkeypatch):
    monkeypatch.setattr(scopes, "require_edit_role", lambda _u: None)

    async def go():
        db = await _session()
        w = await _world(db, context="")
        no_ai = _caller(w.owner, ai="false")
        with pytest.raises(HTTPException) as e:
            await scopes.update_scope(w.scope.id, scopes.ScopeUpdate(vuln_context=_CONTEXT), None, no_ai, db)
        assert e.value.status_code == 403
        with pytest.raises(HTTPException) as e:
            await scopes.create_scope(scopes.ScopeCreate(name="New", kind="contextual", vuln_context=_CONTEXT),
                                      None, no_ai, db)
        assert e.value.status_code == 403
        done = await scopes.update_scope(w.scope.id, scopes.ScopeUpdate(vuln_context=_CONTEXT), None,
                                         _caller(w.owner), db)
        assert done.vuln_context == _CONTEXT
        # Unchanged, without AI access: allowed.
        await scopes.update_scope(w.scope.id, scopes.ScopeUpdate(vuln_context=_CONTEXT), None, no_ai, db)
    _run(go())


# ── The digest ──────────────────────────────────────────────────

def _group(ref, risk):
    day = datetime(2026, 12, 1, tzinfo=timezone.utc)
    return SimpleNamespace(
        primary=SimpleNamespace(id=uuid.uuid4(), source="nvd", external_id=ref,
                                title=f"Flaw {ref}", summary="A flaw."),
        severity="high", kev_listed=False, ransomware_known=False,
        urgency="PATCH_THIS_WEEK", risk_score=risk, max_cvss=8.0, max_epss=None,
        sources=["nvd"], cve_id=ref,
        timeline=SimpleNamespace(nvd_published=day, kev_date_added=None, patch_lag_days=None,
                                 ransomware_label=""),
    )


def _verdict(impact, justification=""):
    return SimpleNamespace(sections={"contextual_impact": impact, "decision": "act",
                                     "justification": justification})


def test_a_kev_listed_alert_keeps_its_card_even_not_applicable():
    exploited = _group("CVE-2026-0009", 50)
    exploited.kev_listed = True
    page = html.unescape(digest.render_vuln_digest_html(
        "MedSecure", [exploited], {exploited.primary.id: _verdict("not_applicable", "Not deployed.")}))
    assert "Critical vulnerabilities (1)" in page and "Not applicable in your context" not in page


def test_digest_sorts_by_impact_and_lists_the_not_applicable_ones_last():
    low, na, high, verify = (_group(f"CVE-2026-000{i}", 90 - i) for i in range(4))
    analyses = {low.primary.id: _verdict("low"), na.primary.id: _verdict("not_applicable", "Not deployed."),
                high.primary.id: _verdict("high"), verify.primary.id: _verdict("to_verify")}
    page = html.unescape(digest.render_vuln_digest_html("MedSecure", [low, na, high, verify], analyses))
    order = [page.index(f"Flaw {g.cve_id}") for g in (high, verify, low, na)]
    assert order == sorted(order)
    assert "Critical vulnerabilities (3)" in page
    assert "Not applicable in your context (1)" in page
    assert page.index("Not applicable in your context") < page.index("Flaw CVE-2026-0001")
    assert "Not deployed." in page and "Impact in your context" in page


def test_digest_without_context_is_unchanged():
    first, second = _group("CVE-2026-0001", 90), _group("CVE-2026-0002", 80)
    page = html.unescape(digest.render_vuln_digest_html("MedSecure", [second, first], {}))
    assert page.index("CVE-2026-0002") < page.index("CVE-2026-0001")
    assert "Not applicable" not in page and "Impact in your context" not in page


@pytest.mark.parametrize("context, contextual", [(_CONTEXT, True), ("", False), ("  ", False)])
def test_digest_asks_for_the_contextual_analysis_of_a_contextual_watch(monkeypatch, context, contextual):
    asked = []

    class _Session:
        async def __aenter__(self):
            return None

        async def __aexit__(self, *_a):
            return False

    async def generic(_db, alert, _user, force=False, language="en"):
        asked.append("generic")
        return SimpleNamespace(alert_id=alert.id)

    async def in_context(_db, alert, scope, _user, force=False, language="en"):
        asked.append(("contextual", scope.name))
        return SimpleNamespace(alert_id=alert.id)

    monkeypatch.setattr(digest, "async_session", _Session)
    monkeypatch.setattr(digest, "generate_or_get", generic)
    monkeypatch.setattr(digest, "generate_or_get_contextual", in_context)
    scope = SimpleNamespace(name="Telemonitoring", kind="contextual", vuln_context=context)
    _run(digest._build_analyses(None, [_group("CVE-2026-0001", 90)], scope))
    assert asked == ([("contextual", "Telemonitoring")] if contextual else ["generic"])


