"""A contextual watch judges its alerts on its own and acts on the verdicts
(src/context_triage.py, migration 018): the most serious first, a few per
pass; an alert found not applicable is dismissed for the users who never
triaged it and see it only through such watches, and untriaged again when
the verdict no longer holds; the alerts list puts the most pressing first.
"""
import asyncio
import json
import os
import sys
import uuid
from types import SimpleNamespace

import pytest
from sqlalchemy import event, select
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.pool import StaticPool

os.environ.setdefault("MODULE_NAME", "watch")
os.environ.setdefault("JWT_SECRET", "test-secret")

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from src import analysis, context_triage  # noqa: E402
from src.models import (  # noqa: E402
    Alert, AlertAnalysis, AlertMatch, AlertStatus, Base, Scope, ScopeRecipient, User, WatchTarget,
)
from src.routes import alerts as alert_routes  # noqa: E402

_CONTEXT = "Telemonitoring servers, administration through a VPN only. No XML import feature in use."


@compiles(JSONB, "sqlite")
def _jsonb_on_sqlite(_type, _compiler, **_kw):
    return "JSON"


def _run(coro):
    return asyncio.run(coro)


async def _factory():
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
    return async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)


def _verdict(impact, decision, justification=""):
    return {"executive_summary": "", "contextual_impact": impact, "decision": decision,
            "justification": justification, "mitigation": "", "deadline": "", "verification": ""}


class _Llm:
    """Answers, for each alert (by its id in the prompt), the verdict set in
    ``verdicts``; not applicable by default. Records the order of the calls."""

    def __init__(self):
        self.verdicts = {}
        self.calls = []
        self.fail = False

    async def __call__(self, _db, system, user_prompt, provider, model, max_tokens, **_kw):
        if self.fail:
            raise RuntimeError("no AI configured")
        ext = json.loads(user_prompt)["advisory"]["id"]
        self.calls.append(ext)
        return json.dumps(self.verdicts.get(ext, _verdict("not_applicable", "no_action", "XML import unused.")))


@pytest.fixture
def world(monkeypatch):
    """A contextual watch of the CISO, shared with the SOC; three alerts it
    matches, of rising seriousness."""
    llm = _Llm()
    monkeypatch.setattr(analysis, "call_llm_text", llm)

    async def _provider(_db):
        return "anthropic", "test-model"
    monkeypatch.setattr(analysis, "_runtime_provider_model", _provider)

    async def build():
        factory = await _factory()
        monkeypatch.setattr(context_triage, "async_session", factory)
        db = factory()
        ciso = User(id=uuid.uuid4(), email="ciso@medsecure.example", name="CISO",
                    provider="local", provider_id="ciso", role="user")
        soc = User(id=uuid.uuid4(), email="soc@medsecure.example", name="SOC",
                   provider="local", provider_id="soc", role="user")
        scope = Scope(id=uuid.uuid4(), owner_id=ciso.id, name="Telemonitoring", description="",
                      kind="contextual", vuln_context=_CONTEXT)
        target = WatchTarget(id=uuid.uuid4(), scope_id=scope.id, kind="keyword", value="libxml2",
                             origin="extracted")
        alerts = [Alert(id=uuid.uuid4(), source="nvd", external_id=ext, title=ext, summary="libxml2",
                        severity="high", cvss_score=cvss, cvss_vector="", kev_listed=kev,
                        references_json=[], affected_json=[], raw_json={})
                  for ext, cvss, kev in (("CVE-LOW", 4.0, False), ("CVE-HIGH", 9.8, False),
                                         ("CVE-KEV", 6.0, True))]
        for rows in ([ciso, soc, *alerts], [scope], [target]):
            db.add_all(rows)
            await db.flush()
        db.add(ScopeRecipient(scope_id=scope.id, email="soc@medsecure.example", name="SOC",
                              added_by_email="ciso@medsecure.example"))
        for a in alerts:
            db.add(AlertMatch(id=uuid.uuid4(), alert_id=a.id, target_id=target.id, scope_id=scope.id,
                              match_kind="keyword", match_value="libxml2"))
        await db.commit()
        return SimpleNamespace(db=db, ciso=ciso, soc=soc, scope=scope, target=target,
                               alerts={a.external_id: a for a in alerts}, llm=llm)
    return build


async def _statuses(db):
    # Written by the pass on its own session: read them fresh.
    rows = (await db.execute(select(AlertStatus, Alert.external_id)
                             .join(Alert, Alert.id == AlertStatus.alert_id)
                             .execution_options(populate_existing=True))).all()
    return {(ext, r.user_id): r for r, ext in rows}


def test_the_most_serious_alerts_are_judged_first_a_few_per_pass(world):
    async def go():
        w = await world()
        assert await context_triage.run_pass(max_analyses=2) == 2
        assert w.llm.calls == ["CVE-KEV", "CVE-HIGH"]
        assert await context_triage.run_pass(max_analyses=2) == 1
        assert w.llm.calls[-1] == "CVE-LOW"
        # Judged for the current alert, context and technologies: not again.
        assert await context_triage.run_pass() == 0
    _run(go())


def test_not_applicable_alerts_are_dismissed_but_a_kev_listed_one(world):
    async def go():
        w = await world()
        await context_triage.run_pass()
        st = await _statuses(w.db)
        for user in (w.ciso, w.soc):
            for ext in ("CVE-LOW", "CVE-HIGH"):
                row = st[(ext, user.id)]
                assert (row.status, row.auto_closed_by) == ("dismissed", w.scope.id)
                assert row.note == "XML import unused."
            assert ("CVE-KEV", user.id) not in st
    _run(go())


def test_an_applicable_verdict_leaves_the_alert_open(world):
    async def go():
        w = await world()
        w.llm.verdicts["CVE-HIGH"] = _verdict("high", "act", "The parser is exposed.")
        await context_triage.run_pass()
        st = await _statuses(w.db)
        assert ("CVE-HIGH", w.ciso.id) not in st
        assert st[("CVE-LOW", w.ciso.id)].status == "dismissed"
    _run(go())


def test_a_status_set_by_hand_is_never_touched(world):
    async def go():
        w = await world()
        low = w.alerts["CVE-LOW"]
        w.db.add(AlertStatus(alert_id=low.id, user_id=w.soc.id, status="new", note="I look into it"))
        await w.db.commit()
        await context_triage.run_pass()
        st = await _statuses(w.db)
        assert (st[("CVE-LOW", w.soc.id)].status, st[("CVE-LOW", w.soc.id)].auto_closed_by) == ("new", None)
        assert st[("CVE-LOW", w.ciso.id)].status == "dismissed"
    _run(go())


def test_an_alert_closed_by_hand_is_not_judged(world):
    async def go():
        w = await world()
        w.db.add(AlertStatus(alert_id=w.alerts["CVE-LOW"].id, user_id=w.ciso.id, status="resolved"))
        await w.db.commit()
        await context_triage.run_pass()
        assert "CVE-LOW" not in w.llm.calls
    _run(go())


def test_a_user_who_also_sees_it_through_another_watch_keeps_it_open(world):
    async def go():
        w = await world()
        other = Scope(id=uuid.uuid4(), owner_id=w.soc.id, name="SOC list", description="", kind="vuln")
        w.db.add(other)
        await w.db.flush()
        t = WatchTarget(id=uuid.uuid4(), scope_id=other.id, kind="keyword", value="libxml2")
        w.db.add(t)
        await w.db.flush()
        w.db.add(AlertMatch(id=uuid.uuid4(), alert_id=w.alerts["CVE-LOW"].id, target_id=t.id,
                            scope_id=other.id, match_kind="keyword", match_value="libxml2"))
        await w.db.commit()
        await context_triage.run_pass()
        st = await _statuses(w.db)
        assert ("CVE-LOW", w.soc.id) not in st
        assert st[("CVE-LOW", w.ciso.id)].status == "dismissed"
    _run(go())


def test_a_changed_context_reopens_what_no_longer_holds(world):
    async def go():
        w = await world()
        await context_triage.run_pass()
        scope = await w.db.get(Scope, w.scope.id, populate_existing=True)
        scope.vuln_context = _CONTEXT.replace("No XML import feature in use.", "XML import is used daily.")
        await w.db.commit()
        w.llm.verdicts["CVE-LOW"] = _verdict("medium", "act", "The XML import is used.")
        # Every open alert is judged again; automatically closed ones too.
        assert await context_triage.run_pass() == 3
        st = await _statuses(w.db)
        assert ("CVE-LOW", w.ciso.id) not in st and ("CVE-LOW", w.soc.id) not in st
        assert st[("CVE-HIGH", w.ciso.id)].auto_closed_by == w.scope.id
        # One verdict per (alert, scope): the old one is gone.
        db = w.db
        rows = (await db.execute(select(AlertAnalysis).where(
            AlertAnalysis.alert_id == w.alerts["CVE-LOW"].id))).scalars().all()
        assert len(rows) == 1 and rows[0].sections["contextual_impact"] == "medium"
    _run(go())


def test_without_ai_the_pass_stops_and_changes_nothing(world):
    async def go():
        w = await world()
        w.llm.fail = True
        assert await context_triage.run_pass() == 0
        assert await _statuses(w.db) == {}
    _run(go())


def test_an_alert_no_longer_matched_loses_its_automatic_dismissal(world, monkeypatch):
    from src.routes import targets
    async def _noop(*_a, **_k):
        return None
    monkeypatch.setattr(targets, "log_action", _noop)

    async def go():
        w = await world()
        await context_triage.run_pass()
        caller = SimpleNamespace(id=w.ciso.id, email=w.ciso.email, name="", role="user", ai_enabled="true")
        await targets.remove_target(w.scope.id, w.target.id, None, caller, w.db)
        assert await _statuses(w.db) == {}
    _run(go())


def _caller(user):
    return SimpleNamespace(id=user.id, email=user.email, name="", role="user", ai_enabled="true")


async def _list(w, context_impact=None):
    return await alert_routes.list_alerts(severity=None, scope_id=None, status=None, kev_only=False,
                                          source=None, search=None, context_impact=context_impact,
                                          limit=100, offset=0, user=_caller(w.ciso), db=w.db)


def test_the_alerts_list_puts_the_most_pressing_verdict_first(world, monkeypatch):
    async def _noop(*_a, **_k):
        return None
    monkeypatch.setattr(alert_routes, "log_action", _noop)

    async def go():
        w = await world()
        w.llm.verdicts["CVE-LOW"] = _verdict("high", "act", "Exposed.")
        w.llm.verdicts["CVE-KEV"] = _verdict("low", "act", "Patch at the next window.")
        await context_triage.run_pass()
        got = await _list(w)
        assert [(a.external_id, a.context_impact) for a in got] == [
            ("CVE-LOW", "high"), ("CVE-KEV", "low"), ("CVE-HIGH", "not_applicable")]
        high = next(a for a in got if a.external_id == "CVE-HIGH")
        assert high.status == "dismissed" and high.auto_closed_by == w.scope.id

        # Set by hand: the analysis no longer owns it.
        await alert_routes.update_alert_status(
            high.id, alert_routes.AlertStatusUpdate(status="new"), None, _caller(w.ciso), w.db)
        detail = await alert_routes.get_alert(high.id, _caller(w.ciso), w.db)
        assert (detail.status, detail.auto_closed_by, detail.context_impact) == ("new", None, "not_applicable")
        await context_triage.run_pass()
        detail = await alert_routes.get_alert(high.id, _caller(w.ciso), w.db)
        assert detail.status == "new"
    _run(go())


@pytest.mark.parametrize("impact, expected", [
    ("high", ["CVE-KEV"]), ("not_applicable", ["CVE-HIGH"]), ("medium", []), ("unjudged", ["CVE-LOW"]),
])
def test_the_alerts_list_filters_by_contextual_impact(world, impact, expected):
    async def go():
        w = await world()
        w.llm.verdicts["CVE-KEV"] = _verdict("high", "act", "Exposed.")
        await context_triage.run_pass(max_analyses=2)          # CVE-KEV, CVE-HIGH; CVE-LOW waits
        return [a.external_id for a in await _list(w, impact)]
    assert _run(go()) == expected


def test_the_detail_shows_a_stale_verdict_flagged_until_judged_again(world, monkeypatch):
    async def _noop(*_a, **_k):
        return None
    monkeypatch.setattr(alert_routes, "log_action", _noop)

    async def go():
        w = await world()
        await context_triage.run_pass()
        low = w.alerts["CVE-LOW"]
        fresh = await alert_routes.get_alert_analysis(low.id, "fr", w.scope.id, _caller(w.ciso), w.db)
        assert fresh.stale is False and fresh.sections["contextual_impact"] == "not_applicable"
        scope = await w.db.get(Scope, w.scope.id, populate_existing=True)
        scope.vuln_context = _CONTEXT + " Nightly XML exports."
        await w.db.commit()
        # The list still sorts by it: the detail shows it, flagged.
        stale = await alert_routes.get_alert_analysis(low.id, "fr", w.scope.id, _caller(w.ciso), w.db)
        assert stale.stale is True and stale.sections["justification"] == "XML import unused."
        await context_triage.run_pass()
        again = await alert_routes.get_alert_analysis(low.id, "fr", w.scope.id, _caller(w.ciso), w.db)
        assert again.stale is False
    _run(go())
