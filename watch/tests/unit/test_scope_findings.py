"""Findings of a contextual watch (migration 019): the AI proposes, from a
triage note, the fact about the environment it holds; the manager edits and
saves it; the analysis of the alerts judged after it reads it, the verdicts
already given stand.
"""
import asyncio
import json
import os
import sys
import uuid
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from sqlalchemy import event
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.pool import StaticPool

os.environ.setdefault("MODULE_NAME", "watch")
os.environ.setdefault("JWT_SECRET", "test-secret")

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from src import analysis, context_triage  # noqa: E402
from src.models import (  # noqa: E402
    Alert, AlertMatch, Base, Scope, ScopeRecipient, User, WatchTarget,
)
from src.routes import ai as ai_routes, findings  # noqa: E402

_CONTEXT = "Telemonitoring servers, administration through a VPN only."


@compiles(JSONB, "sqlite")
def _jsonb_on_sqlite(_type, _compiler, **_kw):
    return "JSON"


def _run(coro):
    return asyncio.run(coro)


class _Llm:
    def __init__(self, reply):
        self.reply = reply
        self.calls = []

    async def __call__(self, _db, system, user_prompt, provider, model, max_tokens, **_kw):
        self.calls.append({"system": system, "user": json.loads(user_prompt)})
        return json.dumps(self.reply)


@pytest.fixture
def world(monkeypatch):
    async def _noop(*_a, **_k):
        return None
    monkeypatch.setattr(findings, "log_action", _noop)
    monkeypatch.setattr(findings, "require_edit_role", lambda _u: None)

    async def _provider(_db):
        return "anthropic", "test-model"
    monkeypatch.setattr(ai_routes, "_runtime_provider_model", _provider)
    monkeypatch.setattr(analysis, "_runtime_provider_model", _provider)

    async def build():
        engine = create_async_engine("sqlite+aiosqlite://", poolclass=StaticPool,
                                     connect_args={"check_same_thread": False})

        @event.listens_for(engine.sync_engine, "connect")
        def _fks(dbapi_conn, _record):
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.close()

        names = ("users", "scopes", "scope_recipients", "scope_findings", "watch_targets", "alerts",
                 "alert_matches", "alert_statuses", "alert_analyses")
        async with engine.begin() as conn:
            await conn.run_sync(lambda c: Base.metadata.create_all(
                c, tables=[Base.metadata.tables[n] for n in names]))
        factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
        monkeypatch.setattr(context_triage, "async_session", factory)
        db = factory()
        ciso = User(id=uuid.uuid4(), email="ciso@medsecure.example", name="CISO",
                    provider="local", provider_id="ciso", role="user")
        soc = User(id=uuid.uuid4(), email="soc@medsecure.example", name="SOC",
                   provider="local", provider_id="soc", role="user")
        scope = Scope(id=uuid.uuid4(), owner_id=ciso.id, name="Telemonitoring", description="",
                      kind="contextual", vuln_context=_CONTEXT)
        vuln = Scope(id=uuid.uuid4(), owner_id=ciso.id, name="List", description="", kind="vuln")
        target = WatchTarget(id=uuid.uuid4(), scope_id=scope.id, kind="keyword", value="libxml2",
                             origin="extracted")
        alerts = [Alert(id=uuid.uuid4(), source="nvd", external_id=ext, title=ext, summary="libxml2 XXE",
                        severity="high", cvss_score=8.0, cvss_vector="", kev_listed=False,
                        references_json=[], affected_json=[], raw_json={}) for ext in ("CVE-A", "CVE-B")]
        for rows in ([ciso, soc, *alerts], [scope, vuln], [target]):
            db.add_all(rows)
            await db.flush()
        db.add(ScopeRecipient(scope_id=scope.id, email="soc@medsecure.example", name="SOC",
                              added_by_email="ciso@medsecure.example"))
        for a in alerts:
            db.add(AlertMatch(id=uuid.uuid4(), alert_id=a.id, target_id=target.id, scope_id=scope.id,
                              match_kind="keyword", match_value="libxml2"))
        await db.commit()
        return SimpleNamespace(db=db, ciso=ciso, soc=soc, scope=scope, vuln=vuln, alerts=alerts)
    return build


def _caller(user, ai="true"):
    return SimpleNamespace(id=user.id, email=user.email, name="", role="user", ai_enabled=ai)


def test_the_ai_proposes_the_finding_a_note_holds(world, monkeypatch):
    llm = _Llm({"finding": "The XML import of the telemonitoring servers is not used."})
    monkeypatch.setattr(ai_routes, "call_llm_text", llm)

    async def go():
        w = await world()
        body = findings.ProposalIn(alert_id=w.alerts[0].id, note="Checked: we never use the XML import. Patch Monday.",
                                   language="en")
        out = await findings.propose_finding(w.scope.id, body, None, _caller(w.ciso), w.db)
        assert out.text == "The XML import of the telemonitoring servers is not used."
        sent = llm.calls[0]["user"]
        assert sent["note"].startswith("Checked") and sent["implementation_context"] == _CONTEXT
        assert sent["advisory"]["id"] == "CVE-A"
        assert "Write in English" in llm.calls[0]["system"]
        # Proposed, not saved.
        assert await findings.list_findings(w.scope.id, _caller(w.ciso), w.db) == []
    _run(go())


@pytest.mark.parametrize("reply", [{"finding": ""}, {"other": 1}, "not json"])
def test_a_note_with_nothing_about_the_environment_proposes_nothing(world, monkeypatch, reply):
    async def _text(*_a, **_k):
        return reply if isinstance(reply, str) else json.dumps(reply)
    monkeypatch.setattr(ai_routes, "call_llm_text", _text)

    async def go():
        w = await world()
        body = findings.ProposalIn(alert_id=w.alerts[0].id, note="Patch planned Monday.")
        return (await findings.propose_finding(w.scope.id, body, None, _caller(w.ciso), w.db)).text
    assert _run(go()) == ""


def test_the_manager_records_edits_and_removes_findings(world):
    async def go():
        w = await world()
        sid, caller = w.scope.id, _caller(w.ciso)
        made = await findings.create_finding(sid, findings.FindingIn(text="  XML import unused. ",
                                                                     alert_id=w.alerts[0].id), None, caller, w.db)
        assert made.text == "XML import unused." and made.alert_ref == "nvd:CVE-A"
        assert made.created_by_email == "ciso@medsecure.example"
        await findings.update_finding(sid, made.id, findings.FindingUpdate(text="XML import never used."),
                                      None, caller, w.db)
        # The recipients read them.
        listed = await findings.list_findings(sid, _caller(w.soc), w.db)
        assert [f.text for f in listed] == ["XML import never used."]
        await findings.delete_finding(sid, made.id, None, caller, w.db)
        assert await findings.list_findings(sid, caller, w.db) == []
    _run(go())


def test_only_the_manager_of_a_contextual_watch_changes_its_findings(world, monkeypatch):
    monkeypatch.setattr(ai_routes, "call_llm_text", _Llm({"finding": "x"}))

    async def go():
        w = await world()
        refused = [
            (lambda: findings.create_finding(w.scope.id, findings.FindingIn(text="XML unused."), None,
                                             _caller(w.soc), w.db), 403),
            (lambda: findings.propose_finding(w.scope.id, findings.ProposalIn(alert_id=w.alerts[0].id, note="n"),
                                              None, _caller(w.soc), w.db), 403),
            (lambda: findings.create_finding(w.vuln.id, findings.FindingIn(text="XML unused."), None,
                                             _caller(w.ciso), w.db), 404),
            # An alert this watch did not match.
            (lambda: findings.create_finding(w.scope.id, findings.FindingIn(text="XML unused.",
                                             alert_id=uuid.uuid4()), None, _caller(w.ciso), w.db), 404),
        ]
        for call, code in refused:
            with pytest.raises(HTTPException) as e:
                await call()
            assert e.value.status_code == code
        # The proposal is an AI call: AI access needed.
        with pytest.raises(HTTPException) as e:
            await findings.propose_finding(w.scope.id, findings.ProposalIn(alert_id=w.alerts[0].id, note="n"),
                                           None, _caller(w.ciso, ai="false"), w.db)
        assert e.value.status_code == 403
    _run(go())


def test_the_next_analyses_read_the_findings_the_verdicts_given_stand(world, monkeypatch):
    llm = _Llm({"contextual_impact": "high", "decision": "act", "justification": "Exposed."})
    monkeypatch.setattr(analysis, "call_llm_text", llm)

    async def go():
        w = await world()
        a, b = w.alerts
        await analysis.generate_or_get_contextual(w.db, a, w.scope, None)
        assert llm.calls[0]["user"]["triage_findings"] == []
        await findings.create_finding(w.scope.id, findings.FindingIn(text="XML import unused.", alert_id=a.id),
                                      None, _caller(w.ciso), w.db)
        # Not part of the cache key: the verdict given stands.
        await analysis.generate_or_get_contextual(w.db, a, w.scope, None)
        assert len(llm.calls) == 1
        assert await context_triage.run_pass() == 1          # CVE-B only
        assert llm.calls[1]["user"]["advisory"]["id"] == "CVE-B"
        assert llm.calls[1]["user"]["triage_findings"] == ["XML import unused."]
        assert "triage_findings" in llm.calls[1]["system"]
    _run(go())
