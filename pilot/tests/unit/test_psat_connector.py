"""Unit tests for the Proofpoint PSAT connector pure logic (FEAT-18).

No DB / no HTTP — exercises the parsing + filtering invariants:
* ``_attr`` resolves attributes case-insensitively across candidate names.
* ``_parse_training`` keeps only tracked campaigns and detects completion.
* ``_build_access_payload`` pushes the Access proof ONLY for users on a
  configured email domain who completed EVERY mandatory campaign.
* ``_build_reporting`` computes per-campaign completion (tenant-wide, no
  domain filter), the overall mandatory rate and the overdue list.
"""
from __future__ import annotations

import httpx
import pytest

from src.connectors.proofpoint_psat import (
    _attr,
    _build_access_payload,
    _build_reporting,
    _is_completed,
    _parse_training,
    _split,
    _to_int,
)

MANDATORY = "Sensibilisation annuelle 2026"
OPTIONAL = "Phishing - Module avancé"


def _cfg():
    return {
        "email_domains": ["acme.example"],
        "tracked_campaigns": [MANDATORY, OPTIONAL],
        "mandatory_campaigns": [MANDATORY],
    }


def test_split_and_to_int():
    assert _split("a.com, b.fr ,, c.io", ",") == ["a.com", "b.fr", "c.io"]
    assert _split("X; Y\nZ", ";") == ["X", "Y", "Z"]
    assert _to_int("365", 0) == 365
    assert _to_int("", 365) == 365
    assert _to_int("abc", 7) == 7


def test_attr_case_insensitive_candidates():
    attrs = {"UserEmailAddress": "a@acme.example", "AssignmentStatus": "Completed"}
    assert _attr(attrs, "useremailaddress") == "a@acme.example"
    assert _attr(attrs, "campaignname", "assignmentname") is None
    assert _is_completed(_attr(attrs, "assignmentstatus", "status")) is True
    assert _is_completed("In Progress") is False


def test_parse_training_filters_tracked_campaigns():
    records = [
        {"attributes": {"useremailaddress": "a@acme.example", "campaignname": MANDATORY,
                        "assignmentstatus": "Completed", "completiondate": "2026-05-01T10:00:00Z"}},
        {"attributes": {"useremailaddress": "a@acme.example", "campaignname": "Untracked campaign",
                        "assignmentstatus": "Completed"}},
        {"attributes": {"useremailaddress": "b@acme.example", "campaignname": MANDATORY,
                        "assignmentstatus": "In Progress"}},
    ]
    users = _parse_training(records, [MANDATORY, OPTIONAL])
    assert set(users.keys()) == {"a@acme.example", "b@acme.example"}
    # Untracked campaign is dropped
    assert list(users["a@acme.example"]["campaigns"].keys()) == [MANDATORY]
    assert users["a@acme.example"]["campaigns"][MANDATORY]["completed"] is True
    assert users["a@acme.example"]["campaigns"][MANDATORY]["date"] == "2026-05-01"
    assert users["b@acme.example"]["campaigns"][MANDATORY]["completed"] is False


def _users():
    return {
        "ok@acme.example": {"email": "ok@acme.example", "campaigns": {
            MANDATORY: {"completed": True, "date": "2026-05-01"},
            OPTIONAL: {"completed": True, "date": "2026-05-10"}}},
        "partial@acme.example": {"email": "partial@acme.example", "campaigns": {
            MANDATORY: {"completed": False, "date": ""},
            OPTIONAL: {"completed": True, "date": "2026-05-02"}}},
        "ext@other.com": {"email": "ext@other.com", "campaigns": {
            MANDATORY: {"completed": True, "date": "2026-04-01"}}},
    }


def test_access_payload_domain_filter_and_full_snapshot():
    # Current semantics (awareness-sync): ALL users of the domain, with
    # the full record of their trainings (incomplete ones included) —
    # Access owns the compliance state machine. The old version pushed only
    # the compliant ones; the tests had stayed on that behavior.
    payload = _build_access_payload(_users(), _cfg(), today="2026-06-01")
    emails = {p["email"] for p in payload}
    assert "ok@acme.example" in emails
    assert "partial@acme.example" in emails      # domain ok, full snapshot
    assert "ext@other.com" not in emails         # outside the domain
    entry = next(p for p in payload if p["email"] == "ok@acme.example")
    done = {t["campaign"]: t for t in entry["trainings"]}
    assert done[MANDATORY]["completed"] is True
    assert done[MANDATORY]["completion_date"] == "2026-05-01"
    partial = next(p for p in payload if p["email"] == "partial@acme.example")
    mand = next(t for t in partial["trainings"] if t["campaign"] == MANDATORY)
    assert mand["completed"] is False


def test_access_payload_empty_without_domains_matching():
    cfg = _cfg()
    cfg["email_domains"] = ["nowhere.invalid"]
    assert _build_access_payload(_users(), cfg, today="2026-06-01") == []


def test_reporting_is_tenant_wide_per_campaign():
    cfg = _cfg()
    rep = _build_reporting(_users(), cfg["tracked_campaigns"],
                           cfg["mandatory_campaigns"], today="2026-06-01")
    # 3 users total (tenant — NO domain filter); 2 completed the mandatory
    assert rep["users_total"] == 3
    assert rep["users_compliant"] == 2  # ok@ + ext@ (ext is tenant-wide)
    assert rep["overall_completion_pct"] == round(100 * 2 / 3, 1)
    camps = {c["name"]: c for c in rep["campaigns"]}
    assert camps[MANDATORY]["assigned"] == 3
    assert camps[MANDATORY]["completed"] == 2
    assert camps[MANDATORY]["overdue"] == 1
    # partial@acme.example is the only overdue on the mandatory campaign
    assert rep["overdue_total"] == 1
    assert rep["overdue"][0]["email"] == "partial@acme.example"
    assert MANDATORY in rep["overdue"][0]["missing"]


# ---------- FEAT-53: per-user snapshot behind the CSV export -------------- #

from src.connectors.proofpoint_psat import _assignment_status, _build_assignments  # noqa: E402


def test_parse_training_collects_names_sent_date_and_excluded_users():
    records = [
        # A curriculum: two module rows for the same user, one completed.
        {"attributes": {"useremailaddress": "a@acme.example", "userfirstname": "Alice",
                        "userlastname": "Martin", "assignmentname": MANDATORY,
                        "userassignmentstatus": "Not Started", "assignmentstartdate": "2026-03-01",
                        "assignmentduedate": "2026-04-01"}},
        {"attributes": {"useremailaddress": "a@acme.example", "assignmentname": MANDATORY,
                        "userassignmentstatus": "Overdue - Completed", "assignmentstartdate": "2026-02-15",
                        "completiondate": "2026-04-10T09:00:00Z", "assignmentduedate": "2026-04-01"}},
        {"attributes": {"useremailaddress": "gone@acme.example", "assignmentname": MANDATORY,
                        "userassignmentstatus": "Not Started", "useractiveflag": "false"}},
    ]
    excluded: dict = {}
    users = _parse_training(records, [MANDATORY], excluded)
    a = users["a@acme.example"]
    assert (a["first_name"], a["last_name"]) == ("Alice", "Martin")
    c = a["campaigns"][MANDATORY]
    assert (c["completed"], c["sent"], c["date"], c["due"]) == (True, "2026-02-15", "2026-04-10", "2026-04-01")
    assert c["psat_status"] == "Overdue - Completed"
    # Excluded users stay out of the counted set, collected aside.
    assert "gone@acme.example" not in users and "gone@acme.example" in excluded
    # Without the collector they are simply dropped (KPI behaviour unchanged).
    assert "gone@acme.example" not in _parse_training(records, [MANDATORY])


def test_assignment_status_follows_the_kpi_rules():
    today = "2026-05-01"
    assert _assignment_status({"completed": True, "date": "2026-03-01", "due": "2026-04-01"}, today) == "completed"
    assert _assignment_status({"completed": True, "date": "2026-04-10", "due": "2026-04-01"}, today) == "completed_late"
    assert _assignment_status({"completed": False, "due": "2026-04-01"}, today) == "overdue"
    assert _assignment_status({"completed": False, "due": "2026-06-01"}, today) == "pending"
    assert _assignment_status({"completed": False, "due": ""}, today) == "pending"
    assert _assignment_status({"completed": True, "date": "2026-03-01"}, today, excluded=True) == "excluded"


def test_build_assignments_matches_the_kpi_counts():
    users = _users()
    excluded = {"gone@acme.example": {"email": "gone@acme.example", "campaigns": {
        MANDATORY: {"completed": False}}},
        # Counted through another row for the same campaign: not listed twice.
        "ok@acme.example": {"email": "ok@acme.example", "campaigns": {MANDATORY: {"completed": False}}}}
    rows = _build_assignments(users, excluded, [MANDATORY], "2026-06-01")
    mine = [r for r in rows if r["campaign"] == MANDATORY]
    assert len(rows) == len(mine) == 4           # OPTIONAL is not an effective campaign
    counted = [r for r in mine if r["status"] != "excluded"]
    done = [r for r in counted if r["status"] in ("completed", "completed_late")]
    rep = _build_reporting(users, [MANDATORY], [MANDATORY], "2026-06-01")["campaigns"][0]
    assert (len(counted), len(done)) == (rep["assigned"], rep["completed"])
    assert [r["email"] for r in mine if r["status"] == "excluded"] == ["gone@acme.example"]
    assert next(r for r in mine if r["email"] == "partial@acme.example")["completion_date"] == ""


# ---------- BUG-80: an empty filter follows every training ----------------- #

def test_empty_filter_discovers_every_current_training():
    from src.connectors.proofpoint_psat import _discover_campaigns
    meta = {
        "Phishing Q3": {"due": "2026-09-30", "start": "2026-07-01", "active": True},
        "Onboarding": {"due": "", "start": "2026-01-01", "active": True},
        "Archived": {"due": "2026-09-30", "start": "2026-07-01", "active": False},
        "Next year": {"due": "2027-03-01", "start": "2027-01-01", "active": True},
        "Old": {"due": "2024-01-01", "start": "2023-12-01", "active": True},
    }
    assert _discover_campaigns(meta, "", "2026-10-04") == ["Onboarding", "Phishing Q3"]
    assert _discover_campaigns(meta, "phish", "2026-10-04") == ["Phishing Q3"]


def test_live_campaigns_follow_list_filter_or_everything():
    from src.connectors.proofpoint_psat import _live_campaigns
    meta = {"Phishing Q3": {"due": "2026-09-30", "start": "2026-07-01", "active": True},
            "Onboarding": {"due": "", "start": "2026-01-01", "active": True}}
    cfg = {"tracked_campaigns": [], "campaign_filter": "", "retention_months": 12}
    assert _live_campaigns(cfg, meta, "2026-10-04") == (["Onboarding", "Phishing Q3"], "")
    assert _live_campaigns({**cfg, "campaign_filter": "phish"}, meta, "2026-10-04") == (["Phishing Q3"], "")
    assert _live_campaigns({**cfg, "tracked_campaigns": ["X"]}, meta, "2026-10-04") == (["X"], "")
    # A filter is set: it drives the discovery even when a list exists.
    assert _live_campaigns({**cfg, "tracked_campaigns": ["X"], "campaign_filter": "phish"},
                           meta, "2026-10-04") == (["Phishing Q3"], "")
    assert _live_campaigns(cfg, {}, "2026-10-04") == ([], "no current training in PSAT")
    assert _live_campaigns({**cfg, "campaign_filter": "zz"}, meta, "2026-10-04")[1] == 'no current training matches the filter "zz"'


async def test_purge_connector_data_clears_the_dashboard_footprint(db):
    """BUG-83 — clearing the PSAT config deactivates its completion KPIs (so the
    dashboard cards drop off, since the dashboard lists only active KPIs) and
    removes the derived measures, awareness assignments and detail panel —
    without touching other connectors' data."""
    from datetime import datetime, timezone
    from sqlalchemy import select
    from src.connectors.proofpoint_psat import (
        purge_connector_data, _KPI_PREFIX, _MEASURE_PREFIX, DETAIL_KEY,
    )
    from src.models import AppSettings, KpiDefinition, MeasureCache, PsatAssignment

    db.add_all([
        KpiDefinition(code=_KPI_PREFIX + "camp1", name_fr="A", name_en="A",
                      category_primary="awareness", unit="%", direction="up",
                      source_type="external", active=True),
        KpiDefinition(code="m365.mfa", name_fr="MFA", name_en="MFA",
                      category_primary="identity", unit="%", direction="up",
                      source_type="external", active=True),   # another connector — must survive
        MeasureCache(module="pilot", source_id=_MEASURE_PREFIX + "camp1", data={}),
        MeasureCache(module="pilot", source_id="other-measure", data={}),   # must survive
        PsatAssignment(campaign="camp1", email="a@example.org", status="pending",
                       synced_at=datetime.now(timezone.utc)),
        AppSettings(key=DETAIL_KEY, value="{}"),
        AppSettings(key="demo_mode", value="false"),   # unrelated — must survive
    ])
    await db.commit()

    await purge_connector_data(db)
    await db.commit()

    active = {k.code: k.active for k in (await db.execute(select(KpiDefinition))).scalars()}
    assert active[_KPI_PREFIX + "camp1"] is False     # PSAT KPI deactivated → card gone
    assert active["m365.mfa"] is True                 # other connector untouched

    measures = [m.source_id for m in (await db.execute(select(MeasureCache))).scalars()]
    assert _MEASURE_PREFIX + "camp1" not in measures
    assert "other-measure" in measures

    assert (await db.execute(select(PsatAssignment))).first() is None

    keys = {s.key for s in (await db.execute(select(AppSettings))).scalars()}
    assert DETAIL_KEY not in keys
    assert "demo_mode" in keys


class _Page:
    def __init__(self, body):
        self._body = body

    def raise_for_status(self):
        return None

    def json(self):
        return self._body


async def _fetch_with(monkeypatch, bodies, max_pages=3):
    from src.connectors import proofpoint_psat as psat

    pages = iter(bodies)

    async def _fake_page(client, url, params, deadline=None):
        return _Page(next(pages))

    monkeypatch.setattr(psat, "_get_page", _fake_page)
    monkeypatch.setattr(psat, "_INTERPAGE_DELAY", 0)
    monkeypatch.setattr(psat, "_MAX_PAGES", max_pages)
    monkeypatch.setattr(psat, "_PAGE_SIZE", 2)
    status: dict = {}
    rows = await psat._fetch_all("/training", {"region": "us", "api_key": "k"}, status=status)
    return rows, status


async def test_fetch_all_complete_when_the_last_page_is_short(monkeypatch):
    rows, status = await _fetch_with(monkeypatch, [{"data": [1, 2]}, {"data": [3]}])
    assert rows == [1, 2, 3]
    assert status == {}


async def test_fetch_all_flags_a_result_cut_at_the_page_cap(monkeypatch):
    rows, status = await _fetch_with(monkeypatch, [{"data": [1, 2]}] * 3)
    assert len(rows) == 6
    assert status == {"truncated": True}


async def test_fetch_all_flags_a_page_without_data(monkeypatch):
    rows, status = await _fetch_with(monkeypatch, [{"data": [1, 2]}, {"errors": []}])
    assert rows == [1, 2]
    assert status == {"truncated": True}


async def test_fetch_all_follows_next_links_past_a_short_page(monkeypatch):
    rows, status = await _fetch_with(monkeypatch, [
        {"data": [1], "links": {"next": "page-2"}},
        {"data": [2], "links": {"next": None}},
    ])
    assert rows == [1, 2]
    assert status == {}


@pytest.mark.parametrize("truncated", [False, True])
async def test_run_sync_tells_access_whether_the_payload_is_complete(monkeypatch, truncated):
    from src.connectors import proofpoint_psat as psat

    async def _cfg(db):
        return {"api_key": "k", "region": "us", "mandatory_campaigns": [],
                "campaign_filter": "", "tracked_campaigns": ["Phishing"]}

    async def _fetch(endpoint, cfg, params=None, status=None):
        if truncated:
            status["truncated"] = True
        return []

    sent = {}

    async def _push(db, payload, complete):
        sent["complete"] = complete
        return {"matched": len(payload)}

    async def _none(*a, **k):
        return 0

    monkeypatch.setattr(psat, "get_config", _cfg)
    monkeypatch.setattr(psat, "_fetch_all", _fetch)
    monkeypatch.setattr(psat, "_live_campaigns", lambda cfg, meta, today: (["Phishing"], ""))
    monkeypatch.setattr(psat, "_parse_training", lambda records, effective, excluded: {})
    monkeypatch.setattr(psat, "_build_access_payload",
                        lambda users, cfg, today: [{"email": "a@medsecure.example", "trainings": []}])
    monkeypatch.setattr(psat, "_push_access", _push)
    monkeypatch.setattr(psat, "_build_reporting", lambda *a: {
        "overall_completion_pct": 0, "overdue_total": 0, "campaigns": []})
    monkeypatch.setattr(psat, "_build_assignments", lambda *a: [])
    for name in ("_store_detail", "_store_assignments", "_sync_kpis", "_sync_measures"):
        monkeypatch.setattr(psat, name, _none)

    out = await psat.run_sync(None)
    assert out["ok"] is True
    assert sent == {"complete": not truncated}


async def test_a_snapshot_error_is_logged_without_the_row(monkeypatch, caplog):
    """A database error quotes the refused row: the log keeps its type only."""
    from src.connectors import proofpoint_psat as psat

    async def _cfg(db):
        return {"api_key": "k", "region": "us", "mandatory_campaigns": [],
                "campaign_filter": "", "tracked_campaigns": ["Phishing"]}

    async def _fetch(endpoint, cfg, params=None, status=None):
        return []

    async def _none(*a, **k):
        return 0

    async def _refused(*a, **k):
        raise ValueError("duplicate key (email)=(ada@medsecure.example)")

    class _Db:
        async def rollback(self):
            pass

    monkeypatch.setattr(psat, "get_config", _cfg)
    monkeypatch.setattr(psat, "_fetch_all", _fetch)
    monkeypatch.setattr(psat, "_live_campaigns", lambda cfg, meta, today: (["Phishing"], ""))
    monkeypatch.setattr(psat, "_parse_training", lambda records, effective, excluded: {})
    monkeypatch.setattr(psat, "_build_access_payload", lambda users, cfg, today: [])
    monkeypatch.setattr(psat, "_build_reporting", lambda *a: {
        "overall_completion_pct": 0, "overdue_total": 0, "campaigns": []})
    monkeypatch.setattr(psat, "_build_assignments", lambda *a: [])
    for name in ("_store_detail", "_sync_kpis", "_sync_measures"):
        monkeypatch.setattr(psat, name, _none)
    monkeypatch.setattr(psat, "_store_assignments", _refused)

    with caplog.at_level("INFO", logger=psat.logger.name):
        out = await psat.run_sync(_Db())
    assert out["assignments_stored"] == "error"
    assert "per-user snapshot not stored (ValueError)" in caplog.text
    assert "medsecure" not in caplog.text.lower()



# ── BUG-177: PSAT's "Retry-After: 0", the fetch budget and the logs ──

class _Resp:
    def __init__(self, status, retry_after=None, body=None):
        self.status_code = status
        self.headers = {"Retry-After": retry_after} if retry_after is not None else {}
        self._body = body

    def raise_for_status(self):
        if self.status_code >= 400:
            raise httpx.HTTPStatusError("429", request=None, response=self)

    def json(self):
        return self._body


async def _waits_for(monkeypatch, replies, deadline=None, now=0.0):
    """The waits _get_page takes over ``replies``, and its final status."""
    from src.connectors import proofpoint_psat as psat
    replies = iter(replies)
    waits: list[float] = []

    class _Client:
        async def get(self, url, params=None):
            return next(replies)

    async def _sleep(seconds):
        waits.append(seconds)
    monkeypatch.setattr(psat.asyncio, "sleep", _sleep)
    monkeypatch.setattr(psat.time, "monotonic", lambda: now + sum(waits))
    resp = await psat._get_page(_Client(), "https://psat/training", {}, deadline)
    return waits, resp.status_code


@pytest.mark.parametrize("retry_after, waits", [
    # PSAT's answer: no instruction, the backoff applies.
    ("0", [3.0, 6.0, 12.0]),
    (None, [3.0, 6.0, 12.0]),
    # Retry-After is a floor, never a replacement: "1" waits as long as "0".
    ("1", [3.0, 6.0, 12.0]),
    ("20", [20.0, 20.0, 20.0]),
    ("600", [30.0, 30.0, 30.0]),
    ("Wed, 21 Oct 2026 07:28:00 GMT", [3.0, 6.0, 12.0]),
])
async def test_a_429_backs_off_retry_after_being_a_floor(monkeypatch, retry_after, waits):
    replies = [_Resp(429, retry_after)] * 3 + [_Resp(200)]
    assert await _waits_for(monkeypatch, replies) == (waits, 200)


async def test_retries_run_out_on_the_429(monkeypatch):
    assert await _waits_for(monkeypatch, [_Resp(429, "0")] * 5) == ([3.0, 6.0, 12.0, 24.0], 429)


async def test_a_wait_past_the_budget_ends_the_fetch_on_the_429(monkeypatch):
    """A run started from the admin screen waits behind a 180 s proxy: no
    wait may carry the fetch past its budget."""
    waits, status = await _waits_for(monkeypatch, [_Resp(429, "0")] * 5, deadline=10.0)
    assert (waits, status) == ([3.0, 6.0], 429)


async def test_the_whole_fetch_keeps_within_the_budget(monkeypatch):
    """Every page refused, PSAT never relenting: the fetch gives up before
    the proxy does, with the 429 the run reports as a rate limit."""
    from src.connectors import proofpoint_psat as psat
    clock = {"now": 0.0}

    async def _sleep(seconds):
        clock["now"] += seconds

    class _Client:
        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def get(self, url, params=None):
            clock["now"] += 1.0          # a request takes a second
            if params["page[number]"] == 1:
                return _Resp(200, body={"data": [1, 2]})
            return _Resp(429, "0")

    monkeypatch.setattr(psat.asyncio, "sleep", _sleep)
    monkeypatch.setattr(psat.time, "monotonic", lambda: clock["now"])
    monkeypatch.setattr(psat.httpx, "AsyncClient", _Client)
    monkeypatch.setattr(psat, "_PAGE_SIZE", 2)
    with pytest.raises(httpx.HTTPStatusError):
        await psat._fetch_all("/training", {"region": "eu", "api_key": "k"})
    assert clock["now"] <= psat._FETCH_BUDGET + psat._HTTP_TIMEOUT < 180


async def test_pages_are_two_seconds_apart(monkeypatch):
    from src.connectors import proofpoint_psat as psat
    sleeps: list[float] = []
    pages = iter([{"data": [1, 2]}, {"data": [3]}])

    async def _sleep(seconds):
        sleeps.append(seconds)

    async def _fake_page(client, url, params, deadline=None):
        return _Resp(200, body=next(pages))

    monkeypatch.setattr(psat.asyncio, "sleep", _sleep)
    monkeypatch.setattr(psat, "_get_page", _fake_page)
    monkeypatch.setattr(psat, "_PAGE_SIZE", 2)
    rows = await psat._fetch_all("/training", {"region": "eu", "api_key": "k"})
    assert rows == [1, 2, 3] and sleeps == [2.0]


async def test_the_run_log_carries_no_address_nor_campaign_name(monkeypatch, caplog):
    """The run log keeps counts; the addresses and the campaigns stay in the
    result the admin screen shows."""
    from src.connectors import proofpoint_psat as psat

    async def _cfg(db):
        return {"api_key": "k", "region": "eu", "mandatory_campaigns": [],
                "campaign_filter": "MedSecure", "tracked_campaigns": []}

    async def _fetch(endpoint, cfg, params=None, status=None):
        return []

    async def _push(db, payload, complete):
        return {"ok": True, "matched": 0, "unmatched": 1, "unmatched_emails": ["ada@medsecure.example"]}

    async def _none(*a, **k):
        return 0

    monkeypatch.setattr(psat, "get_config", _cfg)
    monkeypatch.setattr(psat, "_fetch_all", _fetch)
    monkeypatch.setattr(psat, "_live_campaigns", lambda cfg, meta, today: (["MedSecure - Phishing"], ""))
    monkeypatch.setattr(psat, "_parse_training", lambda records, effective, excluded: {})
    monkeypatch.setattr(psat, "_build_access_payload",
                        lambda users, cfg, today: [{"email": "ada@medsecure.example", "trainings": []}])
    monkeypatch.setattr(psat, "_push_access", _push)
    monkeypatch.setattr(psat, "_build_reporting", lambda *a: {
        "overall_completion_pct": 0, "overdue_total": 0, "campaigns": []})
    monkeypatch.setattr(psat, "_build_assignments", lambda *a: [])
    for name in ("_store_detail", "_store_assignments", "_sync_kpis", "_sync_measures"):
        monkeypatch.setattr(psat, name, _none)

    with caplog.at_level("INFO", logger=psat.logger.name):
        out = await psat.run_sync(None)
    assert "PSAT run:" in caplog.text and "'unmatched': 1" in caplog.text
    assert "medsecure" not in caplog.text.lower()
    assert out["access_result"]["unmatched_emails"] == ["ada@medsecure.example"]
    assert out["tracked_campaigns"] == ["MedSecure - Phishing"]
