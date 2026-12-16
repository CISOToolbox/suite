"""Phase 3: alerts routes.

Visibility rule: a user sees an alert iff it has at least one
:class:`AlertMatch` whose ``scope_id`` belongs to a scope the user
owns or is a recipient of.

Endpoints:
  * GET    /api/alerts                — paginated list with filters.
  * GET    /api/alerts/{id}           — single alert + matches + status.
  * PATCH  /api/alerts/{id}/status    — update per-user triage status.
  * GET    /api/feeds                 — list feed states (admin or any logged-in user, read-only).
  * POST   /api/feeds/{source}/run    — manual ingestion trigger (admin-only).
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import case, select, func, or_
from sqlalchemy.ext.asyncio import AsyncSession

from src.ai_proxy_common import _check_ai_access
from src.audit import log_action
from src.auth import get_current_user, require_identity
from src.auth_common import sibling_module_role
from src.database import get_db
from src.scope_access import managed_clause
from src.models import (
    Alert, AlertAnalysis, AlertMatch, AlertStatus, FeedState, Scope, ScopeRecipient,
    User, WatchTarget,
)
from src.schemas import (
    AlertAnalysisResponse, AlertBulkStatusUpdate, AlertMatchResponse, AlertResponse,
    AlertStatusUpdate, FeedStateResponse,
)

router = APIRouter(prefix="/api", tags=["alerts"])


async def _user_scope_ids(db: AsyncSession, user: Optional[User]) -> set[uuid.UUID]:
    """Scopes the user can see (owner OR recipient by email; an administrator
    also sees the ownerless ones, see src/scope_access.py).

    `user is None` means auth is disabled (see THE `None` CONTRACT in
    src/auth_common.py): there is no identity to filter on and the caller
    is admin, so every scope is visible.
    """
    if user is None:
        return set((await db.execute(select(Scope.id))).scalars().all())
    owned = (await db.execute(
        select(Scope.id).where(managed_clause(user))
    )).scalars().all()
    shared = (await db.execute(
        select(ScopeRecipient.scope_id).where(
            ScopeRecipient.email == (user.email or "").lower()
        )
    )).scalars().all()
    return set(owned) | set(shared)


async def _context_scope_ids(db: AsyncSession, scope_ids: set[uuid.UUID]) -> set[uuid.UUID]:
    """Those of ``scope_ids`` that are contextual watches with a context."""
    if not scope_ids:
        return set()
    return set((await db.execute(
        select(Scope.id).where(Scope.id.in_(scope_ids), Scope.kind == "contextual",
                               Scope.vuln_context != "")
    )).scalars().all())


# Contextual impact, most pressing first, as the digest orders its cards; an
# alert no contextual watch has judged sits between "low" and "not applicable".
_IMPACT_RANK = {"high": 0, "to_verify": 1, "medium": 2, "low": 3, "not_applicable": 5}
_UNJUDGED = 4


def _impact_rank():
    impact = AlertAnalysis.sections["contextual_impact"].as_string()
    return case(*[(impact == k, v) for k, v in _IMPACT_RANK.items()], else_=_UNJUDGED)


async def _context_impacts(db: AsyncSession, alert_ids: list[uuid.UUID],
                           context_scopes: set[uuid.UUID]) -> dict[uuid.UUID, str]:
    """The most pressing contextual impact of each alert among the verdicts
    of ``context_scopes``; absent when none judged it."""
    if not alert_ids or not context_scopes:
        return {}
    rows = (await db.execute(
        select(AlertAnalysis.alert_id, AlertAnalysis.sections).where(
            AlertAnalysis.alert_id.in_(alert_ids), AlertAnalysis.scope_id.in_(context_scopes))
    )).all()
    best: dict[uuid.UUID, str] = {}
    for alert_id, sections in rows:
        impact = (sections or {}).get("contextual_impact", "")
        if impact not in _IMPACT_RANK:
            continue
        if alert_id not in best or _IMPACT_RANK[impact] < _IMPACT_RANK[best[alert_id]]:
            best[alert_id] = impact
    return best


@router.get("/alerts", response_model=list[AlertResponse])
async def list_alerts(
    severity: Optional[str] = Query(None),
    scope_id: Optional[uuid.UUID] = Query(None),
    status: Optional[str] = Query(None),
    kev_only: bool = Query(False),
    source: Optional[str] = Query(None),
    search: Optional[str] = Query(None, max_length=200, description="Free-text search on title, summary, external_id"),
    context_impact: Optional[str] = Query(
        None, pattern="^(high|to_verify|medium|low|not_applicable|unjudged)$",
        description="Most pressing contextual impact; 'unjudged' when no contextual watch judged the alert"),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    user: Optional[User] = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    visible = await _user_scope_ids(db, user)
    if not visible:
        return []

    # Pre-filter alert ids by the user's visible scopes via AlertMatch.
    match_q = select(AlertMatch.alert_id).where(AlertMatch.scope_id.in_(visible)).distinct()
    if scope_id is not None:
        if scope_id not in visible:
            raise HTTPException(status_code=403, detail="scope not visible")
        match_q = select(AlertMatch.alert_id).where(AlertMatch.scope_id == scope_id).distinct()
    alert_ids = (await db.execute(match_q)).scalars().all()
    if not alert_ids:
        return []

    q = select(Alert).where(Alert.id.in_(alert_ids))
    if severity:
        q = q.where(Alert.severity == severity.lower())
    if source:
        q = q.where(Alert.source == source.lower())
    if kev_only:
        q = q.where(Alert.kev_listed == True)  # noqa: E712
    # Free-text search — ILIKE on title, summary and external_id. We
    # split on whitespace and AND each token so multi-word queries
    # match all terms. 16K+ NVD rows make client-side filtering
    # impractical, so we push this into SQL.
    if search:
        terms = [t for t in search.strip().split() if t]
        for term in terms[:8]:  # cap term count to avoid runaway queries
            pat = f"%{term}%"
            q = q.where(
                or_(
                    Alert.title.ilike(pat),
                    Alert.summary.ilike(pat),
                    Alert.external_id.ilike(pat),
                )
            )
    # The contextual watches judge their alerts (src/context_triage.py): the
    # most pressing verdict first, then the most recent.
    context_scopes = await _context_scope_ids(db, visible if scope_id is None else {scope_id})
    if context_scopes:
        rank = (select(AlertAnalysis.alert_id, func.min(_impact_rank()).label("rank"))
                .where(AlertAnalysis.scope_id.in_(context_scopes))
                .group_by(AlertAnalysis.alert_id).subquery())
        effective = func.coalesce(rank.c.rank, _UNJUDGED)
        q = q.outerjoin(rank, rank.c.alert_id == Alert.id)
        if context_impact:
            q = q.where(effective == _IMPACT_RANK.get(context_impact, _UNJUDGED))
        q = q.order_by(effective)
    elif context_impact and context_impact != "unjudged":
        return []           # no contextual watch: nothing judged
    q = q.order_by(Alert.published_at.desc().nullslast(), Alert.ingested_at.desc())
    q = q.offset(offset).limit(limit)
    alerts = (await db.execute(q)).scalars().all()
    if not alerts:
        return []

    # Hydrate status (per-user) + matches (with target+scope labels).
    # AlertStatus is keyed on a user id; with auth disabled there is none,
    # so every alert reads as untriaged.
    statuses = {} if user is None else {
        r.alert_id: r for r in (await db.execute(
            select(AlertStatus).where(
                AlertStatus.user_id == user.id,
                AlertStatus.alert_id.in_([a.id for a in alerts]),
            )
        )).scalars().all()
    }
    if status:
        # Filter post-hydration so "new" can also mean "no row yet".
        if status == "new":
            alerts = [a for a in alerts if a.id not in statuses
                      or (statuses[a.id].status == "new")]
        else:
            alerts = [a for a in alerts
                      if a.id in statuses and statuses[a.id].status == status]
    if not alerts:
        return []

    match_rows = (await db.execute(
        select(AlertMatch, WatchTarget.label, WatchTarget.value, WatchTarget.kind, Scope.name)
        .join(WatchTarget, WatchTarget.id == AlertMatch.target_id)
        .join(Scope, Scope.id == AlertMatch.scope_id)
        .where(
            AlertMatch.alert_id.in_([a.id for a in alerts]),
            AlertMatch.scope_id.in_(visible),
        )
    )).all()
    matches_by_alert: dict[uuid.UUID, list[AlertMatchResponse]] = {}
    for m, t_label, t_value, t_kind, s_name in match_rows:
        matches_by_alert.setdefault(m.alert_id, []).append(AlertMatchResponse(
            target_id=m.target_id,
            scope_id=m.scope_id,
            match_kind=m.match_kind,
            match_value=m.match_value,
            matched_at=m.matched_at,
            target_label=t_label or f"{t_kind}:{t_value}",
            scope_name=s_name,
        ))

    impacts = await _context_impacts(db, [a.id for a in alerts], context_scopes)
    out: list[AlertResponse] = []
    for a in alerts:
        st = statuses.get(a.id)
        ar = AlertResponse(
            id=a.id,
            source=a.source,
            external_id=a.external_id,
            title=a.title,
            summary=a.summary,
            severity=a.severity,
            cvss_score=a.cvss_score,
            cvss_vector=a.cvss_vector,
            epss_score=a.epss_score,
            kev_listed=a.kev_listed,
            published_at=a.published_at,
            modified_at=a.modified_at,
            references_json=a.references_json or [],
            affected_json=a.affected_json or [],
            ingested_at=a.ingested_at,
            status=(st.status if st else "new"),
            note=(st.note if st else ""),
            auto_closed_by=(st.auto_closed_by if st else None),
            context_impact=impacts.get(a.id, ""),
            matches=matches_by_alert.get(a.id, []),
        )
        out.append(ar)
    return out


@router.get("/alerts/{alert_id}", response_model=AlertResponse)
async def get_alert(
    alert_id: uuid.UUID,
    user: Optional[User] = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    visible = await _user_scope_ids(db, user)
    if not visible:
        raise HTTPException(status_code=404, detail="alert not found")

    # Visibility check via AlertMatch.
    seen = (await db.execute(
        select(func.count(AlertMatch.id)).where(
            AlertMatch.alert_id == alert_id,
            AlertMatch.scope_id.in_(visible),
        )
    )).scalar_one()
    if not seen:
        raise HTTPException(status_code=404, detail="alert not found")

    a = (await db.execute(select(Alert).where(Alert.id == alert_id))).scalar_one_or_none()
    if not a:
        raise HTTPException(status_code=404, detail="alert not found")

    status_row = None if user is None else (await db.execute(
        select(AlertStatus).where(AlertStatus.alert_id == a.id, AlertStatus.user_id == user.id)
    )).scalar_one_or_none()

    match_rows = (await db.execute(
        select(AlertMatch, WatchTarget.label, WatchTarget.value, WatchTarget.kind, Scope.name)
        .join(WatchTarget, WatchTarget.id == AlertMatch.target_id)
        .join(Scope, Scope.id == AlertMatch.scope_id)
        .where(AlertMatch.alert_id == a.id, AlertMatch.scope_id.in_(visible))
    )).all()

    matches = [AlertMatchResponse(
        target_id=m.target_id,
        scope_id=m.scope_id,
        match_kind=m.match_kind,
        match_value=m.match_value,
        matched_at=m.matched_at,
        target_label=t_label or f"{t_kind}:{t_value}",
        scope_name=s_name,
    ) for m, t_label, t_value, t_kind, s_name in match_rows]

    context_scopes = {m.scope_id for m, *_ in match_rows} & await _context_scope_ids(db, visible)
    return AlertResponse(
        id=a.id, source=a.source, external_id=a.external_id, title=a.title,
        summary=a.summary, severity=a.severity, cvss_score=a.cvss_score,
        cvss_vector=a.cvss_vector, epss_score=a.epss_score, kev_listed=a.kev_listed,
        published_at=a.published_at, modified_at=a.modified_at,
        references_json=a.references_json or [], affected_json=a.affected_json or [],
        ingested_at=a.ingested_at,
        status=(status_row.status if status_row else "new"),
        note=(status_row.note if status_row else ""),
        auto_closed_by=(status_row.auto_closed_by if status_row else None),
        context_impact=(await _context_impacts(db, [a.id], context_scopes)).get(a.id, ""),
        matches=matches,
        context_scope_ids=sorted(context_scopes, key=str),
    )


@router.get("/alerts/{alert_id}/sbom-impact")
async def alert_sbom_impact(
    alert_id: uuid.UUID,
    user: Optional[User] = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Phase 7: cross-reference the alert against the AppSec SBOM.

    Same visibility rule as the alert detail endpoint. The call to AppSec
    uses the service token, which AppSec serves without any ACL, and its
    answer names AppSec's applications, packages and findings: it is only
    made for a caller who holds a role in AppSec (asked to Pilot,
    fail-closed). Anyone else gets an empty answer flagged ``forbidden``.
    """
    from src.appsec_client import forbidden_payload, is_configured, sbom_impact

    visible = await _user_scope_ids(db, user)
    if not visible:
        raise HTTPException(status_code=404, detail="alert not found")

    a = (await db.execute(select(Alert).where(Alert.id == alert_id))).scalar_one_or_none()
    if not a:
        raise HTTPException(status_code=404, detail="alert not found")

    seen = (await db.execute(
        select(func.count(AlertMatch.id)).where(
            AlertMatch.alert_id == alert_id, AlertMatch.scope_id.in_(visible),
        )
    )).scalar_one()
    if not seen:
        raise HTTPException(status_code=404, detail="alert not found")

    if is_configured() and not await sibling_module_role(user, "appsec"):
        return forbidden_payload()

    cve_id = ""
    if a.source == "nvd" and (a.external_id or "").upper().startswith("CVE-"):
        cve_id = a.external_id.upper()
    affected = list(a.affected_json or [])
    return await sbom_impact(cve_id or None, affected)


async def _closable_by_analysis(db: AsyncSession, user: Optional[User], alert: Alert,
                                body: AlertStatusUpdate) -> bool:
    """What a status flagged ``from_analysis`` stands on: a dismissal, and
    the current contextual analysis of the alert in the named scope (a
    contextual watch the caller sees, which matched the alert) proposing no
    action."""
    if body.status != "dismissed" or body.analysis_scope_id is None:
        return False
    from src.analysis import cached_contextual
    try:
        scope = await _context_scope(db, user, alert, body.analysis_scope_id)
    except HTTPException:
        return False
    rows = []
    for lang in ("en", "fr"):
        row = await cached_contextual(db, alert, scope, lang)
        if row is not None:
            rows.append(row)
    return any((r.sections or {}).get("decision") == "no_action" for r in rows)


@router.patch("/alerts/{alert_id}/status", response_model=AlertResponse)
async def update_alert_status(
    alert_id: uuid.UUID,
    body: AlertStatusUpdate,
    request: Request,
    user: Optional[User] = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    visible = await _user_scope_ids(db, user)
    if not visible:
        raise HTTPException(status_code=404, detail="alert not found")

    a = (await db.execute(select(Alert).where(Alert.id == alert_id))).scalar_one_or_none()
    if not a:
        raise HTTPException(status_code=404, detail="alert not found")

    seen = (await db.execute(
        select(func.count(AlertMatch.id)).where(
            AlertMatch.alert_id == alert_id, AlertMatch.scope_id.in_(visible),
        )
    )).scalar_one()
    if not seen:
        raise HTTPException(status_code=404, detail="alert not found")

    if body.from_analysis and not await _closable_by_analysis(db, user, a, body):
        raise HTTPException(status_code=422, detail="no current contextual analysis proposes closing this alert")

    # `alert_statuses.user_id` is half the primary key and a NOT NULL FK:
    # triage is inherently per-user, so this route needs a real identity.
    triager = require_identity(user)
    status_row = (await db.execute(
        select(AlertStatus).where(AlertStatus.alert_id == a.id, AlertStatus.user_id == triager.id)
    )).scalar_one_or_none()
    if status_row is None:
        status_row = AlertStatus(
            alert_id=a.id,
            user_id=triager.id,
            status=body.status,
            note=body.note or "",
            updated_at=datetime.now(timezone.utc),
        )
        db.add(status_row)
    else:
        status_row.status = body.status
        status_row.note = body.note or ""
        status_row.updated_at = datetime.now(timezone.utc)
    # Set by the user: no longer the analysis's to undo.
    status_row.auto_closed_by = None
    await db.commit()
    await log_action(db, user, request, "alert.status",
                     target=f"{a.source}:{a.external_id}",
                     details={"status": body.status, "from_analysis": body.from_analysis,
                              **({"analysis_scope_id": str(body.analysis_scope_id)} if body.from_analysis else {})})
    await db.commit()

    # Re-use get_alert's hydration logic for the response.
    return await get_alert(a.id, user=user, db=db)


@router.post("/alerts/bulk-status")
async def bulk_update_alert_status(
    body: AlertBulkStatusUpdate,
    request: Request,
    user: Optional[User] = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Apply the same per-user triage ``status`` to several alerts in one
    transaction. Visibility is enforced per id: an alert that doesn't
    intersect the caller's scopes is skipped silently (not 404'd), so a
    partially-visible selection still applies cleanly to the visible
    rows. Returns ``{updated, skipped}`` counts.
    """
    visible = await _user_scope_ids(db, user)
    if not visible:
        return {"updated": 0, "skipped": len(body.ids)}

    # Only keep alerts the user can actually see.
    visible_alert_ids = set((await db.execute(
        select(AlertMatch.alert_id).where(
            AlertMatch.alert_id.in_(body.ids),
            AlertMatch.scope_id.in_(visible),
        )
    )).scalars().all())

    if not visible_alert_ids:
        return {"updated": 0, "skipped": len(body.ids)}

    # Same per-user primary key as PATCH /alerts/{id}/status.
    triager = require_identity(user)
    existing = {
        row.alert_id: row for row in (await db.execute(
            select(AlertStatus).where(
                AlertStatus.alert_id.in_(visible_alert_ids),
                AlertStatus.user_id == triager.id,
            )
        )).scalars().all()
    }
    now = datetime.now(timezone.utc)
    note = body.note or ""
    for aid in visible_alert_ids:
        row = existing.get(aid)
        if row is None:
            db.add(AlertStatus(
                alert_id=aid, user_id=triager.id,
                status=body.status, note=note, updated_at=now,
            ))
        else:
            row.status = body.status
            row.note = note
            row.updated_at = now
            row.auto_closed_by = None
    await db.commit()
    await log_action(db, user, request, "alert.bulk_status",
                     target=f"{len(visible_alert_ids)} alerts",
                     details={"status": body.status, "count": len(visible_alert_ids)})
    await db.commit()
    return {
        "updated": len(visible_alert_ids),
        "skipped": len(body.ids) - len(visible_alert_ids),
        "status": body.status,
    }


# ── LLM analysis (Phase 4) ───────────────────────────────────────

async def _ensure_alert_visible(db: AsyncSession, user: Optional[User], alert_id: uuid.UUID) -> Alert:
    visible = await _user_scope_ids(db, user)
    if not visible:
        raise HTTPException(status_code=404, detail="alert not found")
    seen = (await db.execute(
        select(func.count(AlertMatch.id)).where(
            AlertMatch.alert_id == alert_id, AlertMatch.scope_id.in_(visible)
        )
    )).scalar_one()
    if not seen:
        raise HTTPException(status_code=404, detail="alert not found")
    a = (await db.execute(select(Alert).where(Alert.id == alert_id))).scalar_one_or_none()
    if not a:
        raise HTTPException(status_code=404, detail="alert not found")
    return a


async def _context_scope(db: AsyncSession, user: Optional[User], alert: Alert,
                         scope_id: uuid.UUID) -> Scope:
    """The scope a contextual analysis of ``alert`` is asked for: a
    contextual watch with a context, visible to the account, that matched
    the alert."""
    scope = (await db.execute(select(Scope).where(Scope.id == scope_id))).scalar_one_or_none()
    if (scope is None or scope.kind != "contextual" or not (scope.vuln_context or "").strip()
            or scope.id not in await _user_scope_ids(db, user)):
        raise HTTPException(status_code=404, detail="scope not found")
    matched = (await db.execute(
        select(func.count(AlertMatch.id)).where(
            AlertMatch.alert_id == alert.id, AlertMatch.scope_id == scope.id,
        )
    )).scalar_one()
    if not matched:
        raise HTTPException(status_code=404, detail="scope not found")
    return scope


@router.get("/alerts/{alert_id}/analysis", response_model=AlertAnalysisResponse | None)
async def get_alert_analysis(
    alert_id: uuid.UUID,
    language: Optional[str] = Query(None, pattern="^(fr|en)$"),
    scope_id: Optional[uuid.UUID] = Query(None),
    user: Optional[User] = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    a = await _ensure_alert_visible(db, user, alert_id)
    if scope_id is not None:
        from src.analysis import cached_contextual
        scope = await _context_scope(db, user, a, scope_id)
        row = await cached_contextual(db, a, scope, language or "en")
        if row is not None:
            return AlertAnalysisResponse.model_validate(row)
        # The verdict the alerts list sorts by, judged before the last change
        # of the alert, context or technologies: shown, flagged stale, until
        # the automatic analysis judges it again.
        from src.context_triage import _latest_verdict
        row = await _latest_verdict(db, a.id, scope.id)
        return AlertAnalysisResponse.model_validate(row).model_copy(update={"stale": True}) if row else None
    from src.analysis import compute_alert_hash
    h = compute_alert_hash(a)
    lang = language or "en"
    # Try the requested language first; fall back to any cached row so
    # an existing EN analysis still shows up if the user toggles locale
    # before regenerating.
    generic = (AlertAnalysis.alert_id == a.id, AlertAnalysis.scope_id.is_(None),
               AlertAnalysis.content_hash == h)
    row = (await db.execute(
        select(AlertAnalysis).where(*generic, AlertAnalysis.language == lang)
    )).scalar_one_or_none()
    if row is None:
        row = (await db.execute(
            select(AlertAnalysis).where(*generic).limit(1)
        )).scalar_one_or_none()
    if not row:
        return None
    return AlertAnalysisResponse.model_validate(row)


@router.post("/alerts/{alert_id}/analyze", response_model=AlertAnalysisResponse)
async def analyze_alert(
    alert_id: uuid.UUID,
    request: Request,
    language: Optional[str] = Query(None, pattern="^(fr|en)$"),
    scope_id: Optional[uuid.UUID] = Query(None),
    force: bool = Query(False),
    user: Optional[User] = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    a = await _ensure_alert_visible(db, user, alert_id)
    # AI gate shared with every AI route: only administrators and accounts
    # granted ai_enabled may trigger an LLM call. Managed-mode keys live on
    # Pilot.
    _check_ai_access(user)
    # English when no language is given. The frontend always passes the
    # active locale; this fallback only kicks in for API callers that omit
    # the param.
    lang = language or "en"
    details = {"language": lang, "force": force}
    if scope_id is not None:
        from src.analysis import generate_or_get_contextual
        scope = await _context_scope(db, user, a, scope_id)
        row = await generate_or_get_contextual(db, a, scope, user, force=force, language=lang)
        details["scope_id"] = str(scope.id)
        # The verdict may close the alert, or reopen one closed automatically.
        from src.context_triage import settle_statuses
        await settle_statuses(db, a)
    else:
        from src.analysis import generate_or_get
        row = await generate_or_get(db, a, user, force=force, language=lang)
    await log_action(db, user, request, "alert.analyze",
                     target=f"{a.source}:{a.external_id}",
                     details={"provider": row.provider, "model": row.model, **details})
    await db.commit()
    return AlertAnalysisResponse.model_validate(row)


# ── Feed state (read-only for users, admin trigger) ──────────────

@router.get("/feeds", response_model=list[FeedStateResponse])
async def list_feeds(
    user: Optional[User] = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    rows = (await db.execute(
        select(FeedState).order_by(FeedState.source)
    )).scalars().all()
    # Cumulative totals per source — the per-run items_seen/items_new
    # columns get overwritten every tick, so users need an absolute
    # number to know whether a feed is actually populating the DB.
    totals_raw = (await db.execute(
        select(Alert.source, func.count(Alert.id)).group_by(Alert.source)
    )).all()
    totals = {src: int(cnt) for src, cnt in totals_raw}
    out: list[FeedStateResponse] = []
    for r in rows:
        resp = FeedStateResponse.model_validate(r)
        resp.total_in_db = totals.get(r.source, 0)
        out.append(resp)
    return out


@router.post("/feeds/{source}/run")
async def run_feed_now(
    source: str,
    request: Request,
    user: Optional[User] = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    # user is None => auth disabled => admin by contract.
    if user is not None and (user.role or "").lower() != "admin":
        raise HTTPException(status_code=403, detail="admin only")
    from src.scheduler import trigger_now
    result = await trigger_now(source)
    await log_action(db, user, request, "feed.run", target=source, details=result)
    await db.commit()
    if not result.get("ok"):
        raise HTTPException(status_code=400, detail=result.get("error", "unknown"))
    return result
