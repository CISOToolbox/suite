"""Contextual watch: judge its alerts automatically, then act on the verdicts.

A contextual watch describes its environment; every alert its technologies
match can be judged in that context (src/analysis.py,
generate_or_get_contextual). This module does it without waiting for a
click, so that the alerts list and the digest put the pressing ones first:

- a background pass judges, for each contextual watch, the open alerts it
  matches that have no verdict for the current alert, context and
  technologies: the most serious first (KEV, then CVSS), a few per pass, one
  call at a time. An alert closed by hand is not judged again; one closed
  automatically is, so that a changed context can reopen it;
- after each verdict, :func:`settle_statuses` dismisses the alert for the
  users who see it only through contextual watches that all found it not
  applicable with no action, and who never triaged it. The status carries the
  justification and the watch (``AlertStatus.auto_closed_by``). A KEV-listed
  alert is never closed this way. When the verdict no longer holds, the
  automatic status is removed and the alert is untriaged again. A status a
  user set is never touched.

The pass runs every few minutes and is woken early by new matches, a
finished extraction or a retouched technology (:func:`wake`). Without AI
configured, it stops at the first call and tries again on the next pass.
"""
from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import datetime, timezone

from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from src.analysis import compute_context_hash, generate_or_get_contextual, scope_technologies
from src.database import async_session
from src.models import (
    Alert, AlertAnalysis, AlertMatch, AlertStatus, Scope, ScopeRecipient, User,
)

logger = logging.getLogger("watch-context-triage")

PASS_SECONDS = 300          # between two passes, unless woken
PASS_MAX_ANALYSES = 20      # AI calls per pass: the rest waits for the next one
_CLOSED_BY_HAND = ("dismissed", "resolved")

_wake = asyncio.Event()
_task: asyncio.Task | None = None


def wake() -> None:
    """Run the next pass now (new matches, new technologies, new context)."""
    _wake.set()


def _language() -> str:
    # The language the digest asks its analyses in: a verdict judged here is
    # the one the digest shows.
    from src.digest import _digest_language
    return _digest_language()


def _not_applicable(row: AlertAnalysis | None) -> bool:
    sections = (row.sections if row else None) or {}
    return sections.get("contextual_impact") == "not_applicable" and sections.get("decision") == "no_action"


async def _latest_verdict(db: AsyncSession, alert_id: uuid.UUID, scope_id: uuid.UUID) -> AlertAnalysis | None:
    return (await db.execute(
        select(AlertAnalysis)
        .where(AlertAnalysis.alert_id == alert_id, AlertAnalysis.scope_id == scope_id)
        .order_by(AlertAnalysis.generated_at.desc())
        .limit(1)
    )).scalar_one_or_none()


async def settle_statuses(db: AsyncSession, alert: Alert) -> None:
    """Dismiss ``alert`` for the users whose every watch matching it is a
    contextual one that found it not applicable with no action, and who never
    triaged it; untriage it where such an automatic dismissal no longer
    holds. Commits."""
    scope_ids = set((await db.execute(
        select(AlertMatch.scope_id).where(AlertMatch.alert_id == alert.id)
    )).scalars().all())
    scopes = (await db.execute(select(Scope).where(Scope.id.in_(scope_ids)))).scalars().all() if scope_ids else []
    verdicts: dict[uuid.UUID, AlertAnalysis | None] = {}
    for s in scopes:
        verdicts[s.id] = (await _latest_verdict(db, alert.id, s.id)
                          if (s.kind or "vuln") == "contextual" and (s.vuln_context or "").strip() else None)

    # The users each scope reaches: its owner and the recipients with an account.
    reach: dict[uuid.UUID, set[uuid.UUID]] = {}
    for s in scopes:
        if s.owner_id:
            reach.setdefault(s.owner_id, set()).add(s.id)
    if scopes:
        rows = (await db.execute(
            select(ScopeRecipient.scope_id, User.id)
            .join(User, func.lower(User.email) == ScopeRecipient.email)
            .where(ScopeRecipient.scope_id.in_([s.id for s in scopes]))
        )).all()
        for scope_id, user_id in rows:
            reach.setdefault(user_id, set()).add(scope_id)

    statuses = {r.user_id: r for r in (await db.execute(
        select(AlertStatus).where(AlertStatus.alert_id == alert.id)
    )).scalars().all()}
    now = datetime.now(timezone.utc)
    for user_id, seen in reach.items():
        closing = (not alert.kev_listed and bool(seen)
                   and all(_not_applicable(verdicts.get(sid)) for sid in seen))
        row = statuses.get(user_id)
        if closing and row is None:
            by = sorted(seen, key=str)[0]
            db.add(AlertStatus(alert_id=alert.id, user_id=user_id, status="dismissed",
                               note=((verdicts[by].sections or {}).get("justification") or "")[:5000],
                               auto_closed_by=by, updated_at=now))
        elif not closing and row is not None and row.auto_closed_by is not None:
            await db.delete(row)
    # An automatic dismissal for a user the alert no longer reaches.
    for user_id, row in statuses.items():
        if user_id not in reach and row.auto_closed_by is not None:
            await db.delete(row)
    await db.commit()


async def _open_alerts(db: AsyncSession, scope: Scope) -> list[Alert]:
    """The alerts ``scope`` matches that its owner has not closed by hand,
    the most serious first."""
    closed: set[uuid.UUID] = set()
    if scope.owner_id:
        closed = set((await db.execute(
            select(AlertStatus.alert_id).where(
                AlertStatus.user_id == scope.owner_id,
                AlertStatus.status.in_(_CLOSED_BY_HAND),
                AlertStatus.auto_closed_by.is_(None),
            )
        )).scalars().all())
    ids = select(AlertMatch.alert_id).where(AlertMatch.scope_id == scope.id).distinct()
    alerts = (await db.execute(
        select(Alert).where(Alert.id.in_(ids)).order_by(
            Alert.kev_listed.desc(), Alert.cvss_score.desc().nullslast(),
            Alert.published_at.desc().nullslast())
    )).scalars().all()
    return [a for a in alerts if a.id not in closed]


async def run_pass(max_analyses: int = PASS_MAX_ANALYSES) -> int:
    """Judge what is due, settle the statuses it bears on. Returns the number
    of AI calls made."""
    made = 0
    language = _language()
    async with async_session() as db:
        scopes = (await db.execute(
            select(Scope).where(Scope.kind == "contextual", Scope.vuln_context != "",
                                # Its technologies are about to change.
                                Scope.context_extraction_started_at.is_(None))
        )).scalars().all()
        for scope in scopes:
            targets = await scope_technologies(db, scope.id)
            for alert in await _open_alerts(db, scope):
                h = compute_context_hash(alert, scope, targets)
                current = (await db.execute(
                    select(func.count(AlertAnalysis.id)).where(
                        AlertAnalysis.alert_id == alert.id, AlertAnalysis.scope_id == scope.id,
                        AlertAnalysis.content_hash == h)
                )).scalar_one()
                if not current:
                    if made >= max_analyses:
                        wake()          # more to do: go on right after this pass
                        return made
                    try:
                        await generate_or_get_contextual(db, alert, scope, None, language=language)
                    except Exception as e:  # AI not configured, provider down, bad reply
                        await db.rollback()
                        logger.warning("automatic contextual analysis stopped: %s", type(e).__name__)
                        return made
                    made += 1
                await settle_statuses(db, alert)
    return made


async def _loop() -> None:
    await asyncio.sleep(30)
    while True:
        _wake.clear()
        try:
            made = await run_pass()
            if made:
                logger.info("automatic contextual analysis: %d alerts judged", made)
        except asyncio.CancelledError:
            raise
        except Exception:  # pragma: no cover — never let the loop die
            logger.exception("automatic contextual analysis pass failed")
        try:
            await asyncio.wait_for(_wake.wait(), timeout=PASS_SECONDS)
        except asyncio.TimeoutError:
            pass


def start() -> None:
    global _task
    if _task is None or _task.done():
        _task = asyncio.get_event_loop().create_task(_loop())
