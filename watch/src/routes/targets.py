"""Phase 2: watch targets — technologies surveyed inside a scope.

Routes nest under /api/scopes/{scope_id}/targets so the scope visibility
rule (owner OR recipient) is enforced before any target call. Only the
scope owner can mutate targets; recipients can list them (digest preview).
Adding or editing a target also needs a module role that can edit.

A contextual watch derives its technologies from its context
(src/context_extraction.py). Its owner may still retouch them: one added or
edited by hand becomes "manual", which the extraction leaves alone; one
removed is kept "excluded" (disabled, without matches) so the extraction does
not bring it back, until it is restored.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select, delete
from sqlalchemy.ext.asyncio import AsyncSession

from src.audit import log_action
from src.auth import get_current_user, require_edit_role
from src.database import get_db
from src.models import Alert, AlertMatch, Scope, User, WatchTarget
from src.scope_access import manages, visible as _scope_visible
from src.schemas import (
    WatchTargetCreate, WatchTargetUpdate, WatchTargetResponse,
)
from src.target_validation import validate_target, TargetValidationError
from src.matcher import match_target

router = APIRouter(prefix="/api/scopes", tags=["targets"])


async def _load_scope_for(user: Optional[User], db: AsyncSession, scope_id: uuid.UUID, owner_only: bool = False) -> Scope:
    scope = (await db.execute(select(Scope).where(Scope.id == scope_id))).scalar_one_or_none()
    if not scope:
        raise HTTPException(status_code=404, detail="scope not found")
    if owner_only:
        # user is None => auth disabled => admin: the owner-only gate does not apply.
        if not manages(scope, user):
            raise HTTPException(status_code=403, detail="only the owner can mutate targets")
        # A threat watch has no technology.
        if (scope.kind or "vuln") == "threat":
            raise HTTPException(status_code=422, detail="a threat watch has no technology")
    else:
        if not await _scope_visible(db, scope, user):
            raise HTTPException(status_code=403, detail="not allowed")
    return scope


def _contextual(scope: Scope) -> bool:
    return (scope.kind or "vuln") == "contextual"


async def _find(db: AsyncSession, scope_id: uuid.UUID, kind: str, value: str) -> Optional[WatchTarget]:
    return (await db.execute(
        select(WatchTarget).where(
            WatchTarget.scope_id == scope_id, WatchTarget.kind == kind, WatchTarget.value == value,
        )
    )).scalar_one_or_none()


async def _load_target(db: AsyncSession, scope_id: uuid.UUID, target_id: uuid.UUID) -> WatchTarget:
    target = (await db.execute(
        select(WatchTarget).where(WatchTarget.id == target_id, WatchTarget.scope_id == scope_id)
    )).scalar_one_or_none()
    if not target:
        raise HTTPException(status_code=404, detail="target not found")
    return target


async def _backfill(db: AsyncSession, target: WatchTarget) -> None:
    """Match the technology against the most recent ingested alerts, so the
    user sees immediate triage value instead of waiting for the next feed
    tick."""
    try:
        if await match_target(db, target):
            await db.commit()
    except Exception:  # pragma: no cover — defensive, never block the change
        await db.rollback()


async def _unmatched(db: AsyncSession, target: WatchTarget) -> list[uuid.UUID]:
    """Drop the matches of ``target``; returns the alerts they were for."""
    ids = list((await db.execute(
        select(AlertMatch.alert_id).where(AlertMatch.target_id == target.id)
    )).scalars().all())
    await db.execute(delete(AlertMatch).where(AlertMatch.target_id == target.id))
    return ids


async def _retouched(db: AsyncSession, scope: Scope, alert_ids: list[uuid.UUID]) -> None:
    """After a change to the technologies of a contextual watch: alerts it
    no longer matches lose an automatic dismissal that rested on it, and its
    alerts are judged again (src/context_triage.py)."""
    if not _contextual(scope):
        return
    from src import context_triage
    for alert_id in set(alert_ids):
        alert = await db.get(Alert, alert_id)
        if alert is not None:
            await context_triage.settle_statuses(db, alert)
    context_triage.wake()


@router.get("/{scope_id}/targets", response_model=list[WatchTargetResponse])
async def list_targets(scope_id: uuid.UUID, user: Optional[User] = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    await _load_scope_for(user, db, scope_id, owner_only=False)
    rows = (await db.execute(
        select(WatchTarget).where(WatchTarget.scope_id == scope_id).order_by(WatchTarget.kind, WatchTarget.value)
    )).scalars().all()
    return [WatchTargetResponse.model_validate(r) for r in rows]


@router.post("/{scope_id}/targets", response_model=WatchTargetResponse, status_code=201)
async def create_target(
    scope_id: uuid.UUID,
    body: WatchTargetCreate,
    request: Request,
    user: Optional[User] = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    require_edit_role(user)
    scope = await _load_scope_for(user, db, scope_id, owner_only=True)
    try:
        norm_value = validate_target(body.kind, body.value)
    except TargetValidationError as e:
        raise HTTPException(status_code=422, detail=str(e))

    now = datetime.now(timezone.utc)
    existing = await _find(db, scope_id, body.kind, norm_value)
    if existing and existing.origin != "excluded":
        raise HTTPException(status_code=409, detail="target already exists in this scope")
    if existing:
        # Added back by hand after being excluded: it is the owner's now.
        target = existing
    else:
        target = WatchTarget(id=uuid.uuid4(), scope_id=scope_id, kind=body.kind, value=norm_value,
                             created_at=now)
        db.add(target)
    target.label = (body.label or "").strip()
    target.version_constraint = (body.version_constraint or "").strip()
    target.notes = (body.notes or "").strip()
    target.enabled = bool(body.enabled)
    target.origin = "manual"
    target.updated_at = now
    await db.commit()
    await db.refresh(target)
    await _backfill(db, target)
    await _retouched(db, scope, [])
    await log_action(db, user, request, "target.create",
                     target=f"{scope.name} / {body.kind}:{norm_value}",
                     details=str(target.id))
    await db.commit()
    return WatchTargetResponse.model_validate(target)


@router.patch("/{scope_id}/targets/{target_id}", response_model=WatchTargetResponse)
async def update_target(
    scope_id: uuid.UUID,
    target_id: uuid.UUID,
    body: WatchTargetUpdate,
    request: Request,
    user: Optional[User] = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    require_edit_role(user)
    scope = await _load_scope_for(user, db, scope_id, owner_only=True)
    target = await _load_target(db, scope_id, target_id)
    if target.origin == "excluded":
        raise HTTPException(status_code=422, detail="this technology is excluded: restore it first")
    now = datetime.now(timezone.utc)

    rekeyed = False
    unmatched: list[uuid.UUID] = []
    new_kind = body.kind or target.kind
    if body.kind is not None or body.value is not None:
        try:
            new_value = validate_target(new_kind, body.value if body.value is not None else target.value)
        except TargetValidationError as e:
            raise HTTPException(status_code=422, detail=str(e))
        if (new_kind, new_value) != (target.kind, target.value):
            other = await _find(db, scope_id, new_kind, new_value)
            if other and other.origin != "excluded":
                raise HTTPException(status_code=409, detail="target already exists in this scope")
            if other:
                await db.delete(other)
            # Its matches were computed for the old key.
            unmatched = await _unmatched(db, target)
            old_kind, old_value, old_label = target.kind, target.value, target.label
            target.kind, target.value = new_kind, new_value
            await db.flush()
            if target.origin == "extracted":
                # The extraction would bring the old technology back.
                db.add(WatchTarget(id=uuid.uuid4(), scope_id=scope_id, kind=old_kind, value=old_value,
                                   label=old_label, enabled=False, origin="excluded",
                                   created_at=now, updated_at=now))
            rekeyed = True
    if body.label is not None:
        target.label = body.label.strip()
    if body.version_constraint is not None:
        target.version_constraint = body.version_constraint.strip()
    if body.notes is not None:
        target.notes = body.notes.strip()
    if body.enabled is not None:
        target.enabled = bool(body.enabled)
    if _contextual(scope):
        # Retouched by hand: the extraction leaves it alone from now on.
        target.origin = "manual"
    target.updated_at = now
    await db.commit()
    await db.refresh(target)
    if rekeyed and target.enabled:
        await _backfill(db, target)
    await _retouched(db, scope, unmatched)
    await log_action(db, user, request, "target.update",
                     target=f"{scope.name} / {target.kind}:{target.value}",
                     details=str(target.id))
    await db.commit()
    return WatchTargetResponse.model_validate(target)


@router.delete("/{scope_id}/targets/{target_id}", status_code=204)
async def remove_target(
    scope_id: uuid.UUID,
    target_id: uuid.UUID,
    request: Request,
    user: Optional[User] = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    scope = await _load_scope_for(user, db, scope_id, owner_only=True)
    target = await _load_target(db, scope_id, target_id)
    label = f"{target.kind}:{target.value}"
    if _contextual(scope):
        if target.origin == "excluded":
            raise HTTPException(status_code=422, detail="this technology is already excluded")
        # Kept, disabled and without matches, so that the extraction does
        # not bring it back.
        unmatched = await _unmatched(db, target)
        target.origin = "excluded"
        target.enabled = False
        target.updated_at = datetime.now(timezone.utc)
        action = "target.exclude"
    else:
        await db.delete(target)
        action = "target.delete"
        unmatched = []
    await db.commit()
    await _retouched(db, scope, unmatched)
    await log_action(db, user, request, action,
                     target=f"{scope.name} / {label}", details=str(target_id))
    await db.commit()
    return None


@router.post("/{scope_id}/targets/{target_id}/restore", status_code=204)
async def restore_target(
    scope_id: uuid.UUID,
    target_id: uuid.UUID,
    request: Request,
    user: Optional[User] = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Lift the exclusion of a technology of a contextual watch: the next
    extraction derives it again if the context still names it."""
    require_edit_role(user)
    scope = await _load_scope_for(user, db, scope_id, owner_only=True)
    target = await _load_target(db, scope_id, target_id)
    if target.origin != "excluded":
        raise HTTPException(status_code=422, detail="this technology is not excluded")
    label = f"{target.kind}:{target.value}"
    await db.delete(target)
    await db.commit()
    await log_action(db, user, request, "target.restore",
                     target=f"{scope.name} / {label}", details=str(target_id))
    await db.commit()
    return None
