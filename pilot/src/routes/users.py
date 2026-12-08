from __future__ import annotations

import os
import uuid
from datetime import datetime, timezone

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import delete, select, func, update
from sqlalchemy.ext.asyncio import AsyncSession

from src.auth import get_current_user, require_admin
from src.database import get_db
from src.models import ModuleRegistry, NotificationPrefs, SuiteRole, User, UserSuiteRole
from src.routes.auth import _ensure_directory_entry
from src.routes.directory import _push_personnel_to_modules, _retire_directory_entry
from src.schemas import UserResponse, UserUpdate
from src.suite_roles import apply_effective, check_rights, count_admins, effective_permissions, keep_an_admin, lock_rights, roles_by_user

router = APIRouter(prefix="/api/users", tags=["users"])

SERVICE_TOKEN = os.getenv("SERVICE_TOKEN", "")

# Module answers that settle a deletion. `skipped` is a module registered
# without an internal_url: no backend, so no `users` row to hold the person.
# `unsupported` (an image without the delete-user route) is NOT settled: the
# module keeps its row until its image is updated and the deletion retried.
_DELETION_CONFIRMED = ("deleted", "absent", "skipped")


def _other_active_admins(target: User):
    """Admins left besides `target`; one whose deletion is under way can no
    longer sign in, so it does not count."""
    return (select(func.count()).select_from(User)
            .where(User.role == "admin", User.id != target.id,
                   User.deletion_requested_at.is_(None)))


def _response(target: User, roles: list[SuiteRole]) -> UserResponse:
    """The user with their suite roles, overrides and the source of each
    effective right."""
    _, sources = effective_permissions([r.permissions for r in roles], target.permission_overrides)
    out = UserResponse.model_validate(target)
    out.suite_roles = [str(r.id) for r in roles]
    out.permission_overrides = dict(target.permission_overrides or {})
    out.permission_sources = sources
    return out


@router.get("", response_model=list[UserResponse])
async def list_users(user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    require_admin(user)
    result = await db.execute(select(User).order_by(User.created_at.desc()))
    held = await roles_by_user(db)
    return [_response(u, held.get(u.id, [])) for u in result.scalars().all()]


async def _set_suite_roles(db: AsyncSession, target: User, role_ids: list[uuid.UUID]) -> list[SuiteRole]:
    wanted = set(role_ids)
    roles = list((await db.execute(select(SuiteRole).where(SuiteRole.id.in_(wanted)))).scalars().all()) if wanted else []
    missing = wanted - {r.id for r in roles}
    if missing:
        raise HTTPException(status_code=400, detail=f"Unknown role: {sorted(map(str, missing))[0]}")
    await db.execute(delete(UserSuiteRole).where(UserSuiteRole.user_id == target.id))
    for r in roles:
        db.add(UserSuiteRole(user_id=target.id, role_id=r.id))
    return sorted(roles, key=lambda r: r.name)


@router.put("/{user_id}", response_model=UserResponse)
async def update_user(user_id: uuid.UUID, body: UserUpdate, request: Request,
                      user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    require_admin(user)
    await lock_rights(db)
    # Read again under the lock: the acting admin editing their own account
    # is already in the session, loaded before it.
    target = await db.get(User, user_id, populate_existing=True)
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    if target.deletion_requested_at is not None:
        raise HTTPException(status_code=409, detail="Refused: this account is being deleted.")
    if body.permissions is not None or body.modules is not None or body.role is not None:
        # The effective right — on each module and on Pilot (`role`) — follows
        # the suite roles and the overrides: a client still writing it would
        # see its change undone at the next role edit. Refused, so it is noticed.
        raise HTTPException(status_code=400,
                            detail="role, permissions and modules are computed: set suite_roles and overrides instead.")
    admins = await count_admins(db)
    rights_before = {**(target.permissions or {}), "pilot": target.role}
    journal: dict = {}
    if body.status is not None:
        if body.status not in ("pending", "active"):
            raise HTTPException(status_code=400, detail="Invalid status")
        was = "pending" if target.role == "pending" else "active"
        if body.status != was:
            if was == "pending":
                # Approval: the account enters the directory now, not at its
                # first sign-in attempt (see _upsert_user). Its Pilot right
                # is set below, with the others.
                await _ensure_directory_entry(db, target.email, target.name or "")
                target.role = "viewer"
            else:
                target.role = "pending"
            journal["status"] = {"before": was, "after": body.status}
    if body.overrides is not None:
        try:
            overrides = check_rights(body.overrides, allow_none=True)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=f"Invalid overrides: {e}")
        journal["overrides"] = {"before": dict(target.permission_overrides or {}), "after": overrides}
        target.permission_overrides = overrides
    if body.suite_roles is not None:
        before = [r.name for r in (await roles_by_user(db, [target.id])).get(target.id, [])]
        roles = await _set_suite_roles(db, target, body.suite_roles)
        journal["suite_roles"] = {"before": before, "after": [r.name for r in roles]}
    else:
        roles = (await roles_by_user(db, [target.id])).get(target.id, [])
    if journal:
        apply_effective(target, roles)
        # The last administrator cannot be suspended or lose the right,
        # whether by an override, by a role withdrawn or by themselves.
        await keep_an_admin(db, admins)
        journal["permissions"] = {"before": rights_before, "after": {**target.permissions, "pilot": target.role}}
        request.state.journal_details = journal
    if body.ai_enabled is not None:
        target.ai_enabled = body.ai_enabled
    await db.commit()
    await db.refresh(target)
    if body.ai_enabled is not None:
        # Pushed to the modules once committed: lock_rights is released, and
        # a slow module holds no other rights change back.
        await _sync_user_to_modules(target, db)
    return _response(target, roles)


@router.delete("/{user_id}")
async def delete_user(user_id: uuid.UUID, user: User = Depends(get_current_user),
                      db: AsyncSession = Depends(get_db)):
    """Delete an account and its habilitations across the whole suite.

    Each module keeps its own `users` row — that is where the module role
    lives. Deleting only here would leave a role behind in every module, with
    no way to see it from Pilot: exactly the leftovers this route exists to
    prevent. Modules are de-provisioned first, then the local row (its
    notification_prefs and digest_runs follow by CASCADE).

    The Pilot row goes only once every module has confirmed. Until then it
    stays, flagged `deletion_requested_at`: it cannot sign in, modules see
    it inactive, and the address cannot open a new account — otherwise the
    next holder of the address would be matched, by email, to the row a
    silent module kept. Calling this route again retries the modules.

    The first call also detaches the person's directory entry from the
    address (kept, inactive) and drops their digest subscription.

    Objects the person owned are kept everywhere: `owner_id` is ON DELETE SET
    NULL, so an analysis, a project or a Watch scope survives its owner.

    NOT a de-provisioning of the identity provider: if the account still
    exists in Entra/Google, signing in re-creates these rows.
    """
    require_admin(user)
    target = await db.get(User, user_id)
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    # Same guard as the role change: no path back through the UI once the
    # suite has no administrator left — under the same lock, so a deletion
    # and a demotion of the last other admin cannot both pass.
    await lock_rights(db)
    await db.refresh(target)
    if target.role == "admin":
        remaining = await db.execute(_other_active_admins(target))
        if not remaining.scalar():
            raise HTTPException(
                status_code=409,
                detail="Refused: this would leave the suite without an administrator.",
            )
    if user is not None and target.id == user.id:
        raise HTTPException(status_code=409, detail="Refused: cannot delete your own account.")

    email = target.email
    if target.deletion_requested_at is None:
        # Committed before the modules are called: the account is locked out
        # whatever they answer, and however long they take.
        target.deletion_requested_at = datetime.now(timezone.utc)
        retired = await _retire_directory_entry(db, email)
        await db.execute(delete(NotificationPrefs).where(NotificationPrefs.user_id == target.id))
        await db.commit()
        if retired:
            # Access marks the person inactif and keeps the address its
            # connectors match accounts by (FEAT-74 lot 3b).
            await _push_personnel_to_modules(db, retired)
    report = await _delete_user_in_modules(email, db)
    # A module that did not confirm keeps its row: the account stays, pending,
    # rather than claiming a clean deletion.
    failed = sorted(m for m, r in report.items() if r not in _DELETION_CONFIRMED)

    from src.audit import log_write
    await log_write(db, user, None, "user.delete",
                    entity_type="user", entity_id=str(target.id), target=email,
                    details={"modules": report, "pending": failed})
    # By id, not through the loaded object: a concurrent retry may have
    # removed the row meanwhile, which is the outcome asked for, not an error.
    if failed:
        res = await db.execute(update(User).where(User.id == target.id).values(deletion_report=report))
        if not res.rowcount:
            # That other retry got every module to confirm: this attempt's
            # answers are moot.
            failed, report = [], {}
    else:
        await db.execute(delete(User).where(User.id == target.id))
    await db.commit()
    return {"ok": True, "email": email, "modules": report, "failed": failed,
            "pending": bool(failed)}


async def _delete_user_in_modules(email: str, db: AsyncSession) -> dict:
    """De-provision `email` in every registered module. Never raises."""
    result = await db.execute(select(ModuleRegistry))
    headers = {"X-Service-Token": SERVICE_TOKEN, "Content-Type": "application/json"}
    report: dict[str, str] = {}
    async with httpx.AsyncClient(timeout=5.0) as client:
        for m in result.scalars().all():
            if not m.internal_url:
                report[m.id] = "skipped"
                continue
            try:
                resp = await client.post(
                    m.internal_url.rstrip("/") + "/api/internal/delete-user",
                    headers=headers, json={"email": email})
                if resp.status_code == 404:
                    # Module still on an image without the route.
                    report[m.id] = "unsupported"
                elif not resp.is_success:
                    report[m.id] = f"HTTP {resp.status_code}"
                else:
                    report[m.id] = "deleted" if resp.json().get("deleted") else "absent"
            except Exception as e:
                report[m.id] = f"error: {str(e)[:40]}"
    return report


async def _sync_user_to_modules(target: User, db: AsyncSession) -> None:
    """Push user ai_enabled (and role) to all modules that have a backend."""
    result = await db.execute(select(ModuleRegistry))
    modules = result.scalars().all()
    headers = {"X-Service-Token": SERVICE_TOKEN, "Content-Type": "application/json"}

    payload = {
        "id": str(target.id),
        "email": target.email,
        "name": target.name or "",
        "ai_enabled": target.ai_enabled or "false",
    }

    async with httpx.AsyncClient(timeout=5.0) as client:
        for m in modules:
            if not m.internal_url:
                continue
            try:
                await client.post(
                    m.internal_url.rstrip("/") + "/api/internal/sync-user",
                    headers=headers,
                    json=payload,
                )
            except Exception:
                pass  # Best effort
