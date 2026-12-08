"""Suite roles (FEAT-80): rights per module defined once and held by users.

Admin only. Every write recomputes the effective right of the users it
touches (src/suite_roles.py); their overrides are never touched, and a write
that would leave the suite without an administrator is refused.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from src.auth import get_current_user, require_admin
from src.database import get_db
from src.models import SuiteRole, User, UserSuiteRole
from src.suite_roles import check_rights, count_admins, holders, keep_an_admin, lock_rights, recompute

router = APIRouter(prefix="/api/suite-roles", tags=["suite-roles"])


def _name(value: object) -> str:
    name = " ".join(str(value or "").split())
    if not name:
        raise HTTPException(status_code=400, detail="A role needs a name")
    if len(name) > 255:
        raise HTTPException(status_code=400, detail="Role name too long (255 characters max)")
    return name


def _rights(value: object) -> dict[str, str]:
    try:
        return check_rights(value, allow_none=False)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=f"Invalid permissions: {e}")


async def _unique_name(db: AsyncSession, name: str, exclude: uuid.UUID | None = None) -> None:
    q = select(SuiteRole.id).where(func.lower(SuiteRole.name) == name.lower())
    if exclude is not None:
        q = q.where(SuiteRole.id != exclude)
    if (await db.execute(q)).first():
        raise HTTPException(status_code=409, detail="A role with this name already exists")


def _to_dict(r: SuiteRole, holder_ids: list[uuid.UUID]) -> dict:
    return {
        "id": str(r.id),
        "name": r.name,
        "description": r.description or "",
        "permissions": dict(r.permissions or {}),
        "holders": sorted(str(u) for u in holder_ids),
    }


async def _one(db: AsyncSession, role: SuiteRole) -> dict:
    return _to_dict(role, await holders(db, role.id))


@router.get("")
async def list_suite_roles(user: Optional[User] = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    require_admin(user)
    held: dict[uuid.UUID, list[uuid.UUID]] = {}
    for link in (await db.execute(select(UserSuiteRole))).scalars().all():
        held.setdefault(link.role_id, []).append(link.user_id)
    roles = (await db.execute(select(SuiteRole).order_by(SuiteRole.name))).scalars().all()
    return [_to_dict(r, held.get(r.id, [])) for r in roles]


@router.post("", status_code=201)
async def create_suite_role(body: dict, request: Request, user: Optional[User] = Depends(get_current_user),
                            db: AsyncSession = Depends(get_db)):
    require_admin(user)
    name = _name(body.get("name"))
    await lock_rights(db)
    await _unique_name(db, name)
    role = SuiteRole(name=name, description=str(body.get("description") or "").strip(),
                     permissions=_rights(body.get("permissions") or {}))
    db.add(role)
    await db.commit()
    request.state.journal_details = {"name": role.name, "permissions": role.permissions}
    return await _one(db, role)


@router.put("/{role_id}")
async def update_suite_role(role_id: uuid.UUID, body: dict, request: Request,
                            user: Optional[User] = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    require_admin(user)
    await lock_rights(db)
    role = await db.get(SuiteRole, role_id)
    if not role:
        raise HTTPException(status_code=404, detail="Role not found")
    before = {"name": role.name, "permissions": dict(role.permissions or {})}
    if "name" in body:
        name = _name(body.get("name"))
        await _unique_name(db, name, exclude=role.id)
        role.name = name
    if "description" in body:
        role.description = str(body.get("description") or "").strip()
    if "permissions" in body and "permissions_set" in body:
        raise HTTPException(status_code=400, detail="Send permissions or permissions_set, not both")
    if "permissions" in body:
        role.permissions = _rights(body.get("permissions"))
    elif "permissions_set" in body:
        # Some rights only, merged under the lock into the stored ones: two
        # administrators each editing a cell of the same role keep both.
        merged = dict(role.permissions or {})
        try:
            patch = check_rights(body.get("permissions_set"), allow_none=True)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=f"Invalid permissions: {e}")
        for key, value in patch.items():
            if value:
                merged[key] = value
            else:
                merged.pop(key, None)
        role.permissions = merged
    role.updated_at = datetime.now(timezone.utc)
    held = await holders(db, role.id)
    if "permissions" in body or "permissions_set" in body:
        admins = await count_admins(db)
        await recompute(db, held)
        await keep_an_admin(db, admins)
    await db.commit()
    request.state.journal_details = {"before": before, "after": {"name": role.name, "permissions": role.permissions},
                                     "holders": len(held)}
    return _to_dict(role, held)


@router.delete("/{role_id}")
async def delete_suite_role(role_id: uuid.UUID, request: Request, user: Optional[User] = Depends(get_current_user),
                            db: AsyncSession = Depends(get_db)):
    """Delete a role; its holders keep their other roles and their overrides,
    and their effective right is recomputed without it."""
    require_admin(user)
    await lock_rights(db)
    role = await db.get(SuiteRole, role_id)
    if not role:
        raise HTTPException(status_code=404, detail="Role not found")
    held = await holders(db, role.id)
    name, permissions = role.name, dict(role.permissions or {})
    admins = await count_admins(db)
    await db.execute(delete(UserSuiteRole).where(UserSuiteRole.role_id == role.id))
    await db.delete(role)
    await db.flush()
    await recompute(db, held)
    await keep_an_admin(db, admins)
    await db.commit()
    request.state.journal_details = {"name": name, "permissions": permissions, "holders": len(held)}
    return {"ok": True, "holders": len(held)}
