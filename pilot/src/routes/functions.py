"""Functions of the organisation (FEAT-76).

A function ("CISO", "IT department") is held by one or more people of the
directory. The modules reference it as ``fn:<id>`` in their owner and
responsible fields, show its name and notify every person holding it.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from src.auth import get_current_user, require_writer
from src.database import get_db
from src.directory_refs_common import Directory, is_ref
from src.models import OrgFunction, OrgFunctionMember, Personnel, User
from src.routes.directory import _check_service_token, _to_dict as _person_dict, clear_free_text, push_people

router = APIRouter(tags=["functions"])


def _name(value: object) -> str:
    name = " ".join(str(value or "").split())
    if not name:
        raise HTTPException(status_code=400, detail="A function needs a name")
    if len(name) > 255:
        raise HTTPException(status_code=400, detail="Function name too long (255 characters max)")
    return name


async def _members(db: AsyncSession) -> dict[uuid.UUID, list[uuid.UUID]]:
    res = await db.execute(select(OrgFunctionMember))
    out: dict[uuid.UUID, list[uuid.UUID]] = {}
    for m in res.scalars().all():
        out.setdefault(m.function_id, []).append(m.personnel_id)
    return out


def _to_dict(f: OrgFunction, members: list[uuid.UUID]) -> dict:
    return {
        "id": str(f.id),
        "nom": f.nom or "",
        "description": f.description or "",
        "members": sorted(str(m) for m in members),
    }


async def list_functions(db: AsyncSession) -> list[dict]:
    """Every function with the ids of the people holding it, by name."""
    res = await db.execute(select(OrgFunction).order_by(OrgFunction.nom))
    members = await _members(db)
    return [_to_dict(f, members.get(f.id, [])) for f in res.scalars().all()]


async def load_directory(db: AsyncSession) -> Directory:
    """Pilot's people (those who left included) and functions, to resolve the
    owner and responsible values the modules send up."""
    people = (await db.execute(select(Personnel))).scalars().all()
    return Directory([_person_dict(p) for p in people], await list_functions(db))


# The modules whose owner and responsible fields read references. Another
# module gets the person's email, or the function's name, instead of one.
REF_MODULES = {"pilot", "asset", "access", "compliance", "risk"}


def value_for_module(directory: Directory, module: str, value):
    """``value`` as the module ``module`` can store it."""
    if module in REF_MODULES or not is_ref(value):
        return value
    return directory.export_value(value)


async def _set_members(db: AsyncSession, function_id: uuid.UUID, raw: object) -> None:
    if not isinstance(raw, list):
        raise HTTPException(status_code=400, detail="members must be a list of person ids")
    ids: set[uuid.UUID] = set()
    for v in raw:
        try:
            ids.add(uuid.UUID(str(v)))
        except ValueError:
            raise HTTPException(status_code=400, detail=f"Unknown person: {v}")
    if ids:
        found = (await db.execute(select(Personnel.id).where(Personnel.id.in_(ids)))).scalars().all()
        missing = ids - set(found)
        if missing:
            raise HTTPException(status_code=400, detail=f"Unknown person: {sorted(map(str, missing))[0]}")
    before = set((await db.execute(select(OrgFunctionMember.personnel_id)
                                   .where(OrgFunctionMember.function_id == function_id))).scalars().all())
    await db.execute(delete(OrgFunctionMember).where(OrgFunctionMember.function_id == function_id))
    for pid in ids:
        db.add(OrgFunctionMember(function_id=function_id, personnel_id=pid))
    if ids | before:
        await clear_free_text(db, ids | before)


async def _unique_name(db: AsyncSession, name: str, exclude: uuid.UUID | None = None) -> None:
    res = await db.execute(select(OrgFunction))
    for f in res.scalars().all():
        if f.id != exclude and (f.nom or "").lower() == name.lower():
            raise HTTPException(status_code=409, detail="A function with this name already exists")


async def _one(db: AsyncSession, function_id: uuid.UUID) -> dict:
    f = await db.get(OrgFunction, function_id)
    if not f:
        raise HTTPException(status_code=404, detail="Function not found")
    return _to_dict(f, (await _members(db)).get(f.id, []))


@router.get("/api/functions")
async def get_functions(user: Optional[User] = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    return await list_functions(db)


@router.post("/api/functions", status_code=201)
async def create_function(body: dict, user: Optional[User] = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    require_writer(user)
    name = _name(body.get("nom"))
    await _unique_name(db, name)
    f = OrgFunction(nom=name, description=str(body.get("description") or "").strip())
    db.add(f)
    await db.flush()
    await _set_members(db, f.id, body.get("members") or [])
    await db.commit()
    await push_people(db, set((await _members(db)).get(f.id, [])))
    return await _one(db, f.id)


@router.patch("/api/functions/{function_id}")
async def update_function(function_id: uuid.UUID, body: dict, user: Optional[User] = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    require_writer(user)
    f = await db.get(OrgFunction, function_id)
    if not f:
        raise HTTPException(status_code=404, detail="Function not found")
    before = set((await _members(db)).get(f.id, []))
    if "nom" in body:
        name = _name(body.get("nom"))
        await _unique_name(db, name, exclude=f.id)
        f.nom = name
    if "description" in body:
        f.description = str(body.get("description") or "").strip()
    if "members" in body:
        await _set_members(db, f.id, body.get("members"))
    f.updated_at = datetime.now(timezone.utc)
    await db.commit()
    if "nom" in body or "members" in body:          # the holders, past and present, carry its name
        await push_people(db, before | set((await _members(db)).get(f.id, [])))
    return await _one(db, f.id)


@router.delete("/api/functions/{function_id}", status_code=204)
async def delete_function(function_id: uuid.UUID, user: Optional[User] = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    require_writer(user)
    f = await db.get(OrgFunction, function_id)
    if not f:
        raise HTTPException(status_code=404, detail="Function not found")
    holders = set((await _members(db)).get(f.id, []))
    if holders:
        await clear_free_text(db, holders)
    await db.delete(f)
    await db.commit()
    await push_people(db, holders)


@router.get("/api/internal/directory/functions")
async def internal_functions(request: Request, db: AsyncSession = Depends(get_db)):
    """The functions for the other modules (service token): each with the ids
    of its members, resolved against ``/api/internal/directory``."""
    _check_service_token(request)
    return await list_functions(db)
