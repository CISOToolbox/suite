"""Phase 1: scopes + recipients CRUD.

Each user owns scopes; recipients are email-keyed so they don't have
to be Watch users yet. Visibility rule: a scope is visible to its
owner AND to any user whose email is in the recipients list.

Mutations are owner-only. Recipients can read the scope and its target
list (phase 2+) but cannot edit anything. A scope whose owner's account was
deleted keeps a null owner and is managed by Watch administrators
(src/scope_access.py).

A scope makes the organisation's SMTP send mail, and its threat prompt makes
the LLM run on every send. So creating or editing one needs a module role
that can edit; a non-empty threat prompt needs AI access; and a recipient
must be in the directory, a Watch account, or an `ALLOWED_EMAIL_DOMAINS`
domain — unless the caller is an admin.

AUTH_MODE=none: `user is None` means auth is disabled, not "anonymous"
(see THE `None` CONTRACT in src/auth_common.py). There is then no identity
to filter or attribute ownership on, and the caller is admin by contract:
every scope is visible and every owner-only gate passes. Creating a scope
is the one thing that cannot work — a scope is created with a real owner
(`scopes.owner_id` only becomes NULL when that owner's account is deleted)
— so it answers 503 via `require_identity()` instead of 500.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select, or_, delete
from sqlalchemy.ext.asyncio import AsyncSession

from src.ai_proxy_common import _check_ai_access
from src.auth import (
    ADMIN_MODULE_ROLES, get_current_user, get_module_role, require_edit_role, require_identity,
)
from src.auth_routes_common import _ALLOWED_EMAIL_DOMAINS
from src.database import get_db
from src.context_extraction import extraction_running, products_stale, start_extraction
from src.models import Scope, ScopeRecipient, User
from src.scope_access import managed_clause, manages, visible as _scope_visible
from src.schemas import (
    ScopeCreate, ScopeUpdate, ScopeResponse,
    ScopeRecipientAdd, ScopeRecipientResponse,
)
from src.audit import log_action
from src.directory_common import list_local_personnel
from src.routes.directory_proxy import _fetch_pilot_directory, _get_directory_source

router = APIRouter(prefix="/api/scopes", tags=["scopes"])


# ── Helpers ──────────────────────────────────────────────────────

async def _load_recipients(db: AsyncSession, scope_id: uuid.UUID) -> list[ScopeRecipient]:
    r = await db.execute(
        select(ScopeRecipient).where(ScopeRecipient.scope_id == scope_id).order_by(ScopeRecipient.added_at)
    )
    return list(r.scalars())


async def _owner_email(db: AsyncSession, owner_id: Optional[uuid.UUID]) -> str:
    if owner_id is None:
        return ""
    r = await db.execute(select(User.email).where(User.id == owner_id))
    return r.scalar_one_or_none() or ""


async def _require_known_recipient(db: AsyncSession, email: str, user: Optional[User]) -> None:
    """403 unless `email` is in the directory, is a Watch account, or has an
    allowed domain. Admins may address anyone. `email` is already normalised
    by the schema."""
    if user is None or user.role == "admin" or get_module_role(user) in ADMIN_MODULE_ROLES:
        return
    if email.rpartition("@")[2] in _ALLOWED_EMAIL_DOMAINS:
        return
    if (await db.execute(select(User.id).where(User.email == email))).first():
        return
    if await _get_directory_source(db) == "pilot":
        people = await _fetch_pilot_directory()
    else:
        people = await list_local_personnel(db)
    if any((p.get("email") or "").strip().lower() == email for p in people):
        return
    raise HTTPException(status_code=403, detail="recipient must be in the directory or an allowed domain")


def _scope_to_response(scope: Scope, owner_email: str, recipients: list[ScopeRecipient], user: Optional[User]) -> ScopeResponse:
    return ScopeResponse(
        id=scope.id,
        owner_id=scope.owner_id,
        owner_email=owner_email,
        name=scope.name,
        description=scope.description or "",
        digest_enabled=bool(getattr(scope, "digest_enabled", True)),
        digest_hour=int(getattr(scope, "digest_hour", 7) or 0),
        digest_minute=int(getattr(scope, "digest_minute", 0) or 0),
        digest_timezone=getattr(scope, "digest_timezone", None) or "Europe/Paris",
        digest_severity_min=getattr(scope, "digest_severity_min", None) or "critical",
        digest_include_kev=bool(getattr(scope, "digest_include_kev", True)),
        digest_cvss_min=getattr(scope, "digest_cvss_min", None),
        digest_epss_min=getattr(scope, "digest_epss_min", None),
        threat_digest_enabled=bool(getattr(scope, "threat_digest_enabled", True)),
        threat_digest_frequency=getattr(scope, "threat_digest_frequency", None) or "weekly",
        threat_digest_weekday=int(getattr(scope, "threat_digest_weekday", 0) or 0),
        threat_digest_hour=int(getattr(scope, "threat_digest_hour", 8) or 0),
        threat_digest_minute=int(getattr(scope, "threat_digest_minute", 0) or 0),
        threat_digest_timezone=getattr(scope, "threat_digest_timezone", None) or "Europe/Paris",
        threat_prompt=getattr(scope, "threat_prompt", "") or "",
        threat_search_window_days=int(getattr(scope, "threat_search_window_days", 7) or 7),
        kind=getattr(scope, "kind", None) or "vuln",
        vuln_context=getattr(scope, "vuln_context", "") or "",
        context_products_stale=products_stale(scope),
        context_extracting=extraction_running(scope),
        context_extraction_error=getattr(scope, "context_extraction_error", "") or "",
        created_at=scope.created_at,
        updated_at=scope.updated_at,
        recipients=[ScopeRecipientResponse.model_validate(rcp) for rcp in recipients],
        # Owner rights, which an administrator holds on an ownerless scope.
        is_owner=manages(scope, user),
    )


def _check_kind_fields(kind: str, threat_prompt: str | None, vuln_context: str | None) -> None:
    """A threat prompt belongs to a threat watch, a context to a contextual
    watch: either set on another kind of watch is refused."""
    if (threat_prompt or "").strip() and kind != "threat":
        raise HTTPException(status_code=422, detail="only a threat watch has a threat prompt")
    if (vuln_context or "").strip() and kind != "contextual":
        raise HTTPException(status_code=422, detail="only a contextual watch has a context")


# ── Routes ───────────────────────────────────────────────────────

@router.get("", response_model=list[ScopeResponse])
async def list_scopes(user: Optional[User] = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    """List every scope visible to the current user (owned + shared).

    With auth disabled there is no identity to filter on and the caller is
    admin: return every scope.
    """
    if user is None:
        scopes = list((await db.execute(select(Scope))).scalars().all())
    else:
        # Owned (and, for an administrator, ownerless)
        owned = (await db.execute(select(Scope).where(managed_clause(user)))).scalars().all()
        # Shared via recipient email
        shared_ids = (await db.execute(
            select(ScopeRecipient.scope_id).where(ScopeRecipient.email == user.email.lower())
        )).scalars().all()
        shared = []
        if shared_ids:
            shared = (await db.execute(
                select(Scope).where(Scope.id.in_(shared_ids))
            )).scalars().all()
        owned_ids = {s.id for s in owned}
        scopes = list(owned) + [s for s in shared if s.id not in owned_ids]
    scopes.sort(key=lambda s: (not manages(s, user), s.name.lower()))

    out: list[ScopeResponse] = []
    for s in scopes:
        recipients = await _load_recipients(db, s.id)
        owner_email = user.email if (user is not None and s.owner_id == user.id) else await _owner_email(db, s.owner_id)
        out.append(_scope_to_response(s, owner_email, recipients, user))
    return out


@router.post("", response_model=ScopeResponse, status_code=201)
async def create_scope(body: ScopeCreate, request: Request, user: Optional[User] = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    require_edit_role(user)
    # A scope is created with a real owner (`scopes.owner_id` is only left
    # NULL by the deletion of that owner's account), so this is one of the
    # rare routes that needs an actual identity.
    owner = require_identity(user)
    _check_kind_fields(body.kind, body.threat_prompt, body.vuln_context)
    if body.kind == "contextual" and not (body.vuln_context or "").strip():
        raise HTTPException(status_code=422, detail="a contextual watch needs a context")
    if (body.threat_prompt or "").strip() or (body.vuln_context or "").strip():
        _check_ai_access(user)
    now = datetime.now(timezone.utc)
    s = Scope(
        id=uuid.uuid4(),
        owner_id=owner.id,
        name=body.name.strip(),
        description=body.description.strip(),
        digest_enabled=body.digest_enabled,
        digest_hour=body.digest_hour,
        digest_minute=body.digest_minute,
        digest_timezone=(body.digest_timezone or "Europe/Paris").strip(),
        digest_severity_min=body.digest_severity_min,
        digest_include_kev=body.digest_include_kev,
        digest_cvss_min=body.digest_cvss_min,
        digest_epss_min=body.digest_epss_min,
        threat_digest_enabled=body.threat_digest_enabled,
        threat_digest_frequency=body.threat_digest_frequency,
        threat_digest_weekday=body.threat_digest_weekday,
        threat_digest_hour=body.threat_digest_hour,
        threat_digest_minute=body.threat_digest_minute,
        threat_digest_timezone=(body.threat_digest_timezone or "Europe/Paris").strip(),
        threat_prompt=(body.threat_prompt or "").strip(),
        threat_search_window_days=int(body.threat_search_window_days or 7),
        kind=body.kind,
        vuln_context=(body.vuln_context or "").strip(),
        created_at=now,
        updated_at=now,
    )
    db.add(s)
    await db.commit()
    await db.refresh(s)
    await log_action(db, user, request, "scope.create", target=s.name, details=str(s.id))
    await db.commit()
    return _scope_to_response(s, owner.email, [], user)


@router.get("/{scope_id}", response_model=ScopeResponse)
async def get_scope(scope_id: uuid.UUID, user: Optional[User] = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    scope = (await db.execute(select(Scope).where(Scope.id == scope_id))).scalar_one_or_none()
    if not scope:
        raise HTTPException(status_code=404, detail="scope not found")
    if not await _scope_visible(db, scope, user):
        raise HTTPException(status_code=403, detail="not allowed")
    recipients = await _load_recipients(db, scope.id)
    owner_email = user.email if (user is not None and scope.owner_id == user.id) else await _owner_email(db, scope.owner_id)
    return _scope_to_response(scope, owner_email, recipients, user)


@router.patch("/{scope_id}", response_model=ScopeResponse)
async def update_scope(scope_id: uuid.UUID, body: ScopeUpdate, request: Request, user: Optional[User] = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    require_edit_role(user)
    scope = (await db.execute(select(Scope).where(Scope.id == scope_id))).scalar_one_or_none()
    if not scope:
        raise HTTPException(status_code=404, detail="scope not found")
    # user is None => auth disabled => admin: the owner-only gate does not apply.
    if not manages(scope, user):
        raise HTTPException(status_code=403, detail="only the owner can edit this scope")
    _check_kind_fields(scope.kind or "vuln", body.threat_prompt, body.vuln_context)
    if body.name is not None:
        scope.name = body.name.strip()
    if body.description is not None:
        scope.description = body.description.strip()
    if body.digest_enabled is not None:
        scope.digest_enabled = bool(body.digest_enabled)
    if body.digest_hour is not None:
        scope.digest_hour = int(body.digest_hour)
    if body.digest_minute is not None:
        scope.digest_minute = int(body.digest_minute)
    if body.digest_timezone is not None:
        scope.digest_timezone = body.digest_timezone.strip() or "Europe/Paris"
    if body.digest_severity_min is not None:
        scope.digest_severity_min = body.digest_severity_min
    if body.digest_include_kev is not None:
        scope.digest_include_kev = bool(body.digest_include_kev)
    # Sentinel: client sends -1.0 to clear the gate (set to NULL),
    # any value in [0, 10] sets the floor, omitted/None leaves untouched.
    if body.digest_cvss_min is not None:
        scope.digest_cvss_min = None if body.digest_cvss_min < 0 else float(body.digest_cvss_min)
    if body.digest_epss_min is not None:
        scope.digest_epss_min = None if body.digest_epss_min < 0 else float(body.digest_epss_min)
    # ── Threat digest cadence (M14/M18) ────────────────────────────
    if body.threat_digest_enabled is not None:
        scope.threat_digest_enabled = bool(body.threat_digest_enabled)
    if body.threat_digest_frequency is not None:
        scope.threat_digest_frequency = body.threat_digest_frequency
    if body.threat_digest_weekday is not None:
        scope.threat_digest_weekday = int(body.threat_digest_weekday)
    if body.threat_digest_hour is not None:
        scope.threat_digest_hour = int(body.threat_digest_hour)
    if body.threat_digest_minute is not None:
        scope.threat_digest_minute = int(body.threat_digest_minute)
    if body.threat_digest_timezone is not None:
        scope.threat_digest_timezone = body.threat_digest_timezone.strip() or "Europe/Paris"
    if body.threat_prompt is not None:
        prompt = body.threat_prompt.strip()
        if prompt and prompt != (scope.threat_prompt or ""):
            _check_ai_access(user)
        scope.threat_prompt = prompt
    if body.threat_search_window_days is not None:
        scope.threat_search_window_days = int(body.threat_search_window_days)
    if body.vuln_context is not None:
        context = body.vuln_context.strip()
        # Its technologies derive from it: a contextual watch keeps one.
        if not context and scope.kind == "contextual":
            raise HTTPException(status_code=422, detail="a contextual watch needs a context")
        if context and context != (scope.vuln_context or ""):
            _check_ai_access(user)
        scope.vuln_context = context
    scope.updated_at = datetime.now(timezone.utc)
    await db.commit()
    await db.refresh(scope)
    recipients = await _load_recipients(db, scope.id)
    await log_action(db, user, request, "scope.update", target=scope.name, details=str(scope.id))
    await db.commit()
    owner_email = user.email if (user is not None and scope.owner_id == user.id) else await _owner_email(db, scope.owner_id)
    return _scope_to_response(scope, owner_email, recipients, user)


@router.post("/{scope_id}/extract-products", response_model=ScopeResponse, status_code=202)
async def extract_products(scope_id: uuid.UUID, request: Request, user: Optional[User] = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    """Contextual watch: start deriving its technologies from its context,
    replacing the previous ones, in the background. The scope says when it
    is done (``context_extracting``) and why it failed, if it did
    (``context_extraction_error``)."""
    require_edit_role(user)
    scope = (await db.execute(select(Scope).where(Scope.id == scope_id))).scalar_one_or_none()
    if not scope:
        raise HTTPException(status_code=404, detail="scope not found")
    if not manages(scope, user):
        raise HTTPException(status_code=403, detail="only the owner can edit this scope")
    if scope.kind != "contextual" or not (scope.vuln_context or "").strip():
        raise HTTPException(status_code=422, detail="only a contextual watch with a context has products to extract")
    _check_ai_access(user)
    await start_extraction(db, scope)
    await log_action(db, user, request, "scope.extract_products", target=scope.name,
                     details={"scope_id": str(scope.id)})
    await db.commit()
    recipients = await _load_recipients(db, scope.id)
    owner_email = user.email if (user is not None and scope.owner_id == user.id) else await _owner_email(db, scope.owner_id)
    return _scope_to_response(scope, owner_email, recipients, user)


@router.delete("/{scope_id}", status_code=204)
async def delete_scope(scope_id: uuid.UUID, request: Request, user: Optional[User] = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    scope = (await db.execute(select(Scope).where(Scope.id == scope_id))).scalar_one_or_none()
    if not scope:
        raise HTTPException(status_code=404, detail="scope not found")
    if not manages(scope, user):
        raise HTTPException(status_code=403, detail="only the owner can delete this scope")
    name = scope.name
    await db.delete(scope)
    await db.flush()
    await log_action(db, user, request, "scope.delete", target=name, details=str(scope_id))
    await db.commit()
    return None


@router.post("/{scope_id}/recipients", response_model=ScopeRecipientResponse, status_code=201)
async def add_recipient(scope_id: uuid.UUID, body: ScopeRecipientAdd, request: Request, user: Optional[User] = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    require_edit_role(user)
    scope = (await db.execute(select(Scope).where(Scope.id == scope_id))).scalar_one_or_none()
    if not scope:
        raise HTTPException(status_code=404, detail="scope not found")
    if not manages(scope, user):
        raise HTTPException(status_code=403, detail="only the owner can add recipients")
    await _require_known_recipient(db, body.email, user)
    # Upsert: if already present, refresh the name snapshot.
    existing = (await db.execute(
        select(ScopeRecipient).where(
            ScopeRecipient.scope_id == scope_id, ScopeRecipient.email == body.email
        )
    )).scalar_one_or_none()
    if existing:
        existing.name = body.name
        await db.commit()
        await db.refresh(existing)
        return ScopeRecipientResponse.model_validate(existing)
    rcp = ScopeRecipient(
        scope_id=scope_id,
        email=body.email,
        name=body.name,
        added_at=datetime.now(timezone.utc),
        # No identity with auth disabled — the row is simply not attributed.
        added_by_email=user.email if user else "",
    )
    db.add(rcp)
    await db.commit()
    await db.refresh(rcp)
    await log_action(db, user, request, "scope.recipient.add", target=scope.name, details=body.email)
    await db.commit()
    return ScopeRecipientResponse.model_validate(rcp)


@router.delete("/{scope_id}/recipients/{email}", status_code=204)
async def remove_recipient(scope_id: uuid.UUID, email: str, request: Request, user: Optional[User] = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    scope = (await db.execute(select(Scope).where(Scope.id == scope_id))).scalar_one_or_none()
    if not scope:
        raise HTTPException(status_code=404, detail="scope not found")
    if not manages(scope, user):
        raise HTTPException(status_code=403, detail="only the owner can remove recipients")
    email_norm = email.strip().lower()
    await db.execute(
        delete(ScopeRecipient).where(
            ScopeRecipient.scope_id == scope_id, ScopeRecipient.email == email_norm
        )
    )
    await db.flush()
    await log_action(db, user, request, "scope.recipient.remove", target=scope.name, details=email_norm)
    await db.commit()
    return None
