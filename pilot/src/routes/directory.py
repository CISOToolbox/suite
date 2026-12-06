"""Personnel directory — central user registry shared across all modules."""

from __future__ import annotations

import csv
import io
import os
import re
import uuid
from datetime import date, datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, UploadFile
from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from src.auth import get_current_user, require_admin, require_writer
from src.database import get_db
from src.models import ModuleRegistry, OrgFunction, OrgFunctionMember, Personnel, User
from src.routes.auth import email_domain_allowed
from src.upload_common import read_csv_upload

router = APIRouter(tags=["directory"])

SERVICE_TOKEN = os.getenv("SERVICE_TOKEN", "")


_PERSONNEL_PUSH_BG_TASKS: set = set()

_BLOCKED_URL_HOSTS = {
    "169.254.169.254",                  # AWS / GCP metadata
    "metadata.google.internal",
    "metadata.internal",
}


def _is_safe_module_url(url: str) -> bool:
    """Guard against SSRF via a rogue ModuleRegistry.internal_url.
    Allows http(s) to anywhere EXCEPT loopback and known cloud-metadata
    endpoints. Intentionally permissive for the typical docker bridge
    (172.x / 192.168.x) where modules live."""
    from urllib.parse import urlparse
    try:
        parsed = urlparse(url)
    except Exception:
        return False
    if parsed.scheme not in ("http", "https"):
        return False
    host = (parsed.hostname or "").lower()
    if not host:
        return False
    if host in _BLOCKED_URL_HOSTS or host.startswith("127.") or host == "localhost":
        return False
    return True


async def _push_personnel_to_modules(db: AsyncSession, payload: dict | list[dict], exclude_module: str | None = None) -> None:
    """Fire-and-forget broadcast of a personnel change to every module.

    `payload` is one change, or a list of them sent one after the other to
    each module (an import), never all at once.

    Modules that care implement `POST /api/internal/personnel-sync`
    (service-token protected). Errors are swallowed — the source of
    truth is Pilot and each module stays eventually consistent via the
    on-demand `POST /si-users/sync-from-pilot` fallback.

    `exclude_module` skips one module by registry id — used for Access-sourced
    entries so Pilot never pushes them back to Access (one-directional, no loop).
    """
    import asyncio
    import httpx
    import logging
    logger = logging.getLogger("pilot-directory")
    if not SERVICE_TOKEN:
        return
    result = await db.execute(
        select(ModuleRegistry).where(ModuleRegistry.status == "active")
    )
    modules = [m for m in result.scalars().all() if m.id != exclude_module]

    payloads = payload if isinstance(payload, list) else [payload]
    if not payloads:
        return

    async def _push_one(url: str):
        async with httpx.AsyncClient(timeout=5.0) as client:
            for one in payloads:
                try:                                    # one change lost does not lose the next ones
                    await client.post(
                        url.rstrip("/") + "/api/internal/personnel-sync",
                        headers={"X-Service-Token": SERVICE_TOKEN, "Content-Type": "application/json"},
                        json=one,
                    )
                except Exception as e:
                    logger.debug("personnel-sync push to %s failed: %s", url, e)

    for mod in modules:
        url = mod.internal_url
        if not url:
            continue
        if not _is_safe_module_url(url):
            logger.warning("personnel-sync: skipping unsafe module url %s", url)
            continue
        # Use create_task + strong reference set so the coroutine isn't
        # garbage-collected mid-flight (PEP 3156 / deprecation of bare
        # ensure_future without holding the Task).
        task = asyncio.create_task(_push_one(url))
        _PERSONNEL_PUSH_BG_TASKS.add(task)
        task.add_done_callback(_PERSONNEL_PUSH_BG_TASKS.discard)


def _is_admin(user: User | None) -> bool:
    """`user is None` = auth disabled = admin."""
    return user is None or user.role == "admin"


def _allowed_email(email: str) -> None:
    """A directory entry stands for someone of the organisation: its address
    is one the suite would let sign in (ALLOWED_EMAIL_DOMAINS)."""
    if not email_domain_allowed(email):
        raise HTTPException(status_code=422, detail="Email domain not allowed")


async def _sync_to_users(db: AsyncSession, email: str, name: str):
    """Create a User record with role=pending and no modules if not exists."""
    email = (email or "").strip().lower()
    if not email or not email_domain_allowed(email):
        return
    existing = await db.execute(select(User).where(User.email == email))
    if existing.scalar_one_or_none():
        return
    db.add(User(
        email=email, name=name, provider="directory", provider_id="directory",
        role="pending", modules=[], ai_enabled="false",
    ))


async def _retire_directory_entry(db: AsyncSession, email: str) -> dict | None:
    """Detach the directory entry of a deleted account from its address.

    The entry is kept for history (name, function, manager), marked
    `inactif`, and its email is rewritten to a unique address under the
    reserved `.invalid` TLD, which keeps the original readable. Entries match
    by email, so otherwise the next account given that address would take
    the former holder's entry over — function, manager and status included.

    Entries fed by Access (`sync_source="access"`) are left alone: Access
    owns them and would push them back on its next sync.

    Returns the change to broadcast once committed (a rename, with
    `old_email`, to `inactif`), or None: a module that mirrors the directory
    keeps the person, departed, with what it holds of its own."""
    email = (email or "").strip().lower()
    if not email:
        return None
    p = (await db.execute(select(Personnel).where(Personnel.email == email))).scalar_one_or_none()
    if p is None or (p.sync_source or "") == "access":
        return None
    suffix = f".deleted-{p.id.hex[:12]}.invalid"
    p.email = email[:255 - len(suffix)] + suffix
    if (p.statut or "").lower() != "inactif":
        p.date_depart = date.today().isoformat()       # left today, unless it already said when
    p.statut = "inactif"
    p.updated_at = datetime.now(timezone.utc)
    return {"action": "upsert", "personnel": _to_dict(p), "old_email": email}


def _check_service_token(request: Request) -> None:
    if not SERVICE_TOKEN:
        raise HTTPException(status_code=503, detail="Service token not configured")
    token = request.headers.get("X-Service-Token", "")
    import secrets as _secrets
    if not token or not _secrets.compare_digest(token, SERVICE_TOKEN):
        raise HTTPException(status_code=403, detail="Invalid service token")


STATUTS = ("recrutement", "actif", "inactif")
CONTRATS = ("interne", "externe", "alternant", "stagiaire")


def _status(statut: object, type_contrat: object, current: tuple[str, str] = ("actif", "")) -> tuple[str, str]:
    """The activity and the contract of a person, checked: two notions (an
    external contractor can be active). The former `externe` status is read
    as an active person with an external contract. A contract nobody gave
    stays empty: the modules then keep the one they know."""
    s = str(statut or "").strip().lower() or current[0]
    c = str(type_contrat or "").strip().lower() or current[1]
    if s == "externe":
        s, c = "actif", (str(type_contrat or "").strip().lower() or "externe")
    if s not in STATUTS:
        raise HTTPException(status_code=422, detail=f"statut must be one of {', '.join(STATUTS)}, not {s[:20]}")
    if c and c not in CONTRATS:
        raise HTTPException(status_code=422, detail=f"type_contrat must be one of {', '.join(CONTRATS)}, not {c[:20]}")
    return s, c


# The English words a CSV file may use for a status or a contract.
_CSV_WORDS = {"active": "actif", "inactive": "inactif", "left": "inactif", "recruiting": "recrutement",
              "internal": "interne", "employee": "interne", "external": "externe", "contractor": "externe",
              "apprentice": "alternant", "intern": "stagiaire"}


MAX_ACCOUNTS = 100
# A perimeter name is shown and picked as a whole: the modules' pickers split
# a value on these.
_PERIMETER_FORBIDDEN = (",", " - ")


def _account_line(value: object, field: str, limit: int) -> str:
    text = str(value or "").strip()
    if "\r" in text or "\n" in text:
        raise HTTPException(status_code=422, detail=f"{field} must be on one line")
    if len(text) > limit:
        raise HTTPException(status_code=422, detail=f"{field} is longer than {limit} characters")
    return text


def _account(given: object) -> dict:
    """One account of a person: a perimeter (GitHub, an application…), the
    account name on it, an optional role — the shape Compliance and Access
    read."""
    if not isinstance(given, dict):
        raise HTTPException(status_code=422, detail="an account is {perimetre, compte, role}")
    perimetre = _account_line(given.get("perimetre"), "perimetre", 100)
    compte = _account_line(given.get("compte"), "compte", 255)
    if not perimetre or not compte:
        raise HTTPException(status_code=422, detail="an account needs a perimeter and an account name")
    if any(c in perimetre for c in _PERIMETER_FORBIDDEN):
        raise HTTPException(status_code=422, detail=f"a perimeter name holds neither a comma nor \" - \": {perimetre[:100]}")
    return {"perimetre": perimetre, "compte": compte, "role": _account_line(given.get("role"), "role", 255)}


def _account_key(a: dict) -> tuple[str, str]:
    return a["perimetre"].lower(), a["compte"].lower()


def _accounts(given: object) -> list[dict]:
    """A person's accounts, checked: at most MAX_ACCOUNTS, none twice."""
    if not isinstance(given, list):
        raise HTTPException(status_code=422, detail="comptes must be a list")
    if len(given) > MAX_ACCOUNTS:
        raise HTTPException(status_code=422, detail=f"a person has at most {MAX_ACCOUNTS} accounts")
    out: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for a in given:
        acc = _account(a)
        if _account_key(acc) in seen:
            raise HTTPException(status_code=422, detail=f"the account {acc['compte'][:255]} on {acc['perimetre']} is listed twice")
        seen.add(_account_key(acc))
        out.append(acc)
    return out


async def _account_owners(db: AsyncSession, exclude: uuid.UUID | None = None) -> dict[tuple[str, str], str]:
    """Who holds each account of the directory: an account is one person's."""
    rows = (await db.execute(select(Personnel.id, Personnel.email, Personnel.comptes))).all()
    return {_account_key(a): email for pid, email, comptes in rows if pid != exclude
            for a in (comptes or []) if isinstance(a, dict) and a.get("perimetre") and a.get("compte")}


async def _unique_accounts(db: AsyncSession, comptes: list[dict], exclude: uuid.UUID | None = None) -> None:
    owners = await _account_owners(db, exclude)
    for a in comptes:
        other = owners.get(_account_key(a))
        if other:
            raise HTTPException(status_code=409, detail=f"the account {a['compte']} on {a['perimetre']} is already {other}'s")


def _departure(statut: str, value: object) -> str | None:
    """The departure date to store: YYYY-MM-DD, and only for a person who
    left (`inactif`); refused when it is not a date."""
    text = str(value or "").strip()
    if not text or (statut or "actif").strip().lower() != "inactif":
        return None
    try:
        parsed = date.fromisoformat(text)
    except ValueError:
        raise HTTPException(status_code=422, detail=f"date_depart must be a date (YYYY-MM-DD), not {text[:20]}") from None
    if parsed.isoformat() != text:
        raise HTTPException(status_code=422, detail=f"date_depart must be a date (YYYY-MM-DD), not {text[:20]}")
    return text


_DAY_FIRST = re.compile(r"(\d{1,2})[/.-](\d{1,2})[/.-](\d{4})")


def _csv_date(value: object) -> str:
    """A date as a file may carry it, in YYYY-MM-DD. A spreadsheet saved in a
    European locale rewrites 2026-10-31 as 31/10/2026: day first, with `/`,
    `-` or `.`, is read too, so a date whose day and month are both 12 or
    less is always read day first: 02/03/2026 is the 2nd of March. Month
    first is never guessed. Anything else is returned as it came, for
    `_departure` to refuse."""
    text = str(value or "").strip()
    m = _DAY_FIRST.fullmatch(text)
    if m:
        try:
            return date(int(m[3]), int(m[2]), int(m[1])).isoformat()
        except ValueError:
            pass
    return text


def _csv_departure(statut: str, value: object) -> str | None:
    """The import keeps going past a line it cannot read: a date that is not
    one is left out, not a reason to refuse the file."""
    try:
        return _departure(statut, _csv_date(value))
    except HTTPException:
        return None


def _to_dict(p: Personnel) -> dict:
    return {
        "id": str(p.id),
        "nom": p.nom or "",
        "prenom": p.prenom or "",
        "email": p.email or "",
        "fonction": p.fonction or "",
        "departement": p.departement or "",
        "statut": p.statut or "actif",
        "type_contrat": p.type_contrat or "",
        "date_depart": p.date_depart or None,
        "comptes": list(p.comptes or []),
        "telephone": p.telephone or "",
        "site": p.site or "",
        "manager_email": p.manager_email or "",
        "sync_source": getattr(p, "sync_source", "") or "",
    }


async def _held_functions(db: AsyncSession, ids: list[uuid.UUID] | None = None) -> dict[uuid.UUID, str]:
    """The names of the functions each person holds, joined in name order."""
    q = select(OrgFunctionMember.personnel_id, OrgFunction.nom).join(
        OrgFunction, OrgFunction.id == OrgFunctionMember.function_id)
    if ids is not None:
        if not ids:
            return {}
        q = q.where(OrgFunctionMember.personnel_id.in_(ids))
    held: dict[uuid.UUID, list[str]] = {}
    for pid, name in (await db.execute(q)).all():
        held.setdefault(pid, []).append(name or "")
    return {pid: _joined(names) for pid, names in held.items()}


def _joined(names: list[str], limit: int = 255) -> str:
    """The names in order, as many whole ones as the modules' column holds."""
    out = ""
    for name in sorted(names, key=str.casefold):
        nxt = f"{out}, {name}" if out else name
        if len(nxt) > limit:
            break
        out = nxt
    return out or sorted(names, key=str.casefold)[0][:limit]


async def _module_dicts(db: AsyncSession, people: list[Personnel], everyone: bool = False) -> list[dict]:
    """A person as the modules receive it: ``fonction`` is the functions the
    person holds, or the free text entered before functions existed.
    ``everyone``: the whole directory, read without a list of ids."""
    held = await _held_functions(db, None if everyone else [p.id for p in people])
    out = []
    for p in people:
        d = _to_dict(p)
        if p.id in held:
            d["fonction"] = held[p.id]
        out.append(d)
    return out


async def _module_dict(db: AsyncSession, p: Personnel) -> dict:
    return (await _module_dicts(db, [p]))[0]


async def push_people(db: AsyncSession, ids: set[uuid.UUID]) -> None:
    """Broadcast the people whose functions changed: the modules keep each
    person's functions in their ``fonction``."""
    if not ids:
        return
    people = (await db.execute(select(Personnel).where(Personnel.id.in_(ids)))).scalars().all()
    await _push_personnel_to_modules(db, [{"action": "upsert", "personnel": d} for d in await _module_dicts(db, list(people))])


async def _set_functions(db: AsyncSession, person_id: uuid.UUID, raw: object) -> None:
    """The functions the person holds (FEAT-76): ``raw`` is the full list of
    function ids, the memberships not in it are dropped."""
    if not isinstance(raw, list):
        raise HTTPException(status_code=400, detail="functions must be a list of function ids")
    ids: set[uuid.UUID] = set()
    for v in raw:
        try:
            ids.add(uuid.UUID(str(v)))
        except ValueError:
            raise HTTPException(status_code=400, detail=f"Unknown function: {v}")
    if ids:
        found = (await db.execute(select(OrgFunction.id).where(OrgFunction.id.in_(ids)))).scalars().all()
        missing = ids - set(found)
        if missing:
            raise HTTPException(status_code=400, detail=f"Unknown function: {sorted(map(str, missing))[0]}")
    held_before = (await db.execute(select(OrgFunctionMember.function_id)
                                    .where(OrgFunctionMember.personnel_id == person_id).limit(1))).first()
    await db.execute(delete(OrgFunctionMember).where(OrgFunctionMember.personnel_id == person_id))
    for fid in ids:
        db.add(OrgFunctionMember(function_id=fid, personnel_id=person_id))
    if ids or held_before:
        await clear_free_text(db, ids={person_id})


async def clear_free_text(db: AsyncSession, ids: set[uuid.UUID]) -> None:
    """A person given a function no longer has the free text entered before
    functions existed: removing that function later leaves them without one,
    not with the old text back."""
    await db.execute(update(Personnel).where(Personnel.id.in_(ids), Personnel.fonction != "").values(fonction=""))


# ── CRUD routes: any account that writes (a viewer reads) ──────

@router.get("/api/directory")
async def list_personnel(user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Personnel).order_by(Personnel.nom, Personnel.prenom))
    return [_to_dict(p) for p in result.scalars().all()]


@router.post("/api/directory", status_code=201)
async def create_personnel(body: dict, user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    require_writer(user)
    email = (body.get("email") or "").strip().lower()
    if not email:
        raise HTTPException(status_code=400, detail="Email required")
    _allowed_email(email)
    manager_email = (body.get("manager_email") or "").strip().lower()
    existing = await db.execute(select(Personnel).where(Personnel.email == email))
    if existing.scalar_one_or_none():
        raise HTTPException(status_code=409, detail="Email already exists in directory")
    statut, type_contrat = _status(body.get("statut"), body.get("type_contrat"))
    comptes = _accounts(body.get("comptes") or [])
    await _unique_accounts(db, comptes)
    p = Personnel(
        nom=body.get("nom", ""), prenom=body.get("prenom", ""),
        email=email, fonction=body.get("fonction", ""),
        departement=body.get("departement", ""), statut=statut, type_contrat=type_contrat,
        date_depart=_departure(statut, body.get("date_depart")), comptes=comptes,
        telephone=body.get("telephone", ""), site=body.get("site", ""),
        manager_email=manager_email,
    )
    db.add(p)
    if "functions" in body:
        await db.flush()
        await _set_functions(db, p.id, body.get("functions"))
    name = ((body.get("prenom") or "") + " " + (body.get("nom") or "")).strip()
    await _sync_to_users(db, email, name)
    await db.commit()
    await db.refresh(p)
    # Broadcast to modules (fire-and-forget)
    await _push_personnel_to_modules(db, {"action": "upsert", "personnel": await _module_dict(db, p)})
    return _to_dict(p)


@router.patch("/api/directory/{person_id}")
async def update_personnel(person_id: uuid.UUID, body: dict, user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    require_writer(user)
    p = await db.get(Personnel, person_id)
    if not p:
        raise HTTPException(status_code=404, detail="Person not found")
    from_access = (p.sync_source or "") == "access"
    if from_access and set(body) - {"comptes", "functions"}:
        # HR owns the identity; the accounts and the functions are not HR's and are entered here.
        raise HTTPException(status_code=403, detail="This person is managed by Access (HR connector): only their accounts and functions are edited in Pilot.")
    if "functions" in body:
        await _set_functions(db, p.id, body.get("functions"))
    if "comptes" in body:
        comptes = _accounts(body.get("comptes") or [])
        await _unique_accounts(db, comptes, exclude=p.id)
        p.comptes = comptes
    if from_access:
        p.updated_at = datetime.now(timezone.utc)
        await db.commit()
        await db.refresh(p)
        # Access too: it keeps the accounts Pilot gives, on the rows its HR connector holds.
        await _push_personnel_to_modules(db, {"action": "upsert", "personnel": await _module_dict(db, p)})
        return _to_dict(p)
    old_email = p.email
    if "email" in body and str(body["email"] or "").strip().lower() != (old_email or "").strip().lower():
        # The directory is the suite's: every module sends a person's notices
        # to this address. Moving it is an administrator's.
        if not _is_admin(user):
            raise HTTPException(status_code=403, detail="Changing a person's email is an administrator's")
        _allowed_email(str(body["email"] or ""))
    if "statut" in body or "type_contrat" in body:
        p.statut, p.type_contrat = _status(body.get("statut"), body.get("type_contrat"),
                                           (p.statut or "actif", p.type_contrat or ""))
        if "type_contrat" in body and not str(body.get("type_contrat") or "").strip() \
                and str(body.get("statut") or "").strip().lower() != "externe":
            p.type_contrat = ""                         # "Not given" chosen: the modules keep their own again
    for f in ("nom", "prenom", "email", "fonction", "departement", "telephone", "site", "manager_email"):
        if f in body:
            val = str(body[f]) if body[f] is not None else ""
            # Email-like fields are normalized to lowercase so casing
            # variants don't collide as duplicate users/personnel.
            if f in ("email", "manager_email"):
                val = val.strip().lower()
            setattr(p, f, val)
    # Sent or not, a person back from inactif keeps no departure date.
    p.date_depart = _departure(p.statut, body.get("date_depart", p.date_depart))
    p.updated_at = datetime.now(timezone.utc)
    await db.commit()
    await db.refresh(p)
    # Broadcast to modules (fire-and-forget). Include old_email so
    # downstream modules can match rows even if email changed.
    payload = {"action": "upsert", "personnel": await _module_dict(db, p)}
    if old_email and old_email != p.email:
        payload["old_email"] = old_email
    await _push_personnel_to_modules(db, payload)
    return _to_dict(p)


@router.delete("/api/directory/{person_id}", status_code=204)
async def delete_personnel(person_id: uuid.UUID, user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    require_writer(user)
    p = await db.get(Personnel, person_id)
    if not p:
        raise HTTPException(status_code=404, detail="Person not found")
    if (p.sync_source or "") == "access":
        raise HTTPException(status_code=403, detail="This person is managed by Access (HR connector): deletion is disabled in Pilot.")
    if not _is_admin(user) and p.email and (await db.execute(select(User.id).where(User.email == p.email.lower()))).first():
        raise HTTPException(status_code=403, detail="This person has a Pilot account: deleting them is an administrator's")
    snapshot = _to_dict(p)
    await db.delete(p)
    await db.commit()
    await _push_personnel_to_modules(db, {"action": "delete", "personnel": snapshot})


@router.post("/api/directory/import-csv")
async def import_csv(file: UploadFile, user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    """Import personnel from CSV. Columns: nom, prenom, email, fonction, departement, statut, type_contrat, date_depart, telephone, site, manager_email,
    and perimetre, compte, role_compte for an account (one line per account; `role` is the person's function). A person already in the directory is left as
    they are, but takes the accounts of their lines. The people created or given an account are broadcast."""
    require_admin(user)
    content = await read_csv_upload(file, 5 * 1024 * 1024)
    for enc in ("utf-8-sig", "utf-8", "latin-1"):
        try:
            text = content.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    else:
        raise HTTPException(status_code=400, detail="Cannot decode file")

    first_line = text.split("\n")[0]
    delimiter = ";" if first_line.count(";") > first_line.count(",") else ","
    reader = csv.DictReader(io.StringIO(text), delimiter=delimiter)
    if not reader.fieldnames:
        raise HTTPException(status_code=400, detail="No header row")

    _COL = {
        "nom": "nom", "name": "nom", "last_name": "nom", "lastname": "nom",
        "prenom": "prenom", "first_name": "prenom", "firstname": "prenom",
        "email": "email", "mail": "email",
        "fonction": "fonction", "role": "fonction", "title": "fonction", "job_title": "fonction",
        "departement": "departement", "department": "departement", "service": "departement",
        "statut": "statut", "status": "statut",
        "type_contrat": "type_contrat", "contrat": "type_contrat", "contract": "type_contrat", "contract_type": "type_contrat",
        "date_depart": "date_depart", "departure_date": "date_depart", "left_on": "date_depart",
        "telephone": "telephone", "phone": "telephone", "tel": "telephone",
        "site": "site", "location": "site", "localisation": "site",
        "manager": "manager_email", "manager_email": "manager_email",
        "perimetre": "perimetre", "perimeter": "perimetre",
        "compte": "compte", "account": "compte",
        "account_role": "role", "role_compte": "role",
    }

    people = {p.email.lower(): p for p in (await db.execute(select(Personnel))).scalars().all() if p.email}
    owners = await _account_owners(db)
    imported = unreadable = accounts = dated = 0
    touched: dict[str, Personnel] = {}
    ignored_dates: list[dict] = []
    created: set[str] = set()
    reported: set[str] = set()

    def _read_departure(email: str, statut: str, value: object, line: int) -> str | None:
        """The departure of a person who left, as the line gives it. One it
        cannot read is left out and named once per person, with the line it
        was on (the header is line 1; a quoted field spanning lines counts each)."""
        departure = _csv_departure(statut, value)
        if departure is None and (statut or "").lower() == "inactif" and value and email not in reported:
            reported.add(email)
            ignored_dates.append({"line": line, "value": str(value)[:20]})
        return departure

    for row in reader:
        mapped = {}
        for col, val in row.items():
            if col is None:
                continue
            key = col.strip().lower().replace(" ", "_").replace("-", "_")
            field = _COL.get(key)
            if field and val is not None:
                mapped[field] = val.strip()

        email = (mapped.get("email") or "").strip().lower()
        if not email:
            continue
        account = None
        if any(mapped.get(k) for k in ("perimetre", "compte", "role")):
            try:
                account = _account({k: mapped.get(k) for k in ("perimetre", "compte", "role")})
            except HTTPException:
                unreadable += 1                         # an account it cannot read: the line is left out, and counted
                continue
            if owners.get(_account_key(account), email) != email:
                unreadable += 1                         # another person's account
                continue
        p = people.get(email)
        if p is None:
            if not email_domain_allowed(email):
                unreadable += 1                         # an address outside the organisation: left out, and counted
                continue
            manager_email = (mapped.get("manager_email") or "").strip().lower()
            try:
                statut, type_contrat = _status(_CSV_WORDS.get((mapped.get("statut") or "").strip().lower(), mapped.get("statut")),
                                               _CSV_WORDS.get((mapped.get("type_contrat") or "").strip().lower(), mapped.get("type_contrat")))
            except HTTPException:
                unreadable += 1                         # a status it cannot read: the line is left out, and counted
                continue
            departure = _read_departure(email, statut, mapped.get("date_depart"), reader.line_num)
            p = Personnel(
                nom=mapped.get("nom", ""), prenom=mapped.get("prenom", ""),
                email=email, fonction=mapped.get("fonction", ""),
                departement=mapped.get("departement", ""),
                statut=statut, type_contrat=type_contrat,
                date_depart=departure,
                telephone=mapped.get("telephone", ""),
                site=mapped.get("site", ""),
                manager_email=manager_email, comptes=[],
            )
            db.add(p)
            name = ((mapped.get("prenom") or "") + " " + (mapped.get("nom") or "")).strip()
            await _sync_to_users(db, email, name)
            people[email] = p
            touched[email] = p
            created.add(email)                          # its next lines (one per account) leave it as made
            imported += 1
        elif (email not in created and (p.statut or "").lower() == "inactif" and not p.date_depart
              and (p.sync_source or "") != "access"):
            # A person already there keeps what they hold, but a departure they
            # lack is filled in: correcting a date the import could not read
            # and importing the file again then dates them.
            departure = _read_departure(email, p.statut, mapped.get("date_depart"), reader.line_num)
            if departure:
                p.date_depart = departure
                p.updated_at = datetime.now(timezone.utc)
                touched[email] = p
                dated += 1
        # Otherwise only an account is added.
        held = list(p.comptes or [])
        if account and all(_account_key(a) != _account_key(account) for a in held if isinstance(a, dict) and a.get("perimetre")):
            if len(held) >= MAX_ACCOUNTS:
                unreadable += 1
                continue
            p.comptes = held + [account]
            owners[_account_key(account)] = email
            touched[email] = p
            accounts += 1

    await db.commit()
    for p in touched.values():
        await db.refresh(p)
    await _push_personnel_to_modules(db, [{"action": "upsert", "personnel": d} for d in await _module_dicts(db, list(touched.values()))])
    return {"imported": imported, "accounts": accounts, "dated": dated, "unreadable": unreadable, "ignored_dates": ignored_dates}


# ── Internal endpoint for modules (service token) ──────────────

@router.get("/api/internal/directory")
async def internal_directory(request: Request, include_inactive: bool = False, db: AsyncSession = Depends(get_db)):
    """Return personnel directory for other modules. Protected by service token.
    The people who left (`inactif`) only with `include_inactive`: a module that
    mirrors the directory needs them to see a departure."""
    _check_service_token(request)
    query = select(Personnel) if include_inactive else select(Personnel).where(Personnel.statut != "inactif")
    result = await db.execute(query.order_by(Personnel.nom, Personnel.prenom))
    return await _module_dicts(db, list(result.scalars().all()), everyone=True)


@router.post("/api/internal/directory", status_code=201)
async def internal_create_personnel(request: Request, body: dict, db: AsyncSession = Depends(get_db)):
    """Create a personnel entry on behalf of a module (service-token auth).

    Modules that proxy `POST /api/directory` forward here instead of
    requiring admin credentials — the module already enforces its own
    auth on the caller. Validates email uniqueness (409 on conflict).
    """
    _check_service_token(request)
    email = (body.get("email") or "").strip().lower()
    if not email:
        raise HTTPException(status_code=400, detail="Email required")
    manager_email = (body.get("manager_email") or "").strip().lower()
    existing = await db.execute(select(Personnel).where(Personnel.email == email))
    if existing.scalar_one_or_none():
        raise HTTPException(status_code=409, detail="Email already exists in directory")
    statut, type_contrat = _status(body.get("statut"), body.get("type_contrat"))
    comptes = _accounts(body.get("comptes") or [])
    await _unique_accounts(db, comptes)
    p = Personnel(
        nom=body.get("nom", ""), prenom=body.get("prenom", ""),
        email=email, fonction=body.get("fonction", ""),
        departement=body.get("departement", ""), statut=statut, type_contrat=type_contrat,
        date_depart=_departure(statut, body.get("date_depart")), comptes=comptes,
        telephone=body.get("telephone", ""), site=body.get("site", ""),
        manager_email=manager_email,
    )
    db.add(p)
    name = ((body.get("prenom") or "") + " " + (body.get("nom") or "")).strip()
    await _sync_to_users(db, email, name)
    await db.commit()
    await db.refresh(p)
    await _push_personnel_to_modules(db, {"action": "upsert", "personnel": await _module_dict(db, p)})
    return _to_dict(p)


@router.post("/api/internal/directory/from-access")
async def internal_directory_from_access(request: Request, body: dict, db: AsyncSession = Depends(get_db)):
    """Receive the identity referential PUSHED by Access (service-token auth).

    Access owns these identities (an HR connector feeds it); Pilot mirrors them
    as `sync_source="access"` (read-only in Pilot) and re-broadcasts to the
    OTHER modules — **never back to Access** (one-directional, no loop). Access
    sends the status (recrutement, actif, inactif) and the contract type
    (interne, externe, alternant, stagiaire) in Pilot's own words.
    """
    _check_service_token(request)
    users = body.get("users") or []
    existing = await db.execute(select(Personnel))
    by_email = {p.email.lower(): p for p in existing.scalars().all() if p.email}
    created = updated = skipped = 0
    touched: list[Personnel] = []
    for e in users:
        email = (e.get("email") or "").strip().lower()
        if not email:
            skipped += 1
            continue
        fields = {
            "nom": e.get("nom") or "", "prenom": e.get("prenom") or "",
            "fonction": e.get("fonction") or "", "departement": e.get("departement") or "",
            "manager_email": (e.get("manager_email") or "").strip().lower(),
        }
        try:
            fields["statut"], fields["type_contrat"] = _status(e.get("statut"), e.get("type_contrat"))
        except HTTPException:
            skipped += 1
            continue
        p = by_email.get(email)
        # The departure Access gives (a past contract end), else the one Pilot
        # already holds, else today: a person Access says left is dated.
        fields["date_depart"] = (_csv_departure(fields["statut"], e.get("date_depart"))
                                 or (p.date_depart if p is not None and fields["statut"] == "inactif" else None)
                                 or (date.today().isoformat() if fields["statut"] == "inactif" else None))
        if p:
            for k, v in fields.items():
                setattr(p, k, v)
            p.sync_source = "access"
            p.updated_at = datetime.now(timezone.utc)
            updated += 1
        else:
            p = Personnel(email=email, sync_source="access", **fields)
            db.add(p)
            by_email[email] = p
            name = (fields["prenom"] + " " + fields["nom"]).strip()
            await _sync_to_users(db, email, name)
            created += 1
        touched.append(p)
    await db.commit()
    # Re-broadcast to the OTHER modules (risk, compliance, …) but NOT Access.
    for p in touched:
        await db.refresh(p)
    await _push_personnel_to_modules(db, [{"action": "upsert", "personnel": d} for d in await _module_dicts(db, touched)],
                                     exclude_module="access")
    return {"created": created, "updated": updated, "skipped": skipped, "total": len(users)}
