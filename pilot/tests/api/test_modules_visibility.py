"""BUG-175 — Pilot shows an account the modules it holds a right on, no more:
an account without any (a Pilot reader by default) used to get every module,
its list and its dashboard cards, fetched with the service token past the
modules' own access checks."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from src.suite_roles import visible_modules

pytestmark = pytest.mark.asyncio

ALL = ["risk", "vendor", "compliance"]


async def test_visible_modules():
    assert visible_modules(None, ALL) == ALL                                      # auth disabled
    assert visible_modules(SimpleNamespace(role="admin", modules=[]), ALL) == ALL
    assert visible_modules(SimpleNamespace(role="viewer", modules=[]), ALL) == []
    assert visible_modules(SimpleNamespace(role="user", modules=None), ALL) == []
    assert visible_modules(SimpleNamespace(role="viewer", modules=["vendor", "watch"]), ALL) == ["vendor"]


@pytest.mark.parametrize("role, modules, expected", [
    ("viewer", [], set()),
    ("user", ["risk"], {"risk"}),
])
async def test_module_list_follows_the_rights(client, role, modules, expected):
    from src.auth import get_current_user
    from src.main import app
    app.dependency_overrides[get_current_user] = lambda: SimpleNamespace(role=role, modules=modules)
    r = await client.get("/api/modules")
    assert r.status_code == 200
    assert {m["id"] for m in r.json()} == expected


async def test_admin_gets_every_module(client):
    from src.auth import get_current_user
    from src.main import app
    app.dependency_overrides[get_current_user] = lambda: SimpleNamespace(role="admin", modules=[])
    shown = {m["id"] for m in (await client.get("/api/modules")).json()}
    assert "risk" in shown and "vendor" in shown


# ── the consolidated registers and the writes relayed to a module ────────────

def _as(role, permissions):
    """Make the API see an account with these module rights."""
    from src.auth import get_current_user
    from src.main import app
    acct = SimpleNamespace(id=None, email="kai@medsecure.example", name="Kai", role=role,
                           permissions=permissions, modules=sorted(m for m, r in permissions.items() if r))
    app.dependency_overrides[get_current_user] = lambda: acct
    return acct


async def _seed(db):
    from src.models import EvidenceCache, MeasureCache, ModuleRegistry
    db.add(ModuleRegistry(id="risk", name="Risk", internal_url="", external_url="/risk/", status="active"))
    rows = {}
    for module in ("risk", "vendor", "pilot"):
        rows[module] = MeasureCache(module=module, source_id=f"{module}-1", data={"title": module, "status": "planned"})
        db.add(rows[module])
    for module in ("risk", "vendor"):
        db.add(EvidenceCache(module=module, source_id=f"{module}-e", data={"label": module}, status="valide"))
    await db.commit()
    return {m: str(r.id) for m, r in rows.items()}


async def test_registers_show_only_the_modules_held(client, db):
    await _seed(db)
    _as("user", {"risk": "viewer"})
    assert {m["module"] for m in (await client.get("/api/measures")).json()} == {"risk", "pilot"}
    assert {e["module"] for e in (await client.get("/api/evidences")).json()} == {"risk"}
    _as("admin", {})
    assert {m["module"] for m in (await client.get("/api/measures")).json()} == {"risk", "vendor", "pilot"}


async def test_writing_to_a_module_takes_a_right_above_reading_it(client, db, monkeypatch):
    ids = await _seed(db)
    _as("user", {"risk": "viewer"})
    # A module without any right: as if the measure did not exist.
    assert (await client.patch(f"/api/measures/{ids['vendor']}", json={"status": "completed"})).status_code == 404
    assert (await client.delete(f"/api/measures/{ids['vendor']}")).status_code == 404
    assert (await client.patch("/api/evidences/vendor/vendor-e", json={"label": "x"})).status_code == 404
    # Read-only on the module: refused.
    assert (await client.patch(f"/api/measures/{ids['risk']}", json={"status": "completed"})).status_code == 403
    assert (await client.delete(f"/api/measures/{ids['risk']}")).status_code == 403
    assert (await client.patch("/api/evidences/risk/risk-e", json={"label": "x"})).status_code == 403
    # Pilot's own item: the Pilot right is enough.
    assert (await client.patch(f"/api/measures/{ids['pilot']}", json={"status": "completed"})).status_code == 200
    # A right to write on the module: allowed (the module's answer mocked).
    async def written(*a, **k):
        return True
    monkeypatch.setattr("src.routes.measures.write_back_measure", written)
    _as("user", {"risk": "editor"})
    assert (await client.patch(f"/api/measures/{ids['risk']}", json={"status": "in_progress"})).status_code == 200


async def test_a_group_is_steered_only_with_a_right_on_every_member(client, db):
    ids = await _seed(db)
    _as("user", {"risk": "editor", "vendor": "viewer"})
    r = await client.post("/api/measure-groups", json={"measure_ids": [ids["risk"], ids["vendor"]]})
    assert r.status_code == 403                                # read-only on Vendor
    _as("admin", {})
    r = await client.post("/api/measure-groups", json={"measure_ids": [ids["risk"], ids["vendor"]]})
    assert r.status_code == 201, r.text
    gid = r.json()["id"]
    # A group is shown and handled as a whole: not to an account that does
    # not read every member's module, whatever it asks.
    _as("user", {"risk": "editor"})
    assert (await client.get("/api/measure-groups")).json() == []
    assert (await client.patch(f"/api/measure-groups/{gid}", json={})).status_code == 404
    assert (await client.patch(f"/api/measure-groups/{gid}", json={"title": "x"})).status_code == 404
    assert (await client.post(f"/api/measure-groups/{gid}/members", json={"measure_ids": [ids["pilot"]]})).status_code == 404
    assert (await client.delete(f"/api/measure-groups/{gid}")).status_code == 404
    # Reading every member is not enough to steer it: writing on each is.
    _as("user", {"risk": "editor", "vendor": "viewer"})
    assert len((await client.get("/api/measure-groups")).json()) == 1
    assert (await client.patch(f"/api/measure-groups/{gid}", json={"title": "x"})).status_code == 403


async def test_nonconformities_register_and_declaration(client, db, monkeypatch):
    async def fake_register(db, kind, status=None):
        return ([{"id": "1", "module": "surface"}, {"id": "2", "module": "compliance"}],
                {"audit": "unreachable"})
    monkeypatch.setattr("src.routes.nonconformities.fetch_register", fake_register)
    _as("user", {"surface": "viewer"})
    body = (await client.get("/api/nonconformities")).json()
    assert [i["module"] for i in body["items"]] == ["surface"] and body["errors"] == {}
    assert [i["module"] for i in (await client.get("/api/derogations")).json()["items"]] == ["surface"]
    r = await client.post("/api/nonconformities", json={"module": "surface", "title": "Open port"})
    assert r.status_code == 403



async def test_a_project_shows_and_cascades_only_to_the_modules_held(client, db, monkeypatch):
    ids = await _seed(db)
    from src.models import ModuleRegistry
    db.add(ModuleRegistry(id="vendor", name="Vendor", internal_url="http://vendor:8080",
                          external_url="/vendor/", status="active"))
    (await db.get(ModuleRegistry, "risk")).internal_url = "http://risk:8080"
    await db.commit()
    _as("admin", {})
    pid = (await client.post("/api/projects", json={"name": "Hardening"})).json()["id"]
    r = await client.post(f"/api/projects/{pid}/measures", json={"measure_ids": list(ids.values())})
    assert {m["module"] for m in r.json()["measures"]} == {"risk", "vendor", "pilot"}
    written = []

    async def write_back(mc, patch, mod, *, raise_on_error):
        written.append(mc.module)
        return True
    monkeypatch.setattr("src.routes.measures.write_back_measure", write_back)
    _as("user", {"risk": "viewer"})
    monkeypatch.setattr("src.routes.projects._can_access", lambda p, u: True)   # an owner of the project
    body = (await client.get(f"/api/projects/{pid}")).json()
    assert {m["module"] for m in body["measures"]} == {"risk", "pilot"}
    r = await client.put(f"/api/projects/{pid}", json={"status": "completed", "cascade": True})
    assert r.status_code == 200, r.text
    assert written == []                       # read-only on Risk, nothing on Vendor
    assert r.json()["cascade_skipped"] == 2    # said, not hidden
    assert (await client.delete(f"/api/projects/{pid}/measures/{ids['vendor']}")).status_code == 404
    _as("user", {"risk": "editor"})
    await client.put(f"/api/projects/{pid}", json={"status": "in_progress", "cascade": True})
    assert written == ["risk"]



async def test_surface_alerts_go_only_to_accounts_with_a_right_on_it(client, db):
    from src.models import NotificationPrefs, User
    for email, role, modules in (("ann@medsecure.example", "viewer", []),
                                 ("ben@medsecure.example", "user", ["surface"]),
                                 ("cat@medsecure.example", "pending", ["surface"]),
                                 ("dan@medsecure.example", "admin", [])):
        u = User(email=email, name=email, provider="local", provider_id=email, role=role, modules=modules,
                 permissions={m: "viewer" for m in modules})
        db.add(u)
        await db.flush()
        db.add(NotificationPrefs(user_id=u.id, enabled=True, module_prefs={"surface": {"alert_enabled": True}}))
    await db.commit()
    r = await client.post("/api/internal/notification-subscribers", json={"module": "surface"},
                          headers={"X-Service-Token": "test-service-token"})
    assert r.status_code == 200, r.text
    assert sorted(s["email"] for s in r.json()["subscribers"]) == ["ben@medsecure.example", "dan@medsecure.example"]
