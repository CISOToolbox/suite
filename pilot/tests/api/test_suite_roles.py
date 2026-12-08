"""FEAT-80 — suite roles: rights per module defined once, held by users, with
the user's own overrides kept apart and the effective right materialised in
``User.permissions`` (what the token and the internal status hand modules)."""
from __future__ import annotations

import pytest
from sqlalchemy import select

from src.models import SuiteRole, User, UserSuiteRole
from src.suite_roles import effective_permissions

pytestmark = pytest.mark.asyncio


async def _user(db, email, permissions=None, overrides=None, role="user"):
    u = User(email=email, name=email.split("@")[0], provider="local", provider_id=email,
             role=role, modules=sorted(permissions or {}), permissions=permissions or {},
             permission_overrides=overrides or {}, ai_enabled="false")
    db.add(u)
    await db.commit()
    return u


async def _role(client, name, permissions):
    r = await client.post("/api/suite-roles", json={"name": name, "permissions": permissions})
    assert r.status_code == 201, r.text
    return r.json()["id"]


async def _fresh(db, user_id):
    db.expire_all()
    return (await db.execute(select(User).where(User.id == user_id))).scalar_one()


async def _status(client, email, module):
    r = await client.get("/api/internal/users/status", params={"email": email, "module": module},
                         headers={"X-Service-Token": "test-service-token"})
    assert r.status_code == 200, r.text
    return r.json()["module_role"]


# ── the rule, alone ─────────────────────────────────────────────

async def test_highest_right_per_module_across_roles():
    perms, sources = effective_permissions(
        [{"risk": "viewer", "compliance": "editor"}, {"risk": "editor", "vendor": "control"}], {})
    assert perms == {"risk": "editor", "compliance": "editor", "vendor": "control"}
    assert set(sources.values()) == {"role"}


async def test_ladder_order_not_alphabetical():
    # access: manager < control < admin; vendor: viewer < manager < control < admin
    perms, _ = effective_permissions([{"access": "control", "vendor": "manager"},
                                      {"access": "manager", "vendor": "viewer"}], {})
    assert perms == {"access": "control", "vendor": "manager"}


async def test_override_lowers_raises_or_removes():
    perms, sources = effective_permissions([{"risk": "editor", "audit": "admin", "asset": "viewer"}],
                                           {"risk": "admin", "audit": "viewer", "asset": "", "watch": "editor"})
    assert perms == {"risk": "admin", "audit": "viewer", "watch": "editor"}
    assert sources == {"risk": "override", "audit": "override", "asset": "override", "watch": "override"}


async def test_value_off_the_ladder_grants_nothing():
    perms, _ = effective_permissions([{"risk": "owner", "nope": "admin"}], {"access": "editor"})
    assert perms == {}


async def test_legacy_rights_settle_on_the_ladders():
    from src.suite_roles import settle_legacy_rights
    assert settle_legacy_rights({"risk": "triager", "access": "viewer", "audit": "owner", "nope": "reader",
                                 "vendor": "", "watch": None, "asset": "contributor"}) == \
        {"risk": "viewer", "access": "viewer", "asset": "contributor"}


async def test_pilot_right_follows_the_same_rule():
    perms, sources = effective_permissions([{"pilot": "viewer"}, {"pilot": "user", "risk": "viewer"}], {})
    assert perms == {"pilot": "user", "risk": "viewer"}
    perms, sources = effective_permissions([{"pilot": "admin"}], {"pilot": "viewer"})
    assert perms == {"pilot": "viewer"} and sources == {"pilot": "override"}


# ── API ─────────────────────────────────────────────────────────

async def test_role_assignment_sets_effective_rights_everywhere(client, db):
    u = await _user(db, "alice@medsecure.example")
    rid = await _role(client, "Auditor", {"risk": "editor", "compliance": "viewer"})
    r = await client.put(f"/api/users/{u.id}", json={"suite_roles": [rid]})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["permissions"] == {"risk": "editor", "compliance": "viewer"}
    assert body["permission_sources"] == {"risk": "role", "compliance": "role"}
    assert body["suite_roles"] == [rid]
    fresh = await _fresh(db, u.id)
    assert fresh.permissions == {"risk": "editor", "compliance": "viewer"}
    assert sorted(fresh.modules) == ["compliance", "risk"]
    assert await _status(client, "alice@medsecure.example", "risk") == "editor"
    assert await _status(client, "alice@medsecure.example", "audit") == ""


async def test_two_roles_take_the_highest(client, db):
    u = await _user(db, "bob@medsecure.example")
    a = await _role(client, "A", {"risk": "viewer", "compliance": "admin"})
    b = await _role(client, "B", {"risk": "admin", "compliance": "viewer", "asset": "contributor"})
    r = await client.put(f"/api/users/{u.id}", json={"suite_roles": [a, b]})
    assert r.json()["permissions"] == {"risk": "admin", "compliance": "admin", "asset": "contributor"}


async def test_override_survives_role_edit(client, db):
    u = await _user(db, "carol@medsecure.example")
    rid = await _role(client, "Auditor", {"risk": "viewer", "compliance": "editor"})
    await client.put(f"/api/users/{u.id}", json={"suite_roles": [rid], "overrides": {"risk": "admin"}})
    r = await client.put(f"/api/suite-roles/{rid}", json={"permissions": {"risk": "editor", "asset": "viewer"}})
    assert r.status_code == 200, r.text
    fresh = await _fresh(db, u.id)
    assert fresh.permission_overrides == {"risk": "admin"}
    assert fresh.permissions == {"risk": "admin", "asset": "viewer"}
    assert await _status(client, "carol@medsecure.example", "asset") == "viewer"
    assert await _status(client, "carol@medsecure.example", "compliance") == ""


async def test_no_access_override_removes_the_module(client, db):
    u = await _user(db, "dan@medsecure.example")
    rid = await _role(client, "R", {"risk": "editor", "audit": "viewer"})
    r = await client.put(f"/api/users/{u.id}", json={"suite_roles": [rid], "overrides": {"risk": ""}})
    body = r.json()
    assert body["permissions"] == {"audit": "viewer"}
    assert body["permission_overrides"] == {"risk": ""}
    assert body["permission_sources"]["risk"] == "override"
    assert await _status(client, "dan@medsecure.example", "risk") == ""


async def test_back_to_role_clears_the_override(client, db):
    u = await _user(db, "eve@medsecure.example")
    rid = await _role(client, "R", {"risk": "editor"})
    await client.put(f"/api/users/{u.id}", json={"suite_roles": [rid], "overrides": {"risk": "admin", "audit": "viewer"}})
    r = await client.put(f"/api/users/{u.id}", json={"overrides": {"audit": "viewer"}})
    assert r.json()["permissions"] == {"risk": "editor", "audit": "viewer"}
    assert r.json()["permission_sources"] == {"risk": "role", "audit": "override"}


async def test_deleting_a_role_recomputes_holders_and_keeps_overrides(client, db):
    u = await _user(db, "fay@medsecure.example")
    keep = await _role(client, "Keep", {"compliance": "viewer"})
    gone = await _role(client, "Gone", {"risk": "editor", "compliance": "admin"})
    await client.put(f"/api/users/{u.id}", json={"suite_roles": [keep, gone], "overrides": {"watch": "editor"}})
    r = await client.delete(f"/api/suite-roles/{gone}")
    assert r.status_code == 200 and r.json()["holders"] == 1
    fresh = await _fresh(db, u.id)
    assert fresh.permissions == {"compliance": "viewer", "watch": "editor"}
    assert fresh.permission_overrides == {"watch": "editor"}
    links = (await db.execute(select(UserSuiteRole))).scalars().all()
    assert [str(link.role_id) for link in links] == [keep]


async def test_permissions_are_no_longer_written(client, db):
    u = await _user(db, "gus@medsecure.example")
    r = await client.put(f"/api/users/{u.id}", json={"permissions": {"risk": "admin"}})
    assert r.status_code == 400
    r = await client.put(f"/api/users/{u.id}", json={"modules": ["risk"]})
    assert r.status_code == 400
    r = await client.put(f"/api/users/{u.id}", json={"role": "admin"})
    assert r.status_code == 400
    assert (await _fresh(db, u.id)).permissions == {}


async def test_rights_are_validated(client, db):
    u = await _user(db, "hal@medsecure.example")
    assert (await client.post("/api/suite-roles", json={"name": "X", "permissions": {"risk": "owner"}})).status_code == 400
    assert (await client.post("/api/suite-roles", json={"name": "X", "permissions": {"nope": "admin"}})).status_code == 400
    assert (await client.post("/api/suite-roles", json={"name": "  "})).status_code == 400
    assert (await client.put(f"/api/users/{u.id}", json={"overrides": {"access": "editor"}})).status_code == 400
    assert (await client.put(f"/api/users/{u.id}", json={"overrides": {"pilot": "editor"}})).status_code == 400
    assert (await client.put(f"/api/users/{u.id}", json={"status": "approved"})).status_code == 400
    r = await client.put(f"/api/users/{u.id}", json={"suite_roles": ["00000000-0000-0000-0000-000000000001"]})
    assert r.status_code == 400


async def test_role_names_are_unique_case_insensitively(client, db):
    await _role(client, "Auditor", {})
    r = await client.post("/api/suite-roles", json={"name": "auditor"})
    assert r.status_code == 409


async def test_list_reports_holders(client, db):
    u = await _user(db, "ida@medsecure.example")
    rid = await _role(client, "R", {"risk": "viewer"})
    await client.put(f"/api/users/{u.id}", json={"suite_roles": [rid]})
    roles = (await client.get("/api/suite-roles")).json()
    assert roles == [{"id": rid, "name": "R", "description": "", "permissions": {"risk": "viewer"},
                      "holders": [str(u.id)]}]
    users = {x["email"]: x for x in (await client.get("/api/users")).json()}
    assert users["ida@medsecure.example"]["suite_roles"] == [rid]


async def test_only_an_admin_manages_roles(client, db, monkeypatch):
    from src import auth
    from src.main import app
    viewer = await _user(db, "joe@medsecure.example")
    viewer.role = "user"
    app.dependency_overrides[auth.get_current_user] = lambda: viewer
    assert (await client.get("/api/suite-roles")).status_code == 403
    assert (await client.post("/api/suite-roles", json={"name": "X"})).status_code == 403
    rid = "00000000-0000-0000-0000-000000000001"
    assert (await client.put(f"/api/suite-roles/{rid}", json={"permissions": {"risk": "admin"}})).status_code == 403
    assert (await client.delete(f"/api/suite-roles/{rid}")).status_code == 403
    assert (await client.put(f"/api/users/{viewer.id}", json={"overrides": {"risk": "admin"}})).status_code == 403


async def test_backup_from_before_roles_keeps_rights_as_overrides(db):
    from src.routes.backups import _pilot_self_export, _pilot_self_restore
    await _user(db, "kim@medsecure.example", permissions={"risk": "editor", "audit": ""})
    data = (await _pilot_self_export(db))[0]["data"]
    data.pop("rights_format")                                 # an export from before the marker
    for row in data["users"]:
        row.pop("permission_overrides")
    data.pop("suite_roles")
    data.pop("user_suite_roles")
    await _pilot_self_restore(db, data)
    db.expire_all()
    u = (await db.execute(select(User).where(User.email == "kim@medsecure.example"))).scalar_one()
    assert u.permission_overrides == {"risk": "editor", "pilot": "user"}


async def test_backup_round_trip_keeps_roles(db):
    from src.routes.backups import _pilot_self_export, _pilot_self_restore
    u = await _user(db, "lea@medsecure.example", permissions={"risk": "editor"}, overrides={"audit": ""})
    role = SuiteRole(name="R", permissions={"risk": "editor", "pilot": "user"})
    db.add(role)
    await db.flush()
    db.add(UserSuiteRole(user_id=u.id, role_id=role.id))
    await db.commit()
    data = (await _pilot_self_export(db))[0]["data"]
    await _pilot_self_restore(db, data)
    db.expire_all()
    assert [r.name for r in (await db.execute(select(SuiteRole))).scalars()] == ["R"]
    assert len((await db.execute(select(UserSuiteRole))).scalars().all()) == 1
    u = (await db.execute(select(User).where(User.email == "lea@medsecure.example"))).scalar_one()
    assert u.permission_overrides == {"audit": ""}



# ── Pilot's own right (User.role) ───────────────────────────────

async def test_pilot_right_comes_from_roles_and_overrides(client, db):
    await _user(db, "root@medsecure.example", role="admin", overrides={"pilot": "admin"})
    u = await _user(db, "mia@medsecure.example", role="viewer")
    rid = await _role(client, "Project lead", {"pilot": "user", "risk": "viewer"})
    r = await client.put(f"/api/users/{u.id}", json={"suite_roles": [rid]})
    body = r.json()
    assert body["role"] == "user"
    assert body["permissions"] == {"risk": "viewer"}          # Pilot is not a module
    assert body["permission_sources"]["pilot"] == "role"
    r = await client.put(f"/api/users/{u.id}", json={"overrides": {"pilot": "admin"}})
    assert r.json()["role"] == "admin"
    await client.put(f"/api/users/{u.id}", json={"overrides": {}, "suite_roles": []})
    fresh = await _fresh(db, u.id)
    assert fresh.role == "viewer"                               # approved, no right: a reader
    assert fresh.modules == []


async def test_pending_stays_pending_until_approved(client, db):
    await _user(db, "root@medsecure.example", role="admin", overrides={"pilot": "admin"})
    u = await _user(db, "ned@medsecure.example", role="pending")
    rid = await _role(client, "Editor", {"pilot": "user", "risk": "editor"})
    r = await client.put(f"/api/users/{u.id}", json={"suite_roles": [rid]})
    assert r.json()["role"] == "pending"
    assert r.json()["permissions"] == {"risk": "editor"}
    r = await client.put(f"/api/users/{u.id}", json={"status": "active"})
    assert r.json()["role"] == "user"
    r = await client.put(f"/api/users/{u.id}", json={"status": "pending"})
    assert r.json()["role"] == "pending"
    assert await _status(client, "ned@medsecure.example", "risk") == "editor"


async def test_the_last_admin_cannot_be_lost_by_any_path(client, db):
    root = await _user(db, "root@medsecure.example", role="admin")
    rid = await _role(client, "Admins", {"pilot": "admin"})
    assert (await client.put(f"/api/users/{root.id}", json={"suite_roles": [rid]})).json()["role"] == "admin"
    # An override, the role edited, deleted or withdrawn, a suspension: refused.
    assert (await client.put(f"/api/users/{root.id}", json={"overrides": {"pilot": "user"}})).status_code == 409
    assert (await client.put(f"/api/suite-roles/{rid}", json={"permissions": {"pilot": "user"}})).status_code == 409
    assert (await client.delete(f"/api/suite-roles/{rid}")).status_code == 409
    assert (await client.put(f"/api/users/{root.id}", json={"suite_roles": []})).status_code == 409
    assert (await client.put(f"/api/users/{root.id}", json={"status": "pending"})).status_code == 409
    fresh = await _fresh(db, root.id)
    assert fresh.role == "admin"
    assert len((await db.execute(select(SuiteRole))).scalars().all()) == 1
    # With another administrator, the same change goes through.
    await _user(db, "ada@medsecure.example", role="admin", overrides={"pilot": "admin"})
    assert (await client.delete(f"/api/suite-roles/{rid}")).status_code == 200
    assert (await _fresh(db, root.id)).role == "viewer"


async def test_first_account_administers_through_an_override(db):
    from src.routes import auth as pilot_auth
    u = await pilot_auth._upsert_user(db, email="first@medsecure.example", name="First",
                                      picture="", provider="oidc", provider_id="f")
    assert u.role == "admin" and u.permission_overrides == {"pilot": "admin"}


async def test_backup_from_before_pilot_rights_keeps_roles_as_overrides(db):
    from src.routes.backups import _pilot_self_export, _pilot_self_restore
    await _user(db, "ola@medsecure.example", role="admin", overrides={"risk": "editor"})
    await _user(db, "pam@medsecure.example", role="pending")
    data = (await _pilot_self_export(db))[0]["data"]
    data.pop("rights_format")                                 # an export from before the marker
    await _pilot_self_restore(db, data)
    db.expire_all()
    users = {u.email: u for u in (await db.execute(select(User))).scalars()}
    assert users["ola@medsecure.example"].permission_overrides == {"risk": "editor", "pilot": "admin"}
    assert users["pam@medsecure.example"].permission_overrides == {}


async def test_backup_with_pilot_rights_is_restored_as_is(db):
    from src.routes.backups import _pilot_self_export, _pilot_self_restore
    sam = await _user(db, "sam@medsecure.example", role="user")
    role = SuiteRole(name="Writers", permissions={"pilot": "user"})
    db.add(role)
    await db.flush()
    db.add(UserSuiteRole(user_id=sam.id, role_id=role.id))       # Pilot right from a role
    await db.commit()
    data = (await _pilot_self_export(db))[0]["data"]
    await _pilot_self_restore(db, data)
    db.expire_all()
    sam = (await db.execute(select(User).where(User.email == "sam@medsecure.example"))).scalar_one()
    assert sam.permission_overrides == {}
    assert sam.role == "user"


async def test_current_backup_without_any_pilot_right_is_not_taken_for_an_old_one(db):
    # An instance without authentication may have approved accounts and no
    # Pilot right anywhere: the export's marker says it is current.
    from src.routes.backups import _pilot_self_export, _pilot_self_restore
    await _user(db, "tim@medsecure.example", role="viewer")
    data = (await _pilot_self_export(db))[0]["data"]
    await _pilot_self_restore(db, data)
    db.expire_all()
    tim = (await db.execute(select(User).where(User.email == "tim@medsecure.example"))).scalar_one()
    assert tim.permission_overrides == {} and tim.permissions == {} and tim.role == "viewer"


async def test_restore_recomputes_rights_set_off_a_ladder(db):
    # A right stored before the roles with a value off its ladder grants
    # nothing after the restore: the effective right is recomputed, never
    # taken from the backup.
    from src.routes.backups import _pilot_self_export, _pilot_self_restore
    await _user(db, "uma@medsecure.example", role="user", permissions={"access": "editor", "risk": "triager"})
    data = (await _pilot_self_export(db))[0]["data"]
    data.pop("rights_format")
    for row in data["users"]:
        row.pop("permission_overrides")
    await _pilot_self_restore(db, data)
    db.expire_all()
    uma = (await db.execute(select(User).where(User.email == "uma@medsecure.example"))).scalar_one()
    assert uma.permission_overrides == {"risk": "viewer", "pilot": "user"}
    assert uma.permissions == {"risk": "viewer"} and uma.modules == ["risk"]


async def test_restore_that_leaves_no_admin_gives_the_restorer_the_right(db):
    from src.routes.backups import _keep_restorer_admin
    from src.suite_roles import count_admins
    me = await _user(db, "una@medsecure.example", role="user", overrides={"risk": "editor"})
    me_id = me.id
    await _keep_restorer_admin(db, me)
    fresh = await _fresh(db, me_id)
    assert fresh.role == "admin"
    assert fresh.permission_overrides == {"risk": "editor", "pilot": "admin"}
    # With an administrator left, nothing changes.
    other = await _user(db, "val@medsecure.example", role="viewer")
    other_id = other.id
    await _keep_restorer_admin(db, other)
    assert (await _fresh(db, other_id)).role == "viewer"
    assert await count_admins(db) == 1


async def test_restore_without_the_restorer_inserts_them_admin(db):
    from src.routes.backups import _keep_restorer_admin
    await _user(db, "wes@medsecure.example", role="admin", overrides={"pilot": "admin"})
    ghost = User(email="xia@medsecure.example", name="Xia", provider="local", provider_id="x", role="admin", modules=[])
    await _keep_restorer_admin(db, ghost)
    u = (await db.execute(select(User).where(User.email == "xia@medsecure.example"))).scalar_one()
    assert u.role == "admin" and u.permission_overrides == {"pilot": "admin"}



# ── what the modules are handed for a Pilot reader ──────────────

async def _status_body(client, email, module):
    r = await client.get("/api/internal/users/status", params={"email": email, "module": module},
                         headers={"X-Service-Token": "test-service-token"})
    return r.json()


async def test_a_pilot_reader_reads_no_module_by_its_role(client, db):
    # A module reads a global "viewer" as read access to itself
    # (auth_common._get_module_role); a Pilot reader is handed "user", which
    # grants nothing: only its module rights count, "no access" included.
    await _user(db, "root@medsecure.example", role="admin", overrides={"pilot": "admin"})
    u = await _user(db, "yan@medsecure.example", role="viewer")
    rid = await _role(client, "Risk reader", {"risk": "viewer", "audit": "viewer"})
    await client.put(f"/api/users/{u.id}", json={"suite_roles": [rid], "overrides": {"audit": ""}})
    assert (await _fresh(db, u.id)).role == "viewer"
    body = await _status_body(client, "yan@medsecure.example", "audit")
    assert (body["role"], body["module_role"], body["active"]) == ("user", "", True)
    body = await _status_body(client, "yan@medsecure.example", "compliance")
    assert (body["role"], body["module_role"]) == ("user", "")
    assert (await _status_body(client, "yan@medsecure.example", "risk"))["module_role"] == "viewer"
    assert (await _status_body(client, "root@medsecure.example", "risk"))["role"] == "admin"


async def test_module_tokens_carry_the_module_facing_role(db, monkeypatch):
    import jwt as pyjwt
    monkeypatch.setattr("src.auth.JWT_SECRET", "test-secret-" + "x" * 32)
    from fastapi import Response
    from src.routes.auth import _set_module_cookies
    u = await _user(db, "zoe@medsecure.example", role="viewer", permissions={"risk": "editor"})
    response = Response()
    _set_module_cookies(response, u)
    cookies = [h for k, h in response.raw_headers if k == b"set-cookie"]
    assert cookies
    for raw in cookies:
        token = raw.decode().split("=", 1)[1].split(";", 1)[0]
        assert pyjwt.decode(token, options={"verify_signature": False})["role"] == "user"


async def test_backup_from_before_pilot_rights_keeps_a_readers_modules(db):
    from src.routes.backups import _pilot_self_export, _pilot_self_restore
    await _user(db, "abe@medsecure.example", role="viewer", permissions={"risk": "editor", "audit": ""},
                overrides={"risk": "editor"})
    data = (await _pilot_self_export(db))[0]["data"]
    data.pop("rights_format")                                 # an export from before the marker
    await _pilot_self_restore(db, data)
    db.expire_all()
    u = (await db.execute(select(User).where(User.email == "abe@medsecure.example"))).scalar_one()
    readable = {"vendor", "compliance", "asset", "access", "surface", "appsec", "watch"}
    assert u.permission_overrides == {"risk": "editor", "pilot": "viewer", **{m: "viewer" for m in readable}}
    assert u.permissions == {"risk": "editor", **{m: "viewer" for m in readable}}   # recomputed
    assert set(u.modules) == readable | {"risk"}



async def test_a_single_right_of_a_role_is_merged(client, db):
    u = await _user(db, "vic@medsecure.example")
    rid = await _role(client, "R", {"risk": "editor", "audit": "viewer"})
    await client.put(f"/api/users/{u.id}", json={"suite_roles": [rid]})
    r = await client.put(f"/api/suite-roles/{rid}", json={"permissions_set": {"asset": "viewer"}})
    assert r.json()["permissions"] == {"risk": "editor", "audit": "viewer", "asset": "viewer"}
    r = await client.put(f"/api/suite-roles/{rid}", json={"permissions_set": {"audit": ""}})
    assert r.json()["permissions"] == {"risk": "editor", "asset": "viewer"}
    assert (await _fresh(db, u.id)).permissions == {"risk": "editor", "asset": "viewer"}
    assert (await client.put(f"/api/suite-roles/{rid}", json={"permissions_set": {"risk": "owner"}})).status_code == 400
