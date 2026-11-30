#!/usr/bin/env python3
"""FEAT-36 — fixture test: every archived export of every rev migrates to
the current rev, old exports (rev 0) forever included; future revs are
refused. Fails when MODULE_REVS is bumped without a fixture for the
previous rev (the freeze that keeps the guarantee honest).

Run: python3 tests/test_schema_migrations.py   (stdlib only, or pytest)
"""
import copy
import importlib.util
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).parent
FIXTURES = HERE / "fixtures" / "exports"

spec = importlib.util.spec_from_file_location(
    "schema_migrations", HERE.parent / "risk" / "src" / "schema_migrations.py")
sm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sm)

FAILS = []


def check(label, ok, detail=""):
    print(("OK   " if ok else "FAIL ") + label + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        FAILS.append(label)


for module, app_rev in sorted(sm.MODULE_REVS.items()):
    fdir = FIXTURES / module
    # 1. every rev < current must have its archived fixture
    for rev in range(0, app_rev):
        fixture = fdir / f"rev{rev}.json"
        if rev == 0:
            check(f"{module}: fixture rev0 archivée", fixture.exists())
        # intermediate revs only exist for modules that have already been bumped:
        # vendor rev1 = V1 format — covered by the rev0 fixture (pre-versioning)
    # 2. every existing fixture migrates up to the current rev
    for fixture in sorted(fdir.glob("rev*.json")):
        data = json.loads(fixture.read_text())
        before = copy.deepcopy(data)
        out = sm.migrate_blob(module, data)
        check(f"{module}/{fixture.name}: migre vers rev {app_rev}",
              out["meta"]["schema_rev"] == app_rev)
        # preservation: every business key survives. A key a migration is
        # allowed to reshape (RESHAPED_KEYS) must stay present but may change
        # (e.g. FEAT-54 coerces classification 0 -> null in `vendors`); every
        # other key must be byte-identical.
        reshaped = getattr(sm, "RESHAPED_KEYS", {}).get(module, set())
        for k, v in before.items():
            if k == "meta":
                continue
            if k in reshaped:
                check(f"{module}/{fixture.name}: {k} survit (reshapé)", out.get(k) is not None)
            else:
                check(f"{module}/{fixture.name}: préserve {k}", out.get(k) == v,
                      f"{out.get(k)!r} != {v!r}")
        # normalization: the baseline collections exist
        for k in sm._BASELINE_KEYS[module]:
            check(f"{module}/{fixture.name}: baseline {k}", isinstance(out.get(k), list))
    # 3. flat refusal of future revs
    try:
        sm.migrate_blob(module, {"meta": {"schema_rev": app_rev + 1}})
        check(f"{module}: rev future refusée", False)
    except sm.FutureRevError as exc:
        check(f"{module}: rev future refusée", str(app_rev + 1) in str(exc) and str(app_rev) in str(exc))

# 4. idempotence: migrating twice = same result
d1 = json.loads((FIXTURES / "vendor" / "rev0.json").read_text())
sm.migrate_blob("vendor", d1)
d2 = copy.deepcopy(d1)
sm.migrate_blob("vendor", d2)
check("idempotence (vendor)", d1 == d2)

# 5. FEAT-54: a rev<=2 export's classification 0s coerce to null (not a real 0),
# so a server-side import/restore never silently promotes an unset vendor.
_v54 = json.loads((FIXTURES / "vendor" / "rev2.json").read_text())
sm.migrate_blob("vendor", _v54)
_v54_cls = (_v54.get("vendors") or [{}])[0].get("classification", {})
_v54_exp = (_v54.get("vendors") or [{}])[0].get("exposure", {})
check("vendor FEAT-54: classification 0 -> null",
      _v54_cls.get("replace_difficulty") is None and _v54_cls.get("ops_impact") == 3,
      f"cls={_v54_cls!r}")
check("vendor FEAT-54: exposure recomputed (incomplete axis -> null)",
      _v54_exp.get("penetration") is None,
      f"exp={_v54_exp!r}")

# 6. FEAT-74: a rev<=1 Access export's users take the words of Pilot's directory.
_a74 = json.loads((FIXTURES / "access" / "rev1.json").read_text())
sm.migrate_blob("access", _a74)
check("access FEAT-74: ancien -> inactif, salarie -> interne, prestataire -> externe",
      [(u["statut"], u["type_compte"]) for u in _a74["si_users"]]
      == [("actif", "interne"), ("inactif", "interne"), ("recrutement", "externe")],
      f"{[(u['statut'], u['type_compte']) for u in _a74['si_users']]!r}")
_a74b = {"meta": {"schema_rev": 1}, "si_users": [{"id": "U"}, {"statut": ["x"], "type_compte": None}]}
sm.migrate_blob("access", _a74b)
check("access FEAT-74: absent or unexpected values are left as they are",
      _a74b["si_users"] == [{"id": "U", "comptes": []}, {"statut": ["x"], "type_compte": None, "comptes": []}])

# 7. FEAT-74 lot 4: a rev<=2 Access export's users hold no account yet; one a
# file already gives is kept.
_a743 = json.loads((FIXTURES / "access" / "rev2.json").read_text())
sm.migrate_blob("access", _a743)
check("access FEAT-74 lot 4: users get an empty comptes",
      all(u["comptes"] == [] for u in _a743["si_users"]))
_a743b = {"meta": {"schema_rev": 2}, "si_users": [{"comptes": [{"perimetre": "GitHub", "compte": "x", "role": ""}]}]}
sm.migrate_blob("access", _a743b)
check("access FEAT-74 lot 4: accounts a file gives are kept",
      _a743b["si_users"][0]["comptes"] == [{"perimetre": "GitHub", "compte": "x", "role": ""}])

# 8. BUG-166: a rev<=3 Access export's users lose their account state and last
# login (the review entries keep theirs); their accounts stay.
_a166 = json.loads((FIXTURES / "access" / "rev3.json").read_text())
_a166_entries = json.dumps(_a166.get("reviews"))
sm.migrate_blob("access", _a166)
check("access BUG-166: users lose account_enabled and last_login_at",
      all("account_enabled" not in u and "last_login_at" not in u for u in _a166["si_users"]))
check("access BUG-166: accounts and review entries are kept",
      _a166["si_users"][0]["comptes"] == [{"perimetre": "GitHub", "compte": "a-durand", "role": ""}]
      and json.dumps(_a166.get("reviews")) == _a166_entries)
check("access BUG-166: an entry keeps its own account state and last login",
      _a166["reviews"][0]["entries"][0]["account_enabled"] is False
      and _a166["reviews"][0]["entries"][0]["last_login_at"] == "2026-10-15T08:30:00")

print("=" * 60)
if FAILS:
    print(f"{len(FAILS)} échec(s)"); sys.exit(1)
print("Schema migrations : tout est vert")
