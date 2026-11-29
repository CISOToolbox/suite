"""Unit: account_enabled (IdP active/disabled state) wiring — FEAT-16.

Mirrors the last_login_at pipeline: UserRecord field → ReviewEntry column
(migration 013) → connectors normalize their active signal → review import
keeps it on the entry, never on the person (BUG-165).
"""
import os

from src.plugins.base import UserRecord

HERE = os.path.dirname(__file__)
# Connectors live in addons/generic/<name>/<name>.py (bundled, loaded by
# src/plugins/__init__.py), not in src/plugins.
ADDONS = os.path.join(HERE, "..", "..", "addons", "generic")


def _src(name: str) -> str:
    stem = name[:-3] if name.endswith(".py") else name
    with open(os.path.join(ADDONS, stem, name)) as f:
        return f.read()


def test_userrecord_has_account_enabled_default_none():
    r = UserRecord(email="a@b.c")
    assert r.account_enabled is None
    assert UserRecord(email="a@b.c", account_enabled=True).account_enabled is True
    assert UserRecord(email="a@b.c", account_enabled=False).account_enabled is False


def test_migration_adds_account_enabled_to_both_tables():
    mig = os.path.join(HERE, "..", "..", "alembic", "versions", "013_account_enabled.py")
    s = open(mig).read()
    assert 'add_column("si_users"' in s and "account_enabled" in s
    assert 'add_column("review_entries"' in s


def test_connectors_normalize_account_enabled():
    """Every connector that exposes an active signal sets account_enabled."""
    for name in ("entra_id.py", "m365.py", "okta.py", "gitlab.py",
                 "google_workspace.py", "jumpcloud.py", "jira_confluence.py",
                 "servicenow.py", "ldap_ad.py"):
        assert "account_enabled=" in _src(name), f"{name}: account_enabled not set on UserRecord"


def test_review_import_propagates_account_enabled():
    reviews = os.path.join(HERE, "..", "..", "src", "routes", "reviews.py")
    s = open(reviews).read()
    # refreshed on the existing entry and set on new entries —
    # guarded on `is not None` so a False (disabled) value is persisted.
    assert "ur.account_enabled is not None" in s
    assert "account_enabled=ur.account_enabled" in s
