"""A PSAT snapshot marks every campaign it carries as tracked and every other
campaign of the history as no longer tracked; the history keeps them all and
the compliance badge reads the snapshot only."""
import os
import sys
from types import SimpleNamespace

os.environ.setdefault("MODULE_NAME", "access")
os.environ.setdefault("SERVICE_TOKEN", "test-service-token")
os.environ.setdefault("DATABASE_URL", "sqlite+aiosqlite://")
os.environ.setdefault("JWT_SECRET", "test-secret-that-is-long-enough-32ch")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from src.routes.internal import _apply_awareness_trainings  # noqa: E402


def _user(history=None):
    return SimpleNamespace(sensibilisation_history=history, sensibilisation=None,
                           sensibilisation_date=None, sensibilisation_justification=None,
                           sync_source=None)


def test_campaigns_missing_from_the_snapshot_are_no_longer_tracked():
    su = _user()
    _apply_awareness_trainings(su, [
        {"campaign": "Phishing", "completed": False, "due_date": "2026-03-31", "overdue": True},
        {"campaign": "GDPR", "completed": True, "due_date": "2026-03-31",
         "completion_date": "2026-03-10"},
    ], "2026-04-01")
    assert su.sensibilisation is False
    assert {k: v["tracked"] for k, v in su.sensibilisation_history.items()} == {
        "Phishing": True, "GDPR": True}

    _apply_awareness_trainings(su, [
        {"campaign": "GDPR", "completed": True, "due_date": "2026-03-31",
         "completion_date": "2026-03-10"},
    ], "2026-04-02")
    hist = su.sensibilisation_history
    assert {k: v["tracked"] for k, v in hist.items()} == {"Phishing": False, "GDPR": True}
    assert hist["Phishing"]["completed"] is False
    assert hist["Phishing"]["last_seen"] == "2026-04-01"
    assert su.sensibilisation is True


def test_a_campaign_sent_again_is_tracked_again():
    su = _user({"Phishing": {"completed": False, "due_date": "2026-03-31", "tracked": False}})
    _apply_awareness_trainings(su, [
        {"campaign": "Phishing", "completed": True, "due_date": "2026-03-31",
         "completion_date": "2026-04-05"},
    ], "2026-04-06")
    assert su.sensibilisation_history["Phishing"]["tracked"] is True
    assert su.sensibilisation_history["Phishing"]["completed"] is True


def test_the_previous_history_object_is_not_mutated():
    before = {"Old": {"completed": False, "due_date": "2026-01-31"}}
    su = _user(before)
    _apply_awareness_trainings(su, [], "2026-04-01")
    assert "tracked" not in before["Old"]
    assert su.sensibilisation_history["Old"]["tracked"] is False


def _fed(email, sensibilisation=True, **campaigns):
    su = _user(campaigns)
    su.email = email
    su.sensibilisation = sensibilisation
    return su


def test_a_user_the_sync_no_longer_sends_gets_an_empty_snapshot():
    from src.routes.internal import _untrack_absent_users

    gone = _fed("Gone@MedSecure.example", sensibilisation=False,
                Phishing={"completed": False, "due_date": "2026-03-31", "tracked": True})
    sent = _fed("sent@medsecure.example",
                GDPR={"completed": False, "due_date": "2026-03-31", "tracked": True})
    never_fed = _fed("manual@medsecure.example")
    changed = _untrack_absent_users([gone, sent, never_fed], {"sent@medsecure.example"}, "2026-04-02")

    assert changed == [gone]
    assert gone.sensibilisation_history["Phishing"]["tracked"] is False
    assert gone.sensibilisation is True
    assert sent.sensibilisation_history["GDPR"]["tracked"] is True
    assert never_fed.sensibilisation_history == {}


def test_a_user_already_untracked_is_left_alone_even_after_a_manual_change():
    from src.routes.internal import _untrack_absent_users

    su = _fed("gone@medsecure.example", sensibilisation=False,
              Phishing={"completed": False, "due_date": "2026-03-31", "tracked": False})
    assert _untrack_absent_users([su], {"other@medsecure.example"}, "2026-04-02") == []
    assert su.sensibilisation is False


def test_the_sweep_keeps_the_row_sync_source_and_says_why():
    from src.routes.internal import _untrack_absent_users

    su = _fed("gone@medsecure.example",
              Phishing={"completed": False, "due_date": "2026-03-31", "tracked": True})
    su.sync_source = "pilot"
    _untrack_absent_users([su], set(), "2026-04-02")
    assert su.sync_source == "pilot"
    assert su.sensibilisation_justification == "PSAT: no training tracked any more"


def test_a_legacy_snapshot_does_not_untrack_the_real_campaigns():
    su = _user({"Phishing": {"completed": False, "due_date": "2026-03-31", "tracked": True}})
    _apply_awareness_trainings(su, [{"campaign": "Sensibilisation", "completed": True,
                                     "completion_date": "2026-04-01", "due_date": ""}],
                               "2026-04-02", complete_snapshot=False)
    assert su.sensibilisation_history["Phishing"]["tracked"] is True
