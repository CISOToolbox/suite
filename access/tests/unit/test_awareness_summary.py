"""The user page's awareness card counts the PSAT campaigns instead of listing
them: completed on time, completed late, and not completed past their due
date; campaigns still in progress are not counted, and a campaign PSAT no
longer sends is never overdue. Runs the shipped
``_sensiSummary`` (``Access_app.js``) under node. Skipped without ``node``.
"""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

JS = Path(__file__).resolve().parents[2] / "app" / "js" / "Access_app.js"

pytestmark = pytest.mark.skipif(
    shutil.which("node") is None, reason="needs node to run the shipped frontend code"
)


def _extract(source: str, marker: str) -> str:
    """Return the full ``<marker>...{...}`` by brace matching."""
    start = source.find(marker)
    assert start >= 0, f"{marker} is missing"
    i = source.index("{", start)
    depth = 0
    while True:
        if source[i] == "{":
            depth += 1
        elif source[i] == "}":
            depth -= 1
        i += 1
        if depth == 0:
            return source[start:i] + ";"


def _summary(hist: dict, today: str = "2026-12-04") -> dict:
    fn = _extract(JS.read_text(encoding="utf-8"), "function _sensiSummary(")
    script = fn + "\nvar a = JSON.parse(process.argv[1]);" \
                  "process.stdout.write(JSON.stringify(_sensiSummary(a.hist, a.today)));"
    out = subprocess.run(["node", "-e", script, "--", json.dumps({"hist": hist, "today": today})],
                         capture_output=True, text=True, timeout=30, check=True)
    return json.loads(out.stdout)


def test_each_campaign_lands_in_its_counter():
    hist = {
        "Phishing Q1": {"completed": True, "due_date": "2026-03-31", "completion_date": "2026-03-10"},
        "Passwords": {"completed": True, "due_date": "2026-06-30", "completion_date": "2026-07-02"},
        "GDPR": {"completed": False, "due_date": "2026-11-30"},
        "Social engineering": {"completed": False, "due_date": "2026-12-31"},
    }
    assert _summary(hist) == {"onTime": 1, "late": 1, "overdue": 1, "untracked": 0}


def test_campaigns_in_progress_are_not_counted():
    hist = {
        "Due later": {"completed": False, "due_date": "2026-12-31"},
        "Due today": {"completed": False, "due_date": "2026-12-04"},
        "No due date": {"completed": False, "due_date": ""},
    }
    assert _summary(hist) == {"onTime": 0, "late": 0, "overdue": 0, "untracked": 0}


def test_completed_on_its_due_date_or_without_one_is_on_time():
    hist = {
        "Same day": {"completed": True, "due_date": "2026-05-31", "completion_date": "2026-05-31"},
        "No due date": {"completed": True, "due_date": "", "completion_date": "2026-05-31"},
        "No completion date": {"completed": True, "due_date": "2026-05-31", "completion_date": ""},
    }
    assert _summary(hist) == {"onTime": 3, "late": 0, "overdue": 0, "untracked": 0}


def test_dates_compare_on_the_day_whatever_follows():
    hist = {
        "Timed, same day": {"completed": True, "due_date": "2026-05-31",
                            "completion_date": "2026-05-31T18:45:00Z"},
        "Timed, next day": {"completed": True, "due_date": "2026-05-31T00:00:00",
                            "completion_date": "2026-06-01T08:00:00"},
        "Timed due, yesterday": {"completed": False, "due_date": "2026-12-03T23:59:59"},
    }
    assert _summary(hist) == {"onTime": 1, "late": 1, "overdue": 1, "untracked": 0}


def test_an_empty_or_missing_history_counts_nothing():
    assert _summary({}) == {"onTime": 0, "late": 0, "overdue": 0, "untracked": 0}
    assert _summary(None) == {"onTime": 0, "late": 0, "overdue": 0, "untracked": 0}


def test_a_campaign_no_longer_tracked_is_never_overdue():
    hist = {
        "Dropped, overdue": {"completed": False, "due_date": "2026-03-31", "tracked": False},
        "Dropped, no due date": {"completed": False, "due_date": "", "tracked": False},
        "Dropped, completed late": {"completed": True, "due_date": "2026-03-31",
                                    "completion_date": "2026-04-02", "tracked": False},
        "Tracked, overdue": {"completed": False, "due_date": "2026-11-30", "tracked": True},
        "Before the flag, overdue": {"completed": False, "due_date": "2026-11-30"},
    }
    assert _summary(hist) == {"onTime": 0, "late": 1, "overdue": 2, "untracked": 2}
