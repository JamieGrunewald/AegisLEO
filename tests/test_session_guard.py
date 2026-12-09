"""Tests for groundstation.session_guard (session_init replay protection)."""

from groundstation.session_guard import (
    SESSION_INIT_MAX_AGE_SECONDS,
    SeenSessionLedger,
    check_freshness,
)

NOW = 1_800_000_000.0


def test_fresh_session_init_accepted():
    assert check_freshness(NOW - 300, now=NOW).accepted


def test_session_init_older_than_window_rejected():
    decision = check_freshness(NOW - SESSION_INIT_MAX_AGE_SECONDS - 1, now=NOW)
    assert not decision.accepted
    assert "stale" in decision.reason


def test_session_init_from_the_future_rejected():
    decision = check_freshness(NOW + 3600, now=NOW)
    assert not decision.accepted
    assert "future" in decision.reason


def test_small_clock_skew_tolerated():
    assert check_freshness(NOW + 30, now=NOW).accepted


def test_ledger_survives_restart(tmp_path):
    path = tmp_path / "seen.json"
    SeenSessionLedger(path).record("abc123", created_ts=NOW, now=NOW)

    # Simulate a ground station restart: a brand-new ledger object.
    restarted = SeenSessionLedger(path)
    assert "abc123" in restarted
    assert "other" not in restarted


def test_ledger_prunes_old_entries(tmp_path):
    path = tmp_path / "seen.json"
    ledger = SeenSessionLedger(path, retain_seconds=100)
    ledger.record("old", created_ts=NOW - 500, now=NOW)
    ledger.record("new", created_ts=NOW, now=NOW)
    assert "old" not in SeenSessionLedger(path)
    assert "new" in SeenSessionLedger(path)


def test_corrupt_ledger_does_not_crash(tmp_path):
    path = tmp_path / "seen.json"
    path.write_text("not json")
    assert "anything" not in SeenSessionLedger(path)
