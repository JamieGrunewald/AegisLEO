"""
AegisLEO Session-Init Freshness Guard

Created by: Jamie Grunewald
Date: 2026-12-08
Version: v0.1.0

Purpose
-------
Stop replayed session_init packets from re-establishing old sessions.

The problem this solves
-----------------------
session_init is signed with ML-DSA, so an attacker cannot forge one.
But a recorded, validly signed session_init can be REPLAYED. Before this
guard, the receiver kept sessions only in memory, so after a ground
station restart a replayed session_init would be accepted, given a fresh
expiry, and every recorded telemetry packet for that session would pass
the (empty) replay window again.

Two checks close that gap:

1. Freshness: session_init now carries a signed creation timestamp.
   The receiver rejects anything older than SESSION_INIT_MAX_AGE_SECONDS
   or dated too far in the future (clock skew allowance).

2. Seen-session ledger: accepted session IDs are written to disk, so a
   replay inside the freshness window is still rejected after a restart.

Session expiry is also anchored to the signed creation time, not to the
moment the packet arrived.

Assumption
----------
Satellite and ground station clocks are roughly in sync (NTP in the home
lab; GPS or onboard time in a real mission).
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

# Session init takes ~5 minutes to reassemble over LoRa, and reassembly
# can retry for up to 10 minutes (see reassembly.SESSION_INIT_TTL_SECONDS),
# so the freshness window must comfortably exceed that.
SESSION_INIT_MAX_AGE_SECONDS = 900.0
SESSION_INIT_MAX_FUTURE_SKEW_SECONDS = 60.0

DEFAULT_LEDGER_PATH = Path("groundstation/state/seen_sessions.json")


@dataclass(frozen=True)
class FreshnessDecision:
    accepted: bool
    reason: str


def check_freshness(
    created_ts: float,
    now: Optional[float] = None,
    max_age: float = SESSION_INIT_MAX_AGE_SECONDS,
    max_future_skew: float = SESSION_INIT_MAX_FUTURE_SKEW_SECONDS,
) -> FreshnessDecision:
    """Decide whether a signed session_init timestamp is acceptably fresh."""
    now = time.time() if now is None else now
    age = now - created_ts

    if age < -max_future_skew:
        return FreshnessDecision(False, f"timestamp {-age:.0f}s in the future")
    if age > max_age:
        return FreshnessDecision(False, f"stale by {age - max_age:.0f}s (age {age:.0f}s)")
    return FreshnessDecision(True, f"fresh (age {age:.0f}s)")


class SeenSessionLedger:
    """
    Small on-disk record of session IDs the receiver has already accepted.

    Entries older than the freshness window are pruned on save: a session_init
    that old is rejected by check_freshness anyway, so the ledger stays small.
    """

    def __init__(
        self,
        path: Path = DEFAULT_LEDGER_PATH,
        retain_seconds: float = SESSION_INIT_MAX_AGE_SECONDS * 2,
    ) -> None:
        self.path = Path(path)
        self.retain_seconds = retain_seconds
        self._seen: dict[str, float] = {}
        self._load()

    def _load(self) -> None:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            self._seen = {str(k): float(v) for k, v in data.items()}
        except FileNotFoundError:
            self._seen = {}
        except (ValueError, AttributeError):
            # Corrupt ledger: fail closed on nothing, but do not crash the receiver.
            print(f"[GUARD] WARN: could not parse {self.path}; starting empty")
            self._seen = {}

    def __contains__(self, session_id: str) -> bool:
        return session_id in self._seen

    def record(self, session_id: str, created_ts: float, now: Optional[float] = None) -> None:
        now = time.time() if now is None else now
        self._seen[session_id] = created_ts
        cutoff = now - self.retain_seconds
        self._seen = {k: v for k, v in self._seen.items() if v >= cutoff}
        self._save()

    def _save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self._seen, sort_keys=True), encoding="utf-8")
        os.replace(tmp, self.path)  # atomic on POSIX, so a crash never leaves half a file
