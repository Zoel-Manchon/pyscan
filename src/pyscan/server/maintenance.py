"""What the console keeps, and for how long.

Left alone, a console keeps everything. An administrator sets how long, in
days, three kinds of data are kept; each is optional:

- work: closed alarms and their notes, timeline entries, the inventory's
  change log and scan results. Open and acknowledged alarms are never
  purged, nor are runs, reports, baselines or the inventory itself;
- the audit log, which a compliance regime may need for a year or more;
- captures the console made itself (recorded, uploaded, the lab's). A file
  opened from disk is never deleted.

The purge runs a few minutes after start and every six hours, and when an
administrator asks. Each setting change and each purge that removes anything
is audited, and the purge's own entry is written after it, so it survives.
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Any

from pyscan.server.captures import CaptureLibrary
from pyscan.server.errors import EngineError, NotFound
from pyscan.server.events import EventBus
from pyscan.server.store import SYSTEM, Actor, Row, Store

logger = logging.getLogger(__name__)
DAY = 86_400.0
KINDS = ("work_days", "audit_days", "capture_days")
LIMITS = {"work_days": (7, 3650), "audit_days": (30, 3650), "capture_days": (1, 3650)}
WORDS = {"work_days": "closed alarms and other finished work", "audit_days": "the audit log",
         "capture_days": "captures the console made"}
FIRST_PURGE_SECONDS = 300.0
PURGE_EVERY_SECONDS = 6 * 3600.0


class Maintenance:
    def __init__(self, store: Store, captures: CaptureLibrary, bus: EventBus | None = None,
                 folder: str | None = None) -> None:
        self._store = store
        self._folder = folder  # shown only where the person at the keyboard owns the files
        self._captures = captures
        self._bus = bus
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # -- the policy ------------------------------------------------------------------
    def policy(self) -> Row:
        saved = self._store.get_setting("retention", {}) or {}
        return {kind: saved.get(kind) if isinstance(saved.get(kind), int) else None for kind in KINDS}

    def set_policy(self, changes: dict[str, Any], actor: Actor) -> Row:
        policy = self.policy()
        for kind, value in changes.items():
            if kind not in KINDS:
                raise EngineError(f"There is no retention setting called {kind}.")
            if value is not None:
                low, high = LIMITS[kind]
                if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
                    raise EngineError(f"Keep {WORDS[kind]} for {low} to {high} days, or for good.")
            policy[kind] = value
        self._store.set_setting("retention", policy)
        self._store.audit(actor, "retention.set", "", **policy)
        self._publish()
        return self.status()

    # -- the purge ---------------------------------------------------------------------
    def purge(self, actor: Actor = SYSTEM, now: float | None = None) -> Row:
        """Remove what the policy no longer keeps; returns what went."""
        now = time.time() if now is None else now
        policy = self.policy()
        with self._lock:
            work = now - policy["work_days"] * DAY if policy["work_days"] else None
            audit = now - policy["audit_days"] * DAY if policy["audit_days"] else None
            counts = self._store.purge_before(work=work, audit=audit)
            counts["captures"] = 0
            if policy["capture_days"]:
                for row in self._store.old_captures(now - policy["capture_days"] * DAY):
                    try:
                        self._captures.delete(int(row["id"]), actor)
                        counts["captures"] += 1
                    except NotFound:  # pragma: no cover - deleted by someone else meanwhile
                        continue
            removed = sum(counts.values())
            self._store.set_setting("retention_last", {"at": now, "by": actor.principal, **counts})
            if removed:
                self._store.audit(actor, "retention.purge", "", **counts)
        self._publish()
        return {"removed": removed, **counts}

    # -- what the display shows -----------------------------------------------------------
    def status(self) -> Row:
        last = self._store.get_setting("retention_last", None)
        return {
            "policy": self.policy(),
            "limits": {kind: list(LIMITS[kind]) for kind in KINDS},
            "last_purge": last if isinstance(last, dict) else None,
            "database": {"size": self._store.database_size(), "schema": self._store.schema_version},
            "captures": self._store.capture_totals(),
            "every_hours": PURGE_EVERY_SECONDS / 3600,
            "folder": self._folder,
        }

    # -- on a timer ---------------------------------------------------------------------------
    def start(self) -> None:
        if self._thread is None:
            self._thread = threading.Thread(target=self._run, name="retention", daemon=True)
            self._thread.start()

    def _run(self) -> None:
        wait = FIRST_PURGE_SECONDS
        while not self._stop.wait(wait):
            wait = PURGE_EVERY_SECONDS
            try:
                self.purge()
            except Exception:  # pragma: no cover - a purge that fails is tried again next time
                logger.exception("the retention purge failed; it runs again in %s hours", PURGE_EVERY_SECONDS / 3600)

    def close(self) -> None:
        self._stop.set()
        thread, self._thread = self._thread, None
        if thread is not None:
            thread.join(timeout=5)

    def _publish(self) -> None:
        if self._bus is not None:
            self._bus.publish("maintenance", {})
