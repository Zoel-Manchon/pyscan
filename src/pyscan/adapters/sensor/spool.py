"""What a sensor found and has not yet seen acknowledged, kept on disk (SQLite).

The spool is what lets a site lose its WAN link without losing its alarms: a
sensor writes every item here first, and the uplink deletes an item only when
the console has said it stored it. Items are numbered by SQLite's
AUTOINCREMENT, so a number is never reused, even after the items before it
are gone.

It is bounded. When it is full, the oldest items go first and are counted, and
the count rides on every heartbeat, so the console can say how much a site
lost while it was out of reach. A sensor's counters are only worth their
latest value, so a new one replaces any that are still waiting.

The `epoch` names this spool. A sensor whose spool file was deleted starts
numbering from 1 again under a new epoch, and the console, seeing the new
epoch, does not take the new items for ones it already holds.
"""

from __future__ import annotations

import json
import secrets
import sqlite3
import threading
from collections.abc import Iterable
from pathlib import Path
from typing import Any

MAX_ITEMS = 200_000  # about a day of a busy site's alarms and inventory, offline
COALESCED = frozenset({"stats"})

Spooled = tuple[int, str, dict[str, Any]]  # number, kind, body


class SpoolError(Exception):
    """The spool file cannot be used, in one sentence."""


class Spool:
    def __init__(self, path: Path | str, max_items: int = MAX_ITEMS) -> None:
        self.max_items = max_items
        self._lock = threading.Lock()
        try:
            if str(path) != ":memory:":
                Path(path).parent.mkdir(parents=True, exist_ok=True)
            self._db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
            self._db.execute("PRAGMA journal_mode = WAL")
            self._db.execute("PRAGMA synchronous = NORMAL")
            self._db.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS items (seq INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, "
                "body TEXT NOT NULL)"
            )
            row = self._db.execute("SELECT value FROM meta WHERE key = 'epoch'").fetchone()
            if row is None:
                self.epoch = secrets.token_urlsafe(12)
                self._db.execute("INSERT INTO meta (key, value) VALUES ('epoch', ?)", (self.epoch,))
            else:
                self.epoch = str(row[0])
            row = self._db.execute("SELECT value FROM meta WHERE key = 'dropped'").fetchone()
            self._dropped = int(row[0]) if row is not None else 0
        except (OSError, sqlite3.Error, ValueError) as exc:
            raise SpoolError(f"The spool at {path} cannot be used: {exc}.") from exc

    def put(self, kind: str, body: dict[str, Any]) -> int:
        return self.put_many([(kind, body)])[-1]

    def put_many(self, items: Iterable[tuple[str, dict[str, Any]]]) -> list[int]:
        """Queue items in one transaction; return their numbers."""
        numbers: list[int] = []
        with self._lock:
            self._db.execute("BEGIN")
            try:
                for kind, body in items:
                    if kind in COALESCED:
                        self._db.execute("DELETE FROM items WHERE kind = ?", (kind,))
                    cursor = self._db.execute(
                        "INSERT INTO items (kind, body) VALUES (?, ?)",
                        (kind, json.dumps(body, separators=(",", ":"), allow_nan=False)),
                    )
                    numbers.append(int(cursor.lastrowid or 0))
                self._trim()
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
            self._db.execute("COMMIT")
        return numbers

    def _trim(self) -> None:
        count = int(self._db.execute("SELECT COUNT(*) FROM items").fetchone()[0])
        excess = count - self.max_items
        if excess > 0:
            self._db.execute(
                "DELETE FROM items WHERE seq IN (SELECT seq FROM items ORDER BY seq LIMIT ?)", (excess,)
            )
            self._dropped += excess
            self._db.execute(
                "INSERT INTO meta (key, value) VALUES ('dropped', ?) "
                "ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                (str(self._dropped),),
            )

    def peek(self, after: int = 0, limit: int = 500, max_bytes: int = 4 * 1024**2) -> list[Spooled]:
        """The oldest items after `after`, at most `limit` of them and about `max_bytes` (at least one)."""
        with self._lock:
            rows = self._db.execute(
                "SELECT seq, kind, body FROM items WHERE seq > ? ORDER BY seq LIMIT ?", (after, limit)
            ).fetchall()
        out: list[Spooled] = []
        size = 0
        for seq, kind, body in rows:
            size += len(body)
            if out and size > max_bytes:
                break
            try:
                value = json.loads(body)
            except ValueError:
                continue  # a damaged row is not worth stopping the link for
            if isinstance(value, dict):
                out.append((int(seq), str(kind), value))
        return out

    def ack(self, seq: int) -> None:
        """The console stored every item up to `seq`: let them go."""
        with self._lock:
            self._db.execute("DELETE FROM items WHERE seq <= ?", (seq,))

    @property
    def pending(self) -> int:
        with self._lock:
            return int(self._db.execute("SELECT COUNT(*) FROM items").fetchone()[0])

    @property
    def dropped(self) -> int:
        with self._lock:
            return self._dropped

    def close(self) -> None:
        with self._lock:
            self._db.close()
