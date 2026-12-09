"""The audit log as a hash chain: a row changed, removed or slipped in afterwards shows.

Each row carries `prev_hash`, the hash of the row before it, and `hash`:

    hash = SHA-256( prev_hash + "\\n" + canonical(row) )

where canonical(row) is the JSON array

    [id, repr(at), site, principal, remote, action, target, detail]

with `detail` the stored JSON text exactly as written. The first row ever
chains from GENESIS (64 zeros). Retention may drop the oldest rows: the hash of
the last row dropped is kept as the anchor (the `audit.anchor` setting), the
first remaining row chains from it, and an `audit.purge` row inside the chain
records the cut.

What the chain proves, and what it does not. Anyone who edits a row without
recomputing every later hash breaks the chain at that row. Someone who owns
the console's disk can recompute the whole chain; that is why the head (the
newest hash) can be sent off the computer, to the SIEM, daily and at each
purge: a rewrite then disagrees with a head someone else already holds.

`verify` reads rows one at a time and never raises on what it reads: a
database is evidence, and whatever is in it gets an answer in words.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping
from typing import Any

GENESIS = "0" * 64
ANCHOR = "audit.anchor"
SEALED = "audit.sealed"  # the rows from before the chain were chained, once
_HEX = frozenset("0123456789abcdef")


def canonical(row: Mapping[str, Any]) -> bytes:
    at = row.get("at")
    stamp = repr(float(at)) if isinstance(at, (int, float)) and not isinstance(at, bool) else repr(at)
    values = [row.get("id"), stamp, row.get("site"), row.get("principal"), row.get("remote"), row.get("action"),
              row.get("target"), row.get("detail")]
    return json.dumps(values, separators=(",", ":"), ensure_ascii=True, default=str).encode("ascii")


def row_hash(prev: str, row: Mapping[str, Any]) -> str:
    return hashlib.sha256(prev.encode("ascii", "replace") + b"\n" + canonical(row)).hexdigest()


def _is_hash(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and set(value) <= _HEX


def verify(rows: Iterable[Mapping[str, Any]], anchor: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Walk the chain; say whether it holds and, if not, the first row that breaks it and how."""
    start = anchor.get("hash") if isinstance(anchor, Mapping) else None
    expected = start if _is_hash(start) else GENESIS
    checked = 0
    head: str | None = None
    last_id: int | None = None
    for row in rows:
        row_id = row.get("id")
        if last_id is not None and isinstance(row_id, int) and row_id <= last_id:
            return _broken(row_id, checked, "its number is out of order", head)
        prev, stored = row.get("prev_hash"), row.get("hash")
        if not _is_hash(prev) or not _is_hash(stored):
            return _broken(row_id, checked, "it has no hash: it was written outside pyscan, or the chain "
                           "was never sealed", head)
        if prev != expected:
            reason = ("it does not follow the row before it: a row was removed or inserted before it"
                      if checked else "it does not follow the anchor left by the last purge, or the first row")
            return _broken(row_id, checked, reason, head)
        if row_hash(str(prev), row) != stored:
            return _broken(row_id, checked, "its content does not match its hash: the row was changed", head)
        expected = head = str(stored)
        last_id = row_id if isinstance(row_id, int) else last_id
        checked += 1
    return {"ok": True, "checked": checked, "head": head or expected, "head_id": last_id, "broken_at": None,
            "reason": None, "anchored": _is_hash(start) and start != GENESIS}


def _broken(row_id: Any, checked: int, reason: str, head: str | None) -> dict[str, Any]:
    return {"ok": False, "checked": checked, "head": head, "head_id": None,
            "broken_at": row_id if isinstance(row_id, int) else None, "reason": reason, "anchored": False}
