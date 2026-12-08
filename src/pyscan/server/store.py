"""Persistence: SQLite now, PostgreSQL later, behind one class.

What the console keeps between launches:

- runs: every long job (a replay, a live watch, a capture, a scan, a sweep),
  with its parameters, its outcome and a summary;
- alerts, with an alarm lifecycle (new, acknowledged, closed) and notes;
- the timeline: notes and events an analyst wants in the report;
- scan results and the assets they and the monitor have seen, each field
  marked with where it came from: the passive inventory or an active scan;
- the changes the passive inventory noticed in those assets;
- learned baselines, one row per version: a version is never edited;
- the captures on file, and the incident reports written from runs;
- an audit table: who did what to which targets, and when;
- settings: the baseline and the SIEM destinations.

The schema is versioned (`meta.schema_version`) and grows by appending to
`MIGRATIONS`; an older database is brought up to date when it is opened, and a
newer one is refused rather than misread.

Written to move to PostgreSQL without rewriting the callers:

- standard SQL only, every value a bound parameter (never formatted in);
- portable types: TEXT, INTEGER, REAL; JSON kept as TEXT; times as epoch
  seconds; ids from `INSERT ... RETURNING id`, which both databases support;
- the one dialect difference in the DDL, the auto-numbered key, is the `{pk}`
  token in `MIGRATIONS`;
- optional filters are written `(? IS NULL OR column = ?)`, so a query never
  has to be assembled from strings.

A PostgreSQL store is this class over a psycopg connection, with `%s` for `?`
and `BIGSERIAL PRIMARY KEY` for `{pk}`.

Every row also carries a `site` (and, where it comes from one, a `sensor`), so
many sites and many sensors fit the same tables later.

One connection, shared by the API and the job threads behind a lock, in WAL
mode so readers do not wait for a writer. The console's write rate (alerts in
batches, a few clicks) is far below what that serves.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from collections.abc import Iterable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

from pyscan.domain.inventory import stronger_role
from pyscan.domain.ot_detect import Alert

Row = dict[str, Any]

SQLITE_PK = "INTEGER PRIMARY KEY AUTOINCREMENT"

MIGRATIONS: tuple[tuple[str, ...], ...] = (
    # 1: the first schema.
    (
        "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
        """CREATE TABLE runs (
            id {pk},
            kind TEXT NOT NULL,
            status TEXT NOT NULL,
            site TEXT NOT NULL,
            sensor TEXT NOT NULL,
            principal TEXT NOT NULL,
            started_at REAL NOT NULL,
            ended_at REAL,
            params TEXT NOT NULL,
            summary TEXT NOT NULL,
            error TEXT
        )""",
        "CREATE INDEX runs_kind ON runs (kind, id)",
        """CREATE TABLE alerts (
            id {pk},
            run_id INTEGER REFERENCES runs (id),
            site TEXT NOT NULL,
            sensor TEXT NOT NULL,
            ts REAL NOT NULL,
            received_at REAL NOT NULL,
            severity TEXT NOT NULL,
            src TEXT NOT NULL,
            dst TEXT NOT NULL,
            protocol TEXT NOT NULL,
            summary TEXT NOT NULL,
            technique TEXT NOT NULL,
            action TEXT NOT NULL,
            state TEXT NOT NULL,
            state_at REAL,
            state_by TEXT
        )""",
        "CREATE INDEX alerts_state ON alerts (state, severity)",
        "CREATE INDEX alerts_run ON alerts (run_id)",
        """CREATE TABLE alert_notes (
            id {pk},
            alert_id INTEGER NOT NULL REFERENCES alerts (id),
            at REAL NOT NULL,
            author TEXT NOT NULL,
            text TEXT NOT NULL
        )""",
        "CREATE INDEX alert_notes_alert ON alert_notes (alert_id)",
        """CREATE TABLE timeline (
            id {pk},
            run_id INTEGER REFERENCES runs (id),
            site TEXT NOT NULL,
            at REAL NOT NULL,
            kind TEXT NOT NULL,
            detail TEXT NOT NULL,
            author TEXT NOT NULL
        )""",
        "CREATE INDEX timeline_run ON timeline (run_id)",
        """CREATE TABLE scan_results (
            id {pk},
            run_id INTEGER NOT NULL REFERENCES runs (id),
            host TEXT NOT NULL,
            ip TEXT,
            port INTEGER NOT NULL,
            state TEXT NOT NULL,
            service TEXT,
            product TEXT,
            version TEXT,
            banner TEXT,
            latency_ms REAL
        )""",
        "CREATE INDEX scan_results_run ON scan_results (run_id)",
        """CREATE TABLE assets (
            id {pk},
            site TEXT NOT NULL,
            address TEXT NOT NULL,
            first_seen REAL NOT NULL,
            last_seen REAL NOT NULL,
            seen_by TEXT NOT NULL,
            open_ports TEXT NOT NULL,
            services TEXT NOT NULL,
            protocols TEXT NOT NULL,
            UNIQUE (site, address)
        )""",
        """CREATE TABLE captures (
            id {pk},
            site TEXT NOT NULL,
            name TEXT NOT NULL,
            path TEXT NOT NULL,
            origin TEXT NOT NULL,
            size INTEGER NOT NULL,
            packets INTEGER,
            created_at REAL NOT NULL,
            run_id INTEGER REFERENCES runs (id)
        )""",
        """CREATE TABLE reports (
            id {pk},
            run_id INTEGER REFERENCES runs (id),
            site TEXT NOT NULL,
            created_at REAL NOT NULL,
            author TEXT NOT NULL,
            title TEXT NOT NULL,
            body TEXT NOT NULL
        )""",
        """CREATE TABLE audit (
            id {pk},
            at REAL NOT NULL,
            site TEXT NOT NULL,
            principal TEXT NOT NULL,
            remote TEXT NOT NULL,
            action TEXT NOT NULL,
            target TEXT NOT NULL,
            detail TEXT NOT NULL
        )""",
        "CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
    ),
    (  # 2: the passive inventory, its changes, and learned baselines
        "ALTER TABLE alerts ADD COLUMN category TEXT NOT NULL DEFAULT 'rule'",
        "ALTER TABLE alerts ADD COLUMN alert_key TEXT NOT NULL DEFAULT '[]'",
        "ALTER TABLE assets ADD COLUMN mac TEXT",
        "ALTER TABLE assets ADD COLUMN vendor TEXT",
        "ALTER TABLE assets ADD COLUMN role TEXT",
        "ALTER TABLE assets ADD COLUMN role_evidence TEXT",
        "ALTER TABLE assets ADD COLUMN peers TEXT NOT NULL DEFAULT '[]'",
        "ALTER TABLE assets ADD COLUMN identity TEXT",
        "ALTER TABLE assets ADD COLUMN sources TEXT NOT NULL DEFAULT '{}'",
        """CREATE TABLE asset_changes (
            id {pk},
            site TEXT NOT NULL,
            run_id INTEGER REFERENCES runs (id),
            address TEXT NOT NULL,
            ts REAL NOT NULL,
            kind TEXT NOT NULL,
            summary TEXT NOT NULL,
            protocol TEXT,
            old_value TEXT,
            new_value TEXT
        )""",
        "CREATE INDEX asset_changes_address ON asset_changes (site, address)",
        """CREATE TABLE baselines (
            id {pk},
            site TEXT NOT NULL,
            version INTEGER NOT NULL,
            created_at REAL NOT NULL,
            author TEXT NOT NULL,
            origin TEXT NOT NULL,
            note TEXT NOT NULL,
            edges INTEGER NOT NULL,
            matrix TEXT NOT NULL,
            UNIQUE (site, version)
        )""",
    ),
)

SCHEMA_VERSION = len(MIGRATIONS)


class StoreError(Exception):
    """The database cannot be used, explained in one sentence."""


class AlertState(StrEnum):
    NEW = "new"
    ACKNOWLEDGED = "acknowledged"
    CLOSED = "closed"


_STATES = tuple(state.value for state in AlertState)

# Which state an alarm may move to from each state. Closing is final: a
# closed alarm that happens again is a new alert.
TRANSITIONS: dict[AlertState, frozenset[AlertState]] = {
    AlertState.NEW: frozenset({AlertState.ACKNOWLEDGED, AlertState.CLOSED}),
    AlertState.ACKNOWLEDGED: frozenset({AlertState.CLOSED}),
    AlertState.CLOSED: frozenset(),
}


class RunStatus(StrEnum):
    RUNNING = "running"
    DONE = "done"
    CANCELLED = "cancelled"
    FAILED = "failed"


@dataclass(frozen=True, slots=True)
class Actor:
    """Who did something, and from where: what the audit table records."""

    principal: str
    remote: str = "local"


SYSTEM = Actor("pyscan", "local")

ACTIVE_SOURCES = frozenset({"scan", "sweep"})
MAX_PEERS = 64


@dataclass(frozen=True, slots=True)
class PassiveAsset:
    """What the passive inventory hands the store about one address."""

    address: str
    first_seen: float
    last_seen: float
    protocols: frozenset[str]
    peers: frozenset[str]
    role: str
    role_evidence: str
    mac: str | None = None
    vendor: str | None = None
    identity: dict[str, Any] | None = None


def _dumps(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), sort_keys=True)


def _loads(text: str | None) -> Any:
    return json.loads(text) if text else None


class Store:
    def __init__(self, path: Path | str, *, site: str = "local", sensor: str = "local") -> None:
        self.site = site
        self.sensor = sensor
        self._lock = threading.RLock()
        try:
            if str(path) != ":memory:":
                Path(path).parent.mkdir(parents=True, exist_ok=True)
            self._db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        except (OSError, sqlite3.Error) as exc:
            raise StoreError(f"Cannot open the database at {path}: {exc}.") from exc
        self._db.row_factory = sqlite3.Row
        try:
            self._db.execute("PRAGMA foreign_keys = ON")
            self._db.execute("PRAGMA journal_mode = WAL")
            self._db.execute("PRAGMA synchronous = NORMAL")
            self._migrate()
        except sqlite3.Error as exc:
            self._db.close()
            raise StoreError(f"Cannot use the database at {path}: {exc}.") from exc

    # -- plumbing -----------------------------------------------------------
    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            self._db.execute("BEGIN")
            try:
                yield self._db
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
            self._db.execute("COMMIT")

    def _all(self, sql: str, params: Sequence[Any] = ()) -> list[Row]:
        with self._lock:
            return [dict(row) for row in self._db.execute(sql, params).fetchall()]

    def _one(self, sql: str, params: Sequence[Any] = ()) -> Row | None:
        with self._lock:
            row = self._db.execute(sql, params).fetchone()
        return dict(row) if row is not None else None

    def _schema_version(self) -> int:
        exists = self._db.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'meta'"
        ).fetchone()
        if exists is None:
            return 0
        row = self._db.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()
        return int(row[0]) if row is not None else 0

    def _migrate(self) -> None:
        with self._lock:
            current = self._schema_version()
            if current > SCHEMA_VERSION:
                raise StoreError(
                    f"The database was written by a newer pyscan (schema {current}, this one reads up to "
                    f"{SCHEMA_VERSION}). Update pyscan, or point it at another data folder."
                )
            for version in range(current + 1, SCHEMA_VERSION + 1):
                with self._tx() as db:
                    for statement in MIGRATIONS[version - 1]:
                        db.execute(statement.replace("{pk}", SQLITE_PK))
                    db.execute(
                        "INSERT INTO meta (key, value) VALUES ('schema_version', ?) "
                        "ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                        (str(version),),
                    )

    @property
    def schema_version(self) -> int:
        with self._lock:
            return self._schema_version()

    def close(self) -> None:
        with self._lock:
            self._db.close()

    # -- settings -----------------------------------------------------------
    def get_setting(self, key: str, default: Any = None) -> Any:
        row = self._one("SELECT value FROM settings WHERE key = ?", (key,))
        return default if row is None else _loads(row["value"])

    def set_setting(self, key: str, value: Any) -> None:
        with self._tx() as db:
            db.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?) "
                "ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                (key, _dumps(value)),
            )

    # -- audit --------------------------------------------------------------
    def audit(self, actor: Actor, action: str, target: str = "", /, **detail: Any) -> int:
        with self._tx() as db:
            row = db.execute(
                "INSERT INTO audit (at, site, principal, remote, action, target, detail) "
                "VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING id",
                (time.time(), self.site, actor.principal, actor.remote, action, target, _dumps(detail)),
            ).fetchone()
        return int(row[0])

    def audit_log(self, limit: int = 200, before: int | None = None) -> list[Row]:
        rows = self._all(
            "SELECT * FROM audit WHERE (? IS NULL OR id < ?) ORDER BY id DESC LIMIT ?",
            (before, before, limit),
        )
        for row in rows:
            row["detail"] = _loads(row["detail"])
        return rows

    # -- runs ---------------------------------------------------------------
    def start_run(self, kind: str, actor: Actor, params: dict[str, Any]) -> int:
        with self._tx() as db:
            row = db.execute(
                "INSERT INTO runs (kind, status, site, sensor, principal, started_at, params, summary) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
                (kind, RunStatus.RUNNING.value, self.site, self.sensor, actor.principal, time.time(),
                 _dumps(params), _dumps({})),
            ).fetchone()
        return int(row[0])

    def update_run(self, run_id: int, summary: dict[str, Any]) -> None:
        with self._tx() as db:
            db.execute("UPDATE runs SET summary = ? WHERE id = ?", (_dumps(summary), run_id))

    def finish_run(self, run_id: int, status: RunStatus, error: str | None = None) -> None:
        with self._tx() as db:
            db.execute(
                "UPDATE runs SET status = ?, ended_at = ?, error = ? WHERE id = ?",
                (status.value, time.time(), error, run_id),
            )

    def abandon_running(self) -> int:
        """Mark runs left 'running' by a previous launch as cancelled; return how many."""
        with self._tx() as db:
            cursor = db.execute(
                "UPDATE runs SET status = ?, ended_at = ?, error = ? WHERE status = ?",
                (RunStatus.CANCELLED.value, time.time(), "pyscan stopped while this was running",
                 RunStatus.RUNNING.value),
            )
        return cursor.rowcount

    def run(self, run_id: int) -> Row | None:
        row = self._one("SELECT * FROM runs WHERE id = ?", (run_id,))
        return _run(row) if row is not None else None

    def runs(self, kind: str | None = None, limit: int = 50) -> list[Row]:
        rows = self._all(
            "SELECT * FROM runs WHERE (? IS NULL OR kind = ?) ORDER BY id DESC LIMIT ?",
            (kind, kind, limit),
        )
        return [_run(row) for row in rows]

    # -- alerts -------------------------------------------------------------
    def add_alerts(self, run_id: int | None, alerts: Iterable[Alert]) -> list[Row]:
        now = time.time()
        added: list[Row] = []
        with self._tx() as db:
            for alert in alerts:
                row = db.execute(
                    "INSERT INTO alerts (run_id, site, sensor, ts, received_at, severity, src, dst, protocol, "
                    "summary, technique, action, state, category, alert_key) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING *",
                    (run_id, self.site, self.sensor, alert.ts, now, alert.severity.value, alert.src, alert.dst,
                     alert.protocol, alert.summary, alert.technique, alert.action, AlertState.NEW.value,
                     alert.category, _dumps(list(alert.key))),
                ).fetchone()
                added.append(_alert(dict(row)))
        return added

    def alert(self, alert_id: int) -> Row | None:
        row = self._one("SELECT * FROM alerts WHERE id = ?", (alert_id,))
        if row is None:
            return None
        row = _alert(row)
        row["notes"] = self._all(
            "SELECT * FROM alert_notes WHERE alert_id = ? ORDER BY id", (alert_id,)
        )
        return row

    def alerts(
        self,
        *,
        states: Sequence[str] = (),
        severity: str | None = None,
        run_id: int | None = None,
        before: int | None = None,
        category: str | None = None,
        limit: int = 200,
    ) -> list[Row]:
        """Newest first. `before` pages back by id, so a page never shifts as alerts arrive."""
        wanted = [s for s in states if s in _STATES] or list(_STATES)
        # Three slots, one per state; a shorter list repeats its last state.
        slots = (wanted + [wanted[-1]] * 3)[:3]
        rows = self._all(
            "SELECT a.*, (SELECT COUNT(*) FROM alert_notes n WHERE n.alert_id = a.id) AS note_count "
            "FROM alerts a WHERE a.state IN (?, ?, ?) "
            "AND (? IS NULL OR a.severity = ?) AND (? IS NULL OR a.run_id = ?) AND (? IS NULL OR a.id < ?) "
            "AND (? IS NULL OR a.category = ?) "
            "ORDER BY a.id DESC LIMIT ?",
            (*slots, severity, severity, run_id, run_id, before, before, category, category, limit),
        )
        return [_alert(row) for row in rows]

    def alert_counts(self) -> dict[str, dict[str, int]]:
        """Alerts by state, then by severity: what the annunciator shows."""
        counts: dict[str, dict[str, int]] = {state.value: {} for state in AlertState}
        for row in self._all("SELECT state, severity, COUNT(*) AS n FROM alerts GROUP BY state, severity"):
            counts.setdefault(row["state"], {})[row["severity"]] = int(row["n"])
        return counts

    def newest_alert(self, state: str) -> Row | None:
        row = self._one("SELECT * FROM alerts WHERE state = ? ORDER BY id DESC LIMIT 1", (state,))
        return _alert(row) if row is not None else None

    def set_alert_state(self, alert_ids: Sequence[int], state: AlertState, actor: Actor) -> list[int]:
        """Move the alerts that may make this move; return the ids that moved."""
        allowed = [s.value for s, nexts in TRANSITIONS.items() if state in nexts]
        moved: list[int] = []
        with self._tx() as db:
            for alert_id in alert_ids:
                row = db.execute("SELECT state FROM alerts WHERE id = ?", (alert_id,)).fetchone()
                if row is None or row[0] not in allowed:
                    continue
                db.execute(
                    "UPDATE alerts SET state = ?, state_at = ?, state_by = ? WHERE id = ?",
                    (state.value, time.time(), actor.principal, alert_id),
                )
                moved.append(alert_id)
        return moved

    def alert_runs(self, alert_ids: Sequence[int]) -> dict[int | None, list[int]]:
        """The alerts grouped by the run that raised them; None for alerts raised outside one."""
        out: dict[int | None, list[int]] = {}
        with self._lock:
            for alert_id in alert_ids:
                row = self._db.execute("SELECT run_id FROM alerts WHERE id = ?", (alert_id,)).fetchone()
                if row is not None:
                    out.setdefault(row[0], []).append(alert_id)
        return out

    def open_alert_ids(self, severity: str | None = None, limit: int = 10_000) -> list[int]:
        rows = self._all(
            "SELECT id FROM alerts WHERE state = ? AND (? IS NULL OR severity = ?) ORDER BY id LIMIT ?",
            (AlertState.NEW.value, severity, severity, limit),
        )
        return [int(row["id"]) for row in rows]

    def open_deviations_like(self, alert_id: int, limit: int = 10_000) -> list[int]:
        """The deviations not yet closed that name the same pair and operation as this one, itself included."""
        rows = self._all(
            "SELECT id FROM alerts WHERE category = 'deviation' AND state != ? AND alert_key = "
            "(SELECT alert_key FROM alerts WHERE id = ?) ORDER BY id LIMIT ?",
            (AlertState.CLOSED.value, alert_id, limit),
        )
        return [int(row["id"]) for row in rows]

    def add_alert_note(self, alert_id: int, actor: Actor, text: str) -> Row | None:
        with self._tx() as db:
            if db.execute("SELECT id FROM alerts WHERE id = ?", (alert_id,)).fetchone() is None:
                return None
            row = db.execute(
                "INSERT INTO alert_notes (alert_id, at, author, text) VALUES (?, ?, ?, ?) RETURNING *",
                (alert_id, time.time(), actor.principal, text),
            ).fetchone()
        return dict(row)

    def hostile_sources(self, run_id: int | None = None, limit: int = 50) -> list[Row]:
        """Sources of the alarms that were not INFO, busiest first."""
        return self._all(
            "SELECT src, COUNT(*) AS alerts, MIN(ts) AS first_ts, MAX(ts) AS last_ts, "
            "SUM(CASE WHEN severity = 'CRITICAL' THEN 1 ELSE 0 END) AS critical "
            "FROM alerts WHERE severity <> 'INFO' AND (? IS NULL OR run_id = ?) "
            "GROUP BY src ORDER BY critical DESC, alerts DESC LIMIT ?",
            (run_id, run_id, limit),
        )

    # -- timeline -----------------------------------------------------------
    def add_timeline(self, kind: str, detail: str, actor: Actor, run_id: int | None = None) -> Row:
        with self._tx() as db:
            row = db.execute(
                "INSERT INTO timeline (run_id, site, at, kind, detail, author) VALUES (?, ?, ?, ?, ?, ?) "
                "RETURNING *",
                (run_id, self.site, time.time(), kind, detail, actor.principal),
            ).fetchone()
        return dict(row)

    def timeline(self, run_id: int | None = None, limit: int = 500) -> list[Row]:
        return self._all(
            "SELECT * FROM timeline WHERE (? IS NULL OR run_id = ? OR run_id IS NULL) ORDER BY id DESC LIMIT ?",
            (run_id, run_id, limit),
        )

    def run_alerts(self, run_id: int, limit: int) -> list[Row]:
        """A run's alerts in the order they were raised, for its report."""
        return [_alert(row) for row in self._all("SELECT * FROM alerts WHERE run_id = ? ORDER BY id LIMIT ?",
                                                 (run_id, limit))]

    def run_timeline(self, run_id: int) -> list[Row]:
        return self._all("SELECT * FROM timeline WHERE run_id = ? ORDER BY id", (run_id,))

    def count_run_alerts(self, run_id: int) -> int:
        row = self._one("SELECT COUNT(*) AS n FROM alerts WHERE run_id = ?", (run_id,))
        return int(row["n"]) if row else 0

    # -- scans and assets ---------------------------------------------------
    def add_scan_results(self, run_id: int, rows: Iterable[Row]) -> None:
        with self._tx() as db:
            db.executemany(
                "INSERT INTO scan_results (run_id, host, ip, port, state, service, product, version, banner, "
                "latency_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    (run_id, r["host"], r.get("ip"), r["port"], r["state"], r.get("service"), r.get("product"),
                     r.get("version"), r.get("banner"), r.get("latency_ms"))
                    for r in rows
                ],
            )

    def scan_results(self, run_id: int, limit: int = 5000) -> list[Row]:
        return self._all(
            "SELECT * FROM scan_results WHERE run_id = ? ORDER BY host, port LIMIT ?", (run_id, limit)
        )

    def see_asset(
        self,
        address: str,
        seen_by: str,
        *,
        open_ports: Iterable[int] = (),
        services: dict[str, str] | None = None,
        protocols: Iterable[str] = (),
        when: float | None = None,
    ) -> None:
        """Record that an address was seen, merging what is known about it.

        A scan or a sweep is an active source; anything else is passive. Each
        field remembers which kinds of source filled it.
        """
        now = when if when is not None else time.time()
        open_ports, protocols = list(open_ports), list(protocols)
        source = "active" if seen_by in ACTIVE_SOURCES else "passive"
        filled = [name for name, value in (("open_ports", open_ports), ("services", services),
                                           ("protocols", protocols)) if value]
        with self._tx() as db:
            row = db.execute(
                "SELECT * FROM assets WHERE site = ? AND address = ?", (self.site, address)
            ).fetchone()
            if row is None:
                db.execute(
                    "INSERT INTO assets (site, address, first_seen, last_seen, seen_by, open_ports, services, "
                    "protocols, sources) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (self.site, address, now, now, _dumps(sorted({seen_by})), _dumps(sorted(set(open_ports))),
                     _dumps(services or {}), _dumps(sorted(set(protocols))),
                     _dumps(_merge_sources({}, filled, source))),
                )
                return
            merged_services = {**_loads(row["services"]), **(services or {})}
            db.execute(
                "UPDATE assets SET first_seen = ?, last_seen = ?, seen_by = ?, open_ports = ?, services = ?, "
                "protocols = ?, sources = ? WHERE id = ?",
                (
                    min(row["first_seen"], now),
                    max(row["last_seen"], now),
                    _dumps(sorted({*_loads(row["seen_by"]), seen_by})),
                    _dumps(sorted({*_loads(row["open_ports"]), *open_ports})),
                    _dumps(merged_services),
                    _dumps(sorted({*_loads(row["protocols"]), *protocols})),
                    _dumps(_merge_sources(_loads(row["sources"]) or {}, filled, source)),
                    row["id"],
                ),
            )

    def see_passive(self, asset: PassiveAsset) -> None:
        """Merge what the passive inventory learned about one address."""
        fields = ["protocols", "peers", "role"]
        if asset.mac:
            fields += ["mac", "vendor"] if asset.vendor else ["mac"]
        if asset.identity:
            fields.append("identity")
        with self._tx() as db:
            row = db.execute(
                "SELECT * FROM assets WHERE site = ? AND address = ?", (self.site, asset.address)
            ).fetchone()
            if row is None:
                db.execute(
                    "INSERT INTO assets (site, address, first_seen, last_seen, seen_by, open_ports, services, "
                    "protocols, mac, vendor, role, role_evidence, peers, identity, sources) "
                    "VALUES (?, ?, ?, ?, ?, '[]', '{}', ?, ?, ?, ?, ?, ?, ?, ?)",
                    (self.site, asset.address, asset.first_seen, asset.last_seen, _dumps(["monitor"]),
                     _dumps(sorted(asset.protocols)), asset.mac, asset.vendor, asset.role, asset.role_evidence,
                     _dumps(sorted(asset.peers)[:MAX_PEERS]), _dumps(asset.identity) if asset.identity else None,
                     _dumps(_merge_sources({}, fields, "passive"))),
                )
                return
            peers = sorted({*_loads(row["peers"]), *asset.peers})[:MAX_PEERS]
            role, evidence = stronger_role((row["role"], row["role_evidence"]), (asset.role, asset.role_evidence))
            db.execute(
                "UPDATE assets SET first_seen = ?, last_seen = ?, seen_by = ?, protocols = ?, mac = ?, vendor = ?, "
                "role = ?, role_evidence = ?, peers = ?, identity = ?, sources = ? WHERE id = ?",
                (
                    min(row["first_seen"], asset.first_seen),
                    max(row["last_seen"], asset.last_seen),
                    _dumps(sorted({*_loads(row["seen_by"]), "monitor"})),
                    _dumps(sorted({*_loads(row["protocols"]), *asset.protocols})),
                    asset.mac or row["mac"],
                    asset.vendor if asset.mac else row["vendor"],
                    role,
                    evidence,
                    _dumps(peers),
                    _dumps(asset.identity) if asset.identity else row["identity"],
                    _dumps(_merge_sources(_loads(row["sources"]) or {}, fields, "passive")),
                    row["id"],
                ),
            )

    def known_assets(self, limit: int = 5000) -> dict[str, Row]:
        """Each address's protocols and identity: what the next run measures changes against."""
        rows = self._all(
            "SELECT address, protocols, identity FROM assets WHERE site = ? ORDER BY id LIMIT ?", (self.site, limit)
        )
        return {row["address"]: {"protocols": _loads(row["protocols"]) or [], "identity": _loads(row["identity"])}
                for row in rows}

    def add_asset_changes(self, run_id: int | None, changes: Iterable[Row]) -> None:
        with self._tx() as db:
            for change in changes:
                db.execute(
                    "INSERT INTO asset_changes (site, run_id, address, ts, kind, summary, protocol, old_value, "
                    "new_value) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (self.site, run_id, change["address"], change["ts"], change["kind"], change["summary"],
                     change.get("protocol"), change.get("old_value"), change.get("new_value")),
                )

    def asset_changes(self, address: str | None = None, limit: int = 200) -> list[Row]:
        return self._all(
            "SELECT * FROM asset_changes WHERE site = ? AND (? IS NULL OR address = ?) ORDER BY id DESC LIMIT ?",
            (self.site, address, address, limit),
        )

    def assets(self, limit: int = 5000) -> list[Row]:
        rows = self._all("SELECT * FROM assets WHERE site = ? ORDER BY address LIMIT ?", (self.site, limit))
        for row in rows:
            for key in ("seen_by", "open_ports", "services", "protocols", "peers", "identity", "sources"):
                row[key] = _loads(row[key])
        return rows

    # -- learned baselines --------------------------------------------------
    def add_baseline(self, actor: Actor, origin: str, note: str, matrix: dict[str, Any]) -> Row:
        """Store a new version. Versions count up per site and are never rewritten."""
        with self._tx() as db:
            current = db.execute("SELECT MAX(version) FROM baselines WHERE site = ?", (self.site,)).fetchone()[0]
            row = db.execute(
                "INSERT INTO baselines (site, version, created_at, author, origin, note, edges, matrix) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING id, site, version, created_at, author, origin, note, edges",
                (self.site, (current or 0) + 1, time.time(), actor.principal, origin, note,
                 len(matrix.get("edges") or ()), _dumps(matrix)),
            ).fetchone()
        return dict(row)

    def baselines(self, limit: int = 50) -> list[Row]:
        """The versions, newest first, without their matrices."""
        return self._all(
            "SELECT id, site, version, created_at, author, origin, note, edges FROM baselines WHERE site = ? "
            "ORDER BY version DESC LIMIT ?",
            (self.site, limit),
        )

    def baseline_version(self, version: int | None = None) -> Row | None:
        """One version with its matrix; the newest when `version` is None."""
        row = self._one(
            "SELECT * FROM baselines WHERE site = ? AND (? IS NULL OR version = ?) ORDER BY version DESC LIMIT 1",
            (self.site, version, version),
        )
        if row is not None:
            row["matrix"] = _loads(row["matrix"])
        return row

    # -- captures -----------------------------------------------------------
    def add_capture(
        self, name: str, path: Path, origin: str, size: int, run_id: int | None = None, packets: int | None = None
    ) -> Row:
        with self._tx() as db:
            row = db.execute(
                "INSERT INTO captures (site, name, path, origin, size, packets, created_at, run_id) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING *",
                (self.site, name, str(path), origin, size, packets, time.time(), run_id),
            ).fetchone()
        return dict(row)

    def capture(self, capture_id: int) -> Row | None:
        return self._one("SELECT * FROM captures WHERE id = ?", (capture_id,))

    def captures(self, limit: int = 500) -> list[Row]:
        return self._all("SELECT * FROM captures WHERE site = ? ORDER BY id DESC LIMIT ?", (self.site, limit))

    def set_capture_stats(self, capture_id: int, packets: int, size: int) -> None:
        with self._tx() as db:
            db.execute("UPDATE captures SET packets = ?, size = ? WHERE id = ?", (packets, size, capture_id))

    def delete_capture(self, capture_id: int) -> Row | None:
        with self._tx() as db:
            row = db.execute("SELECT * FROM captures WHERE id = ?", (capture_id,)).fetchone()
            if row is not None:
                db.execute("DELETE FROM captures WHERE id = ?", (capture_id,))
        return dict(row) if row is not None else None

    # -- reports ------------------------------------------------------------
    def add_report(self, run_id: int | None, actor: Actor, title: str, body: str) -> Row:
        with self._tx() as db:
            row = db.execute(
                "INSERT INTO reports (run_id, site, created_at, author, title, body) VALUES (?, ?, ?, ?, ?, ?) "
                "RETURNING *",
                (run_id, self.site, time.time(), actor.principal, title, body),
            ).fetchone()
        return dict(row)

    def report(self, report_id: int) -> Row | None:
        return self._one("SELECT * FROM reports WHERE id = ?", (report_id,))

    def reports(self, limit: int = 200) -> list[Row]:
        return self._all(
            "SELECT id, run_id, site, created_at, author, title, LENGTH(body) AS size FROM reports "
            "WHERE site = ? ORDER BY id DESC LIMIT ?",
            (self.site, limit),
        )


def _alert(row: Row) -> Row:
    row["key"] = _loads(row.pop("alert_key", None)) or []
    return row


def _merge_sources(sources: dict[str, list[str]], fields: Iterable[str], source: str) -> dict[str, list[str]]:
    merged = {name: list(kinds) for name, kinds in sources.items()}
    for name in fields:
        merged[name] = sorted({*merged.get(name, []), source})
    return merged


def _run(row: Row) -> Row:
    row["params"] = _loads(row["params"])
    row["summary"] = _loads(row["summary"])
    return row
