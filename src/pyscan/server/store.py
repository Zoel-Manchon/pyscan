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
- settings: the baseline and the SIEM destinations;
- accounts, for a served console, the sessions signed in to them (as hashes,
  so a restart signs nobody out), and service tokens for other programs;
- published advisories and the known-exploited catalog, imported from files,
  with a row per feed imported. They describe products, not this plant, so
  they carry no site.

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

from pyscan.domain.inventory import Change, Sighting, stronger_role
from pyscan.domain.ot_detect import Alert
from pyscan.domain.vulns import Advisory, KnownExploited
from pyscan.server import auditchain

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
    (  # 3: sensors at other sites, their enrollments, and alarms by site
        """CREATE TABLE sensors (
            id {pk},
            name TEXT NOT NULL,
            site TEXT NOT NULL,
            fingerprint TEXT NOT NULL UNIQUE,
            hostname TEXT NOT NULL,
            enrolled_at REAL NOT NULL,
            enrolled_by TEXT NOT NULL,
            revoked_at REAL,
            revoked_by TEXT,
            last_seen REAL,
            last_remote TEXT,
            epoch TEXT,
            last_seq INTEGER NOT NULL DEFAULT 0,
            session TEXT,
            run_id INTEGER REFERENCES runs (id),
            status TEXT NOT NULL DEFAULT '{}'
        )""",
        """CREATE TABLE enrollments (
            id {pk},
            name TEXT NOT NULL,
            site TEXT NOT NULL,
            token_hash TEXT NOT NULL,
            created_at REAL NOT NULL,
            expires_at REAL NOT NULL,
            created_by TEXT NOT NULL,
            used_at REAL,
            cancelled_at REAL,
            sensor_id INTEGER REFERENCES sensors (id)
        )""",
        "CREATE INDEX alerts_site ON alerts (site, id)",
    ),
    # 4: accounts, for a served console with more than one person at it.
    (
        """CREATE TABLE users (
            id {pk},
            name TEXT NOT NULL UNIQUE,
            display TEXT NOT NULL,
            role TEXT NOT NULL,
            source TEXT NOT NULL,
            password TEXT,
            issuer TEXT,
            subject TEXT,
            must_change INTEGER NOT NULL DEFAULT 0,
            created_at REAL NOT NULL,
            created_by TEXT NOT NULL,
            last_login REAL,
            disabled_at REAL,
            disabled_by TEXT,
            UNIQUE (issuer, subject)
        )""",
    ),
    # 5: published advisories, carried in as files, to check the inventory against.
    (
        """CREATE TABLE feeds (
            id {pk},
            kind TEXT NOT NULL,
            name TEXT NOT NULL,
            imported_at REAL NOT NULL,
            imported_by TEXT NOT NULL,
            items INTEGER NOT NULL,
            skipped INTEGER NOT NULL,
            newest TEXT NOT NULL
        )""",
        """CREATE TABLE advisories (
            cve TEXT PRIMARY KEY,
            published TEXT NOT NULL,
            modified TEXT NOT NULL,
            summary TEXT NOT NULL,
            score REAL,
            severity TEXT,
            vector TEXT,
            cvss TEXT,
            refs TEXT NOT NULL,
            feed_id INTEGER REFERENCES feeds (id)
        )""",
        """CREATE TABLE advisory_products (
            id {pk},
            cve TEXT NOT NULL REFERENCES advisories (cve) ON DELETE CASCADE,
            part TEXT NOT NULL,
            vendor TEXT NOT NULL,
            product TEXT NOT NULL,
            version TEXT NOT NULL,
            start_including TEXT,
            start_excluding TEXT,
            end_including TEXT,
            end_excluding TEXT
        )""",
        "CREATE INDEX advisory_products_vendor ON advisory_products (vendor)",
        "CREATE INDEX advisory_products_cve ON advisory_products (cve)",
        """CREATE TABLE known_exploited (
            cve TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            added TEXT NOT NULL,
            due TEXT NOT NULL,
            action TEXT NOT NULL,
            ransomware TEXT NOT NULL,
            from_catalog INTEGER NOT NULL
        )""",
    ),
    # 6: sessions that outlive a restart, and service tokens. Both kept as hashes only.
    (
        """CREATE TABLE sessions (
            id_hash TEXT PRIMARY KEY,
            key_hash TEXT NOT NULL UNIQUE,
            user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
            remote TEXT NOT NULL,
            created_at REAL NOT NULL,
            seen_at REAL NOT NULL
        )""",
        "CREATE INDEX sessions_user ON sessions (user_id)",
        """CREATE TABLE api_tokens (
            id {pk},
            name TEXT NOT NULL UNIQUE,
            role TEXT NOT NULL,
            token_hash TEXT NOT NULL UNIQUE,
            hint TEXT NOT NULL,
            created_at REAL NOT NULL,
            created_by TEXT NOT NULL,
            expires_at REAL,
            last_used REAL,
            last_remote TEXT,
            revoked_at REAL,
            revoked_by TEXT
        )""",
    ),
    # 7: renewing a sensor's certificate. The renewed one works beside the current one until the sensor
    # connects with it; then it is the only one.
    (
        "ALTER TABLE sensors ADD COLUMN cert_expires REAL",
        "ALTER TABLE sensors ADD COLUMN next_fingerprint TEXT",
        "ALTER TABLE sensors ADD COLUMN next_expires REAL",
        "ALTER TABLE sensors ADD COLUMN renewed_at REAL",
        "CREATE UNIQUE INDEX sensors_next ON sensors (next_fingerprint)",
    ),
    # 8: remediation tasks, and outgoing webhook deliveries waiting, retrying or given up on.
    (
        """CREATE TABLE tasks (
            id {pk},
            site TEXT NOT NULL,
            title TEXT NOT NULL,
            source TEXT NOT NULL,
            source_ref TEXT NOT NULL,
            address TEXT,
            owner TEXT,
            due REAL,
            state TEXT NOT NULL,
            created_at REAL NOT NULL,
            created_by TEXT NOT NULL,
            updated_at REAL NOT NULL,
            closed_at REAL,
            closed_by TEXT
        )""",
        "CREATE INDEX tasks_state ON tasks (site, state)",
        "CREATE INDEX tasks_source ON tasks (source, source_ref)",
        """CREATE TABLE task_notes (
            id {pk},
            task_id INTEGER NOT NULL REFERENCES tasks (id) ON DELETE CASCADE,
            at REAL NOT NULL,
            principal TEXT NOT NULL,
            kind TEXT NOT NULL,
            text TEXT NOT NULL
        )""",
        "CREATE INDEX task_notes_task ON task_notes (task_id)",
        """CREATE TABLE webhook_deliveries (
            id {pk},
            hook TEXT NOT NULL,
            event TEXT NOT NULL,
            body TEXT NOT NULL,
            state TEXT NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0,
            created_at REAL NOT NULL,
            next_at REAL NOT NULL,
            last_at REAL,
            error TEXT
        )""",
        "CREATE INDEX webhook_deliveries_due ON webhook_deliveries (state, next_at)",
    ),
    # 9: a hash chain over the audit log, second factors for local accounts, and each sensor's health.
    (
        "ALTER TABLE audit ADD COLUMN prev_hash TEXT",
        "ALTER TABLE audit ADD COLUMN hash TEXT",
        "ALTER TABLE users ADD COLUMN mfa_secret TEXT",
        "ALTER TABLE users ADD COLUMN mfa_pending TEXT",
        "ALTER TABLE users ADD COLUMN mfa_enabled_at REAL",
        "ALTER TABLE users ADD COLUMN mfa_last_step INTEGER",
        """CREATE TABLE mfa_recovery (
            id {pk},
            user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
            code_hash TEXT NOT NULL,
            used_at REAL
        )""",
        "CREATE INDEX mfa_recovery_user ON mfa_recovery (user_id)",
        "ALTER TABLE sensors ADD COLUMN software TEXT",
        "ALTER TABLE sensors ADD COLUMN health TEXT",
        "ALTER TABLE sensors ADD COLUMN health_since REAL",
    ),
)

AUDIT_CHAIN_SCHEMA = 9  # the migration that gave the audit log its hash chain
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


def _dumps(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), sort_keys=True)


def _loads(text: str | None) -> Any:
    return json.loads(text) if text else None


class Store:
    def __init__(self, path: Path | str, *, site: str = "local", sensor: str = "local") -> None:
        self.site = site
        self.sensor = sensor
        self._view = False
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
            if self.schema_version >= AUDIT_CHAIN_SCHEMA:
                self.seal_audit()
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
        if self._view:
            return  # the connection belongs to the store this view was made from
        with self._lock:
            self._db.close()

    def for_site(self, site: str, sensor: str | None = None) -> Store:
        """The same database seen from another site (and sensor): what a sensor's rows are written through.

        The view shares this store's connection and lock, so it costs nothing
        and is safe from any thread; closing it leaves the connection open.
        """
        sensor = sensor or self.sensor
        if site == self.site and sensor == self.sensor:
            return self
        view = object.__new__(Store)
        view.site = site
        view.sensor = sensor
        view._view = True
        view._lock = self._lock
        view._db = self._db
        return view

    def sites(self) -> list[str]:
        """Every site this database holds anything for, this store's own first."""
        rows = self._all(
            "SELECT site FROM sensors UNION SELECT site FROM baselines UNION SELECT site FROM assets "
            "UNION SELECT site FROM runs"
        )
        return [self.site, *sorted({row["site"] for row in rows} - {self.site})]

    # -- settings -----------------------------------------------------------
    def get_setting(self, key: str, default: Any = None) -> Any:
        row = self._one("SELECT value FROM settings WHERE key = ?", (key,))
        return default if row is None else _loads(row["value"])

    def setting_once(self, key: str, value: Any) -> Any:
        """The setting's value, storing `value` first if there is none yet; two writers agree on the first."""
        with self._tx() as db:
            db.execute("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT (key) DO NOTHING",
                       (key, _dumps(value)))
            row = db.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return _loads(row["value"])

    def set_setting(self, key: str, value: Any) -> None:
        with self._tx() as db:
            db.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?) "
                "ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                (key, _dumps(value)),
            )

    # -- remediation tasks --------------------------------------------------------
    def add_task(self, *, title: str, source: str, source_ref: str, address: str | None, owner: str | None,
                 due: float | None, actor: Actor, note: str | None = None) -> Row:
        now = time.time()
        with self._tx() as db:
            row = db.execute(
                "INSERT INTO tasks (site, title, source, source_ref, address, owner, due, state, created_at, "
                "created_by, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?) RETURNING *",
                (self.site, title, source, source_ref, address, owner, due, now, actor.principal, now),
            ).fetchone()
            if note:
                db.execute("INSERT INTO task_notes (task_id, at, principal, kind, text) VALUES (?, ?, ?, 'comment', ?)",
                           (row["id"], now, actor.principal, note))
        return dict(row)

    def task(self, task_id: int) -> Row | None:
        row = self._one("SELECT * FROM tasks WHERE id = ?", (task_id,))
        if row is None:
            return None
        row["notes"] = self._all("SELECT * FROM task_notes WHERE task_id = ? ORDER BY id", (task_id,))
        return row

    def tasks(self, state: str | None = None, limit: int = 1000) -> list[Row]:
        """This site's tasks, the ones still being worked first, then by due date."""
        return self._all(
            "SELECT * FROM tasks WHERE site = ? AND (? IS NULL OR state = ?) "
            "ORDER BY CASE WHEN state IN ('open', 'in_progress') THEN 0 ELSE 1 END, "
            "CASE WHEN due IS NULL THEN 1 ELSE 0 END, due, id DESC LIMIT ?",
            (self.site, state, state, limit),
        )

    def all_tasks(self) -> list[Row]:
        """Every site's tasks, for the compliance figures."""
        return self._all("SELECT * FROM tasks ORDER BY id")

    def live_task_for(self, source: str, source_ref: str) -> Row | None:
        """The task still being worked for this alarm or vulnerability, if there is one."""
        return self._one(
            "SELECT * FROM tasks WHERE site = ? AND source = ? AND source_ref = ? "
            "AND state IN ('open', 'in_progress') ORDER BY id DESC LIMIT 1",
            (self.site, source, source_ref),
        )

    def update_task(self, task_id: int, changes: dict[str, Any], notes: list[tuple[str, str]],
                    actor: Actor) -> Row | None:
        """Change a task's fields and add its notes in one transaction; None when there is no such task."""
        allowed = {"title", "owner", "due", "state", "closed_at", "closed_by"}
        if not set(changes) <= allowed:  # pragma: no cover - the task book sends only these
            raise StoreError("A task has no such field.")
        now = time.time()
        with self._tx() as db:
            current = db.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
            if current is None:
                return None
            merged = {**dict(current), **changes}
            db.execute(
                "UPDATE tasks SET title = ?, owner = ?, due = ?, state = ?, closed_at = ?, closed_by = ?, "
                "updated_at = ? WHERE id = ?",
                (merged["title"], merged["owner"], merged["due"], merged["state"], merged["closed_at"],
                 merged["closed_by"], now, task_id),
            )
            for kind, text in notes:
                db.execute("INSERT INTO task_notes (task_id, at, principal, kind, text) VALUES (?, ?, ?, ?, ?)",
                           (task_id, now, actor.principal, kind, text))
        return self.task(task_id)

    # -- webhook deliveries ---------------------------------------------------------
    def queue_delivery(self, hook: str, event: str, body: str, now: float) -> int:
        with self._tx() as db:
            row = db.execute(
                "INSERT INTO webhook_deliveries (hook, event, body, state, created_at, next_at) "
                "VALUES (?, ?, ?, 'pending', ?, ?) RETURNING id",
                (hook, event, body, now, now),
            ).fetchone()
        return int(row[0])

    def due_deliveries(self, now: float, limit: int = 50) -> list[Row]:
        return self._all(
            "SELECT * FROM webhook_deliveries WHERE state = 'pending' AND next_at <= ? ORDER BY next_at, id LIMIT ?",
            (now, limit),
        )

    def delivery(self, delivery_id: int) -> Row | None:
        return self._one("SELECT * FROM webhook_deliveries WHERE id = ?", (delivery_id,))

    def delivered(self, delivery_id: int) -> None:
        with self._tx() as db:
            db.execute("DELETE FROM webhook_deliveries WHERE id = ?", (delivery_id,))

    def delivery_failed(self, delivery_id: int, error: str, now: float, next_at: float | None) -> None:
        """One more failed attempt: try again at `next_at`, or give up (a dead letter) when it is None."""
        with self._tx() as db:
            db.execute(
                "UPDATE webhook_deliveries SET attempts = attempts + 1, last_at = ?, error = ?, "
                "state = CASE WHEN ? IS NULL THEN 'dead' ELSE 'pending' END, next_at = COALESCE(?, next_at) "
                "WHERE id = ?",
                (now, error, next_at, next_at, delivery_id),
            )

    def dead_letters(self, limit: int = 200) -> list[Row]:
        return self._all("SELECT * FROM webhook_deliveries WHERE state = 'dead' ORDER BY id DESC LIMIT ?", (limit,))

    def retry_delivery(self, delivery_id: int, now: float) -> bool:
        with self._tx() as db:
            row = db.execute(
                "UPDATE webhook_deliveries SET state = 'pending', attempts = 0, next_at = ? "
                "WHERE id = ? AND state = 'dead' RETURNING id",
                (now, delivery_id),
            ).fetchone()
        return row is not None

    def discard_delivery(self, delivery_id: int) -> bool:
        with self._tx() as db:
            row = db.execute("DELETE FROM webhook_deliveries WHERE id = ? AND state = 'dead' RETURNING id",
                             (delivery_id,)).fetchone()
        return row is not None

    def drop_deliveries(self, hook: str) -> int:
        """Forget what waits for a webhook that was removed."""
        with self._tx() as db:
            return int(db.execute("DELETE FROM webhook_deliveries WHERE hook = ?", (hook,)).rowcount)

    def delivery_counts(self) -> dict[str, dict[str, int]]:
        rows = self._all("SELECT hook, state, COUNT(*) AS n FROM webhook_deliveries GROUP BY hook, state")
        counts: dict[str, dict[str, int]] = {}
        for row in rows:
            counts.setdefault(row["hook"], {})[row["state"]] = int(row["n"])
        return counts

    # -- figures for compliance ----------------------------------------------------
    def audit_actions(self, actions: Sequence[str]) -> dict[str, Row]:
        """For each action that was ever audited: its newest entry's time, and how many there are."""
        found: dict[str, Row] = {}
        for action in actions:
            row = self._one("SELECT MAX(at) AS last, COUNT(*) AS n FROM audit WHERE action = ?", (action,))
            if row and row["n"]:
                found[action] = {"last": row["last"], "count": int(row["n"])}
        return found

    def audit_span(self) -> Row:
        row = self._one("SELECT COUNT(*) AS n, MIN(at) AS first FROM audit")
        return {"entries": int(row["n"]) if row else 0, "first": row["first"] if row else None}

    def alert_figures(self, since: float) -> Row:
        """Alarms raised since a time, how many of them were worked, and how many wait unacknowledged."""
        row = self._one(
            "SELECT COUNT(*) AS raised, SUM(CASE WHEN state != 'new' THEN 1 ELSE 0 END) AS worked FROM alerts "
            "WHERE received_at >= ?", (since,))
        waiting = self._one("SELECT COUNT(*) AS n FROM alerts WHERE state = 'new'")
        return {"raised": int(row["raised"] or 0) if row else 0, "worked": int(row["worked"] or 0) if row else 0,
                "unacknowledged": int(waiting["n"]) if waiting else 0}

    # -- audit --------------------------------------------------------------
    @contextmanager
    def _write_tx(self) -> Iterator[sqlite3.Connection]:
        """A transaction that holds the database's write lock from its first statement.

        The audit chain reads the newest hash and appends after it; another
        process (a `pyscan users` or `pyscan data` command) appending between
        the two would fork the chain, so the lock is taken before the read.
        """
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                yield self._db
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
            self._db.execute("COMMIT")

    @staticmethod
    def _append_audit(db: sqlite3.Connection, at: float, site: str, actor: Actor, action: str, target: str,
                      detail: dict[str, Any]) -> int:
        last = db.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        if last is not None:
            prev = last[0] or auditchain.GENESIS
        else:
            anchor = db.execute("SELECT value FROM settings WHERE key = ?", (auditchain.ANCHOR,)).fetchone()
            prev = _loads(anchor[0])["hash"] if anchor else auditchain.GENESIS
        text = _dumps(detail)
        row_id = int(db.execute(
            "INSERT INTO audit (at, site, principal, remote, action, target, detail, prev_hash) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
            (at, site, actor.principal, actor.remote, action, target, text, prev),
        ).fetchone()[0])
        digest = auditchain.row_hash(prev, {"id": row_id, "at": at, "site": site, "principal": actor.principal,
                                            "remote": actor.remote, "action": action, "target": target,
                                            "detail": text})
        db.execute("UPDATE audit SET hash = ? WHERE id = ?", (digest, row_id))
        return row_id

    def audit(self, actor: Actor, action: str, target: str = "", /, **detail: Any) -> int:
        with self._write_tx() as db:
            return self._append_audit(db, time.time(), self.site, actor, action, target, detail)

    def seal_audit(self) -> int:
        """Chain the rows written before the chain existed (schema 8 and older), in order; returns how many.

        This runs once, the first time a database with the chain is opened. Later,
        a row without a hash is not sealed: it was written around pyscan, and
        `auditchain.verify` names it.
        """
        with self._write_tx() as db:
            done = db.execute("SELECT value FROM settings WHERE key = ?", (auditchain.SEALED,)).fetchone()
            if done is not None:
                return 0
            rows = db.execute("SELECT * FROM audit WHERE hash IS NULL ORDER BY id").fetchall()
            db.execute("INSERT INTO settings (key, value) VALUES (?, ?)",
                       (auditchain.SEALED, _dumps({"at": time.time(), "rows": len(rows)})))
            if not rows:
                return 0
            first = int(rows[0]["id"])
            before = db.execute("SELECT hash FROM audit WHERE id < ? ORDER BY id DESC LIMIT 1", (first,)).fetchone()
            prev = before[0] if before is not None and before[0] else auditchain.GENESIS
            for row in rows:
                digest = auditchain.row_hash(prev, dict(row))
                db.execute("UPDATE audit SET prev_hash = ?, hash = ? WHERE id = ?", (prev, digest, row["id"]))
                prev = digest
        return len(rows)

    def audit_chain(self) -> Iterator[Row]:
        """Every audit row, oldest first, a page at a time: for walking the chain without holding it all."""
        after = 0
        while True:
            page = self._all("SELECT * FROM audit WHERE id > ? ORDER BY id LIMIT 1000", (after,))
            if not page:
                return
            yield from page
            after = int(page[-1]["id"])

    def audit_anchor(self) -> Row | None:
        anchor = self.get_setting(auditchain.ANCHOR)
        return anchor if isinstance(anchor, dict) else None

    def audit_head(self) -> Row | None:
        return self._one("SELECT id, at, hash FROM audit ORDER BY id DESC LIMIT 1")

    def audit_log(self, limit: int = 200, before: int | None = None) -> list[Row]:
        rows = self._all(
            "SELECT * FROM audit WHERE (? IS NULL OR id < ?) ORDER BY id DESC LIMIT ?",
            (before, before, limit),
        )
        for row in rows:
            row["detail"] = _loads(row["detail"])
        return rows

    # -- accounts -------------------------------------------------------------
    def count_users(self) -> int:
        row = self._one("SELECT COUNT(*) AS n FROM users")
        return int(row["n"]) if row else 0

    def users(self) -> list[Row]:
        return self._all("SELECT * FROM users ORDER BY name")

    def user_by_id(self, user_id: int) -> Row | None:
        return self._one("SELECT * FROM users WHERE id = ?", (user_id,))

    def user_by_name(self, name: str) -> Row | None:
        return self._one("SELECT * FROM users WHERE name = ?", (name,))

    def user_by_subject(self, issuer: str, subject: str) -> Row | None:
        return self._one("SELECT * FROM users WHERE issuer = ? AND subject = ?", (issuer, subject))

    def add_user(self, name: str, display: str, role: str, source: str, password: str | None, must_change: bool,
                 created_by: str, *, issuer: str | None = None, subject: str | None = None) -> Row:
        with self._tx() as db:
            row = db.execute(
                "INSERT INTO users (name, display, role, source, password, issuer, subject, must_change, created_at, "
                "created_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING *",
                (name, display, role, source, password, issuer, subject, int(must_change), time.time(), created_by),
            ).fetchone()
        return dict(row)

    def set_user_role(self, user_id: int, role: str) -> None:
        with self._tx() as db:
            db.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))

    # -- second factors ---------------------------------------------------------------
    def set_mfa_pending(self, user_id: int, secret: str | None) -> None:
        with self._tx() as db:
            db.execute("UPDATE users SET mfa_pending = ? WHERE id = ?", (secret, user_id))

    def enable_mfa(self, user_id: int, secret: str, step: int, recovery: list[str], now: float) -> None:
        """Turn the pending secret on, with the step its first code used and fresh recovery code hashes."""
        with self._tx() as db:
            db.execute("UPDATE users SET mfa_secret = ?, mfa_pending = NULL, mfa_enabled_at = ?, mfa_last_step = ? "
                       "WHERE id = ?", (secret, now, step, user_id))
            db.execute("DELETE FROM mfa_recovery WHERE user_id = ?", (user_id,))
            db.executemany("INSERT INTO mfa_recovery (user_id, code_hash) VALUES (?, ?)",
                           [(user_id, code) for code in recovery])

    def clear_mfa(self, user_id: int) -> None:
        with self._tx() as db:
            db.execute("UPDATE users SET mfa_secret = NULL, mfa_pending = NULL, mfa_enabled_at = NULL, "
                       "mfa_last_step = NULL WHERE id = ?", (user_id,))
            db.execute("DELETE FROM mfa_recovery WHERE user_id = ?", (user_id,))

    def use_mfa_step(self, user_id: int, step: int) -> bool:
        """Record a step's code as used; False when that step, or a later one, was used already."""
        with self._tx() as db:
            row = db.execute("UPDATE users SET mfa_last_step = ? WHERE id = ? AND (mfa_last_step IS NULL OR "
                             "mfa_last_step < ?) RETURNING id", (step, user_id, step)).fetchone()
        return row is not None

    def use_recovery(self, user_id: int, code_hash: str, now: float) -> bool:
        with self._tx() as db:
            row = db.execute("UPDATE mfa_recovery SET used_at = ? WHERE id = (SELECT id FROM mfa_recovery WHERE "
                             "user_id = ? AND code_hash = ? AND used_at IS NULL LIMIT 1) RETURNING id",
                             (now, user_id, code_hash)).fetchone()
        return row is not None

    def recovery_left(self, user_id: int) -> int:
        row = self._one("SELECT COUNT(*) AS n FROM mfa_recovery WHERE user_id = ? AND used_at IS NULL", (user_id,))
        return int(row["n"]) if row else 0

    def set_user_password(self, user_id: int, password: str, *, must_change: bool) -> None:
        with self._tx() as db:
            db.execute("UPDATE users SET password = ?, must_change = ? WHERE id = ?",
                       (password, int(must_change), user_id))

    def set_user_disabled(self, user_id: int, at: float | None, by: str | None) -> None:
        with self._tx() as db:
            db.execute("UPDATE users SET disabled_at = ?, disabled_by = ? WHERE id = ?", (at, by, user_id))

    def touch_login(self, user_id: int, at: float) -> None:
        with self._tx() as db:
            db.execute("UPDATE users SET last_login = ? WHERE id = ?", (at, user_id))

    # -- sessions, kept as hashes ---------------------------------------------------
    def save_session(self, id_hash: str, key_hash: str, user_id: int, remote: str, created_at: float,
                     seen_at: float) -> None:
        with self._tx() as db:
            db.execute(
                "INSERT INTO sessions (id_hash, key_hash, user_id, remote, created_at, seen_at) "
                "VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (id_hash) DO NOTHING",
                (id_hash, key_hash, user_id, remote, created_at, seen_at),
            )

    def session_by(self, *, id_hash: str | None = None, key_hash: str | None = None) -> Row | None:
        if id_hash is not None:
            return self._one("SELECT * FROM sessions WHERE id_hash = ?", (id_hash,))
        return self._one("SELECT * FROM sessions WHERE key_hash = ?", (key_hash,))

    def touch_session(self, id_hash: str, seen_at: float) -> None:
        with self._tx() as db:
            db.execute("UPDATE sessions SET seen_at = ? WHERE id_hash = ? AND seen_at < ?",
                       (seen_at, id_hash, seen_at))

    def delete_session(self, id_hash: str) -> int:
        with self._tx() as db:
            return db.execute("DELETE FROM sessions WHERE id_hash = ?", (id_hash,)).rowcount

    def delete_user_sessions(self, user_id: int) -> int:
        with self._tx() as db:
            return db.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,)).rowcount

    def count_sessions(self, user_id: int, seen_after: float, created_after: float) -> int:
        row = self._one(
            "SELECT COUNT(*) AS n FROM sessions WHERE user_id = ? AND seen_at > ? AND created_at > ?",
            (user_id, seen_after, created_after),
        )
        return int(row["n"]) if row else 0

    def purge_sessions(self, seen_before: float, created_before: float) -> int:
        with self._tx() as db:
            return db.execute("DELETE FROM sessions WHERE seen_at <= ? OR created_at <= ?",
                              (seen_before, created_before)).rowcount

    # -- service tokens -----------------------------------------------------------
    def add_token(self, name: str, role: str, token_hash: str, hint: str, expires_at: float | None,
                  created_by: str) -> Row:
        with self._tx() as db:
            row = db.execute(
                "INSERT INTO api_tokens (name, role, token_hash, hint, created_at, created_by, expires_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING *",
                (name, role, token_hash, hint, time.time(), created_by, expires_at),
            ).fetchone()
        return dict(row)

    def tokens(self) -> list[Row]:
        return self._all("SELECT * FROM api_tokens ORDER BY revoked_at IS NOT NULL, name")

    def token_by_id(self, token_id: int) -> Row | None:
        return self._one("SELECT * FROM api_tokens WHERE id = ?", (token_id,))

    def token_by_name(self, name: str) -> Row | None:
        return self._one("SELECT * FROM api_tokens WHERE name = ?", (name,))

    def token_by_hash(self, token_hash: str) -> Row | None:
        return self._one("SELECT * FROM api_tokens WHERE token_hash = ?", (token_hash,))

    def touch_token(self, token_id: int, at: float, remote: str) -> None:
        with self._tx() as db:
            db.execute("UPDATE api_tokens SET last_used = ?, last_remote = ? WHERE id = ?", (at, remote, token_id))

    def revoke_token(self, token_id: int, at: float, by: str) -> None:
        with self._tx() as db:
            db.execute("UPDATE api_tokens SET revoked_at = ?, revoked_by = ? WHERE id = ? AND revoked_at IS NULL",
                       (at, by, token_id))

    # -- sensors and their enrollments ----------------------------------------
    def add_enrollment(self, name: str, site: str, token_hash: str, expires_at: float, actor: Actor) -> Row:
        with self._tx() as db:
            row = db.execute(
                "INSERT INTO enrollments (name, site, token_hash, created_at, expires_at, created_by) "
                "VALUES (?, ?, ?, ?, ?, ?) RETURNING *",
                (name, site, token_hash, time.time(), expires_at, actor.principal),
            ).fetchone()
        return _enrollment(dict(row))

    def enrollment(self, enrollment_id: int) -> Row | None:
        row = self._one("SELECT * FROM enrollments WHERE id = ?", (enrollment_id,))
        return dict(row) if row is not None else None

    def pending_enrollments(self, now: float) -> list[Row]:
        """Tokens issued and still usable: not used, not cancelled, not expired."""
        rows = self._all(
            "SELECT * FROM enrollments WHERE used_at IS NULL AND cancelled_at IS NULL AND expires_at > ? "
            "ORDER BY id",
            (now,),
        )
        return [_enrollment(row) for row in rows]

    def cancel_enrollment(self, enrollment_id: int, now: float) -> Row | None:
        with self._tx() as db:
            row = db.execute(
                "UPDATE enrollments SET cancelled_at = ? WHERE id = ? AND used_at IS NULL AND cancelled_at IS NULL "
                "RETURNING *",
                (now, enrollment_id),
            ).fetchone()
        return _enrollment(dict(row)) if row is not None else None

    def enroll_sensor(self, enrollment_id: int, token_hash: str, fingerprint: str, hostname: str,
                      now: float, expires: float | None = None) -> Row | None:
        """Use an enrollment once and record the sensor it made, in one transaction.

        None when the enrollment is gone, used, cancelled, expired or the hash
        does not match: two sensors racing with one token cannot both win.
        """
        with self._tx() as db:
            claimed = db.execute(
                "UPDATE enrollments SET used_at = ? WHERE id = ? AND token_hash = ? AND used_at IS NULL "
                "AND cancelled_at IS NULL AND expires_at > ? RETURNING *",
                (now, enrollment_id, token_hash, now),
            ).fetchone()
            if claimed is None:
                return None
            row = db.execute(
                "INSERT INTO sensors (name, site, fingerprint, hostname, enrolled_at, enrolled_by, cert_expires) "
                "VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING *",
                (claimed["name"], claimed["site"], fingerprint, hostname, now, claimed["created_by"], expires),
            ).fetchone()
            db.execute("UPDATE enrollments SET sensor_id = ? WHERE id = ?", (row["id"], enrollment_id))
        return _sensor(dict(row))

    def sensors(self) -> list[Row]:
        return [_sensor(row) for row in self._all("SELECT * FROM sensors ORDER BY site, name, id")]

    def sensor_by_id(self, sensor_id: int) -> Row | None:
        row = self._one("SELECT * FROM sensors WHERE id = ?", (sensor_id,))
        return _sensor(row) if row is not None else None

    def sensor_by_fingerprint(self, fingerprint: str) -> Row | None:
        """The sensor a certificate belongs to: its current one, or a renewed one it has not used yet."""
        row = self._one("SELECT * FROM sensors WHERE fingerprint = ? OR next_fingerprint = ?",
                        (fingerprint, fingerprint))
        return _sensor(row) if row is not None else None

    def sensor_renewed(self, sensor_id: int, fingerprint: str, expires: float, now: float) -> bool:
        """Record a renewed certificate beside the current one; False when the sensor is revoked or gone."""
        with self._tx() as db:
            row = db.execute(
                "UPDATE sensors SET next_fingerprint = ?, next_expires = ?, renewed_at = ? "
                "WHERE id = ? AND revoked_at IS NULL RETURNING id",
                (fingerprint, expires, now, sensor_id),
            ).fetchone()
        return row is not None

    def sensor_switched(self, sensor_id: int, fingerprint: str) -> bool:
        """The sensor connected with its renewed certificate: it is now the only one that works."""
        with self._tx() as db:
            row = db.execute(
                "UPDATE sensors SET fingerprint = next_fingerprint, cert_expires = next_expires, "
                "next_fingerprint = NULL, next_expires = NULL WHERE id = ? AND next_fingerprint = ? RETURNING id",
                (sensor_id, fingerprint),
            ).fetchone()
        return row is not None

    def sensor_cert_expires(self, sensor_id: int, expires: float) -> None:
        """When the certificate a sensor presents ends: learnt at a link, for sensors enrolled before it was kept."""
        with self._tx() as db:
            db.execute("UPDATE sensors SET cert_expires = ? WHERE id = ?", (expires, sensor_id))

    def sensor_name_taken(self, site: str, name: str, now: float) -> bool:
        """Whether a sensor still enrolled, or a token still usable, already has this name at this site."""
        row = self._one(
            "SELECT (SELECT COUNT(*) FROM sensors WHERE site = ? AND name = ? AND revoked_at IS NULL) + "
            "(SELECT COUNT(*) FROM enrollments WHERE site = ? AND name = ? AND used_at IS NULL "
            "AND cancelled_at IS NULL AND expires_at > ?) AS n",
            (site, name, site, name, now),
        )
        return bool(row and row["n"])

    def sensor_connected(self, sensor_id: int, *, epoch: str, session: str, run_id: int, remote: str,
                         now: float) -> int:
        """Record a sensor's new link; return the highest item number held from its spool.

        A different epoch is a different spool, whose numbers start again.
        """
        with self._tx() as db:
            row = db.execute("SELECT epoch, last_seq FROM sensors WHERE id = ?", (sensor_id,)).fetchone()
            last = int(row["last_seq"]) if row is not None and row["epoch"] == epoch else 0
            db.execute(
                "UPDATE sensors SET epoch = ?, last_seq = ?, session = ?, run_id = ?, last_seen = ?, "
                "last_remote = ? WHERE id = ?",
                (epoch, last, session, run_id, now, remote, sensor_id),
            )
        return last

    def sensor_seen(self, sensor_id: int, status: dict[str, Any], now: float) -> None:
        with self._tx() as db:
            db.execute("UPDATE sensors SET status = ?, last_seen = ? WHERE id = ?",
                       (_dumps(status), now, sensor_id))

    def sensor_software(self, sensor_id: int, software: str) -> None:
        with self._tx() as db:
            db.execute("UPDATE sensors SET software = ? WHERE id = ?", (software, sensor_id))

    def sensor_health(self, sensor_id: int, health: str, since: float) -> None:
        with self._tx() as db:
            db.execute("UPDATE sensors SET health = ?, health_since = ? WHERE id = ?", (health, since, sensor_id))

    def sensor_stored(self, sensor_id: int, seq: int, now: float) -> None:
        """The items up to `seq` from the sensor's current spool are stored."""
        with self._tx() as db:
            db.execute("UPDATE sensors SET last_seq = MAX(last_seq, ?), last_seen = ? WHERE id = ?",
                       (seq, now, sensor_id))

    def revoke_sensor(self, sensor_id: int, actor: Actor, now: float) -> Row | None:
        with self._tx() as db:
            row = db.execute(
                "UPDATE sensors SET revoked_at = ?, revoked_by = ? WHERE id = ? AND revoked_at IS NULL RETURNING *",
                (now, actor.principal, sensor_id),
            ).fetchone()
        return _sensor(dict(row)) if row is not None else None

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

    def resume_run(self, run_id: int) -> None:
        """A run that stopped when its sensor lost the link goes on when the same sensor run reconnects."""
        with self._tx() as db:
            db.execute("UPDATE runs SET status = ?, ended_at = NULL, error = NULL WHERE id = ?",
                       (RunStatus.RUNNING.value, run_id))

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
        site: str | None = None,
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
            "AND (? IS NULL OR a.category = ?) AND (? IS NULL OR a.site = ?) "
            "ORDER BY a.id DESC LIMIT ?",
            (*slots, severity, severity, run_id, run_id, before, before, category, category, site, site, limit),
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

    def open_alert_ids(self, severity: str | None = None, limit: int = 10_000, site: str | None = None) -> list[int]:
        rows = self._all(
            "SELECT id FROM alerts WHERE state = ? AND (? IS NULL OR severity = ?) AND (? IS NULL OR site = ?) "
            "ORDER BY id LIMIT ?",
            (AlertState.NEW.value, severity, severity, site, site, limit),
        )
        return [int(row["id"]) for row in rows]

    def open_deviations_like(self, alert_id: int, limit: int = 10_000) -> list[int]:
        """The deviations not yet closed that name the same pair and operation at the same site, itself included."""
        rows = self._all(
            "SELECT a.id FROM alerts a JOIN alerts o ON o.id = ? WHERE a.category = 'deviation' AND a.state != ? "
            "AND a.alert_key = o.alert_key AND a.site = o.site ORDER BY a.id LIMIT ?",
            (alert_id, AlertState.CLOSED.value, limit),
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

    def see_passive(self, asset: Sighting) -> None:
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

    # -- retention --------------------------------------------------------------
    def purge_before(self, *, work: float | None = None, audit: float | None = None) -> dict[str, int]:
        """Delete what is older than the cutoffs, in every site; what is still being worked stays.

        `work`: closed alarms and their notes, timeline entries, the inventory's
        change log and scan results, by when the console received or finished
        them (a replayed capture's own timestamps can be years old). Open and
        acknowledged alarms, runs, reports, baselines and the inventory itself
        are kept. `audit`: the audit log.
        """
        counts = {"alerts": 0, "notes": 0, "timeline": 0, "changes": 0, "scan_results": 0, "audit": 0}
        with self._tx() as db:
            if work is not None:
                counts["notes"] = db.execute(
                    "DELETE FROM alert_notes WHERE alert_id IN (SELECT id FROM alerts WHERE state = 'closed' "
                    "AND COALESCE(state_at, received_at) < ?)", (work,)).rowcount
                counts["alerts"] = db.execute(
                    "DELETE FROM alerts WHERE state = 'closed' AND COALESCE(state_at, received_at) < ?",
                    (work,)).rowcount
                counts["timeline"] = db.execute("DELETE FROM timeline WHERE at < ?", (work,)).rowcount
                counts["changes"] = db.execute(
                    "DELETE FROM asset_changes WHERE run_id IN (SELECT id FROM runs WHERE ended_at IS NOT NULL "
                    "AND ended_at < ?) OR (run_id IS NULL AND ts < ?)", (work, work)).rowcount
                counts["scan_results"] = db.execute(
                    "DELETE FROM scan_results WHERE run_id IN (SELECT id FROM runs WHERE ended_at IS NOT NULL "
                    "AND ended_at < ?)", (work,)).rowcount
        if audit is not None:
            counts["audit"] = self._purge_audit(audit)
        return counts

    def _purge_audit(self, before: float) -> int:
        """Drop the audit rows older than a time, keeping the chain whole.

        Rows go from the oldest up to the newest one older than the cutoff, so
        what stays is one unbroken run. The hash of the last row dropped is kept
        as the anchor the first remaining row chains from, and an
        `audit.purge` row records the cut, inside the chain.
        """
        with self._write_tx() as db:
            last = db.execute("SELECT id, at, hash FROM audit WHERE at < ? ORDER BY id DESC LIMIT 1",
                              (before,)).fetchone()
            if last is None:
                return 0
            count = int(db.execute("SELECT COUNT(*) FROM audit WHERE id <= ?", (last["id"],)).fetchone()[0])
            anchor = {"hash": last["hash"] or auditchain.GENESIS, "id": int(last["id"]), "at": last["at"],
                      "purged_at": time.time(), "rows": count}
            db.execute("INSERT INTO settings (key, value) VALUES (?, ?) "
                       "ON CONFLICT (key) DO UPDATE SET value = excluded.value", (auditchain.ANCHOR, _dumps(anchor)))
            db.execute("DELETE FROM audit WHERE id <= ?", (last["id"],))
            self._append_audit(db, time.time(), self.site, SYSTEM, "audit.purge", f"{count} rows",
                               {"rows": count, "anchor": anchor["hash"], "through": anchor["id"]})
        return count

    def old_captures(self, before: float) -> list[Row]:
        """Captures the console made (recorded, uploaded, the lab's) before a time, in every site, but not one
        whose recording is still running."""
        return self._all(
            "SELECT * FROM captures WHERE origin <> 'file' AND created_at < ? AND (run_id IS NULL OR run_id NOT IN "
            "(SELECT id FROM runs WHERE status = 'running')) ORDER BY id",
            (before,),
        )

    def capture_totals(self) -> dict[str, int]:
        """How many captures are on file in every site, and their bytes."""
        row = self._one("SELECT COUNT(*) AS count, COALESCE(SUM(size), 0) AS size FROM captures")
        return {"count": int(row["count"]), "size": int(row["size"])} if row else {"count": 0, "size": 0}

    def database_size(self) -> int:
        """Bytes the database's pages take; its write-ahead log is not counted."""
        with self._lock:
            pages = self._db.execute("PRAGMA page_count").fetchone()[0]
            size = self._db.execute("PRAGMA page_size").fetchone()[0]
        return int(pages) * int(size)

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

    # -- advisories -----------------------------------------------------------
    def add_feed(self, kind: str, name: str, actor: Actor, items: int, skipped: int, newest: str) -> Row:
        with self._tx() as db:
            row = db.execute(
                "INSERT INTO feeds (kind, name, imported_at, imported_by, items, skipped, newest) "
                "VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING *",
                (kind, name, time.time(), actor.principal, items, skipped, newest),
            ).fetchone()
        return dict(row)

    def feeds(self, limit: int = 20) -> list[Row]:
        return self._all("SELECT * FROM feeds ORDER BY id DESC LIMIT ?", (limit,))

    def save_advisories(self, feed_id: int, advisories: Iterable[Advisory], rejected: Iterable[str]) -> dict[str, int]:
        """Add or update each advisory; one the store holds in a newer revision is left as it is."""
        counts = {"added": 0, "updated": 0, "unchanged": 0, "withdrawn": 0}
        with self._tx() as db:
            for advisory in advisories:
                held = db.execute("SELECT modified FROM advisories WHERE cve = ?", (advisory.cve,)).fetchone()
                if held is not None and held["modified"] > advisory.modified:
                    counts["unchanged"] += 1
                    continue
                counts["updated" if held is not None else "added"] += 1
                db.execute(
                    "INSERT INTO advisories (cve, published, modified, summary, score, severity, vector, cvss, refs, "
                    "feed_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (cve) DO UPDATE SET "
                    "published = excluded.published, modified = excluded.modified, summary = excluded.summary, "
                    "score = excluded.score, severity = excluded.severity, vector = excluded.vector, "
                    "cvss = excluded.cvss, refs = excluded.refs, feed_id = excluded.feed_id",
                    (advisory.cve, advisory.published, advisory.modified, advisory.summary, advisory.score,
                     advisory.severity, advisory.vector, advisory.cvss, _dumps(list(advisory.references)), feed_id),
                )
                db.execute("DELETE FROM advisory_products WHERE cve = ?", (advisory.cve,))
                db.executemany(
                    "INSERT INTO advisory_products (cve, part, vendor, product, version, start_including, "
                    "start_excluding, end_including, end_excluding) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    [(advisory.cve, a.part, a.vendor, a.product, a.version, a.start_including, a.start_excluding,
                      a.end_including, a.end_excluding) for a in advisory.affected],
                )
                if advisory.kev is not None:  # the catalog itself, when imported, says more and wins
                    self._save_exploited(db, advisory.kev, from_catalog=False)
            for cve in rejected:
                gone = db.execute("DELETE FROM advisories WHERE cve = ? RETURNING cve", (cve,)).fetchone()
                counts["withdrawn"] += gone is not None
        return counts

    def save_known_exploited(self, entries: Iterable[KnownExploited]) -> dict[str, int]:
        counts = {"added": 0, "updated": 0}
        with self._tx() as db:
            for entry in entries:
                held = db.execute("SELECT 1 FROM known_exploited WHERE cve = ?", (entry.cve,)).fetchone()
                counts["updated" if held is not None else "added"] += 1
                self._save_exploited(db, entry, from_catalog=True)
        return counts

    @staticmethod
    def _save_exploited(db: sqlite3.Connection, entry: KnownExploited, *, from_catalog: bool) -> None:
        db.execute(
            "INSERT INTO known_exploited (cve, name, added, due, action, ransomware, from_catalog) "
            "VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (cve) DO UPDATE SET name = excluded.name, "
            "added = excluded.added, due = excluded.due, action = excluded.action, ransomware = excluded.ransomware, "
            "from_catalog = excluded.from_catalog WHERE excluded.from_catalog >= known_exploited.from_catalog",
            (entry.cve, entry.name, entry.added, entry.due, entry.action, entry.ransomware, int(from_catalog)),
        )

    def affected_by_vendor(self, vendor: str) -> list[Row]:
        """Every product entry an advisory has for this CPE vendor name."""
        return self._all("SELECT * FROM advisory_products WHERE vendor = ? ORDER BY cve, id", (vendor,))

    def advisory(self, cve: str, *, products: bool = True) -> Row | None:
        """One advisory, whether CISA lists it as exploited, and (unless told not to) the products it names."""
        row = self._one(
            "SELECT a.*, k.name AS kev_name, k.added AS kev_added, k.due AS kev_due, k.action AS kev_action, "
            "k.ransomware AS kev_ransomware FROM advisories a LEFT JOIN known_exploited k ON k.cve = a.cve "
            "WHERE a.cve = ?",
            (cve,),
        )
        if row is None:
            return None
        row["refs"] = _loads(row["refs"]) or []
        if not products:
            return row
        row["products"] = self._all(
            "SELECT part, vendor, product, version, start_including, start_excluding, end_including, end_excluding "
            "FROM advisory_products WHERE cve = ? ORDER BY id LIMIT 200",
            (cve,),
        )
        return row

    def advisory_counts(self) -> dict[str, int]:
        with self._lock:
            advisories = self._db.execute("SELECT COUNT(*) FROM advisories").fetchone()[0]
            exploited = self._db.execute("SELECT COUNT(*) FROM known_exploited").fetchone()[0]
            catalog = self._db.execute("SELECT COUNT(*) FROM known_exploited WHERE from_catalog = 1").fetchone()[0]
        return {"advisories": advisories, "known_exploited": exploited, "catalog": catalog}


def _alert(row: Row) -> Row:
    row["key"] = _loads(row.pop("alert_key", None)) or []
    return row


def _merge_sources(sources: dict[str, list[str]], fields: Iterable[str], source: str) -> dict[str, list[str]]:
    merged = {name: list(kinds) for name, kinds in sources.items()}
    for name in fields:
        merged[name] = sorted({*merged.get(name, []), source})
    return merged


def change_row(change: Change) -> Row:
    """An inventory change as `add_asset_changes` takes it."""
    return {"address": change.address, "ts": change.ts, "kind": change.kind.value, "summary": change.summary,
            "protocol": change.protocol, "old_value": change.before, "new_value": change.after}


def _sensor(row: Row) -> Row:
    out = dict(row)
    out["status"] = _loads(out.get("status")) or {}
    return out


def _enrollment(row: Row) -> Row:
    out = dict(row)
    out.pop("token_hash", None)  # a hash of a secret has no business leaving the store
    return out


def _run(row: Row) -> Row:
    row["params"] = _loads(row["params"])
    row["summary"] = _loads(row["summary"])
    return row
