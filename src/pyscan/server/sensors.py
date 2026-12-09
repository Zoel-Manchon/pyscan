"""Sensors at other sites: enrolling them, and taking in what they report.

The console listens for sensors on a port of its own, apart from the API the
browser uses. It speaks only the sensor link (`domain.sensor_link`) over TLS
with the console's own CA (`adapters.sensor.pki`), so nothing a web page can
send reaches it: a browser cannot present a client certificate it was never
issued, and the port does not speak HTTP.

Two kinds of connection arrive:

- With no client certificate, the only thing a peer may do is enroll: send a
  one-time token's secret and a certificate request, within a few seconds and
  in at most 64 KiB. The token was issued in the console by someone allowed
  to configure it, after confirming, and is audited; its secret is kept only
  as a hash, expires in an hour, and works once.
- With a certificate the CA issued, a sensor reports. The certificate's
  fingerprint must name an enrolled sensor that is not revoked; revoking one
  ends its link at once and refuses every later one.

A sensor whose certificate is near its end asks for a new one over that
authenticated link, once per link, and only within `RENEW_WINDOW_DAYS` of
the end. The console signs it for the same sensor, audits it, and accepts
both certificates until the sensor connects with the new one; from then on
only the new one works. The console's own certificate is renewed the same
way, from its CA, when the console starts and once a day after.

Each `pyscan sensor run` is one run of kind "sensor", at the sensor's site and
under its name, so its alarms, assets and counters land in the same tables a
console's own monitor runs use, and its report is written the same way. A
reconnect within the same sensor run continues that run.

Everything a sensor sends is rebuilt and bounded by `domain.sensor_link`
before it is stored, and leaves the console through `server.views`, made
inert, like anything else that came off a network.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import ipaddress
import itertools
import logging
import secrets
import sqlite3
import ssl
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from pyscan.adapters.output.sanitize import safe_text
from pyscan.adapters.sensor import pki
from pyscan.adapters.sensor.pki import Authority, PkiError
from pyscan.adapters.sensor.wire import LINK_ERRORS, close, describe, read_message, send
from pyscan.domain import sensor_link
from pyscan.domain.inventory import Change, Sighting
from pyscan.domain.learned_baseline import Matrix
from pyscan.domain.ot_detect import Alert, Severity
from pyscan.domain.sensor_link import EnrollmentToken, Events, Learned, LinkError
from pyscan.server.errors import ConfirmationRequired, EngineError, NotFound
from pyscan.server.events import EventBus
from pyscan.server.siem_hub import SiemHub
from pyscan.server.store import SYSTEM, Actor, Row, RunStatus, Store, change_row
from pyscan.server.views import alert_json

logger = logging.getLogger(__name__)

ENROLL_SECONDS = 3600  # how long an enrollment token works
HELLO_SECONDS = 10.0  # a peer says who it is within this, or is dropped
IDLE_SECONDS = 75.0  # a sensor heartbeats every 15 s; this many seconds of silence ends its link
MAX_STRANGERS = 16  # connections without a certificate at once, at most
STATUS_SECONDS = 5.0  # a sensor's heartbeat is published at most this often
SITE_LOCAL = "local"
DAY = 86_400.0
RENEW_WINDOW_DAYS = sensor_link.RENEW_DAYS + 30  # a little more than sensors wait, for clocks that drift
SERVER_RENEW_SECONDS = DAY  # how often the console looks at its own certificate's end
HEALTH_SECONDS = 30.0  # how often the fleet's health is worked out
SILENT_SECONDS = IDLE_SECONDS  # no word from a sensor for this long and it is silent
BACKLOG_ITEMS = 5000  # items waiting in a sensor's spool past which it is degraded
DROP_RATE = 0.01  # the share of frames a capture may lose before its sensor is degraded
CERT_WARN_DAYS = 30  # a sensor certificate this close to its end degrades its sensor
MAX_SUMMARY = 1000
COMMAND_WORDS = {
    "restart": "Restart the sensor's capture",
    "rotate": "Give the sensor a new certificate now",
    "filter": "Change the sensor's capture filter",
    "pause": "Pause the sensor's capture: its wire goes unwatched until it resumes",
    "resume": "Resume the sensor's capture",
}
HEALTH_ORDER = {"silent": 0, "degraded": 1, "ok": 2, "waiting": 3, "revoked": 4}


def health_of(row: Row, status: Mapping[str, Any], connected: bool, now: float) -> tuple[str, list[str]]:
    """A sensor's health and the reasons for it: ok, degraded or silent (or waiting, revoked)."""
    if row.get("revoked_at") is not None:
        return "revoked", []
    if row.get("last_seen") is None:
        return "waiting", ["has not reported yet"]
    if not connected and now - float(row["last_seen"]) >= SILENT_SECONDS:
        return "silent", [f"no word for {_span(now - float(row['last_seen']))}"]
    reasons: list[str] = []
    if status.get("paused"):
        reasons.append("capture paused by an administrator")
    elif not status.get("capturing"):
        reasons.append("not capturing")
    if status.get("error"):
        reasons.append(safe_text(str(status["error"]))[:200])
    if int(status.get("spooled") or 0) > BACKLOG_ITEMS:
        reasons.append(f"{int(status['spooled'])} items waiting to reach the console")
    if int(status.get("dropped") or 0) > 0:
        reasons.append(f"its spool let {int(status['dropped'])} items go")
    lost, frames = status.get("capture_dropped"), int(status.get("frames") or 0)
    if isinstance(lost, int) and lost > 0 and lost / max(1, frames + lost) > DROP_RATE:
        reasons.append(f"the capture lost {lost / (frames + lost):.1%} of frames")
    ends = row.get("cert_expires")
    if isinstance(ends, (int, float)) and ends - now < CERT_WARN_DAYS * DAY:
        reasons.append("its certificate ends " + ("now" if ends <= now else f"in {_span(ends - now)}"))
    return ("degraded" if reasons else "ok"), reasons


def _span(seconds: float) -> str:
    seconds = max(0, int(seconds))
    if seconds < 120:
        return f"{seconds} s"
    if seconds < 7200:
        return f"{seconds // 60} min"
    if seconds < 2 * DAY:
        return f"{seconds // 3600} h"
    return f"{int(seconds // DAY)} days"


class SensorError(EngineError):
    """The sensor listener cannot run, in one sentence."""


def token_hash(secret: str) -> str:
    return hashlib.sha256(secret.encode("ascii")).hexdigest()


def sensor_address(bind: str, extra_hosts: tuple[str, ...], given: str | None) -> str:
    """The address an enrollment token tells a sensor to connect to."""
    if given:
        return sensor_link.valid_host(given)
    try:
        address = ipaddress.ip_address(bind.strip("[]"))
    except ValueError:
        return sensor_link.valid_host(bind)
    if address.is_unspecified:
        if extra_hosts:
            return sensor_link.valid_host(extra_hosts[0])
        raise SensorError("Listening for sensors on every address needs --sensor-address with the name or address "
                          "sensors will connect to.")
    return str(address)


@dataclass
class _Session:
    sensor_id: int
    name: str
    site: str
    run_id: int
    remote: str
    software: str
    source: str
    store: Store
    writer: asyncio.StreamWriter
    outbound: asyncio.Queue[dict[str, Any]]
    last_seq: int
    started: float = field(default_factory=time.time)
    stats: dict[str, Any] = field(default_factory=dict)
    status: dict[str, Any] = field(default_factory=dict)
    rejected: int = 0
    published: float = 0.0
    ended: str = "disconnected"
    expires: float | None = None  # when the certificate this link was made with ends
    renewed: bool = False  # a renewal was asked for on this link
    rotate: bool = False  # an administrator asked for a new certificate now: the renewal window does not apply


class SensorHub:
    def __init__(
        self,
        store: Store,
        bus: EventBus,
        siem: SiemHub,
        authority: Authority,
        *,
        bind: str,
        port: int,
        address: str,
    ) -> None:
        self.store = store
        self.bus = bus
        self.siem = siem
        self.authority = authority
        self.bind = bind
        self.port = port
        self.address = address
        self._sessions: dict[int, _Session] = {}
        self._lock = threading.Lock()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._stop: asyncio.Event | None = None
        self._tasks: set[asyncio.Task[Any]] = set()
        self._strangers = 0
        self._requests: dict[int, dict[str, Any]] = {}
        self._request_ids = itertools.count(1)
        self._context: ssl.SSLContext | None = None
        self._last_command: dict[int, dict[str, Any]] = {}  # per sensor: the newest command and how it went

    # -- the listener's thread ----------------------------------------------
    def start(self) -> None:
        ready = threading.Event()
        failure: list[BaseException] = []

        def main() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            loop.set_exception_handler(_quiet)
            self._loop = loop
            self._stop = asyncio.Event()
            try:
                self._context = self.authority.server_context()
                server = loop.run_until_complete(
                    asyncio.start_server(self._serve, self.bind, self.port, ssl=self._context,
                                         ssl_handshake_timeout=HELLO_SECONDS)
                )
            except (OSError, ssl.SSLError) as exc:
                failure.append(exc)
                ready.set()
                loop.close()
                return
            self.port = int(server.sockets[0].getsockname()[1])
            ready.set()
            self._tasks.add(loop.create_task(self._renew_own()))
            self._tasks.add(loop.create_task(self._watch_health()))
            try:
                loop.run_until_complete(self._stop.wait())
                server.close()
                loop.run_until_complete(self._drain())
            finally:
                loop.close()

        self._thread = threading.Thread(target=main, name="pyscan-sensors", daemon=True)
        self._thread.start()
        ready.wait(15)
        if failure:
            exc = failure[0]
            reason = getattr(exc, "strerror", None) or str(exc)
            raise SensorError(f"Cannot listen for sensors on {self.bind}:{self.port}: {reason}.")

    async def _renew_own(self) -> None:
        """Renew the console's own certificate when it nears its end; the next handshakes present the new one."""
        if self._stop is None or self._context is None:  # pragma: no cover - started only by start()
            return
        while True:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._stop.wait(), timeout=SERVER_RENEW_SECONDS)
            if self._stop.is_set():
                return
            try:
                renewed = await asyncio.to_thread(self.authority.renew_server)
                if renewed:
                    self.authority.reload(self._context)
            except (PkiError, OSError, ssl.SSLError) as exc:
                logger.warning("the console's sensor certificate cannot be renewed: %s", exc)
                continue
            if renewed:
                await asyncio.to_thread(self._renewed_own)

    async def _watch_health(self) -> None:
        """Work out each sensor's health now and then; a change to silent or degraded raises an alarm."""
        if self._stop is None:  # pragma: no cover - started only by start()
            return
        while not self._stop.is_set():
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._stop.wait(), timeout=HEALTH_SECONDS)
            if self._stop.is_set():
                return
            try:
                await asyncio.to_thread(self.check_health)
            except (sqlite3.Error, OSError) as exc:  # the store closed under it, or the disk: next time
                logger.warning("sensor health could not be worked out: %s", exc)

    def check_health(self, now: float | None = None) -> list[Row]:
        """Each sensor's health; changes are recorded, and a turn for the worse raises an alarm. Returns changes."""
        now = time.time() if now is None else now
        with self._lock:
            sessions = dict(self._sessions)
        changed: list[Row] = []
        for row in self.store.sensors():
            session = sessions.get(int(row["id"]))
            status = session.status if session is not None else (row.get("status") or {})
            health, reasons = health_of(row, status, session is not None, now)
            before = row.get("health") or "waiting"
            if health == before:
                continue
            self.store.sensor_health(int(row["id"]), health, now)
            changed.append({"id": row["id"], "name": row["name"], "site": row["site"], "health": health,
                            "was": before, "reasons": reasons})
            if health in ("silent", "degraded") or (before in ("silent", "degraded") and health == "ok"):
                self._health_alarm(row, health, before, reasons, now)
        if changed:
            self._changed()
        return changed

    def _health_alarm(self, row: Row, health: str, before: str, reasons: list[str], now: float) -> None:
        name, site = str(row["name"]), str(row["site"])
        if health == "ok":
            severity, summary = Severity.INFO, f"Sensor {name} is healthy again (was {before})"
            action = "Nothing to do; the sensor reports normally."
        elif health == "silent":
            severity, summary = Severity.HIGH, f"Sensor {name} at site {site} is silent: {'; '.join(reasons)}"
            action = ("Check the sensor's host, its network path to the console, and `pyscan sensor run` on it: "
                      "while it is silent, nothing on its wire is watched.")
        else:
            severity, summary = Severity.MEDIUM, f"Sensor {name} at site {site} is degraded: {'; '.join(reasons)}"
            action = "Open the sensor in the Sensors display; each reason says what to look at."
        alert = Alert(ts=now, severity=severity, src=f"sensor:{name}", dst="console", protocol="sensor",
                      summary=summary[:MAX_SUMMARY], technique="T0881" if health == "silent" else "",
                      action=action, category="sensor", key=("sensor-health", str(row["id"]), health))
        view = self.store.for_site(site, name)
        for added in view.add_alerts(row.get("run_id"), [alert]):
            self.bus.publish("alert", alert_json(added))
        self.siem.submit(alert)
        self.store.audit(SYSTEM, "sensor.health", f"{site}/{name}", sensor=row["id"], health=health, was=before,
                         reasons=reasons)

    # -- remote commands ------------------------------------------------------------------
    def command(self, sensor_id: int, action: str, bpf: str | None, confirmed: bool, actor: Actor) -> Row:
        """Ask a connected sensor to restart, rotate its certificate, change its filter, pause or resume."""
        if action not in sensor_link.COMMANDS:
            raise EngineError(f"A sensor can be asked to {', '.join(sorted(sensor_link.COMMANDS))}.")
        row = self.store.sensor_by_id(sensor_id)
        if row is None or row["revoked_at"] is not None:
            raise NotFound(f"There is no enrolled sensor {sensor_id}.")
        try:
            clean = sensor_link.valid_bpf(bpf or "") if action == "filter" else None
        except LinkError as exc:
            raise EngineError(str(exc)) from exc
        with self._lock:
            session = self._sessions.get(sensor_id)
        if session is None:
            raise EngineError(f"Sensor {row['name']} is not connected: it can be asked once it reports again.")
        plan = {"what": action, "sensor": safe_text(row["name"]), "site": safe_text(row["site"]),
                "words": COMMAND_WORDS[action], "bpf": clean,
                "current_bpf": safe_text(str(session.status.get("bpf") or "")) or None}
        if not confirmed:
            raise ConfirmationRequired(f"{COMMAND_WORDS[action]}: confirm it in the console first.", plan)
        request = next(self._request_ids)
        self._requests[request] = {"sensor": sensor_id, "actor": actor, "action": action, "bpf": clean,
                                   "at": time.time()}
        if action == "rotate":
            session.rotate = True
            session.renewed = False
        self._send(session, sensor_link.command(request, action, clean))
        detail: dict[str, Any] = {"sensor": sensor_id, "action": action, "request": request}
        if action == "filter":
            detail["bpf"] = clean
        self.store.audit(actor, "sensor.command", f"{row['site']}/{row['name']}", **detail)
        what = f"change its capture filter to {clean or 'everything'}" if action == "filter" else action
        session.store.add_timeline("Sensor", f"Asked sensor {row['name']} to {what}", actor, session.run_id)
        self._last_command[sensor_id] = {"request": request, "action": action, "at": time.time(), "ok": None,
                                         "error": None, "by": actor.principal}
        self._changed()
        return {"request": request, "sensor": sensor_id, "action": action}

    def _done(self, session: _Session, answer: sensor_link.Done) -> None:
        request = self._requests.pop(answer.request, None)
        if request is None or request.get("sensor") != session.sensor_id or "action" not in request:
            session.rejected += 1
            return
        actor = Actor(f"sensor:{session.name}", session.remote)
        action = str(request["action"])
        error = safe_text(answer.error) if answer.error else None
        self.store.audit(actor, "sensor.command_done", f"{session.site}/{session.name}", request=answer.request,
                         action=action, ok=answer.ok, error=error)
        session.store.add_timeline("Sensor", f"Sensor {session.name} " + (f"did {action}" if answer.ok else
                                   f"could not {action}: {error or 'no reason given'}"), actor, session.run_id)
        last = self._last_command.get(session.sensor_id)
        if last is not None and last.get("request") == answer.request:
            last.update(ok=answer.ok, error=error, done_at=time.time())
        self._changed()

    def _renewed_own(self) -> None:
        self.store.audit(SYSTEM, "sensor.console_renew", "", fingerprint=self.authority.fingerprint,
                         expires=self.authority.expires)
        self._changed()

    async def _drain(self) -> None:
        for task in list(self._tasks):
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)

    def close(self) -> None:
        loop, stop = self._loop, self._stop
        if loop is not None and stop is not None and not loop.is_closed():
            with contextlib.suppress(RuntimeError):
                loop.call_soon_threadsafe(stop.set)
        if self._thread is not None:
            self._thread.join(timeout=10)

    # -- for the API (any thread) ------------------------------------------
    def summary(self) -> dict[str, Any]:
        with self._lock:
            connected = len(self._sessions)
        enrolled = [row for row in self.store.sensors() if row["revoked_at"] is None]
        return {"listening": f"{self.address}:{self.port}", "enrolled": len(enrolled), "connected": connected}

    def sensors(self) -> dict[str, Any]:
        with self._lock:
            sessions = dict(self._sessions)
        now = time.time()
        return {
            "listening": f"{self.address}:{self.port}",
            "fingerprint": self.authority.fingerprint,
            "console_expires": self.authority.expires,
            "ca_expires": self.authority.ca_expires,
            "sensors": [self._sensor_json(row, sessions.get(row["id"])) for row in self.store.sensors()],
            "pending": [_enrollment_json(row) for row in self.store.pending_enrollments(now)],
        }

    def _sensor_json(self, row: Row, session: _Session | None) -> Row:
        if row["revoked_at"] is not None:
            state = "revoked"
        elif session is not None:
            state = "connected"
        elif row["last_seen"] is None:
            state = "waiting"
        else:
            state = "offline"
        status = session.status if session is not None else (row.get("status") or {})
        health, reasons = health_of(row, status, session is not None, time.time())
        if session is not None:
            stats = session.stats
        else:
            run = self.store.run(int(row["run_id"])) if row["run_id"] is not None else None
            stats = run["summary"] if run else {}
        return {
            "id": row["id"],
            "name": safe_text(row["name"]),
            "site": safe_text(row["site"]),
            "hostname": safe_text(row["hostname"]),
            "state": state,
            "enrolled_at": row["enrolled_at"],
            "enrolled_by": safe_text(row["enrolled_by"]),
            "revoked_at": row["revoked_at"],
            "revoked_by": safe_text(row["revoked_by"]) if row["revoked_by"] else None,
            "last_seen": row["last_seen"],
            "remote": safe_text(session.remote if session else row["last_remote"]) if (
                session or row["last_remote"]) else None,
            "run_id": session.run_id if session else row["run_id"],
            "connected_at": session.started if session else None,
            "software": safe_text(session.software if session else (row.get("software") or "")) or None,
            "source": safe_text(session.source) if session else None,
            "capturing": bool(status.get("capturing")),
            # A short run can end before its first heartbeat: its final statistics know its frames.
            "frames": max(int(status.get("frames") or 0), int(stats.get("frames") or 0)),
            "spooled": int(status.get("spooled") or 0),
            "dropped": int(status.get("dropped") or 0),
            "learning": status.get("learning"),
            "error": safe_text(status["error"]) if status.get("error") else None,
            "alerts": int(stats.get("alerts") or 0),
            "assets": int(stats.get("assets") or 0),
            "learned_version": stats.get("learned_version"),
            "rejected": session.rejected if session else 0,
            "paused": bool(status.get("paused")),
            "bpf": safe_text(str(status["bpf"])) if status.get("bpf") else None,
            "capture_dropped": status.get("capture_dropped") if isinstance(status.get("capture_dropped"), int)
            else None,
            "health": health,
            "health_reasons": reasons,
            "health_since": row.get("health_since"),
            "last_command": dict(self._last_command[row["id"]]) if row["id"] in self._last_command else None,
            "fingerprint": row["fingerprint"],
            "cert_expires": row.get("cert_expires"),
            # Renewed, and the sensor has not connected with the new certificate yet.
            "renewal": {"at": row.get("renewed_at"), "expires": row.get("next_expires")}
            if row.get("next_fingerprint") else None,
        }

    def enroll(self, name: str, site: str, confirmed: bool, actor: Actor) -> dict[str, Any]:
        """Issue a one-time token a sensor enrolls with; shown once, kept only as a hash."""
        try:
            name = sensor_link.valid_name(name.strip(), "sensor name")
            site = sensor_link.valid_name(site.strip(), "site")
        except LinkError as exc:
            raise EngineError(str(exc)) from exc
        now = time.time()
        if self.store.sensor_name_taken(site, name, now):
            raise EngineError(f"Site {site} already has a sensor, or a token waiting, named {name}: choose another "
                              "name, or revoke the old one first.")
        plan = {"what": "enroll", "name": name, "site": site, "console": f"{self.address}:{self.port}",
                "expires_in": ENROLL_SECONDS}
        if not confirmed:
            raise ConfirmationRequired("Enrolling a sensor issues a credential: confirm it in the console first.",
                                       plan)
        secret = secrets.token_urlsafe(32)
        row = self.store.add_enrollment(name, site, token_hash(secret), now + ENROLL_SECONDS, actor)
        token = EnrollmentToken(self.address, self.port, self.authority.fingerprint, int(row["id"]), secret).encode()
        self.store.audit(actor, "sensor.enroll.issue", f"{site}/{name}", enrollment=row["id"],
                         expires_at=row["expires_at"], console=plan["console"])
        self.store.for_site(site).add_timeline("Sensor", f"Issued an enrollment token for sensor {name} at site "
                                               f"{site}, valid for an hour", actor)
        self._changed()
        return {"enrollment": _enrollment_json(row), "token": token, "command": f"pyscan sensor enroll {token}"}

    def cancel_enrollment(self, enrollment_id: int, actor: Actor) -> dict[str, Any]:
        row = self.store.cancel_enrollment(enrollment_id, time.time())
        if row is None:
            raise NotFound(f"There is no enrollment token {enrollment_id} still waiting to be used.")
        self.store.audit(actor, "sensor.enroll.cancel", f"{row['site']}/{row['name']}", enrollment=enrollment_id)
        self._changed()
        return _enrollment_json(row)

    def revoke(self, sensor_id: int, confirmed: bool, actor: Actor) -> dict[str, Any]:
        row = self.store.sensor_by_id(sensor_id)
        if row is None:
            raise NotFound(f"There is no sensor {sensor_id}.")
        if row["revoked_at"] is not None:
            raise EngineError(f"Sensor {row['name']} is already revoked.")
        with self._lock:
            session = self._sessions.get(sensor_id)
        plan = {"what": "revoke", "sensor": safe_text(row["name"]), "site": safe_text(row["site"]),
                "connected": session is not None}
        if not confirmed:
            raise ConfirmationRequired("Revoking a sensor cuts it off for good: confirm it in the console first.",
                                       plan)
        revoked = self.store.revoke_sensor(sensor_id, actor, time.time())
        if revoked is None:
            raise EngineError(f"Sensor {row['name']} is already revoked.")
        self.store.audit(actor, "sensor.revoke", f"{row['site']}/{row['name']}", sensor=sensor_id,
                         fingerprint=row["fingerprint"])
        self.store.for_site(row["site"]).add_timeline("Sensor", f"Revoked sensor {row['name']}", actor)
        if session is not None:
            self._send(session, sensor_link.error("This sensor was revoked at the console."), close_after=True,
                       why="revoked")
        self._changed()
        return self._sensor_json(revoked, None)

    def learn(self, sensor_id: int, seconds: int, note: str, actor: Actor) -> dict[str, Any]:
        """Ask a connected sensor to learn its site's baseline from its own wire."""
        row = self.store.sensor_by_id(sensor_id)
        if row is None or row["revoked_at"] is not None:
            raise NotFound(f"There is no enrolled sensor {sensor_id}.")
        low, high = sensor_link.LEARN_SECONDS
        if not low <= seconds <= high:
            raise EngineError(f"A sensor learns for between {low} seconds and {high // 86400} days.")
        with self._lock:
            session = self._sessions.get(sensor_id)
        if session is None:
            raise EngineError(f"Sensor {row['name']} is not connected: it can learn once it reports again.")
        request = next(self._request_ids)
        self._requests[request] = {"sensor": sensor_id, "actor": actor, "seconds": seconds}
        note = note.strip()[:500]
        self._send(session, sensor_link.learn(request, seconds, note))
        self.store.audit(actor, "sensor.learn", f"{row['site']}/{row['name']}", sensor=sensor_id, seconds=seconds,
                         request=request)
        session.store.add_timeline("Baseline", f"Asked sensor {row['name']} to learn for {seconds} s", actor,
                                   session.run_id)
        self._changed()
        return {"request": request, "sensor": sensor_id, "seconds": seconds}

    def baseline_changed(self, site: str) -> None:
        """Send the site's sensors its newest learned baseline."""
        with self._lock:
            sessions = [session for session in self._sessions.values() if session.site == site]
        if not sessions:
            return
        message = sensor_link.baseline_message(self._site_baseline(site))
        for session in sessions:
            self._send(session, message)

    def connected(self, sensor_id: int) -> bool:
        with self._lock:
            return sensor_id in self._sessions

    # -- plumbing between threads ------------------------------------------
    def _send(self, session: _Session, message: dict[str, Any], *, close_after: bool = False, why: str = "") -> None:
        loop = self._loop
        if loop is None or loop.is_closed():
            return

        def put() -> None:
            session.outbound.put_nowait(message)
            if close_after:
                session.ended = why or session.ended
                session.outbound.put_nowait({"type": "_close"})

        with contextlib.suppress(RuntimeError):
            loop.call_soon_threadsafe(put)

    def _changed(self) -> None:
        self.bus.publish("sensors", self.summary())

    def _site_baseline(self, site: str) -> dict[str, Any] | None:
        row = self.store.for_site(site).baseline_version()
        if row is None:
            return None
        return sensor_link.baseline_json(int(row["version"]), row["matrix"])

    # -- connections -------------------------------------------------------
    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._tasks.add(task)
        remote = _remote(writer)
        try:
            ssl_object = writer.get_extra_info("ssl_object")
            der = ssl_object.getpeercert(binary_form=True) if ssl_object is not None else None
            if der:
                await self._session(reader, writer, der, remote)
            else:
                await self._stranger(reader, writer, remote)
        except LINK_ERRORS as exc:
            logger.info("sensor link from %s ended: %s", remote, describe(exc))
        except asyncio.CancelledError:
            pass
        except Exception:  # one bad link must not take the listener down
            logger.exception("sensor link from %s failed", remote)
        finally:
            await close(writer)
            if task is not None:
                self._tasks.discard(task)

    async def _stranger(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, remote: str) -> None:
        """A peer with no certificate: it may enroll, and do nothing else."""
        if self._strangers >= MAX_STRANGERS:
            return
        self._strangers += 1
        try:
            message = await read_message(reader, frozenset({"enroll"}), limit=sensor_link.MAX_ENROLL_FRAME,
                                         timeout=HELLO_SECONDS)
            try:
                request = sensor_link.read_enroll(message)
            except LinkError as exc:
                await send(writer, sensor_link.error(str(exc)), limit=sensor_link.MAX_ENROLL_FRAME)
                return
            answer = await asyncio.to_thread(self._enroll, request, remote)
            await send(writer, answer, limit=sensor_link.MAX_ENROLL_FRAME)
        finally:
            self._strangers -= 1

    def _enroll(self, request: sensor_link.Enroll, remote: str) -> dict[str, Any]:
        now = time.time()
        row = self.store.enrollment(request.enrollment)
        usable = (row is not None and row["used_at"] is None and row["cancelled_at"] is None
                  and row["expires_at"] > now)
        if row is None or not usable or not hmac.compare_digest(row["token_hash"], token_hash(request.secret)):
            logger.warning("refused an enrollment from %s with token %s", remote, request.enrollment)
            return sensor_link.error("This enrollment token is not valid here: it was used, cancelled or expired, "
                                     "or never issued by this console. Ask for a new one in the console.")
        try:
            certificate = self.authority.sign(request.csr, f"{row['name']}.{row['site']}")
        except PkiError as exc:
            return sensor_link.error(str(exc))
        sensor = self.store.enroll_sensor(request.enrollment, row["token_hash"], pki.fingerprint(certificate),
                                          request.hostname, now, pki.expires(certificate))
        if sensor is None:
            return sensor_link.error("This enrollment token was used a moment ago. Ask for a new one in the console.")
        actor = Actor(f"sensor:{sensor['name']}", remote)
        self.store.audit(actor, "sensor.enroll", f"{sensor['site']}/{sensor['name']}", sensor=sensor["id"],
                         enrollment=request.enrollment, hostname=request.hostname,
                         fingerprint=sensor["fingerprint"])
        self.store.for_site(sensor["site"]).add_timeline(
            "Sensor", f"Sensor {sensor['name']} enrolled from {remote} ({request.hostname or 'no host name'})", actor
        )
        self._changed()
        return sensor_link.enrolled(int(sensor["id"]), sensor["name"], sensor["site"],
                                    pki.certificate_pem(certificate), self.authority.ca_pem)

    async def _session(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, der: bytes,
                       remote: str) -> None:
        fingerprint = pki.fingerprint(der)
        message = await read_message(reader, frozenset({"hello"}), limit=sensor_link.MAX_ENROLL_FRAME,
                                     timeout=HELLO_SECONDS)
        try:
            hello = sensor_link.read_hello(message)
        except LinkError as exc:
            await send(writer, sensor_link.error(str(exc)))
            return
        row = await asyncio.to_thread(self.store.sensor_by_fingerprint, fingerprint)
        if row is None or row["revoked_at"] is not None:
            logger.warning("refused a sensor link from %s: certificate %s is %s", remote, fingerprint[:16],
                           "revoked" if row else "unknown")
            await send(writer, sensor_link.error("This console does not accept this sensor's certificate any more: "
                                                 "it was revoked. Enroll the sensor again."))
            return
        session = await asyncio.to_thread(self._open, row, hello, remote, writer, fingerprint, pki.expires(der))
        writer_task = asyncio.create_task(self._writer(session))
        try:
            await send(writer, await asyncio.to_thread(self._welcome, session))
            while not writer_task.done():
                reading = asyncio.create_task(read_message(reader, frozenset({"events", "heartbeat", "renew", "done"}),
                                                           limit=sensor_link.MAX_FRAME, timeout=IDLE_SECONDS))
                await asyncio.wait({reading, writer_task}, return_when=asyncio.FIRST_COMPLETED)
                if not reading.done():
                    reading.cancel()
                    break
                message = reading.result()
                if message["type"] == "done":
                    await asyncio.to_thread(self._done, session, sensor_link.read_done(message))
                    continue
                if message["type"] == "renew":
                    answer = await asyncio.to_thread(self._renew, session, sensor_link.read_renew(message))
                    if answer is not None:
                        session.outbound.put_nowait(answer)
                    continue
                if message["type"] == "events":
                    seq = await asyncio.to_thread(self._ingest, session, sensor_link.read_events(message))
                else:
                    status = sensor_link.read_heartbeat(message)
                    seq = await asyncio.to_thread(self._heard, session, status.to_json())
                session.outbound.put_nowait(sensor_link.ack(seq))
        except LINK_ERRORS as exc:
            session.ended = describe(exc)
            raise
        finally:
            writer_task.cancel()
            await asyncio.gather(writer_task, return_exceptions=True)
            await asyncio.to_thread(self._closed, session)

    async def _writer(self, session: _Session) -> None:
        while True:
            message = await session.outbound.get()
            if message.get("type") == "_close":
                return
            await send(session.writer, message)

    def _open(self, row: Row, hello: sensor_link.Hello, remote: str, writer: asyncio.StreamWriter,
              fingerprint: str, expires: float) -> _Session:
        sensor_id, name, site = int(row["id"]), str(row["name"]), str(row["site"])
        with self._lock:
            old = self._sessions.get(sensor_id)
        if old is not None:
            self._send(old, sensor_link.error("A newer link from this sensor replaced this one."), close_after=True,
                       why="replaced by a newer link")
        view = self.store.for_site(site, name)
        actor = Actor(f"sensor:{name}", remote)
        if row["session"] == hello.session and row["run_id"] is not None and view.run(int(row["run_id"])):
            run_id = int(row["run_id"])
            view.resume_run(run_id)
            view.add_timeline("Sensor", f"Sensor {name} reconnected from {remote}", actor, run_id)
        else:
            run_id = view.start_run("sensor", actor, {"sensor": sensor_id, "name": name, "site": site,
                                                      "source": hello.source, "software": hello.software})
            view.add_timeline("Run", f"Sensor {name} at site {site} started watching {hello.source} "
                              f"(run {run_id})", actor, run_id)
        last_seq = self.store.sensor_connected(sensor_id, epoch=hello.epoch, session=hello.session, run_id=run_id,
                                               remote=remote, now=time.time())
        if row.get("software") != hello.software:
            self.store.sensor_software(sensor_id, hello.software)
        session = _Session(sensor_id, name, site, run_id, remote, hello.software, hello.source, view, writer,
                           asyncio.Queue(), last_seq, expires=expires)
        if fingerprint == row.get("next_fingerprint") and self.store.sensor_switched(sensor_id, fingerprint):
            self.store.audit(actor, "sensor.switch", f"{site}/{name}", sensor=sensor_id, fingerprint=fingerprint,
                             replaced=row["fingerprint"])
            view.add_timeline("Sensor", f"Sensor {name} now uses its renewed certificate; the old one no longer "
                              "works", actor, run_id)
        elif fingerprint == row["fingerprint"] and row.get("cert_expires") != expires:
            self.store.sensor_cert_expires(sensor_id, expires)
        run = view.run(run_id)
        session.stats = dict(run["summary"]) if run else {}
        with self._lock:
            self._sessions[sensor_id] = session
        self.bus.publish("run", {"id": run_id, "kind": "sensor", "status": RunStatus.RUNNING.value, "error": None})
        self._changed()
        return session

    def _welcome(self, session: _Session) -> dict[str, Any]:
        return sensor_link.welcome(session.sensor_id, session.name, session.site, session.last_seq,
                                   self._site_baseline(session.site), session.store.known_assets(), renews=True)

    def _renew(self, session: _Session, csr: str) -> dict[str, Any] | None:
        """Sign a renewal for the sensor on this link, once per link and only near its certificate's end."""
        now = time.time()
        early = session.expires is not None and session.expires - now > RENEW_WINDOW_DAYS * DAY and not session.rotate
        if session.renewed or session.expires is None or early:
            session.rejected += 1
            logger.warning("ignored a certificate renewal from sensor %s at %s: %s", session.name, session.remote,
                           "asked twice on one link" if session.renewed else "its certificate is not near its end")
            return None
        session.renewed, session.rotate = True, False
        try:
            certificate = self.authority.sign(csr, f"{session.name}.{session.site}")
        except PkiError as exc:
            session.rejected += 1
            logger.warning("refused a certificate renewal from sensor %s: %s", session.name, exc)
            return None
        fingerprint, ends = pki.fingerprint(certificate), pki.expires(certificate)
        if not self.store.sensor_renewed(session.sensor_id, fingerprint, ends, now):
            return None  # revoked meanwhile
        actor = Actor(f"sensor:{session.name}", session.remote)
        self.store.audit(actor, "sensor.renew", f"{session.site}/{session.name}", sensor=session.sensor_id,
                         fingerprint=fingerprint, expires=ends)
        session.store.add_timeline("Sensor", f"Sensor {session.name} renewed its certificate, valid until "
                                   f"{time.strftime('%Y-%m-%d', time.gmtime(ends))}", actor, session.run_id)
        self._changed()
        return sensor_link.renewed(pki.certificate_pem(certificate))

    def _closed(self, session: _Session) -> None:
        with self._lock:
            if self._sessions.get(session.sensor_id) is session:
                del self._sessions[session.sensor_id]
        if session.stats:
            session.store.update_run(session.run_id, session.stats)
        session.store.finish_run(session.run_id, RunStatus.DONE)
        session.store.add_timeline("Sensor", f"Sensor {session.name} link ended: {session.ended}",
                                   Actor(f"sensor:{session.name}", session.remote), session.run_id)
        self.bus.publish("run", {"id": session.run_id, "kind": "sensor", "status": RunStatus.DONE.value,
                                 "error": None})
        self._changed()

    def _heard(self, session: _Session, status: dict[str, Any]) -> int:
        now = time.time()
        session.status = status
        self.store.sensor_seen(session.sensor_id, status, now)
        if now - session.published >= STATUS_SECONDS:
            session.published = now
            self._changed()
        return session.last_seq

    def _ingest(self, session: _Session, events: Events) -> int:
        """Store a batch; return the highest item number now held, which the sensor may forget."""
        fresh = [item for item in events.items if item.seq > session.last_seq]
        alerts = [item.value for item in fresh if isinstance(item.value, Alert)]
        if alerts:
            for row in session.store.add_alerts(session.run_id, alerts):
                self.bus.publish("alert", alert_json(row))
            for alert in alerts:
                self.siem.submit(alert)
            self.siem.publish()
        changes = [item.value for item in fresh if isinstance(item.value, Change)]
        sightings = [item.value for item in fresh if isinstance(item.value, Sighting)]
        if changes:
            session.store.add_asset_changes(session.run_id, [change_row(change) for change in changes])
        for sighting in sightings:
            session.store.see_passive(sighting)
        if changes or sightings:
            self.bus.publish("assets", {"run": session.run_id, "changes": len(changes), "site": session.site})
        stats = [item.value for item in fresh if item.kind == "stats"]
        if stats:
            session.stats = stats[-1]
            session.store.update_run(session.run_id, session.stats)
            self.bus.publish("run.progress", {"id": session.run_id, "kind": "sensor", **session.stats})
        for item in fresh:
            if isinstance(item.value, Learned):
                self._learned(session, item.value)
        session.rejected += events.rejected
        if events.last > session.last_seq:
            session.last_seq = events.last
            self.store.sensor_stored(session.sensor_id, events.last, time.time())
        return session.last_seq

    def _learned(self, session: _Session, learned: Learned) -> None:
        request = self._requests.pop(learned.request, None)
        actor = request["actor"] if request else Actor(f"sensor:{session.name}", session.remote)
        matrix: Matrix = learned.matrix
        if not matrix.edges:
            session.store.add_timeline("Baseline", f"Sensor {session.name} saw no OT traffic in {learned.origin}: "
                                       "there was nothing to learn", actor, session.run_id)
            self.bus.publish("sensor.learned", {"sensor": session.sensor_id, "name": session.name,
                                                "site": session.site, "version": None})
            return
        origin = f"sensor {session.name}, {learned.origin}"
        row = session.store.add_baseline(actor, origin, learned.note, matrix.to_json())
        version = int(row["version"])
        self.store.audit(actor, "baseline.learn", f"{session.site} version {version}", sensor=session.sensor_id,
                         run_id=session.run_id, edges=row["edges"], origin=origin)
        session.store.add_timeline(
            "Baseline", f"Learned version {version} for site {session.site}: {row['edges']} edges from "
            f"{matrix.packets} OT packets ({origin})", actor, session.run_id,
        )
        self.bus.publish("baseline", {"version": version, "site": session.site})
        self.bus.publish("sensor.learned", {"sensor": session.sensor_id, "name": session.name,
                                            "site": session.site, "version": version})
        self.baseline_changed(session.site)


def _enrollment_json(row: Row) -> Row:
    return {"id": row["id"], "name": safe_text(row["name"]), "site": safe_text(row["site"]),
            "created_at": row["created_at"], "expires_at": row["expires_at"],
            "created_by": safe_text(row["created_by"])}


def _remote(writer: asyncio.StreamWriter) -> str:
    peer = writer.get_extra_info("peername")
    if isinstance(peer, tuple) and len(peer) >= 2:
        host = str(peer[0])
        return f"[{host}]:{peer[1]}" if ":" in host else f"{host}:{peer[1]}"
    return "unknown"


def _quiet(loop: asyncio.AbstractEventLoop, context: dict[str, Any]) -> None:
    """A failed TLS handshake (no certificate from our CA, a port scanner) is routine: log it, quietly."""
    exc = context.get("exception")
    if isinstance(exc, (ssl.SSLError, ConnectionError, TimeoutError)):
        logger.info("sensor listener: %s", describe(exc))
        return
    loop.default_exception_handler(context)
