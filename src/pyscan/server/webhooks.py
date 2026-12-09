"""Outgoing webhooks: the console tells other systems what happened, signed, and never loses it quietly.

An administrator or analyst adds a webhook with a URL and the events it wants
(an alarm raised, alarms acknowledged or closed, a task made or changed).
Adding one sends data off this computer, so it goes like a scan: the engine
answers 428 with a plan (where, which events, what a body holds) until the
person confirms, and the audit log records it. Nothing is sent for an event
the webhook did not ask for.

Each delivery is one HTTP POST of a JSON body:

    {"id": "<delivery>", "event": "alert.raised", "at": 1765180800.0,
     "site": "local", "data": {...}}

with these headers:

    X-Pyscan-Event: alert.raised
    X-Pyscan-Delivery: <delivery>
    X-Pyscan-Timestamp: 1765180800
    X-Pyscan-Signature: v1=<hex HMAC-SHA256 of "<timestamp>." + body, keyed with the webhook's secret>

The secret is made by the console and shown once. A receiver recomputes the
signature over the exact bytes it got, compares in constant time, and refuses
a timestamp more than five minutes from its own clock, so a captured request
cannot be replayed later; `verify` here is that check, for receivers written
in Python. Device text in a body went through `safe_text` like everything else
the console hands out.

Deliveries wait in the database, so a restart loses none. A receiver that is
down or answers anything but 2xx is tried again after 30 s, then twice as
long each time up to an hour, eight times in all; after that the delivery is
a dead letter, listed in the console with its last error, to retry or
discard. Redirects are not followed: a webhook goes where it was told.
Publishing an event never waits for a receiver: it is queued in memory, and
a sender thread writes and sends it.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from collections.abc import Callable, Mapping
from typing import Any
from urllib.parse import urlsplit

from pyscan import __version__
from pyscan.adapters.output.sanitize import safe_text
from pyscan.server.errors import ConfirmationRequired, EngineError, NotFound
from pyscan.server.events import EventBus
from pyscan.server.store import Actor, Row, Store

SETTING = "webhooks"
MAX_HOOKS = 8
MAX_URL = 2048
MAX_ATTEMPTS = 8
FIRST_RETRY = 30.0
LAST_RETRY = 3600.0
TIMEOUT = 10.0
TOLERANCE = 300  # seconds a receiver allows between the timestamp and its own clock
MAX_QUEUED = 10_000  # events held in memory before the sender writes them
MAX_SIGNATURE_HEADER = 1024
EVENTS: dict[str, str] = {
    "alert.raised": "An alarm is raised",
    "alert.changed": "Alarms are acknowledged or closed",
    "task.created": "A remediation task is made",
    "task.updated": "A remediation task changes: state, owner, due date, a comment or evidence",
}
_TIMESTAMP = re.compile(r"\d{1,12}")
_V1 = re.compile(r"v1=([0-9a-f]{64})")


# -- signing ---------------------------------------------------------------------------
def sign(secret: str, timestamp: int, body: bytes) -> str:
    """The signature header's value for one body."""
    mac = hmac.new(secret.encode("utf-8"), f"{timestamp}.".encode("ascii") + body, hashlib.sha256)
    return f"v1={mac.hexdigest()}"


def verify(secret: str, timestamp: str | None, signature: str | None, body: bytes, now: float | None = None,
           tolerance: int = TOLERANCE) -> bool:
    """Whether a delivery is genuine and fresh. Every header value is someone else's: it never raises.

    The signature header may hold several `v1=` values separated by commas, as
    it does while a secret is being replaced; one match is enough.
    """
    if not isinstance(timestamp, str) or not isinstance(signature, str) or not isinstance(body, bytes):
        return False
    if not _TIMESTAMP.fullmatch(timestamp) or len(signature) > MAX_SIGNATURE_HEADER:
        return False
    stamp = int(timestamp)
    now = time.time() if now is None else now
    if abs(now - stamp) > tolerance:
        return False
    expected = sign(secret, stamp, body)
    offered = [part.strip() for part in signature.split(",")]
    return any(_V1.fullmatch(part) and hmac.compare_digest(part, expected) for part in offered)


def check_url(url: str) -> str:
    """A webhook URL, or EngineError in one sentence."""
    text = str(url).strip()
    if not text or len(text) > MAX_URL:
        raise EngineError(f"A webhook URL is 1 to {MAX_URL} characters.")
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError as exc:
        raise EngineError("That is not a URL a webhook can be sent to.") from exc
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise EngineError("A webhook goes to an http:// or https:// URL with a host.")
    if parts.username or parts.password:
        raise EngineError("Put no user name or password in a webhook URL: the signature proves who sent it.")
    if parts.fragment:
        raise EngineError("A webhook URL has no #fragment.")
    if port == 0:
        raise EngineError("Port 0 is not a port a webhook can reach.")
    if any(ord(c) < 33 for c in text):
        raise EngineError("A webhook URL has no spaces or control characters.")
    return text


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        return None  # a 3xx comes back as an error: a webhook goes where it was told


def _open(request: urllib.request.Request, timeout: float) -> int:
    opener = urllib.request.build_opener(_NoRedirect())
    with opener.open(request, timeout=timeout) as response:  # nosec B310 - the scheme is checked: http(s) only
        response.read(4096)
        return int(response.status)


class WebhookHub:
    def __init__(self, store: Store, bus: EventBus | None = None, *, site: str = "local",
                 send: Callable[[urllib.request.Request, float], int] = _open,
                 clock: Callable[[], float] = time.time) -> None:
        self._store = store
        self._bus = bus
        self._site = site
        self._send = send
        self._clock = clock
        self._lock = threading.Lock()
        self._sending = threading.Lock()  # one sender at a time: the thread, a test, never both
        self._queue: deque[tuple[str, Row]] = deque()
        self._dropped = 0
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._last: dict[str, Row] = {}  # hook id -> the last attempt's outcome

    # -- configuration ------------------------------------------------------------------
    def _saved(self) -> list[Row]:
        saved = self._store.get_setting(SETTING, [])
        return [dict(entry) for entry in saved] if isinstance(saved, list) else []

    def _hook(self, hook_id: str) -> Row:
        hook = next((entry for entry in self._saved() if entry.get("id") == hook_id), None)
        if hook is None:
            raise NotFound("There is no such webhook.")
        return hook

    def hooks(self) -> Row:
        counts = self._store.delivery_counts()
        with self._lock:
            last = dict(self._last)
            dropped = self._dropped
        return {
            "hooks": [self._hook_json(entry, counts.get(entry["id"], {}), last.get(entry["id"]))
                      for entry in self._saved()],
            "events": [{"event": name, "words": words} for name, words in EVENTS.items()],
            "dead": [_delivery_json(row) for row in self._store.dead_letters()],
            "dropped": dropped,
        }

    @staticmethod
    def _hook_json(entry: Row, counts: Mapping[str, int], last: Row | None) -> Row:
        return {"id": entry["id"], "url": safe_text(entry["url"]), "events": list(entry["events"]),
                "enabled": bool(entry.get("enabled", True)), "secret_hint": entry["secret"][:6] + "…",
                "created_at": entry.get("created_at"), "created_by": safe_text(entry.get("created_by", "")),
                "waiting": int(counts.get("pending", 0)), "dead": int(counts.get("dead", 0)), "last": last}

    def add(self, url: str, events: list[str], confirmed: bool, actor: Actor) -> Row:
        target = check_url(url)
        chosen = sorted(set(events))
        unknown = [event for event in chosen if event not in EVENTS]
        if unknown or not chosen:
            raise EngineError("Choose at least one event: " + ", ".join(EVENTS) + ".")
        saved = self._saved()
        if len(saved) >= MAX_HOOKS:
            raise EngineError(f"The console sends to at most {MAX_HOOKS} webhooks: remove one first.")
        plain = urlsplit(target).scheme == "http"
        if not confirmed:
            raise ConfirmationRequired("Adding a webhook sends data off this computer: confirm it.", {
                "what": "webhook", "url": safe_text(target), "events": chosen,
                "words": [EVENTS[event] for event in chosen],
                "holds": "Alarm fields (addresses, protocol, summary, technique) and task fields (title, owner, "
                         "state, notes) for the events chosen. Signed with a secret shown once.",
                "cleartext": plain,
            })
        hook = {"id": secrets.token_hex(4), "url": target, "events": chosen, "enabled": True,
                "secret": "whsec_" + secrets.token_urlsafe(32), "created_at": self._clock(),
                "created_by": actor.principal}
        self._store.set_setting(SETTING, [*saved, hook])
        self._store.audit(actor, "webhook.add", target, events=chosen, cleartext=plain)
        self._store.add_timeline("Webhook", f"Sending {', '.join(chosen)} to {target}", actor)
        self._changed()
        return {"hook": self._hook_json(hook, {}, None), "secret": hook["secret"]}

    def remove(self, hook_id: str, actor: Actor) -> None:
        hook = self._hook(hook_id)
        self._store.set_setting(SETTING, [entry for entry in self._saved() if entry["id"] != hook_id])
        dropped = self._store.drop_deliveries(hook_id)
        self._store.audit(actor, "webhook.remove", hook["url"], dropped=dropped)
        self._store.add_timeline("Webhook", f"Stopped sending to {hook['url']}", actor)
        self._changed()

    def set_enabled(self, hook_id: str, enabled: bool, actor: Actor) -> Row:
        self._hook(hook_id)
        saved = self._saved()
        for entry in saved:
            if entry["id"] == hook_id:
                entry["enabled"] = enabled
                hook = entry
        self._store.set_setting(SETTING, saved)
        self._store.audit(actor, "webhook.enable" if enabled else "webhook.disable", hook["url"])
        self._changed()
        return self._hook_json(hook, self._store.delivery_counts().get(hook_id, {}), None)

    # -- what to send ------------------------------------------------------------------------
    def observe(self, kind: str, data: dict[str, Any]) -> None:
        """An event bus listener: never blocks, never raises."""
        if kind == "alert":
            event, payload = "alert.raised", data
        elif kind == "alerts.state":
            event, payload = "alert.changed", data
        elif kind == "tasks" and data.get("event") in {"task.created", "task.updated"}:
            event, payload = str(data["event"]), data.get("task", {})
        else:
            return
        with self._lock:
            if len(self._queue) >= MAX_QUEUED:
                self._dropped += 1
                return
            self._queue.append((event, payload))
        self._wake.set()

    def _body(self, event: str, payload: Row) -> tuple[str, str]:
        delivery = secrets.token_hex(8)
        body = json.dumps({"id": delivery, "event": event, "at": self._clock(), "site": self._site, "data": payload},
                          separators=(",", ":"), sort_keys=True, default=str)
        return delivery, body

    def _enqueue(self) -> None:
        with self._lock:
            waiting = list(self._queue)
            self._queue.clear()
        if not waiting:
            return
        hooks = [entry for entry in self._saved() if entry.get("enabled", True)]
        now = self._clock()
        for event, payload in waiting:
            for hook in hooks:
                if event in hook["events"]:
                    _, body = self._body(event, payload)
                    self._store.queue_delivery(hook["id"], event, body, now)

    # -- sending ----------------------------------------------------------------------------------
    def _request(self, hook: Row, event: str, body: str) -> urllib.request.Request:
        raw = body.encode("utf-8")
        stamp = int(self._clock())
        delivery = str(json.loads(body).get("id", ""))
        return urllib.request.Request(hook["url"], data=raw, method="POST", headers={  # nosec B310 - http(s) only
            "Content-Type": "application/json",
            "User-Agent": f"pyscan/{__version__} webhook",
            "X-Pyscan-Event": event,
            "X-Pyscan-Delivery": delivery,
            "X-Pyscan-Timestamp": str(stamp),
            "X-Pyscan-Signature": sign(hook["secret"], stamp, raw),
        })

    def _attempt(self, hook: Row, event: str, body: str) -> str | None:
        """Send once; None when the receiver took it, else what went wrong in a few words."""
        try:
            status = self._send(self._request(hook, event, body), TIMEOUT)
        except urllib.error.HTTPError as exc:
            return f"HTTP {exc.code}"
        except (urllib.error.URLError, OSError, ValueError) as exc:
            reason = getattr(exc, "reason", exc)
            return safe_text(str(reason))[:200] or type(exc).__name__
        if not 200 <= status < 300:
            return f"HTTP {status}"
        return None

    def deliver_due(self) -> int:
        """Send what is due now; returns how many were taken. The sender thread calls this; so can a test."""
        with self._sending:
            return self._deliver_due()

    def _deliver_due(self) -> int:
        self._enqueue()
        hooks = {entry["id"]: entry for entry in self._saved() if entry.get("enabled", True)}
        sent = tried = 0
        for row in self._store.due_deliveries(self._clock()):
            hook = hooks.get(row["hook"])
            if hook is None:
                continue  # disabled: it waits until the webhook is enabled again, or removed
            error = self._attempt(hook, row["event"], row["body"])
            tried += 1
            now = self._clock()
            if error is None:
                self._store.delivered(int(row["id"]))
                sent += 1
            else:
                attempts = int(row["attempts"]) + 1
                retry = None if attempts >= MAX_ATTEMPTS else now + min(FIRST_RETRY * 2 ** (attempts - 1), LAST_RETRY)
                self._store.delivery_failed(int(row["id"]), error, now, retry)
            with self._lock:
                self._last[hook["id"]] = {"at": now, "ok": error is None, "error": error}
        if tried:
            self._changed()
        return sent

    def test(self, hook_id: str, actor: Actor) -> Row:
        """Send one `ping` now and say what came back; it is not queued or retried."""
        hook = self._hook(hook_id)
        _, body = self._body("ping", {"words": "A test from the pyscan console."})
        error = self._attempt(hook, "ping", body)
        self._store.audit(actor, "webhook.test", hook["url"], ok=error is None, error=error)
        with self._lock:
            self._last[hook_id] = {"at": self._clock(), "ok": error is None, "error": error}
        self._changed()
        return {"ok": error is None, "error": error, "body": body}

    def retry(self, delivery_id: int, actor: Actor) -> None:
        if not self._store.retry_delivery(delivery_id, self._clock()):
            raise NotFound(f"There is no dead letter {delivery_id}.")
        self._store.audit(actor, "webhook.retry", str(delivery_id))
        self._wake.set()
        self._changed()

    def discard(self, delivery_id: int, actor: Actor) -> None:
        row = self._store.delivery(delivery_id)
        if row is None or not self._store.discard_delivery(delivery_id):
            raise NotFound(f"There is no dead letter {delivery_id}.")
        self._store.audit(actor, "webhook.discard", str(delivery_id), event=row["event"], hook=row["hook"])
        self._changed()

    # -- the sender thread ----------------------------------------------------------------------------
    def start(self) -> None:
        if self._thread is None:
            self._thread = threading.Thread(target=self._run, name="webhooks", daemon=True)
            self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            self._wake.wait(1.0)
            self._wake.clear()
            if self._stop.is_set():
                return
            with contextlib.suppress(Exception):  # a store or network surprise waits for the next round
                self.deliver_due()

    def close(self) -> None:
        self._stop.set()
        self._wake.set()
        thread, self._thread = self._thread, None
        if thread is not None:
            thread.join(timeout=TIMEOUT + 2)
        with contextlib.suppress(Exception):
            self._enqueue()  # what was raised just before closing still waits in the database

    def _changed(self) -> None:
        if self._bus is not None:
            self._bus.publish("webhooks", {})


def _delivery_json(row: Row) -> Row:
    return {"id": row["id"], "hook": row["hook"], "event": row["event"], "attempts": row["attempts"],
            "created_at": row["created_at"], "last_at": row["last_at"],
            "error": safe_text(row["error"]) if row["error"] else None}
