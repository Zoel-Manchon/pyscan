"""The SIEM destinations the console forwards to, kept open for its lifetime.

Each destination is one `SiemForwarder` (adapters/output/siem.py): a bounded
queue and a sender thread, so a SIEM that is down costs a counter and never
slows detection. The list is a setting, so it survives a restart; each is
opened when added, so a bad address is refused at once, in one sentence.
"""

from __future__ import annotations

import secrets
import threading
from typing import Any

from pyscan.adapters.output.sanitize import safe_text
from pyscan.adapters.output.siem import (
    CheckResult,
    Destination,
    Format,
    LinkState,
    SiemError,
    SiemForwarder,
    default_format,
    parse_destination,
    send_test,
)
from pyscan.domain.ot_detect import Alert
from pyscan.server.errors import EngineError, NotFound
from pyscan.server.events import EventBus
from pyscan.server.store import Actor, Store

SETTING = "siem.destinations"
MAX_DESTINATIONS = 8


class SiemHub:
    def __init__(self, store: Store, bus: EventBus, *, allow_files: bool) -> None:
        self._store = store
        self._bus = bus
        self._allow_files = allow_files
        self._lock = threading.Lock()
        self._forwarders: dict[str, SiemForwarder] = {}
        self._errors: dict[str, str] = {}
        self._last: list[dict[str, Any]] = []

    # -- configuration ------------------------------------------------------
    def _saved(self) -> list[dict[str, Any]]:
        saved = self._store.get_setting(SETTING, [])
        return list(saved) if isinstance(saved, list) else []

    def parse(self, url: str) -> Destination:
        try:
            return parse_destination(url.strip(), allow_file=self._allow_files)
        except SiemError as exc:
            raise EngineError(str(exc)) from exc

    def start(self) -> None:
        """Open every enabled destination saved by an earlier launch."""
        for entry in self._saved():
            if entry.get("enabled", True):
                self._open(entry)

    def _open(self, entry: dict[str, Any]) -> None:
        entry_id = str(entry["id"])
        try:
            destination = self.parse(str(entry["url"]))
            forwarder = SiemForwarder.open(destination, Format(entry["format"]))
        except (EngineError, SiemError) as exc:
            with self._lock:
                self._errors[entry_id] = str(exc)
            return
        with self._lock:
            self._forwarders[entry_id] = forwarder
            self._errors.pop(entry_id, None)

    def add(self, url: str, fmt: Format | None, actor: Actor) -> dict[str, Any]:
        saved = self._saved()
        if len(saved) >= MAX_DESTINATIONS:
            raise EngineError(f"The console forwards to at most {MAX_DESTINATIONS} destinations: remove one first.")
        destination = self.parse(url)
        chosen = fmt or default_format(destination)
        try:
            forwarder = SiemForwarder.open(destination, chosen)
        except SiemError as exc:
            raise EngineError(str(exc)) from exc
        entry_id = secrets.token_hex(4)
        entry: dict[str, Any] = {"id": entry_id, "url": str(destination), "format": chosen.value, "enabled": True}
        with self._lock:
            self._forwarders[entry_id] = forwarder
        self._store.set_setting(SETTING, [*saved, entry])
        self._store.audit(actor, "siem.add", str(destination), format=chosen.value)
        self._store.add_timeline("SIEM", f"Forwarding alerts to {destination} as {chosen.label}", actor)
        self.publish()
        return entry

    def remove(self, entry_id: str, actor: Actor) -> None:
        saved = self._saved()
        entry = next((e for e in saved if e["id"] == entry_id), None)
        if entry is None:
            raise NotFound("There is no such SIEM destination.")
        self._store.set_setting(SETTING, [e for e in saved if e["id"] != entry_id])
        self._close(entry_id)
        self._store.audit(actor, "siem.remove", entry["url"])
        self._store.add_timeline("SIEM", f"Stopped forwarding to {entry['url']}", actor)
        self.publish()

    def set_enabled(self, entry_id: str, enabled: bool, actor: Actor) -> dict[str, Any]:
        saved = self._saved()
        entry = next((e for e in saved if e["id"] == entry_id), None)
        if entry is None:
            raise NotFound("There is no such SIEM destination.")
        entry["enabled"] = enabled
        self._store.set_setting(SETTING, saved)
        if enabled:
            self._open(entry)
        else:
            self._close(entry_id)
        self._store.audit(actor, "siem.enable" if enabled else "siem.disable", entry["url"])
        self.publish()
        return entry

    def _close(self, entry_id: str) -> None:
        with self._lock:
            forwarder = self._forwarders.pop(entry_id, None)
            self._errors.pop(entry_id, None)
        if forwarder is not None:
            forwarder.close(wait=False)

    # -- forwarding ---------------------------------------------------------
    def submit(self, alert: Alert) -> int:
        """Queue an alert for every enabled destination; returns how many there are."""
        with self._lock:
            forwarders = list(self._forwarders.values())
        for forwarder in forwarders:
            forwarder.submit(alert)
        return len(forwarders)

    def test(self, url: str, fmt: Format | None, actor: Actor) -> dict[str, Any]:
        """Send one sample event and report exactly what was sent (blocking, a few seconds at most)."""
        destination = self.parse(url)
        chosen = fmt or default_format(destination)
        result: CheckResult = send_test(destination, chosen)
        self._store.audit(actor, "siem.test", str(destination), format=chosen.value, outcome=result.outcome.value)
        return {
            "destination": str(destination),
            "format": chosen.value,
            "line": safe_text(result.line),
            "outcome": result.outcome.value,
            "error": safe_text(result.error) if result.error else None,
        }

    # -- state --------------------------------------------------------------
    def destinations(self) -> list[dict[str, Any]]:
        with self._lock:
            forwarders = dict(self._forwarders)
            errors = dict(self._errors)
        out = []
        for entry in self._saved():
            forwarder = forwarders.get(entry["id"])
            item: dict[str, Any] = {**entry, "state": "Off", "sent": 0, "failed": 0, "pending": 0,
                                    "last_sent": None, "last_error": errors.get(entry["id"])}
            if forwarder is not None:
                stats = forwarder.stats()
                item.update(
                    state=stats.state.value,
                    sent=stats.sent,
                    failed=stats.failed,
                    pending=stats.pending,
                    last_sent=stats.last_sent,
                    last_error=safe_text(stats.last_error) if stats.last_error else None,
                )
            elif errors.get(entry["id"]):
                item["state"] = LinkState.FAILING.value
            out.append(item)
        return out

    def summary(self) -> dict[str, Any]:
        """One word for the whole link, for the status line."""
        items = self.destinations()
        live = [d for d in items if d["enabled"]]
        if not live:
            state = "Off"
        elif any(d["state"] == LinkState.FAILING.value for d in live):
            state = LinkState.FAILING.value
        elif any(d["state"] == LinkState.FORWARDING.value for d in live):
            state = LinkState.FORWARDING.value
        else:
            state = LinkState.READY.value
        return {
            "state": state,
            "destinations": len(items),
            "sent": sum(d["sent"] for d in items),
            "failed": sum(d["failed"] for d in items),
        }

    def publish(self) -> None:
        """Publish the destinations when anything about them changed."""
        current = self.destinations()
        if current != self._last:
            self._last = current
            self._bus.publish("siem", {"destinations": current, "summary": self.summary()})

    def close(self) -> None:
        with self._lock:
            forwarders, self._forwarders = list(self._forwarders.values()), {}
        for forwarder in forwarders:
            forwarder.close()

