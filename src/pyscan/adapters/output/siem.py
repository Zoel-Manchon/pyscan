"""Forward alerts to the SIEM a site already runs.

pyscan does not try to be a SIEM. A SOC already has one (Splunk, Sentinel,
Elastic, QRadar, Wazuh), and an OT alert is worth more there, next to the IT
telemetry it can be correlated with, than in a second console nobody watches.
This adapter gets alerts there in the two shapes those products all read:

- CEF, the ArcSight Common Event Format: one line per alert;
- JSON with Elastic Common Schema (ECS) field names: one object per line.

It delivers them the three ways a collector takes them in: a file that a log
shipper tails, syslog over UDP (RFC 5424 framed per RFC 5426), and syslog over
TCP (RFC 5424, one event per line, RFC 6587's non-transparent framing).

Two rules from the rest of pyscan hold here as well:

- Device text is untrusted. Every text field of an alert goes through
  `safe_text` and is then escaped for its format, so a hostile PLC can neither
  forge a CEF field nor split one event into two.
- Forwarding never stalls or crashes detection. `SiemForwarder.submit` puts a
  finished line on a bounded queue and returns; a sender thread does the I/O.
  A SIEM that is down, slow or refusing connections costs a counter, never the
  detector. A full queue counts the alert as failed instead of growing memory.

Standard library only: no runtime dependency is added for this.
"""

from __future__ import annotations

import contextlib
import json
import os
import queue
import select
import socket
import threading
import time
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from enum import StrEnum
from functools import lru_cache
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

from pyscan import __version__
from pyscan.adapters.output.sanitize import safe_text
from pyscan.domain.attack_ics import kill_chain_position, split_techniques, tactic_of
from pyscan.domain.ot_detect import Alert, Severity

VENDOR = "pyscan"
PRODUCT = "pyscan"
FRAMEWORK = "MITRE ATT&CK for ICS"

# CEF severity runs 0-10; Elastic's event.severity takes the same number, so
# a query for "8 or above" means the same thing in both formats.
CEF_SEVERITY: dict[Severity, int] = {
    Severity.CRITICAL: 10,
    Severity.HIGH: 8,
    Severity.MEDIUM: 5,
    Severity.INFO: 1,
}

# RFC 5424 severities: 2 Critical, 3 Error, 4 Warning, 6 Informational.
SYSLOG_SEVERITY: dict[Severity, int] = {
    Severity.CRITICAL: 2,
    Severity.HIGH: 3,
    Severity.MEDIUM: 4,
    Severity.INFO: 6,
}
SYSLOG_FACILITY = 4  # security/authorization messages (RFC 5424, table 1)
APP_NAME = "pyscan"
MSGID = "alert"

DEFAULT_PORTS = {"udp": 514, "tcp": 601}  # 601 is IANA's syslog-conn
TCP_TIMEOUT = 3.0  # seconds to connect or to hand over one event
RETRY_SECONDS = 2.0  # after a failure, alerts fail fast for this long before the next try
QUEUE_SIZE = 1000  # alerts waiting for a slow SIEM, at most
DRAIN_SECONDS = 3.0  # how long a run's end waits for queued alerts to go out

JSON_SUFFIXES = (".json", ".jsonl", ".ndjson")

TEST_SIGNATURE = "pyscan-test"
TEST_SUMMARY = "SIEM test event from pyscan"


class Format(StrEnum):
    CEF = "cef"
    JSON = "json"

    @property
    def label(self) -> str:
        return self.value.upper()


class SiemError(Exception):
    """A destination that cannot be used, explained in one sentence."""


# ---------------------------------------------------------------------------
# formatting
# ---------------------------------------------------------------------------
def cef_header(value: str) -> str:
    """Escape a CEF header field: the backslash, then the pipe that ends a field.

    A header field cannot span lines in any escaped form, so a line break
    becomes a space. `safe_text` has already made them visible; this is the
    second lock on the same door.
    """
    escaped = value.replace("\\", "\\\\").replace("|", "\\|")
    return escaped.replace("\r", " ").replace("\n", " ")


def cef_value(value: str) -> str:
    """Escape a CEF extension value: the backslash, the equals sign, line breaks.

    An unescaped `=` is how a value would forge a field of its own
    (`msg=ok src=10.0.0.1`), so it never reaches the line bare.
    """
    return (
        value.replace("\\", "\\\\")
        .replace("=", "\\=")
        .replace("\r", "\\r")
        .replace("\n", "\\n")
    )


def signature_id(alert: Alert) -> str:
    """The event class a SIEM correlation rule keys on: protocol plus techniques.

    `Modbus-T0855-T0836` names an unauthorised Modbus write the same way every
    time; the summary beside it carries what changes, such as the function code.
    A deviation from the learned baseline and an inventory change say so first
    (`deviation-Modbus-T0855`), so a rule never fires on the wrong class.
    """
    ids = [tid for tid, _ in split_techniques(alert.technique)]
    name = "-".join([alert.protocol, *ids]) if ids else f"{alert.protocol}-unmapped"
    return name if alert.category == "rule" else f"{alert.category}-{name}"


def _clean(alert: Alert) -> Alert:
    """The alert with every text field made inert, before any format sees it."""
    return replace(
        alert,
        src=safe_text(alert.src),
        dst=safe_text(alert.dst),
        protocol=safe_text(alert.protocol),
        summary=safe_text(alert.summary),
        technique=safe_text(alert.technique),
        action=safe_text(alert.action),
    )


def _tactics(technique_ids: list[str]) -> list[str]:
    """Each tactic once, in kill-chain order."""
    return sorted({tactic_of(tid) for tid in technique_ids}, key=kill_chain_position)


def _event_time(alert: Alert, now: float | None) -> float:
    """When the alert happened; the current time if the capture had no clock."""
    if alert.ts:
        return alert.ts
    return now if now is not None else time.time()


def _iso(ts: float) -> str:
    stamp = datetime.fromtimestamp(ts, tz=UTC).isoformat(timespec="milliseconds")
    return stamp.replace("+00:00", "Z")


def _address(ipv4_key: str, ipv6_key: str, ipv6_label: str, value: str) -> list[tuple[str, str]]:
    """CEF types src and dst as IPv4; an IPv6 address goes in its own field.

    An inventory change is about one device and has no destination: an empty
    address is left out rather than sent as a value no parser would accept.
    """
    if not value:
        return []
    if ":" in value:
        return [(f"{ipv6_key}Label", ipv6_label), (ipv6_key, value)]
    return [(ipv4_key, value)]


def to_cef(alert: Alert, *, now: float | None = None, signature: str | None = None) -> str:
    """One alert as a CEF line, without a syslog header."""
    clean = _clean(alert)
    ids = [tid for tid, _ in split_techniques(clean.technique)]
    header = "|".join(
        cef_header(field)
        for field in (VENDOR, PRODUCT, __version__, signature or signature_id(clean), clean.summary)
    )
    extension: list[tuple[str, str]] = [("rt", str(int(_event_time(clean, now) * 1000)))]
    extension += _address("src", "c6a2", "Source IPv6 Address", clean.src)
    extension += _address("dst", "c6a3", "Destination IPv6 Address", clean.dst)
    extension += [("app", clean.protocol), ("cat", clean.category), ("msg", clean.summary)]
    # Custom strings keep fixed numbers, so a SIEM's field mapping never moves.
    for number, label, value in (
        (1, "ATT&CK technique", ",".join(ids)),
        (2, "ATT&CK tactic", ",".join(_tactics(ids))),
        (3, "Recommended action", clean.action),
    ):
        if value:
            extension += [(f"cs{number}Label", label), (f"cs{number}", value)]
    body = " ".join(f"{key}={cef_value(value)}" for key, value in extension)
    return f"CEF:0|{header}|{CEF_SEVERITY[clean.severity]}|{body}"


def to_json(alert: Alert, *, now: float | None = None, signature: str | None = None) -> str:
    """One alert as a single-line JSON object with ECS field names."""
    clean = _clean(alert)
    techniques = split_techniques(clean.technique)
    ids = [tid for tid, _ in techniques]
    document: dict[str, Any] = {
        "@timestamp": _iso(_event_time(clean, now)),
        "message": clean.summary,
        "event": {
            "kind": "alert",
            "category": ["intrusion_detection", "network"],
            "type": ["info"],
            "severity": CEF_SEVERITY[clean.severity],
            "dataset": "pyscan.alert",
        },
        "rule": {"id": signature or signature_id(clean)},
        "source": {"ip": clean.src},
        **({"destination": {"ip": clean.dst}} if clean.dst else {}),
        "network": {"protocol": clean.protocol.lower()},  # ECS keeps protocol names lowercase
        "threat": {
            "framework": FRAMEWORK,
            "technique": {"id": ids, "name": [name for _, name in techniques]},
            "tactic": {"name": _tactics(ids)},
        },
        "observer": {"vendor": VENDOR, "product": PRODUCT, "version": __version__, "type": "ids"},
        # ECS has no field for the priority word or for advice; custom fields
        # live under the product's own name, as ECS asks.
        "pyscan": {"severity": clean.severity.value, "category": clean.category,
                   "recommended_action": clean.action},
    }
    # ASCII only: the line then means the same thing whatever a relay assumes
    # about its encoding.
    return json.dumps(document, ensure_ascii=True, separators=(",", ":"))


def render(alert: Alert, fmt: Format, *, now: float | None = None, signature: str | None = None) -> str:
    if fmt is Format.CEF:
        return to_cef(alert, now=now, signature=signature)
    return to_json(alert, now=now, signature=signature)


@lru_cache(maxsize=1)
def _hostname() -> str:
    """This host's name as RFC 5424 allows it: printable ASCII, no spaces."""
    name = "".join(ch for ch in socket.gethostname() if 33 <= ord(ch) <= 126)
    return name[:255] or "-"


def syslog_message(body: str, severity: Severity, *, now: float | None = None) -> str:
    """An RFC 5424 message around one event.

    The header carries when the message was made; the event's own time is in
    the body. The body goes without a byte-order mark: CEF parsers anchor on
    `CEF:` at its start.
    """
    priority = SYSLOG_FACILITY * 8 + SYSLOG_SEVERITY[severity]
    stamp = _iso(now if now is not None else time.time())
    return f"<{priority}>1 {stamp} {_hostname()} {APP_NAME} {os.getpid()} {MSGID} - {body}"


# ---------------------------------------------------------------------------
# destinations
# ---------------------------------------------------------------------------
class Kind(StrEnum):
    UDP = "udp"
    TCP = "tcp"
    FILE = "file"


_VIA = {
    Kind.UDP: "syslog over UDP, RFC 5424",
    Kind.TCP: "syslog over TCP, RFC 5424, one event per line",
    Kind.FILE: "a file, one event per line",
}


@dataclass(frozen=True, slots=True)
class Destination:
    kind: Kind
    host: str = ""
    port: int = 0
    path: Path | None = None

    def __str__(self) -> str:
        if self.kind is Kind.FILE:
            return str(self.path)
        return f"{self.kind.value}://{self.address}"

    @property
    def address(self) -> str:
        """host:port, with an IPv6 host in brackets so the port stays readable."""
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{host}:{self.port}"

    @property
    def via(self) -> str:
        return _VIA[self.kind]


EXAMPLES = "udp://host:514 or tcp://host:601"


def parse_destination(text: str, *, allow_file: bool = True) -> Destination:
    """Read `udp://host:port`, `tcp://host:port` or, if allowed, a file path."""
    text = text.strip()
    if not text:
        raise SiemError(f"Give a destination: {EXAMPLES}{', or a file path' if allow_file else ''}.")
    if "://" not in text:
        if allow_file:
            return Destination(Kind.FILE, path=Path(text))
        raise SiemError(f"{text!r} is not a syslog URL. Use {EXAMPLES}; to write a file, use --siem-file.")

    parts = urlsplit(text)
    scheme = parts.scheme.lower()
    if scheme not in DEFAULT_PORTS:
        raise SiemError(f"{scheme}:// is not a syslog transport. Use {EXAMPLES}.")
    try:
        port = parts.port
    except ValueError as exc:
        raise SiemError(f"{text!r} has a port outside 1-65535.") from exc
    if not parts.hostname:
        raise SiemError(f"{text!r} has no host. Use {scheme}://host:{DEFAULT_PORTS[scheme]}.")
    if port == 0:
        raise SiemError(f"{text!r} has a port outside 1-65535.")
    if parts.path not in ("", "/") or parts.query or parts.fragment or parts.username or parts.password:
        raise SiemError(f"{text!r} has more than a host and a port. Use {scheme}://host:port.")
    return Destination(Kind(scheme), host=parts.hostname, port=port or DEFAULT_PORTS[scheme])


def default_format(destination: Destination | None) -> Format:
    """JSON for a file named like JSON, CEF everywhere else."""
    if destination is not None and destination.path is not None and destination.path.suffix.lower() in JSON_SUFFIXES:
        return Format.JSON
    return Format.CEF


def frame(destination: Destination, body: str, severity: Severity, *, now: float | None = None) -> str:
    """The exact line a destination receives: raw for a file, syslog otherwise."""
    if destination.kind is Kind.FILE:
        return body
    return syslog_message(body, severity, now=now)


def describe(exc: BaseException, destination: Destination, timeout: float = TCP_TIMEOUT) -> str:
    """Why a delivery failed, as the end of a plain sentence."""
    if destination.kind is Kind.FILE:
        if isinstance(exc, FileNotFoundError):
            parent = destination.path.parent if destination.path else Path()
            return f"the folder {parent} does not exist"
        if isinstance(exc, IsADirectoryError):
            return f"{destination.path} is a folder"
        if isinstance(exc, PermissionError):
            return f"no permission to write {destination.path}"
    if isinstance(exc, socket.gaierror):
        return f"cannot resolve {destination.host}"
    if destination.kind is Kind.UDP and isinstance(exc, ConnectionRefusedError | ConnectionResetError):
        return f"nothing is listening on udp/{destination.port} at {destination.host}"
    if isinstance(exc, ConnectionRefusedError):
        return f"connection refused by {destination.address}"
    if isinstance(exc, ConnectionResetError | BrokenPipeError):
        return f"{destination.address} closed the connection"
    if isinstance(exc, TimeoutError):
        return f"no answer from {destination.address} within {timeout:g} s"
    if isinstance(exc, OSError) and exc.strerror:
        return exc.strerror[0].lower() + exc.strerror[1:].rstrip(".")
    return str(exc) or type(exc).__name__


# ---------------------------------------------------------------------------
# transports: each sends one finished line, or raises OSError
# ---------------------------------------------------------------------------
class Transport(Protocol):
    timeout: float

    def send(self, line: str) -> None: ...

    def close(self) -> None: ...


def _resolve(destination: Destination, socktype: int) -> tuple[socket.AddressFamily, Any]:
    """Look the host up once, when the destination is opened, not per alert."""
    family, _, _, _, address = socket.getaddrinfo(destination.host, destination.port, type=socktype)[0]
    return family, address


class FileTransport:
    """Append to a file that Filebeat, a Splunk forwarder or Azure Monitor Agent tails."""

    timeout = 0.0

    def __init__(self, path: Path) -> None:
        # Flushed per line: a shipper tailing the file sees each alert at once.
        self._file = path.open("a", encoding="utf-8", newline="\n")

    def send(self, line: str) -> None:
        self._file.write(line + "\n")
        self._file.flush()

    def close(self) -> None:
        self._file.close()


class UdpTransport:
    """RFC 5426: one message per datagram, nothing confirms it arrived.

    The socket is connected, so a host that answers "port unreachable" is
    heard: the operating system reports it on a later call.
    """

    timeout = 0.0

    def __init__(self, destination: Destination) -> None:
        family, address = _resolve(destination, socket.SOCK_DGRAM)
        self._sock = socket.socket(family, socket.SOCK_DGRAM)
        try:
            self._sock.connect(address)
        except OSError:
            self._sock.close()
            raise

    def send(self, line: str) -> None:
        self._sock.send(line.encode("utf-8"))

    def probe(self, wait: float) -> None:
        """Wait briefly for the host to say nothing listens; raise if it does."""
        self._sock.settimeout(wait)
        with contextlib.suppress(TimeoutError):
            self._sock.recv(1)

    def close(self) -> None:
        self._sock.close()


class TcpTransport:
    """RFC 6587 non-transparent framing: one event per line over a kept-open connection.

    The escaping above guarantees an event never holds a raw newline, which is
    what makes newline framing safe. A connection the collector has closed is
    noticed before the next write and replaced, so a collector restart costs
    no event.
    """

    def __init__(self, destination: Destination, timeout: float = TCP_TIMEOUT) -> None:
        self.timeout = timeout
        self._family, self._address = _resolve(destination, socket.SOCK_STREAM)
        self._sock: socket.socket | None = None

    def _connect(self) -> socket.socket:
        sock = socket.socket(self._family, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(self._address)
        except OSError:
            sock.close()
            raise
        return sock

    @staticmethod
    def _closed_by_peer(sock: socket.socket) -> bool:
        readable, _, _ = select.select([sock], [], [], 0)
        if not readable:
            return False
        try:
            return sock.recv(1, socket.MSG_PEEK) == b""
        except OSError:
            return True

    def send(self, line: str) -> None:
        data = (line + "\n").encode("utf-8")
        if self._sock is not None and self._closed_by_peer(self._sock):
            self._drop()
        reused = self._sock is not None
        try:
            if self._sock is None:
                self._sock = self._connect()
            self._sock.sendall(data)
        except OSError:
            self._drop()
            if not reused:
                raise
            # A kept-open connection can die between two alerts without a
            # sign; one fresh connection decides whether the link is down.
            self._sock = self._connect()
            try:
                self._sock.sendall(data)
            except OSError:
                self._drop()
                raise

    def _drop(self) -> None:
        if self._sock is not None:
            with contextlib.suppress(OSError):
                self._sock.close()
            self._sock = None

    def close(self) -> None:
        self._drop()


def open_transport(destination: Destination, *, timeout: float = TCP_TIMEOUT) -> Transport:
    """Open a destination now, so a bad one fails before detection starts."""
    try:
        if destination.kind is Kind.FILE and destination.path is not None:
            return FileTransport(destination.path)
        if destination.kind is Kind.UDP:
            return UdpTransport(destination)
        return TcpTransport(destination, timeout=timeout)
    except socket.gaierror as exc:
        raise SiemError(
            f"Cannot resolve {destination.host}. Check the name, or use the collector's IP address."
        ) from exc
    except OSError as exc:
        raise SiemError(f"Cannot open {destination}: {describe(exc, destination, timeout)}.") from exc


# ---------------------------------------------------------------------------
# the forwarder
# ---------------------------------------------------------------------------
class LinkState(StrEnum):
    READY = "Ready"  # open, nothing sent yet
    FORWARDING = "Forwarding"  # the last alert went out
    FAILING = "Failing"  # the last alert did not


@dataclass(frozen=True, slots=True)
class ForwarderStats:
    destination: Destination
    format: Format
    sent: int = 0
    failed: int = 0
    pending: int = 0
    last_sent: float | None = None  # wall clock of the last line that went out
    last_error: str | None = None  # why the most recent failure happened
    failing: bool = False

    @property
    def state(self) -> LinkState:
        if self.failing:
            return LinkState.FAILING
        return LinkState.FORWARDING if self.sent else LinkState.READY


_STOPPED = "pyscan stopped before they could be sent"


class SiemForwarder:
    """Send alerts to one destination without ever making the caller wait.

    `submit` formats the alert on the caller's thread (it is cheap) and queues
    the finished line; one daemon thread does the sending. Every alert ends up
    counted exactly once, as sent or as failed: a send that raised, a queue
    that was full, or a line still waiting when `close` gave up.
    """

    def __init__(
        self,
        destination: Destination,
        fmt: Format,
        transport: Transport,
        *,
        queue_size: int = QUEUE_SIZE,
    ) -> None:
        self.destination = destination
        self.format = fmt
        self._transport = transport
        self._queue: queue.Queue[str] = queue.Queue(maxsize=queue_size)
        self._lock = threading.Lock()
        self._sent = 0
        self._failed = 0
        self._last_sent: float | None = None
        self._last_error: str | None = None
        self._failing = False
        self._in_flight = False
        self._settled = False  # close() gave up and counted what was left
        self._closing = threading.Event()
        self._deadline = float("inf")
        self._retry_at = 0.0  # the sender thread's own: when to try the link again
        self._down_reason = ""
        self._thread = threading.Thread(target=self._run, name=f"siem {destination}", daemon=True)
        self._thread.start()

    @classmethod
    def open(cls, destination: Destination, fmt: Format, *, timeout: float = TCP_TIMEOUT) -> SiemForwarder:
        return cls(destination, fmt, open_transport(destination, timeout=timeout))

    # -- the caller's side --------------------------------------------------
    def submit(self, alert: Alert) -> None:
        """Queue one alert for sending. Never blocks, never raises."""
        if self._closing.is_set():
            self._fail("forwarding had already stopped")
            return
        try:
            line = frame(self.destination, render(alert, self.format), alert.severity)
        except Exception as exc:  # a formatting bug must not take detection down
            self._fail(f"the alert could not be formatted ({exc})")
            return
        try:
            self._queue.put_nowait(line)
        except queue.Full:
            self._fail(f"the SIEM is not keeping up: {self._queue.maxsize} alerts were already waiting")

    def stats(self) -> ForwarderStats:
        with self._lock:
            return ForwarderStats(
                destination=self.destination,
                format=self.format,
                sent=self._sent,
                failed=self._failed,
                pending=0 if self._settled else self._queue.qsize() + int(self._in_flight),
                last_sent=self._last_sent,
                last_error=self._last_error,
                failing=self._failing,
            )

    def flush(self, timeout: float = DRAIN_SECONDS) -> ForwarderStats:
        """Wait until nothing is waiting to be sent, or `timeout` passes."""
        deadline = time.monotonic() + timeout
        while self.stats().pending and time.monotonic() < deadline:
            time.sleep(0.01)
        return self.stats()

    def close(self, timeout: float = DRAIN_SECONDS, *, wait: bool = True) -> ForwarderStats:
        """Stop taking alerts and give queued ones `timeout` seconds to go out.

        With `wait=False` it returns at once and the thread finishes on its
        own; the TUI uses that when the analyst switches destination.
        """
        if not self._closing.is_set():
            self._deadline = time.monotonic() + timeout
            self._closing.set()
        if wait:
            # One send can outlast the deadline by up to its own timeout.
            self._thread.join(timeout + self._transport.timeout + 0.5)
            if self._thread.is_alive():
                self._settle()
        return self.stats()

    # -- the sender thread --------------------------------------------------
    def _run(self) -> None:
        try:
            while True:
                try:
                    line = self._queue.get(timeout=0.1)
                except queue.Empty:
                    if self._closing.is_set():
                        return
                    continue
                if self._closing.is_set() and time.monotonic() > self._deadline:
                    self._fail(_STOPPED, keep_reason=True)
                    self._settle()
                    return
                if time.monotonic() < self._retry_at:
                    # The link failed a moment ago. Failing fast, rather than
                    # paying a connect timeout per alert, keeps the queue short
                    # and the counters honest while it is down.
                    self._record(error=self._down_reason)
                    continue
                with self._lock:
                    if self._settled:  # close() gave up while this line was in hand
                        self._failed += 1
                        return
                    self._in_flight = True
                try:
                    self._transport.send(line)
                except Exception as exc:  # whatever the network does, the thread lives on
                    self._down_reason = describe(exc, self.destination, self._transport.timeout)
                    self._retry_at = time.monotonic() + RETRY_SECONDS
                    self._record(error=self._down_reason)
                else:
                    self._record(error=None)
        finally:
            with contextlib.suppress(Exception):
                self._transport.close()

    def _record(self, error: str | None) -> None:
        with self._lock:
            self._in_flight = False
            if self._settled:  # close() already counted this line as failed
                return
            if error is None:
                self._sent += 1
                self._last_sent = time.time()
                self._failing = False
            else:
                self._failed += 1
                self._last_error = error
                self._failing = True

    def _fail(self, reason: str, *, keep_reason: bool = False) -> None:
        """Count one alert as failed. `keep_reason` keeps a network error that explains more."""
        with self._lock:
            self._failed += 1
            if not (keep_reason and self._last_error):
                self._last_error = reason
            self._failing = True

    def _settle(self) -> None:
        """Count every line still queued or in flight as failed, exactly once."""
        with self._lock:
            if self._settled:
                return
            self._settled = True
            left = int(self._in_flight)
            self._in_flight = False
            while True:
                try:
                    self._queue.get_nowait()
                except queue.Empty:
                    break
                left += 1
            if left:
                self._failed += left
                self._last_error = self._last_error or _STOPPED
                self._failing = True


# ---------------------------------------------------------------------------
# the pre-exercise check
# ---------------------------------------------------------------------------
class Outcome(StrEnum):
    DELIVERED = "delivered"  # a file took it, or a TCP collector accepted it
    SENT = "sent"  # out over UDP with no complaint; UDP can confirm nothing more
    FAILED = "failed"


@dataclass(frozen=True, slots=True)
class CheckResult:
    destination: Destination
    format: Format
    line: str  # exactly what was sent, or what pyscan tried to send
    outcome: Outcome
    error: str | None = None


# Documentation addresses (RFC 5737), so a test event can never be mistaken
# for a host on the plant network.
TEST_SOURCE = "192.0.2.10"
TEST_TARGET = "192.0.2.20"


def sample_alert(now: float | None = None) -> Alert:
    """An event with every field filled in, at the lowest priority."""
    return Alert(
        ts=now if now is not None else time.time(),
        severity=Severity.INFO,
        src=TEST_SOURCE,
        dst=TEST_TARGET,
        protocol="Modbus",
        summary=TEST_SUMMARY,
        technique="T0846 Remote System Discovery",
        action="None. This event only checks that the SIEM receives pyscan alerts.",
    )


def send_test(
    destination: Destination,
    fmt: Format,
    *,
    timeout: float = TCP_TIMEOUT,
    udp_wait: float = 0.5,
    now: float | None = None,
) -> CheckResult:
    """Send one sample event, synchronously, and report exactly what happened."""
    alert = sample_alert(now)
    line = frame(destination, render(alert, fmt, now=now, signature=TEST_SIGNATURE), alert.severity, now=now)
    try:
        transport = open_transport(destination, timeout=timeout)
    except SiemError as exc:
        return CheckResult(destination, fmt, line, Outcome.FAILED, str(exc))
    try:
        transport.send(line)
        if isinstance(transport, UdpTransport):
            transport.probe(udp_wait)
    except OSError as exc:
        return CheckResult(destination, fmt, line, Outcome.FAILED, describe(exc, destination, timeout))
    finally:
        transport.close()
    outcome = Outcome.SENT if destination.kind is Kind.UDP else Outcome.DELIVERED
    return CheckResult(destination, fmt, line, outcome)
