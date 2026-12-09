"""What a sensor and its console say to each other. PURE.

A sensor is pyscan on a box beside a SPAN port at a site: it runs the same
`MonitorService` the console runs, on its own wire, and sends what it finds to
the console over one TLS connection that both ends authenticate with
certificates from a CA the console keeps. This module is the language spoken
on that connection, with no socket in it, so every byte a peer can send is
checked here before anything acts on it:

- a frame is a 4-byte big-endian length and one UTF-8 JSON object; a length
  over the limit ends the connection before its body is read, and the limit
  is small until the peer has proved who it is;
- every message carries a `type` the receiver expects at that point, and
  every field has a type and a bound, numbers a finite range;
- what a sensor reports (an alert, an asset, a change, its counters, a learned
  matrix) is rebuilt into the domain's own types, or dropped and counted.

The exchange, once the sensor holds a certificate:

    sensor                                  console
    hello {session, epoch, source}   ->
                                     <-     welcome {sensor, last_seq, baseline}
    events {items: [{seq, kind, body}]} ->
                                     <-     ack {seq}
    heartbeat {status}               ->
                                     <-     baseline {baseline}   (it changed)
                                     <-     learn {request, seconds, note}
    renew {csr}                      ->     (its certificate is near its end)
                                     <-     renewed {certificate}

Items are numbered by the sensor's spool, and the console acknowledges the
highest number it has stored. A sensor that lost its link resends what was
not acknowledged; the console skips what it already holds. The `epoch` names
one spool, so a sensor whose spool was wiped starts counting again from 1
without the console mistaking its new items for old ones.

A certificate lasts a little over two years. When a sensor's has
`RENEW_DAYS` or fewer left, and the console said in its welcome that it
renews, the sensor makes a new key and sends a certificate request over the
link its current certificate already authenticates. The console signs it for
the same sensor and keeps both certificates valid until the sensor connects
with the new one: a renewal lost on the way costs nothing.

Enrolling uses a one-time token the console shows once. It names where the
console listens, the SHA-256 fingerprint of the console's certificate (so the
sensor knows whom it is talking to before it trusts anything said) and a
secret the console keeps only a hash of.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import math
import re
import struct
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from pyscan.domain.inventory import MAX_PEERS, Change, ChangeKind, Known, Role, Sighting, known_from_json
from pyscan.domain.learned_baseline import Matrix
from pyscan.domain.ot_detect import Alert, Severity

VERSION = 1
HEADER = struct.Struct(">I")
MAX_ENROLL_FRAME = 64 * 1024  # before a peer has shown a certificate
MAX_FRAME = 32 * 1024**2  # a learned matrix at its edge limit fits, with room
MAX_BATCH = 500  # items in one events message
MAX_FIELD = 128  # an address, a protocol, a name
MAX_TEXT = 1000  # a summary, an action, a role's evidence
MAX_LIST = 256
MAX_KEY = 8
MAX_COUNTS = 200
MAX_CSR = 16 * 1024
MAX_PEM = 16 * 1024
MAX_TOKEN = 1024
LATEST = 1e11  # no frame is stamped after the year 5000
LEARN_SECONDS = (10, 7 * 24 * 3600)  # the shortest and longest learning a console may ask for
RENEW_DAYS = 60  # a sensor asks for a new certificate when its own has this many days left

SENSOR_MESSAGES = frozenset({"enroll", "hello", "events", "heartbeat", "renew", "done"})
CONSOLE_MESSAGES = frozenset({"enrolled", "welcome", "ack", "baseline", "learn", "renewed", "command", "error"})
# What an administrator may ask of a sensor over the link: each one confirmed and audited at the console.
COMMANDS = frozenset({"restart", "rotate", "filter", "pause", "resume"})
MAX_BPF = 500
ITEM_KINDS = ("alert", "asset", "change", "stats", "learned")
CATEGORIES = frozenset({"rule", "deviation", "asset"})
ENROLLMENT_PREFIX = "pyscan1."
_SEVERITIES = frozenset(severity.value for severity in Severity)
_ROLES = frozenset(role.value for role in Role)
_CHANGE_KINDS = frozenset(kind.value for kind in ChangeKind)

_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_IDENT = re.compile(r"[A-Za-z0-9_-]{8,64}")
_SECRET = re.compile(r"[A-Za-z0-9_-]{20,128}")
_FINGERPRINT = re.compile(r"[0-9a-f]{64}")
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_HOSTNAME = re.compile(rf"{_LABEL}(?:\.{_LABEL})*")


class LinkError(ValueError):
    """A peer sent something this end will not act on, said in one sentence."""


def _show(value: object) -> str:
    """A hostile value, short enough to quote in an error."""
    return repr(value)[:40]


# -- names --------------------------------------------------------------------
def valid_name(text: object, what: str = "name") -> str:
    """A sensor's or a site's name: letters, digits, dot, dash and underscore, at most 64."""
    if not isinstance(text, str) or not _NAME.fullmatch(text):
        raise LinkError(
            f"A {what} is 1 to 64 letters, digits, dots, dashes or underscores, starting with a letter or "
            f"digit; {_show(text)} is not."
        )
    return text


def valid_host(text: object) -> str:
    """A host name or an IP address a sensor can connect to."""
    if isinstance(text, str) and len(text) <= 253:
        try:
            return str(ipaddress.ip_address(text.strip("[]")))
        except ValueError:
            if _HOSTNAME.fullmatch(text):
                return text.lower()
    raise LinkError(f"{_show(text)} is not a host name or an IP address.")


def host_port(text: str, default_port: int) -> tuple[str, int]:
    """Read HOST, HOST:PORT, [IPv6] or [IPv6]:PORT."""
    text = text.strip()
    host, port = text, default_port
    if text.startswith("["):
        end = text.find("]")
        if end < 0:
            raise LinkError(f"{_show(text)} opens a [ for an IPv6 address and never closes it.")
        host, rest = text[1:end], text[end + 1:]
        if rest:
            if not rest.startswith(":"):
                raise LinkError(f"{_show(text)} has something after the address that is not :PORT.")
            port = _port(rest[1:])
    elif text.count(":") == 1:
        host, _, number = text.partition(":")
        port = _port(number)
    return valid_host(host), port


def _port(text: str) -> int:
    if not text.isdigit() or not 1 <= int(text) <= 65535:
        raise LinkError(f"{_show(text)} is not a port from 1 to 65535.")
    return int(text)


# -- framing ------------------------------------------------------------------
def encode(message: Mapping[str, Any], limit: int = MAX_FRAME) -> bytes:
    body = json.dumps(message, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    if len(body) > limit:
        raise LinkError(f"A {message.get('type')} message of {len(body)} bytes is over the {limit}-byte limit.")
    return HEADER.pack(len(body)) + body


def body_length(header: bytes, limit: int) -> int:
    """How many bytes the frame's body has, refused before reading it when over `limit`."""
    if len(header) != HEADER.size:
        raise LinkError("A frame's length was cut short.")
    length = int(HEADER.unpack(header)[0])
    if not 1 <= length <= limit:
        raise LinkError(f"A frame of {length} bytes is outside the 1 to {limit} allowed here.")
    return length


def _no_constant(name: str) -> Any:
    raise ValueError(f"{name} is not a number")


def decode(body: bytes, expected: frozenset[str]) -> dict[str, Any]:
    """One message, whose type must be one of `expected`."""
    try:
        message = json.loads(body.decode("utf-8"), parse_constant=_no_constant)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise LinkError("A frame was not one JSON object.") from exc
    if not isinstance(message, dict):
        raise LinkError("A frame was not one JSON object.")
    kind = message.get("type")
    if not isinstance(kind, str) or kind not in expected:
        raise LinkError(f"A message of type {_show(kind)} was not expected here.")
    return message


# -- fields -------------------------------------------------------------------
def _text(data: Mapping[str, Any], key: str, limit: int = MAX_FIELD) -> str:
    value = data.get(key)
    if not isinstance(value, str) or len(value) > limit:
        raise LinkError(f"{key} must be text of at most {limit} characters.")
    return value


def _maybe_text(data: Mapping[str, Any], key: str, limit: int = MAX_FIELD) -> str | None:
    return None if data.get(key) is None else _text(data, key, limit)


def _int(data: Mapping[str, Any], key: str, low: int = 0, high: int = 2**53) -> int:
    value = data.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise LinkError(f"{key} must be a whole number from {low} to {high}.")
    return value


def _maybe_int(data: Mapping[str, Any], key: str, low: int = 0, high: int = 2**53) -> int | None:
    return None if data.get(key) is None else _int(data, key, low, high)


def _time(data: Mapping[str, Any], key: str) -> float:
    value = data.get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) \
            or not 0 <= value <= LATEST:
        raise LinkError(f"{key} must be a time in seconds since 1970.")
    return float(value)


def _bool(data: Mapping[str, Any], key: str) -> bool:
    value = data.get(key)
    if not isinstance(value, bool):
        raise LinkError(f"{key} must be true or false.")
    return value


def _texts(data: Mapping[str, Any], key: str, items: int = MAX_LIST, limit: int = MAX_FIELD) -> tuple[str, ...]:
    value = data.get(key, [])
    if not isinstance(value, list) or len(value) > items or \
            not all(isinstance(entry, str) and len(entry) <= limit for entry in value):
        raise LinkError(f"{key} must be a list of at most {items} texts.")
    return tuple(value)


def _object(data: Mapping[str, Any], key: str) -> dict[str, Any]:
    value = data.get(key)
    if not isinstance(value, dict):
        raise LinkError(f"{key} must be an object.")
    return value


def _ident(data: Mapping[str, Any], key: str) -> str:
    value = data.get(key)
    if not isinstance(value, str) or not _IDENT.fullmatch(value):
        raise LinkError(f"{key} must be 8 to 64 letters, digits, dashes or underscores.")
    return value


def _pem(data: Mapping[str, Any], key: str, kind: str, limit: int) -> str:
    value = _text(data, key, limit)
    if not value.startswith(f"-----BEGIN {kind}-----"):
        raise LinkError(f"{key} must be a PEM {kind.lower()}.")
    return value


# -- what a sensor reports ----------------------------------------------------
def alert_body(alert: Alert) -> dict[str, Any]:
    return {"ts": alert.ts, "severity": alert.severity.value, "src": alert.src, "dst": alert.dst,
            "protocol": alert.protocol, "summary": alert.summary, "technique": alert.technique,
            "action": alert.action, "category": alert.category, "key": list(alert.key)}


def read_alert(body: Mapping[str, Any]) -> Alert:
    severity = body.get("severity")
    if not isinstance(severity, str) or severity not in _SEVERITIES:
        raise LinkError(f"{_show(severity)} is not a severity.")
    category = body.get("category")
    if not isinstance(category, str) or category not in CATEGORIES:
        raise LinkError(f"{_show(category)} is not a kind of alert.")
    return Alert(
        ts=_time(body, "ts"),
        severity=Severity(severity),
        src=_text(body, "src"),
        dst=_text(body, "dst"),
        protocol=_text(body, "protocol", 32),
        summary=_text(body, "summary", MAX_TEXT),
        technique=_text(body, "technique", 64),
        action=_text(body, "action", MAX_TEXT),
        category=category,
        key=_texts(body, "key", MAX_KEY),
    )


def asset_body(sighting: Sighting) -> dict[str, Any]:
    return {"address": sighting.address, "first_seen": sighting.first_seen, "last_seen": sighting.last_seen,
            "protocols": sorted(sighting.protocols), "peers": sorted(sighting.peers)[:MAX_PEERS],
            "role": sighting.role, "role_evidence": sighting.role_evidence, "mac": sighting.mac,
            "vendor": sighting.vendor, "identity": sighting.identity}


_IDENTITY = ("vendor", "product", "firmware", "serial")


def read_asset(body: Mapping[str, Any]) -> Sighting:
    role = body.get("role")
    if not isinstance(role, str) or role not in _ROLES:
        raise LinkError(f"{_show(role)} is not a role.")
    identity = None
    if body.get("identity") is not None:
        found = _object(body, "identity")
        identity = {name: _maybe_text(found, name) for name in _IDENTITY} | {"source": _text(found, "source", 64)}
    first, last = _time(body, "first_seen"), _time(body, "last_seen")
    return Sighting(
        address=_text(body, "address", 64),
        first_seen=min(first, last),
        last_seen=max(first, last),
        protocols=frozenset(_texts(body, "protocols", 32, 32)),
        peers=frozenset(_texts(body, "peers", MAX_PEERS, 64)),
        role=role,
        role_evidence=_text(body, "role_evidence", MAX_TEXT),
        mac=_maybe_text(body, "mac", 32),
        vendor=_maybe_text(body, "vendor"),
        identity=identity,
    )


def change_body(change: Change) -> dict[str, Any]:
    return {"ts": change.ts, "kind": change.kind.value, "address": change.address, "summary": change.summary,
            "protocol": change.protocol, "before": change.before, "after": change.after}


def read_change(body: Mapping[str, Any]) -> Change:
    kind = body.get("kind")
    if not isinstance(kind, str) or kind not in _CHANGE_KINDS:
        raise LinkError(f"{_show(kind)} is not a kind of change.")
    return Change(
        ts=_time(body, "ts"),
        kind=ChangeKind(kind),
        address=_text(body, "address", 64),
        summary=_text(body, "summary", MAX_TEXT),
        protocol=_maybe_text(body, "protocol", 32),
        before=_maybe_text(body, "before", 300),
        after=_maybe_text(body, "after", 300),
    )


STAT_COUNTS = ("frames", "bytes", "packets", "alerts", "assets", "deviations")
STAT_LISTS = ("hostile_sources", "observed_operations", "hmi", "plcs")


def read_stats(body: Mapping[str, Any]) -> dict[str, Any]:
    """A sensor's running counters, in the shape of a console monitor run's summary."""
    out: dict[str, Any] = {key: _int(body, key) for key in STAT_COUNTS}
    out["learned_version"] = _maybe_int(body, "learned_version", 1, 2**31)
    out["severity_counts"] = _counts(body, "severity_counts", _SEVERITIES)
    out["technique_counts"] = _counts(body, "technique_counts", None)
    for key in STAT_LISTS:
        out[key] = sorted(set(_texts(body, key)))
    return out


def _counts(body: Mapping[str, Any], key: str, allowed: frozenset[str] | None) -> dict[str, int]:
    value = body.get(key, {})
    if not isinstance(value, dict) or len(value) > MAX_COUNTS:
        raise LinkError(f"{key} must be an object of at most {MAX_COUNTS} counts.")
    out: dict[str, int] = {}
    for name in value:
        if not isinstance(name, str) or len(name) > 64 or (allowed is not None and name not in allowed):
            raise LinkError(f"{key} names {_show(name)}, which it may not.")
        out[name] = _int(value, name)
    return out


@dataclass(frozen=True, slots=True)
class Learned:
    """A matrix a sensor learned because its console asked it to."""

    request: int
    matrix: Matrix
    origin: str
    note: str
    frames: int


def learned_body(request: int, matrix: Matrix, origin: str, note: str, frames: int) -> dict[str, Any]:
    return {"request": request, "matrix": matrix.to_json(), "origin": origin, "note": note, "frames": frames}


def read_learned(body: Mapping[str, Any]) -> Learned:
    if not isinstance(body.get("matrix"), dict):
        raise LinkError("matrix must be an object.")
    return Learned(
        request=_int(body, "request", 1, 2**31),
        matrix=Matrix.from_json(body["matrix"]),  # bounded, and drops what it cannot read
        origin=_text(body, "origin", 200),
        note=_text(body, "note", 500),
        frames=_int(body, "frames"),
    )


_READERS = {"alert": read_alert, "asset": read_asset, "change": read_change, "stats": read_stats,
            "learned": read_learned}


@dataclass(frozen=True, slots=True)
class Item:
    seq: int
    kind: str
    value: Any  # Alert, Sighting, Change, the counters dict, or Learned, by kind


@dataclass(frozen=True, slots=True)
class Events:
    items: list[Item]
    last: int  # the highest item number in the message, kept or not
    rejected: int = 0  # items dropped because they were malformed


def events(items: list[tuple[int, str, dict[str, Any]]]) -> dict[str, Any]:
    return {"type": "events", "items": [{"seq": seq, "kind": kind, "body": body} for seq, kind, body in items]}


def read_events(message: Mapping[str, Any]) -> Events:
    """The items of one events message, numbered strictly upward.

    An item whose body cannot be read is dropped and counted, never raised on:
    one bad item must not stop the rest, nor be resent for ever. Numbers that
    do not count up end the link, because acknowledgement depends on them.
    """
    raw_items = message.get("items")
    if not isinstance(raw_items, list) or not 1 <= len(raw_items) <= MAX_BATCH:
        raise LinkError(f"items must be a list of 1 to {MAX_BATCH} items.")
    kept: list[Item] = []
    rejected = 0
    last = 0
    for raw in raw_items:
        if not isinstance(raw, dict):
            raise LinkError("Each item must be an object.")
        seq = _int(raw, "seq", 1)
        if seq <= last:
            raise LinkError("Item numbers must count up within a message.")
        last = seq
        kind, body = raw.get("kind"), raw.get("body")
        reader = _READERS.get(kind) if isinstance(kind, str) else None
        if reader is None or not isinstance(body, dict):
            rejected += 1
            continue
        try:
            kept.append(Item(seq, str(kind), reader(body)))
        except LinkError:
            rejected += 1
    return Events(kept, last, rejected)


# -- the sensor's own messages -----------------------------------------------
@dataclass(frozen=True, slots=True)
class Hello:
    version: int
    software: str
    session: str  # one `pyscan sensor run`: reconnects within it continue one run
    epoch: str  # one spool: its item numbers mean nothing outside it
    source: str  # what it watches, in words


def hello(software: str, session: str, epoch: str, source: str) -> dict[str, Any]:
    return {"type": "hello", "version": VERSION, "software": software, "session": session, "epoch": epoch,
            "source": source}


def read_hello(message: Mapping[str, Any]) -> Hello:
    version = _int(message, "version", 1, 1000)
    if version != VERSION:
        raise LinkError(f"This console speaks sensor link version {VERSION} and the sensor {version}: "
                        "update the older of the two.")
    return Hello(version, _text(message, "software", 40), _ident(message, "session"), _ident(message, "epoch"),
                 _text(message, "source", 200))


@dataclass(frozen=True, slots=True)
class Status:
    """What a sensor says about itself in each heartbeat."""

    capturing: bool
    frames: int
    spooled: int  # items waiting for the console's acknowledgement
    dropped: int  # items the spool let go because it was full
    learning: int | None = None  # seconds of learning left, when learning
    error: str | None = None  # why it is not capturing, when it is not
    capture_dropped: int | None = None  # frames the capture itself lost, when the backend says
    paused: bool = False  # an administrator paused capture
    bpf: str | None = None  # the capture filter in use

    def to_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {"capturing": self.capturing, "frames": self.frames, "spooled": self.spooled,
                               "dropped": self.dropped, "learning": self.learning, "error": self.error}
        # Sent only when set, so an older console that reads strictly is not handed fields it never knew.
        if self.capture_dropped is not None:
            out["capture_dropped"] = self.capture_dropped
        if self.paused:
            out["paused"] = True
        if self.bpf:
            out["bpf"] = self.bpf
        return out


def heartbeat(status: Status) -> dict[str, Any]:
    return {"type": "heartbeat", "status": status.to_json()}


def read_heartbeat(message: Mapping[str, Any]) -> Status:
    status = _object(message, "status")
    return Status(
        capturing=_bool(status, "capturing"),
        frames=_int(status, "frames"),
        spooled=_int(status, "spooled"),
        dropped=_int(status, "dropped"),
        learning=_maybe_int(status, "learning", 0, LEARN_SECONDS[1]),
        error=_maybe_text(status, "error", 300),
        capture_dropped=_maybe_int(status, "capture_dropped"),
        paused=status.get("paused") is True,
        bpf=_maybe_bpf(status, "bpf"),
    )


def valid_bpf(text: object) -> str:
    """A capture filter as text: printable ASCII, bounded. libpcap compiles it; this keeps it a single line."""
    if not isinstance(text, str) or len(text) > MAX_BPF or any(not 0x20 <= ord(ch) < 0x7F for ch in text):
        raise LinkError(f"A capture filter is one line of printable ASCII, up to {MAX_BPF} characters.")
    return text.strip()


def _maybe_bpf(data: Mapping[str, Any], key: str) -> str | None:
    return None if data.get(key) is None else valid_bpf(data.get(key))


@dataclass(frozen=True, slots=True)
class Command:
    request: int
    action: str
    bpf: str | None = None  # the new filter, for "filter"; empty means capture everything


def command(request: int, action: str, bpf: str | None = None) -> dict[str, Any]:
    message: dict[str, Any] = {"type": "command", "request": request, "action": action}
    if action == "filter":
        message["bpf"] = bpf or ""
    return message


def read_command(message: Mapping[str, Any]) -> Command:
    action = message.get("action")
    if not isinstance(action, str) or action not in COMMANDS:
        raise LinkError(f"A command is one of {', '.join(sorted(COMMANDS))}.")
    bpf = valid_bpf(message.get("bpf")) if action == "filter" else None
    return Command(_int(message, "request", 1, 2**31), action, bpf)


@dataclass(frozen=True, slots=True)
class Done:
    request: int
    ok: bool
    error: str | None = None


def done(request: int, ok: bool, error_text: str | None = None) -> dict[str, Any]:
    return {"type": "done", "request": request, "ok": ok, "error": error_text[:300] if error_text else None}


def read_done(message: Mapping[str, Any]) -> Done:
    return Done(_int(message, "request", 1, 2**31), _bool(message, "ok"), _maybe_text(message, "error", 300))


@dataclass(frozen=True, slots=True)
class Enroll:
    enrollment: int
    secret: str = field(repr=False)
    csr: str = field(repr=False)
    hostname: str = ""


def enroll(enrollment: int, secret: str, csr: str, hostname: str) -> dict[str, Any]:
    return {"type": "enroll", "enrollment": enrollment, "secret": secret, "csr": csr, "hostname": hostname[:253]}


def read_enroll(message: Mapping[str, Any]) -> Enroll:
    secret = message.get("secret")
    if not isinstance(secret, str) or not _SECRET.fullmatch(secret):
        raise LinkError("The enrollment secret is not one this console issues.")
    return Enroll(_int(message, "enrollment", 1, 2**31), secret,
                  _pem(message, "csr", "CERTIFICATE REQUEST", MAX_CSR), _text(message, "hostname", 253))


# -- the console's messages ---------------------------------------------------
@dataclass(frozen=True, slots=True)
class SiteBaseline:
    """The learned baseline a site's sensors watch against."""

    version: int
    matrix: Matrix


def baseline_json(version: int, matrix: Mapping[str, Any]) -> dict[str, Any]:
    return {"version": version, "matrix": dict(matrix)}


def read_site_baseline(data: object) -> SiteBaseline | None:
    if data is None:
        return None
    if not isinstance(data, dict) or not isinstance(data.get("matrix"), dict):
        raise LinkError("baseline must be an object with a version and a matrix, or null.")
    return SiteBaseline(_int(data, "version", 1, 2**31), Matrix.from_json(data["matrix"]))


@dataclass(frozen=True, slots=True)
class Welcome:
    sensor: int
    name: str
    site: str
    last_seq: int  # the highest item number the console holds from this spool
    baseline: SiteBaseline | None
    known: dict[str, Known] = field(default_factory=dict)  # the site's inventory, as changes are measured
    renews: bool = False  # the console signs a renewal over this link; an older one does not


def welcome(sensor: int, name: str, site: str, last_seq: int, baseline: dict[str, Any] | None,
            known: dict[str, Any] | None = None, *, renews: bool = False) -> dict[str, Any]:
    message = {"type": "welcome", "sensor": sensor, "name": name, "site": site, "last_seq": last_seq,
               "baseline": baseline, "known": known or {}}
    if renews:
        message["renews"] = True
    return message


def read_welcome(message: Mapping[str, Any]) -> Welcome:
    return Welcome(_int(message, "sensor", 1, 2**31), valid_name(message.get("name")),
                   valid_name(message.get("site"), "site"), _int(message, "last_seq"),
                   read_site_baseline(message.get("baseline")),
                   known_from_json(message.get("known")),  # bounded, and skips what it cannot read
                   message.get("renews") is True)


def renew(csr: str) -> dict[str, Any]:
    return {"type": "renew", "csr": csr}


def read_renew(message: Mapping[str, Any]) -> str:
    """The certificate request in a renewal, checked for shape; the console checks its signature."""
    return _pem(message, "csr", "CERTIFICATE REQUEST", MAX_CSR)


def renewed(certificate: str) -> dict[str, Any]:
    return {"type": "renewed", "certificate": certificate}


def read_renewed(message: Mapping[str, Any]) -> str:
    return _pem(message, "certificate", "CERTIFICATE", MAX_PEM)


def ack(seq: int) -> dict[str, Any]:
    return {"type": "ack", "seq": seq}


def read_ack(message: Mapping[str, Any]) -> int:
    return _int(message, "seq")


def baseline_message(baseline: dict[str, Any] | None) -> dict[str, Any]:
    return {"type": "baseline", "baseline": baseline}


def read_baseline(message: Mapping[str, Any]) -> SiteBaseline | None:
    return read_site_baseline(message.get("baseline"))


@dataclass(frozen=True, slots=True)
class LearnOrder:
    request: int
    seconds: int
    note: str


def learn(request: int, seconds: int, note: str) -> dict[str, Any]:
    return {"type": "learn", "request": request, "seconds": seconds, "note": note}


def read_learn(message: Mapping[str, Any]) -> LearnOrder:
    low, high = LEARN_SECONDS
    return LearnOrder(_int(message, "request", 1, 2**31), _int(message, "seconds", low, high),
                      _text(message, "note", 500))


@dataclass(frozen=True, slots=True)
class Enrolled:
    sensor: int
    name: str
    site: str
    certificate: str = field(repr=False)
    ca: str = field(repr=False)


def enrolled(sensor: int, name: str, site: str, certificate: str, ca: str) -> dict[str, Any]:
    return {"type": "enrolled", "sensor": sensor, "name": name, "site": site, "certificate": certificate, "ca": ca}


def read_enrolled(message: Mapping[str, Any]) -> Enrolled:
    return Enrolled(_int(message, "sensor", 1, 2**31), valid_name(message.get("name")),
                    valid_name(message.get("site"), "site"),
                    _pem(message, "certificate", "CERTIFICATE", MAX_PEM), _pem(message, "ca", "CERTIFICATE", MAX_PEM))


def error(text: str) -> dict[str, Any]:
    return {"type": "error", "message": text[:300]}


def read_error(message: Mapping[str, Any]) -> str:
    value = message.get("message")
    return value[:300] if isinstance(value, str) else "The console ended the link without saying why."


# -- the enrollment token -----------------------------------------------------
@dataclass(frozen=True, slots=True)
class EnrollmentToken:
    """Everything a sensor needs to enroll once: where, whom to trust, and the one-time secret."""

    host: str
    port: int
    fingerprint: str  # SHA-256 of the console's certificate, lowercase hex
    enrollment: int
    secret: str = field(repr=False)

    def encode(self) -> str:
        data = {"host": self.host, "port": self.port, "fp": self.fingerprint, "id": self.enrollment,
                "secret": self.secret}
        raw = json.dumps(data, separators=(",", ":")).encode("ascii")
        return ENROLLMENT_PREFIX + base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def read_token(text: str) -> EnrollmentToken:
    """The token as `pyscan sensor enroll` reads it: strict, so a mangled paste fails here, in words."""
    text = text.strip()
    if not text.startswith(ENROLLMENT_PREFIX):
        raise LinkError(f"An enrollment token starts with {ENROLLMENT_PREFIX}: copy it again from the console.")
    encoded = text[len(ENROLLMENT_PREFIX):]
    if len(text) > MAX_TOKEN or not re.fullmatch(r"[A-Za-z0-9_-]+", encoded):
        raise LinkError("The enrollment token is damaged: copy it again from the console.")
    try:
        data = json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)).decode("ascii"))
    except (binascii.Error, UnicodeDecodeError, ValueError) as exc:
        raise LinkError("The enrollment token is damaged: copy it again from the console.") from exc
    if not isinstance(data, dict) or set(data) != {"host", "port", "fp", "id", "secret"}:
        raise LinkError("The enrollment token is damaged: copy it again from the console.")
    fingerprint = data["fp"]
    if not isinstance(fingerprint, str) or not _FINGERPRINT.fullmatch(fingerprint):
        raise LinkError("The enrollment token's certificate fingerprint is damaged: copy it again.")
    secret = data["secret"]
    if not isinstance(secret, str) or not _SECRET.fullmatch(secret):
        raise LinkError("The enrollment token's secret is damaged: copy it again from the console.")
    return EnrollmentToken(valid_host(data["host"]), _int(data, "port", 1, 65535), fingerprint,
                           _int(data, "id", 1, 2**31), secret)
