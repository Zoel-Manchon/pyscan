"""The captures on file, and paging through one without ever loading it.

A capture can be gigabytes. The packet list is served a page at a time from
`pcap_reader.open_capture`, which streams; nothing here holds more than one
page of frames, a few open cursors, and a small cache of recently shown frames
for the detail view.

Paging forward is cheap: the cursor for a (capture, filter) pair stays open at
the end of the last page, so "Next" continues where it stopped. Paging back,
or jumping, re-reads from the start, which a streaming reader can do at well
over a million frames a second when it only has to skip them.
"""

from __future__ import annotations

import contextlib
import re
import threading
import time
from collections import OrderedDict
from collections.abc import AsyncIterator, Generator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pyscan.adapters.capture.pcap_reader import open_capture
from pyscan.adapters.output.sanitize import safe_text
from pyscan.domain.ot_detect import OT_PORTS
from pyscan.domain.packet import Packet, decode
from pyscan.server.config import ServerConfig
from pyscan.server.errors import EngineError, Forbidden, NotFound
from pyscan.server.events import EventBus
from pyscan.server.store import Actor, Row, Store

Frame = tuple[float, int, bytes]

MAX_PAGE = 500
MAX_CURSORS = 8  # open (capture, filter) cursors kept for "Next"
FRAME_CACHE = 2000  # recently shown frames kept for the detail view
HEX_LIMIT = 4096  # bytes of a frame shown in the hex view
OT_NAMES = tuple(OT_PORTS.values())
PROTOCOL_CHOICES = ("TCP", "UDP", "ICMP", "ICMPv6", "ARP", "OT", *OT_NAMES)

_NAME = re.compile(r"[^A-Za-z0-9._ -]+")


class CaptureError(EngineError):
    """A capture that cannot be used, explained in one sentence."""


def safe_name(name: str, fallback: str = "capture.pcap") -> str:
    """A display and file name from what a browser sent: no path, no oddities."""
    base = Path(name.replace("\\", "/")).name
    cleaned = _NAME.sub("_", base).strip(" .")[:120]
    return cleaned or fallback


def protocol_of(packet: Packet) -> str:
    """The OT protocol when there is one, otherwise the transport: what a person filters on."""
    if packet.protocol == "TCP":
        for port in (packet.dport, packet.sport):
            if port is not None and port in OT_PORTS:
                return OT_PORTS[port]
    return packet.protocol


@dataclass(frozen=True, slots=True)
class PacketFilter:
    protocol: str | None = None
    host: str | None = None
    port: int | None = None

    def matches(self, packet: Packet) -> bool:
        if self.protocol:
            label = protocol_of(packet)
            if self.protocol == "OT":
                if label not in OT_NAMES:
                    return False
            elif self.protocol not in (label, packet.protocol):
                return False
        if self.host and self.host not in (packet.src, packet.dst):
            return False
        return not (self.port is not None and self.port not in (packet.sport, packet.dport))

    @property
    def active(self) -> bool:
        return bool(self.protocol or self.host or self.port is not None)


def packet_row(number: int, packet: Packet) -> dict[str, Any]:
    """One row of the packet list. Every string is device-controlled, so made inert."""
    return {
        "number": number,
        "ts": packet.ts,
        "protocol": safe_text(protocol_of(packet)),
        "transport": safe_text(packet.protocol),
        "src": safe_text(packet.src) or None,
        "dst": safe_text(packet.dst) or None,
        "sport": packet.sport,
        "dport": packet.dport,
        "length": packet.length,
        "flags": safe_text(packet.flags),
        "info": safe_text(packet.info),
    }


def hex_lines(data: bytes, limit: int = HEX_LIMIT) -> list[dict[str, str]]:
    """A hex dump, 16 bytes a line. The text column shows printable ASCII only."""
    lines = []
    for offset in range(0, min(len(data), limit), 16):
        chunk = data[offset : offset + 16]
        lines.append(
            {
                "offset": f"{offset:04x}",
                "hex": " ".join(f"{byte:02x}" for byte in chunk),
                "text": "".join(chr(byte) if 0x20 <= byte < 0x7F else "." for byte in chunk),
            }
        )
    return lines


class _Cursor:
    """A stream over one capture, positioned after its last matching packet."""

    def __init__(self, path: Path, wanted: PacketFilter) -> None:
        self.frames: Generator[Frame, None, None] = open_capture(path)
        self.wanted = wanted
        self.matched = 0  # matching packets already consumed
        self.number = 0  # packets read, matching or not (1-based numbers)

    def take(self, skip: int, limit: int, keep: Any) -> tuple[list[dict[str, Any]], bool]:
        rows: list[dict[str, Any]] = []
        for ts, linktype, raw in self.frames:
            self.number += 1
            packet = decode(raw, linktype, ts)
            if self.wanted.active and not self.wanted.matches(packet):
                continue
            self.matched += 1
            if self.matched <= skip:
                continue
            keep(self.number, (ts, linktype, raw))
            rows.append(packet_row(self.number, packet))
            if len(rows) == limit:
                return rows, True
        return rows, False

    def close(self) -> None:
        self.frames.close()


class CaptureLibrary:
    def __init__(self, store: Store, config: ServerConfig, bus: EventBus) -> None:
        self._store = store
        self._config = config
        self._bus = bus
        self._lock = threading.Lock()
        self._cursors: OrderedDict[tuple[int, PacketFilter], _Cursor] = OrderedDict()
        self._frames: OrderedDict[tuple[int, int], Frame] = OrderedDict()
        config.captures_dir.mkdir(parents=True, exist_ok=True)

    # -- the list -----------------------------------------------------------
    def list(self) -> list[Row]:
        return [self._public(row) for row in self._store.captures()]

    def get(self, capture_id: int) -> Row:
        row = self._store.capture(capture_id)
        if row is None:
            raise NotFound(f"There is no capture {capture_id}.")
        return row

    def _public(self, row: Row) -> Row:
        out = dict(row)
        out["name"] = safe_text(out["name"])
        out["path"] = safe_text(out["path"]) if self._config.local_paths else None
        out["available"] = Path(row["path"]).is_file()
        return out

    def register(self, path: Path, name: str, origin: str, actor: Actor, run_id: int | None = None) -> Row:
        """Add a file that already exists, after checking it is a capture."""
        try:
            frames = open_capture(path)
        except (ValueError, OSError) as exc:
            raise CaptureError(f"{safe_name(name)} is not a capture pyscan can read: {exc}") from exc
        frames.close()
        row = self._store.add_capture(safe_name(name), path, origin, path.stat().st_size, run_id)
        self._store.audit(actor, "capture.add", safe_name(name), origin=origin, capture_id=row["id"])
        self.count_later(int(row["id"]))
        public = self._public(row)
        self._bus.publish("capture", {"event": "added", "capture": public})
        return public

    def open_path(self, path_text: str, actor: Actor) -> Row:
        """Desktop only: add a capture by where it is on this computer."""
        if not self._config.local_paths:
            raise Forbidden("A served console takes captures by upload, not by path.")
        path = Path(path_text).expanduser()
        if not path.is_file():
            raise CaptureError(f"There is no file at {safe_text(path_text)}.")
        return self.register(path, path.name, "file", actor)

    async def upload(self, name: str, chunks: AsyncIterator[bytes], actor: Actor) -> Row:
        """Stream an upload to disk, never past the size limit, then check it."""
        display = safe_name(name)
        target = self._config.captures_dir / f"upload-{time.time_ns()}-{display}"
        written = 0
        try:
            with target.open("wb") as handle:
                async for chunk in chunks:
                    written += len(chunk)
                    if written > self._config.max_upload:
                        raise CaptureError(
                            f"{display} is larger than the {self._config.max_upload // 1024**2} MiB upload limit."
                        )
                    handle.write(chunk)
            if written == 0:
                raise CaptureError(f"{display} is empty.")
            return self.register(target, display, "upload", actor)
        except BaseException:
            target.unlink(missing_ok=True)
            raise

    def delete(self, capture_id: int, actor: Actor) -> None:
        self._forget(capture_id)
        row = self._store.delete_capture(capture_id)
        if row is None:
            raise NotFound(f"There is no capture {capture_id}.")
        path = Path(row["path"])
        # Only files pyscan made itself are removed; a file opened by path stays where it was.
        if path.parent.resolve() == self._config.captures_dir.resolve():
            path.unlink(missing_ok=True)
        self._store.audit(actor, "capture.delete", row["name"], capture_id=capture_id)
        self._bus.publish("capture", {"event": "deleted", "id": capture_id})

    def count_later(self, capture_id: int) -> None:
        """Count a capture's packets on a thread, then publish the figure."""
        worker = threading.Thread(target=self._count, args=(capture_id,), name=f"count {capture_id}", daemon=True)
        worker.start()

    def _count(self, capture_id: int) -> None:
        row = self._store.capture(capture_id)
        if row is None:
            return
        path = Path(row["path"])
        count = 0
        with contextlib.suppress(ValueError, OSError):
            frames = open_capture(path)
            try:
                for _ in frames:
                    count += 1
            finally:
                frames.close()
        with contextlib.suppress(OSError):
            self._store.set_capture_stats(capture_id, count, path.stat().st_size)
        self._bus.publish("capture", {"event": "counted", "id": capture_id, "packets": count})

    # -- paging -------------------------------------------------------------
    def packets(self, capture_id: int, offset: int, limit: int, wanted: PacketFilter) -> dict[str, Any]:
        path = Path(self.get(capture_id)["path"])
        limit = max(1, min(limit, MAX_PAGE))
        offset = max(0, offset)
        key = (capture_id, wanted)
        with self._lock:
            cursor = self._cursors.pop(key, None)
            if cursor is None or cursor.matched > offset:
                if cursor is not None:
                    cursor.close()
                try:
                    cursor = _Cursor(path, wanted)
                except (ValueError, OSError) as exc:
                    raise CaptureError(f"The capture cannot be read: {exc}") from exc
            try:
                rows, more = cursor.take(offset, limit, lambda number, frame: self._keep(capture_id, number, frame))
            except (ValueError, OSError) as exc:
                cursor.close()
                raise CaptureError(f"The capture cannot be read past packet {cursor.number}: {exc}") from exc
            if more:
                self._cursors[key] = cursor
                while len(self._cursors) > MAX_CURSORS:
                    _key, oldest = self._cursors.popitem(last=False)
                    oldest.close()
            else:
                cursor.close()
        return {"offset": offset, "limit": limit, "items": rows, "more": more}

    def _keep(self, capture_id: int, number: int, frame: Frame) -> None:
        self._frames[(capture_id, number)] = frame
        self._frames.move_to_end((capture_id, number))
        while len(self._frames) > FRAME_CACHE:
            self._frames.popitem(last=False)

    def packet(self, capture_id: int, number: int) -> dict[str, Any]:
        """One packet in full: its decoded fields and its bytes."""
        with self._lock:
            frame = self._frames.get((capture_id, number))
        if frame is None:
            frame = self._find(capture_id, number)
        ts, linktype, raw = frame
        packet = decode(raw, linktype, ts)
        return {
            **packet_row(number, packet),
            "linktype": linktype,
            "ip_version": packet.version,
            "payload_length": len(packet.payload),
            "bytes": len(raw),
            "hex": hex_lines(raw),
            "truncated": len(raw) > HEX_LIMIT,
        }

    def _find(self, capture_id: int, number: int) -> Frame:
        path = Path(self.get(capture_id)["path"])
        if number < 1:
            raise NotFound("Packet numbers start at 1.")
        try:
            frames = open_capture(path)
        except (ValueError, OSError) as exc:
            raise CaptureError(f"The capture cannot be read: {exc}") from exc
        try:
            for index, frame in enumerate(frames, start=1):
                if index == number:
                    return frame
        finally:
            frames.close()
        raise NotFound(f"The capture has no packet {number}.")

    def _forget(self, capture_id: int) -> None:
        with self._lock:
            for key in [key for key in self._cursors if key[0] == capture_id]:
                self._cursors.pop(key).close()
            for frame_key in [key for key in self._frames if key[0] == capture_id]:
                del self._frames[frame_key]

    def close(self) -> None:
        with self._lock:
            for cursor in self._cursors.values():
                cursor.close()
            self._cursors.clear()
            self._frames.clear()
