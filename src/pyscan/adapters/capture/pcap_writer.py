"""Write frames to a classic .pcap file — the mirror image of pcap_reader.

Small on purpose: the traffic generator that builds practice captures needs to
produce a real, Wireshark-openable file, and that is 24 bytes of global header
plus 16 bytes per record. Having it here means the OT lab no longer pulls in
scapy just to write a pcap.

`PcapWriter` writes one record at a time, for a live recording that must never
hold the capture in memory; `write_pcap` writes a whole iterable through it.
"""

from __future__ import annotations

import struct
from collections.abc import Iterable
from pathlib import Path
from types import TracebackType
from typing import BinaryIO

from pyscan.domain.packet import LINKTYPE_ETHERNET

_MAGIC_USEC_LE = 0xA1B2C3D4
_SNAPLEN = 65535
HEADER_BYTES = 24
RECORD_HEADER_BYTES = 16


class PcapWriter:
    """An open .pcap file that takes one frame at a time."""

    def __init__(self, path: str | Path, linktype: int = LINKTYPE_ETHERNET) -> None:
        self.path = Path(path)
        self.linktype = linktype
        self.count = 0
        self.size = HEADER_BYTES
        self._handle: BinaryIO = self.path.open("wb")
        self._handle.write(struct.pack("<IHHiIII", _MAGIC_USEC_LE, 2, 4, 0, 0, _SNAPLEN, linktype))

    def write(self, ts: float, frame: bytes) -> None:
        seconds = int(ts)
        micros = int(round((ts - seconds) * 1_000_000))
        if micros >= 1_000_000:  # rounding can tip over a whole second
            seconds += 1
            micros -= 1_000_000
        self._handle.write(struct.pack("<IIII", seconds, micros, len(frame), len(frame)))
        self._handle.write(frame)
        self.count += 1
        self.size += RECORD_HEADER_BYTES + len(frame)

    def close(self) -> None:
        self._handle.close()

    def __enter__(self) -> PcapWriter:
        return self

    def __exit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        self.close()


def write_pcap(
    path: str | Path,
    frames: Iterable[tuple[float, bytes]],
    linktype: int = LINKTYPE_ETHERNET,
) -> int:
    """Write (timestamp, frame bytes) pairs as a little-endian microsecond pcap.

    Returns the number of records written.
    """
    with PcapWriter(path, linktype) as writer:
        for ts, frame in frames:
            writer.write(ts, frame)
        return writer.count
