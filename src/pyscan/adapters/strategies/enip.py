"""EtherNet/IP identification strategy — one ListIdentity, nothing else.

SAFETY: SIMULATORS / lab gear you own only. Never against live OT. ListIdentity
is the read-only question every engineering tool asks a CIP device on 44818,
and the answer is the vendor, the product, the revision and the serial number.
This strategy never registers a session, never sends a CIP service, never
reads a tag, and never writes, resets or changes the mode of anything.
"""

from __future__ import annotations

import asyncio
import contextlib
import struct
import time

from pyscan.adapters.strategies.registry import register
from pyscan.domain import enip
from pyscan.domain.models import PortResult, PortState

MAX_REPLY = 4096  # a ListIdentity reply is about 60 bytes; refuse to buffer more


@register("enip")
class EnipScan:
    name = "enip"

    def __init__(self, **_ignored: object) -> None:
        pass

    async def scan_port(self, host: str, port: int, timeout: float) -> PortResult:
        start = time.perf_counter()
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        except TimeoutError:
            return PortResult(port, PortState.FILTERED)
        except ConnectionRefusedError:
            latency = (time.perf_counter() - start) * 1000
            return PortResult(port, PortState.CLOSED, latency_ms=latency)
        except OSError:
            return PortResult(port, PortState.FILTERED)

        latency = (time.perf_counter() - start) * 1000
        banner = await self._identify(reader, writer, timeout)

        writer.close()
        with contextlib.suppress(OSError):
            await writer.wait_closed()
        return PortResult(port, PortState.OPEN, latency_ms=latency, banner=banner)

    @staticmethod
    async def _identify(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, timeout: float) -> str | None:
        try:
            writer.write(enip.build_list_identity())
            await writer.drain()
            header = await asyncio.wait_for(reader.readexactly(enip.HEADER_SIZE), timeout=timeout)
            command, length = struct.unpack_from("<HH", header)
            if command != enip.LIST_IDENTITY or length > MAX_REPLY:
                return None
            body = await asyncio.wait_for(reader.readexactly(length), timeout=timeout)
        except (TimeoutError, OSError, asyncio.IncompleteReadError):
            return None
        messages = enip.parse_messages(header + body)
        identity = messages[0].identity if messages else None
        return enip.describe(identity) or "EtherNet/IP"
