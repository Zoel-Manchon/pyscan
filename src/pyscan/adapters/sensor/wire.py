"""Reading and writing sensor-link frames on asyncio streams.

The format and every check on it are in `domain.sensor_link`; this module only
moves the bytes, with a time limit on every read so a peer that goes quiet in
the middle of a frame cannot hold a connection open for ever.
"""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Mapping
from typing import Any

from pyscan.domain import sensor_link
from pyscan.domain.sensor_link import LinkError


async def read_message(
    reader: asyncio.StreamReader, expected: frozenset[str], *, limit: int, timeout: float
) -> dict[str, Any]:
    """One message of an expected type, or LinkError, TimeoutError or IncompleteReadError."""
    header = await asyncio.wait_for(reader.readexactly(sensor_link.HEADER.size), timeout=timeout)
    length = sensor_link.body_length(header, limit)
    body = await asyncio.wait_for(reader.readexactly(length), timeout=timeout)
    return sensor_link.decode(body, expected)


async def send(writer: asyncio.StreamWriter, message: Mapping[str, Any], *, limit: int = sensor_link.MAX_FRAME,
               timeout: float = 30.0) -> None:
    writer.write(sensor_link.encode(message, limit))
    await asyncio.wait_for(writer.drain(), timeout=timeout)


async def close(writer: asyncio.StreamWriter) -> None:
    writer.close()
    with contextlib.suppress(OSError, TimeoutError, LinkError):
        await asyncio.wait_for(writer.wait_closed(), timeout=2.0)


LINK_ERRORS = (OSError, TimeoutError, LinkError, asyncio.IncompleteReadError, EOFError)


def describe(exc: BaseException) -> str:
    """One phrase for why a link failed, for a status line or a log."""
    if isinstance(exc, asyncio.IncompleteReadError):
        return "the other end closed the link"
    if isinstance(exc, TimeoutError):
        return "no answer in time"
    if isinstance(exc, ConnectionRefusedError):
        return "nothing is listening there"
    if isinstance(exc, LinkError):
        return str(exc).rstrip(".")
    text = getattr(exc, "strerror", None) or str(exc) or type(exc).__name__
    return str(text).rstrip(".")
