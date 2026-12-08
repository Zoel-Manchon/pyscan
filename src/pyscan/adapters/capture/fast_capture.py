"""The fast live-capture back end: libpcap on a Rust thread (pyscan-capture).

pyscan stays pure Python. This module only talks to the optional extension
`pyscan_capture`, built from `rust/pyscan_capture` and installed with
`pip install ./rust/pyscan_capture` (the `pyscan[fast]` extra names it). When
the extension is missing, `load()` says so with None and `live_capture` keeps
the back end it always had.

What the extension adds over the pure-Python back ends:

  * one code path on every system: Npcap on Windows, libpcap on macOS and Linux;
  * a BPF filter applied in the kernel, so traffic pyscan does not read is
    never copied up. It defaults to the OT ports the detector reads;
  * a capture thread that holds no GIL, feeding a bounded queue that drops,
    and counts, what a slow consumer cannot take;
  * frames handed over in batches, already shaped as the stream's
    (ts, linktype, bytes) tuples, so the per-packet cost on the Python side
    is the decoder's and little else.

`batch_stream` turns those batches back into the stream every consumer
already reads: `(ts, linktype, raw)` items, and a None heartbeat whenever a
poll passes with nothing to deliver.
"""

from __future__ import annotations

import importlib
from collections.abc import Generator
from pathlib import Path
from types import ModuleType
from typing import Protocol, cast

from pyscan.domain.ot_ports import OT_PORTS, OT_UDP_PORTS

Frame = tuple[float, int, bytes]

MODULE = "pyscan_capture"
# Frames per hand-over. Larger batches cost fewer GIL round trips; this one
# caps what a single batch can hold at 512 x 64 KiB, worst case.
BATCH = 512

NOT_INSTALLED_HINT = (
    "The fast capture back end (pyscan-capture) is not installed. Build it with  "
    "pip install ./rust/pyscan_capture  (needs a Rust toolchain), or use --backend auto."
)
LIBRARY_HINT = (
    "The fast capture back end needs the system capture library: install Npcap on Windows "
    "(npcap.com), or libpcap on Linux (apt install libpcap0.8); macOS has it built in."
)
PRIVILEGE_HINT = (
    "Live capture needs privileges: run as Administrator on Windows (or install Npcap without "
    "'Restrict Npcap driver's access to Administrators only'), as root on macOS, and as root "
    "or with CAP_NET_RAW and CAP_NET_ADMIN on Linux."
)


class BatchCapture(Protocol):
    """What pyscan uses of `pyscan_capture.Capture`."""

    @property
    def linktype(self) -> int: ...

    def next_batch(self, max_frames: int, timeout: float) -> list[Frame] | None: ...

    def stats(self) -> dict[str, int]: ...

    def close(self) -> None: ...


def ot_filters() -> list[str]:
    """The default kernel filter: the OT ports, tagged or untagged.

    The UDP ports are DNP3 over UDP, EtherNet/IP's ListIdentity broadcasts
    and its cyclic I/O. SPAN ports on plant networks often carry 802.1Q tags, and a plain
    `tcp port 502` does not see inside them. The VLAN-aware form comes first;
    on links without VLANs (loopback, Linux "any") libpcap refuses it and the
    plain form is applied instead.
    """
    plain = " or ".join(
        [f"tcp port {port}" for port in OT_PORTS] + [f"udp port {port}" for port in OT_UDP_PORTS]
    )
    return [f"{plain} or (vlan and ({plain}))", plain]


def filters_for(bpf: str | None) -> list[str]:
    """The filters to try, in order: None means the OT default, '' means none."""
    if bpf is None:
        return ot_filters()
    return [bpf] if bpf.strip() else []


def load() -> ModuleType | None:
    """The extension, if it is installed and its capture library loads."""
    try:
        module = importlib.import_module(MODULE)
        module.library_version()
    except (ImportError, OSError):
        return None
    return module


def require() -> ModuleType:
    """The extension, or a RuntimeError saying what to install."""
    try:
        module = importlib.import_module(MODULE)
    except ImportError as exc:
        raise RuntimeError(NOT_INSTALLED_HINT) from exc
    try:
        module.library_version()
    except OSError as exc:
        raise RuntimeError(f"{LIBRARY_HINT} ({exc})") from exc
    return module


def open_live(iface: str | None, poll: float, bpf: str | None = None) -> Generator[Frame | None, None, None]:
    """Open `iface` (or the default device) through the extension, now."""
    module = require()
    try:
        handle = cast(BatchCapture, module.Capture.open_live(iface, filters_for(bpf)))
    except PermissionError as exc:
        raise RuntimeError(f"{PRIVILEGE_HINT} ({exc})") from exc
    except (ValueError, OSError, RuntimeError) as exc:  # no such device, bad filter, driver error
        raise RuntimeError(str(exc)) from exc
    return batch_stream(handle, poll)


def open_offline(path: str | Path, bpf: str | None = "") -> Generator[Frame, None, None]:
    """Read a capture file through libpcap: the benchmark's way in. No heartbeats."""
    handle = cast(BatchCapture, require().Capture.open_offline(str(path), filters_for(bpf)))
    return _offline_stream(handle)


def batch_stream(handle: BatchCapture, poll: float, max_frames: int = BATCH) -> Generator[Frame | None, None, None]:
    """Flatten a batch capture into the frame stream, heartbeats included.

    Closing the stream closes the capture, which stops its thread and
    releases the device. The stream ends when the capture does.
    """
    # Imported here, once per stream: live_capture imports this module.
    from pyscan.adapters.capture.live_capture import normalise

    linktype = handle.linktype
    # Most link types reach the decoder as they are (Ethernet, Linux "any");
    # then a batch is handed on whole. Loopback headers are stripped per frame.
    probe = bytes(range(16))
    as_is = normalise(linktype, probe) == (linktype, probe)
    try:
        while True:
            batch = handle.next_batch(max_frames, poll)
            if batch is None:
                return
            if not batch:
                yield None  # heartbeat: lets the consumer check for a stop
            elif as_is:
                yield from batch
            else:
                for ts, kind, raw in batch:
                    kind, raw = normalise(kind, raw)
                    yield ts, kind, raw
    finally:
        handle.close()


def _offline_stream(handle: BatchCapture) -> Generator[Frame, None, None]:
    for item in batch_stream(handle, poll=1.0):
        if item is not None:  # a file never idles; a pause is the reader catching up
            yield item
