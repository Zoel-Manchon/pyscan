"""Live packet capture, on Linux, Windows and macOS.

The live counterpart to pcap_reader: same output shape — a stream of
(timestamp, linktype, raw_bytes) — so anything that consumes captures (the
table, the TUIs, the detector) doesn't care whether frames come from a file or
the wire.

Three back ends. `live_capture` picks the best one present, or the one asked for:

  * rust: libpcap on a Rust thread, through the optional `pyscan-capture`
    extension (see fast_capture). Npcap on Windows, libpcap on macOS and
    Linux, with a kernel BPF filter that defaults to the OT ports. Chosen
    first whenever the extension is installed and its library loads.
  * af_packet: Linux, straight from the standard library. Needs root (or
    CAP_NET_RAW).
  * scapy: Windows and macOS, over the system's capture library — Npcap on
    Windows, BPF/libpcap on macOS. scapy is optional (`pip install
    'pyscan[live]'`); Npcap is a separate install from npcap.com. Needs
    Administrator on Windows (unless Npcap was installed for all users) and
    root on macOS.

Without the extension, the choice is what it always was: AF_PACKET on Linux,
scapy elsewhere, with no filter.

`live_capture` opens the capture before it returns, so a missing privilege or
library raises right there, where the CLI can explain it, rather than inside a
TUI worker after the screen is already up. While nothing arrives the stream
yields None every `poll` seconds: a heartbeat, so a consumer can notice a stop
request instead of blocking for ever on a quiet network.
"""

from __future__ import annotations

import contextlib
import logging
import queue
import socket
import time
from collections.abc import Callable, Generator, Iterator
from typing import Any

from pyscan.adapters.capture import fast_capture
from pyscan.domain.packet import LINKTYPE_ETHERNET, LINKTYPE_RAW

Frame = tuple[float, int, bytes]
FrameStream = Iterator[Frame | None]

_ETH_P_ALL = 0x0003
_AF_PACKET: int | None = getattr(socket, "AF_PACKET", None)  # Linux only

# Link types scapy can hand over that the decoder does not read directly.
LINKTYPE_NULL = 0  # BSD/Npcap loopback: a 4-byte address-family header, then IP
LINKTYPE_LOOP = 108  # OpenBSD loopback: the same header, in network byte order
_RAW_ALIASES = (12, 14)  # DLT_RAW, as some platforms number it

# A consumer that falls behind loses the newest packets, never memory.
MAX_QUEUED = 10_000

BACKENDS = ("auto", "rust", "af_packet", "scapy")

_LINUX_HINT = (
    "Live capture on Linux needs root (or CAP_NET_RAW). Try: sudo .venv/bin/pyscan ... "
    "Or read a capture instead: pyscan sniff capture.pcap"
)
_SCAPY_HINT = (
    "Live capture on this system goes through scapy and the system capture library. "
    "Install scapy with  pip install 'pyscan[live]', install Npcap on Windows (npcap.com), "
    "and run as Administrator (root on macOS). Or read a capture instead: pyscan sniff capture.pcap"
)


def live_capture(
    iface: str | None = None,
    poll: float = 0.3,
    *,
    bpf: str | None = None,
    backend: str = "auto",
) -> FrameStream:
    """Open a live capture now; return the stream of its frames and heartbeats.

    `bpf` is a kernel capture filter. None means the back end's default: the
    OT ports for rust, nothing for the others. '' captures everything.
    `backend` is one of BACKENDS; "auto" takes rust when it is installed.
    """
    chosen = choose_backend(backend, bpf)
    if chosen == "rust":
        return fast_capture.open_live(iface, poll, bpf)
    if chosen == "af_packet":
        return _af_packet_stream(_open_af_packet(iface, poll))
    return _scapy_stream(iface, poll, bpf)


def choose_backend(backend: str = "auto", bpf: str | None = None) -> str:
    """The back end `live_capture` will use, or a RuntimeError saying why none fits."""
    if backend not in BACKENDS:
        raise RuntimeError(f"Unknown capture back end {backend!r}: choose one of {', '.join(BACKENDS)}.")
    if backend == "auto":
        if fast_capture.load() is not None:
            return "rust"
        backend = "af_packet" if _AF_PACKET is not None else "scapy"
    if backend == "af_packet" and _AF_PACKET is None:
        raise RuntimeError("The af_packet back end exists only on Linux: choose auto, rust or scapy.")
    if backend == "af_packet" and bpf:
        raise RuntimeError(
            "AF_PACKET cannot apply a capture filter: drop --bpf, or install the fast back end "
            "(pip install ./rust/pyscan_capture) and use --backend rust."
        )
    return backend


# ---------------------------------------------------------------------------
# Linux: AF_PACKET
# ---------------------------------------------------------------------------
def _open_af_packet(iface: str | None, poll: float) -> socket.socket:
    if _AF_PACKET is None:
        raise RuntimeError(_LINUX_HINT)
    try:
        sock = socket.socket(_AF_PACKET, socket.SOCK_RAW, socket.htons(_ETH_P_ALL))
    except OSError as exc:  # PermissionError included
        raise RuntimeError(_LINUX_HINT) from exc
    if iface:
        try:
            sock.bind((iface, 0))
        except OSError as exc:
            sock.close()
            raise RuntimeError(f"Cannot capture on {iface!r}: {exc}") from exc
    sock.settimeout(poll)
    return sock


def _af_packet_stream(sock: socket.socket) -> Generator[Frame | None, None, None]:
    try:
        while True:
            try:
                data, _addr = sock.recvfrom(65535)
            except TimeoutError:
                yield None  # heartbeat: lets the consumer check for a stop
                continue
            yield time.time(), LINKTYPE_ETHERNET, data
    finally:
        sock.close()


# ---------------------------------------------------------------------------
# Windows and macOS: scapy over Npcap / libpcap
# ---------------------------------------------------------------------------
def normalise(linktype: int | None, raw: bytes) -> tuple[int, bytes]:
    """Turn what a capture library hands over into a link type the decoder reads.

    Both libpcap back ends (scapy's and the Rust core's) go through here.
    """
    if linktype in (LINKTYPE_NULL, LINKTYPE_LOOP):
        return LINKTYPE_RAW, raw[4:]
    if linktype in _RAW_ALIASES:
        return LINKTYPE_RAW, raw
    if linktype is None:
        return LINKTYPE_ETHERNET, raw
    return linktype, raw


def queue_stream(
    start: Callable[[Callable[[Frame], None]], Callable[[], None]],
    poll: float,
    max_queued: int = MAX_QUEUED,
) -> Generator[Frame | None, None, None]:
    """Bridge a callback-driven sniffer (it calls us, on its own thread) to a stream.

    `start(deliver)` begins capturing, calls `deliver(frame)` for each packet,
    and returns a function that stops it. The stop runs when the stream is
    closed, so a consumer that stops reading also stops the capture.
    """
    frames: queue.Queue[Frame] = queue.Queue(maxsize=max_queued)

    def deliver(frame: Frame) -> None:
        with contextlib.suppress(queue.Full):
            frames.put_nowait(frame)

    stop = start(deliver)
    try:
        while True:
            try:
                yield frames.get(timeout=poll)
            except queue.Empty:
                yield None  # heartbeat
    finally:
        stop()


def _scapy_stream(iface: str | None, poll: float, bpf: str | None = None) -> FrameStream:
    try:
        from scapy.config import conf
        from scapy.sendrecv import AsyncSniffer
    except ImportError as exc:
        raise RuntimeError(_SCAPY_HINT) from exc

    # scapy logs its own warnings to stderr ("Unable to guess datalink type"),
    # which would print across a TUI. pyscan reports failures itself.
    for name in ("scapy.runtime", "scapy.loading"):
        logging.getLogger(name).setLevel(logging.ERROR)

    options: dict[str, str] = {}
    if iface:
        options["iface"] = iface
    if bpf:  # only when asked for: without --bpf, scapy captures what it always did
        options["filter"] = bpf
    try:
        sock = conf.L2listen(**options)
    except Exception as exc:  # scapy raises its own Scapy_Exception, OSError, PermissionError
        raise RuntimeError(f"{_SCAPY_HINT} (scapy said: {exc})") from exc

    layer_to_linktype: dict[Any, int] = getattr(conf.l2types, "layer2num", {})

    def to_frame(pkt: Any) -> Frame:
        raw = getattr(pkt, "original", None) or bytes(pkt)  # the bytes as received
        linktype, data = normalise(layer_to_linktype.get(type(pkt)), raw)
        return float(pkt.time), linktype, data

    def start(deliver: Callable[[Frame], None]) -> Callable[[], None]:
        sniffer = AsyncSniffer(opened_socket=sock, store=False, prn=lambda pkt: deliver(to_frame(pkt)))
        sniffer.start()

        def stop() -> None:
            with contextlib.suppress(Exception):  # stopping a sniffer that already died
                sniffer.stop()
            with contextlib.suppress(Exception):
                sock.close()

        return stop

    return queue_stream(start, poll)
