"""Live capture without a live network: the parts that are pure, and a fake scapy.

The real thing needs root and a capture driver, which CI does not have. What
can be checked anywhere is everything around the driver: link types are mapped
to what the decoder reads, a callback-driven sniffer becomes a stream with
heartbeats, closing the stream stops the sniffer and releases the socket, and
every way of failing to open a capture raises a RuntimeError the CLI can print.
"""

from __future__ import annotations

import socket
import struct
import sys
import threading
import types

import pytest

from pyscan.adapters.capture import live_capture as live
from pyscan.domain.packet import LINKTYPE_ETHERNET, LINKTYPE_LINUX_SLL, LINKTYPE_RAW, decode

_TCP = struct.pack(">HHIIBBHHH", 1111, 502, 0, 0, 0x50, 0x02, 0, 0, 0)
@pytest.fixture(autouse=True)
def _without_the_fast_back_end(monkeypatch):
    """These tests are about the pure-Python back ends, extension or not.

    With `pyscan-capture` installed, "auto" would pick it; hiding it keeps
    each test on the back end it names. test_fast_capture.py covers the rest.
    """
    monkeypatch.setitem(sys.modules, "pyscan_capture", None)


IP_PACKET = struct.pack(
    ">BBHHHBBH4s4s", 0x45, 0, 20 + len(_TCP), 0, 0, 64, 6, 0,
    socket.inet_aton("1.1.1.1"), socket.inet_aton("2.2.2.2"),
) + _TCP


def test_loopback_frames_lose_their_family_header():
    assert live.normalise(live.LINKTYPE_NULL, b"\x02\x00\x00\x00IP") == (LINKTYPE_RAW, b"IP")
    assert live.normalise(live.LINKTYPE_LOOP, b"\x00\x00\x00\x02IP") == (LINKTYPE_RAW, b"IP")


def test_other_link_types_pass_through_or_default_to_ethernet():
    assert live.normalise(12, b"IP") == (LINKTYPE_RAW, b"IP")
    assert live.normalise(LINKTYPE_LINUX_SLL, b"x") == (LINKTYPE_LINUX_SLL, b"x")
    assert live.normalise(None, b"x") == (LINKTYPE_ETHERNET, b"x")


def test_a_callback_sniffer_becomes_a_stream_with_heartbeats():
    stopped = threading.Event()

    def start(deliver):
        threading.Thread(target=lambda: deliver((1.0, LINKTYPE_RAW, b"one")), daemon=True).start()
        return stopped.set

    stream = live.queue_stream(start, poll=0.05)
    items = [next(stream) for _ in range(3)]
    assert (1.0, LINKTYPE_RAW, b"one") in items
    assert None in items  # nothing else arrived: heartbeats
    stream.close()
    assert stopped.is_set()  # closing the stream stopped the sniffer


def test_a_full_queue_drops_packets_instead_of_growing():
    def start(deliver):
        for i in range(10):
            deliver((float(i), LINKTYPE_RAW, b"x"))
        return lambda: None

    stream = live.queue_stream(start, poll=0.01, max_queued=3)
    frames = []
    for item in stream:
        if item is None:
            break
        frames.append(item)
    stream.close()
    assert [ts for ts, _, _ in frames] == [0.0, 1.0, 2.0]


# --------------------------------------------------------------------------
# the scapy back end, against a stand-in for scapy
# --------------------------------------------------------------------------
class FakeSocket:
    def __init__(self) -> None:
        self.closed = False

    def close(self) -> None:
        self.closed = True


class FakePacket:
    def __init__(self, original: bytes, time: float) -> None:
        self.original = original
        self.time = time


class FakeSniffer:
    last: FakeSniffer | None = None

    def __init__(self, opened_socket, store, prn) -> None:
        self.prn = prn
        self.stopped = False
        FakeSniffer.last = self

    def start(self) -> None:
        loopback = b"\x02\x00\x00\x00" + IP_PACKET
        threading.Thread(target=lambda: self.prn(FakePacket(loopback, 1_700_000_000.0)), daemon=True).start()

    def stop(self) -> None:
        self.stopped = True


def fake_scapy(monkeypatch, listen):
    config = types.ModuleType("scapy.config")
    config.conf = types.SimpleNamespace(
        L2listen=listen, l2types=types.SimpleNamespace(layer2num={FakePacket: live.LINKTYPE_NULL})
    )
    sendrecv = types.ModuleType("scapy.sendrecv")
    sendrecv.AsyncSniffer = FakeSniffer
    monkeypatch.setitem(sys.modules, "scapy", types.ModuleType("scapy"))
    monkeypatch.setitem(sys.modules, "scapy.config", config)
    monkeypatch.setitem(sys.modules, "scapy.sendrecv", sendrecv)


def test_scapy_frames_arrive_decodable_and_closing_releases_everything(monkeypatch):
    sock = FakeSocket()
    fake_scapy(monkeypatch, listen=lambda **_: sock)

    stream = live._scapy_stream(None, poll=0.05)
    frame = next(item for item in stream if item is not None)
    ts, linktype, raw = frame
    assert ts == 1_700_000_000.0 and linktype == LINKTYPE_RAW
    assert decode(raw, linktype, ts).src == "1.1.1.1"

    stream.close()
    assert FakeSniffer.last is not None and FakeSniffer.last.stopped
    assert sock.closed


def test_a_capture_that_cannot_open_says_why_at_once(monkeypatch):
    def refuse(**_):
        raise PermissionError("Npcap is restricted to administrators")

    fake_scapy(monkeypatch, listen=refuse)
    with pytest.raises(RuntimeError, match="Administrator.*restricted to administrators"):
        live._scapy_stream("Ethernet", poll=0.05)


def test_without_scapy_the_hint_says_what_to_install(monkeypatch):
    monkeypatch.setitem(sys.modules, "scapy.config", None)  # import now fails
    with pytest.raises(RuntimeError, match=r"pyscan\[live\]"):
        live._scapy_stream(None, poll=0.05)


def test_without_af_packet_live_capture_goes_through_scapy(monkeypatch):
    monkeypatch.setattr(live, "_AF_PACKET", None)
    fake_scapy(monkeypatch, listen=lambda **_: FakeSocket())
    stream = live.live_capture(None, poll=0.05)
    assert next(item for item in stream if item is not None)[1] == LINKTYPE_RAW
    stream.close()


# --------------------------------------------------------------------------
# the AF_PACKET back end, against a stand-in socket (so it runs on any OS)
# --------------------------------------------------------------------------
class FakeRawSocket:
    def __init__(self, frames: list[bytes], bind_error: OSError | None = None) -> None:
        self.frames = frames
        self.bind_error = bind_error
        self.bound: tuple[str, int] | None = None
        self.timeout: float | None = None
        self.closed = False

    def bind(self, address: tuple[str, int]) -> None:
        if self.bind_error:
            raise self.bind_error
        self.bound = address

    def settimeout(self, timeout: float) -> None:
        self.timeout = timeout

    def recvfrom(self, _size: int) -> tuple[bytes, tuple[str, int]]:
        if self.frames:
            return self.frames.pop(0), ("eth0", 0)
        raise TimeoutError

    def close(self) -> None:
        self.closed = True


def af_packet(monkeypatch, opens):
    """Pretend this is Linux; `opens` is what socket.socket() returns or raises."""

    def make(*_args):
        if isinstance(opens, BaseException):
            raise opens
        return opens

    monkeypatch.setattr(live, "_AF_PACKET", 17)
    monkeypatch.setattr(live.socket, "socket", make)


def test_af_packet_without_root_fails_at_once(monkeypatch):
    af_packet(monkeypatch, PermissionError("Operation not permitted"))
    with pytest.raises(RuntimeError, match="root"):
        live.live_capture("eth0")


def test_af_packet_on_a_missing_interface_names_it_and_lets_go(monkeypatch):
    sock = FakeRawSocket([], bind_error=OSError("No such device"))
    af_packet(monkeypatch, sock)
    with pytest.raises(RuntimeError, match="'eth9'.*No such device"):
        live.live_capture("eth9")
    assert sock.closed


def test_af_packet_streams_frames_then_heartbeats_and_closes(monkeypatch):
    sock = FakeRawSocket([b"frame"])
    af_packet(monkeypatch, sock)
    stream = live.live_capture("eth0", poll=0.5)
    assert sock.bound == ("eth0", 0) and sock.timeout == 0.5
    _ts, linktype, raw = next(stream)
    assert (linktype, raw) == (LINKTYPE_ETHERNET, b"frame")
    assert next(stream) is None  # quiet wire: a heartbeat, not a hang
    stream.close()
    assert sock.closed
