"""The fast back end, against a stand-in for the Rust extension.

Everything pyscan does around `pyscan_capture` is checked here without it
being built: which back end `live_capture` picks, how batches become the frame
stream (heartbeats, link types, the end), that closing the stream closes the
capture, which filter is asked for, and that every way of failing to open
becomes one RuntimeError the CLI can print. The real extension is exercised in
test_fast_capture_integration.py, which skips where it is not installed.
"""

from __future__ import annotations

import sys
import types

import pytest

from pyscan.adapters.capture import fast_capture as fast
from pyscan.adapters.capture import live_capture as live
from pyscan.domain.packet import LINKTYPE_ETHERNET, LINKTYPE_RAW

OT_PLAIN = (
    "tcp port 502 or tcp port 2404 or tcp port 102 or tcp port 20000 or tcp port 44818"
    " or udp port 20000 or udp port 44818 or udp port 2222"
)


class FakeCapture:
    """A `pyscan_capture.Capture` that replays scripted batches, then ends."""

    def __init__(self, batches: list[object], linktype: int = LINKTYPE_ETHERNET) -> None:
        self.batches = list(batches)
        self.linktype = linktype
        self.closed = False
        self.asked: list[tuple[int, float]] = []

    def next_batch(self, max_frames: int, timeout: float) -> list[tuple[float, int, bytes]] | None:
        self.asked.append((max_frames, timeout))
        if not self.batches:
            return None
        item = self.batches.pop(0)
        if isinstance(item, Exception):
            raise item
        assert isinstance(item, list)
        return [(ts, self.linktype, raw) for ts, raw in item]  # the extension fills in the link type

    def stats(self) -> dict[str, int]:
        return {"captured": 0}

    def close(self) -> None:
        self.closed = True


class Fake:
    """Installs a stand-in `pyscan_capture` module and records how it was used."""

    def __init__(
        self,
        monkeypatch: pytest.MonkeyPatch,
        batches: list[object] | None = None,
        linktype: int = LINKTYPE_ETHERNET,
        open_error: Exception | None = None,
        library_error: Exception | None = None,
    ) -> None:
        self.handle = FakeCapture(batches or [], linktype)
        self.opened: list[tuple[str, object, list[str]]] = []
        fake = self

        def library_version() -> str:
            if library_error is not None:
                raise library_error
            return "libpcap version 1.10.4 (stand-in)"

        class Capture:
            @staticmethod
            def open_live(device: str | None, filters: list[str]) -> FakeCapture:
                fake.opened.append(("live", device, filters))
                if open_error is not None:
                    raise open_error
                return fake.handle

            @staticmethod
            def open_offline(path: str, filters: list[str]) -> FakeCapture:
                fake.opened.append(("offline", path, filters))
                return fake.handle

        module = types.ModuleType(fast.MODULE)
        module.library_version = library_version  # type: ignore[attr-defined]
        module.Capture = Capture  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, fast.MODULE, module)


def no_extension(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, fast.MODULE, None)  # the import now fails


# --------------------------------------------------------------------------
# the default filter
# --------------------------------------------------------------------------
def test_the_default_filter_is_the_ot_ports_vlan_tagged_first():
    assert fast.ot_filters() == [f"{OT_PLAIN} or (vlan and ({OT_PLAIN}))", OT_PLAIN]


def test_no_bpf_means_the_ot_default_an_empty_one_means_everything():
    assert fast.filters_for(None) == fast.ot_filters()
    assert fast.filters_for("") == []
    assert fast.filters_for("  ") == []
    assert fast.filters_for("udp port 20000") == ["udp port 20000"]


# --------------------------------------------------------------------------
# choosing a back end
# --------------------------------------------------------------------------
def test_auto_takes_the_rust_core_when_it_is_installed(monkeypatch):
    Fake(monkeypatch)
    monkeypatch.setattr(live, "_AF_PACKET", 17)
    assert live.choose_backend() == "rust"


def test_auto_keeps_todays_back_end_without_the_extension(monkeypatch):
    no_extension(monkeypatch)
    monkeypatch.setattr(live, "_AF_PACKET", 17)
    assert live.choose_backend() == "af_packet"
    monkeypatch.setattr(live, "_AF_PACKET", None)
    assert live.choose_backend() == "scapy"


def test_auto_passes_over_an_extension_whose_library_is_missing(monkeypatch):
    Fake(monkeypatch, library_error=FileNotFoundError("libpcap could not be loaded"))
    monkeypatch.setattr(live, "_AF_PACKET", None)
    assert live.choose_backend() == "scapy"


def test_an_unknown_back_end_is_refused_with_the_choices(monkeypatch):
    with pytest.raises(RuntimeError, match="auto, rust, af_packet, scapy"):
        live.choose_backend("pf_ring")


def test_af_packet_is_refused_off_linux_and_with_a_filter(monkeypatch):
    monkeypatch.setattr(live, "_AF_PACKET", None)
    with pytest.raises(RuntimeError, match="only on Linux"):
        live.choose_backend("af_packet")
    monkeypatch.setattr(live, "_AF_PACKET", 17)
    with pytest.raises(RuntimeError, match="cannot apply a capture filter"):
        live.choose_backend("af_packet", bpf="tcp port 502")
    assert live.choose_backend("af_packet", bpf="") == "af_packet"


def test_auto_with_a_filter_and_no_extension_on_linux_says_what_to_do(monkeypatch):
    no_extension(monkeypatch)
    monkeypatch.setattr(live, "_AF_PACKET", 17)
    with pytest.raises(RuntimeError, match="--backend rust"):
        live.live_capture("eth0", bpf="tcp port 502")


def test_asking_for_rust_without_it_says_how_to_build_it(monkeypatch):
    no_extension(monkeypatch)
    with pytest.raises(RuntimeError, match=r"pip install \./rust/pyscan_capture"):
        live.live_capture(None, backend="rust")


def test_asking_for_rust_without_libpcap_says_what_to_install(monkeypatch):
    Fake(monkeypatch, library_error=FileNotFoundError("tried wpcap.dll"))
    with pytest.raises(RuntimeError, match=r"Npcap.*tried wpcap\.dll"):
        live.live_capture(None, backend="rust")


# --------------------------------------------------------------------------
# the stream: batches flattened, heartbeats, link types, the end
# --------------------------------------------------------------------------
def test_batches_become_the_frame_stream_with_heartbeats(monkeypatch):
    fake = Fake(monkeypatch, batches=[[(1.0, b"a"), (2.0, b"b")], [], [(3.0, b"c")]])
    stream = live.live_capture("eth0", poll=0.25)
    assert list(stream) == [
        (1.0, LINKTYPE_ETHERNET, b"a"),
        (2.0, LINKTYPE_ETHERNET, b"b"),
        None,  # an empty batch: nothing arrived this poll
        (3.0, LINKTYPE_ETHERNET, b"c"),
    ]
    assert fake.handle.asked[0] == (fast.BATCH, 0.25)
    assert fake.handle.closed  # the capture ended: the device is released


def test_the_device_and_the_default_filter_are_what_is_opened(monkeypatch):
    fake = Fake(monkeypatch)
    live.live_capture("Ethernet")
    live.live_capture(None, bpf="")
    live.live_capture(None, bpf="udp")
    assert fake.opened == [
        ("live", "Ethernet", fast.ot_filters()),
        ("live", None, []),
        ("live", None, ["udp"]),
    ]


def test_loopback_frames_lose_their_family_header_on_the_rust_path_too(monkeypatch):
    Fake(monkeypatch, batches=[[(1.0, b"\x02\x00\x00\x00IP")]], linktype=live.LINKTYPE_NULL)
    assert next(live.live_capture(None)) == (1.0, LINKTYPE_RAW, b"IP")


def test_closing_the_stream_early_closes_the_capture(monkeypatch):
    fake = Fake(monkeypatch, batches=[[(1.0, b"a"), (2.0, b"b")]])
    stream = live.live_capture(None)
    assert next(stream) == (1.0, LINKTYPE_ETHERNET, b"a")
    stream.close()
    assert fake.handle.closed


def test_a_capture_that_fails_part_way_raises_and_still_lets_go(monkeypatch):
    fake = Fake(monkeypatch, batches=[[(1.0, b"a")], RuntimeError("Capture on eth0 failed: interface went down")])
    stream = live.live_capture(None)
    assert next(stream) == (1.0, LINKTYPE_ETHERNET, b"a")
    with pytest.raises(RuntimeError, match="went down"):
        next(stream)
    assert fake.handle.closed


def test_offline_reading_skips_the_pauses(monkeypatch):
    fake = Fake(monkeypatch, batches=[[(1.0, b"a")], [], [(2.0, b"b")]])
    assert list(fast.open_offline("lab.pcap")) == [(1.0, LINKTYPE_ETHERNET, b"a"), (2.0, LINKTYPE_ETHERNET, b"b")]
    assert fake.opened == [("offline", "lab.pcap", [])]
    assert fake.handle.closed


# --------------------------------------------------------------------------
# failing to open: one sentence, at once
# --------------------------------------------------------------------------
def test_no_privilege_says_how_to_run_it(monkeypatch):
    Fake(monkeypatch, open_error=PermissionError("eth0: socket: Operation not permitted"))
    with pytest.raises(RuntimeError, match=r"Administrator.*Operation not permitted"):
        live.live_capture("eth0")


@pytest.mark.parametrize(
    "error",
    [
        ValueError('No capture device "eth9" (No such device exists); available: eth0, lo'),
        ValueError('Invalid capture filter "tcp port": syntax error'),
        RuntimeError("en0: BIOCSETIF failed"),
    ],
)
def test_other_failures_keep_the_extensions_own_sentence(monkeypatch, error):
    Fake(monkeypatch, open_error=error)
    with pytest.raises(RuntimeError) as raised:
        live.live_capture("eth9")
    assert str(raised.value) == str(error)


def test_load_answers_none_rather_than_raising(monkeypatch):
    no_extension(monkeypatch)
    assert fast.load() is None
    Fake(monkeypatch)
    assert fast.load() is not None


# --------------------------------------------------------------------------
# scapy keeps today's behaviour, and takes a filter only when one is given
# --------------------------------------------------------------------------
def test_scapy_is_given_a_filter_only_when_asked(monkeypatch):
    calls: list[dict[str, str]] = []

    def listen(**options: str) -> object:
        calls.append(options)
        return types.SimpleNamespace(close=lambda: None)

    config = types.ModuleType("scapy.config")
    config.conf = types.SimpleNamespace(L2listen=listen, l2types=types.SimpleNamespace(layer2num={}))  # type: ignore[attr-defined]
    sendrecv = types.ModuleType("scapy.sendrecv")
    sendrecv.AsyncSniffer = object  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "scapy", types.ModuleType("scapy"))
    monkeypatch.setitem(sys.modules, "scapy.config", config)
    monkeypatch.setitem(sys.modules, "scapy.sendrecv", sendrecv)
    no_extension(monkeypatch)
    monkeypatch.setattr(live, "_AF_PACKET", None)

    live.live_capture(None)
    live.live_capture("Ethernet", bpf="tcp port 502")
    assert calls == [{}, {"iface": "Ethernet", "filter": "tcp port 502"}]
