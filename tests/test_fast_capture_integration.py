"""The real Rust extension, end to end. Skipped where it is not installed.

The CI job that builds the wheel runs these on Linux, macOS and Windows. What
needs libpcap skips without it (GitHub's Windows runners have no Npcap); what
needs capture privileges skips without them.
"""

from __future__ import annotations

import socket
import time
from pathlib import Path

import pytest

from pyscan.adapters.capture import fast_capture
from pyscan.adapters.capture.live_capture import live_capture
from pyscan.adapters.capture.pcap_reader import read_pcap
from pyscan.adapters.capture.pcap_writer import write_pcap
from pyscan.application.monitor_service import MonitorService
from pyscan.domain.ot_detect import Baseline, Detector, Severity
from pyscan.domain.ot_traffic import HMI, PLC, Exchange, build_frames, encode_frame
from pyscan.domain.packet import decode

pyscan_capture = pytest.importorskip("pyscan_capture")

try:
    LIBRARY: str | None = pyscan_capture.library_version()
    WHY_NOT = ""
except OSError as exc:
    LIBRARY, WHY_NOT = None, str(exc)

needs_libpcap = pytest.mark.skipif(LIBRARY is None, reason=f"libpcap is not loadable here: {WHY_NOT}")


def lab_capture(tmp_path: Path, noise_every: int = 0) -> Path:
    """The practice attack; with `noise_every`, HTTPS traffic in between."""
    frames: list[tuple[float, bytes]] = []
    for i, (ts, frame) in enumerate(build_frames()):
        frames.append((ts, frame))
        if noise_every and i % noise_every == 0:
            web = Exchange(ts + 0.0001, "10.10.30.50", "93.184.216.34", 51000 + i, 443, b"\x17\x03\x03" + bytes(97))
            frames.append((ts + 0.0001, encode_frame(web)))
    path = tmp_path / "lab.pcap"
    write_pcap(path, frames)
    return path


def test_the_extension_names_its_library_or_says_why_it_cannot():
    assert pyscan_capture.__version__
    if LIBRARY is not None:
        assert "pcap" in LIBRARY.lower()
    else:
        assert "libpcap could not be loaded" in WHY_NOT


@needs_libpcap
def test_libpcap_reads_a_capture_exactly_as_the_pure_python_reader_does(tmp_path):
    path = lab_capture(tmp_path)
    expected = list(read_pcap(path))
    got = list(fast_capture.open_offline(path))
    assert [(lt, raw) for _, lt, raw in got] == [(lt, raw) for _, lt, raw in expected]
    assert [ts for ts, _, _ in got] == pytest.approx([ts for ts, _, _ in expected], abs=1e-6)


@needs_libpcap
def test_the_default_filter_keeps_the_ot_traffic_and_nothing_else(tmp_path):
    path = lab_capture(tmp_path, noise_every=1)
    everything = list(fast_capture.open_offline(path, bpf=""))
    ot_only = list(fast_capture.open_offline(path, bpf=None))
    assert len(everything) == 2 * len(build_frames())
    assert len(ot_only) == len(build_frames())
    assert all(decode(raw, lt).dport != 443 for _, lt, raw in ot_only)


@needs_libpcap
def test_the_detector_sees_the_same_attack_through_either_reader(tmp_path):
    path = lab_capture(tmp_path, noise_every=3)

    def alerts(source):
        service = MonitorService(Detector(baseline=Baseline.of(HMI, PLC)), min_severity=Severity.INFO)
        return [(a.ts, a.severity, a.summary) for a in service.run(source)]

    pure = alerts(read_pcap(path))
    fast = alerts(fast_capture.open_offline(path, bpf=None))
    assert pure and [(s, m) for _, s, m in fast] == [(s, m) for _, s, m in pure]


@needs_libpcap
def test_a_wrong_filter_or_file_fails_at_open(tmp_path):
    path = lab_capture(tmp_path)
    with pytest.raises(ValueError, match="Invalid capture filter"):
        pyscan_capture.Capture.open_offline(str(path), ["tcp port"])
    with pytest.raises(FileNotFoundError):
        pyscan_capture.Capture.open_offline(str(tmp_path / "missing.pcap"))
    with pytest.raises(ValueError):
        pyscan_capture.Capture.open_offline(__file__)


@needs_libpcap
def test_the_counters_add_up_and_close_is_idempotent(tmp_path):
    path = lab_capture(tmp_path)
    capture = pyscan_capture.Capture.open_offline(str(path), queue_frames=4)
    seen = 0
    while (batch := capture.next_batch(3, 1.0)) is not None:
        assert len(batch) <= 3
        seen += len(batch)
    stats = capture.stats()
    assert seen == stats["captured"] == stats["delivered"] == len(build_frames())
    assert stats["queue_dropped"] == 0  # a file waits for its reader; nothing is lost
    capture.close()
    capture.close()
    assert capture.closed


def _loopback() -> str:
    # `raise pytest.skip.Exception` rather than `pytest.skip()`: the same skip,
    # but the flow is plain to a reader (and to CodeQL) that nothing runs after it.
    try:
        devices = pyscan_capture.devices()
    except OSError as exc:
        raise pytest.skip.Exception(f"cannot list capture devices: {exc}") from exc
    for device in devices:
        if device["loopback"]:
            return str(device["name"])
    raise pytest.skip.Exception("no loopback capture device (Npcap installed without loopback support?)")


@needs_libpcap
def test_live_capture_on_loopback_sees_a_local_connection(tcp_server):
    host, port = tcp_server
    try:
        stream = live_capture(_loopback(), poll=0.1, bpf=f"tcp port {port}", backend="rust")
    except RuntimeError as exc:
        raise pytest.skip.Exception(f"no capture privileges here: {exc}") from exc
    try:
        deadline = time.monotonic() + 10
        seen = []
        while not seen and time.monotonic() < deadline:
            with socket.create_connection((host, port), timeout=2):
                pass
            for item in stream:
                if item is not None:
                    ts, linktype, raw = item
                    seen.append(decode(raw, linktype, ts))
                    break
                if time.monotonic() > deadline:
                    break
        assert seen, "no frame from a loopback connection within 10 s"
        assert port in (seen[0].sport, seen[0].dport)
    finally:
        stream.close()


@needs_libpcap
def test_a_quiet_live_capture_yields_heartbeats(tcp_server):
    _, port = tcp_server
    try:
        stream = live_capture(_loopback(), poll=0.05, bpf=f"udp port {port}", backend="rust")
    except RuntimeError as exc:
        raise pytest.skip.Exception(f"no capture privileges here: {exc}") from exc
    started = time.monotonic()
    assert next(stream) is None  # nothing matches: a heartbeat, not a hang
    assert time.monotonic() - started < 5
    stream.close()
