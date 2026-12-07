"""Captures are streamed end to end, never loaded whole.

A capture from a real exercise can be gigabytes. These tests pin what makes
that safe: the header is checked before anything starts, packets are read on
demand, the file is released when the reader stops early, and the views keep a
bounded amount on screen.
"""

from __future__ import annotations

import asyncio
import socket
import struct

import pytest
from rich.console import Console

from pyscan.adapters.capture.pcap_reader import open_capture
from pyscan.adapters.capture.pcap_writer import write_pcap
from pyscan.adapters.output.packet_table import PacketTableSink
from pyscan.domain.ot_traffic import build_frames
from pyscan.domain.packet import Packet


def _ipv4_syn(dport: int = 80) -> bytes:
    tcp = struct.pack(">HHIIBBHHH", 1111, dport, 0, 0, 0x50, 0x02, 0, 0, 0)
    ip = struct.pack(
        ">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0,
        socket.inet_aton("1.1.1.1"), socket.inet_aton("2.2.2.2"),
    )
    return bytes(12) + b"\x08\x00" + ip + tcp


def test_a_bad_capture_fails_before_anything_starts(tmp_path):
    bad = tmp_path / "notes.txt"
    bad.write_bytes(b"this is not a capture at all")
    with pytest.raises(ValueError, match="magic"):
        open_capture(bad)
    with pytest.raises(OSError):
        open_capture(tmp_path / "missing.pcap")


def test_a_capture_streams_and_lets_go_of_its_file(tmp_path):
    path = tmp_path / "lab.pcap"
    write_pcap(path, build_frames())
    frames = open_capture(path)
    first = next(frames)
    assert len(first) == 3
    frames.close()  # the consumer stops early
    path.unlink()  # on Windows this fails while the file is still open


def test_an_empty_capture_is_valid_and_yields_nothing(tmp_path):
    path = tmp_path / "empty.pcap"
    write_pcap(path, [])
    assert list(open_capture(path)) == []


def test_packets_print_in_batches_under_one_header():
    console = Console(record=True, width=120, force_terminal=False, no_color=True)
    packets = (
        Packet(ts=float(i), length=60, protocol="TCP", src="1.1.1.1", dst="2.2.2.2",
               sport=1111, dport=80, info="[S]")
        for i in range(7)
    )
    shown = PacketTableSink(console=console, batch=3).emit(packets)
    text = console.export_text()
    assert shown == 7
    assert text.count("Destination") == 1  # one header, three batches
    assert "7 packets" in text
    rows = [line.split()[0] for line in text.splitlines() if line.strip()[:1].isdigit()]
    assert rows[:7] == [str(i) for i in range(1, 8)]  # numbering runs across batches


def test_an_empty_result_explains_itself_after_the_stream_is_read():
    console = Console(record=True, width=120, force_terminal=False, no_color=True)
    seen = []

    def stream():
        seen.append(1)
        return iter(())

    PacketTableSink(console=console).emit(stream(), empty_hint=lambda: f" Looked at {len(seen)}.")
    assert "No packets matched. Looked at 1." in console.export_text()


textual = pytest.importorskip("textual")


def test_the_sniff_view_keeps_only_the_newest_rows(monkeypatch):
    from textual.widgets import DataTable

    from pyscan.adapters.output import sniff_tui

    monkeypatch.setattr(sniff_tui, "MAX_ROWS", 5)
    monkeypatch.setattr(sniff_tui, "TRIM_ROWS", 3)
    frames = [(i * 0.1, 1, _ipv4_syn()) for i in range(12)]
    app = sniff_tui.SniffApp(iter(frames), "test")

    async def drive():
        async with app.run_test() as pilot:
            for _ in range(60):
                await asyncio.sleep(0.05)
                if app._finished:
                    break
            await pilot.pause()
            assert app._n == 12
            assert app.query_one("#packets", DataTable).row_count <= 5 + 3
            assert app._trimmed > 0

    asyncio.run(drive())


def test_a_capture_that_breaks_mid_stream_stops_the_view_cleanly():
    from pyscan.adapters.output.sniff_tui import SniffApp

    def truncated():
        yield 0.0, 1, _ipv4_syn()
        raise ValueError("Implausible record length - corrupt capture.")

    app = SniffApp(truncated(), "test")

    async def drive():
        async with app.run_test() as pilot:
            for _ in range(60):
                await asyncio.sleep(0.05)
                if app._finished:
                    break
            await pilot.pause()
            assert app._n == 1
            assert app._error and "corrupt capture" in app._error

    asyncio.run(drive())
