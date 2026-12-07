"""The shared look: what the console sinks promise beyond their words.

Styling itself is not asserted - a colour is a design decision, not a
behaviour. What is asserted is what an analyst relies on: priority survives a
console with no colour and no Unicode, alerts copy cleanly, and OT traffic is
named where it appears.
"""

from __future__ import annotations

import io
from collections import Counter
from datetime import UTC, datetime

from rich.console import Console

from pyscan.adapters.output import theme
from pyscan.adapters.output.alert_console import AlertConsoleSink, annunciator
from pyscan.adapters.output.network_table import NetworkTableSink
from pyscan.adapters.output.packet_table import PacketTableSink
from pyscan.domain.models import (
    HostResult,
    NetworkReport,
    PortResult,
    PortState,
    ScanReport,
    ScanTarget,
)
from pyscan.domain.ot_detect import Alert, Baseline, Detector, Severity
from pyscan.domain.packet import Packet

CRITICAL_ALERT = Alert(
    1_700_000_000.0, Severity.CRITICAL, "10.10.30.142", "10.10.30.21", "Modbus",
    "WRITE to the process - FC6 Write Single Register", "T0855 Unauthorized Command Message",
    "Confirm the source is not the HMI, then isolate it. Do NOT reboot the PLC.",
)


def recording(width: int = 100) -> Console:
    return Console(record=True, width=width, force_terminal=False, no_color=True)


def test_alerts_fall_back_to_ascii_on_a_legacy_console():
    """A cp1252 console cannot encode the priority shapes; it gets ASCII, not a crash."""
    buffer = io.TextIOWrapper(io.BytesIO(), encoding="cp1252")
    console = Console(file=buffer, width=100, force_terminal=False)
    sink = AlertConsoleSink(console=console)
    sink.emit(CRITICAL_ALERT)
    sink.summary(Detector())

    buffer.seek(0)
    text = buffer.buffer.getvalue().decode("cp1252")
    assert "CRITICAL" in text and "10.10.30.142 -> 10.10.30.21" in text
    assert "* 1 CRITICAL" in text


def test_priority_reads_without_colour():
    console = recording()
    AlertConsoleSink(console=console).emit(CRITICAL_ALERT)
    first = console.export_text().splitlines()[0]
    assert first.lstrip().startswith("◆ CRITICAL")


def test_an_alert_copies_without_trailing_spaces():
    console = recording(width=80)  # narrow, so the summary wraps
    AlertConsoleSink(console=console).emit(CRITICAL_ALERT)
    lines = console.export_text().splitlines()
    assert len(lines) >= 3
    assert all(line == line.rstrip() for line in lines)


def test_a_wrapped_summary_stays_under_the_summary():
    console = recording(width=60)
    AlertConsoleSink(console=console).emit(CRITICAL_ALERT)
    lines = console.export_text().splitlines()
    badge_width = len(theme.severity_badge(Severity.CRITICAL)) + 1
    assert all(line.startswith(" " * badge_width) for line in lines[1:])


def test_the_annunciator_counts_every_priority_and_lights_only_the_active_ones():
    line = annunciator(Counter({Severity.CRITICAL: 2, Severity.MEDIUM: 1}))
    assert line.plain == "◆ 2 CRITICAL   ▲ 0 HIGH   ▼ 1 MEDIUM   ○ 0 INFO"
    lit = {span.style for span in line.spans}
    assert f"bold {theme.CRITICAL}" in lit and f"bold {theme.HIGH}" not in lit


def test_the_summary_says_when_alerts_were_filtered_out():
    detector = Detector(baseline=Baseline.of("10.10.30.10"))
    detector.alerts = 5
    console = recording()
    sink = AlertConsoleSink(console=console)
    sink.emit(CRITICAL_ALERT)
    sink.summary(detector)
    assert "4 below --min-severity not shown" in console.export_text()


def test_packets_on_an_ot_port_are_named_by_their_protocol():
    console = recording()
    PacketTableSink(console=console).emit([
        Packet(ts=0.0, length=66, protocol="TCP", src="10.10.30.10", dst="10.10.30.21",
               sport=50100, dport=502, info="[AP]"),
        Packet(ts=0.1, length=66, protocol="TCP", src="10.10.40.7", dst="10.10.30.142",
               sport=2404, dport=51020, info="[AP]"),
        Packet(ts=0.2, length=60, protocol="TCP", src="1.1.1.1", dst="2.2.2.2",
               sport=1111, dport=80, info="[S]"),
    ])
    text = console.export_text()
    assert "Modbus" in text and "IEC-104" in text
    assert "3 packets" in text


def test_ipv6_endpoints_are_bracketed_before_the_port():
    assert theme.endpoint("2001:db8::1", 443) == "[2001:db8::1]:443"
    assert theme.endpoint("10.0.0.1", 22) == "10.0.0.1:22"
    assert theme.endpoint("10.0.0.1", None) == "10.0.0.1"
    assert theme.endpoint(None, 22) == "-"


def test_an_empty_packet_table_says_how_to_see_more():
    console = recording()
    PacketTableSink(console=console).emit([], empty_hint=" Drop --proto to see them all.")
    assert "No packets matched. Drop --proto" in console.export_text()


def test_the_inventory_shortens_long_service_lists():
    ports = [PortResult(p, PortState.OPEN, service="svc") for p in range(1, 12)]
    report = ScanReport(
        target=ScanTarget("h", tuple(p.port for p in ports)),
        host=HostResult(host="h", ip="10.0.0.9", ports=ports),
        scan_type="tcp-connect",
        started_at=datetime(2026, 1, 1, tzinfo=UTC),
        duration_s=0.1,
    )
    console = recording(width=140)
    NetworkTableSink(console=console).emit(
        NetworkReport(network="10.0.0.0/28", hosts=[report], total_candidates=14, up_count=1, duration_s=1.0)
    )
    text = console.export_text()
    assert "and 3 more" in text
    assert "1 of 14 hosts up" in text


def test_a_closed_port_is_never_drawn_in_an_alarm_colour():
    alarm = {theme.CRITICAL, theme.HIGH, theme.MEDIUM}
    for state in PortState:
        style = theme.PORT_STATE_STYLE[state]
        assert not any(colour in style for colour in alarm), state
