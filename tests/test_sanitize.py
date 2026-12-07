"""Text from a scanned device is hostile until shown otherwise.

A PLC answers a device-identification request with whatever bytes its owner
chose. These tests send the classic payloads - terminal escapes, bidi
overrides, spreadsheet formulas - through every output that shows or saves
device text, and check that none of them arrives live.
"""

from __future__ import annotations

import csv
import dataclasses
import io
from datetime import UTC, datetime

from rich.console import Console

from pyscan.adapters.output.csv_sink import CsvSink
from pyscan.adapters.output.network_table import NetworkTableSink
from pyscan.adapters.output.sanitize import safe_cell, safe_text
from pyscan.adapters.output.table import TableSink
from pyscan.domain.models import (
    HostResult,
    NetworkReport,
    PortResult,
    PortState,
    ScanReport,
    ScanTarget,
)

CLEAR_SCREEN = "\x1b[2J"
SET_TITLE = "\x1b]0;owned\x07"
RIGHT_TO_LEFT = "‮"


def hostile_report() -> ScanReport:
    ports = [
        PortResult(
            502, PortState.OPEN, service="modbus",
            product=f"VPLC{CLEAR_SCREEN}{SET_TITLE}", version=f"1.0{RIGHT_TO_LEFT}gpj.exe",
            banner="=HYPERLINK(\"http://evil.test\")",
        ),
        PortResult(22, PortState.OPEN, service="ssh", product="@SUM(1+1)", version="-2+3"),
    ]
    return ScanReport(
        target=ScanTarget("plc", tuple(p.port for p in ports)),
        host=HostResult(host="plc", ip="10.10.30.21", ports=ports),
        scan_type="modbus",
        started_at=datetime(2026, 1, 1, tzinfo=UTC),
        duration_s=0.1,
    )


def terminal() -> tuple[Console, io.StringIO]:
    buffer = io.StringIO()
    return Console(file=buffer, width=120, force_terminal=True, color_system="truecolor"), buffer


def test_control_characters_become_visible_escapes():
    assert safe_text(f"a{CLEAR_SCREEN}b") == "a\\x1b[2Jb"
    assert safe_text("tab\there") == "tab\\x09here"
    assert safe_text(f"x{RIGHT_TO_LEFT}y") == "x\\u202ey"
    assert safe_text("\x9b31m") == "\\x9b31m"  # the 8-bit CSI
    assert safe_text("OpenSSH 9.6p1") == "OpenSSH 9.6p1"
    assert safe_text(None) == ""


def test_a_hostile_device_cannot_write_to_the_analysts_terminal():
    console, buffer = terminal()
    TableSink(console=console).emit(hostile_report())
    out = buffer.getvalue()
    # rich's own styling uses CSI ... m; anything else came from the device.
    assert "\x1b[2J" not in out and "\x1b]0;" not in out and "\x07" not in out
    assert RIGHT_TO_LEFT not in out
    assert "\\x1b[2J" in out  # and the attempt is shown, not hidden


def test_the_inventory_is_defused_too():
    console, buffer = terminal()
    report = hostile_report()
    report.host.ports[0] = dataclasses.replace(report.host.ports[0], service=f"modbus{CLEAR_SCREEN}")
    NetworkTableSink(console=console).emit(
        NetworkReport(network="10.10.30.0/24", hosts=[report], total_candidates=254, up_count=1, duration_s=1.0)
    )
    assert "\x1b[2J" not in buffer.getvalue()


def test_formulas_are_neutralised_in_spreadsheet_cells():
    assert safe_cell("=1+1") == "'=1+1"
    assert safe_cell("+cmd") == "'+cmd"
    assert safe_cell("-2+3") == "'-2+3"
    assert safe_cell("@SUM(A1)") == "'@SUM(A1)"
    assert safe_cell("\t=1") == "'\\x09=1"
    assert safe_cell("nginx 1.24.0") == "nginx 1.24.0"
    assert safe_cell(None) == ""


def test_the_csv_never_carries_a_live_formula_or_escape(tmp_path):
    path = tmp_path / "scan.csv"
    CsvSink(path=path).emit(hostile_report())
    rows = list(csv.DictReader(path.open(encoding="utf-8", newline="")))
    cells = [value for row in rows for key, value in row.items() if key not in ("port", "latency_ms")]
    assert not any(cell.startswith(("=", "+", "-", "@")) for cell in cells)
    assert not any("\x1b" in cell for cell in cells)
    assert rows[0]["banner"] == "'=HYPERLINK(\"http://evil.test\")"
