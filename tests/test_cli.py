"""End-to-end CLI tests through Typer's runner.

The CLI is the composition root, so these assert wiring, not logic: that flags
reach the services, that a bad argument fails cleanly instead of showing a
traceback, and that the commands people actually type produce output.
"""

from __future__ import annotations

import json
import re

from typer.testing import CliRunner

from pyscan.adapters.capture.pcap_writer import write_pcap
from pyscan.cli.main import app

runner = CliRunner()

_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def plain(result) -> str:
    """A command's output with terminal styling removed.

    Rich decides whether to colour from the terminal it believes it is writing
    to, and a CI runner and a laptop disagree about that. Styling is not what
    these tests are about, and Rich lands escape codes INSIDE words like
    --live - so a raw substring check passes locally and fails in CI for
    reasons that have nothing to do with the CLI.
    """
    return _ANSI.sub("", result.output)


_BOX = re.compile(f"[{chr(0x2500)}-{chr(0x257F)}|]")  # box drawing, and the ASCII fallback's bar


def flat(result) -> str:
    """The output as one line: wrapping and Typer's error box are layout, not content."""
    return " ".join(_BOX.sub(" ", plain(result)).split())


def lab_capture(tmp_path):
    path = tmp_path / "lab.pcap"
    assert runner.invoke(app, ["lab", str(path)]).exit_code == 0
    return path


def learned_baseline(tmp_path):
    """The lab's attack beside its normal shift, and a baseline learned from the shift."""
    lab_capture(tmp_path)
    out = tmp_path / "baseline.json"
    result = runner.invoke(app, ["baseline", "learn", str(tmp_path / "lab-normal.pcap"), "--out", str(out)])
    assert result.exit_code == 0, result.output
    return out, result


# --------------------------------------------------------------------------
# top level
# --------------------------------------------------------------------------
def test_bare_invocation_shows_the_splash_and_help():
    result = runner.invoke(app, [])
    assert result.exit_code == 0
    assert "scan" in plain(result) and "sniff" in plain(result)


def test_version_command():
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0


def test_strategies_lists_every_registered_technique():
    result = runner.invoke(app, ["strategies"])
    assert result.exit_code == 0
    for name in ("tcp-connect", "syn", "udp", "modbus", "iec104", "s7comm"):
        assert name in plain(result)


# --------------------------------------------------------------------------
# argument validation — clean errors, never tracebacks
# --------------------------------------------------------------------------
def test_scan_rejects_a_cidr_and_points_at_sweep():
    result = runner.invoke(app, ["scan", "192.168.1.0/24"])
    assert result.exit_code != 0
    assert "pyscan sweep" in plain(result)


def test_scan_rejects_an_unknown_strategy():
    result = runner.invoke(app, ["scan", "127.0.0.1", "--type", "nope"])
    assert result.exit_code != 0
    assert "Unknown scan strategy" in plain(result)


def test_scan_rejects_a_bad_port_spec():
    result = runner.invoke(app, ["scan", "127.0.0.1", "-p", "not-ports"])
    assert result.exit_code != 0


def test_scan_rejects_a_top_ports_count_below_one():
    assert runner.invoke(app, ["scan", "127.0.0.1", "--top-ports", "0"]).exit_code != 0


def test_sweep_rejects_a_bad_port_spec():
    assert runner.invoke(app, ["sweep", "10.0.0.0/30", "-p", "?"]).exit_code != 0


def test_sniff_without_a_file_or_live_fails_cleanly():
    result = runner.invoke(app, ["sniff"])
    assert result.exit_code != 0
    assert "--live" in plain(result)


def test_sniff_rejects_a_file_that_is_not_a_capture(tmp_path):
    junk = tmp_path / "junk.bin"
    junk.write_bytes(b"definitely not a capture file")
    result = runner.invoke(app, ["sniff", str(junk)])
    assert result.exit_code != 0
    assert "magic" in plain(result)


def test_monitor_rejects_an_unknown_severity(tmp_path):
    result = runner.invoke(
        app, ["monitor", str(lab_capture(tmp_path)), "--min-severity", "URGENT"]
    )
    assert result.exit_code != 0
    assert "min-severity" in plain(result)


def test_monitor_without_a_capture_or_live_fails_cleanly():
    result = runner.invoke(app, ["monitor"])
    assert result.exit_code != 0


# --------------------------------------------------------------------------
# lab -> sniff -> monitor, the whole offline pipeline
# --------------------------------------------------------------------------
def test_lab_writes_a_capture(tmp_path):
    path = tmp_path / "out.pcap"
    result = runner.invoke(app, ["lab", str(path)])
    assert result.exit_code == 0
    assert path.exists() and path.stat().st_size > 24
    assert "packets written" in plain(result)


def test_lab_writes_the_normal_shift_beside_the_attack(tmp_path):
    result = runner.invoke(app, ["lab", str(tmp_path / "out.pcap")])
    assert result.exit_code == 0
    assert (tmp_path / "out-normal.pcap").stat().st_size > 24
    assert "pyscan baseline learn" in flat(result) and "--baseline baseline.json" in flat(result)
    named = runner.invoke(app, ["lab", str(tmp_path / "a.pcap"), "--normal", str(tmp_path / "shift.pcap")])
    assert named.exit_code == 0 and (tmp_path / "shift.pcap").exists()


def test_baseline_learn_writes_the_matrix_and_suggests_the_roles(tmp_path):
    out, result = learned_baseline(tmp_path)
    text = flat(result)
    assert "13 edges from" in text and "Suggested roles" in text
    assert "Engineering workstation" in text and "Schneider" in text  # the vendor, from the MAC
    document = json.loads(out.read_text(encoding="utf-8"))
    assert len(document["edges"]) == 13
    assert document["assets"]["10.10.30.21"]["identity"]["firmware"] == "3.1"


def test_baseline_learn_refuses_a_capture_without_ot_traffic(tmp_path):
    arp = tmp_path / "arp.pcap"
    write_pcap(arp, [(1.0, bytes.fromhex("ffffffffffff" "001122334455" "0806") + bytes(28))])
    out = tmp_path / "b.json"
    result = runner.invoke(app, ["baseline", "learn", str(arp), "--out", str(out)])
    assert result.exit_code == 1 and "nothing to learn" in flat(result)
    assert not out.exists()
    assert runner.invoke(app, ["baseline", "learn", str(tmp_path / "nope.pcap")]).exit_code == 2


def test_monitor_against_a_learned_baseline_needs_no_hmi(tmp_path):
    out, _ = learned_baseline(tmp_path)
    result = runner.invoke(app, ["monitor", str(tmp_path / "lab.pcap"), "--baseline", str(out)])
    assert result.exit_code == 0, result.output
    text = flat(result)
    assert "stand in for it (10.10.30.10, 10.10.30.15)" in text
    assert "a write from a source that never wrote - FC6 Write Single Register" in text
    assert "New asset on the OT network: 10.10.30.142" in text
    assert "Learned baseline: 14 deviations" in text

    # --hmi still wins when it is given.
    given = runner.invoke(app, ["monitor", str(tmp_path / "lab.pcap"), "--baseline", str(out), "--hmi", "10.10.30.10"])
    assert given.exit_code == 0 and "stand in for it" not in flat(given)
    assert "Learned baseline:" in flat(given)


def test_monitor_refuses_a_file_that_is_not_a_baseline(tmp_path):
    capture = lab_capture(tmp_path)
    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    empty = tmp_path / "empty.json"
    empty.write_text('{"edges": [{"src": 1}]}', encoding="utf-8")
    cases = ((broken, "Cannot read"), (empty, "holds no learned baseline"), (tmp_path / "gone.json", "Cannot read"))
    for path, words in cases:
        result = runner.invoke(app, ["monitor", str(capture), "--baseline", str(path)])
        assert result.exit_code == 2 and words in flat(result), flat(result)


def test_sniff_prints_a_packet_table(tmp_path):
    result = runner.invoke(app, ["sniff", str(lab_capture(tmp_path)), "-n", "3"])
    assert result.exit_code == 0
    assert "10.10.30" in plain(result)


def test_sniff_can_filter_by_protocol(tmp_path):
    udp = runner.invoke(app, ["sniff", str(lab_capture(tmp_path)), "--proto", "udp"])
    assert udp.exit_code == 0
    assert "2 packets" in plain(udp)  # the ListIdentity question and its answer
    icmp = runner.invoke(app, ["sniff", str(lab_capture(tmp_path)), "--proto", "icmp"])
    assert "No packets matched" in plain(icmp)  # the lab capture has no ICMP


def test_monitor_finds_the_attack_in_the_lab_capture(tmp_path):
    result = runner.invoke(
        app,
        [
            "monitor", str(lab_capture(tmp_path)),
            "--hmi", "10.10.30.10",
            "--plc", "10.10.30.21,10.10.40.7",
        ],
    )
    assert result.exit_code == 0
    assert "CRITICAL" in plain(result)
    assert "T0855" in plain(result)
    assert "10.10.30.142" in plain(result)


def test_monitor_min_severity_filters_the_output(tmp_path):
    capture = lab_capture(tmp_path)
    everything = runner.invoke(app, ["monitor", str(capture), "--hmi", "10.10.30.10"])
    critical = runner.invoke(
        app, ["monitor", str(capture), "--hmi", "10.10.30.10", "--min-severity", "CRITICAL"]
    )
    assert plain(critical).count("ATT&CK:") < plain(everything).count("ATT&CK:")


def test_monitor_writes_an_incident_report(tmp_path):
    report = tmp_path / "incident.md"
    result = runner.invoke(
        app,
        [
            "monitor", str(lab_capture(tmp_path)),
            "--hmi", "10.10.30.10",
            "--report", str(report),
        ],
    )
    assert result.exit_code == 0
    body = report.read_text(encoding="utf-8")
    assert "OT incident" in body and "10.10.30.142" in body


# --------------------------------------------------------------------------
# scanning against a socket we control
# --------------------------------------------------------------------------
def test_scan_reports_an_open_port(tcp_server):
    host, port = tcp_server
    result = runner.invoke(app, ["scan", host, "-p", str(port), "--no-banner"])
    assert result.exit_code == 0
    assert str(port) in plain(result) and "open" in plain(result)


def test_scan_writes_json_and_csv(tcp_server, tmp_path):
    host, port = tcp_server
    out_json = tmp_path / "r.json"
    out_csv = tmp_path / "r.csv"
    result = runner.invoke(
        app,
        ["scan", host, "-p", str(port), "--no-banner", "--json", str(out_json),
         "--csv", str(out_csv)],
    )
    assert result.exit_code == 0
    payload = json.loads(out_json.read_text())
    assert payload["ports"][0]["port"] == port
    assert "port,state,service" in out_csv.read_text()


def test_scan_honours_max_rate_and_retries(tcp_server):
    host, port = tcp_server
    result = runner.invoke(
        app, ["scan", host, "-p", str(port), "--max-rate", "50", "--retries", "1"]
    )
    assert result.exit_code == 0


def test_sweep_produces_a_json_inventory(tcp_server, tmp_path):
    host, port = tcp_server
    out = tmp_path / "net.json"
    result = runner.invoke(
        app, ["sweep", host, "-p", str(port), "--json", str(out), "--max-rate", "100"]
    )
    assert result.exit_code == 0
    payload = json.loads(out.read_text())
    assert payload["up_count"] >= 0


# --------------------------------------------------------------------------
# the splash, on a terminal that cannot render it
# --------------------------------------------------------------------------
def test_banner_falls_back_to_ascii_on_a_legacy_console():
    """A splash screen is never worth a crash on a cp1252 Windows console."""
    import io

    from rich.console import Console

    from pyscan import __version__
    from pyscan.cli.banner import TAGLINE, render

    buffer = io.TextIOWrapper(io.BytesIO(), encoding="cp1252")
    console = Console(file=buffer, width=80, force_terminal=False)
    render(console)  # would raise UnicodeEncodeError without the fallback

    buffer.seek(0)
    text = buffer.buffer.getvalue().decode("cp1252")
    assert "█" not in text and "|_|" in text  # the ASCII wordmark stood in
    assert TAGLINE in text and f"Version {__version__}" in text


def test_banner_uses_the_block_wordmark_when_utf8_is_available():
    import io

    from rich.console import Console

    from pyscan.cli.banner import render

    buffer = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
    console = Console(file=buffer, width=80, force_terminal=False)
    render(console)

    buffer.seek(0)
    assert "█" in buffer.buffer.getvalue().decode("utf-8")


def test_the_incident_report_carries_the_alerts_as_a_timeline(tmp_path):
    """A report that throws its own findings away is not a report."""
    report = tmp_path / "incident.md"
    result = runner.invoke(
        app,
        [
            "monitor", str(lab_capture(tmp_path)),
            "--hmi", "10.10.30.10",
            "--plc", "10.10.30.21,10.10.40.7",
            "--report", str(report),
        ],
    )
    assert result.exit_code == 0
    body = report.read_text(encoding="utf-8")
    assert "no events recorded" not in body
    assert "WRITE to the process" in body
    assert "CONTROL COMMAND" in body
