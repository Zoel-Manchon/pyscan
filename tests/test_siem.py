"""SIEM forwarding: the formats, the transports, the forwarder, and the CLI.

The formats are pinned field by field, because a SIEM's parser is written
against them. Hostile device text is pushed through both, and the CEF line is
read back with a real parser, so "escaped" means "a SIEM reads the same
fields we wrote", not "contains a backslash somewhere". The transports run
against loopback sockets from conftest, and the forwarder is held to its one
promise: every alert ends up counted once, and detection never waits.
"""

from __future__ import annotations

import json
import re
import socket
import threading
import time

import pytest
from typer.testing import CliRunner

from pyscan import __version__
from pyscan.adapters.capture.pcap_writer import write_pcap
from pyscan.adapters.output import siem
from pyscan.adapters.output.siem import (
    Destination,
    Format,
    Kind,
    LinkState,
    Outcome,
    SiemError,
    SiemForwarder,
    cef_header,
    cef_value,
    default_format,
    parse_destination,
    send_test,
    signature_id,
    to_cef,
    to_json,
)
from pyscan.cli.main import app
from pyscan.domain.ot_detect import Alert, Severity
from pyscan.domain.ot_traffic import build_frames

runner = CliRunner()
_ANSI = re.compile(r"\x1b\[[0-9;]*m")

WHEN = 1_765_116_131.5  # 2025-12-07 14:02:11.500 UTC


def alert(**overrides) -> Alert:
    fields = {
        "ts": WHEN,
        "severity": Severity.CRITICAL,
        "src": "10.10.40.66",
        "dst": "10.10.30.21",
        "protocol": "Modbus",
        "summary": "WRITE to the process - FC6 Write Single Register",
        "technique": "T0855 Unauthorized Command Message / T0836 Modify Parameter",
        "action": "Confirm the source is not the HMI, then isolate it.",
    }
    fields.update(overrides)
    return Alert(**fields)


def plain(result) -> str:
    return _ANSI.sub("", result.output)


def flat(result) -> str:
    """The output as one line of words: no styling, no wrapping, no panel borders.

    Phrases are checked in this form, because where a terminal of a given
    width breaks a sentence is not what these tests are about.
    """
    return " ".join(re.sub("[─-╿]", " ", plain(result)).split())


# ---------------------------------------------------------------------------
# a CEF reader, written from the specification rather than from our writer
# ---------------------------------------------------------------------------
def _walk(text: str):
    """(char, escaped) pairs: a backslash makes the next character literal."""
    i = 0
    while i < len(text):
        if text[i] == "\\" and i + 1 < len(text):
            yield text[i + 1], True
            i += 2
        else:
            yield text[i], False
            i += 1


def parse_cef(line: str) -> tuple[list[str], dict[str, str]]:
    """Split a CEF line into its seven header fields and its extension pairs."""
    assert line.startswith("CEF:")
    header: list[str] = []
    current: list[str] = []
    for char, escaped in _walk(line):
        if char == "|" and not escaped:
            header.append("".join(current))
            current = []
            if len(header) == 7:
                break
        else:
            current.append(char)
    # Find where the extension starts in the raw line: after the seventh bare pipe.
    raw_index = 0
    bare = 0
    while bare < 7:
        if line[raw_index] == "\\":
            raw_index += 2
            continue
        if line[raw_index] == "|":
            bare += 1
        raw_index += 1
    extension = line[raw_index:]

    # Split the extension at bare "=" signs. The key is the last word before
    # each one; everything else belongs to the previous key's value.
    segments: list[str] = [""]
    for char, escaped in _walk(extension):
        if char == "=" and not escaped:
            segments.append("")
        elif escaped and char == "n":
            segments[-1] += "\n"
        elif escaped and char == "r":
            segments[-1] += "\r"
        else:
            segments[-1] += char
    pairs: dict[str, str] = {}
    key = segments[0]
    for segment in segments[1:-1]:
        value, _, next_key = segment.rpartition(" ")
        pairs[key] = value
        key = next_key
    pairs[key] = segments[-1]
    return header, pairs


# ---------------------------------------------------------------------------
# CEF
# ---------------------------------------------------------------------------
def test_cef_line_carries_the_documented_header_and_fields():
    header, fields = parse_cef(to_cef(alert()))
    assert header == [
        "CEF:0", "pyscan", "pyscan", __version__,
        "Modbus-T0855-T0836", "WRITE to the process - FC6 Write Single Register", "10",
    ]
    assert fields == {
        "rt": "1765116131500",
        "src": "10.10.40.66",
        "dst": "10.10.30.21",
        "app": "Modbus",
        "cat": "rule",
        "msg": "WRITE to the process - FC6 Write Single Register",
        "cs1Label": "ATT&CK technique",
        "cs1": "T0855,T0836",
        "cs2Label": "ATT&CK tactic",
        "cs2": "Impair Process Control",
        "cs3Label": "Recommended action",
        "cs3": "Confirm the source is not the HMI, then isolate it.",
    }


@pytest.mark.parametrize(
    ("severity", "cef", "syslog_priority"),
    [
        (Severity.CRITICAL, 10, 4 * 8 + 2),
        (Severity.HIGH, 8, 4 * 8 + 3),
        (Severity.MEDIUM, 5, 4 * 8 + 4),
        (Severity.INFO, 1, 4 * 8 + 6),
    ],
)
def test_severity_maps_the_same_way_in_every_format(severity, cef, syslog_priority):
    one = alert(severity=severity)
    assert parse_cef(to_cef(one))[0][6] == str(cef)
    assert json.loads(to_json(one))["event"]["severity"] == cef
    assert siem.syslog_message("x", severity).startswith(f"<{syslog_priority}>1 ")


HOSTILE = "pump|stop=1 src=6.6.6.6\\\nCEF:0|evil|x\r\x1b[2J\x1b]0;owned\x07"


def test_hostile_device_text_cannot_forge_a_cef_field_or_a_second_event():
    line = to_cef(alert(summary=HOSTILE, action=HOSTILE, src="10.0.0.9|x=1"))
    # One event, on one line, with no control character left in it.
    assert "\n" not in line and "\r" not in line
    assert not any(ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F for c in line)

    header, fields = parse_cef(line)
    assert len(header) == 7 and header[1:4] == ["pyscan", "pyscan", __version__]
    assert header[6] == "10"
    # The forged "src=6.6.6.6" stayed inside msg; the real source is intact.
    assert fields["src"] == "10.0.0.9|x=1"
    assert set(fields) == {"rt", "src", "dst", "app", "cat", "msg", "cs1Label", "cs1", "cs2Label", "cs2", "cs3Label",
                           "cs3"}
    # What the SIEM reads back is the visible, inert form of what the device said.
    assert fields["msg"] == siem.safe_text(HOSTILE)
    assert "\\x1b[2J" in fields["msg"] and "\\x0a" in fields["msg"]
    assert header[5] == siem.safe_text(HOSTILE)


def test_cef_escapers_follow_the_specification():
    assert cef_header("a|b\\c") == "a\\|b\\\\c"
    assert cef_header("a=b") == "a=b"  # equals needs no escape in the header
    assert cef_header("line\r\nbreak") == "line  break"  # a header cannot span lines
    assert cef_value("a=b\\c") == "a\\=b\\\\c"
    assert cef_value("a|b") == "a|b"  # pipes need no escape in the extension
    assert cef_value("one\r\ntwo") == "one\\r\\ntwo"


def test_ipv6_addresses_go_to_the_ipv6_fields():
    _, fields = parse_cef(to_cef(alert(src="fd00::66", dst="fd00::21")))
    assert "src" not in fields and "dst" not in fields
    assert fields["c6a2"] == "fd00::66" and fields["c6a2Label"] == "Source IPv6 Address"
    assert fields["c6a3"] == "fd00::21" and fields["c6a3Label"] == "Destination IPv6 Address"


def test_an_alert_without_techniques_still_gets_a_signature_and_no_empty_fields():
    header, fields = parse_cef(to_cef(alert(technique="")))
    assert header[4] == "Modbus-unmapped"
    assert "cs1" not in fields and "cs2" not in fields
    assert fields["cs3Label"] == "Recommended action"


def test_an_alert_without_a_capture_time_is_stamped_now():
    _, fields = parse_cef(to_cef(alert(ts=0.0), now=1_000.25))
    assert fields["rt"] == "1000250"
    assert json.loads(to_json(alert(ts=0.0), now=1_000.25))["@timestamp"] == "1970-01-01T00:16:40.250Z"


def test_tactics_are_listed_once_each_in_kill_chain_order():
    _, fields = parse_cef(to_cef(alert(technique="T0813 Denial of Control / T0858 Change Operating Mode")))
    assert fields["cs2"] == "Execution,Impact"


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------
def test_json_line_uses_ecs_field_names():
    line = to_json(alert())
    assert "\n" not in line
    doc = json.loads(line)
    assert doc["@timestamp"] == "2025-12-07T14:02:11.500Z"
    assert doc["event"]["severity"] == 10
    assert doc["event"]["kind"] == "alert"
    assert doc["source"]["ip"] == "10.10.40.66"
    assert doc["destination"]["ip"] == "10.10.30.21"
    assert doc["network"]["protocol"] == "modbus"
    assert doc["threat"]["framework"] == "MITRE ATT&CK for ICS"
    assert doc["threat"]["technique"]["id"] == ["T0855", "T0836"]
    assert doc["threat"]["technique"]["name"] == ["Unauthorized Command Message", "Modify Parameter"]
    assert doc["threat"]["tactic"]["name"] == ["Impair Process Control"]
    assert doc["message"] == "WRITE to the process - FC6 Write Single Register"
    assert doc["rule"]["id"] == "Modbus-T0855-T0836"
    assert doc["pyscan"] == {
        "severity": "CRITICAL",
        "category": "rule",
        "recommended_action": "Confirm the source is not the HMI, then isolate it.",
    }


def test_an_inventory_change_has_no_destination_and_says_what_it_is():
    change = alert(dst="", protocol="Inventory", technique="", summary="New asset on the OT network: 10.10.30.142",
                   category="asset", key=("10.10.30.142", "new asset"))
    doc = json.loads(to_json(change))
    assert "destination" not in doc and doc["pyscan"]["category"] == "asset"
    assert doc["rule"]["id"] == "asset-Inventory-unmapped"
    header, fields = parse_cef(to_cef(change))
    assert "dst" not in fields and fields["cat"] == "asset" and header[4] == "asset-Inventory-unmapped"
    deviation = alert(category="deviation", technique="T0855 Unauthorized Command Message")
    assert signature_id(deviation) == "deviation-Modbus-T0855"


def test_json_keeps_hostile_text_inert_and_on_one_line():
    line = to_json(alert(summary=HOSTILE))
    assert "\n" not in line and "\x1b" not in line
    assert line.isascii()
    assert json.loads(line)["message"] == siem.safe_text(HOSTILE)


def test_render_picks_the_format():
    assert siem.render(alert(), Format.CEF).startswith("CEF:0|")
    assert siem.render(alert(), Format.JSON).startswith('{"@timestamp"')


def test_syslog_message_follows_rfc_5424():
    message = siem.syslog_message("CEF:0|body", Severity.HIGH, now=WHEN)
    assert re.fullmatch(
        r"<35>1 2025-12-07T14:02:11\.500Z \S+ pyscan \d+ alert - CEF:0\|body", message
    ), message


# ---------------------------------------------------------------------------
# destinations
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("text", "kind", "host", "port", "shown"),
    [
        ("udp://10.0.0.5:514", Kind.UDP, "10.0.0.5", 514, "udp://10.0.0.5:514"),
        ("udp://10.0.0.5", Kind.UDP, "10.0.0.5", 514, "udp://10.0.0.5:514"),
        ("tcp://siem.example:6514", Kind.TCP, "siem.example", 6514, "tcp://siem.example:6514"),
        ("TCP://siem.example", Kind.TCP, "siem.example", 601, "tcp://siem.example:601"),
        ("udp://[fd00::5]:514", Kind.UDP, "fd00::5", 514, "udp://[fd00::5]:514"),
    ],
)
def test_parse_destination_reads_syslog_urls(text, kind, host, port, shown):
    destination = parse_destination(text)
    assert (destination.kind, destination.host, destination.port) == (kind, host, port)
    assert str(destination) == shown


def test_parse_destination_reads_a_file_path():
    destination = parse_destination("alerts.jsonl")
    assert destination.kind is Kind.FILE and str(destination) == "alerts.jsonl"
    assert destination.via == "a file, one event per line"


@pytest.mark.parametrize(
    ("text", "allow_file", "says"),
    [
        ("", True, "Give a destination"),
        ("https://siem.example", True, "is not a syslog transport"),
        ("udp://", True, "has no host"),
        ("udp://h:99999", True, "outside 1-65535"),
        ("udp://h:0", True, "outside 1-65535"),
        ("tcp://h:601/collector", True, "more than a host and a port"),
        ("alerts.log", False, "use --siem-file"),
    ],
)
def test_a_bad_destination_is_one_plain_sentence(text, allow_file, says):
    with pytest.raises(SiemError) as caught:
        parse_destination(text, allow_file=allow_file)
    message = str(caught.value)
    assert says in message
    assert "\n" not in message and message.endswith(".")


@pytest.mark.parametrize(
    ("text", "expected"),
    [("alerts.jsonl", Format.JSON), ("a.JSON", Format.JSON), ("a.ndjson", Format.JSON),
     ("alerts.log", Format.CEF), ("udp://h:514", Format.CEF)],
)
def test_the_default_format_follows_the_file_name(text, expected):
    assert default_format(parse_destination(text)) is expected
    assert default_format(None) is Format.CEF


def test_describe_turns_errors_into_plain_words(tmp_path):
    tcp = Destination(Kind.TCP, host="10.0.0.5", port=601)
    udp = Destination(Kind.UDP, host="10.0.0.5", port=514)
    file = Destination(Kind.FILE, path=tmp_path / "nope" / "a.log")
    assert siem.describe(ConnectionRefusedError(), tcp) == "connection refused by 10.0.0.5:601"
    assert siem.describe(ConnectionResetError(), udp) == "nothing is listening on udp/514 at 10.0.0.5"
    assert siem.describe(ConnectionResetError(), tcp) == "10.0.0.5:601 closed the connection"
    assert siem.describe(TimeoutError(), tcp, 3) == "no answer from 10.0.0.5:601 within 3 s"
    assert siem.describe(socket.gaierror(), tcp) == "cannot resolve 10.0.0.5"
    assert siem.describe(FileNotFoundError(), file).startswith("the folder ")
    assert siem.describe(IsADirectoryError(), file).endswith("is a folder")
    assert siem.describe(PermissionError(), file).startswith("no permission to write")
    assert siem.describe(OSError(28, "No space left on device"), file) == "no space left on device"
    assert siem.describe(RuntimeError("boom"), tcp) == "boom"


def test_opening_a_bad_destination_fails_early_in_one_sentence(tmp_path, monkeypatch):
    with pytest.raises(SiemError, match=r"^Cannot open .*the folder .* does not exist\.$"):
        siem.open_transport(Destination(Kind.FILE, path=tmp_path / "missing" / "alerts.log"))

    def unresolvable(*args, **kwargs):
        raise socket.gaierror("no such host")

    monkeypatch.setattr(siem.socket, "getaddrinfo", unresolvable)
    with pytest.raises(SiemError, match=r"^Cannot resolve siem\.example\. Check the name"):
        siem.open_transport(parse_destination("udp://siem.example:514"))


# ---------------------------------------------------------------------------
# transports and the forwarder, over real loopback sockets
# ---------------------------------------------------------------------------
def test_udp_forwarding_sends_one_rfc_5424_datagram_per_alert(udp_collector):
    host, port = udp_collector.getsockname()
    forwarder = SiemForwarder.open(parse_destination(f"udp://{host}:{port}"), Format.CEF)
    forwarder.submit(alert())
    forwarder.submit(alert(severity=Severity.MEDIUM))
    stats = forwarder.close()
    assert (stats.sent, stats.failed, stats.pending) == (2, 0, 0)
    assert stats.state is LinkState.FORWARDING and stats.last_sent is not None

    first = udp_collector.recv(65535).decode("utf-8")
    second = udp_collector.recv(65535).decode("utf-8")
    assert re.match(r"<34>1 \S+Z \S+ pyscan \d+ alert - CEF:0\|pyscan\|pyscan\|", first)
    assert second.startswith("<36>1 ") and second.endswith("isolate it.")


def test_tcp_forwarding_sends_one_event_per_line(tcp_collector):
    host, port = tcp_collector.address
    forwarder = SiemForwarder.open(parse_destination(f"tcp://{host}:{port}"), Format.JSON)
    for _ in range(3):
        forwarder.submit(alert())
    report = forwarder.close()
    assert report.sent == 3
    lines = tcp_collector.lines(3)
    assert len(lines) == 3 and tcp_collector.connections == 1
    body = lines[0].split(" - ", 1)[1]
    assert json.loads(body)["source"]["ip"] == "10.10.40.66"


def test_tcp_forwarding_reconnects_when_the_collector_hangs_up(hanging_up_collector):
    host, port = hanging_up_collector.address
    forwarder = SiemForwarder.open(parse_destination(f"tcp://{host}:{port}"), Format.CEF)
    for _ in range(3):
        forwarder.submit(alert())
        forwarder.flush()
        time.sleep(0.15)  # let the collector hang up before the next alert
    stats = forwarder.close()
    assert len(hanging_up_collector.lines(3)) == 3
    assert (stats.sent, stats.failed) == (3, 0)
    assert hanging_up_collector.connections == 3


def test_a_refused_tcp_connection_is_counted_not_raised(closed_port):
    forwarder = SiemForwarder.open(parse_destination(f"tcp://127.0.0.1:{closed_port}"), Format.CEF, timeout=1.0)
    for _ in range(3):
        forwarder.submit(alert())  # must neither raise nor wait
    stats = forwarder.close()
    assert (stats.sent, stats.failed, stats.pending) == (0, 3, 0)
    assert stats.state is LinkState.FAILING
    assert stats.last_error is not None and "127.0.0.1" in stats.last_error


def test_file_forwarding_appends_one_line_per_alert(tmp_path):
    path = tmp_path / "alerts.jsonl"
    for _ in range(2):  # a second run appends; it never truncates evidence
        forwarder = SiemForwarder.open(parse_destination(str(path)), Format.JSON)
        forwarder.submit(alert())
        report = forwarder.close()
        assert report.sent == 1
    lines = path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    assert all(json.loads(line)["event"]["severity"] == 10 for line in lines)


class Recorder:
    """A transport that does what each test tells it to."""

    timeout = 0.0

    def __init__(self, fail: BaseException | None = None, gate: threading.Event | None = None) -> None:
        self.fail = fail
        self.gate = gate
        self.lines: list[str] = []
        self.calls = 0
        self.closed = False

    def send(self, line: str) -> None:
        self.calls += 1
        if self.gate is not None:
            self.gate.wait(5)
        if self.fail is not None:
            raise self.fail
        self.lines.append(line)

    def close(self) -> None:
        self.closed = True


FILE = Destination(Kind.FILE, path=None)


def test_submit_never_waits_for_a_slow_siem_and_counts_the_overflow():
    gate = threading.Event()
    transport = Recorder(gate=gate)
    forwarder = SiemForwarder(FILE, Format.CEF, transport, queue_size=2)
    started = time.monotonic()
    for _ in range(10):
        forwarder.submit(alert())
    assert time.monotonic() - started < 0.5
    stats = forwarder.stats()
    assert stats.failed >= 7 and "not keeping up" in (stats.last_error or "")
    gate.set()
    stats = forwarder.close()
    assert stats.sent + stats.failed == 10 and stats.pending == 0


def test_close_counts_what_never_went_out():
    gate = threading.Event()
    forwarder = SiemForwarder(FILE, Format.CEF, Recorder(gate=gate))
    for _ in range(4):
        forwarder.submit(alert())
    time.sleep(0.05)
    stats = forwarder.close(timeout=0.05)  # the transport is stuck: give up
    assert (stats.sent, stats.failed, stats.pending) == (0, 4, 0)
    assert stats.last_error == "pyscan stopped before they could be sent"
    gate.set()
    time.sleep(0.1)
    assert forwarder.stats().failed == 4  # the stuck send finishing late changes nothing
    forwarder.submit(alert())
    assert forwarder.stats().failed == 5  # after close, an alert is refused and counted


def test_a_down_link_fails_fast_instead_of_retrying_every_alert():
    transport = Recorder(fail=ConnectionRefusedError())
    forwarder = SiemForwarder(Destination(Kind.TCP, host="10.0.0.5", port=601), Format.CEF, transport)
    for _ in range(5):
        forwarder.submit(alert())
    stats = forwarder.close()
    assert stats.failed == 5 and transport.calls == 1
    assert stats.last_error == "connection refused by 10.0.0.5:601"
    assert transport.closed


def test_the_sender_survives_any_exception_and_recovers(monkeypatch):
    monkeypatch.setattr(siem, "RETRY_SECONDS", 0.0)
    transport = Recorder(fail=RuntimeError("driver bug"))
    forwarder = SiemForwarder(FILE, Format.CEF, transport)
    forwarder.submit(alert())
    assert forwarder.flush().state is LinkState.FAILING
    transport.fail = None
    forwarder.submit(alert())
    stats = forwarder.close()
    assert (stats.sent, stats.failed) == (1, 1)
    assert stats.state is LinkState.FORWARDING  # healthy again; the lost one stays counted


def test_a_formatting_failure_is_counted_not_raised(monkeypatch):
    def broken(*args, **kwargs):
        raise ValueError("bad field")

    monkeypatch.setattr(siem, "render", broken)
    forwarder = SiemForwarder(FILE, Format.CEF, Recorder())
    forwarder.submit(alert())
    stats = forwarder.close()
    assert stats.failed == 1 and "could not be formatted" in (stats.last_error or "")


def test_a_fresh_forwarder_is_ready():
    forwarder = SiemForwarder(FILE, Format.CEF, Recorder())
    assert forwarder.stats().state is LinkState.READY
    forwarder.close()


# ---------------------------------------------------------------------------
# the pre-exercise check
# ---------------------------------------------------------------------------
def test_send_test_over_udp_is_sent_and_says_it_cannot_be_confirmed(udp_collector):
    host, port = udp_collector.getsockname()
    result = send_test(parse_destination(f"udp://{host}:{port}"), Format.CEF, udp_wait=0.05)
    assert result.outcome is Outcome.SENT and result.error is None
    assert udp_collector.recv(65535).decode("utf-8") == result.line
    header, fields = parse_cef(result.line.split(" - ", 1)[1])
    assert header[4] == "pyscan-test" and header[6] == "1"
    assert fields["src"] == "192.0.2.10"  # a documentation address, never the plant


def test_send_test_over_udp_hears_a_closed_port(closed_port):
    result = send_test(parse_destination(f"udp://127.0.0.1:{closed_port}"), Format.CEF, udp_wait=1.0)
    # Loopback answers "port unreachable" on every platform CI runs.
    assert result.outcome is Outcome.FAILED
    assert result.error == f"nothing is listening on udp/{closed_port} at 127.0.0.1"


def test_send_test_over_tcp_is_delivered(tcp_collector):
    host, port = tcp_collector.address
    result = send_test(parse_destination(f"tcp://{host}:{port}"), Format.JSON)
    assert result.outcome is Outcome.DELIVERED
    assert tcp_collector.lines(1) == [result.line]
    assert json.loads(result.line.split(" - ", 1)[1])["rule"]["id"] == "pyscan-test"


def test_send_test_to_a_file_is_written_without_a_syslog_header(tmp_path):
    path = tmp_path / "check.jsonl"
    result = send_test(parse_destination(str(path)), Format.JSON)
    assert result.outcome is Outcome.DELIVERED
    assert path.read_text(encoding="utf-8") == result.line + "\n"
    assert result.line.startswith('{"@timestamp"')


def test_send_test_reports_a_refusal_and_a_bad_folder(closed_port, tmp_path):
    refused = send_test(parse_destination(f"tcp://127.0.0.1:{closed_port}"), Format.CEF, timeout=1.0)
    assert refused.outcome is Outcome.FAILED and refused.error
    assert refused.line.startswith("<38>1 ")  # INFO, security facility  # what it tried to send is still shown

    missing = send_test(parse_destination(str(tmp_path / "no" / "x.log")), Format.CEF)
    assert missing.outcome is Outcome.FAILED
    assert missing.error is not None and "does not exist" in missing.error


# ---------------------------------------------------------------------------
# the command line
# ---------------------------------------------------------------------------
def test_siem_test_command_shows_destination_format_result_and_the_line(udp_collector):
    host, port = udp_collector.getsockname()
    result = runner.invoke(app, ["siem", "test", f"udp://{host}:{port}"])
    out = flat(result)
    assert result.exit_code == 0, out
    assert f"udp://{host}:{port}" in out and "syslog over UDP, RFC 5424" in out
    assert "CEF" in out and "Sent" in out and "UDP cannot confirm delivery" in out
    received = udp_collector.recv(65535).decode("utf-8")
    assert received in out  # the exact line, unwrapped, ready to compare
    assert "pyscan-test" in out


def test_siem_test_command_to_a_file_infers_json(tmp_path):
    path = tmp_path / "check.jsonl"
    result = runner.invoke(app, ["siem", "test", str(path)])
    assert result.exit_code == 0, plain(result)
    assert "JSON" in flat(result) and "Written" in flat(result)
    assert json.loads(path.read_text(encoding="utf-8"))["message"] == siem.TEST_SUMMARY


def test_siem_test_command_exits_1_when_not_delivered(closed_port):
    result = runner.invoke(app, ["siem", "test", f"tcp://127.0.0.1:{closed_port}", "--format", "json"])
    out = flat(result)
    assert result.exit_code == 1
    assert "Not delivered" in out and "Line pyscan tried to send" in out
    assert f"listens on tcp/{closed_port} at 127.0.0.1" in out


def test_siem_test_command_rejects_a_bad_destination():
    result = runner.invoke(app, ["siem", "test", "https://siem.example"])
    assert result.exit_code == 2
    assert "is not a syslog transport" in flat(result)
    assert "Traceback" not in plain(result)


def test_siem_without_a_subcommand_shows_help():
    result = runner.invoke(app, ["siem"])
    assert "test" in plain(result)


@pytest.fixture
def capture(tmp_path):
    path = tmp_path / "lab.pcap"
    write_pcap(path, build_frames())
    return path


def test_monitor_forwards_every_shown_alert_to_a_file(capture, tmp_path):
    out_file = tmp_path / "alerts.jsonl"
    result = runner.invoke(
        app,
        ["monitor", str(capture), "--hmi", "10.10.30.10", "--plc", "10.10.30.21,10.10.40.7",
         "--siem-file", str(out_file)],
    )
    out = flat(result)
    assert result.exit_code == 0, out
    documents = [json.loads(line) for line in out_file.read_text(encoding="utf-8").splitlines()]
    assert documents  # the lab capture holds an attack
    raised = int(re.search(r"(\d+) alerts raised", out).group(1))
    assert len(documents) == raised  # nothing below --min-severity was hidden here
    assert {d["threat"]["framework"] for d in documents} == {"MITRE ATT&CK for ICS"}
    assert "SIEM forwarding" in out and "JSON" in out and "Last sent" in out
    assert "did not reach" not in out


def test_monitor_writes_cef_when_asked(capture, tmp_path):
    out_file = tmp_path / "alerts.jsonl"
    result = runner.invoke(
        app, ["monitor", str(capture), "--hmi", "10.10.30.10", "--siem-file", str(out_file), "--siem-format", "CEF"]
    )
    assert result.exit_code == 0, plain(result)
    lines = out_file.read_text(encoding="utf-8").splitlines()
    assert lines and all(line.startswith("CEF:0|pyscan|pyscan|") for line in lines)


def test_monitor_sends_syslog_over_udp(capture, udp_collector):
    host, port = udp_collector.getsockname()
    result = runner.invoke(
        app, ["monitor", str(capture), "--hmi", "10.10.30.10", "--siem", f"udp://{host}:{port}"]
    )
    assert result.exit_code == 0, plain(result)
    assert udp_collector.recv(65535).startswith(b"<")


def test_monitor_explains_failed_forwarding_without_failing_the_run(capture, closed_port):
    result = runner.invoke(
        app, ["monitor", str(capture), "--hmi", "10.10.30.10", "--siem", f"tcp://127.0.0.1:{closed_port}"]
    )
    out = flat(result)
    assert result.exit_code == 0  # detection finished; the SIEM is told apart
    assert "did not reach" in out
    assert f"pyscan siem test tcp://127.0.0.1:{closed_port}" in out


def test_monitor_rejects_a_bad_siem_url(capture):
    result = runner.invoke(app, ["monitor", str(capture), "--siem", "siem.example:514"])
    assert result.exit_code == 2
    assert "is not a syslog URL" in flat(result) and "--siem-file" in flat(result)


def test_monitor_rejects_a_siem_file_it_cannot_open(capture, tmp_path):
    result = runner.invoke(app, ["monitor", str(capture), "--siem-file", str(tmp_path / "no" / "a.log")])
    assert result.exit_code == 2
    assert "does not exist" in flat(result)


def test_monitor_tui_takes_one_destination_only(capture, tmp_path):
    result = runner.invoke(
        app,
        ["monitor", str(capture), "--tui", "--siem", "udp://127.0.0.1:514", "--siem-file", str(tmp_path / "a.log")],
    )
    assert result.exit_code == 2
    assert "one destination" in flat(result)


def test_monitor_help_groups_the_siem_options():
    result = runner.invoke(app, ["monitor", "--help"])
    out = flat(result)
    assert "SIEM forwarding" in out and "--siem-format" in out
