"""The OT command centre, driven headless over the practice capture.

The detection itself is tested in the domain. This checks the console around
it: the annunciator lights for what was found, every alert reaches the
evidence timeline, a typed note is recorded, and the report key writes a file.
"""

import asyncio

import pytest

pytest.importorskip("textual")

from textual.widgets import DataTable, Input, RichLog, Static  # noqa: E402

from pyscan.adapters.capture.pcap_writer import write_pcap  # noqa: E402
from pyscan.adapters.output.monitor_tui import MonitorApp  # noqa: E402
from pyscan.application.learn_service import LearnService  # noqa: E402
from pyscan.domain.inventory import known_from_json  # noqa: E402
from pyscan.domain.ot_detect import Baseline, Severity  # noqa: E402
from pyscan.domain.ot_traffic import build_frames, build_normal_frames  # noqa: E402
from pyscan.domain.packet import LINKTYPE_ETHERNET  # noqa: E402


@pytest.fixture
def lab_capture(tmp_path):
    path = tmp_path / "lab.pcap"
    write_pcap(path, build_frames())
    return path


def test_replay_lights_the_annunciator_and_fills_the_timeline(lab_capture, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)  # the report is written to the working directory
    app = MonitorApp(Baseline.of("10.10.30.10", "10.10.30.21,10.10.40.7"), capture=lab_capture)

    async def drive():
        async with app.run_test(size=(120, 40)) as pilot:
            for _ in range(60):
                await asyncio.sleep(0.05)
                if app._state == "Capture finished":
                    break
            await pilot.pause()
            assert app._state == "Capture finished"

            critical = app.query_one("#tile-critical", Static)
            info = app.query_one("#tile-info", Static)
            # Two Modbus writes and an IEC-104 command from the attacker, and the
            # engineering laptop's write: only the HMI is authorised here.
            assert app._counts[Severity.CRITICAL] == 4
            assert critical.has_class("-lit-critical")
            assert not info.has_class("-lit-info")

            timeline = app.query_one("#timeline", DataTable)
            alerts = sum(app._counts.values())
            assert timeline.row_count == alerts

            app.query_one("#note", Input).value = "engineering laptop unplugged"
            app.query_one("#note", Input).focus()
            await pilot.press("enter")
            await pilot.pause()
            assert timeline.row_count == alerts + 1
            assert app._timeline[-1][1:] == ("NOTE", "engineering laptop unplugged")

            await pilot.press("f8")
            await pilot.pause()
            reports = list(tmp_path.glob("incident_*.md"))
            assert len(reports) == 1
            assert "engineering laptop unplugged" in reports[0].read_text(encoding="utf-8")

    asyncio.run(drive())


def test_a_missing_capture_explains_how_to_make_one(tmp_path):
    app = MonitorApp(Baseline.of("10.10.30.10"), capture=tmp_path / "nope.pcap")

    async def drive():
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            assert app._service is None
            assert app._state == "Idle"
            log = app.query_one("#alarms", RichLog)
            shown = " ".join(strip.text for strip in log.lines)
            assert "Cannot replay" in shown and "pyscan lab capture.pcap" in shown

    asyncio.run(drive())


# ---------------------------------------------------------------------------
# the SIEM faceplate
# ---------------------------------------------------------------------------
import io  # noqa: E402

from rich.console import Console  # noqa: E402

from pyscan.adapters.output.monitor_tui import siem_faceplate  # noqa: E402
from pyscan.adapters.output.siem import (  # noqa: E402
    Destination,
    Format,
    ForwarderStats,
    Kind,
    Outcome,
    SiemForwarder,
    parse_destination,
)


def faceplate_text(renderable) -> str:
    console = Console(file=io.StringIO(), width=40, record=True, color_system=None)
    console.print(renderable)
    return " ".join(console.export_text().split())


async def _replay_to_the_end(app, pilot):
    for _ in range(100):
        await asyncio.sleep(0.05)
        if app._state == "Capture finished":
            break
    await pilot.pause()
    assert app._state == "Capture finished"


async def _until(pilot, condition, seconds=5.0):
    """Pause until `condition()` holds, or the time is up.

    A message such as Input.Changed is handled on a later turn of the loop;
    one pause covers that on a laptop but not always on a loaded CI runner.
    """
    deadline = asyncio.get_running_loop().time() + seconds
    while not condition() and asyncio.get_running_loop().time() < deadline:
        await pilot.pause(0.05)


async def _settle(app, pilot):
    """Let the forwarder drain and the faceplate's next poll draw it."""
    if app._forwarder is not None:
        app._forwarder.flush()
    await asyncio.sleep(0.6)
    await pilot.pause()


def test_the_faceplate_counts_every_alert_it_forwards(lab_capture, tmp_path):
    out = tmp_path / "alerts.jsonl"
    forwarder = SiemForwarder.open(parse_destination(str(out)), Format.JSON)
    app = MonitorApp(Baseline.of("10.10.30.10"), capture=lab_capture, forwarder=forwarder)

    async def drive():
        async with app.run_test(size=(140, 44)) as pilot:
            await _replay_to_the_end(app, pilot)
            await _settle(app, pilot)
            alerts = sum(app._counts.values())
            stats = forwarder.stats()
            assert (stats.sent, stats.failed) == (alerts, 0)
            assert not app.query_one("#siem").has_class("-failing")
            assert app.query_one("#siem-dest", Input).value == str(out)
            assert app.query_one("#fmt-json").value is True
            shown = faceplate_text(app.query_one("#siem-status", Static).content)
            assert "Forwarding" in shown and f"Sent {alerts}" in shown and "Failed 0" in shown
            assert any(kind == "SIEM" for _, kind, _ in app._timeline)

    asyncio.run(drive())
    assert len(out.read_text(encoding="utf-8").splitlines()) == sum(app._counts.values())


def test_the_command_centre_watches_a_learned_baseline(lab_capture):
    service = LearnService()
    matrix = service.run((ts, LINKTYPE_ETHERNET, raw) for ts, raw in build_normal_frames())
    known = known_from_json(service.baseline_file()["assets"])
    suggestion = matrix.suggest()
    app = MonitorApp(Baseline.of(suggestion.authorised, suggestion.plcs), capture=lab_capture,
                     learned=matrix, known=known)

    async def drive():
        async with app.run_test(size=(140, 44)) as pilot:
            await _replay_to_the_end(app, pilot)
            assert app._service is not None and app._service.watcher is not None
            assert app._service.watcher.deviations > 0
            assert app._service.inventory is not None and "10.10.30.142" in app._service.inventory.assets
            # The engineering workstation is authorised, so only the learned
            # baseline sees that it wrote for the first time.
            assert any("never wrote" in detail for _, _, detail in app._timeline)

    asyncio.run(drive())


class Refusing:
    timeout = 0.0

    def send(self, line):
        raise ConnectionRefusedError

    def close(self):
        pass


def test_the_faceplate_lights_when_forwarding_fails(lab_capture):
    destination = Destination(Kind.TCP, host="10.10.50.5", port=601)
    forwarder = SiemForwarder(destination, Format.CEF, Refusing())
    app = MonitorApp(Baseline.of("10.10.30.10"), capture=lab_capture, forwarder=forwarder)

    async def drive():
        async with app.run_test(size=(140, 44)) as pilot:
            await _replay_to_the_end(app, pilot)
            await _settle(app, pilot)
            assert app.query_one("#siem").has_class("-failing")
            shown = faceplate_text(app.query_one("#siem-status", Static).content)
            assert "Failing" in shown and "Connection refused by 10.10.50.5:601." in shown
            assert "still here, and in the report (F8)" in shown
            log = " ".join(strip.text for strip in app.query_one("#alarms", RichLog).lines)
            assert "SIEM forwarding failing: connection refused by 10.10.50.5:601." in log
            assert any("failing" in detail for _, kind, detail in app._timeline if kind == "SIEM")

    asyncio.run(drive())


def test_a_destination_typed_into_the_faceplate_applies_on_enter(tmp_path):
    app = MonitorApp(Baseline.of("10.10.30.10"))
    target = tmp_path / "typed.log"

    async def drive():
        async with app.run_test(size=(140, 44)) as pilot:
            await pilot.pause()
            assert app._forwarder is None
            assert "Off" in faceplate_text(app.query_one("#siem-status", Static).content)

            field = app.query_one("#siem-dest", Input)
            field.focus()
            field.value = "http://siem.example"
            hint = app.query_one("#siem-hint", Static)
            await _until(pilot, lambda: "Press Enter" in str(hint.content))
            assert "Press Enter" in str(hint.content)
            await pilot.press("enter")
            await _settle(app, pilot)
            assert app._forwarder is None and app.query_one("#siem").has_class("-failing")
            assert "Not forwarding" in faceplate_text(app.query_one("#siem-status", Static).content)

            field.value = str(target)
            await pilot.press("enter")
            await _settle(app, pilot)
            assert app._forwarder is not None and app._forwarder.destination.path == target
            assert not app.query_one("#siem").has_class("-failing")
            assert str(app.query_one("#siem-hint", Static).content) == ""

            await pilot.click("#fmt-json")  # a new format reopens the link
            await pilot.pause()
            assert app._forwarder.format is Format.JSON

            field.value = ""
            field.focus()
            await pilot.press("enter")
            await pilot.pause()
            assert app._forwarder is None
            assert app._timeline[-1][1:] == ("SIEM", "Forwarding off")

    asyncio.run(drive())


def test_send_test_from_the_faceplate_reports_back(udp_collector):
    host, port = udp_collector.getsockname()
    forwarder = SiemForwarder.open(parse_destination(f"udp://{host}:{port}"), Format.CEF)
    app = MonitorApp(Baseline.of("10.10.30.10"), forwarder=forwarder)

    async def drive():
        async with app.run_test(size=(140, 44)) as pilot:
            await pilot.click("#siem-test")
            for _ in range(60):
                await asyncio.sleep(0.05)
                if app._siem_test is not None:
                    break
            await _settle(app, pilot)
            assert app._siem_test is not None and app._siem_test.outcome is Outcome.SENT
            assert b"pyscan-test" in udp_collector.recv(65535)
            shown = faceplate_text(app.query_one("#siem-status", Static).content)
            assert "Last test Sent at" in shown and "UDP cannot confirm delivery" in shown
            assert "Test event sent" in app._timeline[-1][2]

    asyncio.run(drive())


def test_send_test_without_a_destination_asks_for_one():
    app = MonitorApp(Baseline.of("10.10.30.10"))

    async def drive():
        async with app.run_test(size=(140, 44)) as pilot:
            await pilot.click("#siem-test")
            await pilot.pause()
            log = " ".join(strip.text for strip in app.query_one("#alarms", RichLog).lines)
            assert "Enter a destination first" in log
            assert app.focused is app.query_one("#siem-dest", Input)

    asyncio.run(drive())


def test_the_faceplate_renders_every_state_in_words():
    udp = Destination(Kind.UDP, host="10.10.50.5", port=514)
    assert "Off" in faceplate_text(siem_faceplate(None))
    assert "Ready" in faceplate_text(siem_faceplate(ForwarderStats(udp, Format.CEF)))
    waiting = faceplate_text(siem_faceplate(ForwarderStats(udp, Format.CEF, sent=3, pending=2, last_sent=1.0)))
    assert "Waiting 2" in waiting and "Sent 3" in waiting
    assert "Sending..." in faceplate_text(siem_faceplate(None, testing=True))
