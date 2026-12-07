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
from pyscan.domain.ot_detect import Baseline, Severity  # noqa: E402
from pyscan.domain.ot_traffic import build_frames  # noqa: E402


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
            assert app._counts[Severity.CRITICAL] == 3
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
