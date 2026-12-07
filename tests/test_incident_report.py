"""The incident report says what was observed, and claims nothing that was not.

It is the document people trust after the exercise, so these tests pin the two
things that matter: the ATT&CK section is built from the techniques the rules
actually raised, and the containment section never says an action was taken.
"""

from __future__ import annotations

from datetime import UTC, datetime

from pyscan.adapters.output.incident_report import build_report
from pyscan.application.monitor_service import MonitorService
from pyscan.domain import ot_traffic
from pyscan.domain.attack_ics import kill_chain_position, split_techniques, tactic_of
from pyscan.domain.ot_detect import Baseline, Detector, Severity

NOW = datetime(2026, 3, 1, 9, 30, tzinfo=UTC)


def lab_run(baseline: Baseline) -> tuple[Detector, list[tuple[str, str, str]]]:
    detector = Detector(baseline=baseline)
    frames = [(ts, 1, frame) for ts, frame in ot_traffic.build_frames()]
    timeline = [
        (datetime.fromtimestamp(a.ts, tz=UTC).strftime("%H:%M:%S"), a.severity.value, a.summary)
        for a in MonitorService(detector, min_severity=Severity.INFO).run(frames)
    ]
    return detector, timeline


def full_baseline() -> Baseline:
    return Baseline.of(ot_traffic.HMI, f"{ot_traffic.PLC},{ot_traffic.RTU}")


def test_techniques_are_split_and_placed_on_the_kill_chain():
    assert split_techniques("T0855 Unauthorized Command Message / T0836 Modify Parameter") == [
        ("T0855", "Unauthorized Command Message"),
        ("T0836", "Modify Parameter"),
    ]
    assert tactic_of("T0846") == "Discovery"
    assert tactic_of("T9999") == "Other"
    assert kill_chain_position("Discovery") < kill_chain_position("Impair Process Control")
    assert kill_chain_position("Other") > kill_chain_position("Impact")


def test_the_detector_counts_priorities_and_techniques():
    detector, _ = lab_run(full_baseline())
    assert sum(detector.severity_counts.values()) == detector.alerts
    assert detector.severity_counts[Severity.CRITICAL] >= 1
    assert any(key.startswith("T0855 ") for key in detector.technique_counts)


def test_the_attack_section_lists_what_was_raised_in_kill_chain_order():
    detector, timeline = lab_run(full_baseline())
    report = build_report(detector, timeline, now=NOW)
    attack = report.split("## 4.")[1].split("## 5.")[0]
    assert "| Discovery | T0846 Remote System Discovery |" in attack
    assert attack.index("Discovery") < attack.index("Impair Process Control")
    assert "T0843" not in attack  # no program download happened in the lab


def test_containment_is_a_checklist_not_a_claim():
    detector, timeline = lab_run(full_baseline())
    report = build_report(detector, timeline, now=NOW)
    containment = report.split("## 5.")[1]
    assert "- [ ] Isolate `10.10.30.142` by ACL at the IDMZ" in containment
    assert "- [x]" not in containment
    assert "Source isolated" not in report
    assert "Status: open" in containment


def test_the_header_counts_priorities_and_the_alert_window():
    detector, timeline = lab_run(full_baseline())
    report = build_report(detector, timeline, now=NOW)
    assert f"{detector.severity_counts[Severity.CRITICAL]} CRITICAL" in report
    assert "Alert window: 22:13:26 to 22:13:34 UTC." in report


def test_without_a_baseline_nobody_is_called_hostile():
    detector, timeline = lab_run(Baseline())
    report = build_report(detector, timeline, now=NOW)
    assert "No source was confirmed hostile" in report
    assert "Isolate `" not in report


def test_a_quiet_run_says_so():
    report = build_report(Detector(), now=NOW)
    assert "No alerts were raised" in report
    assert "_(no techniques observed)_" in report
    assert "Alert window" not in report


def test_timeline_text_cannot_carry_terminal_escapes():
    report = build_report(Detector(), [("10:00:00", "NOTE", "seen \x1b[2J here")], now=NOW)
    assert "\x1b" not in report and "\\x1b[2J" in report
