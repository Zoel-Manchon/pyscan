"""Markdown incident report — the artefact you hand over when the shift ends.

Pure enough to test: given a detector's state and a timeline of events, it
returns the report as a string. Writing it to disk is one line on top, so the
formatting can be asserted without touching a filesystem.

Everything in it is derived from what was observed. The ATT&CK section lists
the techniques the rules actually raised, placed on the kill chain; the
containment section is a checklist of recommended actions, every box unticked,
because this tool has not isolated anything and a report that said it had
would be wrong in the one document people trust afterwards.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from pyscan.adapters.output.sanitize import safe_text
from pyscan.domain.attack_ics import kill_chain_position, split_techniques, tactic_of
from pyscan.domain.ot_detect import Detector, Severity
from pyscan.domain.ot_ports import describe_ports

TimelineEntry = tuple[str, str, str]  # (UTC time, kind, detail)

_PRIORITIES = (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.INFO)
_CLOCK = re.compile(r"^\d{2}:\d{2}:\d{2}$")

# Technique ids that mean the process itself was touched, and what to do then.
_PROCESS_TOUCHED = {"T0855", "T0836"}
_EXTRA_ACTIONS: tuple[tuple[frozenset[str], str], ...] = (
    (frozenset({"T0843"}), "Compare the controller's program with the last known-good copy before it runs again."),
    (frozenset({"T0858", "T0813"}), "Confirm the controller's operating mode and run state with operations."),
    (frozenset({"T0804"}), "Restore and verify telemetry; do not trust a quiet HMI until it is confirmed."),
    (frozenset({"T0816"}), "Confirm every restarted device came back in its expected mode and configuration."),
    (frozenset({"T0845"}), "Treat the uploaded program as disclosed: review what it reveals about the process."),
    (frozenset({"T0867"}), "Compare the device's files and firmware with a known-good copy."),
    (frozenset({"T0836"}), "Read back every changed parameter and restore it from the configuration of record."),
)


def _severity_breakdown(detector: Detector) -> str:
    parts = [f"{detector.severity_counts.get(s, 0)} {s.value}" for s in _PRIORITIES]
    return ", ".join(parts)


def _window(timeline: Sequence[TimelineEntry]) -> str | None:
    """First and last alert time, from the alert entries of the timeline."""
    alert_kinds = {s.value for s in Severity}
    times = sorted(when for when, kind, _ in timeline if kind in alert_kinds and _CLOCK.match(when))
    if not times:
        return None
    return times[0] if times[0] == times[-1] else f"{times[0]} to {times[-1]}"


def _draft_summary(detector: Detector) -> str:
    if not detector.alerts:
        return "No alerts were raised in the traffic reviewed."
    critical = detector.severity_counts.get(Severity.CRITICAL, 0)
    if detector.hostile_sources:
        sources = ", ".join(f"`{s}`" for s in sorted(detector.hostile_sources))
        operations = ", ".join(sorted(detector.observed_operations)) or "unclassified traffic"
        return (
            f"{sources} reached protected OT devices without being the HMI, and sent: {operations}. "
            f"{detector.alerts} alerts were raised, {critical} of them critical."
        )
    return (
        f"{detector.alerts} alerts were raised, {critical} of them critical. No source was confirmed "
        "hostile: without a known HMI (--hmi) the engine cannot tell an operator from an intruder."
    )


def _attack_table(detector: Detector) -> list[str]:
    if not detector.technique_counts:
        return ["_(no techniques observed)_"]
    rows = []
    for technique, count in detector.technique_counts.items():
        pairs = split_techniques(technique)
        tactic = tactic_of(pairs[0][0]) if pairs else "Other"
        rows.append((kill_chain_position(tactic), tactic, technique, count))
    rows.sort(key=lambda r: (r[0], r[2]))
    lines = [
        "Techniques raised by the rules, in kill-chain order. The furthest tactic",
        "reached is how far the intrusion got.",
        "",
        "| Tactic | Technique | Alerts |",
        "| --- | --- | ---: |",
    ]
    lines += [f"| {tactic} | {technique} | {count} |" for _, tactic, technique, count in rows]
    return lines


def _containment(detector: Detector) -> list[str]:
    seen = {tid for technique in detector.technique_counts for tid, _ in split_techniques(technique)}
    actions = [
        f"Isolate `{source}` by ACL at the IDMZ: block the source, not the PLC."
        for source in sorted(detector.hostile_sources)
    ]
    if seen & _PROCESS_TOUCHED:
        actions.append("Coordinate setpoint and breaker restoration with operations before reverting anything.")
    actions += [action for ids, action in _EXTRA_ACTIONS if seen & ids]
    actions += [
        "Preserve the capture and this report as evidence.",
        "Allow-list the sources permitted to reach the PLC, and alert on any write from a source other than the HMI.",
    ]
    return [
        "Status: open. These are recommended actions, not a record of what was done.",
        "Tick each one when it is complete.",
        "",
        *[f"- [ ] {action}" for action in actions],
    ]


def build_report(
    detector: Detector,
    timeline: Sequence[TimelineEntry] = (),
    now: datetime | None = None,
) -> str:
    stamp = now or datetime.now(UTC)
    sources = ", ".join(sorted(detector.hostile_sources)) or "-"
    operations = ", ".join(sorted(detector.observed_operations)) or "-"

    lines = [
        f"# INC-{stamp.strftime('%Y%m%d')}-01 - OT incident",
        "",
        f"Generated: {stamp.strftime('%Y-%m-%d %H:%M:%S')} UTC",
        f"Traffic reviewed: {detector.packets} OT packets, {detector.alerts} alerts raised "
        f"({_severity_breakdown(detector)}).",
    ]
    window = _window(timeline)
    if window:
        lines.append(f"Alert window: {window} UTC.")
    lines += [
        "",
        "## 1. Executive summary",
        "",
        f"Draft from the alerts, to confirm: {_draft_summary(detector)}",
        "",
        "_[fill in: what happened, over what window, current status]_",
        "",
        "## 2. Indicators of compromise",
        "",
        f"- Hostile source(s): `{sources}`",
        f"- Operations observed: `{operations}`",
        f"- OT ports in scope: {describe_ports()}",
        "",
        "## 3. Timeline (UTC)",
        "",
    ]
    if timeline:
        lines += [
            f"- **{safe_text(when)}** - {safe_text(kind)} - {safe_text(detail)}" for when, kind, detail in timeline
        ]
    else:
        lines.append("_(no events recorded)_")

    lines += ["", "## 4. ATT&CK for ICS mapping", "", *_attack_table(detector)]
    lines += ["", "## 5. Containment and recommendations", "", *_containment(detector)]
    lines += [
        "",
        "---",
        "",
        "Availability > Integrity > Confidentiality. Detect, map, document, isolate the source, report.",
    ]
    return "\n".join(lines) + "\n"


def write_report(
    path: str | Path,
    detector: Detector,
    timeline: Sequence[TimelineEntry] = (),
    now: datetime | None = None,
) -> Path:
    target = Path(path)
    target.write_text(build_report(detector, timeline, now), encoding="utf-8")
    return target
