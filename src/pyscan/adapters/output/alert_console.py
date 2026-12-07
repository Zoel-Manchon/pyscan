"""Terminal output for OT alerts — the mini-IDS view.

Every alert is one alarm-list entry: a priority badge, then what happened, which
ATT&CK for ICS technique it maps to, and what to do about it. That last line is
the one that matters at 3am, so it is never optional.

The closing summary is an annunciator: one count per priority, lit only when
something of that priority actually happened.
"""

from __future__ import annotations

from collections import Counter

from rich.console import Console
from rich.text import Text

from pyscan.adapters.output import theme
from pyscan.domain.ot_detect import Alert, Detector, Severity

_PRIORITY_ORDER = (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.INFO)


def annunciator(counts: Counter[Severity], glyphs: theme.Glyphs = theme.UNICODE) -> Text:
    """One count per priority; a priority with no alerts stays grey."""
    line = Text()
    for i, severity in enumerate(_PRIORITY_ORDER):
        if i:
            line.append("   ")
        count = counts.get(severity, 0)
        label = f"{glyphs.severity[severity]} {count} {severity.value}"
        if count:
            line.append(label, style=f"bold {theme.SEVERITY_COLOUR[severity]}")
        else:
            line.append(label, style=theme.MUTED)
    return line


class AlertConsoleSink:
    """Prints alerts as they arrive, then a closing summary."""

    def __init__(self, console: Console | None = None) -> None:
        self._console = console or Console()
        self._glyphs = theme.glyphs_for(self._console)
        self._shown: Counter[Severity] = Counter()

    def emit(self, alert: Alert) -> None:
        self._shown[alert.severity] += 1
        self._console.print(theme.alert_block(alert, theme.clock(alert.ts), self._glyphs))

    def summary(self, detector: Detector) -> None:
        sources = ", ".join(sorted(detector.hostile_sources)) or "none"
        operations = ", ".join(sorted(detector.observed_operations)) or "none"

        self._console.print()
        self._console.print(theme.heading("Summary"))
        totals = Text(style=theme.MUTED)
        totals.append(str(detector.packets), style=theme.STRONG)
        totals.append(" OT packets reviewed, ")
        totals.append(str(detector.alerts), style=theme.STRONG)
        totals.append(" alerts raised")
        hidden = detector.alerts - sum(self._shown.values())
        if hidden > 0:
            totals.append(f" ({hidden} below --min-severity not shown)")
        self._console.print(totals)
        self._console.print(annunciator(self._shown, self._glyphs))

        hostile = Text("Hostile sources: ", style=theme.MUTED)
        hostile.append(sources, style=f"bold {theme.CRITICAL}" if detector.hostile_sources else theme.MUTED)
        self._console.print(hostile)
        seen = Text("Operations seen: ", style=theme.MUTED)
        seen.append(operations)
        self._console.print(seen)
