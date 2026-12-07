"""How SIEM forwarding looks, on the command line and in the command centre.

A SIEM link is equipment, and it is drawn the way an HMI draws equipment: say
nothing loud while it works. Healthy forwarding is grey. Only a failure gets
colour, and it gets the HIGH priority's orange, triangle and a word, the same
three cues as an alarm: losing the SOC's copy of the alerts is serious, but
it is not the plant under attack, and the console still holds every alert.

The counters say "sent", not "delivered". Over UDP nothing comes back to say
an event arrived, and pyscan does not claim what it cannot know.
"""

from __future__ import annotations

from rich.console import Console
from rich.table import Table
from rich.text import Text

from pyscan.adapters.output import theme
from pyscan.adapters.output.sanitize import safe_text
from pyscan.adapters.output.siem import CheckResult, ForwarderStats, Kind, LinkState, Outcome
from pyscan.domain.ot_detect import Severity

FAILING = f"bold {theme.HIGH}"


def state_text(stats: ForwarderStats | None, glyphs: theme.Glyphs = theme.UNICODE) -> Text:
    """The link's state as shape and word; coloured only when it is failing."""
    if stats is None:
        return _quiet(glyphs.severity[Severity.INFO], "Off")
    state = stats.state
    if state is LinkState.FAILING:
        return Text(f"{glyphs.severity[Severity.HIGH]} {state.value}", style=FAILING)
    glyph = glyphs.running if state is LinkState.FORWARDING else glyphs.severity[Severity.INFO]
    return _quiet(glyph, state.value)


def _quiet(glyph: str, word: str) -> Text:
    text = Text(f"{glyph} ", style=theme.MUTED)
    text.append(word, style=theme.STRONG)
    return text


def failed_text(failed: int, glyphs: theme.Glyphs = theme.UNICODE) -> Text:
    """A count of alerts the SIEM will never see. Zero is normal, so it is grey."""
    if not failed:
        return Text("0", style=theme.MUTED)
    return Text(f"{glyphs.severity[Severity.HIGH]} {failed}", style=FAILING)


def wall_clock(ts: float | None) -> str:
    return f"{theme.clock(ts)} UTC" if ts else "not yet"


def _plural(n: int, noun: str) -> str:
    return f"{n} {noun}" if n == 1 else f"{n} {noun}s"


# ---------------------------------------------------------------------------
# the end of a `pyscan monitor` run
# ---------------------------------------------------------------------------
def forwarding_summary(console: Console, all_stats: list[ForwarderStats], glyphs: theme.Glyphs) -> None:
    """Where the alerts went, how many got there, and what to do if some did not."""
    console.print()
    console.print(theme.heading("SIEM forwarding"))
    table = theme.data_table()
    table.add_column("Destination", overflow="fold")
    table.add_column("Format")
    table.add_column("Sent", justify="right")
    table.add_column("Failed", justify="right")
    table.add_column("Last sent")
    for stats in all_stats:
        table.add_row(
            theme.untrusted(str(stats.destination), style=theme.STRONG),
            Text(stats.format.label, style=theme.MUTED),
            Text(str(stats.sent)),
            failed_text(stats.failed, glyphs),
            Text(wall_clock(stats.last_sent), style=theme.MUTED),
        )
    console.print(table)

    for stats in all_stats:
        if not stats.failed:
            continue
        lost = Text(f"{glyphs.severity[Severity.HIGH]} ", style=FAILING)
        lost.append(f"{_plural(stats.failed, 'alert')} did not reach {stats.destination}", style=FAILING)
        lost.append(f": {stats.last_error}." if stats.last_error else ".", style=theme.STRONG)
        console.print(theme.Trimmed(lost))
        console.print(_next_step("Each one is in the output above. Check the link with", stats))


def _next_step(what: str, stats: ForwarderStats) -> Text:
    line = Text(f"  {what}:  ", style=theme.MUTED)
    line.append(f"pyscan siem test {safe_text(str(stats.destination))}", style=theme.ACCENT)
    return line


# ---------------------------------------------------------------------------
# `pyscan siem test`
# ---------------------------------------------------------------------------
def check_report(console: Console, result: CheckResult, glyphs: theme.Glyphs) -> None:
    """The destination, the format, the outcome, and the exact line on the wire."""
    destination = result.destination
    console.print(theme.heading("SIEM test", "one sample event, sent now"))

    grid = Table.grid(padding=(0, 3))
    grid.add_column(style=theme.MUTED, no_wrap=True)
    grid.add_column()
    where = theme.untrusted(str(destination), style=theme.STRONG)
    where.append(f"  {destination.via}", style=theme.MUTED)
    grid.add_row("Destination", where)
    grid.add_row("Format", Text(result.format.label, style=theme.STRONG))
    grid.add_row("Result", _outcome(result, glyphs))
    console.print(theme.Trimmed(grid))

    console.print()
    label = "Line sent" if result.outcome is not Outcome.FAILED else "Line pyscan tried to send"
    console.print(Text(label, style=theme.MUTED))
    # On a terminal the line is folded to be read. Piped or redirected, it is
    # written whole, so the file holds exactly the one line the SIEM received.
    line = theme.untrusted(result.line)
    line.overflow = "fold"
    console.print(line, soft_wrap=not console.is_terminal)
    console.print()
    console.print(_advice(result))


def _outcome(result: CheckResult, glyphs: theme.Glyphs) -> Text:
    destination = result.destination
    if result.outcome is Outcome.FAILED:
        text = Text(f"{glyphs.severity[Severity.HIGH]} Not delivered", style=FAILING)
        text.append(f": {result.error}" if result.error else "", style=theme.STRONG)
        return text
    if result.outcome is Outcome.SENT:
        text = Text("Sent", style=theme.STRONG)
        text.append(
            f". {destination.host} did not report the port closed, but UDP cannot confirm delivery",
            style=theme.MUTED,
        )
        return text
    if destination.kind is Kind.FILE:
        text = Text("Written", style=theme.STRONG)
        text.append(". A log shipper tailing this file picks it up from here", style=theme.MUTED)
        return text
    text = Text("Delivered", style=theme.STRONG)
    text.append(f". {destination.address} accepted the connection and the event", style=theme.MUTED)
    return text


def _advice(result: CheckResult) -> Text:
    destination = result.destination
    if result.outcome is not Outcome.FAILED:
        line = Text("  Find it in the SIEM:  ", style=theme.MUTED)
        line.append("pyscan-test", style=theme.ACCENT)
        line.append("  then check each field landed where your parser expects it.", style=theme.MUTED)
        return line
    if destination.kind is Kind.FILE:
        return Text("  Check the folder exists and that pyscan may write to it.", style=theme.MUTED)
    return Text(
        f"  Check that the collector listens on {destination.kind.value}/{destination.port} at "
        f"{destination.host}, and that no firewall is in the way.",
        style=theme.MUTED,
    )
