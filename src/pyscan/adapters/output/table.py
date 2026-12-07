"""Human-readable terminal output via rich — single host."""

from __future__ import annotations

from rich.console import Console
from rich.table import Table
from rich.text import Text

from pyscan.adapters.output import theme
from pyscan.domain.models import ScanReport


def version_str(product: str | None, version: str | None) -> str:
    parts = [p for p in (product, version) if p]
    return " ".join(parts) if parts else "-"


def build_port_table(report: ScanReport, show_all: bool = False, glyphs: theme.Glyphs = theme.UNICODE) -> Table:
    host = report.host
    rows = host.ports if show_all else host.open_ports
    table = theme.data_table()
    table.add_column("Port", justify="right", style=theme.STRONG)
    table.add_column("State", no_wrap=True)
    table.add_column("Service")
    table.add_column("Version", style=theme.MUTED)
    table.add_column("Latency", justify="right", style=theme.MUTED, no_wrap=True)
    for r in rows:
        latency = f"{r.latency_ms:.1f} ms" if r.latency_ms is not None else "-"
        table.add_row(
            str(r.port),
            theme.port_state_text(r.state, glyphs),
            theme.untrusted(r.service) if r.service else Text("-", style=theme.MUTED),
            theme.untrusted(version_str(r.product, r.version)),
            latency,
        )
    return table


def scan_summary(report: ScanReport) -> Text:
    """One sentence on what the scan covered, with the numbers made legible."""
    host = report.host
    line = Text(style=theme.MUTED)
    line.append(str(len(host.open_ports)), style=theme.STRONG)
    line.append(" open of ")
    line.append(str(len(host.ports)), style=theme.STRONG)
    line.append(f" ports, scanned in {theme.seconds(report.duration_s)} with {report.scan_type}")
    return line


class TableSink:
    def __init__(self, show_all: bool = False, console: Console | None = None) -> None:
        self._show_all = show_all
        self._console = console or Console()

    def emit(self, report: ScanReport) -> None:
        host = report.host
        glyphs = theme.glyphs_for(self._console)
        detail = host.ip if host.ip and host.ip != host.host else None
        self._console.print(theme.heading(host.host, detail))

        rows = host.ports if self._show_all else host.open_ports
        if not rows:
            hint = "" if self._show_all else " Add --all to list closed and filtered ports too."
            self._console.print(Text(f"No open ports found.{hint}", style=theme.MUTED))
        else:
            self._console.print(build_port_table(report, self._show_all, glyphs))

        self._console.print(scan_summary(report))
        self._console.print()
