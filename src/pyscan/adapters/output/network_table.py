"""Network-level inventory output via rich — the asset-discovery table."""

from __future__ import annotations

from rich.console import Console
from rich.text import Text

from pyscan.adapters.output import theme
from pyscan.adapters.output.sanitize import safe_text
from pyscan.adapters.output.table import TableSink
from pyscan.domain.models import NetworkReport, PortResult
from pyscan.domain.ot_detect import OT_PORTS

_SHOWN_SERVICES = 8


def _services(open_ports: list[PortResult]) -> Text:
    """Open services as port/name, with OT services in the signal colour."""
    if not open_ports:
        return Text("-", style=theme.MUTED)
    cell = Text()
    for i, p in enumerate(open_ports[:_SHOWN_SERVICES]):
        if i:
            cell.append(", ", style=theme.MUTED)
        style = theme.ACCENT if p.port in OT_PORTS else ""
        cell.append(f"{p.port}/{safe_text(p.service) or '?'}", style=style)
    hidden = len(open_ports) - _SHOWN_SERVICES
    if hidden > 0:
        cell.append(f"  and {hidden} more", style=theme.MUTED)
    return cell


class NetworkTableSink:
    def __init__(self, detail: bool = False, console: Console | None = None) -> None:
        self._detail = detail
        self._console = console or Console()

    def emit(self, report: NetworkReport) -> None:
        self._console.print(theme.heading("Sweep", report.network))

        summary = Text(style=theme.MUTED)
        summary.append(str(report.up_count), style=theme.STRONG)
        summary.append(" of ")
        summary.append(str(report.total_candidates), style=theme.STRONG)
        summary.append(f" hosts up, swept in {theme.seconds(report.duration_s)}")
        self._console.print(summary)
        self._console.print()

        table = theme.data_table()
        table.add_column("Host", style=theme.STRONG, no_wrap=True)
        table.add_column("Open", justify="right")
        table.add_column("Services")
        for host_report in report.hosts:
            host = host_report.host
            open_ports = host.open_ports
            count = len(open_ports)
            table.add_row(
                theme.untrusted(host.ip or host.host),
                Text(str(count), style=f"bold {theme.SIGNAL}" if count else theme.MUTED),
                _services(open_ports),
            )
        self._console.print(table)

        if self._detail:
            self._console.print()
            detail_sink = TableSink(console=self._console)
            for host_report in report.hosts:
                if host_report.host.open_ports:
                    detail_sink.emit(host_report)
