"""Render decoded packets as a rich table — the mini-tshark view.

Packets are printed in batches as they are decoded, never collected first, so
`pyscan sniff` on a multi-gigabyte capture starts printing at once and runs in
constant memory. The columns have fixed minimum widths so the batches line up
as one table; the header is printed once.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable

from rich.console import Console
from rich.table import Table
from rich.text import Text

from pyscan.adapters.output import theme
from pyscan.domain.packet import Packet

BATCH = 500


class PacketTableSink:
    def __init__(self, console: Console | None = None, batch: int = BATCH) -> None:
        self._console = console or Console()
        self._batch = max(1, batch)

    def emit(self, packets: Iterable[Packet], empty_hint: str | Callable[[], str] = "") -> int:
        """Print every packet; return how many there were.

        `empty_hint` may be a callable, so a caller can explain an empty result
        with what it only knows once the stream has been read.
        """
        shown = 0
        t0: float | None = None
        batch: list[Packet] = []
        for packet in packets:
            if t0 is None:
                t0 = packet.ts
            batch.append(packet)
            if len(batch) == self._batch:
                self._print(batch, t0, first=shown + 1)
                shown += len(batch)
                batch = []
        if batch and t0 is not None:
            self._print(batch, t0, first=shown + 1)
            shown += len(batch)

        if not shown:
            hint = empty_hint() if callable(empty_hint) else empty_hint
            self._console.print(Text(f"No packets matched.{hint}", style=theme.MUTED))
            return 0
        noun = "packet" if shown == 1 else "packets"
        self._console.print(Text(f"{shown} {noun}", style=theme.MUTED))
        return shown

    def _print(self, packets: list[Packet], t0: float, first: int) -> None:
        table = theme.data_table()
        table.show_header = first == 1
        table.add_column("#", justify="right", style=theme.MUTED, min_width=5)
        table.add_column("Time", justify="right", style=theme.MUTED, min_width=9)
        table.add_column("Source", min_width=21)
        table.add_column("Destination", min_width=21)
        table.add_column("Protocol", no_wrap=True, min_width=8)
        table.add_column("Length", justify="right", style=theme.MUTED, min_width=6)
        table.add_column("Info")
        for i, p in enumerate(packets, first):
            _add_row(table, i, p, t0)
        self._console.print(table)


def _add_row(table: Table, i: int, p: Packet, t0: float) -> None:
    table.add_row(
        str(i),
        f"{p.ts - t0:.3f}",
        theme.endpoint(p.src, p.sport),
        theme.endpoint(p.dst, p.dport),
        theme.protocol_label(p),
        str(p.length),
        theme.untrusted(p.info),
    )
