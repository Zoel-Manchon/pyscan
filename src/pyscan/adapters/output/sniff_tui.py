"""Textual TUI: a live scrolling packet view.

Source-agnostic — it consumes any iterator of (ts, linktype, bytes) | None,
so the same UI renders a .pcap replay or a live AF_PACKET capture. textual is
an optional dependency (`pip install pyscan[tui]`); this module is only imported
when the --tui/--live path runs, so the rest of the tool needs nothing extra.

Pausing freezes the view, not the capture: packets that arrive while paused
are held and appear when the view resumes, so pausing to read never loses one.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Iterator

from rich.text import Text
from textual import work
from textual.app import App, ComposeResult
from textual.message import Message
from textual.widgets import DataTable, Footer, Header, Static
from textual.worker import get_current_worker

from pyscan.adapters.output import theme
from pyscan.domain.packet import Packet, decode

PacketSource = Iterator[tuple[float, int, bytes] | None]

# A paused live capture keeps arriving; past this many held packets the oldest
# make way, and the status strip says how many were let go.
MAX_HELD = 100_000

# The view keeps the newest rows only, so a multi-gigabyte capture or a long
# live session scrolls in bounded memory. Rows are dropped in batches: removing
# one per packet would make every arrival pay for a table re-layout.
MAX_ROWS = 50_000
TRIM_ROWS = 5_000


class PacketArrived(Message):
    def __init__(self, packet: Packet) -> None:
        self.packet = packet
        super().__init__()


class SourceFinished(Message):
    """The source has no more packets, or failed part-way (a truncated file)."""

    def __init__(self, error: str | None = None) -> None:
        self.error = error
        super().__init__()


def _close(source: object) -> None:
    close = getattr(source, "close", None)
    if callable(close):
        close()


class SniffApp(App[None]):
    TITLE = "Packet sniffer"
    CSS = (
        theme.TUI_CSS
        + """
    #packets { height: 1fr; }
    """
    )
    BINDINGS = [
        ("p", "toggle_pause", "Pause or resume"),
        ("c", "clear", "Clear"),
        ("q", "quit", "Quit"),
    ]

    def __init__(self, source: PacketSource, title_text: str = "capture") -> None:
        super().__init__()
        self._source = source
        self._title_text = title_text
        self._paused = False
        self._finished = False
        self._error: str | None = None
        self._row_keys: deque[object] = deque()
        self._trimmed = 0
        self._held: deque[Packet] = deque(maxlen=MAX_HELD)
        self._dropped = 0
        self._counts: dict[str, int] = {}
        self._n = 0
        self._t0: float | None = None
        self.sub_title = title_text
        theme.install_textual_theme(self)

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        yield Static(id="stats", classes="status-strip")
        yield DataTable(id="packets", zebra_stripes=True)
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#packets", DataTable)
        table.add_column("#", key="n")
        table.add_column("Time", key="time")
        table.add_column("Source", key="src")
        table.add_column("Destination", key="dst")
        table.add_column("Protocol", key="proto")
        table.add_column("Length", key="len")
        table.add_column("Info", key="info")
        table.cursor_type = "row"
        self._refresh_stats()
        self.capture()

    @work(thread=True, exclusive=True)
    def capture(self) -> None:
        worker = get_current_worker()
        try:
            for item in self._source:
                if worker.is_cancelled:
                    return
                if item is None:  # heartbeat
                    continue
                ts, linktype, frame = item
                self.post_message(PacketArrived(decode(frame, linktype, ts)))
        except Exception as exc:  # a truncated file or a dead interface, mid-stream
            self.post_message(SourceFinished(error=str(exc)))
            return
        finally:
            _close(self._source)  # release a live socket now, not at garbage collection
        self.post_message(SourceFinished())

    def on_packet_arrived(self, message: PacketArrived) -> None:
        if self._paused:
            if len(self._held) == MAX_HELD:
                self._dropped += 1  # the deque lets the oldest go on append
            self._held.append(message.packet)
            self._refresh_stats()
            return
        self._show(message.packet)
        self.query_one("#packets", DataTable).scroll_end(animate=False)
        self._refresh_stats()

    def on_source_finished(self, message: SourceFinished) -> None:
        self._finished = True
        self._error = message.error
        self._refresh_stats()

    def _show(self, pkt: Packet) -> None:
        self._n += 1
        if self._t0 is None:
            self._t0 = pkt.ts
        label = theme.protocol_label(pkt)
        self._counts[label.plain] = self._counts.get(label.plain, 0) + 1
        table = self.query_one("#packets", DataTable)
        key = table.add_row(
            Text(str(self._n), style=theme.MUTED, justify="right"),
            Text(f"{pkt.ts - self._t0:.3f}", style=theme.MUTED, justify="right"),
            theme.endpoint(pkt.src, pkt.sport),
            theme.endpoint(pkt.dst, pkt.dport),
            label,
            Text(str(pkt.length), style=theme.MUTED, justify="right"),
            theme.untrusted(pkt.info),
        )
        self._row_keys.append(key)
        if len(self._row_keys) > MAX_ROWS + TRIM_ROWS:
            for _ in range(TRIM_ROWS):
                table.remove_row(self._row_keys.popleft())
            self._trimmed += TRIM_ROWS

    def _refresh_stats(self) -> None:
        line = Text()
        if self._paused:
            line.append(f" {theme.UNICODE.paused} Paused ", style=f"bold {theme.GROUND} on {theme.SIGNAL}")
            held = len(self._held)
            line.append(f"  {held} new {'packet' if held == 1 else 'packets'} held", style=theme.STEEL)
            if self._dropped:
                line.append(f", {self._dropped} oldest let go", style=theme.STEEL)
        elif self._error:
            line.append(f"Capture stopped: {self._error}", style=f"bold {theme.CRITICAL}")
        elif self._finished:
            line.append("Capture finished", style=f"bold {theme.INK}")
        else:
            line.append(f"{theme.UNICODE.running} Capturing", style=f"bold {theme.SIGNAL}")

        line.append("     ")
        line.append(str(self._n), style=f"bold {theme.INK}")
        line.append(" packets", style=theme.STEEL)
        if self._trimmed:
            line.append(f" (showing the latest {len(self._row_keys):,})", style=theme.STEEL)
        for name, count in sorted(self._counts.items(), key=lambda kv: (-kv[1], kv[0])):
            line.append("     ")
            line.append(name, style=theme.STEEL)
            line.append(f" {count}", style=theme.INK)
        self.query_one("#stats", Static).update(line)

    def action_toggle_pause(self) -> None:
        self._paused = not self._paused
        if not self._paused:
            held, self._held, self._dropped = self._held, deque(maxlen=MAX_HELD), 0
            for pkt in held:
                self._show(pkt)
            self.query_one("#packets", DataTable).scroll_end(animate=False)
        self._refresh_stats()

    def action_clear(self) -> None:
        self.query_one("#packets", DataTable).clear()
        self._n = 0
        self._counts = {}
        self._held.clear()
        self._row_keys.clear()
        self._trimmed = 0
        self._dropped = 0
        self._t0 = None
        self._refresh_stats()


def run_sniff_tui(source: PacketSource, title_text: str = "capture") -> None:
    SniffApp(source, title_text).run()
