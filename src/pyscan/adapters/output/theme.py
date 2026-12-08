"""One visual language for every screen pyscan draws.

The look is borrowed from the place this tool is used: a control room. A
high-performance HMI (ISA-101) keeps the normal state grey and spends colour
only on what is abnormal, so that when something lights up an operator knows
it means something. pyscan follows the same rule:

- Normal data is grey. Primary text is the terminal's own foreground.
- One calm blue, "signal", marks what you came to find or can act on: an open
  port, an OT conversation, a command to type, the focused control.
- Red, orange and yellow belong to alarms and nothing else. A closed port is
  not an alarm, so it is never red.
- Alarm priority is coded three ways, as ISA-18.2 alarm indicators are: colour,
  shape and text. It survives a colour-blind analyst and a monochrome terminal.

Every renderer and both TUIs take their colours, glyphs and table shapes from
here, so the CLI and the TUIs cannot drift apart. Nothing here knows about
sockets or detection rules; it only decides how things look.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from rich import box
from rich.console import Console, ConsoleOptions, RenderableType, RenderResult
from rich.rule import Rule
from rich.segment import Segment
from rich.table import Table
from rich.text import Text

from pyscan.adapters.output.sanitize import safe_text
from pyscan.domain.models import PortState
from pyscan.domain.ot_detect import Alert, Severity
from pyscan.domain.ot_ports import ot_protocol

if TYPE_CHECKING:
    from pyscan.domain.packet import Packet

# ---------------------------------------------------------------------------
# palette
# ---------------------------------------------------------------------------
GROUND = "#2A2F34"  # TUI background: control-room grey, not black
PANEL = "#353B41"  # raised surfaces: header, tables, inputs
RAISED = "#40474E"  # an annunciator tile that is not lit
LINE = "#5A636C"  # rules and borders
STEEL = "#97A1AB"  # secondary text, and the normal state
INK = "#E4E7EA"  # primary text, where pyscan owns the background
SIGNAL = "#6AA6DE"  # the one colour that is not an alarm

CRITICAL = "#E5484D"
HIGH = "#EE8A3C"
MEDIUM = "#E3C341"

# Rich style strings. Literal styles rather than a named rich Theme, so a sink
# handed any Console (a test's, a caller's) renders without a lookup failing.
MUTED = STEEL
RULE = "#6B747D"  # a CLI rule must survive both dark and light terminals
ACCENT = SIGNAL
STRONG = "bold"

SEVERITY_COLOUR: dict[Severity, str] = {
    Severity.CRITICAL: CRITICAL,
    Severity.HIGH: HIGH,
    Severity.MEDIUM: MEDIUM,
    Severity.INFO: STEEL,
}

# A lit badge: severity colour behind the text. INFO is not an alarm, so it
# gets no fill, only an outline of grey.
_BADGE: dict[Severity, str] = {
    Severity.CRITICAL: f"bold #FFFFFF on {CRITICAL}",
    Severity.HIGH: f"bold #000000 on {HIGH}",
    Severity.MEDIUM: f"bold #000000 on {MEDIUM}",
    Severity.INFO: f"{INK} on {RAISED}",
}

PORT_STATE_STYLE: dict[PortState, str] = {
    PortState.OPEN: f"bold {SIGNAL}",
    PortState.CLOSED: STEEL,
    PortState.FILTERED: STEEL,
    PortState.OPEN_FILTERED: f"italic {STEEL}",
    PortState.UNKNOWN: f"dim {STEEL}",
}

# Transport and link-layer protocols are background; OT protocols are what an
# analyst is looking for, so they are named and given the signal colour.
_QUIET_PROTOCOLS = frozenset({"ICMP", "ICMPv6", "ARP", "?"})


# ---------------------------------------------------------------------------
# glyphs, with an ASCII stand-in for consoles that cannot encode them
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class Glyphs:
    arrow: str
    severity: dict[Severity, str]
    open_port: str
    paused: str
    running: str


UNICODE = Glyphs(
    arrow="→",
    severity={
        Severity.CRITICAL: "◆",
        Severity.HIGH: "▲",
        Severity.MEDIUM: "▼",
        Severity.INFO: "○",
    },
    open_port="●",
    paused="❚❚",
    running="●",
)

ASCII = Glyphs(
    arrow="->",
    severity={
        Severity.CRITICAL: "*",
        Severity.HIGH: "^",
        Severity.MEDIUM: "v",
        Severity.INFO: "o",
    },
    open_port="*",
    paused="||",
    running="*",
)


def can_encode(console: Console, text: str) -> bool:
    """Whether this console's output encoding can carry `text`.

    A Windows console on a legacy code page (cp1252) raises UnicodeEncodeError
    on a geometric shape, which would take the whole command down. Asking first
    is cheaper than a crash in the middle of an incident.
    """
    encoding = getattr(console.file, "encoding", None) or "utf-8"
    try:
        text.encode(encoding)
    except (UnicodeEncodeError, LookupError):
        return False
    return True


_PROBE = UNICODE.arrow + "".join(UNICODE.severity.values()) + UNICODE.open_port + UNICODE.paused


def glyphs_for(console: Console) -> Glyphs:
    return UNICODE if can_encode(console, _PROBE) else ASCII


# ---------------------------------------------------------------------------
# building blocks
# ---------------------------------------------------------------------------
def data_table(*, title: str | None = None) -> Table:
    """The one table shape: a quiet header, one rule under it, no frame."""
    return Table(
        box=box.SIMPLE_HEAD,
        header_style=f"bold {STEEL}",
        border_style=RULE,
        title=title,
        title_style=STRONG,
        title_justify="left",
        pad_edge=False,
        show_edge=False,
    )


def untrusted(value: str | None, style: str = "") -> Text:
    """Text that came off the network, with its control characters defused."""
    return Text(safe_text(value), style=style)


def heading(title: str, detail: str | None = None) -> Rule:
    """A section heading: what this block is about, then a quiet rule."""
    text = untrusted(title, style=STRONG)
    if detail:
        text.append(f"  {safe_text(detail)}", style=MUTED)
    return Rule(text, align="left", style=RULE)


def severity_badge(severity: Severity, glyphs: Glyphs = UNICODE) -> Text:
    """A fixed-width alarm badge: shape, then priority, on its colour."""
    return Text(f" {glyphs.severity[severity]} {severity.value:<8} ", style=_BADGE[severity])


def severity_text(severity: Severity, glyphs: Glyphs = UNICODE) -> Text:
    """The same priority as plain coloured text, for tables and timelines."""
    colour = SEVERITY_COLOUR[severity]
    style = f"bold {colour}" if severity is not Severity.INFO else colour
    return Text(f"{glyphs.severity[severity]} {severity.value}", style=style)


class Trimmed:
    """Render something, then drop the padding a grid leaves at each line's end.

    Copying an alert into a ticket should not drag a line of spaces with it.
    """

    def __init__(self, renderable: RenderableType) -> None:
        self.renderable = renderable

    def __rich_console__(self, console: Console, options: ConsoleOptions) -> RenderResult:
        for line in console.render_lines(self.renderable, options, pad=False):
            while line and not line[-1].control and not line[-1].text.strip():
                line.pop()
            if line:
                last = line[-1]
                line[-1] = Segment(last.text.rstrip(), last.style, last.control)
            yield from line
            yield Segment.line()


def route(alert: Alert) -> str:
    """Who talked to whom, as plain text; an inventory alarm names only its device."""
    return f"{alert.src} -> {alert.dst}" if alert.dst else alert.src


def alert_block(alert: Alert, clock: str, glyphs: Glyphs = UNICODE) -> Trimmed:
    """One alert as an alarm-list entry, shared by the console and the TUI.

    The badge sits in its own column, so a long summary wraps under the
    summary instead of under the badge, and every alert reads as one block.
    """
    body = Text()
    body.append(clock, style=MUTED)
    body.append("  ")
    body.append(safe_text(alert.src), style=STRONG)
    if alert.dst:  # an inventory alarm is about one device, not a conversation
        body.append(f" {glyphs.arrow} ", style=MUTED)
        body.append(safe_text(alert.dst), style=STRONG)
    body.append("  ")
    body.append(safe_text(alert.protocol), style=ACCENT)
    body.append("  ")
    body.append(safe_text(alert.summary))
    if alert.technique:
        body.append("\nATT&CK: ", style=MUTED)
        body.append(safe_text(alert.technique))
    body.append("\nAction: ", style=MUTED)
    body.append(safe_text(alert.action), style=STRONG if alert.severity is Severity.CRITICAL else "")

    grid = Table.grid(padding=(0, 1))
    grid.add_column(no_wrap=True)
    grid.add_column(ratio=1)
    grid.add_row(severity_badge(alert.severity, glyphs), body)
    return Trimmed(grid)


def port_state_text(state: PortState, glyphs: Glyphs = UNICODE) -> Text:
    style = PORT_STATE_STYLE.get(state, STEEL)
    if state is PortState.OPEN:
        return Text(f"{glyphs.open_port} {state.value}", style=style)
    return Text(f"  {state.value}", style=style)


def protocol_label(packet: Packet) -> Text:
    """Name the OT protocol when there is one; otherwise the transport."""
    name = ot_protocol(packet)
    if name is not None:
        return Text(name, style=f"bold {SIGNAL}")
    style = STEEL if packet.protocol in _QUIET_PROTOCOLS else ""
    return untrusted(packet.protocol, style=style)


def endpoint(ip: str | None, port: int | None) -> str:
    if ip is None:
        return "-"
    ip = safe_text(ip)
    if port is None:
        return ip
    # An IPv6 address needs brackets before a port, or it reads as more address.
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def seconds(value: float) -> str:
    return f"{value:.2f} s"


def clock(ts: float) -> str:
    """A capture timestamp as a UTC wall clock; dashes when there is none."""
    if not ts:
        return "--:--:--"
    return datetime.fromtimestamp(ts, tz=UTC).strftime("%H:%M:%S")


# ---------------------------------------------------------------------------
# the TUI theme, built from the same palette
# ---------------------------------------------------------------------------
THEME_NAME = "pyscan-hmi"


def textual_theme() -> Any:
    """The Textual theme for both TUIs. Imported lazily: textual is optional."""
    from textual.theme import Theme

    return Theme(
        name=THEME_NAME,
        primary=SIGNAL,
        secondary=STEEL,
        accent=SIGNAL,
        warning=MEDIUM,
        error=CRITICAL,
        success=SIGNAL,  # green would read as "running" to one plant and "stopped" to another
        foreground=INK,
        background=GROUND,
        surface=PANEL,
        panel=RAISED,
        dark=True,
        variables={
            "border": LINE,
            "border-blurred": LINE,
            "footer-key-foreground": SIGNAL,
            "block-cursor-background": SIGNAL,
            "block-cursor-foreground": GROUND,
            "scrollbar": RAISED,
            "scrollbar-hover": LINE,
            "scrollbar-active": SIGNAL,
            "scrollbar-background": GROUND,
            "pyscan-steel": STEEL,
            "pyscan-line": LINE,
            "pyscan-raised": RAISED,
            "pyscan-critical": CRITICAL,
            "pyscan-high": HIGH,
            "pyscan-medium": MEDIUM,
        },
    )


def install_textual_theme(app: Any) -> None:
    """Register the theme on a Textual app and switch to it."""
    app.register_theme(textual_theme())
    app.theme = THEME_NAME


# The chrome both TUIs share. Each app adds only the layout of its own screen.
TUI_CSS = """
Screen { background: $background; color: $foreground; }

Header { background: $surface; color: $foreground; }
Footer { background: $surface; }

DataTable { background: $background; scrollbar-gutter: stable; }
DataTable > .datatable--header { background: $surface; color: $pyscan-steel; text-style: bold; }
DataTable > .datatable--odd-row { background: $background; }
DataTable > .datatable--even-row { background: $surface 40%; }
DataTable > .datatable--cursor { background: $primary 30%; color: $foreground; text-style: none; }
DataTable > .datatable--hover { background: $primary 12%; }

Input { background: $surface; color: $foreground; border: tall $surface; }
Input:focus { border: tall $primary; }
Input > .input--placeholder { color: $pyscan-steel 70%; }

Button { background: $panel; color: $foreground; border: tall $panel; text-style: bold; min-width: 12; }
Button:hover { background: $pyscan-line; border: tall $pyscan-line; }
Button:focus { text-style: bold; border: tall $primary; }
Button.-primary { background: $primary; color: $background; border: tall $primary; }
Button.-primary:hover { background: $primary 80%; }

RadioSet { background: $surface; border: tall $surface; }
RadioSet:focus { border: tall $primary; background-tint: $foreground 0%; }

.status-strip { height: 1; padding: 0 1; background: $surface; color: $pyscan-steel; }
.field-label { color: $pyscan-steel; height: 1; }
"""
