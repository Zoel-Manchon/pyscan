"""Textual TUI: the OT command centre.

A blue-team console for an ICS exercise — live detection, an evidence timeline,
a one-keystroke incident report, and the reference material you actually need
while something is happening.

It is laid out like the HMI it watches over: an annunciator panel that lights
one tile per alarm priority, an alarm list below it, and grey everywhere else.
Alarms are drawn by the same `theme.alert_block` the command line uses, so an
alert looks identical in both places.

Beside the alarm list sits the SIEM link's faceplate, the way an HMI shows a
piece of equipment: its controls (destination, format, a test event) and its
status (sent, failed, last sent) in one box. It stays grey while forwarding
works and lights orange only when it does not. Unlike the baseline fields, a
destination applies the moment it is entered: switching where alerts go
changes nothing about how they are detected.

It is an adapter and nothing more. Every alert it renders comes from
`domain.ot_detect` via `MonitorService`; every frame comes from the same
`read_pcap` / `live_capture` pair the sniffer uses. Replacing this UI would not
change a single detection rule, which is the point.

textual is an optional dependency (`pip install pyscan[tui]`); this module is
imported only when the TUI path runs.
"""

from __future__ import annotations

import time
from collections import Counter
from collections.abc import Iterator, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path

from rich.console import Group, RenderableType
from rich.table import Table
from rich.text import Text
from textual import on, work
from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import (
    Button,
    DataTable,
    Footer,
    Header,
    Input,
    RadioButton,
    RadioSet,
    RichLog,
    Static,
    TabbedContent,
    TabPane,
)
from textual.worker import get_current_worker

from pyscan.adapters.output import siem_console, theme
from pyscan.adapters.output.incident_report import write_report
from pyscan.adapters.output.siem import (
    CheckResult,
    Destination,
    Format,
    ForwarderStats,
    Kind,
    LinkState,
    Outcome,
    SiemError,
    SiemForwarder,
    parse_destination,
    send_test,
)
from pyscan.application.monitor_service import MonitorService
from pyscan.domain.inventory import Inventory, Known
from pyscan.domain.learned_baseline import Matrix, Watcher
from pyscan.domain.ot_detect import Alert, Baseline, Detector, Severity

Frame = tuple[float, int, bytes]
FrameSource = Iterator[Frame | None]

_PRIORITIES = (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.INFO)
_KIND_LABELS = {"SIEM": "SIEM"}  # an acronym keeps its capitals in the timeline

# ---------------------------------------------------------------------------
# reference material, as data; drawn by the helpers below
# ---------------------------------------------------------------------------
Rows = Sequence[tuple[str, str]]

FILTER_ROWS: Rows = [
    ("modbus.func_code >= 5 && modbus.func_code <= 16", "Modbus writes"),
    ("104asdu.typeid >= 45 && 104asdu.typeid <= 51", "IEC-104 control commands"),
    ("dnp3.al.func == 4 || dnp3.al.func == 5", "DNP3 control"),
    ("s7comm.param.func", "S7 functions"),
    ("tcp.flags.syn==1 && tcp.flags.ack==0", "Scanning (SYN)"),
    ("telnet || ftp || http.authorization", "Cleartext credentials"),
    ("ip.dst==<PLC> && !(ip.src==<HMI>)", "Who is touching the PLC"),
]

TSHARK_ROWS: Rows = [
    (
        'tshark -i eth0 -Y "modbus.func_code>=5 && modbus.func_code<=16" \\\n'
        "  -T fields -e frame.time -e ip.src -e ip.dst -e modbus.func_code",
        "Modbus writes as they happen",
    ),
    (
        'tshark -i eth0 -Y "104asdu.typeid>=45 && 104asdu.typeid<=51" \\\n'
        "  -T fields -e frame.time -e ip.src -e ip.dst -e 104asdu.typeid",
        "IEC-104 commands as they happen",
    ),
]

ATTACK_ROWS = [
    ("Scanning or recon",
     "SYN to OT ports, FC43 / C_IC(100), or CIP ListIdentity",
     "Mark the source. This is the prelude: watch it"),
    ("Modbus write",
     "A source that is not the HMI sends FC 5/6/15/16",
     "Isolate the source by ACL. Do NOT reboot the PLC"),
    ("IEC-104 command",
     "C_SC(45) / C_DC(46) / C_SE: substation control",
     "Illegitimate source = Industroyer pattern. Do not cut the process"),
    ("Silencing telemetry",
     "Unexpected STOPDT, or alarm suppression",
     "It accompanies a command. Never trust an all-green HMI"),
    ("DNP3 control or restart",
     "Operate / Direct Operate, Cold or Warm Restart, Disable Unsolicited",
     "Confirm what moved with operations. Isolate the source"),
    ("CIP write, reset or mode change",
     "Write_Tag, Set_Attribute, Reset, Stop, or a File object download",
     "Logic or parameters are changing. Isolate; preserve evidence"),
    ("S7 program or CPU stop",
     "S7 job: PLC stop, or block download",
     "Logic is being rewritten. Isolate; preserve evidence"),
    ("IT-to-OT pivot",
     "Cleartext credentials or RDP to an engineering station",
     "Catch the pivot at the IDMZ. Cut the session"),
]

TACTIC_ROWS = [
    ("Initial Access", "exploit public-facing app, remote services, spearphishing"),
    ("Execution", "modify controller tasking, scripting, native API"),
    ("Persistence", "valid accounts, modify program or firmware, project file"),
    ("Privilege Escalation", "exploitation for privilege escalation, hooking"),
    ("Evasion", "spoof reporting message, change operating mode, rootkit"),
    ("Discovery", "network sniffing, remote system discovery"),
    ("Lateral Movement", "valid or default credentials, program download, remote services"),
    ("Collection", "point and tag identification, program upload, I/O image, MITM"),
    ("Command and Control", "commonly used port, standard application layer protocol"),
    ("Inhibit Response Function", "block reporting or command message, alarm suppression, DoS"),
    ("Impair Process Control", "unauthorized command message, modify parameter, brute force I/O"),
    ("Impact", "loss of availability, control or view; manipulation; loss of safety"),
]

DO_ROWS: Rows = [
    ("Isolate the attacker's source (ACL)", 'Reboot or power off the PLC "just in case"'),
    ("Cut its session or connection", "Disconnect the whole control network"),
    ("Timestamp every observation", "Revert setpoints alone, without operations"),
    ("Tell operations before you touch anything", "Scan the PLC during an active incident"),
    ("Preserve the capture as evidence", 'Trust that "there are no alarms"'),
]

FIRST_30_MINUTES = [
    "Start the capture and never stop it. It is your evidence.",
    "Baseline: Statistics > Conversations, then Endpoints.",
    "Find the OT traffic: modbus || iec60870_104 || s7comm || dnp3 || enip || cip",
    "Identify the legitimate HMI: the station that reads the PLC.",
    "Apply the rule: any other source that writes to the PLC is an alert.",
    "Put that HMI and PLC into the Monitor tab and start watching.",
]

PYSCAN_ROWS: Rows = [
    ("pyscan sweep 10.10.30.0/24 --max-rate 5", "Live hosts and inventory, throttled"),
    ("pyscan sweep 10.10.30.0/24 --detail", "The same, with a port table per host"),
    ("pyscan scan <ip> -p 502 --type modbus --max-rate 5", "Modbus identification, gently"),
    ("pyscan scan <ip> -p 2404 --type iec104", "IEC-104 liveness"),
    ("pyscan scan <ip> -p 102 --type s7comm", "S7comm identification"),
    ("pyscan scan <ip> -p 44818 --type enip", "EtherNet/IP ListIdentity"),
    ("pyscan baseline learn normal.pcap", "Learn who talks to whom, then watch for deviations"),
    ("pyscan sniff capture.pcapng --tui", "Review a capture"),
    ("sudo pyscan sniff --live --iface eth0 --tui", "Live packet view"),
    ("sudo pyscan monitor --live --iface eth0 --tui", "This console, live"),
]

NMAP_ROWS: Rows = [
    ("nmap -sn 10.10.30.0/24", "Live hosts only"),
    (
        "nmap -sT -p 502,2404,102,44818,20000,47808 -T2 \\\n"
        "  --scan-delay 1s --max-rate 50 <cidr>",
        "OT ports, slowly",
    ),
]

LAB_ROWS: Rows = [
    ("pyscan lab capture.pcap", "Write a practice capture with the attack in it"),
    ("python tools/modbus_sim.py", "A simulated Modbus RTU on 127.0.0.1:5020"),
]


def _title(text: str) -> Text:
    return Text(text, style=f"bold {theme.INK}")


def _note(text: str) -> Text:
    return Text(text, style=f"italic {theme.STEEL}")


def _command_rows(rows: Rows) -> Table:
    """Something to type on the left, what it is for on the right."""
    grid = Table.grid(padding=(0, 3))
    grid.add_column(style=theme.SIGNAL, no_wrap=True)
    grid.add_column(style=theme.STEEL)
    for command, purpose in rows:
        grid.add_row(command, purpose)
    return grid


def _section(title: str, *body: RenderableType) -> Group:
    return Group(_title(title), *body, Text())


def filters_reference() -> Group:
    return Group(
        _section("Wireshark display filters", _command_rows(FILTER_ROWS)),
        _section("tshark, live", _command_rows(TSHARK_ROWS)),
        _note("Baseline first, always: Statistics > Conversations, then Endpoints."),
    )


def attacks_reference() -> Table:
    table = theme.data_table()
    table.expand = True
    table.leading = 1  # wrapped rows need air between them to read as rows
    table.add_column("Attack", style=f"bold {theme.INK}", ratio=2)
    table.add_column("What it looks like", style=theme.STEEL, ratio=3)
    table.add_column("What to do", style=theme.INK, ratio=4)
    for row in ATTACK_ROWS:
        table.add_row(*row)
    return table


def tactics_reference() -> Group:
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style=theme.STEEL, justify="right")
    grid.add_column(style=f"bold {theme.INK}", no_wrap=True)
    grid.add_column(style=theme.STEEL)
    for number, (tactic, techniques) in enumerate(TACTIC_ROWS, 1):
        grid.add_row(str(number), tactic, techniques)
    return Group(
        _section("MITRE ATT&CK for ICS: the 12 tactics", grid),
        _note("Name the tactic out loud to the team when you spot something. It is the shared language."),
    )


def response_reference() -> Group:
    do = Table.grid(padding=(0, 4))
    do.add_column(style=theme.INK)
    do.add_column(style=theme.INK)
    do.add_row(Text("Do", style=f"bold {theme.SIGNAL}"), Text("Do not", style=f"bold {theme.CRITICAL}"))
    for yes, no in DO_ROWS:
        do.add_row(yes, no)

    steps = Table.grid(padding=(0, 2))
    steps.add_column(style=theme.STEEL, justify="right")
    steps.add_column(style=theme.INK)
    for number, step in enumerate(FIRST_30_MINUTES, 1):
        steps.add_row(str(number), step)

    rule = Text("Availability > Integrity > Confidentiality\n", style=f"bold {theme.INK}")
    rule.append("Detect, map to ATT&CK, document, isolate the source (not the PLC), report.", style=theme.STEEL)
    return Group(
        _section("When something lights up", do),
        _section("The first 30 minutes", steps),
        _section("The golden rule", rule),
    )


def commands_reference() -> Group:
    never = Text("Never against a PLC: ", style=f"bold {theme.CRITICAL}")
    never.append("-A, -sV, -O, -T4/-T5, NSE scripts", style=theme.INK)
    return Group(
        _section(
            "pyscan: inventory and capture",
            _command_rows(PYSCAN_ROWS),
            _note("OT identification is read-only and meant for simulators. On live ICS gear the scan can be "
                  "the incident."),
        ),
        _section("Safe nmap: inventory only, never mid-incident", _command_rows(NMAP_ROWS), never),
        _section("Local lab, right now", _command_rows(LAB_ROWS)),
    )


def _sentence(text: str) -> str:
    text = text.strip()
    if not text:
        return text
    text = text[0].upper() + text[1:]
    return text if text.endswith(".") else text + "."


def _test_line(result: CheckResult, tested_at: float) -> Text:
    when = theme.clock(tested_at)
    if result.outcome is Outcome.FAILED:
        return Text(f"{theme.UNICODE.severity[Severity.HIGH]} Not delivered", style=siem_console.FAILING)
    if result.outcome is Outcome.SENT:
        return Text(f"Sent at {when}", style=theme.INK)
    verb = "Written" if result.destination.kind is Kind.FILE else "Delivered"
    return Text(f"{verb} at {when}", style=theme.INK)


def siem_faceplate(
    stats: ForwarderStats | None,
    *,
    error: str | None = None,
    test: CheckResult | None = None,
    tested_at: float = 0.0,
    testing: bool = False,
) -> Group:
    """The SIEM link's status: grey words while it works, orange when it does not."""
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style=theme.STEEL, no_wrap=True)
    grid.add_column(style=theme.INK)
    notes: list[Text] = []

    if error is not None:
        grid.add_row(
            "State", Text(f"{theme.UNICODE.severity[Severity.HIGH]} Not forwarding", style=siem_console.FAILING)
        )
        notes.append(Text(_sentence(error), style=theme.INK))
    elif stats is None:
        grid.add_row("State", siem_console.state_text(None))
        notes.append(
            Text("Alerts stay on this console. Enter a destination to send them to the SIEM as well.",
                 style=theme.STEEL)
        )
    else:
        grid.add_row("State", siem_console.state_text(stats))
        grid.add_row("Sent", str(stats.sent))
        grid.add_row("Failed", siem_console.failed_text(stats.failed))
        if stats.pending:
            grid.add_row("Waiting", str(stats.pending))
        grid.add_row("Last sent", Text(siem_console.wall_clock(stats.last_sent), style=theme.STEEL))
        if stats.state is LinkState.FAILING and stats.last_error:
            notes.append(Text(_sentence(stats.last_error), style=theme.INK))
            notes.append(Text("Every alert is still here, and in the report (F8).", style=theme.STEEL))

    if testing:
        grid.add_row("Last test", Text("Sending...", style=theme.STEEL))
    elif test is not None:
        grid.add_row("Last test", _test_line(test, tested_at))
        if test.outcome is Outcome.FAILED and test.error:
            notes.append(Text(_sentence(test.error), style=theme.INK))
        elif test.outcome is Outcome.SENT:
            notes.append(Text("UDP cannot confirm delivery: look for pyscan-test in the SIEM.", style=theme.STEEL))

    if notes:
        return Group(grid, Text(), *notes)
    return Group(grid)


def _utc_now() -> str:
    return datetime.now(UTC).strftime("%H:%M:%S")


def _close(source: object) -> None:
    """Close a frame source if it can be closed (a generator, a live socket)."""
    close = getattr(source, "close", None)
    if callable(close):
        close()


class MonitorApp(App[None]):
    TITLE = "OT command centre"
    SUB_TITLE = "pyscan monitor"
    BINDINGS = [
        ("f5", "replay", "Replay capture"),
        ("f8", "export", "Export report"),
        ("q", "quit", "Quit"),
    ]
    CSS = (
        theme.TUI_CSS
        + """
    #baseline { height: auto; padding: 1 1 0 1; }
    #baseline > Vertical { height: auto; margin-right: 2; }
    #field-hmi { width: 1fr; }
    #field-plcs { width: 2fr; }
    #field-iface { width: 18; margin-right: 0; }

    #actions { height: auto; padding: 1 1 0 1; }
    #actions Button { margin-right: 1; }
    #actions .spacer { width: 1fr; }

    #annunciator { height: 3; margin: 1 1 0 1; }
    .tile {
        width: 1fr; height: 3; margin-right: 1;
        content-align: center middle;
        background: $pyscan-raised; color: $pyscan-steel;
    }
    .tile.-lit-critical { background: $pyscan-critical; color: #FFFFFF; text-style: bold; }
    .tile.-lit-high { background: $pyscan-high; color: #000000; text-style: bold; }
    .tile.-lit-medium { background: $pyscan-medium; color: #000000; text-style: bold; }
    .tile.-lit-info { background: $panel; color: $foreground; text-style: bold; }
    #engine { width: 2fr; height: 3; padding: 0 1; background: $surface; color: $pyscan-steel; }

    #floor { height: 1fr; margin: 1 1 0 1; }
    #alarms {
        width: 1fr; height: 1fr; padding: 0 1;
        background: $background; border: round $pyscan-line;
        border-title-color: $pyscan-steel; border-title-style: bold;
    }
    #alarms:focus { border: round $primary; }

    /* The SIEM link's faceplate. Grey while it works; orange only when not. */
    #siem {
        width: 40; height: 1fr; margin-left: 1; padding: 0 1;
        background: $background; border: round $pyscan-line;
        border-title-color: $pyscan-steel; border-title-style: bold;
        overflow-y: auto; scrollbar-size-vertical: 1;
    }
    #siem.-failing { border: round $pyscan-high; border-title-color: $pyscan-high; }
    #siem-hint { height: 1; color: $pyscan-steel; }
    #siem-controls { height: 3; }
    #siem-format { width: 1fr; layout: horizontal; padding: 0 1; }
    #siem-format > RadioButton { width: auto; margin-right: 1; }
    #siem-test { margin-left: 1; min-width: 11; }
    #siem-status { height: auto; margin-top: 1; }

    #tlrow { height: auto; padding: 1 1; }
    #note { width: 1fr; margin-right: 1; }
    #tlrow Button { margin-right: 1; }
    #timeline { height: 1fr; margin: 0 1; }

    .ref { padding: 1 2; max-width: 120; }
    """
    )

    def __init__(
        self,
        baseline: Baseline,
        capture: Path | None = None,
        iface: str | None = None,
        source: FrameSource | None = None,
        forwarder: SiemForwarder | None = None,
        siem_format: Format = Format.CEF,
        learned: Matrix | None = None,
        known: Mapping[str, Known] | None = None,
    ) -> None:
        super().__init__()
        self._baseline = baseline
        # A learned baseline: each run gets its own watcher and inventory, so
        # a deviation is raised once per run, not once per session.
        self._learned = learned
        self._known = dict(known or {})
        self._capture = capture
        self._iface = iface or "eth0"
        self._iface_label = iface or "every interface"
        self._pending_source = source
        self._service: MonitorService | None = None
        self._timeline: list[tuple[str, str, str]] = []
        self._counts: Counter[Severity] = Counter()
        self._state = "Idle"
        # The SIEM link: what is in effect, as opposed to what is being typed.
        self._forwarder = forwarder
        self._siem_applied = str(forwarder.destination) if forwarder else ""
        self._siem_format = forwarder.format if forwarder else siem_format
        self._siem_error: str | None = None
        self._siem_test: CheckResult | None = None
        self._siem_tested_at = 0.0
        self._siem_testing = False
        self._siem_seen: LinkState | None = None
        self._siem_drawn: object = None
        theme.install_textual_theme(self)

    # -- layout -------------------------------------------------------------
    def compose(self) -> ComposeResult:
        # No header clock: it would show local time beside a log and a timeline
        # kept in UTC, and two clocks that disagree mid-incident help nobody.
        yield Header()
        with TabbedContent(initial="tab-monitor"):
            with TabPane("Monitor", id="tab-monitor"):
                with Horizontal(id="baseline"):
                    with Vertical(id="field-hmi"):
                        yield Static("Legitimate HMI", classes="field-label")
                        yield Input(
                            value=",".join(sorted(self._baseline.hmi)),
                            id="hmi",
                            placeholder="the station allowed to write, e.g. 10.10.30.10",
                        )
                    with Vertical(id="field-plcs"):
                        yield Static("Protected PLCs and RTUs", classes="field-label")
                        yield Input(
                            value=",".join(sorted(self._baseline.plcs)),
                            id="plcs",
                            placeholder="blank protects every OT device",
                        )
                    with Vertical(id="field-iface"):
                        yield Static("Interface", classes="field-label")
                        yield Input(value=self._iface, id="iface", placeholder="eth0")
                with Horizontal(id="actions"):
                    yield Button("Replay capture", id="replay", variant="primary")
                    yield Button("Watch interface", id="live")
                    yield Button("Stop", id="stop")
                    yield Static(classes="spacer")
                    yield Button("Clear list", id="clear")
                with Horizontal(id="annunciator"):
                    for severity in _PRIORITIES:
                        yield Static(id=f"tile-{severity.value.lower()}", classes="tile")
                    yield Static(id="engine")
                with Horizontal(id="floor"):
                    # The list on screen keeps the newest alarms; the timeline
                    # and the report keep every one.
                    yield RichLog(id="alarms", markup=False, highlight=False, wrap=True, max_lines=5000)
                    with Vertical(id="siem"):
                        yield Static("Destination", classes="field-label")
                        yield Input(
                            value=self._siem_applied,
                            id="siem-dest",
                            placeholder="udp://host:514 or a file",
                        )
                        yield Static(id="siem-hint")
                        with Horizontal(id="siem-controls"):
                            with RadioSet(id="siem-format"):
                                yield RadioButton("CEF", value=self._siem_format is Format.CEF, id="fmt-cef")
                                yield RadioButton("JSON", value=self._siem_format is Format.JSON, id="fmt-json")
                            yield Button("Send test", id="siem-test")
                        yield Static(id="siem-status")
                yield Static(id="hostile", classes="status-strip")
            with TabPane("Timeline", id="tab-timeline"):
                with Horizontal(id="tlrow"):
                    yield Input(id="note", placeholder="What did you observe? Enter adds it to the timeline")
                    yield Button("Add note", id="addnote")
                    yield Button("Export report", id="export", variant="primary")
                yield DataTable(id="timeline", zebra_stripes=True, cursor_type="row")
            with TabPane("Filters", id="tab-filters"), VerticalScroll():
                yield Static(filters_reference(), classes="ref")
            with TabPane("Attacks", id="tab-attacks"), VerticalScroll():
                yield Static(attacks_reference(), classes="ref")
            with TabPane("ATT&CK", id="tab-attck"), VerticalScroll():
                yield Static(tactics_reference(), classes="ref")
            with TabPane("Response", id="tab-response"), VerticalScroll():
                yield Static(response_reference(), classes="ref")
            with TabPane("Commands", id="tab-commands"), VerticalScroll():
                yield Static(commands_reference(), classes="ref")
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#alarms", RichLog).border_title = "Alarms"
        self.query_one("#siem", Vertical).border_title = "SIEM forwarding"
        timeline = self.query_one("#timeline", DataTable)
        timeline.add_column("Time (UTC)", key="when")
        timeline.add_column("Kind", key="kind")
        timeline.add_column("Detail", key="detail")
        self._refresh_panel()

        self._refresh_siem()
        # The sender runs on its own thread; the faceplate reads its counters.
        self.set_interval(0.5, self._refresh_siem)
        if self._forwarder is not None:
            where, label = self._forwarder.destination, self._siem_format.label
            self.add_event("SIEM", f"Forwarding alerts to {where} as {label}")

        if self._pending_source is not None:
            self._start(self._pending_source, f"Watching {self._iface_label}")
            self._pending_source = None
        elif self._capture is not None:
            self._start_replay()
        else:
            self._log("Set the HMI and the devices to protect, then replay a capture or watch an interface.")

    # -- rendering ----------------------------------------------------------
    def _log(self, message: str, style: str = theme.STEEL) -> None:
        line = Text(f"{_utc_now()}  ", style=theme.STEEL)
        line.append(message, style=style)
        self.query_one("#alarms", RichLog).write(line)

    def show_alert(self, alert: Alert) -> None:
        self.query_one("#alarms", RichLog).write(theme.alert_block(alert, theme.clock(alert.ts)))
        if self._forwarder is not None:
            self._forwarder.submit(alert)  # queued; never waits on the SIEM
        self._counts[alert.severity] += 1
        self.add_event(
            alert.severity.value,
            f"{alert.protocol} {theme.route(alert)}: {alert.summary}",
            when=theme.clock(alert.ts) if alert.ts else None,
        )
        self._refresh_panel()

    def _refresh_panel(self) -> None:
        for severity in _PRIORITIES:
            tile = self.query_one(f"#tile-{severity.value.lower()}", Static)
            count = self._counts.get(severity, 0)
            tile.update(f"{theme.UNICODE.severity[severity]} {count}  {severity.value}")
            tile.set_class(count > 0, f"-lit-{severity.value.lower()}")

        engine = Text(self._state, style=f"bold {theme.INK}")
        hostile = Text()
        if self._service is not None:
            detector = self._service.detector
            engine.append(
                f"\n{detector.packets} OT packets reviewed, {detector.alerts} alerts", style=theme.STEEL
            )
            if detector.hostile_sources:
                hostile.append("Hostile sources: ", style=theme.STEEL)
                hostile.append(", ".join(sorted(detector.hostile_sources)), style=f"bold {theme.CRITICAL}")
        else:
            engine.append("\nNo traffic reviewed yet", style=theme.STEEL)
        if not hostile:
            hostile.append("No hostile sources", style=theme.STEEL)
        self.query_one("#engine", Static).update(engine)
        self.query_one("#hostile", Static).update(hostile)

    def add_event(self, kind: str, detail: str, when: str | None = None) -> None:
        when = when or _utc_now()
        self._timeline.append((when, kind, detail))
        try:
            kind_cell: Text = theme.severity_text(Severity(kind))
        except ValueError:
            kind_cell = Text(_KIND_LABELS.get(kind, kind.capitalize()), style=theme.INK)
        # A Text cell, not a str: DataTable would read "[" in a typed note or
        # in network-sourced detail as markup, and a stray "[/]" raises.
        self.query_one("#timeline", DataTable).add_row(
            Text(when, style=theme.STEEL), kind_cell, theme.untrusted(detail)
        )

    # -- engine control -----------------------------------------------------
    def _build_service(self) -> MonitorService:
        baseline = Baseline.of(
            self.query_one("#hmi", Input).value,
            self.query_one("#plcs", Input).value,
        )
        watcher = Watcher(self._learned) if self._learned is not None else None
        inventory = Inventory(known=self._known) if self._learned is not None else None
        self._service = MonitorService(Detector(baseline=baseline), inventory=inventory, watcher=watcher)
        return self._service

    def _start(self, source: FrameSource, state: str) -> None:
        self.workers.cancel_all()
        service = self._build_service()
        baseline = service.detector.baseline
        self._counts.clear()
        self._state = state
        self._log(
            f"{state}. HMI {', '.join(sorted(baseline.hmi)) or 'not set'}; protecting "
            f"{', '.join(sorted(baseline.plcs)) or 'every OT device'}.",
            style=theme.INK,
        )
        self._refresh_panel()
        self.consume(source)

    @work(thread=True, exclusive=True)
    def consume(self, source: FrameSource) -> None:
        worker = get_current_worker()
        service = self._service
        if service is None:
            return
        try:
            # Cancellation is checked on every frame and heartbeat, not only
            # between alerts: a quiet network must still stop when told to.
            for alert in service.run(source, cancelled=lambda: worker.is_cancelled):
                self.call_from_thread(self.show_alert, alert)
        except Exception as exc:  # a dead interface or a corrupt file, mid-stream
            self.call_from_thread(self._finish, f"Capture stopped: {exc}", theme.CRITICAL)
        else:
            if not worker.is_cancelled:
                self.call_from_thread(self._finish, "Capture finished", theme.INK)
        finally:
            _close(source)  # release the capture socket now, not at garbage collection

    def _finish(self, message: str, style: str) -> None:
        self._state = message
        self._log(message, style=style)
        self._refresh_panel()

    @on(Button.Pressed, "#live")
    def _on_live(self) -> None:
        from pyscan.adapters.capture.live_capture import live_capture

        iface = self.query_one("#iface", Input).value.strip() or None
        try:
            source = live_capture(iface)
        except RuntimeError as exc:
            self._log(f"Cannot watch {iface or 'the interface'}: {exc}", style=theme.CRITICAL)
            self.notify(str(exc), title="Cannot watch the interface", severity="error")
            return
        self._start(source, f"Watching {iface or 'every interface'}")

    @on(Button.Pressed, "#stop")
    def _on_stop(self) -> None:
        if self._service is None:
            return
        self.workers.cancel_all()
        self._finish("Stopped", theme.INK)

    @on(Button.Pressed, "#replay")
    def _on_replay(self) -> None:
        self._start_replay()

    def action_replay(self) -> None:
        self._start_replay()

    def _start_replay(self) -> None:
        from pyscan.adapters.capture.pcap_reader import open_capture

        path = self._capture or Path("capture.pcap")
        try:
            # Streamed: the header is checked here, packets are read as the
            # engine consumes them, so a large capture replays in fixed memory.
            frames = open_capture(path)
        except (OSError, ValueError) as exc:
            self._log(f"Cannot replay {path}: {exc}", style=theme.CRITICAL)
            self._log("Write a practice capture first:  pyscan lab capture.pcap")
            return
        self._start(frames, f"Replaying {path.name}")

    @on(Button.Pressed, "#clear")
    def _on_clear(self) -> None:
        self.query_one("#alarms", RichLog).clear()

    @on(Button.Pressed, "#addnote")
    @on(Input.Submitted, "#note")
    def _on_add_note(self) -> None:
        field = self.query_one("#note", Input)
        if field.value.strip():
            self.add_event("NOTE", field.value.strip())
            field.value = ""

    @on(Button.Pressed, "#export")
    def _on_export(self) -> None:
        self.action_export()

    # -- SIEM forwarding ----------------------------------------------------
    def _siem_choice(self) -> Format:
        return Format.JSON if self.query_one("#fmt-json", RadioButton).value else Format.CEF

    @on(Input.Submitted, "#siem-dest")
    @on(RadioSet.Changed, "#siem-format")
    def _on_siem_committed(self) -> None:
        self._apply_siem()

    @on(Input.Changed, "#siem-dest")
    def _on_siem_edited(self) -> None:
        typed = self.query_one("#siem-dest", Input).value.strip()
        hint = "Press Enter to apply" if typed != self._siem_applied else ""
        self.query_one("#siem-hint", Static).update(hint)

    def _apply_siem(self) -> None:
        """Point forwarding where the faceplate says. A no-op if nothing changed."""
        text = self.query_one("#siem-dest", Input).value.strip()
        fmt = self._siem_choice()
        if text == self._siem_applied and fmt is self._siem_format:
            return
        if self._forwarder is not None:
            self._forwarder.close(wait=False)  # what it still holds drains on its own thread
            self._forwarder = None
        self._siem_applied, self._siem_format = text, fmt
        self._siem_error, self._siem_test, self._siem_seen = None, None, None
        self.query_one("#siem-hint", Static).update("")
        if not text:
            self._log("SIEM forwarding off. Alerts stay on this console.")
            self.add_event("SIEM", "Forwarding off")
        else:
            try:
                self._forwarder = SiemForwarder.open(parse_destination(text), fmt)
            except SiemError as exc:
                self._siem_error = str(exc)
                self._log(f"SIEM forwarding off: {exc}", style=theme.HIGH)
            else:
                where = self._forwarder.destination
                self._log(f"Forwarding alerts to {where} as {fmt.label}.", style=theme.INK)
                self.add_event("SIEM", f"Forwarding alerts to {where} as {fmt.label}")
        self._refresh_siem()

    def _refresh_siem(self) -> None:
        stats = self._forwarder.stats() if self._forwarder is not None else None
        state = stats.state if stats is not None else None
        if stats is not None and state is not self._siem_seen:
            # A change of state is worth a line in the alarm list and the
            # timeline; a counter ticking over is not.
            if state is LinkState.FAILING:
                self._log(f"SIEM forwarding failing: {stats.last_error}.", style=theme.HIGH)
                self.add_event("SIEM", f"Forwarding to {stats.destination} failing: {stats.last_error}")
            elif state is LinkState.FORWARDING and self._siem_seen is LinkState.FAILING:
                self._log(f"SIEM forwarding to {stats.destination} restored.", style=theme.INK)
                self.add_event("SIEM", f"Forwarding to {stats.destination} restored")
            self._siem_seen = state

        drawn = (stats, self._siem_error, self._siem_test, self._siem_testing)
        if drawn == self._siem_drawn:
            return
        self._siem_drawn = drawn
        failing = self._siem_error is not None or state is LinkState.FAILING
        self.query_one("#siem", Vertical).set_class(failing, "-failing")
        self.query_one("#siem-status", Static).update(
            siem_faceplate(
                stats,
                error=self._siem_error,
                test=self._siem_test,
                tested_at=self._siem_tested_at,
                testing=self._siem_testing,
            )
        )

    @on(Button.Pressed, "#siem-test")
    def _on_siem_test(self) -> None:
        self._apply_siem()
        if self._forwarder is None:
            if self._siem_error is None:
                self._log("Enter a destination first: udp://host:514, tcp://host:601 or a file path.")
                self.query_one("#siem-dest", Input).focus()
            return
        self._siem_testing = True
        self._refresh_siem()
        self._run_siem_test(self._forwarder.destination, self._forwarder.format)

    @work(thread=True, group="siem", exclusive=True)
    def _run_siem_test(self, destination: Destination, fmt: Format) -> None:
        # Its own connection, so a test never sits in the alert queue.
        result = send_test(destination, fmt)
        self.call_from_thread(self._siem_tested, result)

    def _siem_tested(self, result: CheckResult) -> None:
        self._siem_testing = False
        self._siem_test = result
        self._siem_tested_at = time.time()
        where = result.destination
        detail = {
            Outcome.DELIVERED: f"Test event delivered to {where}",
            Outcome.SENT: f"Test event sent to {where}; UDP cannot confirm delivery",
            Outcome.FAILED: f"Test event not delivered to {where}: {result.error}",
        }[result.outcome]
        self.add_event("SIEM", detail)
        self._refresh_siem()

    def on_unmount(self) -> None:
        if self._forwarder is not None:
            self._forwarder.close(timeout=1.0)  # a moment for queued alerts, then go

    def action_export(self) -> None:
        detector = self._service.detector if self._service else Detector()
        stamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
        path = write_report(f"incident_{stamp}.md", detector, self._timeline)
        self.notify(f"Report exported to {path}", title="Report exported", timeout=6)
        self.add_event("REPORT", f"Exported to {path}")


def run_monitor_tui(
    baseline: Baseline,
    capture: Path | None = None,
    iface: str | None = None,
    source: FrameSource | None = None,
    forwarder: SiemForwarder | None = None,
    siem_format: Format = Format.CEF,
    learned: Matrix | None = None,
    known: Mapping[str, Known] | None = None,
) -> None:
    MonitorApp(
        baseline,
        capture=capture,
        iface=iface,
        source=source,
        forwarder=forwarder,
        siem_format=siem_format,
        learned=learned,
        known=known,
    ).run()
