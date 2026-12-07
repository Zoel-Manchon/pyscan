"""Textual TUI: the OT command centre.

A blue-team console for an ICS exercise — live detection, an evidence timeline,
a one-keystroke incident report, and the reference material you actually need
while something is happening.

It is laid out like the HMI it watches over: an annunciator panel that lights
one tile per alarm priority, an alarm list below it, and grey everywhere else.
Alarms are drawn by the same `theme.alert_block` the command line uses, so an
alert looks identical in both places.

It is an adapter and nothing more. Every alert it renders comes from
`domain.ot_detect` via `MonitorService`; every frame comes from the same
`read_pcap` / `live_capture` pair the sniffer uses. Replacing this UI would not
change a single detection rule, which is the point.

textual is an optional dependency (`pip install pyscan[tui]`); this module is
imported only when the TUI path runs.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterator, Sequence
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
    RichLog,
    Static,
    TabbedContent,
    TabPane,
)
from textual.worker import get_current_worker

from pyscan.adapters.output import theme
from pyscan.adapters.output.incident_report import write_report
from pyscan.application.monitor_service import MonitorService
from pyscan.domain.ot_detect import Alert, Baseline, Detector, Severity

Frame = tuple[float, int, bytes]
FrameSource = Iterator[Frame | None]

_PRIORITIES = (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.INFO)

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
     "SYN to OT ports, or FC43 / C_IC(100) enumeration",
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
    "Find the OT traffic: tcp.port==502 || tcp.port==2404 || tcp.port==102",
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

    #alarms {
        height: 1fr; margin: 1 1 0 1; padding: 0 1;
        background: $background; border: round $pyscan-line;
        border-title-color: $pyscan-steel; border-title-style: bold;
    }
    #alarms:focus { border: round $primary; }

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
    ) -> None:
        super().__init__()
        self._baseline = baseline
        self._capture = capture
        self._iface = iface or "eth0"
        self._iface_label = iface or "every interface"
        self._pending_source = source
        self._service: MonitorService | None = None
        self._timeline: list[tuple[str, str, str]] = []
        self._counts: Counter[Severity] = Counter()
        self._state = "Idle"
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
                # The list on screen keeps the newest alarms; the timeline and
                # the report keep every one.
                yield RichLog(id="alarms", markup=False, highlight=False, wrap=True, max_lines=5000)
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
        timeline = self.query_one("#timeline", DataTable)
        timeline.add_column("Time (UTC)", key="when")
        timeline.add_column("Kind", key="kind")
        timeline.add_column("Detail", key="detail")
        self._refresh_panel()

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
        self._counts[alert.severity] += 1
        self.add_event(
            alert.severity.value,
            f"{alert.protocol} {alert.src} -> {alert.dst}: {alert.summary}",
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
            kind_cell = Text(kind.capitalize(), style=theme.INK)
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
        self._service = MonitorService(Detector(baseline=baseline))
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
) -> None:
    MonitorApp(baseline, capture=capture, iface=iface, source=source).run()
