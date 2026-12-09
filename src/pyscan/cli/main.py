"""CLI — the composition root.

Parse arguments, build the right adapters, hand them to the application
service. No scanning, identification or detection logic lives here. The ASCII
splash is shown only on the intro/help screen and `pyscan version`, never
during a scan, so machine-readable output stays clean.
"""

from __future__ import annotations

import asyncio
import itertools
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any, TypeAlias

import typer
from rich.console import Console
from rich.text import Text

from pyscan.adapters.capture.pcap_reader import open_capture, read_pcap
from pyscan.adapters.capture.pcap_writer import write_pcap
from pyscan.adapters.discovery.tcp_ping import TcpPingDiscovery
from pyscan.adapters.output import siem_console, theme
from pyscan.adapters.output.alert_console import AlertConsoleSink
from pyscan.adapters.output.baseline_table import BaselineTableSink
from pyscan.adapters.output.csv_sink import CsvSink
from pyscan.adapters.output.json_sink import JsonSink
from pyscan.adapters.output.network_json import NetworkJsonSink
from pyscan.adapters.output.network_table import NetworkTableSink
from pyscan.adapters.output.packet_table import PacketTableSink
from pyscan.adapters.output.siem import (
    Destination,
    Format,
    Kind,
    Outcome,
    SiemError,
    SiemForwarder,
    default_format,
    parse_destination,
    send_test,
)
from pyscan.adapters.output.table import TableSink
from pyscan.adapters.strategies import available, get_strategy
from pyscan.application.learn_service import LearnService
from pyscan.application.monitor_service import MonitorService
from pyscan.application.scan_service import ScanService
from pyscan.application.sweep_service import SweepService
from pyscan.cli.banner import render as render_banner
from pyscan.cli.cve import cve_app
from pyscan.cli.data import data_app
from pyscan.cli.sensor import DEFAULT_CONSOLE_PORT, sensor_app
from pyscan.cli.users import users_app
from pyscan.domain.inventory import Inventory, Known, known_from_json
from pyscan.domain.learned_baseline import Matrix, Watcher
from pyscan.domain.models import Protocol, ScanTarget
from pyscan.domain.ot_detect import Baseline, Detector, Severity
from pyscan.domain.ot_traffic import HMI, LINE_PLC, OUTSTATION, PLC, RTU, build_frames, build_normal_frames
from pyscan.domain.packet import Packet, decode
from pyscan.domain.port_spec import parse_port_spec
from pyscan.domain.ports import NetworkSink, ResultSink
from pyscan.domain.sensor_link import LinkError, host_port
from pyscan.domain.targets import expand_targets
from pyscan.domain.top_ports import top_ports

# Any stream of raw frames: a capture file, or a live interface. A None is the
# live capture's heartbeat.
FrameSource: TypeAlias = Iterator[tuple[float, int, bytes] | None]

# A curated top-ports set for fast network inventory (not a full 1-1024 sweep).
DEFAULT_SWEEP_PORTS = (
    "21,22,23,25,53,80,110,111,135,139,143,443,445,"
    "993,995,1723,3306,3389,5432,5900,8080,8443"
)

# No baseline pyscan writes comes near this; a bigger file is not one of ours.
MAX_BASELINE_BYTES = 64 * 1024 * 1024



def _theme_help() -> None:
    """Give Typer's help and error screens pyscan's palette.

    Typer reads these module globals each time it draws, so setting them once
    at import is enough. If a future Typer renames one, help still works; it
    just falls back to Typer's own colours.
    """
    try:
        from typer import rich_utils
    except ImportError:  # pragma: no cover - Typer without rich
        return
    accent = f"bold {theme.SIGNAL}"
    for name, style in {
        "STYLE_OPTION": accent,
        "STYLE_SWITCH": accent,
        "STYLE_NEGATIVE_OPTION": accent,
        "STYLE_NEGATIVE_SWITCH": accent,
        "STYLE_TYPES": theme.MUTED,
        "STYLE_METAVAR": theme.MUTED,
        "STYLE_USAGE": f"bold {theme.STEEL}",
        "STYLE_USAGE_COMMAND": "bold",
        "STYLE_HELPTEXT": theme.MUTED,
        "STYLE_OPTION_DEFAULT": theme.MUTED,
        "STYLE_OPTION_ENVVAR": theme.MUTED,
        "STYLE_REQUIRED_SHORT": theme.CRITICAL,
        "STYLE_REQUIRED_LONG": theme.CRITICAL,
        "STYLE_OPTIONS_PANEL_BORDER": theme.RULE,
        "STYLE_COMMANDS_PANEL_BORDER": theme.RULE,
        "STYLE_COMMANDS_TABLE_FIRST_COLUMN": accent,
        "STYLE_ERRORS_PANEL_BORDER": theme.CRITICAL,
        "STYLE_ERRORS_SUGGESTION": theme.MUTED,
        "STYLE_ABORTED": theme.CRITICAL,
    }.items():
        if hasattr(rich_utils, name):
            setattr(rich_utils, name, style)


_theme_help()

app = typer.Typer(
    add_completion=False,
    no_args_is_help=False,
    help="pyscan: port and OT-protocol scanner, packet sniffer and ICS intrusion detector.",
)

# Results go to stdout and errors to stderr. The progress line shares stdout's
# console on purpose: rich then prints results above it and clears it cleanly,
# and it is only drawn on an interactive terminal, so a pipe sees results only.
_out = Console()
_err = Console(stderr=True)


@app.callback(invoke_without_command=True)
def _root(ctx: typer.Context) -> None:
    # Bare `pyscan` -> splash + help. Subcommands skip this entirely.
    if ctx.invoked_subcommand is None:
        render_banner()
        typer.echo(ctx.get_help())


@app.command()
def scan(
    host: str = typer.Argument(..., help="Target host or IP (IPv4 or IPv6)."),
    ports: str = typer.Option(
        "1-1024", "--ports", "-p", help="e.g. '22,80,443' or '1-1024' or '1-100,8080'."
    ),
    scan_type: str = typer.Option(
        "tcp-connect", "--type", "-t", help="Scan strategy (see `pyscan strategies`)."
    ),
    concurrency: int = typer.Option(200, "--concurrency", "-c", help="Max simultaneous probes."),
    timeout: float = typer.Option(1.0, "--timeout", help="Per-port timeout (seconds)."),
    retries: int = typer.Option(
        0, "--retries", help="Retransmit ports that stayed silent (filtered/open|filtered)."
    ),
    show_all: bool = typer.Option(
        False, "--all", "-a", help="Show closed/filtered ports, not just open."
    ),
    banner: bool = typer.Option(
        True, "--banner/--no-banner", help="Read service banners on open ports."
    ),
    ipv6: bool = typer.Option(
        False, "--ipv6", "-6", help="Prefer the IPv6 address when a host has both."
    ),
    json_out: Path | None = typer.Option(
        None, "--json", help="Also write results as JSON to this path."
    ),
    csv_out: Path | None = typer.Option(
        None, "--csv", help="Also write results as CSV to this path."
    ),
    top: int | None = typer.Option(
        None, "--top-ports", help="Scan the N most common ports instead of -p."
    ),
    max_rate: float | None = typer.Option(
        None, "--max-rate", help="Cap probes per second (gentler on fragile/OT hosts)."
    ),
) -> None:
    """Scan HOST for open ports, with service/version detection."""
    if len(expand_targets(host)) > 1:
        raise typer.BadParameter(f"{host!r} is a network range. Use:  pyscan sweep {host}")

    try:
        port_list = top_ports(top) if top is not None else parse_port_spec(ports)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc

    try:
        strategy = get_strategy(scan_type, grab_banner=banner)
    except KeyError as exc:
        raise typer.BadParameter(str(exc)) from exc
    except RuntimeError as exc:  # e.g. SYN scan without scapy
        _fail(str(exc))

    sinks: list[ResultSink] = [TableSink(show_all=show_all, console=_out)]
    if json_out is not None:
        sinks.append(JsonSink(path=json_out))
    if csv_out is not None:
        sinks.append(CsvSink(path=csv_out))

    target = ScanTarget(host=host, ports=tuple(port_list), protocol=Protocol.TCP)
    service = ScanService(strategy=strategy, sinks=sinks)
    try:
        with _working(f"Scanning {host}, {_plural(len(port_list), 'port')} with {scan_type}"):
            asyncio.run(
                service.run(
                    target,
                    concurrency=concurrency,
                    timeout=timeout,
                    max_rate=max_rate,
                    retries=retries,
                    prefer_ipv6=ipv6,
                )
            )
    except RuntimeError as exc:  # e.g. SYN scan without raw-socket privileges
        _fail(str(exc))


@app.command()
def sweep(
    network: str = typer.Argument(..., help="CIDR or host, e.g. '192.168.1.0/24'."),
    ports: str = typer.Option(
        DEFAULT_SWEEP_PORTS, "--ports", "-p", help="Ports to scan on live hosts."
    ),
    scan_type: str = typer.Option("tcp-connect", "--type", "-t", help="Scan strategy."),
    timeout: float = typer.Option(1.0, "--timeout", help="Per-probe timeout (seconds)."),
    retries: int = typer.Option(0, "--retries", help="Retransmit probes that stayed silent."),
    discovery: bool = typer.Option(
        True, "--discovery/--no-discovery", help="Ping-sweep first, then scan up hosts."
    ),
    detail: bool = typer.Option(False, "--detail", "-d", help="Also print a per-host port table."),
    max_rate: float | None = typer.Option(
        None,
        "--max-rate",
        help="Cap probes per second across the WHOLE sweep (essential on OT segments).",
    ),
    json_out: Path | None = typer.Option(
        None, "--json", help="Write the inventory as JSON to this path."
    ),
) -> None:
    """Discover live hosts across a range and build a port inventory."""
    try:
        port_list = parse_port_spec(ports)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc
    try:
        strategy = get_strategy(scan_type, grab_banner=True)
    except KeyError as exc:
        raise typer.BadParameter(str(exc)) from exc

    sinks: list[NetworkSink] = [NetworkTableSink(detail=detail, console=_out)]
    if json_out is not None:
        sinks.append(NetworkJsonSink(path=json_out))

    scanner = ScanService(strategy=strategy)  # no per-host sinks; sweep aggregates
    service = SweepService(
        scanner=scanner,
        discovery=TcpPingDiscovery(),
        ports=tuple(port_list),
        sinks=sinks,
    )
    try:
        with _working(f"Sweeping {network}"):
            asyncio.run(
                service.run(
                    network,
                    timeout=timeout,
                    discover=discovery,
                    max_rate=max_rate,
                    retries=retries,
                )
            )
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc


@app.command()
def sniff(
    capture: Path | None = typer.Argument(
        None, help="Path to a .pcap or .pcapng file (omit with --live)."
    ),
    proto: str | None = typer.Option(
        None, "--proto", help="Only show this protocol (tcp/udp/icmp/arp)."
    ),
    count: int | None = typer.Option(None, "--count", "-n", help="Stop after N packets."),
    tui: bool = typer.Option(False, "--tui", help="Open the live scrolling TUI."),
    live: bool = typer.Option(
        False, "--live", help="Capture live (root; on Windows/macOS also pyscan[live] and Npcap/libpcap)."
    ),
    iface: str | None = typer.Option(None, "--iface", "-i", help="Interface, e.g. eth0."),
    bpf: str | None = typer.Option(
        None, "--bpf", help="Kernel filter for --live (fast back end default: the OT ports; '' = all)."
    ),
    backend: str = typer.Option(
        "auto", "--backend", help="Live capture back end: auto, rust, af_packet or scapy."
    ),
) -> None:
    """Decode packets from a capture (table or --tui), or capture live (--live)."""
    if live:
        source = _open_live(iface, bpf, backend)
        _run_sniff_tui(source, f"live on {iface or 'every interface'}")
        return

    if capture is None:
        raise typer.BadParameter("Provide a .pcap/.pcapng file, or use --live to capture.")

    if tui:
        # Streamed, not loaded: the header is checked now, packets are read as
        # the view asks for them, so a multi-gigabyte capture opens at once.
        _run_sniff_tui(_open_capture(capture), capture.name)
        return

    want = proto.upper() if proto else None
    seen = 0

    def matching() -> Iterator[Packet]:
        nonlocal seen
        for ts, linktype, frame in _read_capture(capture):
            seen += 1
            pkt = decode(frame, linktype, ts)
            if not want or pkt.protocol == want:
                yield pkt

    def hint() -> str:
        if not (want and seen):
            return ""
        return f" None of the {_plural(seen, 'packet')} in {capture.name} is {want}. Drop --proto to see them all."

    packets = itertools.islice(matching(), count) if count else matching()
    PacketTableSink(console=_out).emit(packets, empty_hint=hint)


@app.command()
def monitor(
    capture: Path | None = typer.Argument(
        None, help="Capture to replay (omit with --live)."
    ),
    hmi: str = typer.Option(
        "", "--hmi", help="Comma-separated address(es) of the legitimate HMI (optional with --baseline)."
    ),
    plc: str = typer.Option(
        "", "--plc", help="Comma-separated PLC/RTU addresses (blank = every OT destination)."
    ),
    learned: Path | None = typer.Option(
        None,
        "--baseline",
        metavar="FILE",
        help="A baseline from `pyscan baseline learn`: also alarm on whatever departs from it.",
    ),
    live: bool = typer.Option(
        False, "--live", help="Watch an interface (root; on Windows/macOS also pyscan[live] and Npcap/libpcap)."
    ),
    iface: str | None = typer.Option(None, "--iface", "-i", help="Interface, e.g. eth0."),
    bpf: str | None = typer.Option(
        None, "--bpf", help="Kernel filter for --live (fast back end default: the OT ports; '' = all)."
    ),
    backend: str = typer.Option(
        "auto", "--backend", help="Live capture back end: auto, rust, af_packet or scapy."
    ),
    tui: bool = typer.Option(False, "--tui", help="Open the OT command centre TUI."),
    min_severity: str = typer.Option(
        "MEDIUM", "--min-severity", help="INFO, MEDIUM, HIGH or CRITICAL."
    ),
    report: Path | None = typer.Option(
        None, "--report", help="Write a Markdown incident report here when the run ends."
    ),
    siem: str | None = typer.Option(
        None,
        "--siem",
        metavar="URL",
        rich_help_panel="SIEM forwarding",
        help="Forward each alert as syslog to udp://host:514 or tcp://host:601.",
    ),
    siem_file: Path | None = typer.Option(
        None,
        "--siem-file",
        metavar="PATH",
        rich_help_panel="SIEM forwarding",
        help="Append each alert to this file, one per line, for a log shipper to collect.",
    ),
    siem_format: Format | None = typer.Option(
        None,
        "--siem-format",
        case_sensitive=False,
        rich_help_panel="SIEM forwarding",
        help="cef or json. Default: json for a .json or .jsonl file, cef otherwise.",
    ),
) -> None:
    """Watch OT traffic for unauthorised writes and control commands.

    Reads Modbus/TCP, IEC 60870-5-104, S7comm, DNP3 and EtherNet/IP with the
    same pure codecs the scanner uses, and rates every finding against a
    baseline of who is allowed to drive the process. With --baseline it also
    alarms on a new talker pair, an operation a pair never did, a write from a
    source that never wrote, and a new or changed device; without --hmi, the
    stations the baseline learned stand in for it. With --siem or --siem-file,
    every alert shown is also sent to the SIEM, as CEF or as JSON with ECS
    field names.
    """
    try:
        floor = Severity(min_severity.upper())
    except ValueError as exc:
        raise typer.BadParameter(
            f"--min-severity must be one of: {', '.join(s.value for s in Severity)}"
        ) from exc
    if tui and siem is not None and siem_file is not None:
        raise typer.BadParameter(
            "The command centre forwards to one destination: give --siem or --siem-file, not both."
        )

    baseline = Baseline.of(hmi, plc)
    matrix: Matrix | None = None
    known: dict[str, Known] = {}
    if learned is not None:
        matrix, known = _load_baseline(learned)
        if not hmi.strip():
            suggestion = matrix.suggest()
            baseline = Baseline.of(suggestion.authorised, plc or suggestion.plcs)
            stations = ", ".join(suggestion.authorised) or "none"
            _out.print(theme.untrusted(f"No --hmi given: the baseline's own stations stand in for it ({stations}).",
                                       theme.MUTED))

    if tui:
        live_source = _open_live(iface, bpf, backend) if live else None
        forwarders = _open_forwarders(siem, siem_file, siem_format)
        _run_monitor_tui(
            baseline,
            capture,
            iface,
            live_source,
            forwarder=forwarders[0] if forwarders else None,
            siem_format=siem_format or Format.CEF,
            learned=matrix,
            known=known,
        )
        return

    source = _open_live(iface, bpf, backend) if live else _read_capture(_require_capture(capture))
    forwarders = _open_forwarders(siem, siem_file, siem_format)
    watcher = Watcher(matrix) if matrix is not None else None
    inventory = Inventory(known=known) if matrix is not None else None
    service = MonitorService(Detector(baseline=baseline), min_severity=floor, inventory=inventory, watcher=watcher)
    console = AlertConsoleSink(console=_out)
    timeline: list[tuple[str, str, str]] = []
    try:
        for alert in service.run(source):
            console.emit(alert)
            # Queued, not sent here: a slow SIEM never slows detection.
            for forwarder in forwarders:
                forwarder.submit(alert)
            # Every alert is an evidence-timeline entry. The TUI collects the
            # analyst's own notes alongside these; on the command line the
            # alerts are all there is, so a report without them would be a
            # report that threw its findings away.
            timeline.append(
                (
                    theme.clock(alert.ts),
                    alert.severity.value,
                    f"{alert.protocol} {theme.route(alert)}: {alert.summary}",
                )
            )
    except KeyboardInterrupt:
        typer.echo("")
    finally:
        # Give queued alerts a moment to go out, then count what did not.
        forwarded = [forwarder.close() for forwarder in forwarders]
    console.summary(service.detector)
    if watcher is not None and inventory is not None:
        learnt = Text("Learned baseline: ", style=theme.MUTED)
        learnt.append(_plural(watcher.deviations, "deviation"), style=theme.STRONG)
        learnt.append(f", {_plural(len(inventory.assets), 'asset')} seen")
        _out.print(learnt)
    if forwarded:
        siem_console.forwarding_summary(_out, forwarded, theme.glyphs_for(_out))

    if report is not None:
        from pyscan.adapters.output.incident_report import write_report

        written = write_report(report, service.detector, timeline)
        _out.print()
        _done(f"Incident report written to {written}")


@app.command()
def lab(
    out: Path = typer.Argument(Path("capture.pcap"), help="Where to write the attack."),
    normal: Path | None = typer.Option(
        None, "--normal", help="Where to write the normal shift (default: beside the attack, as NAME-normal.pcap)."
    ),
) -> None:
    """Generate practice captures: a normal shift, and the same plant under attack.

    The normal shift is the HMI polling Modbus, IEC-104, DNP3 and EtherNet/IP
    devices and the engineering workstation reading identities: learn the
    baseline from it. The attack adds a new talker, reconnaissance, Modbus and
    CIP writes, an IEC-104 command followed by STOPDT, a CIP reset, DNP3
    operate and restart commands, and an engineering workstation that writes
    for the first time. Feed them to `pyscan baseline learn` and
    `pyscan monitor`, or open them in Wireshark.
    """
    normal = normal or out.with_name(f"{out.stem}-normal{out.suffix or '.pcap'}")
    written = write_pcap(out, build_frames())
    shift = write_pcap(normal, build_normal_frames())
    _done(f"{written} packets written to {out}, and a normal shift of {shift} to {normal}")
    _next_step("Learn the normal shift", f"pyscan baseline learn {normal} --out baseline.json")
    _next_step("Catch the attack against it", f"pyscan monitor {out} --baseline baseline.json")
    _next_step("Or with the rules alone", f"pyscan monitor {out} --hmi {HMI} --plc {PLC},{LINE_PLC},{RTU},{OUTSTATION}")
    _next_step("Or open the command centre", f"pyscan monitor {out} --baseline baseline.json --tui")


baseline_app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Learn who talks to whom on the OT network, then alarm on whatever departs from it.",
)
app.add_typer(baseline_app, name="baseline")


@baseline_app.command("learn")
def baseline_learn(
    capture: Path = typer.Argument(..., help="A capture of normal operation, with no maintenance in it."),
    out: Path = typer.Option(Path("baseline.json"), "--out", "-o", help="Where to write the baseline."),
) -> None:
    """Learn the communication matrix from a capture of normal operation.

    Each source, destination, protocol and class of operation seen (read,
    write, program, mode change, diagnostics) becomes an edge. `pyscan monitor
    --baseline` then alarms on a new talker pair, an operation a pair never
    did, and a write from a source that never wrote. It also suggests the
    HMI, the engineering workstation and the PLCs from what each address did,
    and keeps the devices it saw, so a new or changed one stands out.
    """
    service = LearnService()
    with _working(f"Learning from {capture.name}"):
        matrix = service.run(_read_capture(capture))
    if not matrix.edges:
        _fail(f"No OT traffic was seen in {capture}: there is nothing to learn.")
    try:
        out.write_text(json.dumps(service.baseline_file(), indent=1, sort_keys=True), encoding="utf-8")
    except OSError as exc:
        _fail(f"Cannot write {out}: {exc.strerror or exc}.")
    BaselineTableSink(_out).emit(matrix, matrix.suggest(), service.inventory.assets)
    _out.print()
    _done(f"Baseline written to {out}")
    _next_step("Watch for whatever departs from it", f"pyscan monitor CAPTURE --baseline {out}")


siem_app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Check the path from pyscan to a SIEM before an exercise relies on it.",
)
app.add_typer(siem_app, name="siem")
app.add_typer(sensor_app, name="sensor", rich_help_panel="Console")
app.add_typer(users_app, name="users", rich_help_panel="Console")
app.add_typer(cve_app, name="cve", rich_help_panel="Console")
app.add_typer(data_app, name="data", rich_help_panel="Console")


@siem_app.command("test")
def siem_test(
    destination: str = typer.Argument(
        ..., metavar="DESTINATION", help="udp://host:514, tcp://host:601, or a file path."
    ),
    fmt: Format | None = typer.Option(
        None,
        "--format",
        "-f",
        case_sensitive=False,
        help="cef or json. Default: json for a .json or .jsonl file, cef otherwise.",
    ),
) -> None:
    """Send one sample event to a SIEM and show exactly what was sent.

    It checks the address, the port and the format before a real alert needs
    them. The event is INFO priority, comes from a documentation address
    (192.0.2.10) and carries the signature pyscan-test, so it is easy to find
    and impossible to mistake for the plant. Exits 1 if it was not delivered.
    """
    target = _destination(destination, allow_file=True, option="DESTINATION")
    result = send_test(target, fmt or default_format(target))
    siem_console.check_report(_out, result, theme.glyphs_for(_out))
    if result.outcome is Outcome.FAILED:
        raise typer.Exit(code=1)


# bandit B105: the name of a variable, not a secret
_OIDC_SECRET_ENV = "PYSCAN_OIDC_CLIENT_SECRET"  # nosec B105
_CONSOLE_HINT = "The console needs its extra: pip install 'pyscan[desktop]' (or 'pyscan[server]' without the window)."
_SENSORS_HELP = "Also take sensors from other sites here, over mutual TLS: a port, or HOST:PORT."
_SENSOR_ADDRESS_HELP = "The name or address sensors use to reach --sensors (default: the address it listens on)."


def _sensor_listen(text: str | None, default_host: str) -> tuple[str, int] | None:
    """Read --sensors: PORT listens on the console's own address, HOST:PORT where it says."""
    if text is None:
        return None
    text = text.strip()
    if text.isdigit():
        port = int(text)
        if not 0 <= port <= 65535:
            raise typer.BadParameter(f"{text} is not a port from 0 to 65535.", param_hint="--sensors")
        return default_host, port
    try:
        return host_port(text, DEFAULT_CONSOLE_PORT)
    except LinkError as exc:
        raise typer.BadParameter(str(exc), param_hint="--sensors") from exc


def _oidc_config(issuer: str | None, client_id: str | None, secret_file: Path | None, roles: list[str],
                 role_claim: str, label: str) -> Any:
    """Read the --oidc-* options: all of issuer, client id, secret and at least one role, or none of them."""
    import os

    secret = os.environ.get(_OIDC_SECRET_ENV)
    if secret_file is not None:
        try:
            secret = secret_file.read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise typer.BadParameter(f"Cannot read {secret_file}: {exc.strerror}.",
                                     param_hint="--oidc-client-secret-file") from exc
    if issuer is None and client_id is None and secret_file is None and not roles:
        return None
    if not issuer or not client_id or not secret:
        raise typer.BadParameter(
            f"Single sign-on needs --oidc-issuer, --oidc-client-id and the client secret (--oidc-client-secret-file "
            f"or {_OIDC_SECRET_ENV}) together.", param_hint="--oidc-issuer")
    from pyscan.server.accounts import AccountError, parse_role
    from pyscan.server.config import OidcConfig
    from pyscan.server.oidc import SsoError, check_issuer

    try:
        check_issuer(issuer.strip())
    except SsoError as exc:
        raise typer.BadParameter(str(exc), param_hint="--oidc-issuer") from exc
    mapping: list[tuple[str, str]] = []
    for item in roles:
        value, separator, role = item.rpartition("=")
        if not separator or not value.strip():
            raise typer.BadParameter(f"{item!r} is not VALUE=ROLE, e.g. ot-engineers=engineer.",
                                     param_hint="--oidc-role")
        try:
            mapping.append((value.strip(), parse_role(role).value))
        except AccountError as exc:
            raise typer.BadParameter(str(exc), param_hint="--oidc-role") from exc
    if not mapping:
        raise typer.BadParameter("Map at least one group to a role with --oidc-role VALUE=ROLE: without one, "
                                 "nobody signing in through the provider gets a role.", param_hint="--oidc-role")
    return OidcConfig(issuer=issuer.strip(), client_id=client_id.strip(), client_secret=secret,
                      role_map=tuple(mapping), role_claim=role_claim.strip() or "groups", label=label.strip()[:60])


@app.command(rich_help_panel="Console")
def desktop(
    data_dir: Path | None = typer.Option(
        None, "--data-dir", help="Where the database and captures live (default: your user data folder)."
    ),
    browser: bool = typer.Option(
        False, "--browser", help="Open the console in the default browser instead of its own window."
    ),
    sensors: str | None = typer.Option(None, "--sensors", metavar="[HOST:]PORT", help=_SENSORS_HELP),
    sensor_address: str | None = typer.Option(None, "--sensor-address", metavar="NAME", help=_SENSOR_ADDRESS_HELP),
) -> None:
    """Open the console: every pyscan feature in one window.

    Starts the engine and its API on 127.0.0.1, on a random port, with a token
    made for this launch, and opens a native window on it. Closing the window
    stops everything it started.
    """
    try:
        from pyscan.server.desktop import DesktopError, run_desktop
        from pyscan.server.errors import EngineError
        from pyscan.server.runner import ServeError
        from pyscan.server.store import StoreError
    except ImportError:
        _fail(_CONSOLE_HINT)
        return
    listen = _sensor_listen(sensors, "127.0.0.1")
    try:
        code = run_desktop(data_dir, browser=browser, sensors=listen, sensor_address=sensor_address)
    except (DesktopError, ServeError, StoreError, EngineError) as exc:
        _fail(str(exc))
        return
    raise typer.Exit(code)


@app.command(rich_help_panel="Console")
def server(
    host: str = typer.Option("127.0.0.1", "--host", help="Address to listen on."),
    port: int = typer.Option(8750, "--port", help="Port to listen on (0 picks a free one)."),
    allow_host: list[str] = typer.Option(
        [], "--allow-host", metavar="NAME", help="A name browsers use to reach this server. Repeatable."
    ),
    data_dir: Path | None = typer.Option(None, "--data-dir", help="Where the database and captures live."),
    tls_cert: Path | None = typer.Option(None, "--tls-cert", help="Certificate (PEM) to serve HTTPS."),
    tls_key: Path | None = typer.Option(None, "--tls-key", help="Private key (PEM) for --tls-cert."),
    sensors: str | None = typer.Option(None, "--sensors", metavar="[HOST:]PORT", help=_SENSORS_HELP),
    sensor_address: str | None = typer.Option(None, "--sensor-address", metavar="NAME", help=_SENSOR_ADDRESS_HELP),
    oidc_issuer: str | None = typer.Option(
        None, "--oidc-issuer", metavar="URL", help="Single sign-on: the OpenID Connect provider's issuer URL.",
        rich_help_panel="Single sign-on",
    ),
    oidc_client_id: str | None = typer.Option(
        None, "--oidc-client-id", help="The client id this console is registered under.",
        rich_help_panel="Single sign-on",
    ),
    oidc_client_secret_file: Path | None = typer.Option(
        None, "--oidc-client-secret-file", metavar="FILE",
        help=f"A file holding the client secret (or set {_OIDC_SECRET_ENV}).", rich_help_panel="Single sign-on",
    ),
    oidc_role: list[str] = typer.Option(
        [], "--oidc-role", metavar="VALUE=ROLE",
        help="Give everyone holding VALUE (a group) a role here. Repeatable; the highest role wins.",
        rich_help_panel="Single sign-on",
    ),
    oidc_role_claim: str = typer.Option(
        "groups", "--oidc-role-claim", metavar="CLAIM", help="The ID token claim holding the groups.",
        rich_help_panel="Single sign-on",
    ),
    oidc_label: str = typer.Option(
        "your organisation", "--oidc-label", metavar="TEXT", help="The provider's name on the sign-in button.",
        rich_help_panel="Single sign-on",
    ),
) -> None:
    """Serve the console to browsers.

    Loopback only unless --host says otherwise. People sign in with their own
    accounts, each with a role (`pyscan users`, or the Users display). The link
    printed at start-up carries a token made for this launch: it signs a browser
    in as an administrator, to add the first accounts or to get back in.
    """
    try:
        from pyscan.server.config import Mode, default_data_dir, is_every_address, is_loopback
        from pyscan.server.datalock import DataLock
        from pyscan.server.engine import Engine
        from pyscan.server.errors import EngineError
        from pyscan.server.runner import ServeError, bind, make_config, serve_forever
        from pyscan.server.store import StoreError
    except ImportError:
        _fail(_CONSOLE_HINT)
        return
    listen = _sensor_listen(sensors, host)
    if (tls_cert is None) != (tls_key is None):
        raise typer.BadParameter("Give --tls-cert and --tls-key together.")
    names = tuple(name.strip().lower() for name in allow_host if name.strip())
    if is_every_address(host) and not names:
        raise typer.BadParameter("Listening on every address needs --allow-host with the name browsers will use.")
    oidc = _oidc_config(oidc_issuer, oidc_client_id, oidc_client_secret_file, oidc_role, oidc_role_claim, oidc_label)
    folder = data_dir or default_data_dir()
    lock = DataLock(folder)
    if not lock.acquire():
        _fail(f"Another console is running on {folder}: stop it, or give this one its own --data-dir.")
        return
    try:
        sock = bind(host, port)
        config = make_config(
            sock, folder, mode=Mode.SERVER, bind_host=host, extra_hosts=names,
            tls=tls_cert is not None, sensors=listen, sensor_address=sensor_address, oidc=oidc,
        )
        engine = Engine(config)
    except (ServeError, StoreError, EngineError) as exc:
        lock.release()
        _fail(str(exc))
        return
    if not is_loopback(host) and tls_cert is None:
        _err.print(Text(
            "Warning: without --tls-cert the sign-in token crosses the network in clear text.", style=theme.HIGH
        ))
    _done(f"pyscan console on {config.base_url}")
    if engine.sensors is not None:
        _done(f"Sensors connect to {engine.sensors.address}:{engine.sensors.port} (mutual TLS, the console's own CA)")
    if oidc is not None:
        _done(f"Single sign-on through {oidc.issuer}")
        _next_step("Register this redirect URI with it", config.redirect_uri)
    _next_step("Sign in as administrator", config.launch_url)
    if not engine.accounts.exist():
        _out.print(Text("No accounts yet: open that link and add people on the Users display, or run "
                        "pyscan users add NAME --role admin.", style=theme.MUTED))
    else:
        _next_step("Everyone else signs in at", f"{config.base_url}/login")
    _out.print(
        Text("Keep that link private: anyone with it can administer this console. Ctrl+C stops it.", style=theme.MUTED)
    )
    try:
        serve_forever(engine, sock, certfile=tls_cert, keyfile=tls_key)
    except KeyboardInterrupt:
        pass  # Ctrl+C is how a served console is stopped, not an error
    finally:
        engine.close()
        lock.release()


@app.command(name="strategies")
def list_strategies() -> None:
    """List available scan strategies."""
    for name in available():
        typer.echo(name)


@app.command()
def version() -> None:
    """Show version with the splash."""
    render_banner()


# ---------------------------------------------------------------------------
# small CLI helpers — argument plumbing only, no domain logic
# ---------------------------------------------------------------------------
def _fail(message: str) -> None:
    line = Text("Error: ", style=f"bold {theme.CRITICAL}")
    line.append(message)
    _err.print(line)
    raise typer.Exit(code=1)


def _done(message: str) -> None:
    _out.print(Text(message))


def _next_step(what: str, command: str) -> None:
    line = Text(f"  {what}:  ", style=theme.MUTED)
    line.append(command, style=theme.ACCENT)
    _out.print(line)


def _plural(n: int, noun: str) -> str:
    return f"{n} {noun}" if n == 1 else f"{n} {noun}s"


def _working(message: str) -> Any:
    """A transient progress line while a scan runs; cleared when it ends."""
    return _out.status(Text(message, style=theme.MUTED), spinner="line", spinner_style=theme.ACCENT)


def _require_capture(capture: Path | None) -> Path:
    if capture is None:
        raise typer.BadParameter("Provide a capture file, or use --live.")
    return capture


def _open_capture(path: Path) -> Iterator[tuple[float, int, bytes]]:
    """A streamed capture whose header has already been checked."""
    try:
        return open_capture(path)
    except (ValueError, OSError) as exc:
        raise typer.BadParameter(str(exc)) from exc


def _read_capture(path: Path) -> Iterator[tuple[float, int, bytes]]:
    """Read a capture, turning file-level problems into clean CLI errors."""
    try:
        yield from read_pcap(path)
    except (ValueError, OSError) as exc:
        raise typer.BadParameter(str(exc)) from exc


def _open_live(
    iface: str | None, bpf: str | None = None, backend: str = "auto"
) -> Iterator[tuple[float, int, bytes] | None]:
    from pyscan.adapters.capture.live_capture import live_capture

    try:
        return live_capture(iface, bpf=bpf, backend=backend)
    except RuntimeError as exc:
        _fail(str(exc))
        raise  # unreachable; keeps the return type honest


def _run_sniff_tui(source: FrameSource, title_text: str) -> None:
    try:
        from pyscan.adapters.output.sniff_tui import run_sniff_tui
    except ImportError:
        _fail("the TUI needs textual. Install:  pip install 'pyscan[tui]'")
        return
    run_sniff_tui(source, title_text)


def _load_baseline(path: Path) -> tuple[Matrix, dict[str, Known]]:
    """A baseline file's matrix and the assets learned beside it, or one clean error."""
    try:
        if path.stat().st_size > MAX_BASELINE_BYTES:
            raise ValueError("it is larger than any baseline pyscan writes")
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:  # a JSON or encoding error is a ValueError
        raise typer.BadParameter(f"Cannot read {path}: {exc}.", param_hint="--baseline") from exc
    matrix = Matrix.from_json(data)
    if not matrix.edges:
        raise typer.BadParameter(
            f"{path} holds no learned baseline. Learn one with: pyscan baseline learn CAPTURE",
            param_hint="--baseline",
        )
    return matrix, known_from_json(data.get("assets") if isinstance(data, dict) else None)


def _destination(text: str, *, allow_file: bool, option: str) -> Destination:
    try:
        return parse_destination(text, allow_file=allow_file)
    except SiemError as exc:
        raise typer.BadParameter(str(exc), param_hint=option) from exc


def _open_forwarders(url: str | None, path: Path | None, fmt: Format | None) -> list[SiemForwarder]:
    """One forwarder per destination given, each opened now so a bad one fails early."""
    targets: list[tuple[Destination, str]] = []
    if url is not None:
        targets.append((_destination(url, allow_file=False, option="--siem"), "--siem"))
    if path is not None:
        targets.append((Destination(Kind.FILE, path=path), "--siem-file"))
    forwarders: list[SiemForwarder] = []
    for target, option in targets:
        try:
            forwarders.append(SiemForwarder.open(target, fmt or default_format(target)))
        except SiemError as exc:
            for opened in forwarders:
                opened.close(timeout=0)
            raise typer.BadParameter(str(exc), param_hint=option) from exc
    return forwarders


def _run_monitor_tui(
    baseline: Baseline,
    capture: Path | None,
    iface: str | None,
    source: FrameSource | None,
    *,
    forwarder: SiemForwarder | None = None,
    siem_format: Format = Format.CEF,
    learned: Matrix | None = None,
    known: dict[str, Known] | None = None,
) -> None:
    try:
        from pyscan.adapters.output.monitor_tui import run_monitor_tui
    except ImportError:
        if forwarder is not None:
            forwarder.close(timeout=0)
        _fail("the TUI needs textual. Install:  pip install 'pyscan[tui]'")
        return
    run_monitor_tui(
        baseline,
        capture=capture,
        iface=iface,
        source=source,
        forwarder=forwarder,
        siem_format=siem_format,
        learned=learned,
        known=known,
    )


def main() -> None:
    app()


if __name__ == "__main__":
    main()
