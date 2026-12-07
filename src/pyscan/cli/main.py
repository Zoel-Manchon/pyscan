"""CLI — the composition root.

Parse arguments, build the right adapters, hand them to the application
service. No scanning, identification or detection logic lives here. The ASCII
splash is shown only on the intro/help screen and `pyscan version`, never
during a scan, so machine-readable output stays clean.
"""

from __future__ import annotations

import asyncio
import itertools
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
from pyscan.application.monitor_service import MonitorService
from pyscan.application.scan_service import ScanService
from pyscan.application.sweep_service import SweepService
from pyscan.cli.banner import render as render_banner
from pyscan.domain.models import Protocol, ScanTarget
from pyscan.domain.ot_detect import Baseline, Detector, Severity
from pyscan.domain.ot_traffic import build_frames
from pyscan.domain.packet import Packet, decode
from pyscan.domain.port_spec import parse_port_spec
from pyscan.domain.ports import NetworkSink, ResultSink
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
        "", "--hmi", help="Comma-separated address(es) of the legitimate HMI."
    ),
    plc: str = typer.Option(
        "", "--plc", help="Comma-separated PLC/RTU addresses (blank = every OT destination)."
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

    Reads Modbus/TCP, IEC 60870-5-104 and S7comm with the same pure codecs the
    scanner uses, and rates every finding against a baseline of who is allowed
    to drive the process. With --siem or --siem-file, every alert shown is also
    sent to the SIEM, as CEF or as JSON with ECS field names.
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
        )
        return

    source = _open_live(iface, bpf, backend) if live else _read_capture(_require_capture(capture))
    forwarders = _open_forwarders(siem, siem_file, siem_format)
    service = MonitorService(Detector(baseline=baseline), min_severity=floor)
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
                    f"{alert.protocol} {alert.src} -> {alert.dst}: {alert.summary}",
                )
            )
    except KeyboardInterrupt:
        typer.echo("")
    finally:
        # Give queued alerts a moment to go out, then count what did not.
        forwarded = [forwarder.close() for forwarder in forwarders]
    console.summary(service.detector)
    if forwarded:
        siem_console.forwarding_summary(_out, forwarded, theme.glyphs_for(_out))

    if report is not None:
        from pyscan.adapters.output.incident_report import write_report

        written = write_report(report, service.detector, timeline)
        _out.print()
        _done(f"Incident report written to {written}")


@app.command()
def lab(
    out: Path = typer.Argument(Path("capture.pcap"), help="Where to write the capture."),
) -> None:
    """Generate a practice capture with an OT attack inside it.

    Baseline HMI polling, then a new talker, reconnaissance, Modbus writes and
    an IEC-104 control command followed by STOPDT. Feed it to `pyscan monitor`
    or open it in Wireshark.
    """
    frames = build_frames()
    written = write_pcap(out, frames)
    _done(f"{written} packets written to {out}")
    _next_step("Watch the attack unfold", f"pyscan monitor {out} --hmi 10.10.30.10 --plc 10.10.30.21,10.10.40.7")
    _next_step("Or open the command centre", f"pyscan monitor {out} --tui")


siem_app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Check the path from pyscan to a SIEM before an exercise relies on it.",
)
app.add_typer(siem_app, name="siem")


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


_CONSOLE_HINT = "The console needs its extra: pip install 'pyscan[desktop]' (or 'pyscan[server]' without the window)."


@app.command(rich_help_panel="Console")
def desktop(
    data_dir: Path | None = typer.Option(
        None, "--data-dir", help="Where the database and captures live (default: your user data folder)."
    ),
    browser: bool = typer.Option(
        False, "--browser", help="Open the console in the default browser instead of its own window."
    ),
) -> None:
    """Open the console: every pyscan feature in one window.

    Starts the engine and its API on 127.0.0.1, on a random port, with a token
    made for this launch, and opens a native window on it. Closing the window
    stops everything it started.
    """
    try:
        from pyscan.server.desktop import DesktopError, run_desktop
        from pyscan.server.runner import ServeError
        from pyscan.server.store import StoreError
    except ImportError:
        _fail(_CONSOLE_HINT)
        return
    try:
        code = run_desktop(data_dir, browser=browser)
    except (DesktopError, ServeError, StoreError) as exc:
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
) -> None:
    """Serve the console to browsers.

    Loopback only unless --host says otherwise. Browsers sign in with the link
    printed at start-up, which carries a token made for this launch. Sign-in
    with accounts and roles comes in a later release.
    """
    try:
        from pyscan.server.config import Mode, default_data_dir, is_every_address, is_loopback
        from pyscan.server.engine import Engine
        from pyscan.server.runner import ServeError, bind, make_config, serve_forever
        from pyscan.server.store import StoreError
    except ImportError:
        _fail(_CONSOLE_HINT)
        return
    if (tls_cert is None) != (tls_key is None):
        raise typer.BadParameter("Give --tls-cert and --tls-key together.")
    names = tuple(name.strip().lower() for name in allow_host if name.strip())
    if is_every_address(host) and not names:
        raise typer.BadParameter("Listening on every address needs --allow-host with the name browsers will use.")
    try:
        sock = bind(host, port)
        config = make_config(
            sock, data_dir or default_data_dir(), mode=Mode.SERVER, bind_host=host, extra_hosts=names,
            tls=tls_cert is not None,
        )
        engine = Engine(config)
    except (ServeError, StoreError) as exc:
        _fail(str(exc))
        return
    if not is_loopback(host) and tls_cert is None:
        _err.print(Text(
            "Warning: without --tls-cert the sign-in token crosses the network in clear text.", style=theme.HIGH
        ))
    _done(f"pyscan console on {config.base_url}")
    _next_step("Sign a browser in", config.launch_url)
    _out.print(
        Text("Keep that link private: anyone with it can drive this console. Ctrl+C stops it.", style=theme.MUTED)
    )
    try:
        serve_forever(engine, sock, certfile=tls_cert, keyfile=tls_key)
    except KeyboardInterrupt:
        pass  # Ctrl+C is how a served console is stopped, not an error
    finally:
        engine.close()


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
) -> None:
    try:
        from pyscan.adapters.output.monitor_tui import run_monitor_tui
    except ImportError:
        if forwarder is not None:
            forwarder.close(timeout=0)
        _fail("the TUI needs textual. Install:  pip install 'pyscan[tui]'")
        return
    run_monitor_tui(
        baseline, capture=capture, iface=iface, source=source, forwarder=forwarder, siem_format=siem_format
    )


def main() -> None:
    app()


if __name__ == "__main__":
    main()
