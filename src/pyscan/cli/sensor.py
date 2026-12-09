"""`pyscan sensor`: pyscan without a screen, beside a SPAN port, reporting to a console.

Composition only, like the rest of the CLI: it reads the identity folder,
opens the frame source, and hands them to `SensorService` and the uplink.
"""

from __future__ import annotations

import asyncio
import contextlib
import signal
import socket
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from types import FrameType
from typing import Any

import typer
from rich.console import Console
from rich.text import Text

from pyscan.adapters.output import theme
from pyscan.domain.ot_detect import Severity
from pyscan.domain.sensor_link import LinkError, host_port, read_token

_SENSOR_HINT = "A sensor needs its extra: pip install 'pyscan[sensor]'."
DEFAULT_CONSOLE_PORT = 8765
WELCOME_WAIT = 15.0  # how long a replay waits for the console's current baseline before it starts on what it has

_out = Console()
_err = Console(stderr=True)

sensor_app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Run pyscan headless beside a SPAN port, reporting to a console over mutual TLS.",
)


def default_folder() -> Path:
    from pyscan.server.config import default_data_dir

    return default_data_dir() / "sensor"


def _fail(message: str) -> None:
    line = Text("Error: ", style=f"bold {theme.CRITICAL}")
    line.append(message)
    _err.print(line)
    raise typer.Exit(code=1)


def _log(line: str) -> None:
    """One line on stderr, timestamped: what a service manager's journal keeps."""
    _err.print(Text(f"{time.strftime('%H:%M:%S')}  {line}", style=theme.MUTED), highlight=False)


def _folder_option() -> Any:
    return typer.Option(None, "--dir", help="The sensor's folder: its keys, certificate and spool. "
                        "Default: a 'sensor' folder in your user data folder.")


@sensor_app.command("enroll")
def enroll(
    token: str = typer.Argument(..., help="The token the console showed when the sensor was added."),
    folder: Path | None = _folder_option(),
    console: str | None = typer.Option(
        None, "--console", metavar="HOST[:PORT]",
        help="Reach the console here instead of at the address in the token (through NAT, say).",
    ),
    force: bool = typer.Option(False, "--force", help="Replace a sensor already enrolled in this folder."),
) -> None:
    """Enroll this machine as a sensor, once, with the token from the console.

    It makes a key that never leaves this machine, checks that the console
    is the one that issued the token (by its certificate's fingerprint), and
    keeps the certificate the console issues for that key.
    """
    try:
        from pyscan.adapters.sensor import identity as identities
        from pyscan.adapters.sensor.uplink import EnrollError
        from pyscan.adapters.sensor.uplink import enroll as enroll_with
    except ImportError:
        _fail(_SENSOR_HINT)
        return
    where = folder or default_folder()
    try:
        parsed = read_token(token)
        address = host_port(console, parsed.port) if console else None
    except LinkError as exc:
        raise typer.BadParameter(str(exc)) from exc
    if identities.enrolled_in(where) and not force:
        try:
            existing = identities.load(where)
            who = f"sensor {existing.name} at site {existing.site}"
        except identities.IdentityError:
            who = "a sensor"
        _fail(f"{where} already holds {who}. Add --force to replace it, or --dir for another folder.")
    try:
        identity = asyncio.run(enroll_with(parsed, where, hostname=socket.gethostname(), address=address))
    except EnrollError as exc:
        _fail(str(exc))
        return
    _out.print(Text(f"Enrolled as sensor {identity.name} at site {identity.site}, reporting to {identity.console}."))
    flag = f" --dir {where}" if folder else ""
    line = Text("  Start it:  ", style=theme.MUTED)
    line.append(f"pyscan sensor run --iface INTERFACE{flag}", style=theme.ACCENT)
    _out.print(line)


@sensor_app.command("run")
def run(
    folder: Path | None = _folder_option(),
    iface: str | None = typer.Option(None, "--iface", "-i", help="Interface to watch (the SPAN or TAP port)."),
    bpf: str | None = typer.Option(None, "--bpf", help="A capture filter, e.g. 'tcp port 502'."),
    backend: str = typer.Option("auto", "--backend", help="Capture back end: auto, rust, af_packet or scapy."),
    replay: Path | None = typer.Option(
        None, "--replay", help="Replay a capture instead of watching an interface; stops once it is all reported."
    ),
    speed: float = typer.Option(0.0, "--speed", min=0.0, max=100.0,
                                help="With --replay: 1 replays at capture speed, 0 as fast as possible."),
    min_severity: Severity = typer.Option(Severity.MEDIUM, "--min-severity", case_sensitive=False,
                                          help="The lowest priority to report."),
    hmi: str = typer.Option("", "--hmi", help="The HMI's address, when the site's learned baseline should not "
                            "decide it."),
    plcs: str = typer.Option("", "--plc", help="The devices to protect, comma-separated (default: every OT device)."),
    console: str | None = typer.Option(None, "--console", metavar="HOST[:PORT]",
                                       help="Reach the console here instead of where it was at enrollment."),
) -> None:
    """Watch the wire and report to the console until stopped (Ctrl+C or SIGTERM).

    What it finds waits in a spool on disk while the console is out of reach,
    and is sent when the link is back. Nothing is ever transmitted to the
    network it watches: a sensor only listens.
    """
    try:
        from pyscan.adapters.sensor import identity as identities
        from pyscan.adapters.sensor.spool import Spool, SpoolError
        from pyscan.adapters.sensor.uplink import Uplink
        from pyscan.application.sensor_service import SensorService
    except ImportError:
        _fail(_SENSOR_HINT)
        return
    where = folder or default_folder()
    try:
        identity = identities.load(where)
        if console:
            identity = identity.with_console(*host_port(console, identity.port))
        spool = Spool(identity.spool_path)
    except (identities.IdentityError, SpoolError) as exc:
        _fail(str(exc))
        return
    except LinkError as exc:
        raise typer.BadParameter(str(exc)) from exc
    source, described = _source(replay, speed, iface, bpf, backend)
    baseline, known = identities.load_cache(identity)
    service = SensorService(spool, min_severity=min_severity, baseline=baseline, known=known, hmi=hmi, plcs=plcs,
                            bpf=bpf, reopens=replay is None)
    stop = threading.Event()
    finished = threading.Event()

    uplink = Uplink(identity, spool, service, source=described, log=_log)

    def first_welcome() -> Iterator[tuple[float, int, bytes] | None]:
        """A replay waits briefly for the console, so it runs against the site's current baseline.

        Even with a baseline in the cache: the console may hold a newer version
        (an accepted deviation, say), and a replay is over in a moment. A live
        capture starts at once on what it has, and takes the new version as
        soon as it arrives, rather than miss traffic while it waits.
        """
        if replay is not None:
            deadline = time.monotonic() + WELCOME_WAIT
            while not uplink.connected and time.monotonic() < deadline and not stop.is_set():
                time.sleep(0.05)
                yield None
        yield from controlled(source)

    def controlled(first: Iterator[tuple[float, int, bytes] | None]) -> Iterator[tuple[float, int, bytes] | None]:
        """The frames, as an administrator has the capture: paused frames are let go, and a restart or a new
        filter reopens it. A filter the capture will not take leaves the one before in place, and says so."""
        current = first
        while True:
            for frame in current:
                if service.restart.is_set():
                    break
                yield None if service.paused else frame
            else:
                return
            service.restart.clear()
            close = getattr(current, "close", None)
            if callable(close):
                close()
            try:
                current, _ = _source(None, speed, iface, service.bpf, backend)
                service.error = None
                _log(f"Capture reopened{f' with filter {service.bpf}' if service.bpf else ''}")
            except (typer.BadParameter, OSError, ValueError) as exc:
                service.error = f"The capture could not be reopened ({exc}); keeping the filter before"
                _log(service.error)
                service.bpf = bpf
                current, _ = _source(None, speed, iface, bpf, backend)

    def watch() -> None:
        try:
            service.run(first_welcome(), cancelled=stop.is_set)
        except Exception as exc:  # the uplink stays up to report it
            service.error = f"Capture stopped: {exc}"
            _log(service.error)
        finally:
            finished.set()

    def done() -> bool:
        return stop.is_set() or (replay is not None and finished.is_set() and spool.pending == 0)

    _log(f"Sensor {identity.name} at site {identity.site}: watching {described}")
    capture = threading.Thread(target=watch, name="pyscan-sensor-capture", daemon=True)
    with _stopping_on_signals(stop):
        capture.start()
        asyncio.run(uplink.run(done))
    stop.set()
    capture.join(timeout=5)
    left = spool.pending
    spool.close()
    _log(f"Stopped after {service.frames} frames and {service.monitor.detector.alerts} alerts"
         + (f"; {left} items wait in the spool for the next run" if left else "; everything was reported"))


@sensor_app.command("status")
def status(folder: Path | None = _folder_option()) -> None:
    """Show who this sensor is, where it reports, and what waits in its spool. Connects to nothing."""
    try:
        from pyscan.adapters.sensor import identity as identities
        from pyscan.adapters.sensor.spool import Spool, SpoolError
    except ImportError:
        _fail(_SENSOR_HINT)
        return
    where = folder or default_folder()
    try:
        identity = identities.load(where)
        spool = Spool(identity.spool_path)
    except (identities.IdentityError, SpoolError) as exc:
        _fail(str(exc))
        return
    baseline, known = identities.load_cache(identity)
    ends = identities.certificate_expires(identity)
    rows = [
        ("Sensor", f"{identity.name} (number {identity.sensor})"),
        ("Site", identity.site),
        ("Console", identity.console),
        ("Enrolled", time.strftime("%Y-%m-%d %H:%M", time.localtime(identity.enrolled_at))),
        ("Certificate until", time.strftime("%Y-%m-%d", time.localtime(ends)) + " (renewed on its own from 60 days "
         "before, while it reports)" if ends else "cannot be read: enroll this sensor again"),
        ("Waiting to send", f"{spool.pending} items"),
        ("Dropped (spool full)", str(spool.dropped)),
        ("Baseline", f"version {baseline.version}, {len(baseline.matrix.edges)} edges" if baseline else
         "none received yet"),
        ("Known assets", str(len(known))),
        ("Folder", str(where)),
    ]
    spool.close()
    for label, value in rows:
        line = Text(f"{label:<22}", style=theme.MUTED)
        line.append(value)
        _out.print(line, highlight=False)


def _source(replay: Path | None, speed: float, iface: str | None, bpf: str | None,
            backend: str) -> tuple[Iterator[tuple[float, int, bytes] | None], str]:
    if replay is not None:
        from pyscan.adapters.capture.pacing import paced
        from pyscan.adapters.capture.pcap_reader import open_capture

        try:
            frames = open_capture(replay)
        except (ValueError, OSError) as exc:
            raise typer.BadParameter(str(exc)) from exc
        return (paced(frames, speed) if speed > 0 else frames), f"a replay of {replay.name}"
    from pyscan.adapters.capture.live_capture import live_capture

    try:
        return live_capture(iface, bpf=bpf, backend=backend), f"interface {iface or '(default)'}"
    except RuntimeError as exc:
        _fail(str(exc))
        raise  # unreachable


@contextlib.contextmanager
def _stopping_on_signals(stop: threading.Event) -> Iterator[None]:
    """Ctrl+C and SIGTERM set `stop`, so the spool and the link close cleanly instead of being cut."""
    wanted = [signal.SIGINT, signal.SIGTERM]
    if hasattr(signal, "SIGBREAK"):
        wanted.append(signal.SIGBREAK)
    previous: dict[int, Callable[[int, FrameType | None], Any] | int | None] = {}

    def handler(_signum: int, _frame: FrameType | None) -> None:
        if not stop.is_set():
            _log("Stopping: closing the link and the spool")
        stop.set()

    for number in wanted:
        with contextlib.suppress(ValueError, OSError):  # not the main thread, or not this platform
            previous[number] = signal.signal(number, handler)
    try:
        yield
    finally:
        for signum, old in previous.items():
            with contextlib.suppress(ValueError, OSError, TypeError):
                signal.signal(signum, old)
