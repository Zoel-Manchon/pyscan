"""The use cases the console offers, each one built on the existing engine.

Every detection comes from `MonitorService` over `domain.ot_detect`, every
port result from `ScanService` and `SweepService` with a registered strategy,
every frame from `pcap_reader` or `live_capture`, every report from
`incident_report.build_report`. This module sequences them, persists what
they produce, publishes it live, and keeps each long one cancellable.

Two rules shape the methods:

- Fail early, in one sentence. Everything that can be checked before a job
  starts (a capture's header, a port list, a range's size, a back end, a live
  capture's privileges) is checked in the request, and raises `EngineError`.
- Transmitting needs consent and leaves a record. `start_scan` and
  `start_sweep` refuse unless the request says it was confirmed, and write
  the audit entry (what, when, which targets) before a packet is sent.
"""

from __future__ import annotations

import asyncio
import contextlib
import time
from collections import Counter, deque
from collections.abc import Callable, Coroutine, Generator, Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeVar

from pyscan import __version__
from pyscan.adapters.capture.live_capture import live_capture
from pyscan.adapters.capture.pcap_reader import open_capture
from pyscan.adapters.capture.pcap_writer import PcapWriter, write_pcap
from pyscan.adapters.discovery.tcp_ping import TcpPingDiscovery
from pyscan.adapters.output.incident_report import build_report
from pyscan.adapters.output.sanitize import safe_text
from pyscan.adapters.output.theme import clock
from pyscan.adapters.strategies import available, get_strategy
from pyscan.application.monitor_service import MonitorService
from pyscan.application.scan_service import ScanService
from pyscan.application.sweep_service import SweepService
from pyscan.domain import ot_traffic
from pyscan.domain.models import PortResult, PortState, ScanReport, ScanTarget
from pyscan.domain.ot_detect import Alert, Baseline, Detector, Severity
from pyscan.domain.ot_ports import all_port_numbers, port_name
from pyscan.domain.packet import decode
from pyscan.domain.port_spec import parse_port_spec
from pyscan.domain.ports import HostDiscovery, ScanStrategy
from pyscan.domain.targets import expand_targets
from pyscan.domain.top_ports import top_ports
from pyscan.server import system
from pyscan.server.captures import MAX_PAGE, PROTOCOL_CHOICES, CaptureError, CaptureLibrary, packet_row, protocol_of
from pyscan.server.config import ServerConfig
from pyscan.server.errors import ConfirmationRequired, EngineError, NotFound
from pyscan.server.events import EventBus
from pyscan.server.jobs import Job, JobError, JobManager
from pyscan.server.siem_hub import SiemHub
from pyscan.server.store import SYSTEM, Actor, AlertState, Row, RunStatus, Store

Frame = tuple[float, int, bytes]
FrameStream = Iterator[Frame | None]
T = TypeVar("T")

PROGRESS_SECONDS = 0.5  # how often a running job publishes its counters
FLUSH_ALERTS = 100  # alerts written per batch, at most
SUMMARY_SECONDS = 5.0  # how often a monitor run's summary is saved while it runs
REPORT_ALERTS = 5000  # alerts listed in a report's timeline, at most
MAX_GAP = 5.0  # a replay at capture speed waits at most this long between two frames
RECORD_LIMIT = 1_000_000  # packets one recording keeps, at most
RECORD_BYTES = 1024**3  # and bytes
LIVE_ROWS = 25  # packets one recording update shows

MONITOR_KINDS = ("replay", "watch")

TECHNIQUES: dict[str, str] = {
    "tcp-connect": "Full TCP handshake on each port. No privileges, reads banners.",
    "syn": "Half-open SYN scan. Needs scapy and Administrator or root.",
    "udp": "UDP probes with protocol payloads where one is known.",
    "modbus": "Connects to Modbus/TCP and reads the device identification.",
    "iec104": "Opens an IEC 60870-5-104 link and asks whether it answers.",
    "s7comm": "Connects to Siemens S7comm and reads the module identification.",
    "enip": "Asks an EtherNet/IP device for its identity with one ListIdentity.",
}
OT_TECHNIQUES = frozenset({"modbus", "iec104", "s7comm", "enip"})
OT_PORT_NUMBERS = all_port_numbers()


@dataclass(frozen=True, slots=True)
class LabCapture:
    capture: Row
    hmi: str
    plcs: str


# ---------------------------------------------------------------------------
# serialising for the API: everything that came off the network is made inert
# ---------------------------------------------------------------------------
_ALERT_TEXT = ("src", "dst", "protocol", "summary", "technique", "action")


def alert_json(row: Row) -> Row:
    out = dict(row)
    for key in _ALERT_TEXT:
        out[key] = safe_text(out.get(key))
    for note in out.get("notes", []):
        note["text"] = safe_text(note["text"])
    return out


def scan_json(row: Row) -> Row:
    out = dict(row)
    for key in ("host", "ip", "service", "product", "version", "banner"):
        if out.get(key) is not None:
            out[key] = safe_text(out[key])
    return out


def _sentence(text: str) -> str:
    text = text.strip()
    return text if text.endswith((".", "!", "?")) else text + "."


def _run_cancellable(job: Job, coroutine: Coroutine[Any, Any, T]) -> T | None:
    """Run asyncio work on this thread's own loop; Stop cancels it. None when cancelled."""
    loop = asyncio.new_event_loop()
    try:
        task = loop.create_task(coroutine)

        def stop() -> None:
            loop.call_soon_threadsafe(task.cancel)

        job.on_cancel(stop)
        try:
            return loop.run_until_complete(task)
        except asyncio.CancelledError:
            return None
    finally:
        loop.close()


class _Throttle:
    """True at most once per `seconds`."""

    def __init__(self, seconds: float) -> None:
        self._seconds = seconds
        self._next = 0.0

    def __call__(self, *, force: bool = False) -> bool:
        now = time.monotonic()
        if force or now >= self._next:
            self._next = now + self._seconds
            return True
        return False


class _CountingStrategy:
    """A strategy that counts its probes, so a scan can show progress."""

    def __init__(self, inner: ScanStrategy, tick: Callable[[], None]) -> None:
        self._inner = inner
        self._tick = tick
        self.name = inner.name

    async def scan_port(self, host: str, port: int, timeout: float) -> PortResult:
        try:
            return await self._inner.scan_port(host, port, timeout)
        finally:
            self._tick()


class _CountingDiscovery:
    def __init__(self, inner: HostDiscovery, tick: Callable[[bool], None]) -> None:
        self._inner = inner
        self._tick = tick

    async def is_up(self, host: str, timeout: float) -> bool:
        up = await self._inner.is_up(host, timeout)
        self._tick(up)
        return up


class Engine:
    def __init__(self, config: ServerConfig) -> None:
        self.config = config
        self.started = time.time()
        self.store = Store(config.database, site=config.site, sensor=config.sensor)
        self.bus = EventBus()
        self.jobs = JobManager(self.store, self.bus)
        self.captures = CaptureLibrary(self.store, config, self.bus)
        self.siem = SiemHub(self.store, self.bus, allow_files=config.local_paths)
        self._detectors: dict[int, Detector] = {}
        abandoned = self.store.abandon_running()
        if abandoned:
            self.store.add_timeline("System", f"{abandoned} run(s) were still running when pyscan last stopped", SYSTEM)
        self.siem.start()

    def close(self) -> None:
        self.jobs.shutdown()
        self.siem.close()
        self.captures.close()
        self.store.close()

    # -- status -------------------------------------------------------------
    def status(self) -> dict[str, Any]:
        return {
            "version": __version__,
            "mode": self.config.mode.value,
            "site": self.config.site,
            "sensor": self.config.sensor,
            "data_dir": str(self.config.data_dir) if self.config.local_paths else None,
            "started": self.started,
            "schema": self.store.schema_version,
            "npcap": system.npcap(),
            "capture": system.capture(),
            "elevated": system.elevated(),
            "siem": self.siem.summary(),
            "jobs": [{"id": job.run_id, "kind": job.kind} for job in self.jobs.running()],
            "alerts": self.store.alert_counts(),
            "captures": {
                "protocols": list(PROTOCOL_CHOICES),
                "page": MAX_PAGE,
                "max_upload": self.config.max_upload,
                "local_files": self.config.local_paths,
                "record_limit": RECORD_LIMIT,
            },
        }

    def techniques(self) -> list[dict[str, Any]]:
        return [
            {"name": name, "description": TECHNIQUES.get(name, ""), "ot": name in OT_TECHNIQUES}
            for name in available()
        ]

    # -- baseline -----------------------------------------------------------
    def baseline(self) -> dict[str, str]:
        saved = self.store.get_setting("baseline", {}) or {}
        return {"hmi": str(saved.get("hmi", "")), "plcs": str(saved.get("plcs", ""))}

    def set_baseline(self, hmi: str, plcs: str, actor: Actor) -> dict[str, str]:
        baseline = Baseline.of(hmi, plcs)
        value = {"hmi": ",".join(sorted(baseline.hmi)), "plcs": ",".join(sorted(baseline.plcs))}
        if value != self.baseline():
            self.store.set_setting("baseline", value)
            self.store.audit(actor, "baseline.set", "", **value)
            self.store.add_timeline(
                "Baseline", f"HMI {value['hmi'] or 'not set'}; protected {value['plcs'] or 'every OT device'}", actor
            )
        return value

    # -- runs ---------------------------------------------------------------
    def run(self, run_id: int) -> Row:
        row = self.store.run(run_id)
        if row is None:
            raise NotFound(f"There is no run {run_id}.")
        row["running"] = self.jobs.get(run_id) is not None
        return row

    def runs(self, kind: str | None = None, limit: int = 50) -> list[Row]:
        running = {job.run_id for job in self.jobs.running()}
        rows = self.store.runs(kind, limit)
        for row in rows:
            row["running"] = row["id"] in running
        return rows

    def cancel(self, run_id: int, actor: Actor) -> bool:
        stopped = self.jobs.cancel(run_id)
        if stopped:
            self.store.audit(actor, "run.stop", str(run_id))
        return stopped

    def _start(
        self,
        kind: str,
        actor: Actor,
        params: dict[str, Any],
        work: Callable[[Job], dict[str, Any] | None],
        cleanup: Callable[[], None] | None = None,
        audit: tuple[str, str] | None = None,
    ) -> Row:
        """Record the run, audit it if asked (before any work starts), then start it."""
        run_id = self.store.start_run(kind, actor, params)
        if audit is not None:
            action, target = audit
            self.store.audit(actor, action, target, run_id=run_id, **params)
        try:
            self.jobs.start(run_id, kind, work)
        except JobError as exc:
            if cleanup is not None:
                cleanup()
            self.store.finish_run(run_id, RunStatus.FAILED, str(exc))
            raise EngineError(str(exc)) from exc
        row = self.run(run_id)
        self.bus.publish("run", {"id": run_id, "kind": kind, "status": row["status"], "error": None})
        return row

    # -- the monitor --------------------------------------------------------
    @staticmethod
    def _floor(min_severity: str) -> Severity:
        try:
            return Severity(min_severity.upper())
        except ValueError as exc:
            choices = ", ".join(s.value.lower() for s in Severity)
            raise EngineError(f"The lowest priority to show must be one of: {choices}.") from exc

    def start_replay(
        self, capture_id: int, hmi: str, plcs: str, min_severity: str, speed: float, actor: Actor
    ) -> Row:
        floor = self._floor(min_severity)
        capture = self.captures.get(capture_id)
        try:
            source = open_capture(Path(capture["path"]))
        except (ValueError, OSError) as exc:
            raise EngineError(f"{capture['name']} cannot be replayed: {exc}") from exc
        baseline = Baseline.of(hmi, plcs)
        self.set_baseline(hmi, plcs, actor)
        params = {"capture_id": capture_id, "capture": capture["name"], "speed": speed,
                  **self._baseline_params(baseline), "min_severity": floor.value}
        paced = self._paced(source, speed) if speed > 0 else source
        return self._start_monitor("replay", paced, baseline, floor, params, actor,
                                   f"Replaying {capture['name']}", source.close)

    def start_watch(
        self, iface: str | None, bpf: str | None, backend: str, hmi: str, plcs: str, min_severity: str, actor: Actor
    ) -> Row:
        floor = self._floor(min_severity)
        source = self._open_live(iface, bpf, backend)
        baseline = Baseline.of(hmi, plcs)
        self.set_baseline(hmi, plcs, actor)
        params = {"iface": iface, "bpf": bpf, "backend": backend, **self._baseline_params(baseline),
                  "min_severity": floor.value}
        self.store.audit(actor, "capture.live", iface or "default interface", purpose="monitor", bpf=bpf,
                         backend=backend)
        return self._start_monitor("watch", source, baseline, floor, params, actor,
                                   f"Watching {iface or 'the default interface'}", _closer(source))

    @staticmethod
    def _baseline_params(baseline: Baseline) -> dict[str, Any]:
        return {"hmi": sorted(baseline.hmi), "plcs": sorted(baseline.plcs)}

    @staticmethod
    def _open_live(iface: str | None, bpf: str | None, backend: str) -> FrameStream:
        try:
            return live_capture(iface or None, bpf=bpf, backend=backend)
        except RuntimeError as exc:
            raise EngineError(str(exc)) from exc

    @staticmethod
    def _paced(source: Iterator[Frame], speed: float) -> Generator[Frame | None, None, None]:
        """Replay at capture speed (times `speed`), with None heartbeats while it waits."""
        started = time.monotonic()
        first: float | None = None
        shift = 0.0  # gaps longer than MAX_GAP are shortened, and the clock with them
        previous = 0.0
        try:
            for frame in source:
                ts = frame[0]
                if first is None:
                    first = previous = ts
                gap = ts - previous
                if gap > MAX_GAP:
                    shift += gap - MAX_GAP
                previous = ts
                due = started + (ts - first - shift) / speed
                while (wait := due - time.monotonic()) > 0:
                    yield None  # lets MonitorService ask whether to stop
                    time.sleep(min(wait, 0.1))
                yield frame
        finally:
            close = getattr(source, "close", None)
            if close is not None:
                close()

    def _start_monitor(
        self,
        kind: str,
        source: Iterable[Frame | None],
        baseline: Baseline,
        floor: Severity,
        params: dict[str, Any],
        actor: Actor,
        label: str,
        close_source: Callable[[], None],
    ) -> Row:
        detector = Detector(baseline=baseline)

        def work(job: Job) -> dict[str, Any]:
            run_id = job.run_id
            self._detectors[run_id] = detector
            service = MonitorService(detector, min_severity=floor)
            pending: list[Alert] = []
            counters = {"frames": 0, "bytes": 0}
            progress = _Throttle(PROGRESS_SECONDS)
            checkpoint = _Throttle(SUMMARY_SECONDS)
            flush_due = _Throttle(0.25)

            def flush() -> None:
                if not pending:
                    return
                rows = self.store.add_alerts(run_id, pending)
                self._learn_assets(pending)
                pending.clear()
                for row in rows:
                    self.bus.publish("alert", alert_json(row))

            def tick(force: bool = False) -> None:
                if flush_due(force=force) or len(pending) >= FLUSH_ALERTS:
                    flush()
                if progress(force=force):
                    self.bus.publish("run.progress", {"id": run_id, "kind": kind, **self._monitor_summary(
                        detector, counters)})
                    self.siem.publish()
                if checkpoint(force=force):
                    self.store.update_run(run_id, self._monitor_summary(detector, counters))

            def counted() -> Generator[Frame | None, None, None]:
                for item in source:
                    if item is None:
                        tick()  # a quiet capture still publishes, and flushes
                    else:
                        counters["frames"] += 1
                        counters["bytes"] += len(item[2])
                        if not counters["frames"] % 64:  # the clock is read once per 64 frames
                            tick()
                    yield item

            self.store.add_timeline("Run", f"{label} (run {run_id})", actor, run_id)
            try:
                for alert in service.run(counted(), cancelled=job.cancelled):
                    self.siem.submit(alert)
                    pending.append(alert)
                    if len(pending) >= FLUSH_ALERTS:
                        flush()
            finally:
                close_source()
                tick(force=True)
                self._detectors.pop(run_id, None)
            ended = "stopped" if job.cancelled() else "finished"
            self.store.add_timeline(
                "Run", f"{label} {ended}: {detector.alerts} alerts from {detector.packets} OT packets", actor, run_id
            )
            return self._monitor_summary(detector, counters)

        return self._start(kind, actor, params, work, close_source)

    @staticmethod
    def _monitor_summary(detector: Detector, counters: dict[str, int]) -> dict[str, Any]:
        return {
            "frames": counters["frames"],
            "bytes": counters["bytes"],
            "packets": detector.packets,
            "alerts": detector.alerts,
            "hostile_sources": sorted(detector.hostile_sources),
            "observed_operations": sorted(detector.observed_operations),
            "severity_counts": {s.value: n for s, n in detector.severity_counts.items()},
            "technique_counts": dict(detector.technique_counts),
            "hmi": sorted(detector.baseline.hmi),
            "plcs": sorted(detector.baseline.plcs),
        }

    def _learn_assets(self, alerts: Iterable[Alert]) -> None:
        """Every OT endpoint an alert names is an asset the console has now seen."""
        seen: dict[str, set[str]] = {}
        for alert in alerts:
            for address in (alert.src, alert.dst):
                seen.setdefault(address, set()).add(alert.protocol)
        for address, protocols in seen.items():
            self.store.see_asset(address, "monitor", protocols=protocols)

    # -- alarms -------------------------------------------------------------
    def set_alert_state(self, alert_ids: list[int], state: AlertState, actor: Actor) -> list[int]:
        moved = self.store.set_alert_state(alert_ids, state, actor)
        if moved:
            verb = "Acknowledged" if state is AlertState.ACKNOWLEDGED else "Closed"
            # One entry per run, on that run's timeline, so its report says who acknowledged what, and when.
            for run_id, ids in self.store.alert_runs(moved).items():
                what = f"alarm {ids[0]}" if len(ids) == 1 else f"{len(ids)} alarms"
                self.store.add_timeline("Alarm", f"{verb} {what}", actor, run_id)
            self.store.audit(actor, f"alert.{state.value}", ",".join(map(str, moved[:50])), count=len(moved))
            self.bus.publish("alerts.state", {"ids": moved, "state": state.value})
        return moved

    def acknowledge_all(self, severity: str | None, actor: Actor) -> list[int]:
        return self.set_alert_state(self.store.open_alert_ids(severity), AlertState.ACKNOWLEDGED, actor)

    def add_alert_note(self, alert_id: int, text: str, actor: Actor) -> Row:
        note = self.store.add_alert_note(alert_id, actor, text.strip())
        if note is None:
            raise NotFound(f"There is no alert {alert_id}.")
        run_id = next(iter(self.store.alert_runs([alert_id])), None)
        self.store.add_timeline("Note", f"Alarm {alert_id}: {text.strip()}", actor, run_id)
        self.bus.publish("alerts.note", {"id": alert_id})
        note["text"] = safe_text(note["text"])
        return note

    def add_note(self, text: str, run_id: int | None, actor: Actor) -> Row:
        row = self.store.add_timeline("Note", text.strip(), actor, run_id)
        self.bus.publish("timeline", {"id": row["id"]})
        return row

    def banner(self) -> dict[str, Any]:
        """What the annunciator needs: counts by state and priority, and the newest new alarm."""
        newest = self.store.newest_alert(AlertState.NEW.value)
        return {"counts": self.store.alert_counts(), "newest": alert_json(newest) if newest else None}

    # -- recording ----------------------------------------------------------
    def start_recording(
        self, iface: str | None, bpf: str | None, backend: str, max_packets: int, actor: Actor
    ) -> Row:
        source = self._open_live(iface, bpf, backend)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        target = self.config.captures_dir / f"live-{stamp}-{time.time_ns() % 1000:03d}.pcap"
        limit = max(1, min(max_packets, RECORD_LIMIT))
        params = {"iface": iface, "bpf": bpf, "backend": backend, "max_packets": limit, "file": target.name}
        self.store.audit(actor, "capture.live", iface or "default interface", purpose="record", bpf=bpf,
                         backend=backend)

        def work(job: Job) -> dict[str, Any]:
            writer: PcapWriter | None = None
            protocols: Counter[str] = Counter()
            recent: deque[dict[str, Any]] = deque(maxlen=LIVE_ROWS)
            skipped = 0
            progress = _Throttle(PROGRESS_SECONDS)

            def summary() -> dict[str, Any]:
                return {
                    "packets": writer.count if writer else 0,
                    "bytes": writer.size if writer else 0,
                    "protocols": dict(protocols.most_common(12)),
                    "skipped": skipped,
                    "file": target.name,
                }

            def publish(force: bool = False) -> None:
                if progress(force=force):
                    self.bus.publish("record.progress", {"id": job.run_id, **summary(), "recent": list(recent)})
                    recent.clear()

            try:
                for item in source:
                    if job.cancelled():
                        break
                    if item is None:
                        publish()
                        continue
                    ts, linktype, raw = item
                    if writer is None:
                        writer = PcapWriter(target, linktype)
                    elif linktype != writer.linktype:
                        skipped += 1  # one pcap holds one link type
                        continue
                    writer.write(ts, raw)
                    packet = decode(raw, linktype, ts)
                    protocols[protocol_of(packet)] += 1
                    recent.append(packet_row(writer.count, packet))
                    publish()
                    if writer.count >= limit or writer.size >= RECORD_BYTES:
                        break
            finally:
                _closer(source)()
                if writer is not None:
                    writer.close()
                publish(force=True)
            if writer is not None and writer.count:
                row = self.captures.register(target, target.name, "live", actor, run_id=job.run_id)
                return {**summary(), "capture_id": row["id"]}
            target.unlink(missing_ok=True)
            return summary()

        return self._start("record", actor, params, work, _closer(source))

    # -- scanning -----------------------------------------------------------
    @staticmethod
    def _strategy(technique: str, banners: bool) -> ScanStrategy:
        try:
            return get_strategy(technique, grab_banner=banners)
        except KeyError as exc:
            raise EngineError(str(exc.args[0]) if exc.args else str(exc)) from exc
        except RuntimeError as exc:
            raise EngineError(str(exc)) from exc

    @staticmethod
    def _ports(spec: str, top: int | None) -> tuple[int, ...]:
        try:
            return tuple(top_ports(top) if top else parse_port_spec(spec))
        except ValueError as exc:
            raise EngineError(_sentence(str(exc))) from exc

    @staticmethod
    def _require_confirmation(confirmed: bool, plan: dict[str, Any]) -> None:
        if not confirmed:
            raise ConfirmationRequired(
                f"A {plan['what']} sends packets: confirm it in the console before it starts.", plan
            )

    @staticmethod
    def _plan(what: str, targets: str, addresses: int, ports: tuple[int, ...], technique: str,
              max_rate: float | None, retries: int, **extra: Any) -> dict[str, Any]:
        """What a scan or sweep would put on the wire, for the operator to confirm."""
        return {
            "what": what,
            "targets": targets,
            "addresses": addresses,
            "ports": len(ports),
            "technique": technique,
            "ot": technique in OT_TECHNIQUES or bool(OT_PORT_NUMBERS.intersection(ports)),
            "ot_ports": sorted(OT_PORT_NUMBERS.intersection(ports)),
            "ot_names": [f"{port_name(port)} ({port})" for port in sorted(OT_PORT_NUMBERS.intersection(ports))],
            "max_rate": max_rate,
            "most_probes": addresses * len(ports) * (retries + 1),
            **extra,
        }

    def start_scan(
        self,
        target: str,
        ports: str,
        top: int | None,
        technique: str,
        max_rate: float | None,
        timeout: float,
        retries: int,
        banners: bool,
        confirmed: bool,
        actor: Actor,
    ) -> Row:
        target = target.strip()
        try:
            hosts = expand_targets(target)
        except ValueError as exc:
            raise EngineError(_sentence(str(exc))) from exc
        if len(hosts) > 1:
            raise EngineError(f"{target} is a range of {len(hosts)} addresses: use Sweep for ranges.")
        port_list = self._ports(ports, top)
        strategy = self._strategy(technique, banners)
        self._require_confirmation(confirmed, self._plan("scan", target, 1, port_list, technique, max_rate, retries))
        params = {"target": target, "ports": f"top {top}" if top else ports, "port_count": len(port_list),
                  "technique": technique, "max_rate": max_rate, "timeout": timeout, "retries": retries,
                  "banners": banners}
        def work(job: Job) -> dict[str, Any]:
            done = 0
            progress = _Throttle(PROGRESS_SECONDS)

            def tick() -> None:
                nonlocal done
                done += 1
                if progress():
                    self.bus.publish("run.progress", {"id": job.run_id, "kind": "scan", "done": done,
                                                      "total": len(port_list)})

            service = ScanService(strategy=_CountingStrategy(strategy, tick))
            report = _run_cancellable(job, service.run(
                ScanTarget(host=target, ports=port_list), timeout=timeout, max_rate=max_rate, retries=retries))
            if report is None:
                return {"done": done, "total": len(port_list)}
            return self._save_scan(job.run_id, [report], "scan") | {"done": done, "total": len(port_list)}

        return self._start("scan", actor, params, work, audit=("scan.start", target))

    def start_sweep(
        self,
        network: str,
        ports: str,
        technique: str,
        discovery: bool,
        max_rate: float | None,
        timeout: float,
        retries: int,
        confirmed: bool,
        actor: Actor,
    ) -> Row:
        network = network.strip()
        try:
            candidates = expand_targets(network)
        except ValueError as exc:
            raise EngineError(_sentence(str(exc))) from exc
        port_list = self._ports(ports, None)
        strategy = self._strategy(technique, True)
        self._require_confirmation(confirmed, self._plan(
            "sweep", network, len(candidates), port_list, technique, max_rate, retries, discovery=discovery))
        params = {"network": network, "candidates": len(candidates), "ports": ports, "port_count": len(port_list),
                  "technique": technique, "discovery": discovery, "max_rate": max_rate, "timeout": timeout,
                  "retries": retries}

        def work(job: Job) -> dict[str, Any]:
            state = {"checked": 0, "up": 0, "probes": 0}
            progress = _Throttle(PROGRESS_SECONDS)

            def publish() -> None:
                if progress():
                    self.bus.publish("run.progress", {"id": job.run_id, "kind": "sweep", "candidates": len(candidates),
                                                      "port_count": len(port_list), **state})

            def checked(up: bool) -> None:
                state["checked"] += 1
                state["up"] += int(up)
                publish()

            def probed() -> None:
                state["probes"] += 1
                publish()

            service = SweepService(
                scanner=ScanService(strategy=_CountingStrategy(strategy, probed)),
                discovery=_CountingDiscovery(TcpPingDiscovery(), checked),
                ports=port_list,
            )
            report = _run_cancellable(job, service.run(
                network, timeout=timeout, discover=discovery, max_rate=max_rate, retries=retries))
            if report is None:
                return {**state, "candidates": len(candidates)}
            saved = self._save_scan(job.run_id, report.hosts, "sweep", answered=discovery)
            return saved | {"candidates": report.total_candidates, "up": report.up_count,
                            "duration_s": report.duration_s}

        return self._start("sweep", actor, params, work, audit=("sweep.start", network))

    def _save_scan(
        self, run_id: int, reports: list[ScanReport], seen_by: str, *, answered: bool = False
    ) -> dict[str, Any]:
        """Keep the answers worth keeping, and learn the hosts that gave them.

        `answered`: every host in `reports` answered discovery, so it is real
        even with no port open. Without discovery, only an open port proves it.
        """
        kept: list[Row] = []
        states: Counter[str] = Counter()
        open_count = 0
        for report in reports:
            host = report.host
            open_ports: list[int] = []
            services: dict[str, str] = {}
            protocols: set[str] = set()
            for port in host.ports:
                states[port.state.value] += 1
                if port.state not in (PortState.OPEN, PortState.OPEN_FILTERED):
                    continue
                kept.append({"host": host.host, "ip": host.ip, "port": port.port, "state": port.state.value,
                             "service": port.service, "product": port.product, "version": port.version,
                             "banner": port.banner, "latency_ms": port.latency_ms})
                if port.state is PortState.OPEN:
                    open_count += 1
                    open_ports.append(port.port)
                    label = " ".join(part for part in (port.service, port.product, port.version) if part)
                    if label:
                        services[str(port.port)] = label
                    if port.service in ("modbus", "iec104", "s7comm"):
                        protocols.add(port.service)
            if open_ports or answered:
                self.store.see_asset(host.ip or host.host, seen_by, open_ports=open_ports, services=services,
                                     protocols=protocols)
        self.store.add_scan_results(run_id, kept)
        if kept:
            self.bus.publish("assets", {"run": run_id})
        return {"hosts": len(reports), "open": open_count, "kept": len(kept), "states": dict(states)}

    def scan_results(self, run_id: int) -> list[Row]:
        return [scan_json(row) for row in self.store.scan_results(run_id)]

    def assets(self) -> list[Row]:
        rows = self.store.assets()
        for row in rows:
            row["address"] = safe_text(row["address"])
            row["services"] = {port: safe_text(text) for port, text in row["services"].items()}
        return rows

    # -- the lab ------------------------------------------------------------
    LAB_HMI = ot_traffic.HMI
    LAB_PLCS = f"{ot_traffic.PLC},{ot_traffic.RTU}"

    def lab(self) -> dict[str, Any]:
        """The lab's baseline, and its newest capture still on file, if any."""
        latest = next((c for c in self.captures.list() if c["origin"] == "lab" and c["available"]), None)
        return {"capture": latest, "hmi": self.LAB_HMI, "plcs": self.LAB_PLCS}

    def make_lab_capture(self, actor: Actor) -> LabCapture:
        """Write the practice capture with an OT attack in it, and add it to the captures."""
        stamp = time.strftime("%Y%m%d-%H%M%S")
        target = self.config.captures_dir / f"lab-{stamp}-{time.time_ns() % 1000:03d}.pcap"
        written = write_pcap(target, ot_traffic.build_frames())
        try:
            row = self.captures.register(target, f"Lab attack {stamp}.pcap", "lab", actor)
        except CaptureError as exc:  # pragma: no cover - the lab writes what the reader reads
            raise EngineError(str(exc)) from exc
        row["packets"] = written
        self.store.add_timeline("Lab", f"Generated the lab capture ({written} packets)", actor)
        return LabCapture(row, self.LAB_HMI, self.LAB_PLCS)

    # -- reports ------------------------------------------------------------
    def write_report(self, run_id: int, actor: Actor) -> Row:
        run = self.store.run(run_id)
        if run is None:
            raise NotFound(f"There is no run {run_id}.")
        if run["kind"] not in MONITOR_KINDS:
            raise EngineError("Reports are written from a monitor run: a replay or a watch.")
        detector = self._detectors.get(run_id) or self._rebuild(run)
        body = build_report(detector, self._report_timeline(run_id))
        title = body.splitlines()[0].lstrip("# ").strip()
        row = self.store.add_report(run_id, actor, title, body)
        self.store.audit(actor, "report.write", title, run_id=run_id, report_id=row["id"])
        self.store.add_timeline("Report", f"Wrote {title} from run {run_id}", actor, run_id)
        self.bus.publish("report", {"id": row["id"]})
        return row

    @staticmethod
    def _rebuild(run: Row) -> Detector:
        """A detector holding a finished run's figures: what the report reads."""
        summary = run.get("summary") or {}
        severities = {Severity(k): int(v) for k, v in (summary.get("severity_counts") or {}).items()}
        return Detector(
            baseline=Baseline.of(summary.get("hmi") or (), summary.get("plcs") or ()),
            packets=int(summary.get("packets", 0)),
            alerts=int(summary.get("alerts", 0)),
            hostile_sources=set(summary.get("hostile_sources") or ()),
            observed_operations=set(summary.get("observed_operations") or ()),
            severity_counts=severities,
            technique_counts={str(k): int(v) for k, v in (summary.get("technique_counts") or {}).items()},
        )

    def _report_timeline(self, run_id: int) -> list[tuple[str, str, str]]:
        entries: list[tuple[float, str, str, str]] = []
        for alert in self.store.run_alerts(run_id, REPORT_ALERTS):
            entries.append((alert["ts"], clock(alert["ts"]), alert["severity"],
                            f"{alert['protocol']} {alert['src']} -> {alert['dst']}: {alert['summary']}"))
        for entry in self.store.run_timeline(run_id):
            if entry["kind"] in ("Note", "Alarm", "SIEM"):
                entries.append((entry["at"], clock(entry["at"]), entry["kind"], entry["detail"]))
        entries.sort(key=lambda item: item[0])
        timeline = [(when, kind, detail) for _ts, when, kind, detail in entries]
        total = self.store.count_run_alerts(run_id)
        if total > REPORT_ALERTS:
            timeline.append(("--:--:--", "Note", f"{total - REPORT_ALERTS} more alerts are in the console."))
        return timeline


def _closer(source: object) -> Callable[[], None]:
    def close() -> None:
        method = getattr(source, "close", None)
        if method is not None:
            with contextlib.suppress(Exception):
                method()

    return close
