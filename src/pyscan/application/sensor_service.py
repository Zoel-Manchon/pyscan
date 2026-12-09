"""Application layer: a sensor, which watches its own wire and reports to a console.

It is the console's monitor run without the console. The same
`MonitorService` (rules, passive inventory, learned-baseline watcher) runs on
the sensor's frames, and what it finds goes into a sink, the spool, as items
the console will store: alerts as they are raised, and every few seconds the
assets touched, the changes noticed and the run's counters.

Two things arrive from the console while frames flow, on another thread:

- a baseline, when the site's learned baseline changes: it applies from the
  next frame, and the counters carry over;
- an order to learn for some seconds: a `LearnService` sees the same frames
  beside the monitor, and when the window closes the matrix goes into the
  sink as one "learned" item, for the console to store as a new version.

Both are handed over through a lock and taken up by the frame thread between
two frames, which is the only place `MonitorService` may be changed.

An administrator may also restart the capture, change its filter, or pause
and resume it (`command`). This records what is wanted; the command line's
frame loop (`cli/sensor.py`) reads it between frames and reopens the source.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import Any, Protocol

from pyscan.application.learn_service import LearnService
from pyscan.application.monitor_service import MonitorService
from pyscan.domain import sensor_link
from pyscan.domain.inventory import Inventory, Known
from pyscan.domain.learned_baseline import Watcher
from pyscan.domain.ot_detect import Baseline, Detector, Severity
from pyscan.domain.sensor_link import Command, LearnOrder, SiteBaseline, Status

Frame = tuple[float, int, bytes]
FLUSH_SECONDS = 5.0  # how often assets, changes and counters are handed to the sink


class Sink(Protocol):
    def put_many(self, items: Iterable[tuple[str, dict[str, Any]]]) -> list[int]: ...


@dataclass
class _Learning:
    order: LearnOrder
    service: LearnService
    ends: float


def rules_baseline(site: SiteBaseline | None, hmi: str = "", plcs: str = "") -> tuple[Baseline, Watcher | None]:
    """The rules' baseline and the watcher for a site's learned baseline, as the console builds them.

    Stations given by hand win; otherwise the ones the learned baseline
    suggests stand in for the HMI.
    """
    if site is None:
        return Baseline.of(hmi, plcs), None
    watcher = Watcher(site.matrix, version=site.version)
    if hmi.strip():
        return Baseline.of(hmi, plcs), watcher
    suggestion = site.matrix.suggest()
    return Baseline.of(suggestion.authorised, plcs or suggestion.plcs), watcher


class SensorService:
    def __init__(
        self,
        sink: Sink,
        *,
        min_severity: Severity = Severity.MEDIUM,
        baseline: SiteBaseline | None = None,
        known: Mapping[str, Known] | None = None,
        hmi: str = "",
        plcs: str = "",
        clock: Callable[[], float] = time.monotonic,
        flush_seconds: float = FLUSH_SECONDS,
        bpf: str | None = None,
        reopens: bool = False,
    ) -> None:
        self._sink = sink
        self._clock = clock
        self._flush_seconds = flush_seconds
        self._hmi, self._plcs = hmi, plcs
        rules, watcher = rules_baseline(baseline, hmi, plcs)
        self.inventory = Inventory(known=dict(known or {}))
        self.monitor = MonitorService(Detector(baseline=rules), min_severity, inventory=self.inventory,
                                      watcher=watcher)
        self.frames = 0
        self.bytes = 0
        self.capturing = False
        self.error: str | None = None
        self._lock = threading.Lock()
        self._next_baseline: tuple[SiteBaseline | None] | None = None
        self._next_order: LearnOrder | None = None
        self._next_known: dict[str, Known] | None = None
        self._learning: _Learning | None = None
        self._flush_due = clock() + flush_seconds
        self.paused = False
        self.bpf = bpf or None
        self.reopens = reopens  # a live capture can be reopened; a replay cannot
        self.restart = threading.Event()  # the frame loop reopens the capture when set
        self.capture_dropped: int | None = None  # set by a backend that counts its own losses

    # -- from the uplink's thread -------------------------------------------
    def use_baseline(self, baseline: SiteBaseline | None) -> None:
        with self._lock:
            self._next_baseline = (baseline,)

    def use_known(self, known: Mapping[str, Known]) -> None:
        """What the console's inventory holds for this site: assets not yet seen are measured against it."""
        with self._lock:
            self._next_known = dict(known)

    def learn(self, order: LearnOrder) -> None:
        with self._lock:
            self._next_order = order

    def command(self, order: Command) -> str | None:
        """Restart, filter, pause or resume: None when taken, else why not."""
        if order.action == "pause":
            self.paused = True
        elif order.action == "resume":
            self.paused = False
        elif not self.reopens:
            return "This sensor replays a capture file: there is no live capture to restart or filter."
        else:
            if order.action == "filter":
                self.bpf = order.bpf or None
            self.restart.set()
        return None

    def status(self, spooled: int, dropped: int) -> Status:
        learning = self._learning
        left = max(0, int(learning.ends - self._clock())) if learning is not None else None
        return Status(capturing=self.capturing and not self.paused, frames=self.frames, spooled=spooled,
                      dropped=dropped, learning=left, error=self.error, capture_dropped=self.capture_dropped,
                      paused=self.paused, bpf=self.bpf)

    # -- the frame thread -----------------------------------------------------
    def run(self, source: Iterable[Frame | None], cancelled: Callable[[], bool] | None = None) -> None:
        """Watch until the source ends or `cancelled()`, then hand over what is left.

        Learning still under way when a capture file runs out ends there, with
        what it saw; learning interrupted by a stop is dropped, because a
        baseline nobody let finish is not one to install.
        """
        self.capturing = True
        try:
            alerts = self.monitor.run(self._frames(source), cancelled=cancelled)
            batch: list[tuple[str, dict[str, Any]]] = []
            for alert in alerts:
                batch.append(("alert", sensor_link.alert_body(alert)))
                if len(batch) >= 100:
                    self._sink.put_many(batch)
                    batch = []
            if batch:
                self._sink.put_many(batch)
            if self._learning is not None and not (cancelled is not None and cancelled()):
                self._finish_learning(cut_short=True)
        finally:
            self._learning = None
            self.capturing = False
            self.flush()

    def _frames(self, source: Iterable[Frame | None]) -> Iterator[Frame | None]:
        for frame in source:
            self._take_orders()
            if frame is not None:
                self.frames += 1
                self.bytes += len(frame[2])
                if self._learning is not None:
                    self._learning.service.observe(frame)
            now = self._clock()
            if self._learning is not None and now >= self._learning.ends:
                self._finish_learning()
            if now >= self._flush_due:
                self.flush()
            yield frame

    def _take_orders(self) -> None:
        with self._lock:
            baseline, self._next_baseline = self._next_baseline, None
            order, self._next_order = self._next_order, None
            known, self._next_known = self._next_known, None
        if known is not None:
            self.inventory.known = {**self.inventory.known, **known}
        if baseline is not None:
            rules, watcher = rules_baseline(baseline[0], self._hmi, self._plcs)
            self.monitor.use_baseline(rules, watcher)
        if order is not None:
            self._learning = _Learning(order, LearnService(Inventory()), self._clock() + order.seconds)

    def _finish_learning(self, *, cut_short: bool = False) -> None:
        learning, self._learning = self._learning, None
        if learning is None:
            return
        order, service = learning.order, learning.service
        matrix = service.learner.matrix()
        if cut_short:
            seen = max(0, round(order.seconds - (learning.ends - self._clock())))
            origin = f"{seen} of {order.seconds} s, cut short when its capture ended"
        else:
            origin = f"{order.seconds} s"
        self._sink.put_many([("learned", sensor_link.learned_body(order.request, matrix, origin, order.note,
                                                                   service.frames))])

    def flush(self) -> None:
        """Hand the sink the assets and changes since the last flush, and the counters."""
        self._flush_due = self._clock() + self._flush_seconds
        changes, touched = self.inventory.take()
        items: list[tuple[str, dict[str, Any]]] = [("change", sensor_link.change_body(c)) for c in changes]
        items += [("asset", sensor_link.asset_body(asset.sighting())) for asset in touched]
        items.append(("stats", self.summary()))
        self._sink.put_many(items)

    def summary(self) -> dict[str, Any]:
        """The counters, in the shape of a console monitor run's summary."""
        detector = self.monitor.detector
        watcher = self.monitor.watcher
        return {
            "frames": self.frames,
            "bytes": self.bytes,
            "packets": detector.packets,
            "alerts": detector.alerts,
            "hostile_sources": sorted(detector.hostile_sources)[:sensor_link.MAX_LIST],
            "observed_operations": sorted(detector.observed_operations)[:sensor_link.MAX_LIST],
            "severity_counts": {s.value: n for s, n in detector.severity_counts.items()},
            "technique_counts": dict(detector.technique_counts),
            "hmi": sorted(detector.baseline.hmi)[:sensor_link.MAX_LIST],
            "plcs": sorted(detector.baseline.plcs)[:sensor_link.MAX_LIST],
            "assets": len(self.inventory.assets),
            "learned_version": watcher.version if watcher else None,
            "deviations": watcher.deviations if watcher else 0,
        }
