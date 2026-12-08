"""Application layer: the OT monitoring use case.

Frames in, alerts out. The service owns no I/O of its own — it is handed any
iterator of raw frames, which is the same shape `pcap_reader.read_pcap` and
`live_capture.live_capture` both produce. So replaying a capture and watching
an interface are literally the same code path, and the one that runs during an
exercise is the one that was exercised against a file.

The decode step is `domain.packet`, the rules are `domain.ot_detect`; both are
pure. Beside the rules run, when given, the passive inventory
(`domain.inventory`) and a learned baseline's watcher
(`domain.learned_baseline`), on the very same packets. This layer only
sequences them and keeps the running counters.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator

from pyscan.domain.inventory import Inventory, as_alert
from pyscan.domain.learned_baseline import Watcher
from pyscan.domain.ot_detect import Alert, Baseline, Detector, Severity, at_least
from pyscan.domain.packet import decode, link_addresses

Frame = tuple[float, int, bytes]


class MonitorService:
    def __init__(
        self,
        detector: Detector,
        min_severity: Severity = Severity.MEDIUM,
        *,
        inventory: Inventory | None = None,
        watcher: Watcher | None = None,
    ) -> None:
        self._detector = detector
        self._min_severity = min_severity
        self._inventory = inventory
        self._watcher = watcher

    @property
    def inventory(self) -> Inventory | None:
        return self._inventory

    @property
    def watcher(self) -> Watcher | None:
        return self._watcher

    @property
    def detector(self) -> Detector:
        return self._detector

    def use_baseline(self, baseline: Baseline, watcher: Watcher | None) -> None:
        """Watch against another baseline from the next frame on; the counters carry over.

        Call it between frames, from the thread iterating `run` (a sensor does,
        from its frame source), never from another thread.
        """
        self._detector.baseline = baseline
        self._watcher = watcher

    def run(
        self,
        source: Iterable[Frame | None],
        cancelled: Callable[[], bool] | None = None,
    ) -> Iterator[Alert]:
        """Yield alerts as frames arrive, until the source ends or `cancelled()`.

        A None in the stream is the live capture's heartbeat — it means "no
        packet this tick, but I am still here". `cancelled` is asked on every
        frame AND every heartbeat, so a consumer that wants to stop is heard
        within one capture poll even on a network where nothing raises an
        alert. Checking only between alerts would leave a quiet capture running
        for ever, still holding its socket, after the operator pressed Stop.
        """
        for frame in source:
            if cancelled is not None and cancelled():
                return
            if frame is None:
                continue
            ts, linktype, raw = frame
            packet = decode(raw, linktype, ts)
            alerts = self._detector.feed(packet)
            extra: list[Alert] = []
            if self._watcher is not None:
                extra += self._watcher.feed(packet)
            if self._inventory is not None:
                learned = self._watcher is not None
                changes = self._inventory.observe(packet, link_addresses(raw, linktype))
                extra += [as_alert(change, learned=learned) for change in changes]
            for alert in extra:
                # An inventory note at INFO (a new asset before any baseline is
                # learned) is a fact about the network, not an alarm raised.
                if alert.category != "asset" or alert.severity is not Severity.INFO:
                    self._detector.record(alert)
            for alert in (*alerts, *extra):
                if at_least(alert.severity, self._min_severity):
                    yield alert
