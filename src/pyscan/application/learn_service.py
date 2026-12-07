"""Application layer: learning a baseline from normal operation.

Frames in, a communication matrix and an inventory out. Like the monitor, the
service owns no I/O: a capture on file and a live window are the same stream
of frames, so `pyscan baseline learn` and the console's learning job are one
code path. The matrix is `domain.learned_baseline`, the inventory
`domain.inventory`; both are pure, and this layer only feeds them the same
decoded packets.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Any

from pyscan.domain.inventory import Inventory, known_to_json
from pyscan.domain.learned_baseline import Learner, Matrix
from pyscan.domain.packet import decode, link_addresses

Frame = tuple[float, int, bytes]


class LearnService:
    def __init__(self, inventory: Inventory | None = None) -> None:
        self.learner = Learner()
        # Learning takes stock too: the devices of a normal shift are not
        # "new" when the next run sees them.
        self.inventory = inventory if inventory is not None else Inventory()
        self.frames = 0

    def observe(self, frame: Frame) -> None:
        ts, linktype, raw = frame
        self.frames += 1
        packet = decode(raw, linktype, ts)
        self.learner.observe(packet)
        self.inventory.observe(packet, link_addresses(raw, linktype))

    def run(self, source: Iterable[Frame | None], cancelled: Callable[[], bool] | None = None) -> Matrix:
        """Learn from every frame until the source ends or `cancelled()`; None is a heartbeat."""
        for frame in source:
            if cancelled is not None and cancelled():
                break
            if frame is not None:
                self.observe(frame)
        return self.learner.matrix()

    def baseline_file(self) -> dict[str, Any]:
        """The matrix, with the assets it was learned beside, as one JSON document."""
        return {**self.learner.matrix().to_json(), "assets": known_to_json(self.inventory.assets.values())}
