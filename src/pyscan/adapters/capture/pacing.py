"""Replaying a capture at the speed it was recorded, for a console run or a sensor.

The frames are yielded when their time comes, and while the replay waits it
yields None, the same heartbeat a live capture gives, so whoever reads it can
ask whether to stop. A gap longer than `max_gap` (a capture that sat idle for
an hour) is shortened to `max_gap`, and the clock with it.
"""

from __future__ import annotations

import time
from collections.abc import Generator, Iterator

Frame = tuple[float, int, bytes]


def paced(source: Iterator[Frame], speed: float, *, max_gap: float = 5.0) -> Generator[Frame | None, None, None]:
    started = time.monotonic()
    first: float | None = None
    shift = 0.0
    previous = 0.0
    try:
        for frame in source:
            ts = frame[0]
            if first is None:
                first = previous = ts
            gap = ts - previous
            if gap > max_gap:
                shift += gap - max_gap
            previous = ts
            due = started + (ts - first - shift) / speed
            while (wait := due - time.monotonic()) > 0:
                yield None
                time.sleep(min(wait, 0.1))
            yield frame
    finally:
        close = getattr(source, "close", None)
        if close is not None:
            close()
