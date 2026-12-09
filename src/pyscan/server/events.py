"""Live updates: one publisher side for any thread, one bounded queue per client.

Job threads publish (an alert was raised, a capture counted more packets, the
SIEM link changed); each WebSocket client reads its own queue on the event
loop. Publishing never blocks and never grows memory: a client that stops
reading loses its oldest events and is told it lagged, and then fetches the
current state again over HTTP. A slow browser tab cannot slow detection.
"""

from __future__ import annotations

import asyncio
import contextlib
import itertools
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

QUEUE_LIMIT = 1000  # events held for one client that is not reading


@dataclass(frozen=True, slots=True)
class Event:
    seq: int
    kind: str
    data: dict[str, Any]
    at: float = field(default_factory=time.time)

    def as_json(self) -> dict[str, Any]:
        return {"seq": self.seq, "kind": self.kind, "at": self.at, "data": self.data}


class Subscription:
    """One client's view of the stream."""

    def __init__(self, loop: asyncio.AbstractEventLoop, limit: int) -> None:
        self._loop = loop
        self._events: deque[Event] = deque(maxlen=limit)
        self._ready = asyncio.Event()
        self._lock = threading.Lock()
        self.lagged = False

    def push(self, event: Event) -> None:
        with self._lock:
            if len(self._events) == self._events.maxlen:
                self.lagged = True  # the oldest is about to fall off
            self._events.append(event)
        # The loop may already be closed when a job outlives its client.
        with contextlib.suppress(RuntimeError):
            self._loop.call_soon_threadsafe(self._ready.set)

    async def next(self, timeout: float | None = None) -> tuple[list[Event], bool]:
        """Wait for events; return them with whether any were lost before them."""
        if timeout is None:
            await self._ready.wait()
        else:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._ready.wait(), timeout)
        with self._lock:
            events = list(self._events)
            self._events.clear()
            lagged, self.lagged = self.lagged, False
            self._ready.clear()
        return events, lagged


class EventBus:
    def __init__(self, limit: int = QUEUE_LIMIT) -> None:
        self._limit = limit
        self._subscribers: set[Subscription] = set()
        self._lock = threading.Lock()
        self._seq = itertools.count(1)
        self._listeners: list[Callable[[str, dict[str, Any]], None]] = []

    def listen(self, listener: Callable[[str, dict[str, Any]], None]) -> None:
        """Call `listener(kind, data)` on every event, on the publishing thread. It must not block."""
        with self._lock:
            self._listeners.append(listener)

    def subscribe(self) -> Subscription:
        """Call on the event loop the subscription will be read from."""
        subscription = Subscription(asyncio.get_running_loop(), self._limit)
        with self._lock:
            self._subscribers.add(subscription)
        return subscription

    def unsubscribe(self, subscription: Subscription) -> None:
        with self._lock:
            self._subscribers.discard(subscription)

    @property
    def subscribers(self) -> int:
        with self._lock:
            return len(self._subscribers)

    def publish(self, kind: str, data: dict[str, Any]) -> None:
        """Send to every client. Safe from any thread; never blocks."""
        with self._lock:
            event = Event(next(self._seq), kind, data)
            targets = list(self._subscribers)
            listeners = list(self._listeners)
        for subscription in targets:
            subscription.push(event)
        for listener in listeners:
            with contextlib.suppress(Exception):  # a listener's fault must not reach the publisher
                listener(kind, data)
