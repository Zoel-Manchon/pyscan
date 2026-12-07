"""Long work on background threads, each job cancellable and accounted for.

A job is one run: a replay, a live watch, a recording, a scan, a sweep. It
runs on its own thread so the API stays responsive, and it is stopped the way
the engine already expects to be stopped:

- capture-driven work passes `job.cancelled` to `MonitorService.run`, which
  asks it on every frame and every live-capture heartbeat (a None), so Stop is
  heard within one capture poll even on a quiet network;
- asyncio work (scans, sweeps) runs on the job's own event loop, and Stop
  cancels its task from outside.

Whatever happens, the run ends in the store as done, cancelled or failed, with
the failure in one sentence, and the change is published.
"""

from __future__ import annotations

import contextlib
import threading
from collections.abc import Callable
from typing import Any

from pyscan.server.events import EventBus
from pyscan.server.store import RunStatus, Store

MAX_RUNNING = 8  # concurrent jobs; one more is refused with a sentence


class JobError(Exception):
    """A job that cannot start, explained in one sentence."""


class Job:
    def __init__(self, run_id: int, kind: str) -> None:
        self.run_id = run_id
        self.kind = kind
        self._cancel = threading.Event()
        self._hooks: list[Callable[[], None]] = []
        self._lock = threading.Lock()
        self.thread: threading.Thread | None = None

    def cancelled(self) -> bool:
        return self._cancel.is_set()

    def on_cancel(self, hook: Callable[[], None]) -> None:
        """Run `hook` when the job is cancelled (at once if it already is)."""
        with self._lock:
            if not self._cancel.is_set():
                self._hooks.append(hook)
                return
        hook()

    def cancel(self) -> None:
        with self._lock:
            if self._cancel.is_set():
                return
            self._cancel.set()
            hooks, self._hooks = self._hooks, []
        for hook in hooks:
            with contextlib.suppress(Exception):
                hook()

    def wait(self, timeout: float | None = None) -> bool:
        """Wait for the thread to end; True if it has."""
        if self.thread is None:
            return True
        self.thread.join(timeout)
        return not self.thread.is_alive()


Work = Callable[[Job], dict[str, Any] | None]


class JobManager:
    def __init__(self, store: Store, bus: EventBus, limit: int = MAX_RUNNING) -> None:
        self._store = store
        self._bus = bus
        self._limit = limit
        self._jobs: dict[int, Job] = {}
        self._lock = threading.Lock()

    def start(self, run_id: int, kind: str, work: Work) -> Job:
        """Run `work(job)` on a new thread. What it returns becomes the run's summary."""
        job = Job(run_id, kind)
        with self._lock:
            if len(self._jobs) >= self._limit:
                raise JobError(f"{self._limit} jobs are already running: stop one first.")
            self._jobs[run_id] = job
        job.thread = threading.Thread(target=self._run, args=(job, work), name=f"pyscan {kind} {run_id}", daemon=True)
        job.thread.start()
        return job

    def _run(self, job: Job, work: Work) -> None:
        status, error = RunStatus.DONE, None
        try:
            summary = work(job)
            if summary is not None:
                self._store.update_run(job.run_id, summary)
            if job.cancelled():
                status = RunStatus.CANCELLED
        except Exception as exc:  # a job's failure is reported, never raised into the server
            status, error = RunStatus.FAILED, _sentence(exc)
        finally:
            with self._lock:
                self._jobs.pop(job.run_id, None)
        self._store.finish_run(job.run_id, status, error)
        self._bus.publish("run", {"id": job.run_id, "kind": job.kind, "status": status.value, "error": error})

    def cancel(self, run_id: int) -> bool:
        with self._lock:
            job = self._jobs.get(run_id)
        if job is None:
            return False
        job.cancel()
        return True

    def get(self, run_id: int) -> Job | None:
        with self._lock:
            return self._jobs.get(run_id)

    def running(self) -> list[Job]:
        with self._lock:
            return list(self._jobs.values())

    def shutdown(self, timeout: float = 5.0) -> None:
        """Cancel every job and give them `timeout` seconds, in total, to end."""
        jobs = self.running()
        for job in jobs:
            job.cancel()
        for job in jobs:
            job.wait(timeout / max(1, len(jobs)))


def _sentence(exc: BaseException) -> str:
    text = str(exc).strip() or type(exc).__name__
    return text if text.endswith((".", "!", "?")) else text + "."
