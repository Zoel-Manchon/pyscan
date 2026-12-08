"""One console per data folder, and a way to tell whether one is running there.

`pyscan server` and `pyscan desktop` hold an operating-system lock on
`console.lock` in the data folder for as long as they run. A second console on
the same folder is refused in one sentence, and `pyscan data restore` refuses
to replace a database a console has open. The lock is the operating system's, so
it goes with the process however that process ends: nothing stale is left to
clean up.

The command-line tools that work on a running console's folder (`pyscan
users`, `pyscan cve`, `pyscan data backup`) do not take it.
"""

from __future__ import annotations

import contextlib
import sys
from pathlib import Path
from typing import BinaryIO

LOCK_NAME = "console.lock"


class DataLock:
    def __init__(self, folder: Path) -> None:
        self.path = folder / LOCK_NAME
        self._file: BinaryIO | None = None

    def acquire(self) -> bool:
        """Take the lock if no other process holds it; True when this one now does."""
        if self._file is not None:
            return True
        self.path.parent.mkdir(parents=True, exist_ok=True)
        handle = self.path.open("a+b")
        try:
            _lock(handle)
        except OSError:
            handle.close()
            return False
        self._file = handle
        return True

    def release(self) -> None:
        handle, self._file = self._file, None
        if handle is None:
            return
        with contextlib.suppress(OSError):  # closing releases it anyway
            _unlock(handle)
        handle.close()

    def __enter__(self) -> DataLock:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.release()


def held_elsewhere(folder: Path) -> bool:
    """Whether a console is running on this folder now."""
    if not (folder / LOCK_NAME).exists():
        return False
    probe = DataLock(folder)
    if probe.acquire():
        probe.release()
        return False
    return True


if sys.platform == "win32":
    import msvcrt

    def _lock(handle: BinaryIO) -> None:
        handle.seek(0)
        msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)

    def _unlock(handle: BinaryIO) -> None:
        handle.seek(0)
        msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)

else:
    import fcntl

    def _lock(handle: BinaryIO) -> None:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

    def _unlock(handle: BinaryIO) -> None:
        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


__all__ = ["LOCK_NAME", "DataLock", "held_elsewhere"]
