"""Type stubs for the pyscan_capture extension (built from src/python.rs)."""

from os import PathLike
from types import TracebackType
from typing import TypedDict

__version__: str

class Device(TypedDict):
    name: str
    alias: str | None
    description: str | None
    loopback: bool
    up: bool
    ipv4: list[str]

class Capture:
    @property
    def device(self) -> str: ...
    @property
    def linktype(self) -> int: ...
    @property
    def filter(self) -> str | None: ...
    @property
    def offline(self) -> bool: ...
    @property
    def closed(self) -> bool: ...
    @staticmethod
    def open_live(
        device: str | None = None,
        filters: list[str] = ...,
        *,
        snaplen: int = 65535,
        promisc: bool = True,
        buffer_bytes: int = ...,
        timeout_ms: int = 100,
        queue_frames: int = 65536,
        queue_bytes: int = ...,
    ) -> Capture: ...
    @staticmethod
    def open_offline(
        path: str | PathLike[str],
        filters: list[str] = ...,
        *,
        queue_frames: int = 65536,
        queue_bytes: int = ...,
    ) -> Capture: ...
    def next_batch(self, max_frames: int = 1024, timeout: float = 0.3) -> list[tuple[float, int, bytes]] | None: ...
    def stats(self) -> dict[str, int]: ...
    def close(self) -> None: ...
    def __enter__(self) -> Capture: ...
    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> bool: ...

def library_version() -> str: ...
def devices() -> list[Device]: ...
