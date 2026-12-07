"""Shared fixtures.

The only real sockets in the whole suite live here: loopback TCP listeners and
UDP sockets, all ephemeral. They exist so the adapters that genuinely cannot
be faked — the connect scan, the UDP scan and SIEM forwarding — are still
exercised against a real kernel socket rather than a mock of one.
"""

from __future__ import annotations

import contextlib
import socket
import threading
import time

import pytest


@pytest.fixture
def tcp_server():
    """A loopback listener that accepts and immediately closes. Yields (host, port)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(16)
    stop = threading.Event()

    def serve() -> None:
        sock.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = sock.accept()
            except (TimeoutError, OSError):
                continue
            conn.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield sock.getsockname()
    finally:
        stop.set()
        thread.join(timeout=2)
        sock.close()


@pytest.fixture
def udp_silent():
    """A bound UDP socket that receives and never answers. Yields (host, port).

    This is how "silence" is produced deterministically. Pointing a probe at an
    unroutable address instead would be at the mercy of the network it runs on:
    a host that blackholes the packet gives a timeout, while one that answers
    ENETUNREACH gives an error, and those are two different port states. A
    bound-but-mute local socket always gives the first.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    try:
        yield sock.getsockname()
    finally:
        sock.close()


@pytest.fixture
def udp_collector():
    """A loopback syslog collector over UDP: a bound socket the test reads itself."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(3)
    try:
        yield sock
    finally:
        sock.close()


class TcpCollector:
    """A loopback syslog collector over TCP that keeps every line it is sent.

    With `hang_up=True` it closes each connection after one line, the way a
    collector does when it restarts, so a sender's reconnection is exercised.
    """

    def __init__(self, hang_up: bool = False) -> None:
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(8)
        self._listener.settimeout(0.1)
        self.address = self._listener.getsockname()
        self.received: list[str] = []
        self.connections = 0
        self._hang_up = hang_up
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._listener.accept()
            except (TimeoutError, OSError):
                continue
            self.connections += 1
            with conn:
                self._read(conn)

    def _read(self, conn: socket.socket) -> None:
        conn.settimeout(0.1)
        buffer = b""
        while not self._stop.is_set():
            try:
                chunk = conn.recv(65536)
            except TimeoutError:
                continue
            except OSError:
                return
            if not chunk:
                return
            buffer += chunk
            while b"\n" in buffer:
                line, buffer = buffer.split(b"\n", 1)
                self.received.append(line.decode("utf-8"))
                if self._hang_up:
                    return

    def lines(self, count: int, timeout: float = 3.0) -> list[str]:
        """Wait until `count` lines have arrived, then return all of them."""
        deadline = time.monotonic() + timeout
        while len(self.received) < count and time.monotonic() < deadline:
            time.sleep(0.01)
        return list(self.received)

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=2)
        self._listener.close()


@pytest.fixture
def tcp_collector():
    collector = TcpCollector()
    try:
        yield collector
    finally:
        collector.stop()


@pytest.fixture
def hanging_up_collector():
    collector = TcpCollector(hang_up=True)
    try:
        yield collector
    finally:
        collector.stop()


@pytest.fixture
def closed_port():
    """A loopback TCP port with nothing listening on it."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


@pytest.fixture
def udp_server():
    """A loopback UDP responder that echoes back whatever it is sent."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    stop = threading.Event()

    def serve() -> None:
        sock.settimeout(0.2)
        while not stop.is_set():
            try:
                data, addr = sock.recvfrom(4096)
            except (TimeoutError, OSError):
                continue
            with contextlib.suppress(OSError):
                sock.sendto(data or b"pong", addr)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield sock.getsockname()
    finally:
        stop.set()
        thread.join(timeout=2)
        sock.close()
