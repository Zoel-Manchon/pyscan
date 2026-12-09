"""Serving the console: bind first, then build the config from the real port.

The socket is bound before uvicorn starts and handed to it, so a random port
(the desktop default) is known before the first request arrives: the Host
check needs it, and nothing can take the port in between.

uvicorn's access log is off. It would write `/auth?token=...` to the terminal,
and the token is the one secret here.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import socket
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import uvicorn

from pyscan.server.api import Console
from pyscan.server.config import LOOPBACK, Mode, OidcConfig, ServerConfig
from pyscan.server.engine import Engine

READY_SECONDS = 15.0


class ServeError(Exception):
    """The console cannot be served, explained in one sentence."""


def bind(host: str = LOOPBACK, port: int = 0) -> socket.socket:
    """A listening-ready socket on host:port (0 picks a free port)."""
    family = socket.AF_INET6 if ":" in host.strip("[]") else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        if port:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((host.strip("[]"), port))
    except OSError as exc:
        sock.close()
        where = f"{host}:{port}" if port else host
        raise ServeError(f"Cannot listen on {where}: {exc.strerror or exc}.") from exc
    return sock


def make_config(
    sock: socket.socket,
    data_dir: Path,
    *,
    mode: Mode,
    bind_host: str = LOOPBACK,
    extra_hosts: tuple[str, ...] = (),
    tls: bool = False,
    sensors: tuple[str, int] | None = None,
    sensor_address: str | None = None,
    oidc: OidcConfig | None = None,
) -> ServerConfig:
    port = int(sock.getsockname()[1])
    return ServerConfig(data_dir=data_dir, port=port, mode=mode, bind=bind_host, extra_hosts=extra_hosts, tls=tls,
                        sensor_bind=sensors[0] if sensors else None, sensor_port=sensors[1] if sensors else None,
                        sensor_address=sensor_address, oidc=oidc)


def uvicorn_server(console: Console, *, certfile: Path | None = None, keyfile: Path | None = None) -> uvicorn.Server:
    config = uvicorn.Config(
        console,
        access_log=False,
        log_level="warning",
        log_config=None,  # no handlers of uvicorn's own: a windowed .exe has no stderr
        lifespan="on",
        ws="auto",
        ssl_certfile=str(certfile) if certfile else None,
        ssl_keyfile=str(keyfile) if keyfile else None,
        server_header=False,
    )
    return uvicorn.Server(config)


def quiet_resets(loop: asyncio.AbstractEventLoop, context: dict[str, Any]) -> None:
    """A loop exception handler that lets a peer's reset pass in silence.

    On Windows, when the window closes and WebView2 drops its connections,
    asyncio's proactor loop reports each reset as an error with a traceback.
    It is not one, and in a windowed exe that traceback lands in pyscan.log,
    where it reads like a crash. Anything else goes to the default handler.
    """
    if isinstance(context.get("exception"), ConnectionResetError):
        return
    loop.default_exception_handler(context)


class ServerThread:
    """The console served from a background thread: the desktop window's engine room."""

    def __init__(self, console: Console, sock: socket.socket) -> None:
        self._server = uvicorn_server(console)
        self._sock = sock
        self._thread = threading.Thread(target=self._serve, name="pyscan console", daemon=True)
        self._error: BaseException | None = None

    async def _serve_quietly(self) -> None:
        asyncio.get_running_loop().set_exception_handler(quiet_resets)
        await self._server.serve(sockets=[self._sock])

    def _serve(self) -> None:
        try:
            asyncio.run(self._serve_quietly())
        except (Exception, SystemExit) as exc:  # uvicorn exits when it cannot start; start() reports it
            self._error = exc

    def start(self, timeout: float = READY_SECONDS) -> None:
        self._thread.start()
        deadline = time.monotonic() + timeout
        while not self._server.started:
            if self._error is not None or not self._thread.is_alive():
                raise ServeError(f"The console stopped while starting: {self._error or 'no reason given'}.")
            if time.monotonic() > deadline:
                raise ServeError(f"The console did not start within {timeout:.0f} seconds.")
            time.sleep(0.02)

    def stop(self, timeout: float = 5.0) -> None:
        self._server.should_exit = True
        self._thread.join(timeout)
        with contextlib.suppress(OSError):
            self._sock.close()


def request(config: ServerConfig, path: str, *, host: str | None = None, bearer: str | None = None) -> tuple[int, Any]:
    """One GET against a running console, for the self-test. Returns (status, JSON or text)."""
    req = urllib.request.Request(config.base_url + path)
    req.add_header("Host", host or f"127.0.0.1:{config.port}")
    req.add_header("Authorization", f"Bearer {bearer if bearer is not None else config.token}")
    try:
        # bandit B310: our own loopback URL
        with urllib.request.urlopen(req, timeout=5) as response:  # nosec B310
            body = response.read().decode("utf-8")
            status = int(response.status)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    try:
        return status, json.loads(body)
    except ValueError:
        return status, body


def self_test(config: ServerConfig) -> list[str]:
    """Check a running console end to end; return the problems found (none means it works)."""
    problems = []
    status, body = request(config, "/api/v1/status")
    if status != 200 or not isinstance(body, dict) or "version" not in body:
        problems.append(f"status answered {status}")
    if request(config, "/api/v1/status", bearer=config.token[::-1])[0] != 401:
        problems.append("a wrong token was not refused")
    if request(config, "/api/v1/status", host="attacker.example")[0] != 421:
        problems.append("a foreign Host header was not refused")
    if request(config, "/static/app.js")[0] != 200:
        problems.append("the console's script is missing")
    return problems


def serve_forever(engine: Engine, sock: socket.socket, *, certfile: Path | None, keyfile: Path | None) -> None:
    """Serve in the foreground until Ctrl+C (the `pyscan server` command)."""
    server = uvicorn_server(Console(engine), certfile=certfile, keyfile=keyfile)
    try:
        server.run(sockets=[sock])
    finally:
        with contextlib.suppress(OSError):
            sock.close()
