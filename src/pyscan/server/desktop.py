"""`pyscan desktop` and `pyscan.exe`: the console in its own window.

The engine and the API start on 127.0.0.1, on a port the system picks, with a
token made for this launch; then a native window opens on the sign-in link.
On Windows the window is Edge WebView2 (through pywebview), which Windows 10
and 11 already have. Closing the window stops every job and the server.

The window adds two things a browser tab cannot do, through pywebview's
bridge: a native Open dialog for captures (so a multi-gigabyte file is read
where it lies, not uploaded) and a native Save dialog for reports.

Nothing here needs Administrator. Live capture through Npcap works for a
standard user unless Npcap was installed in admin-only mode, and the Overview
screen says which.
"""

from __future__ import annotations

import argparse
import contextlib
import importlib
import sys
import threading
import webbrowser
from pathlib import Path
from types import ModuleType
from typing import Any

from pyscan import __version__
from pyscan.server import runner
from pyscan.server.api import Console
from pyscan.server.config import LOOPBACK, Mode, ServerConfig, default_data_dir
from pyscan.server.datalock import DataLock
from pyscan.server.engine import Engine
from pyscan.server.errors import EngineError
from pyscan.server.store import StoreError

TITLE = "pyscan"
WINDOW = (1440, 900)
MIN_WINDOW = (1280, 800)
GROUND = "#2A2F34"  # the window's colour before the page paints: no white flash
CAPTURE_TYPES = ("Captures (*.pcap;*.pcapng;*.cap)", "All files (*.*)")
# What the page may call on the window's bridge, and all it may reach there.
BRIDGE_CALLS = ("pick_capture", "save_report")
WEBVIEW_HINT = "The console window needs pywebview: pip install 'pyscan[desktop]'. Or run: pyscan desktop --browser"


class DesktopError(Exception):
    """The window cannot open, explained in one sentence."""


class Bridge:
    """What the page may ask of the computer it runs on, through pywebview.

    Only the console's own page is ever loaded in the window, and its content
    security policy admits only its own scripts, so these are reachable from
    nothing else.

    pywebview publishes every public attribute to the page, walking into the
    objects it finds. So the two methods below are the only public names: the
    window and the engine stay private, or the page could reach the window's
    own methods, and pywebview would recurse through the native form until
    the window hung.
    """

    def __init__(self, engine: Engine, webview: Any) -> None:
        self._engine = engine
        self._webview = webview
        self._window: Any = None

    def _attach(self, window: Any) -> None:
        self._window = window

    def pick_capture(self) -> str | None:
        """A native Open dialog; the chosen path, or None."""
        if self._window is None:
            return None
        chosen = self._window.create_file_dialog(self._webview.FileDialog.OPEN, file_types=CAPTURE_TYPES)
        return str(chosen[0]) if chosen else None

    def save_report(self, report_id: int) -> str | None:
        """A native Save dialog for one report; the path written, or None."""
        row = self._engine.store.report(int(report_id))
        if row is None or self._window is None:
            return None
        chosen = self._window.create_file_dialog(
            self._webview.FileDialog.SAVE, save_filename=f"pyscan-report-{row['id']}.md"
        )
        if not chosen:
            return None
        target = Path(chosen if isinstance(chosen, str) else chosen[0])
        target.write_text(row["body"], encoding="utf-8")
        return str(target)


def load_webview() -> ModuleType:
    try:
        return importlib.import_module("webview")
    except ImportError as exc:
        raise DesktopError(WEBVIEW_HINT) from exc


def open_window(config: ServerConfig, engine: Engine, webview: ModuleType) -> None:
    """Open the window on the sign-in link and block until it is closed."""
    webview.settings["ALLOW_FILE_URLS"] = False
    webview.settings["OPEN_EXTERNAL_LINKS_IN_BROWSER"] = True
    bridge = Bridge(engine, webview)
    window = webview.create_window(
        TITLE,
        config.launch_url,
        js_api=bridge,
        width=WINDOW[0],
        height=WINDOW[1],
        min_size=MIN_WINDOW,
        background_color=GROUND,
        text_select=True,
    )
    bridge._attach(window)
    webview.start(private_mode=True)


def _quiet_streams(data_dir: Path) -> None:
    """A windowed .exe has no console: send stray output to a log file, not nowhere."""
    if sys.stdout is not None and sys.stderr is not None:
        return
    data_dir.mkdir(parents=True, exist_ok=True)
    log = (data_dir / "pyscan.log").open("a", encoding="utf-8", buffering=1)
    sys.stdout = sys.stdout or log
    sys.stderr = sys.stderr or log


def run_desktop(
    data_dir: Path | None = None,
    *,
    browser: bool = False,
    self_test: bool = False,
    webview: ModuleType | None = None,
    stop: threading.Event | None = None,
    sensors: tuple[str, int] | None = None,
    sensor_address: str | None = None,
) -> int:
    """Start the engine and the API on loopback, then show the console. Returns an exit code.

    With `sensors`, the console also listens there for sensors at other sites;
    the API itself stays on loopback.
    """
    folder = data_dir or default_data_dir()
    _quiet_streams(folder)
    if not (browser or self_test) and webview is None:
        webview = load_webview()  # before anything starts: fail early, in one sentence
    lock = DataLock(folder)
    if not lock.acquire():
        raise DesktopError(f"Another pyscan console is already running on {folder}: switch to it, or close it first.")
    try:
        sock = runner.bind(LOOPBACK, 0)
        config = runner.make_config(sock, folder, mode=Mode.DESKTOP, sensors=sensors, sensor_address=sensor_address)
        try:
            engine = Engine(config)
        except (StoreError, EngineError):
            sock.close()
            raise
    except BaseException:
        lock.release()
        raise
    server = runner.ServerThread(Console(engine), sock)
    try:
        server.start()
        if self_test:
            problems = runner.self_test(config)
            for problem in problems:
                print(f"self-test: {problem}", file=sys.stderr)
            print(f"pyscan {__version__} self-test: {'failed' if problems else 'passed'}")
            return 1 if problems else 0
        if browser:
            print(f"pyscan console: {config.launch_url}")
            if engine.sensors is not None:
                print(f"pyscan sensors connect to: {engine.sensors.address}:{engine.sensors.port}")
            print("Keep this link private: it signs a browser in. Press Ctrl+C to stop.")
            webbrowser.open(config.launch_url)
            waiter = stop or threading.Event()
            with contextlib.suppress(KeyboardInterrupt):
                while not waiter.wait(0.5):
                    pass
            return 0
        if webview is None:  # pragma: no cover - loaded before the server started
            raise DesktopError(WEBVIEW_HINT)
        open_window(config, engine, webview)
        return 0
    finally:
        server.stop()
        engine.close()
        lock.release()


def main(argv: list[str] | None = None) -> int:
    """The entry point of pyscan.exe."""
    parser = argparse.ArgumentParser(prog="pyscan", description="The pyscan console, in its own window.")
    parser.add_argument("--data-dir", type=Path, default=None, help="Where the database and captures live.")
    parser.add_argument("--browser", action="store_true", help="Open the default browser instead of a window.")
    parser.add_argument("--self-test", action="store_true", help="Start, check the API end to end, and exit.")
    args = parser.parse_args(argv)
    try:
        return run_desktop(args.data_dir, browser=args.browser, self_test=args.self_test)
    except (DesktopError, StoreError, runner.ServeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        _message_box(str(exc))
        return 1


def _message_box(text: str) -> None:
    """Say why the window did not open, when there is no console to say it in."""
    if sys.platform == "win32":
        if getattr(sys, "frozen", False):  # pragma: no cover - the packaged .exe only
            import ctypes

            ctypes.windll.user32.MessageBoxW(None, text, TITLE, 0x10)
