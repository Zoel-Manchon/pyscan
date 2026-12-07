"""What this computer can do: the capture library, the back ends, privileges.

The Overview screen is built from this, so it answers the questions a first
launch raises before they turn into a failed capture: is Npcap installed, and
in which mode; which capture back end will be used; is the console running
with privileges it does not need.

Npcap cannot ship inside pyscan.exe (its free licence forbids redistribution),
so its absence is a normal state to explain, not an error. Nothing here ever
asks for Administrator.
"""

from __future__ import annotations

import ctypes
import importlib.util
import os
import socket
import sys
from pathlib import Path
from typing import Any

from pyscan.adapters.capture import fast_capture
from pyscan.adapters.capture.live_capture import BACKENDS, choose_backend

NPCAP_URL = "https://npcap.com/#download"


def _windows() -> bool:
    return sys.platform == "win32"


def npcap() -> dict[str, Any]:
    """Npcap on Windows: present or not, its version, and admin-only mode."""
    if not _windows():
        return {"applies": False, "installed": False, "version": None, "admin_only": None, "url": NPCAP_URL}
    root = Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "System32" / "Npcap"
    installed = (root / "wpcap.dll").is_file()
    return {
        "applies": True,
        "installed": installed,
        "version": _library_version() if installed else None,
        "admin_only": _npcap_admin_only() if installed else None,
        "url": NPCAP_URL,
    }


def _library_version() -> str | None:
    module = fast_capture.load()
    if module is None:
        return None
    try:
        return str(module.library_version())
    except OSError:  # pragma: no cover - load() already proved it answers
        return None


def _npcap_admin_only() -> bool | None:
    """Whether Npcap was installed with 'Restrict driver access to Administrators only'."""
    if sys.platform != "win32":  # pragma: no cover - Npcap is Windows only
        return None
    else:
        import winreg

        key_path = r"SYSTEM\CurrentControlSet\Services\npcap\Parameters"
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as key:
                value, _kind = winreg.QueryValueEx(key, "AdminOnly")
        except OSError:
            return None
        return bool(value)


def elevated() -> bool:
    """Running as Administrator (Windows) or root (elsewhere)."""
    if sys.platform == "win32":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except OSError:  # pragma: no cover - shell32 always answers
            return False
    else:
        return os.geteuid() == 0


def backends() -> list[dict[str, Any]]:
    """Every live-capture back end, whether it can be used here, and why not."""
    out: list[dict[str, Any]] = []
    for name in BACKENDS:
        if name == "auto":
            continue
        try:
            choose_backend(name)
            available, reason = True, None
        except RuntimeError as exc:
            available, reason = False, str(exc)
        if available and name == "rust" and fast_capture.load() is None:
            available, reason = False, fast_capture.NOT_INSTALLED_HINT
        if available and name == "scapy" and importlib.util.find_spec("scapy") is None:
            available, reason = False, "scapy is not installed: pip install 'pyscan[live]'."
        out.append({"name": name, "available": available, "reason": reason})
    return out


def capture() -> dict[str, Any]:
    """The back end `auto` picks, or why live capture cannot work yet."""
    try:
        chosen: str | None = choose_backend("auto")
        problem = None
    except RuntimeError as exc:
        chosen, problem = None, str(exc)
    if chosen == "scapy" and importlib.util.find_spec("scapy") is None:
        chosen, problem = None, "No live capture back end is installed: pip install 'pyscan[live]'."
    if _windows() and not npcap()["installed"]:
        chosen, problem = None, "Live capture on Windows needs Npcap. Install it from npcap.com; pyscan cannot ship it."
    return {"backend": chosen, "problem": problem, "backends": backends()}


def interfaces() -> list[dict[str, Any]]:
    """Capture devices, from the fastest source that can list them."""
    module = fast_capture.load()
    if module is not None:
        try:
            return [
                {
                    "name": device["name"],
                    "label": device.get("alias") or device.get("description") or device["name"],
                    "loopback": bool(device.get("loopback")),
                    "up": bool(device.get("up", True)),
                    "addresses": list(device.get("ipv4") or []),
                }
                for device in module.devices()
            ]
        except (OSError, RuntimeError):  # pragma: no cover - the library answered load()
            pass
    if hasattr(socket, "if_nameindex") and not _windows():
        try:
            return [
                {"name": name, "label": name, "loopback": name == "lo", "up": True, "addresses": []}
                for _index, name in socket.if_nameindex()
            ]
        except OSError:  # pragma: no cover - the kernel always answers this
            return []
    return []
