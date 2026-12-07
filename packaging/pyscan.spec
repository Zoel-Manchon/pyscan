# PyInstaller spec for pyscan.exe: the console in its own window.
#
#   pip install -e ".[desktop]" pyinstaller
#   pyinstaller packaging/pyscan.spec --noconfirm
#
# builds dist/pyscan/pyscan.exe with its libraries beside it (one folder: it
# starts fast, and an antivirus scans its files once). Two switches, as
# environment variables:
#
#   PYSCAN_ONEFILE=1  one self-contained pyscan.exe instead. It unpacks itself
#                     to %TEMP% on every launch, so it starts slower, and
#                     antivirus products look at it harder.
#   PYSCAN_SCAPY=1    include scapy, for the SYN scan and the scapy capture
#                     back end. Left out by default: the Rust core captures,
#                     and every other technique needs no scapy.
#
# The Rust capture core (pyscan_capture) is included when it is installed.
# Npcap is never included: its licence forbids redistribution; the console's
# Overview tells the user where to get it.
#
# The result is unsigned. Sign it before anyone else runs it (see README).

import importlib.util
import os
from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files, collect_submodules

ROOT = Path(SPECPATH).parent  # noqa: F821 - SPECPATH is defined by PyInstaller
ONEFILE = os.environ.get("PYSCAN_ONEFILE") == "1"
WITH_SCAPY = os.environ.get("PYSCAN_SCAPY") == "1"


def installed(name):
    return importlib.util.find_spec(name) is not None


# The page: HTML, CSS and the ES modules, served from package data.
datas = collect_data_files("pyscan", includes=["server/static/**/*"])

hiddenimports = [
    # Imported by name at run time, so the analysis cannot see them.
    "webview",
    *collect_submodules("webview.platforms", filter=lambda name: name.endswith(("winforms", "edgechromium"))),
    *collect_submodules("uvicorn"),
    *collect_submodules("websockets"),
]
if installed("pyscan_capture"):
    hiddenimports.append("pyscan_capture")

excludes = ["tkinter", "textual", "pytest", "IPython", "matplotlib", "numpy"]
if WITH_SCAPY:
    hiddenimports += collect_submodules("scapy.layers") + collect_submodules("scapy.arch")
else:
    excludes.append("scapy")

a = Analysis(  # noqa: F821
    [str(ROOT / "packaging" / "pyscan_desktop.py")],
    pathex=[str(ROOT / "src")],
    datas=datas,
    hiddenimports=hiddenimports,
    excludes=excludes,
    noarchive=False,
)
pyz = PYZ(a.pure)  # noqa: F821

common = dict(
    name="pyscan",
    debug=False,
    strip=False,
    upx=False,  # UPX-packed executables are what antivirus products flag first
    console=False,  # a window, not a terminal; --self-test reports through its exit code
    disable_windowed_traceback=False,
)

if ONEFILE:
    exe = EXE(pyz, a.scripts, a.binaries, a.datas, [], runtime_tmpdir=None, **common)  # noqa: F821
else:
    exe = EXE(pyz, a.scripts, [], exclude_binaries=True, **common)  # noqa: F821
    coll = COLLECT(exe, a.binaries, a.datas, strip=False, upx=False, name="pyscan")  # noqa: F821
