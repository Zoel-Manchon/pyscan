"""Wordmark splash, shown on the intro/help screen and `pyscan version`.

Never printed during a scan, so piped and machine-readable output stays clean.

The block-drawing wordmark is Unicode, and a Windows console still running a
legacy code page (cp1252) cannot encode it — printing it there raises
UnicodeEncodeError and takes the whole command down. So the encoding is checked
first and an ASCII wordmark stands in when the terminal cannot cope. A splash
screen is never worth a crash.

The wordmark is quiet on purpose: solid blocks in the terminal's own text
colour, the drop shadow in rule grey. pyscan saves colour for alarms.
"""

from __future__ import annotations

from rich.console import Console
from rich.text import Text

from pyscan import __version__
from pyscan.adapters.output import theme

WORDMARK = """\
██████╗ ██╗   ██╗███████╗ ██████╗ █████╗ ███╗   ██╗
██╔══██╗╚██╗ ██╔╝██╔════╝██╔════╝██╔══██╗████╗  ██║
██████╔╝ ╚████╔╝ ███████╗██║     ███████║██╔██╗ ██║
██╔═══╝   ╚██╔╝  ╚════██║██║     ██╔══██║██║╚██╗██║
██║        ██║   ███████║╚██████╗██║  ██║██║ ╚████║
╚═╝        ╚═╝   ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝"""

ASCII_WORDMARK = r"""
 _ __  _   _ ___  ___ __ _ _ __
| '_ \| | | / __|/ __/ _` | '_ \
| |_) | |_| \__ \ (_| (_| | | | |
| .__/ \__, |___/\___\__,_|_| |_|
|_|    |___/"""

TAGLINE = "Port and OT-protocol scanner, packet sniffer and ICS intrusion detector."


def _can_encode(console: Console, text: str) -> bool:
    return theme.can_encode(console, text)


def _shaded(wordmark: str) -> Text:
    """Solid blocks in the foreground colour, the box-drawing shadow in grey."""
    text = Text()
    for char in wordmark:
        text.append(char, style=theme.STRONG if char == "█" else theme.RULE)
    return text


def render(console: Console | None = None) -> None:
    console = console or Console()
    if _can_encode(console, WORDMARK):
        console.print()
        console.print(_shaded(WORDMARK))
    else:
        console.print(Text(ASCII_WORDMARK, style=theme.STRONG))
    console.print()
    console.print(Text(TAGLINE, style=theme.MUTED))
    version = Text("Version ", style=theme.MUTED)
    version.append(__version__, style=theme.STRONG)
    console.print(version)
    console.print()
