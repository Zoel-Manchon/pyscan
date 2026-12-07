"""Make text that came off the network safe to show and to save.

A scanner prints what the devices it scans say about themselves: service
banners, Modbus device-identification strings, S7 order numbers. All of it is
chosen by whoever controls the device. A hostile PLC can answer with terminal
escape sequences (clear the screen, rewrite the window title, hide a line), or
with a string that a spreadsheet will run as a formula. Every output adapter
passes such text through here first.

Control characters are not deleted: they are written out as visible escapes
(`\\x1b`), so the analyst can see that something tried to reach their terminal.
That attempt is itself evidence.
"""

from __future__ import annotations

import re

# C0 controls (tab included: it would break column alignment), DEL, C1
# controls, and the Unicode bidirectional marks and overrides that can make
# text display in an order other than the one it is stored in. Given as code
# points so that this file itself holds no invisible characters.
_UNSAFE_RANGES = (
    (0x00, 0x1F),
    (0x7F, 0x9F),
    (0x200E, 0x200F),  # left-to-right and right-to-left marks
    (0x202A, 0x202E),  # embeddings and overrides
    (0x2066, 0x2069),  # isolates
)
_UNSAFE = re.compile("[" + "".join(f"{chr(lo)}-{chr(hi)}" for lo, hi in _UNSAFE_RANGES) + "]")

# A cell that starts with one of these is a formula to Excel, LibreOffice and
# Google Sheets (OWASP's CSV injection guidance).
_FORMULA_LEAD = ("=", "+", "-", "@", "\t", "\r", "\n")


def _visible(match: re.Match[str]) -> str:
    code = ord(match.group())
    return f"\\x{code:02x}" if code <= 0xFF else f"\\u{code:04x}"


def safe_text(value: str | None) -> str:
    """Untrusted text with every control character made visible and inert."""
    if not value:
        return value or ""
    return _UNSAFE.sub(_visible, value)


def safe_cell(value: str | None) -> str:
    """Untrusted text for a spreadsheet cell: inert to the terminal and to formulas.

    The leading-character check runs on the raw value, so a cell that starts
    with a tab or a newline is caught before those become visible escapes.
    """
    if not value:
        return value or ""
    cell = safe_text(value)
    return "'" + cell if value.startswith(_FORMULA_LEAD) else cell
