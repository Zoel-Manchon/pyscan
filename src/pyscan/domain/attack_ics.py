"""MITRE ATT&CK for ICS: just enough of the matrix to place what the rules see.

The detection rules name techniques ("T0855 Unauthorized Command Message").
An incident report needs them placed on the kill chain, so a reader can see
how far the intrusion got: discovery only, or all the way to impairing the
process. This is that lookup, for the techniques the rules can raise.
"""

from __future__ import annotations

import re

# The twelve tactics of ATT&CK for ICS, in kill-chain order.
TACTIC_ORDER: tuple[str, ...] = (
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Evasion",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Inhibit Response Function",
    "Impair Process Control",
    "Impact",
)

# Each technique the rules can raise, under its primary tactic.
TECHNIQUE_TACTIC: dict[str, str] = {
    "T0846": "Discovery",  # Remote System Discovery
    "T0888": "Discovery",  # Remote System Information Discovery
    "T0839": "Persistence",  # Module Firmware
    "T0843": "Lateral Movement",  # Program Download
    "T0867": "Lateral Movement",  # Lateral Tool Transfer
    "T0845": "Collection",  # Program Upload
    "T0816": "Inhibit Response Function",  # Device Restart/Shutdown
    "T0858": "Execution",  # Change Operating Mode (also Evasion)
    "T0804": "Inhibit Response Function",  # Block Reporting Message
    "T0855": "Impair Process Control",  # Unauthorized Command Message
    "T0836": "Impair Process Control",  # Modify Parameter
    "T0813": "Impact",  # Denial of Control
}

# What a deviation from a learned baseline means on the kill chain. A talker
# pair the site never had is discovery; a write, a program change or a mode
# change from where none was learned is the attack itself.
DEVIATION_TECHNIQUES: dict[str, str] = {
    "new pair": "T0846 Remote System Discovery",
    "never wrote": "T0855 Unauthorized Command Message",
    "write": "T0855 Unauthorized Command Message",
    "program": "T0843 Program Download",
    "mode change": "T0858 Change Operating Mode",
    "diagnostics": "T0888 Remote System Information Discovery",
}

OTHER = "Other"

_TECHNIQUE = re.compile(r"(T\d{4})\s+([^/]+)")


def split_techniques(text: str) -> list[tuple[str, str]]:
    """'T0855 Unauthorized Command Message / T0836 Modify Parameter' -> pairs."""
    return [(tid, name.strip()) for tid, name in _TECHNIQUE.findall(text)]


def tactic_of(technique_id: str) -> str:
    return TECHNIQUE_TACTIC.get(technique_id, OTHER)


def kill_chain_position(tactic: str) -> int:
    """Sort key: tactics in kill-chain order, anything unknown last."""
    return TACTIC_ORDER.index(tactic) if tactic in TACTIC_ORDER else len(TACTIC_ORDER)
