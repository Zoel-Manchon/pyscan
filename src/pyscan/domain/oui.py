"""Who made a network card, from the first half of its MAC address. PURE.

A MAC address starts with the IEEE-assigned prefix of the company that made
the interface, its OUI. On a plant network that is often enough to tell a
Siemens CPU from a Rockwell controller from a Dell workstation, before a
single packet has been sent to any of them.

This is a short table chosen for OT sites, shipped with pyscan; nothing is
downloaded at run time, so the inventory works on an air-gapped network. It
is not the full IEEE registry: a prefix that is not listed shows as unknown,
not as a guess. Add a line here, from the IEEE's public registry, to name
another one.
"""

from __future__ import annotations

# The assignment holder, as a site would recognise it.
OUI: dict[str, str] = {
    # industrial automation
    "00:1b:1b": "Siemens",
    "00:0e:8c": "Siemens",
    "08:00:06": "Siemens",
    "28:63:36": "Siemens",
    "00:00:bc": "Rockwell Automation",
    "00:1d:9c": "Rockwell Automation",
    "5c:88:16": "Rockwell Automation",
    "e4:90:69": "Rockwell Automation",
    "00:80:f4": "Schneider Electric (Telemecanique)",
    "00:00:54": "Schneider Electric (Modicon)",
    "00:01:05": "Beckhoff Automation",
    "00:30:de": "WAGO",
    "00:a0:45": "Phoenix Contact",
    "00:60:65": "B&R Industrial Automation",
    "00:00:0a": "OMRON",
    "00:30:a7": "Schweitzer Engineering Laboratories",
    # industrial networking
    "00:90:e8": "Moxa",
    "00:80:63": "Hirschmann",
    "00:0a:dc": "RuggedCom",
    "00:0b:ab": "Advantech",
    # IT kit found on plant floors
    "00:00:0c": "Cisco",
    "00:14:22": "Dell",
    "00:1b:21": "Intel",
    "b8:27:eb": "Raspberry Pi",
    "dc:a6:32": "Raspberry Pi",
    "e4:5f:01": "Raspberry Pi",
    # virtual machines
    "00:50:56": "VMware",
    "00:0c:29": "VMware",
    "00:05:69": "VMware",
    "00:1c:14": "VMware",
    "00:15:5d": "Microsoft Hyper-V",
    "08:00:27": "VirtualBox",
}

LOCALLY_ADMINISTERED = "Locally administered (virtual or randomised)"


def normalise(mac: str | None) -> str | None:
    """'00-1B-1B-AA-BB-CC' or '001b.1baa.bbcc' -> '00:1b:1b:aa:bb:cc'; None if it is not a MAC."""
    if not mac:
        return None
    digits = "".join(ch for ch in mac.lower() if ch in "0123456789abcdef")
    if len(digits) != 12 or len(mac) > 17:
        return None
    return ":".join(digits[i : i + 2] for i in range(0, 12, 2))


def vendor_of(mac: str | None) -> str | None:
    """The maker named by the MAC's prefix, or None when it is not listed."""
    canonical = normalise(mac)
    if canonical is None:
        return None
    first = int(canonical[:2], 16)
    if first & 0x01:
        return None  # a group address names no one card
    if first & 0x02:
        return LOCALLY_ADMINISTERED
    return OUI.get(canonical[:8])
