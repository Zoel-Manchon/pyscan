"""Passive asset inventory: what the traffic itself says is on the network. PURE.

Nothing here sends a packet. Each OT packet that goes past says something:
who spoke, with which network card, in which protocol, to whom, and what it
asked for. A device's own answers say more: Modbus device identification,
an S7 SZL response and an EtherNet/IP ListIdentity reply each carry the
vendor, the product and often the firmware.

An address becomes an asset only once it SENDS something. A scanner that
sweeps a /24 with SYNs reaches 254 addresses; the ones that never answer are
not devices, and listing them would bury the real ones.

Roles are inferred, with the evidence that led to them, because an analyst
has to be able to disagree:

    PLC                      it answers OT requests on a server port
    engineering workstation  it sends program or mode-change operations
    HMI                      it polls: reads, with the odd write
    unknown                  anything else, the attacker's laptop included

Changes are events: a new asset, a changed identity or firmware, an OT
protocol an established asset never spoke before. The engine turns each one
into an alarm.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from pyscan.domain import enip, modbus, s7comm
from pyscan.domain.ot_detect import Alert, Severity
from pyscan.domain.ot_operations import OpClass, is_reply, operations
from pyscan.domain.ot_ports import from_server, ot_protocol, protocol_for, to_server
from pyscan.domain.oui import normalise, vendor_of
from pyscan.domain.packet import Packet

MAX_ASSETS = 4096  # a flood of spoofed sources must not exhaust memory
MAX_PEERS = 64
MAX_PENDING = 1000  # changes held between two saves, at most
SHARED_MAC = 4  # a MAC behind more addresses than this is a router's, not a host's


class Role(StrEnum):
    PLC = "PLC"
    HMI = "HMI"
    ENGINEERING = "Engineering workstation"
    UNKNOWN = "Unknown"


class ChangeKind(StrEnum):
    NEW_ASSET = "new asset"
    IDENTITY = "identity changed"
    FIRMWARE = "firmware changed"
    NEW_PROTOCOL = "new protocol"


@dataclass(frozen=True, slots=True)
class Identity:
    """What a device said about itself, and in which response it said it."""

    vendor: str | None = None
    product: str | None = None
    firmware: str | None = None
    serial: str | None = None
    source: str = ""

    @property
    def label(self) -> str:
        return " ".join(part for part in (self.vendor, self.product) if part)


@dataclass(frozen=True, slots=True)
class Known:
    """What the inventory held before this run: the reference changes are measured against."""

    protocols: frozenset[str] = frozenset()
    identity: Identity | None = None


@dataclass(frozen=True, slots=True)
class Change:
    ts: float
    kind: ChangeKind
    address: str
    summary: str
    protocol: str | None = None
    before: str | None = None
    after: str | None = None


@dataclass
class Asset:
    address: str
    first_seen: float
    last_seen: float
    mac: str | None = None
    protocols: set[str] = field(default_factory=set)
    served: set[str] = field(default_factory=set)
    peers: set[str] = field(default_factory=set)
    sent: dict[OpClass, int] = field(default_factory=dict)
    identity: Identity | None = None
    shared_mac: bool = False

    @property
    def vendor(self) -> str | None:
        return None if self.shared_mac else vendor_of(self.mac)

    @property
    def role(self) -> tuple[Role, str]:
        return infer_role(self.served, self.sent)

    def sighting(self) -> Sighting:
        """What the inventory reports about this asset, frozen: what a store keeps and a sensor sends."""
        role, evidence = self.role
        identity = None
        if self.identity is not None:
            found = self.identity
            identity = {name: getattr(found, name) for name in _IDENTITY_FIELDS} | {"source": found.source}
        return Sighting(
            address=self.address,
            first_seen=self.first_seen,
            last_seen=self.last_seen,
            protocols=frozenset(self.protocols),
            peers=frozenset(self.peers),
            role=role.value,
            role_evidence=evidence,
            mac=None if self.shared_mac else self.mac,
            vendor=self.vendor,
            identity=identity,
        )


@dataclass(frozen=True, slots=True)
class Sighting:
    """One asset as the passive inventory last saw it, its role already inferred.

    The identity is the device's own words, field by field, with the response
    they came from under "source".
    """

    address: str
    first_seen: float
    last_seen: float
    protocols: frozenset[str]
    peers: frozenset[str]
    role: str
    role_evidence: str
    mac: str | None = None
    vendor: str | None = None
    identity: dict[str, Any] | None = None


def infer_role(served: Iterable[str], sent: Mapping[OpClass, int]) -> tuple[Role, str]:
    """A role and the sentence of evidence behind it."""
    answers = sorted(set(served))
    reads = sent.get(OpClass.READ, 0)
    writes = sent.get(OpClass.WRITE, 0)
    changes = sent.get(OpClass.PROGRAM, 0) + sent.get(OpClass.MODE, 0)
    probes = sent.get(OpClass.DIAGNOSTICS, 0)
    if answers:
        return Role.PLC, f"Answers {', '.join(answers)} requests on its server port"
    if changes:
        return Role.ENGINEERING, f"Sent {_count(changes, 'program or mode-change operation')}"
    if reads and reads >= writes:
        polled = f"{_count(reads, 'read')} and {_count(writes, 'write')}"
        return Role.HMI, f"Polls: sent {polled}, nothing that changes logic"
    if reads or writes or probes:
        return (
            Role.UNKNOWN,
            f"Sent {_count(reads, 'read')}, {_count(writes, 'write')} and {_count(probes, 'diagnostic request')}: "
            "not the pattern of an HMI",
        )
    return Role.UNKNOWN, "Seen in OT traffic, but has sent no request yet"


def _count(n: int, noun: str) -> str:
    return f"{n} {noun}" if n == 1 else f"{n} {noun}s"


# When two sightings of one device disagree, the stronger claim stands: answering
# on a server port makes a PLC whatever else it does, and one program transfer
# makes an engineering workstation of a station that otherwise only reads or
# writes. A run in which it did less says nothing against what it did before.
_ROLE_RANK = {Role.PLC: 3, Role.ENGINEERING: 2, Role.HMI: 1, Role.UNKNOWN: 0}


def _rank(role: str) -> int:
    try:
        return _ROLE_RANK[Role(role)]
    except ValueError:
        return -1


def stronger_role(kept: tuple[str | None, str | None], seen: tuple[str, str]) -> tuple[str, str]:
    """The role, and its evidence, to keep when a run infers `seen` for a device known as `kept`.

    On a tie the newer sighting wins, so the evidence stays current.
    """
    role, evidence = kept
    if role is None or _rank(seen[0]) >= _rank(role):
        return seen
    return role, evidence or ""


def is_unicast(address: str) -> bool:
    """False for broadcast, multicast and unspecified addresses, which are no device."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if ip.is_multicast or ip.is_unspecified:
        return False
    # A subnet's broadcast address cannot be known from one packet; .255 is
    # the usual one on plant networks, and no device should use it.
    return not (ip.version == 4 and address.endswith(".255"))


def address_key(address: str) -> tuple[int, int, str]:
    """Sort addresses the way people read them: 10.0.0.9 before 10.0.0.10."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return 9, 0, address
    return ip.version, int(ip), address


def identity_of(packet: Packet) -> Identity | None:
    """The identity a device states in a response, when this packet is one."""
    if not packet.payload:
        return None
    protocol = ot_protocol(packet)
    if protocol == "EtherNet/IP":
        for message in enip.parse_messages(packet.payload):
            if message.identity is not None:
                found = message.identity
                return Identity(
                    vendor=found.vendor,
                    product=found.product_name or found.device,
                    firmware=f"rev {found.revision}",
                    serial=found.serial,
                    source="EtherNet/IP ListIdentity",
                )
        return None
    if from_server(packet) is None:
        return None
    if protocol == "Modbus":
        info = modbus.parse_response(packet.payload, 0)
        if info is not None and (info.vendor or info.product):
            return Identity(info.vendor, info.product, info.version, None, "Modbus device identification")
    elif protocol == "S7comm":
        szl = s7comm.parse_szl(packet.payload)
        if szl is not None and szl.order_number:
            return Identity("Siemens", szl.order_number, szl.firmware, None, "S7 SZL 0x0011")
    return None


@dataclass
class Inventory:
    """Every asset seen so far, and the changes against what was known before."""

    known: Mapping[str, Known] = field(default_factory=dict)
    assets: dict[str, Asset] = field(default_factory=dict)
    dropped: int = 0  # addresses not tracked because the table was full
    pending: list[Change] = field(default_factory=list)  # changes not yet handed to `take`
    _dirty: set[str] = field(default_factory=set, repr=False)
    _mac_owners: dict[str, set[str]] = field(default_factory=dict, repr=False)

    def take(self) -> tuple[list[Change], list[Asset]]:
        """The changes and the assets touched since the last call: what to save."""
        changes, self.pending = self.pending, []
        touched = [self.assets[address] for address in sorted(self._dirty) if address in self.assets]
        self._dirty.clear()
        return changes, touched

    def observe(self, packet: Packet, link: tuple[str | None, str | None] = (None, None)) -> list[Change]:
        """Learn from one packet; return what changed because of it."""
        protocol = ot_protocol(packet)
        if protocol is None or packet.src is None or packet.dst is None or not is_unicast(packet.src):
            return []
        changes: list[Change] = []
        asset = self._touch(packet.src, packet.ts, link[0], changes)
        if asset is None:
            return changes
        if is_unicast(packet.dst) and len(asset.peers) < MAX_PEERS:
            asset.peers.add(packet.dst)
        self._speaks(asset, protocol, packet.ts, changes)

        identity = identity_of(packet)
        reply = identity is not None or is_reply(packet)
        if to_server(packet) is not None and not reply:
            for operation in operations(packet):
                asset.sent[operation.op] = asset.sent.get(operation.op, 0) + 1
        elif reply or (from_server(packet) is not None and _answers(packet)):
            asset.served.add(protocol)
        if identity is not None:
            self._identify(asset, identity, protocol, packet.ts, changes)
        self._dirty.add(asset.address)
        self.pending += changes[: max(0, MAX_PENDING - len(self.pending))]
        return changes

    # -- helpers ------------------------------------------------------------
    def _touch(self, address: str, ts: float, mac: str | None, changes: list[Change]) -> Asset | None:
        asset = self.assets.get(address)
        if asset is None:
            if len(self.assets) >= MAX_ASSETS:
                self.dropped += 1
                return None
            asset = self.assets[address] = Asset(address=address, first_seen=ts, last_seen=ts)
            if address not in self.known:
                changes.append(Change(ts, ChangeKind.NEW_ASSET, address, f"New asset on the OT network: {address}"))
        asset.last_seen = max(asset.last_seen, ts)
        self._link(asset, normalise(mac))
        return asset

    def _link(self, asset: Asset, mac: str | None) -> None:
        if mac is None or asset.shared_mac:
            return
        owners = self._mac_owners.setdefault(mac, set())
        if len(owners) <= SHARED_MAC:
            owners.add(asset.address)
        if len(owners) > SHARED_MAC:
            # Routed traffic: the MAC is the gateway's. It identifies none of them.
            asset.shared_mac = True
            for address in owners:
                if address in self.assets:
                    self.assets[address].shared_mac = True
            return
        asset.mac = mac

    def _speaks(self, asset: Asset, protocol: str, ts: float, changes: list[Change]) -> None:
        if protocol in asset.protocols:
            return
        asset.protocols.add(protocol)
        before = self.known.get(asset.address)
        if before is not None and protocol not in before.protocols:
            spoken = ", ".join(sorted(before.protocols)) or "no OT protocol"
            changes.append(
                Change(
                    ts, ChangeKind.NEW_PROTOCOL, asset.address,
                    f"{asset.address} speaks {protocol} for the first time (before: {spoken})",
                    protocol=protocol, before=spoken, after=protocol,
                )
            )

    def _identify(self, asset: Asset, identity: Identity, protocol: str, ts: float, changes: list[Change]) -> None:
        known = self.known.get(asset.address)
        previous = asset.identity or (known.identity if known else None)
        asset.identity = identity
        if previous is None or previous.source != identity.source:
            return
        if previous.label and identity.label and previous.label != identity.label:
            changes.append(
                Change(
                    ts, ChangeKind.IDENTITY, asset.address,
                    f"{asset.address} now identifies as a different device",
                    protocol=protocol, before=previous.label, after=identity.label,
                )
            )
        elif previous.firmware and identity.firmware and previous.firmware != identity.firmware:
            changes.append(
                Change(
                    ts, ChangeKind.FIRMWARE, asset.address,
                    f"Firmware on {asset.address} changed",
                    protocol=protocol, before=previous.firmware, after=identity.firmware,
                )
            )


def _answers(packet: Packet) -> bool:
    """A response with data, or the SYN-ACK of an open port; not a reset."""
    if packet.payload:
        return True
    return packet.protocol == "TCP" and "S" in packet.flags and "A" in packet.flags


# How each change is alarmed. A new asset only matters once the site has a
# learned baseline: before that, every asset is new.
_CHANGE_ALARMS: dict[ChangeKind, tuple[Severity, str, str]] = {
    ChangeKind.NEW_ASSET: (
        Severity.MEDIUM, "",
        "Find out what this device is and who connected it. If nobody can say, isolate its port.",
    ),
    ChangeKind.IDENTITY: (
        Severity.HIGH, "",
        "The device at this address was replaced, or something is answering in its place. "
        "Check the cabinet before trusting what it reports.",
    ),
    ChangeKind.FIRMWARE: (
        Severity.HIGH, "T0839 Module Firmware",
        "Confirm the update was planned. If not, treat the device as compromised: firmware "
        "survives a restart and a program download.",
    ),
    ChangeKind.NEW_PROTOCOL: (
        Severity.MEDIUM, "",
        "An established asset started speaking a protocol it never used. Find out what started it.",
    ),
}


def as_alert(change: Change, *, learned: bool) -> Alert:
    """The alarm for an inventory change."""
    severity, technique, action = _CHANGE_ALARMS[change.kind]
    if change.kind is ChangeKind.NEW_ASSET and not learned:
        severity = Severity.INFO
    summary = change.summary
    if change.before is not None and change.after is not None and change.kind is not ChangeKind.NEW_PROTOCOL:
        summary = f"{summary}: {change.before} -> {change.after}"
    return Alert(
        ts=change.ts,
        severity=severity,
        src=change.address,
        dst="",
        protocol=change.protocol or "Inventory",
        summary=summary,
        technique=technique,
        action=action,
        category="asset",
        key=(change.address, change.kind.value),
    )


# ---------------------------------------------------------------------------
# what the inventory knew, kept between runs
# ---------------------------------------------------------------------------
_IDENTITY_FIELDS = ("vendor", "product", "firmware", "serial")
MAX_TEXT = 256  # longer than any identity a device states; a stored one is cut here


def known_to_json(assets: Iterable[Asset]) -> dict[str, Any]:
    """Each asset's protocols and identity: what a later run measures changes against."""
    out: dict[str, Any] = {}
    for asset in assets:
        found = asset.identity
        identity = None
        if found is not None:
            identity = {name: getattr(found, name) for name in _IDENTITY_FIELDS} | {"source": found.source}
        out[asset.address] = {"protocols": sorted(asset.protocols), "identity": identity}
    return out


def known_from_json(data: object) -> dict[str, Known]:
    """The reverse of `known_to_json`, for a file or a row nobody vouches for.

    Malformed entries are skipped, never raised on: a damaged baseline file
    costs the changes it would have caught, not the run.
    """
    if not isinstance(data, Mapping):
        return {}
    known: dict[str, Known] = {}
    for address, entry in data.items():
        if len(known) >= MAX_ASSETS:
            break
        if not isinstance(address, str) or not isinstance(entry, Mapping):
            continue
        names = entry.get("protocols")
        protocols = frozenset(
            protocol_for(name) for name in (names if isinstance(names, list) else ()) if isinstance(name, str)
        )
        known[address] = Known(protocols, _identity_from(entry.get("identity")))
    return known


def _identity_from(data: object) -> Identity | None:
    if not isinstance(data, Mapping):
        return None

    def text(key: str) -> str | None:
        value = data.get(key)
        return value[:MAX_TEXT] if isinstance(value, str) and value else None

    found = Identity(text("vendor"), text("product"), text("firmware"), text("serial"), text("source") or "")
    return found if found.label or found.firmware else None
