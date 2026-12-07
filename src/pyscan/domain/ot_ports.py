"""Which ports carry which OT protocol. PURE.

One table for every module that names OT traffic: the detection rules, the
inventory, the learned baseline, the packet views, the kernel filter. A new
protocol is one line here, and each of them picks it up.
"""

from __future__ import annotations

from pyscan.domain.packet import Packet

# Explicit messaging over TCP, by the port the device listens on.
OT_PORTS: dict[int, str] = {
    502: "Modbus",
    2404: "IEC-104",
    102: "S7comm",
    20000: "DNP3",
    44818: "EtherNet/IP",
}
# Over UDP: DNP3 can run on it, ListIdentity is broadcast on 44818, and
# EtherNet/IP's cyclic I/O uses 2222 in both directions.
OT_UDP_PORTS: dict[int, str] = {
    20000: "DNP3",
    44818: "EtherNet/IP",
    2222: "EtherNet/IP",
}
OT_PROTOCOLS: tuple[str, ...] = ("Modbus", "IEC-104", "S7comm", "DNP3", "EtherNet/IP")
ENIP_IO_PORT = 2222


def describe_ports() -> str:
    """'502 (Modbus), 2404 (IEC-104), ...': for reports and help text."""
    tcp = [f"{port} ({name})" for port, name in OT_PORTS.items()]
    udp = [f"udp/{port} ({name})" for port, name in OT_UDP_PORTS.items()]
    return ", ".join(tcp + udp)


# Scan service names (`well_known`, the strategies) for the protocols above.
SERVICE_PROTOCOLS: dict[str, str] = {
    "modbus": "Modbus",
    "iec-104": "IEC-104",
    "iec104": "IEC-104",
    "s7comm": "S7comm",
    "dnp3": "DNP3",
    "enip": "EtherNet/IP",
}


def protocol_for(name: str) -> str:
    """'modbus' -> 'Modbus'; an OT protocol name, or a name it does not know, as it came."""
    return SERVICE_PROTOCOLS.get(name.lower(), name)


def port_name(port: int) -> str | None:
    """The OT protocol a port number usually carries, over TCP first."""
    return OT_PORTS.get(port) or OT_UDP_PORTS.get(port)


def all_port_numbers() -> frozenset[int]:
    """Every port number that carries OT traffic, TCP or UDP."""
    return frozenset(OT_PORTS) | frozenset(OT_UDP_PORTS)


def ports_for(protocol: str) -> dict[str, list[int]]:
    """The TCP and UDP ports a protocol uses."""
    return {
        "tcp": sorted(port for port, name in OT_PORTS.items() if name == protocol),
        "udp": sorted(port for port, name in OT_UDP_PORTS.items() if name == protocol),
    }


def table_for(packet: Packet) -> dict[int, str] | None:
    if packet.protocol == "TCP":
        return OT_PORTS
    if packet.protocol == "UDP":
        return OT_UDP_PORTS
    return None


def to_server(packet: Packet) -> str | None:
    """The OT protocol when this packet goes TO the port a device serves on."""
    table = table_for(packet)
    if table is None or packet.dport is None:
        return None
    return table.get(packet.dport)


def from_server(packet: Packet) -> str | None:
    """The OT protocol when this packet comes FROM the port a device serves on."""
    table = table_for(packet)
    if table is None or packet.sport is None or packet.dport in table:
        return None
    return table.get(packet.sport)


def ot_protocol(packet: Packet) -> str | None:
    """The OT protocol a packet belongs to, in either direction."""
    return to_server(packet) or from_server(packet)
