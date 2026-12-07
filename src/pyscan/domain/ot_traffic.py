"""Synthetic OT traffic — practice captures, one normal and one with an attack. PURE.

Building frames byte by byte instead of reaching for a packet library is worth
the code: the OT lab has no dependency beyond the standard library, the
scenarios are deterministic (same bytes every run, so tests can assert on
them), and the protocol payloads are built by the same codecs the scanner and
the detector use.

There are two captures, because there are two halves to the story:

    a normal shift    what the plant looks like when nothing is wrong: learn
                      the baseline from it
    the attack        new talker -> reconnaissance -> write / command, across
                      Modbus, IEC-104, EtherNet/IP and DNP3, then one quiet
                      write from a station the rules trust

The last beat is the reason for the learned baseline: the engineering
workstation is allowed to talk to the PLC, so the rules let its write pass;
the baseline knows it never wrote before. Fictional addresses, real protocol
bytes, and MAC addresses whose prefixes name real makers.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from pyscan.domain import dnp3, enip

HMI = "10.10.30.10"  # the station that drives the process
EWS = "10.10.30.15"  # the engineering workstation: reads programs, never writes
PLC = "10.10.30.21"  # Modbus feeder controller
LINE_PLC = "10.10.30.22"  # EtherNet/IP line controller
RTU = "10.10.40.7"  # IEC-104 substation outstation
OUTSTATION = "10.10.40.9"  # DNP3 recloser controller
ATTACKER = "10.10.30.142"  # a station that has no business on the OT segment

# The first half of each MAC is a real maker's prefix (see domain/oui.py).
MAKERS: dict[str, bytes] = {
    HMI: bytes.fromhex("001422"),  # Dell
    EWS: bytes.fromhex("001b21"),  # Intel
    PLC: bytes.fromhex("0080f4"),  # Schneider Electric (Telemecanique)
    LINE_PLC: bytes.fromhex("001d9c"),  # Rockwell Automation
    RTU: bytes.fromhex("0090e8"),  # Moxa
    OUTSTATION: bytes.fromhex("0030a7"),  # Schweitzer Engineering Laboratories
    ATTACKER: bytes.fromhex("b827eb"),  # Raspberry Pi
}
LINE_PLC_IDENTITY = enip.Identity(1, 0x0E, 166, "33.11", "0x40A1C3E7", "1756-L83E/B")
PLC_IDENTITY = ("Schneider Electric", "BMX P34 2020", "3.1")

_ETHERTYPE_IPV4 = 0x0800
_PROTO_TCP = 6
_PROTO_UDP = 17
_FLAGS = {"S": 0x02, "SA": 0x12, "A": 0x10, "PA": 0x18, "FA": 0x11, "RA": 0x14}


@dataclass(frozen=True, slots=True)
class Exchange:
    """One application message on the wire, at a point in time."""

    ts: float
    src: str
    dst: str
    sport: int
    dport: int
    payload: bytes
    flags: str = "PA"
    transport: str = "TCP"


# ---------------------------------------------------------------------------
# protocol payloads
# ---------------------------------------------------------------------------
def modbus_pdu(unit: int, pdu: bytes, tid: int = 0) -> bytes:
    """Wrap a PDU in an MBAP header (length counts the unit id too)."""
    return struct.pack(">HHHB", tid, 0, len(pdu) + 1, unit) + pdu


def modbus_read_holding(addr: int = 0, count: int = 125, unit: int = 1) -> bytes:
    return modbus_pdu(unit, struct.pack(">BHH", 0x03, addr, count))


def modbus_registers(values: list[int], unit: int = 1) -> bytes:
    """A Read Holding Registers response."""
    data = b"".join(struct.pack(">H", value & 0xFFFF) for value in values)
    return modbus_pdu(unit, bytes([0x03, len(data)]) + data)


def modbus_read_device_id(unit: int = 1) -> bytes:
    return modbus_pdu(unit, bytes([0x2B, 0x0E, 0x01, 0x00]))


def modbus_device_id(vendor: str, product: str, version: str, unit: int = 1) -> bytes:
    """A Read Device Identification response with the three basic objects."""
    objects = b"".join(bytes([index, len(text)]) + text.encode("ascii")
                       for index, text in enumerate((vendor, product, version)))
    return modbus_pdu(unit, bytes([0x2B, 0x0E, 0x01, 0x01, 0x00, 0x00, 3]) + objects)


def modbus_write_register(addr: int, value: int, unit: int = 1) -> bytes:
    return modbus_pdu(unit, struct.pack(">BHH", 0x06, addr, value))


def modbus_write_coil(addr: int, closed: bool, unit: int = 1) -> bytes:
    return modbus_pdu(unit, struct.pack(">BHH", 0x05, addr, 0xFF00 if closed else 0x0000))


def iec_u_frame(control: int) -> bytes:
    return bytes([0x68, 0x04, control, 0x00, 0x00, 0x00])


def iec_i_frame(type_id: int, cause: int = 6, common_address: int = 1, ioa: int = 1,
                payload: bytes = b"\x01") -> bytes:
    asdu = (
        struct.pack("<BBHH", type_id, 0x01, cause, common_address)
        + struct.pack("<I", ioa)[:3]
        + payload
    )
    body = b"\x00\x00\x00\x00" + asdu  # I-format control field (send/recv counters)
    return bytes([0x68, len(body)]) + body


def iec_measurement(value: float, ioa: int = 4001) -> bytes:
    """M_ME_NC: a short float with its quality byte, sent as an interrogation answer."""
    return iec_i_frame(13, cause=20, ioa=ioa, payload=struct.pack("<f", value) + b"\x00")


def dnp3_request(function: int, objects: bytes = b"", sequence: int = 0) -> bytes:
    return dnp3.build_frame(function, destination=10, source=1, objects=objects, sequence=sequence)


def dnp3_response(sequence: int = 0) -> bytes:
    return dnp3.build_frame(dnp3.RESPONSE, destination=1, source=10, from_master=False, sequence=sequence)


def cip(service: int, path: bytes, data: bytes = b"") -> bytes:
    """A CIP request carried as an unconnected explicit message."""
    return enip.build_send_rr_data(enip.build_request(service, path, data))


def cip_reply(service: int, data: bytes = b"") -> bytes:
    return enip.build_send_rr_data(bytes([service | 0x80, 0, 0, 0]) + data)


def enip_register_session(session: int = 0) -> bytes:
    return enip.encapsulate(0x0065, b"\x01\x00\x00\x00", session=session)


# DINT tag value: type code 0xC4, then a 4-byte little-endian integer.
def _dint(value: int) -> bytes:
    return b"\xc4\x00\x01\x00" + struct.pack("<i", value)


# ---------------------------------------------------------------------------
# the scenarios
# ---------------------------------------------------------------------------
def build_normal_scenario(start: float = 1_699_990_000.0) -> list[Exchange]:
    """A normal shift: the traffic the baseline is learned from."""
    clock = _Clock(start)
    out: list[Exchange] = []

    def ask(src: str, dst: str, sport: int, dport: int, request: bytes, answer: bytes | None,
            transport: str = "TCP", gap: float = 0.9) -> None:
        out.append(Exchange(clock.tick(gap), src, dst, sport, dport, request, transport=transport))
        if answer is not None:
            out.append(Exchange(clock.tick(0.05), dst, src, dport, sport, answer, transport=transport))

    # Connections open.
    for dst, port in ((PLC, 502), (RTU, 2404), (OUTSTATION, 20000), (LINE_PLC, 44818)):
        out.append(Exchange(clock.tick(0.2), HMI, dst, 49200, port, b"", flags="S"))
        out.append(Exchange(clock.tick(0.01), dst, HMI, port, 49200, b"", flags="SA"))
    ask(HMI, RTU, 49200, 2404, iec_u_frame(0x07), iec_u_frame(0x0B))  # STARTDT act / con
    ask(HMI, LINE_PLC, 49200, 44818, enip_register_session(), enip_register_session(0x1234))

    # The engineering workstation takes stock, then backs up the line program.
    ask(EWS, LINE_PLC, 50000, 44818, enip.build_list_identity(), enip.build_identity_reply(
        LINE_PLC_IDENTITY, address=bytes([10, 10, 30, 22])), transport="UDP")
    ask(EWS, PLC, 50001, 502, modbus_read_device_id(), modbus_device_id(*PLC_IDENTITY))
    ask(EWS, LINE_PLC, 50002, 44818, cip(0x4B, enip.build_path(enip.CLASS_FILE, 1)), cip_reply(0x4B))

    # Twelve polling cycles: every device read, one setpoint written.
    for cycle in range(12):
        ask(HMI, PLC, 49200, 502, modbus_read_holding(addr=0, count=10), modbus_registers([400 + cycle] * 10))
        ask(HMI, OUTSTATION, 49200, 20000, dnp3_request(1, b"\x3c\x01\x06", cycle), dnp3_response(cycle))
        ask(HMI, LINE_PLC, 49200, 44818, cip(0x4C, enip.build_symbol_path("Line2_Speed"), b"\x01\x00"),
            cip_reply(0x4C, _dint(1450 + cycle)))
        if cycle % 4 == 0:
            ask(HMI, RTU, 49200, 2404, iec_i_frame(100, ioa=0, payload=b"\x14"), iec_measurement(11.2 + cycle))
        if cycle == 6:
            ask(HMI, PLC, 49200, 502, modbus_write_register(addr=9, value=410), modbus_write_register(9, 410))
            ask(HMI, LINE_PLC, 49200, 44818, cip(0x4D, enip.build_symbol_path("Line2_Setpoint"), _dint(1500)),
                cip_reply(0x4D))
    return out


def build_scenario(start: float = 1_700_000_000.0) -> list[Exchange]:
    """The practice attack, as application messages."""
    clock = _Clock(start)
    out: list[Exchange] = []

    # Act 1 - an ordinary minute: the HMI polls the PLC, reads only.
    for i in range(6):
        port = 50100 + i
        out.append(Exchange(clock.tick(0.9), HMI, PLC, port, 502, modbus_read_holding(addr=i * 10)))
        out.append(Exchange(clock.tick(0.2), PLC, HMI, 502, port, modbus_registers([400 + i] * 10)))

    # Act 2 - a new talker appears and enumerates the device.
    out.append(Exchange(clock.tick(0.3), ATTACKER, PLC, 50412, 502, b"", flags="S"))
    out.append(Exchange(clock.tick(0.9), ATTACKER, PLC, 50412, 502, modbus_read_device_id()))
    out.append(Exchange(clock.tick(0.1), PLC, ATTACKER, 502, 50412, modbus_device_id(*PLC_IDENTITY)))
    out.append(Exchange(clock.tick(0.9), ATTACKER, PLC, 50412, 502, modbus_read_holding(addr=0, count=125)))
    out.append(Exchange(clock.tick(0.9), ATTACKER, PLC, 50412, 502, modbus_read_holding(addr=125, count=125)))

    # Act 3 - the write: a setpoint is moved, then a feeder is opened.
    out.append(Exchange(clock.tick(0.9), ATTACKER, PLC, 50412, 502, modbus_write_register(addr=9, value=250)))
    out.append(Exchange(clock.tick(0.9), ATTACKER, PLC, 50412, 502, modbus_write_coil(addr=0, closed=False)))
    out.append(Exchange(clock.tick(0.2), PLC, ATTACKER, 502, 50412, modbus_write_coil(addr=0, closed=False)))

    # Act 4 - the substation: interrogate, command, then silence the reporting.
    out.append(Exchange(clock.tick(0.9), ATTACKER, RTU, 51020, 2404,
                        iec_i_frame(100, ioa=0, payload=b"\x14")))  # C_IC interrogation
    out.append(Exchange(clock.tick(0.9), ATTACKER, RTU, 51020, 2404, iec_i_frame(45)))  # C_SC single command
    out.append(Exchange(clock.tick(0.9), ATTACKER, RTU, 51020, 2404, iec_u_frame(0x13)))  # STOPDT act

    # Act 5 - the line controller: who are you, then a tag write and a reset.
    out.append(Exchange(clock.tick(0.9), ATTACKER, LINE_PLC, 50999, 44818, enip.build_list_identity(),
                        transport="UDP"))
    out.append(Exchange(clock.tick(0.05), LINE_PLC, ATTACKER, 44818, 50999, enip.build_identity_reply(
        LINE_PLC_IDENTITY, address=bytes([10, 10, 30, 22])), transport="UDP"))
    out.append(Exchange(clock.tick(0.9), ATTACKER, LINE_PLC, 51100, 44818,
                        cip(0x4D, enip.build_symbol_path("Line2_Speed"), _dint(3000))))
    out.append(Exchange(clock.tick(0.9), ATTACKER, LINE_PLC, 51100, 44818, cip(0x05, enip.build_path(0x01, 1))))

    # Act 6 - the recloser: operate it, stop it reporting, restart it.
    out.append(Exchange(clock.tick(0.9), ATTACKER, OUTSTATION, 51200, 20000, dnp3_request(5, b"\x0c\x01\x28")))
    out.append(Exchange(clock.tick(0.9), ATTACKER, OUTSTATION, 51200, 20000, dnp3_request(21, b"\x3c\x02\x06")))
    out.append(Exchange(clock.tick(0.9), ATTACKER, OUTSTATION, 51200, 20000, dnp3_request(13)))

    # Act 7 - the quiet one: the engineering workstation, which has only ever
    # read, writes a setpoint. The rules trust it; the learned baseline does not.
    out.append(Exchange(clock.tick(2.0), EWS, PLC, 50003, 502, modbus_write_register(addr=12, value=0)))
    return out


def build_frames(start: float = 1_700_000_000.0) -> list[tuple[float, bytes]]:
    """The attack as (timestamp, Ethernet frame) pairs, ready for pcap_writer."""
    return [(x.ts, encode_frame(x)) for x in build_scenario(start)]


def build_normal_frames(start: float = 1_699_990_000.0) -> list[tuple[float, bytes]]:
    """The normal shift as (timestamp, Ethernet frame) pairs."""
    return [(x.ts, encode_frame(x)) for x in build_normal_scenario(start)]


# ---------------------------------------------------------------------------
# frame encoding
# ---------------------------------------------------------------------------
class _Clock:
    def __init__(self, start: float) -> None:
        self._now = start

    def tick(self, delta: float) -> float:
        self._now += delta
        return self._now


def encode_frame(exchange: Exchange) -> bytes:
    """Ethernet + IPv4 + TCP or UDP + payload, with every checksum filled in."""
    if exchange.transport == "UDP":
        segment, proto = _udp(exchange), _PROTO_UDP
    else:
        segment, proto = _tcp(exchange), _PROTO_TCP
    ip = _ipv4(exchange.src, exchange.dst, segment, proto)
    ethernet = _mac(exchange.dst) + _mac(exchange.src) + struct.pack(">H", _ETHERTYPE_IPV4)
    return ethernet + ip + segment


def _mac(address: str) -> bytes:
    """A stable MAC from the IP address: a maker's prefix where the lab names one."""
    octets = [int(part) & 0xFF for part in address.split(".")]
    prefix = MAKERS.get(address)
    if prefix is not None:
        return prefix + bytes(octets[1:4])
    return bytes([0x02, 0x00, *octets[:4]])  # locally administered: obviously synthetic


def _tcp(exchange: Exchange) -> bytes:
    flags = _FLAGS.get(exchange.flags, 0x18)
    header = struct.pack(
        ">HHIIBBHHH",
        exchange.sport, exchange.dport,
        1000, 2000,  # fixed sequence/ack: this is a shape exercise, not a replay
        0x50, flags, 8192, 0, 0,
    )
    segment = header + exchange.payload
    checksum = _checksum(_pseudo_header(exchange.src, exchange.dst, len(segment), _PROTO_TCP) + segment)
    return segment[:16] + struct.pack(">H", checksum) + segment[18:]


def _udp(exchange: Exchange) -> bytes:
    segment = struct.pack(">HHHH", exchange.sport, exchange.dport, 8 + len(exchange.payload), 0) + exchange.payload
    checksum = _checksum(_pseudo_header(exchange.src, exchange.dst, len(segment), _PROTO_UDP) + segment) or 0xFFFF
    return segment[:6] + struct.pack(">H", checksum) + segment[8:]


def _ipv4(src: str, dst: str, payload: bytes, proto: int = _PROTO_TCP) -> bytes:
    header = struct.pack(
        ">BBHHHBBH4s4s",
        0x45, 0, 20 + len(payload), 0, 0x4000, 64, proto, 0,
        _address(src), _address(dst),
    )
    return header[:10] + struct.pack(">H", _checksum(header)) + header[12:]


def _pseudo_header(src: str, dst: str, length: int, proto: int) -> bytes:
    return _address(src) + _address(dst) + struct.pack(">BBH", 0, proto, length)


def _address(dotted: str) -> bytes:
    return bytes(int(part) for part in dotted.split("."))


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = int(sum(struct.unpack(f">{len(data) // 2}H", data)))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF
