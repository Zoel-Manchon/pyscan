"""Pure EtherNet/IP and CIP codec. No I/O.

EtherNet/IP carries the Common Industrial Protocol (CIP) over TCP 44818
(explicit messages: requests and replies) and UDP 2222 (implicit, cyclic I/O).
UDP 44818 carries ListIdentity, the broadcast every engineering tool sends to
find controllers. Three layers, all little-endian:

    encapsulation   command(2) length(2) session(4) status(4) context(8) options(4)
    common packet   item count, then items: type(2) length(2) data. 0x00B2 holds
    format (CPF)    an unconnected CIP message, 0x00B1 a connected one (after a
                    2-byte sequence count), 0x000C a ListIdentity reply
    CIP             service(1) path size in words(1) path, then data; a reply
                    sets bit 0x80 on the service and adds a status

What a CIP request does depends on its service and, for services from 0x4B
up, on the class it is sent to: 0x4C is Read Tag on a symbol but Initiate
Download on the File object. So the request path is parsed, and the class
decides. Multiple Service Packet and Unconnected Send wrap other requests;
those are opened, to a bounded depth, so a write cannot hide inside one.

On short, garbled or hostile input every parser returns what it could read
and never raises.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from enum import StrEnum

HEADER_SIZE = 24
MAX_MESSAGES = 8  # encapsulation messages read from one payload, at most
MAX_ITEMS = 8  # CPF items read from one message, at most
MAX_SERVICES = 16  # requests unwrapped from one Multiple Service Packet, at most
MAX_DEPTH = 3  # how deep wrapped requests are opened
MAX_NAME = 64  # characters kept from a device-supplied name

COMMANDS: dict[int, str] = {
    0x0000: "NOP",
    0x0004: "ListServices",
    0x0063: "ListIdentity",
    0x0064: "ListInterfaces",
    0x0065: "RegisterSession",
    0x0066: "UnRegisterSession",
    0x006F: "SendRRData",
    0x0070: "SendUnitData",
    0x0072: "IndicateStatus",
    0x0073: "Cancel",
}
LIST_IDENTITY = 0x0063
DISCOVERY_COMMANDS = frozenset({0x0004, 0x0063, 0x0064})
SEND_RR_DATA = 0x006F
SEND_UNIT_DATA = 0x0070

ITEM_IDENTITY = 0x000C
ITEM_CONNECTED_DATA = 0x00B1
ITEM_UNCONNECTED_DATA = 0x00B2

CLASS_MESSAGE_ROUTER = 0x02
CLASS_CONNECTION_MANAGER = 0x06
CLASS_FILE = 0x37
SYMBOL_CLASSES = frozenset({0x6B, 0x6C})  # Logix symbol and template objects

SERVICE_MULTIPLE = 0x0A
SERVICE_UNCONNECTED_SEND = 0x52


class ServiceKind(StrEnum):
    """What a CIP request does to the device."""

    READ = "read"
    WRITE = "write"  # a tag or a value is written
    SET_ATTRIBUTE = "set attribute"  # a device parameter is changed
    RESET = "reset"  # the device or object restarts
    MODE = "mode"  # start or stop
    DOWNLOAD = "download"  # a program or file goes to the device
    UPLOAD = "upload"  # a program or file is read off the device
    SESSION = "session"  # connections and routing
    OTHER = "other"


# Services whose meaning does not depend on the class (CIP Vol. 1, Appendix A).
COMMON_SERVICES: dict[int, tuple[str, ServiceKind]] = {
    0x01: ("Get_Attributes_All", ServiceKind.READ),
    0x02: ("Set_Attributes_All", ServiceKind.SET_ATTRIBUTE),
    0x03: ("Get_Attribute_List", ServiceKind.READ),
    0x04: ("Set_Attribute_List", ServiceKind.SET_ATTRIBUTE),
    0x05: ("Reset", ServiceKind.RESET),
    0x06: ("Start", ServiceKind.MODE),
    0x07: ("Stop", ServiceKind.MODE),
    0x08: ("Create", ServiceKind.WRITE),
    0x09: ("Delete", ServiceKind.WRITE),
    0x0A: ("Multiple_Service_Packet", ServiceKind.OTHER),
    0x0D: ("Apply_Attributes", ServiceKind.SET_ATTRIBUTE),
    0x0E: ("Get_Attribute_Single", ServiceKind.READ),
    0x10: ("Set_Attribute_Single", ServiceKind.SET_ATTRIBUTE),
    0x11: ("Find_Next_Object_Instance", ServiceKind.READ),
    0x15: ("Restore", ServiceKind.WRITE),
    0x16: ("Save", ServiceKind.WRITE),
    0x17: ("No_Operation", ServiceKind.OTHER),
    0x18: ("Get_Member", ServiceKind.READ),
    0x19: ("Set_Member", ServiceKind.SET_ATTRIBUTE),
    0x1A: ("Insert_Member", ServiceKind.WRITE),
    0x1B: ("Remove_Member", ServiceKind.WRITE),
}

# Services from 0x4B up, by the class they are sent to.
CLASS_SERVICES: dict[int, dict[int, tuple[str, ServiceKind]]] = {
    CLASS_CONNECTION_MANAGER: {
        0x4E: ("Forward_Close", ServiceKind.SESSION),
        0x52: ("Unconnected_Send", ServiceKind.SESSION),
        0x54: ("Forward_Open", ServiceKind.SESSION),
        0x5B: ("Large_Forward_Open", ServiceKind.SESSION),
    },
    CLASS_FILE: {
        0x4B: ("Initiate_Upload", ServiceKind.UPLOAD),
        0x4C: ("Initiate_Download", ServiceKind.DOWNLOAD),
        0x4D: ("Initiate_Partial_Read", ServiceKind.UPLOAD),
        0x4E: ("Initiate_Partial_Write", ServiceKind.DOWNLOAD),
        0x4F: ("Upload_Transfer", ServiceKind.UPLOAD),
        0x50: ("Download_Transfer", ServiceKind.DOWNLOAD),
        0x51: ("Clear_File", ServiceKind.DOWNLOAD),
    },
}
# Logix tag services, on a symbolic path or the symbol classes.
TAG_SERVICES: dict[int, tuple[str, ServiceKind]] = {
    0x4C: ("Read_Tag", ServiceKind.READ),
    0x4D: ("Write_Tag", ServiceKind.WRITE),
    0x4E: ("Read_Modify_Write_Tag", ServiceKind.WRITE),
    0x52: ("Read_Tag_Fragmented", ServiceKind.READ),
    0x53: ("Write_Tag_Fragmented", ServiceKind.WRITE),
}

# ODVA-assigned identities this codec names. Anything else is shown by number.
VENDORS: dict[int, str] = {1: "Rockwell Automation/Allen-Bradley", 47: "OMRON"}
DEVICE_TYPES: dict[int, str] = {
    0x00: "Generic device",
    0x02: "AC drive",
    0x07: "General purpose discrete I/O",
    0x0C: "Communications adapter",
    0x0E: "Programmable logic controller",
    0x18: "Human-machine interface",
    0x2B: "Generic device (keyable)",
}
DEVICE_TYPE_PLC = 0x0E


@dataclass(frozen=True, slots=True)
class CipRequest:
    service: int
    class_id: int | None = None
    instance: int | None = None
    attribute: int | None = None
    symbol: str | None = None
    name: str = ""
    kind: ServiceKind = ServiceKind.OTHER

    @property
    def target(self) -> str:
        """The object addressed, the way an analyst reads it."""
        if self.symbol is not None:
            return f"tag {self.symbol}"
        parts = []
        if self.class_id is not None:
            parts.append(f"class 0x{self.class_id:02X}")
        if self.instance is not None:
            parts.append(f"instance {self.instance}")
        if self.attribute is not None:
            parts.append(f"attribute {self.attribute}")
        return ", ".join(parts)


@dataclass(frozen=True, slots=True)
class Identity:
    """What a ListIdentity reply says about the device."""

    vendor_id: int
    device_type: int
    product_code: int
    revision: str
    serial: str
    product_name: str

    @property
    def vendor(self) -> str:
        return VENDORS.get(self.vendor_id, f"CIP vendor {self.vendor_id}")

    @property
    def device(self) -> str:
        return DEVICE_TYPES.get(self.device_type, f"device type 0x{self.device_type:02X}")


@dataclass(frozen=True, slots=True)
class Message:
    """One encapsulation message and what it carries."""

    command: int
    session: int
    status: int
    requests: tuple[CipRequest, ...] = ()
    identity: Identity | None = None
    io: bool = False  # connected (implicit) data, or CIP replies
    # A discovery command carries a body only in the device's answer: the
    # request is the bare header.
    reply: bool = False

    @property
    def name(self) -> str:
        return COMMANDS.get(self.command, f"Command 0x{self.command:04X}")

    @property
    def discovery(self) -> bool:
        return self.command in DISCOVERY_COMMANDS


# ---------------------------------------------------------------------------
# CIP
# ---------------------------------------------------------------------------
def _path(data: bytes) -> tuple[int | None, int | None, int | None, str | None]:
    """Class, instance, attribute and symbol from an EPATH. Stops at anything unknown."""
    class_id = instance = attribute = None
    symbol = None
    offset = 0
    while offset < len(data):
        segment = data[offset]
        if segment & 0xE0 == 0x20:  # logical segment
            logical, size = (segment >> 2) & 0x07, segment & 0x03
            if size == 0 and offset + 2 <= len(data):
                value, offset = data[offset + 1], offset + 2
            elif size == 1 and offset + 4 <= len(data):
                value, offset = struct.unpack_from("<H", data, offset + 2)[0], offset + 4
            elif size == 2 and offset + 6 <= len(data):
                value, offset = struct.unpack_from("<I", data, offset + 2)[0], offset + 6
            else:
                break
            if logical == 0:
                class_id = value
            elif logical == 1:
                instance = value
            elif logical == 4:
                attribute = value
        elif segment == 0x91 and offset + 2 <= len(data):  # ANSI extended symbol
            size = data[offset + 1]
            raw = data[offset + 2 : offset + 2 + size]
            text = raw.decode("latin-1", errors="replace")
            symbol = (symbol + "." if symbol else "") + _printable(text)
            offset += 2 + size + (size % 2)
        else:
            break
    return class_id, instance, attribute, symbol


def _printable(text: str) -> str:
    return "".join(ch if ch.isprintable() else "?" for ch in text)[:MAX_NAME]


def _classify(service: int, class_id: int | None, symbol: str | None) -> tuple[str, ServiceKind]:
    if service in COMMON_SERVICES:
        return COMMON_SERVICES[service]
    if (symbol is not None or class_id in SYMBOL_CLASSES) and service in TAG_SERVICES:
        return TAG_SERVICES[service]
    if class_id is not None and service in CLASS_SERVICES.get(class_id, {}):
        return CLASS_SERVICES[class_id][service]
    return f"Service 0x{service:02X}", ServiceKind.OTHER


def parse_cip(data: bytes, depth: int = 0) -> list[CipRequest]:
    """The CIP requests in a message, wrapped ones included. Replies give nothing."""
    if len(data) < 2 or data[0] & 0x80 or depth > MAX_DEPTH:
        return []
    service, words = data[0], data[1]
    path_end = 2 + 2 * words
    if path_end > len(data):
        return []
    class_id, instance, attribute, symbol = _path(data[2:path_end])
    name, kind = _classify(service, class_id, symbol)
    request = CipRequest(service, class_id, instance, attribute, symbol, name, kind)
    body = data[path_end:]
    if service == SERVICE_MULTIPLE and class_id in (CLASS_MESSAGE_ROUTER, None):
        return [request, *_multiple(body, depth)]
    if service == SERVICE_UNCONNECTED_SEND and class_id == CLASS_CONNECTION_MANAGER:
        return [request, *_unconnected_send(body, depth)]
    return [request]


def _multiple(body: bytes, depth: int) -> list[CipRequest]:
    if len(body) < 2:
        return []
    count = min(struct.unpack_from("<H", body)[0], MAX_SERVICES)
    if len(body) < 2 + 2 * count:
        return []
    offsets = struct.unpack_from(f"<{count}H", body, 2)
    out: list[CipRequest] = []
    for index, start in enumerate(offsets):
        end = offsets[index + 1] if index + 1 < count else len(body)
        if 2 <= start < end <= len(body):
            out += parse_cip(body[start:end], depth + 1)
    return out


def _unconnected_send(body: bytes, depth: int) -> list[CipRequest]:
    # priority/tick(1) timeout ticks(1) message size(2) message, then the route
    if len(body) < 4:
        return []
    size = struct.unpack_from("<H", body, 2)[0]
    return parse_cip(body[4 : 4 + size], depth + 1)


# ---------------------------------------------------------------------------
# encapsulation and the common packet format
# ---------------------------------------------------------------------------
def _items(data: bytes) -> list[tuple[int, bytes]]:
    if len(data) < 2:
        return []
    count = min(struct.unpack_from("<H", data)[0], MAX_ITEMS)
    items: list[tuple[int, bytes]] = []
    offset = 2
    for _ in range(count):
        if offset + 4 > len(data):
            break
        item_type, size = struct.unpack_from("<HH", data, offset)
        items.append((item_type, data[offset + 4 : offset + 4 + size]))
        offset += 4 + size
    return items


def parse_identity(item: bytes) -> Identity | None:
    """A ListIdentity reply's CIP Identity item (type 0x000C)."""
    # version(2) socket address(16) vendor(2) type(2) product(2) revision(2)
    # status(2) serial(4) name length(1) name, then state(1)
    if len(item) < 33:
        return None
    vendor, device_type, product = struct.unpack_from("<HHH", item, 18)
    major, minor = item[24], item[25]
    serial = struct.unpack_from("<I", item, 28)[0]
    size = item[32]
    name = item[33 : 33 + size].decode("latin-1", errors="replace")
    return Identity(vendor, device_type, product, f"{major}.{minor}", f"0x{serial:08X}", _printable(name).strip())


def _one(data: bytes) -> tuple[Message | None, int]:
    if len(data) < HEADER_SIZE:
        return None, 0
    command, length, session, status = struct.unpack_from("<HHII", data)
    if command not in COMMANDS or HEADER_SIZE + length > len(data):
        return None, 0
    body = data[HEADER_SIZE : HEADER_SIZE + length]
    requests: list[CipRequest] = []
    identity = None
    io = False
    if command in (SEND_RR_DATA, SEND_UNIT_DATA) and len(body) >= 6:
        for item_type, item in _items(body[6:]):  # interface handle(4), timeout(2)
            if item_type == ITEM_UNCONNECTED_DATA:
                found = parse_cip(item)
                io = io or not found
                requests += found
            elif item_type == ITEM_CONNECTED_DATA:
                found = parse_cip(item[2:])  # after the sequence count
                io = io or not found
                requests += found
    elif command == LIST_IDENTITY:
        for item_type, item in _items(body):
            if item_type == ITEM_IDENTITY:
                identity = parse_identity(item)
                break
    reply = command in DISCOVERY_COMMANDS and length > 0
    return Message(command, session, status, tuple(requests), identity, io, reply), HEADER_SIZE + length


def parse_messages(payload: bytes) -> list[Message]:
    """Every encapsulation message at the start of a TCP or UDP 44818 payload."""
    out: list[Message] = []
    offset = 0
    while offset < len(payload) and len(out) < MAX_MESSAGES:
        message, used = _one(payload[offset:])
        if message is None:
            break
        out.append(message)
        offset += used
    return out


def is_io(payload: bytes) -> bool:
    """True when a UDP 2222 payload is CPF-framed implicit I/O (a sequenced address item first)."""
    items = _items(payload)
    return bool(items) and items[0][0] == 0x8002


# ---------------------------------------------------------------------------
# building messages: the probe, the lab capture and the tests
# ---------------------------------------------------------------------------
def encapsulate(command: int, body: bytes = b"", session: int = 0, status: int = 0) -> bytes:
    return struct.pack("<HHII8sI", command, len(body), session, status, b"pyscan\x00\x00", 0) + body


def build_list_identity() -> bytes:
    """A ListIdentity request: read-only, the same one every engineering tool sends."""
    return encapsulate(LIST_IDENTITY)


def build_path(class_id: int, instance: int | None = None, attribute: int | None = None) -> bytes:
    path = bytes([0x20, class_id]) if class_id <= 0xFF else b"\x21\x00" + struct.pack("<H", class_id)
    if instance is not None:
        path += bytes([0x24, instance]) if instance <= 0xFF else b"\x25\x00" + struct.pack("<H", instance)
    if attribute is not None:
        path += bytes([0x30, attribute])
    return path


def build_symbol_path(tag: str) -> bytes:
    raw = tag.encode("ascii")
    return bytes([0x91, len(raw)]) + raw + (b"\x00" if len(raw) % 2 else b"")


def build_request(service: int, path: bytes, data: bytes = b"") -> bytes:
    if len(path) % 2:
        path += b"\x00"
    return bytes([service, len(path) // 2]) + path + data


def build_send_rr_data(cip: bytes, session: int = 0x1234) -> bytes:
    """An unconnected explicit message: SendRRData with a null address and the request."""
    cpf = struct.pack("<HHHHH", 2, 0x0000, 0, ITEM_UNCONNECTED_DATA, len(cip)) + cip
    return encapsulate(SEND_RR_DATA, struct.pack("<IH", 0, 0) + cpf, session=session)


def build_identity_reply(identity: Identity, address: bytes = b"\x0a\x0a\x32\x05") -> bytes:
    name = identity.product_name.encode("latin-1")
    major, minor = (int(part) for part in identity.revision.split("."))
    item = (
        struct.pack("<H", 1)
        + struct.pack(">HH4s8s", 2, 44818, address, b"\x00" * 8)
        + struct.pack("<HHHBBHI", identity.vendor_id, identity.device_type, identity.product_code, major, minor,
                      0x0030, int(identity.serial, 16))
        + bytes([len(name)]) + name + b"\x03"
    )
    return encapsulate(LIST_IDENTITY, struct.pack("<HHH", 1, ITEM_IDENTITY, len(item)) + item)


def describe(identity: Identity | None) -> str | None:
    """A banner from a ListIdentity reply."""
    if identity is None:
        return None
    name = identity.product_name or identity.device
    return f"EtherNet/IP {identity.vendor} {name} rev {identity.revision}"
