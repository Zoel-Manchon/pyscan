"""Pure DNP3 codec (IEEE 1815): link, transport and application layers. No I/O.

DNP3 is how much of North America's electric and water SCADA talks: a master
station polls outstations on TCP (or UDP) port 20000. A message has three
layers, and a detector has to peel all three to know what is being asked:

    link layer       0x05 0x64 | length | control | destination | source | CRC
                     then the user data in blocks of up to 16 bytes, each
                     followed by its own CRC
    transport layer  1 byte: FIN, FIR and a sequence number
    application      control byte, function code, then objects
                     (a response adds two bytes of internal indications)

Every CRC is checked. An outstation discards a frame whose CRC is wrong, so
such a frame cannot operate anything, and a detector that believed it would
raise alarms out of noise. Everything here is bounds-checked: on short,
garbled or hostile input the parsers return nothing; they never raise.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

START = b"\x05\x64"
HEADER_SIZE = 10  # start(2) length(1) control(1) destination(2) source(2) CRC(2)
BLOCK = 16  # user data bytes between two CRCs
MAX_FRAMES = 16  # link frames read from one TCP payload, at most

# Link-layer control byte.
DIR = 0x80  # set when the frame comes from the master
PRM = 0x40  # set on a primary (initiating) frame
LINK_USER_DATA = frozenset({3, 4})  # confirmed and unconfirmed user data

# Transport header.
TRANSPORT_FIN = 0x80
TRANSPORT_FIR = 0x40

# Application control byte.
APP_UNS = 0x10

RESPONSE = 129
UNSOLICITED_RESPONSE = 130
AUTHENTICATE_RESPONSE = 131


class FunctionKind(StrEnum):
    """What an application function asks the outstation to do."""

    READ = "read"
    WRITE = "write"  # changes a value or drives an output
    MODE = "mode"  # restarts, starts or stops something, or changes reporting
    FILE = "file"  # file transfer: configuration and firmware move this way
    PROGRAM = "program"  # saves or activates configuration
    OTHER = "other"
    RESPONSE = "response"


FUNCTIONS: dict[int, tuple[str, FunctionKind]] = {
    0: ("Confirm", FunctionKind.OTHER),
    1: ("Read", FunctionKind.READ),
    2: ("Write", FunctionKind.WRITE),
    3: ("Select", FunctionKind.WRITE),
    4: ("Operate", FunctionKind.WRITE),
    5: ("Direct Operate", FunctionKind.WRITE),
    6: ("Direct Operate No Ack", FunctionKind.WRITE),
    7: ("Immediate Freeze", FunctionKind.OTHER),
    8: ("Immediate Freeze No Ack", FunctionKind.OTHER),
    9: ("Freeze and Clear", FunctionKind.WRITE),
    10: ("Freeze and Clear No Ack", FunctionKind.WRITE),
    11: ("Freeze at Time", FunctionKind.OTHER),
    12: ("Freeze at Time No Ack", FunctionKind.OTHER),
    13: ("Cold Restart", FunctionKind.MODE),
    14: ("Warm Restart", FunctionKind.MODE),
    15: ("Initialize Data", FunctionKind.MODE),
    16: ("Initialize Application", FunctionKind.MODE),
    17: ("Start Application", FunctionKind.MODE),
    18: ("Stop Application", FunctionKind.MODE),
    19: ("Save Configuration", FunctionKind.PROGRAM),
    20: ("Enable Unsolicited", FunctionKind.MODE),
    21: ("Disable Unsolicited", FunctionKind.MODE),
    22: ("Assign Class", FunctionKind.WRITE),
    23: ("Delay Measure", FunctionKind.OTHER),
    24: ("Record Current Time", FunctionKind.OTHER),
    25: ("Open File", FunctionKind.FILE),
    26: ("Close File", FunctionKind.FILE),
    27: ("Delete File", FunctionKind.FILE),
    28: ("Get File Info", FunctionKind.FILE),
    29: ("Authenticate File", FunctionKind.FILE),
    30: ("Abort File", FunctionKind.FILE),
    31: ("Activate Configuration", FunctionKind.PROGRAM),
    32: ("Authentication Request", FunctionKind.OTHER),
    33: ("Authentication Request No Ack", FunctionKind.OTHER),
    RESPONSE: ("Response", FunctionKind.RESPONSE),
    UNSOLICITED_RESPONSE: ("Unsolicited Response", FunctionKind.RESPONSE),
    AUTHENTICATE_RESPONSE: ("Authentication Response", FunctionKind.RESPONSE),
}

# The functions the detection rules single out.
OPERATE = frozenset({2, 4, 5, 6})  # Write, Operate, Direct Operate (No Ack)
RESTART = frozenset({13, 14})
STOP_APPLICATION = 18
DISABLE_UNSOLICITED = 21


def crc(data: bytes) -> int:
    """CRC-16/DNP: polynomial 0x3D65, reflected, inverted. Sent low byte first."""
    value = 0
    for byte in data:
        value ^= byte
        for _ in range(8):
            value = (value >> 1) ^ 0xA6BC if value & 1 else value >> 1
    return ~value & 0xFFFF


def _crc_ok(data: bytes, check: bytes) -> bool:
    return len(check) == 2 and crc(data) == check[0] | (check[1] << 8)


@dataclass(frozen=True, slots=True)
class LinkFrame:
    control: int
    destination: int
    source: int
    user_data: bytes

    @property
    def from_master(self) -> bool:
        return bool(self.control & DIR)

    @property
    def primary(self) -> bool:
        return bool(self.control & PRM)

    @property
    def link_function(self) -> int:
        return self.control & 0x0F


@dataclass(frozen=True, slots=True)
class Message:
    """The application layer of one link frame that starts a fragment."""

    function: int
    destination: int  # DNP3 link addresses, not IP addresses
    source: int
    from_master: bool
    unsolicited: bool = False
    iin: int | None = None  # internal indications, on responses

    @property
    def name(self) -> str:
        entry = FUNCTIONS.get(self.function)
        return entry[0] if entry else f"Function {self.function}"

    @property
    def kind(self) -> FunctionKind:
        entry = FUNCTIONS.get(self.function)
        return entry[1] if entry else FunctionKind.OTHER

    @property
    def is_response(self) -> bool:
        return self.kind is FunctionKind.RESPONSE


def _one_frame(data: bytes) -> tuple[LinkFrame | None, int]:
    """Parse the link frame at the start of `data`: (frame, bytes it used), or (None, 0)."""
    if len(data) < HEADER_SIZE or data[:2] != START:
        return None, 0
    length = data[2]
    if length < 5 or not _crc_ok(data[:8], data[8:10]):
        return None, 0
    user_size = length - 5
    blocks = (user_size + BLOCK - 1) // BLOCK
    total = HEADER_SIZE + user_size + 2 * blocks
    if len(data) < total:
        return None, 0
    user = bytearray()
    offset = HEADER_SIZE
    remaining = user_size
    while remaining:
        size = min(BLOCK, remaining)
        block = data[offset : offset + size]
        if not _crc_ok(block, data[offset + size : offset + size + 2]):
            return None, 0
        user += block
        offset += size + 2
        remaining -= size
    frame = LinkFrame(
        control=data[3],
        destination=data[4] | (data[5] << 8),
        source=data[6] | (data[7] << 8),
        user_data=bytes(user),
    )
    return frame, total


def parse_frames(payload: bytes, limit: int = MAX_FRAMES) -> list[LinkFrame]:
    """Every valid link frame at the start of a TCP or UDP payload, in order."""
    frames: list[LinkFrame] = []
    offset = 0
    while offset < len(payload) and len(frames) < limit:
        frame, used = _one_frame(payload[offset:])
        if frame is None:
            break
        frames.append(frame)
        offset += used
    return frames


def _message(frame: LinkFrame) -> Message | None:
    """The application header, when this frame carries the first fragment of one."""
    if frame.link_function not in LINK_USER_DATA or not frame.primary:
        return None
    data = frame.user_data
    if len(data) < 3 or not data[0] & TRANSPORT_FIR:
        return None
    app_control, function = data[1], data[2]
    iin = None
    if function in (RESPONSE, UNSOLICITED_RESPONSE, AUTHENTICATE_RESPONSE):
        if len(data) < 5:
            return None
        iin = (data[3] << 8) | data[4]
    return Message(
        function=function,
        destination=frame.destination,
        source=frame.source,
        from_master=frame.from_master,
        unsolicited=bool(app_control & APP_UNS),
        iin=iin,
    )


def parse_messages(payload: bytes) -> list[Message]:
    """The application messages in a payload: what a detector reads."""
    return [message for frame in parse_frames(payload) if (message := _message(frame)) is not None]


# ---------------------------------------------------------------------------
# building frames: for the lab capture and the tests, never sent to a device
# ---------------------------------------------------------------------------
def build_frame(
    function: int,
    *,
    destination: int = 10,
    source: int = 1,
    from_master: bool = True,
    objects: bytes = b"",
    sequence: int = 0,
) -> bytes:
    """One link frame carrying one complete application fragment."""
    app_control = 0xC0 | (sequence & 0x0F)  # FIR and FIN: a single-fragment message
    app = bytes([app_control, function])
    if function in (RESPONSE, UNSOLICITED_RESPONSE, AUTHENTICATE_RESPONSE):
        app += b"\x00\x00"  # internal indications: all clear
    user = bytes([TRANSPORT_FIN | TRANSPORT_FIR | (sequence & 0x3F)]) + app + objects
    control = (DIR if from_master else 0) | PRM | 4  # unconfirmed user data
    header = START + bytes([5 + len(user), control]) + destination.to_bytes(2, "little") + source.to_bytes(
        2, "little"
    )
    out = bytearray(header + crc(header).to_bytes(2, "little"))
    for start in range(0, len(user), BLOCK):
        block = user[start : start + BLOCK]
        out += block + crc(block).to_bytes(2, "little")
    return bytes(out)
