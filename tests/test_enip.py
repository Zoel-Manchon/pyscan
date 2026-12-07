"""The EtherNet/IP and CIP codec: messages built from the ODVA field layout, then broken."""

from __future__ import annotations

import random
import struct

import pytest

from pyscan.domain import enip

IDENTITY = enip.Identity(
    vendor_id=1, device_type=0x0E, product_code=55, revision="20.11",
    serial="0x00C0FFEE", product_name="1756-L81E/B",
)


def test_list_identity_is_a_bare_header():
    request = enip.build_list_identity()
    assert len(request) == enip.HEADER_SIZE
    assert struct.unpack_from("<H", request)[0] == enip.LIST_IDENTITY
    [message] = enip.parse_messages(request)
    assert message.discovery
    assert not message.reply
    assert message.name == "ListIdentity"


def test_a_list_identity_reply_gives_the_device_identity():
    [message] = enip.parse_messages(enip.build_identity_reply(IDENTITY))
    assert message.reply
    assert message.identity == IDENTITY
    assert message.identity.vendor == "Rockwell Automation/Allen-Bradley"
    assert message.identity.device == "Programmable logic controller"
    assert enip.describe(message.identity) == "EtherNet/IP Rockwell Automation/Allen-Bradley 1756-L81E/B rev 20.11"


def test_an_unlisted_vendor_and_type_are_shown_by_number():
    other = enip.Identity(999, 0x99, 1, "1.0", "0x00000001", "")
    assert other.vendor == "CIP vendor 999"
    assert other.device == "device type 0x99"
    assert enip.describe(other) == "EtherNet/IP CIP vendor 999 device type 0x99 rev 1.0"
    assert enip.describe(None) is None


def test_a_device_name_is_cut_and_made_printable():
    hostile = enip.Identity(1, 0x0E, 1, "1.1", "0x00000002", "PLC\x1b[31m\x00" + "A" * 200)
    [message] = enip.parse_messages(enip.build_identity_reply(hostile))
    assert message.identity is not None
    name = message.identity.product_name
    assert len(name) <= enip.MAX_NAME
    assert all(ch.isprintable() for ch in name)


def _request(service: int, path: bytes, data: bytes = b"") -> list[enip.CipRequest]:
    [message] = enip.parse_messages(enip.build_send_rr_data(enip.build_request(service, path, data)))
    return list(message.requests)


def test_a_symbolic_write_tag_is_a_write_on_that_tag():
    [request] = _request(0x4D, enip.build_symbol_path("Pump1.Speed"), b"\xc4\x00\x01\x00\x00\x00\x00\x00")
    assert request.name == "Write_Tag"
    assert request.kind is enip.ServiceKind.WRITE
    assert request.target == "tag Pump1.Speed"


def test_a_read_tag_is_a_read():
    [request] = _request(0x4C, enip.build_symbol_path("Tank_Level"), b"\x01\x00")
    assert (request.name, request.kind) == ("Read_Tag", enip.ServiceKind.READ)


@pytest.mark.parametrize(
    ("service", "path", "name", "kind"),
    [
        (0x10, enip.build_path(0x01, 1, 7), "Set_Attribute_Single", enip.ServiceKind.SET_ATTRIBUTE),
        (0x05, enip.build_path(0x01, 1), "Reset", enip.ServiceKind.RESET),
        (0x07, enip.build_path(0x8E, 1), "Stop", enip.ServiceKind.MODE),
        (0x06, enip.build_path(0x8E, 1), "Start", enip.ServiceKind.MODE),
        (0x4C, enip.build_path(enip.CLASS_FILE, 1), "Initiate_Download", enip.ServiceKind.DOWNLOAD),
        (0x4B, enip.build_path(enip.CLASS_FILE, 1), "Initiate_Upload", enip.ServiceKind.UPLOAD),
        (0x0E, enip.build_path(0x01, 1, 1), "Get_Attribute_Single", enip.ServiceKind.READ),
        (0x54, enip.build_path(enip.CLASS_CONNECTION_MANAGER, 1), "Forward_Open", enip.ServiceKind.SESSION),
        (0x77, enip.build_path(0x01, 1), "Service 0x77", enip.ServiceKind.OTHER),
    ],
)
def test_services_are_classified_by_what_they_do(service, path, name, kind):
    [request] = _request(service, path)
    assert (request.name, request.kind) == (name, kind)


def test_the_same_service_code_means_different_things_on_different_classes():
    # 0x4C is Read_Tag on a symbol and Initiate_Download on the File object.
    [tag] = _request(0x4C, enip.build_symbol_path("X"))
    [file] = _request(0x4C, enip.build_path(enip.CLASS_FILE, 1))
    assert tag.kind is enip.ServiceKind.READ
    assert file.kind is enip.ServiceKind.DOWNLOAD


def test_sixteen_bit_class_and_instance_paths_are_read():
    [request] = _request(0x0E, enip.build_path(0x1234, 0x0300, 2))
    assert (request.class_id, request.instance, request.attribute) == (0x1234, 0x0300, 2)
    assert request.target == "class 0x1234, instance 768, attribute 2"


def _multiple(*requests: bytes) -> bytes:
    offsets, body = [], b""
    start = 2 + 2 * len(requests)
    for request in requests:
        offsets.append(start + len(body))
        body += request
    data = struct.pack(f"<H{len(requests)}H", len(requests), *offsets) + body
    return enip.build_request(enip.SERVICE_MULTIPLE, enip.build_path(enip.CLASS_MESSAGE_ROUTER, 1), data)


def test_requests_bundled_in_a_multiple_service_packet_are_all_seen():
    bundle = _multiple(
        enip.build_request(0x4C, enip.build_symbol_path("A"), b"\x01\x00"),
        enip.build_request(0x4D, enip.build_symbol_path("B"), b"\xc4\x00\x01\x00\x01\x00\x00\x00"),
    )
    requests = _request_raw(bundle)
    assert [r.name for r in requests] == ["Multiple_Service_Packet", "Read_Tag", "Write_Tag"]


def _request_raw(cip: bytes) -> list[enip.CipRequest]:
    [message] = enip.parse_messages(enip.build_send_rr_data(cip))
    return list(message.requests)


def test_a_request_routed_through_unconnected_send_is_opened():
    inner = enip.build_request(0x07, enip.build_path(0x8E, 1))
    wrapper = enip.build_request(
        enip.SERVICE_UNCONNECTED_SEND,
        enip.build_path(enip.CLASS_CONNECTION_MANAGER, 1),
        bytes([0x0A, 0xF0]) + struct.pack("<H", len(inner)) + inner + b"\x01\x00\x01\x00",
    )
    assert [r.name for r in _request_raw(wrapper)] == ["Unconnected_Send", "Stop"]


def test_nesting_is_bounded():
    cip = enip.build_request(0x07, enip.build_path(0x8E, 1))
    for _ in range(enip.MAX_DEPTH + 3):
        cip = _multiple(cip)
    names = [r.name for r in _request_raw(cip)]
    assert names.count("Stop") == 0
    assert len(names) == enip.MAX_DEPTH + 1


def test_a_cip_reply_is_not_a_request():
    reply = bytes([0x4D | 0x80, 0x00, 0x00, 0x00])
    [message] = enip.parse_messages(enip.build_send_rr_data(reply))
    assert message.requests == ()
    assert message.io


def test_connected_data_after_its_sequence_count_is_read():
    cip = enip.build_request(0x10, enip.build_path(0x01, 1, 7), b"\x01")
    cpf = struct.pack("<HHHI", 2, 0x00A1, 4, 0x11223344) + struct.pack("<HH", 0x00B1, len(cip) + 2)
    payload = enip.encapsulate(enip.SEND_UNIT_DATA, struct.pack("<IH", 0, 0) + cpf + b"\x01\x00" + cip, 7)
    [message] = enip.parse_messages(payload)
    assert [r.kind for r in message.requests] == [enip.ServiceKind.SET_ATTRIBUTE]


def test_implicit_io_is_recognised_by_its_sequenced_address_item():
    io = struct.pack("<HHHII", 2, 0x8002, 8, 1, 99) + struct.pack("<HH", 0x00B1, 4) + b"\x00\x00\x01\x02"
    assert enip.is_io(io)
    assert not enip.is_io(b"")
    assert not enip.is_io(enip.build_list_identity())


def test_an_unknown_command_stops_the_parse():
    assert enip.parse_messages(enip.encapsulate(0x0BAD)) == []


@pytest.mark.parametrize(
    "payload",
    [
        enip.build_list_identity(),
        enip.build_identity_reply(IDENTITY),
        enip.build_send_rr_data(enip.build_request(0x4D, enip.build_symbol_path("Tag"), bytes(8))),
    ],
)
def test_every_truncation_is_refused_or_partial_without_raising(payload: bytes):
    for size in range(len(payload)):
        for message in enip.parse_messages(payload[:size]):
            assert isinstance(message, enip.Message)


def test_random_bytes_never_raise():
    rng = random.Random(44818)
    for _ in range(3000):
        size = rng.randrange(0, 96)
        noise = bytes(rng.randrange(256) for _ in range(size))
        if rng.random() < 0.5 and size >= 4:
            # a plausible header, to get past the first checks
            command = rng.choice(list(enip.COMMANDS))
            noise = struct.pack("<HH", command, max(0, size - enip.HEADER_SIZE)) + noise[4:]
        assert isinstance(enip.parse_messages(noise), list)
        assert isinstance(enip.parse_cip(noise), list)
        assert enip.parse_identity(noise) is None or len(noise) >= 33


def test_random_corruption_of_valid_messages_never_raises():
    rng = random.Random(2222)
    samples = [
        enip.build_identity_reply(IDENTITY),
        enip.build_send_rr_data(_multiple(enip.build_request(0x4D, enip.build_symbol_path("A"), bytes(8)))),
    ]
    for _ in range(2000):
        broken = bytearray(rng.choice(samples))
        for _ in range(rng.randrange(1, 5)):
            broken[rng.randrange(len(broken))] = rng.randrange(256)
        assert isinstance(enip.parse_messages(bytes(broken)), list)


def test_the_message_count_per_payload_is_bounded():
    payload = enip.build_list_identity() * (enip.MAX_MESSAGES + 4)
    assert len(enip.parse_messages(payload)) == enip.MAX_MESSAGES
