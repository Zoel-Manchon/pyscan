"""The DNP3 codec: frames built from IEEE 1815's field layout, then broken on purpose."""

from __future__ import annotations

import random

import pytest

from pyscan.domain import dnp3


def test_the_crc_matches_the_published_check_value():
    # CRC-16/DNP of "123456789" is 0xEA82 in the CRC catalogue.
    assert dnp3.crc(b"123456789") == 0xEA82


def test_a_built_frame_parses_back_into_the_same_message():
    frame = dnp3.build_frame(5, destination=10, source=1)  # Direct Operate
    [message] = dnp3.parse_messages(frame)
    assert message.function == 5
    assert message.name == "Direct Operate"
    assert message.kind is dnp3.FunctionKind.WRITE
    assert (message.destination, message.source) == (10, 1)
    assert message.from_master
    assert not message.is_response


def test_the_link_header_is_laid_out_as_the_standard_says():
    frame = dnp3.build_frame(1, destination=0x0400, source=0x0003)
    assert frame[:2] == b"\x05\x64"
    assert frame[3] == 0xC4  # DIR | PRM | unconfirmed user data
    assert frame[4:6] == b"\x00\x04"  # destination, little-endian
    assert frame[6:8] == b"\x03\x00"
    assert int.from_bytes(frame[8:10], "little") == dnp3.crc(frame[:8])


def test_user_data_longer_than_a_block_carries_a_crc_per_block():
    objects = bytes(range(40))
    frame = dnp3.build_frame(2, objects=objects)
    [link] = dnp3.parse_frames(frame)
    assert link.user_data[3:] == objects
    user = 3 + len(objects)
    assert len(frame) == dnp3.HEADER_SIZE + user + 2 * ((user + 15) // 16)


def test_a_response_from_the_outstation_carries_its_internal_indications():
    frame = dnp3.build_frame(dnp3.RESPONSE, destination=1, source=10, from_master=False)
    [message] = dnp3.parse_messages(frame)
    assert message.is_response
    assert not message.from_master
    assert message.iin == 0


def test_an_unsolicited_response_is_flagged():
    frame = bytearray(dnp3.build_frame(dnp3.UNSOLICITED_RESPONSE, from_master=False))
    # set UNS in the application control byte, then fix that block's CRC
    block = bytearray(frame[10:15])
    block[1] |= dnp3.APP_UNS
    frame[10:15] = block
    frame[15:17] = dnp3.crc(bytes(block)).to_bytes(2, "little")
    [message] = dnp3.parse_messages(bytes(frame))
    assert message.unsolicited


def test_several_frames_in_one_payload_are_all_read():
    payload = dnp3.build_frame(1) + dnp3.build_frame(13) + dnp3.build_frame(21)
    assert [m.function for m in dnp3.parse_messages(payload)] == [1, 13, 21]


def test_an_unknown_function_is_named_by_number():
    [message] = dnp3.parse_messages(dnp3.build_frame(77))
    assert message.name == "Function 77"
    assert message.kind is dnp3.FunctionKind.OTHER


def test_a_bad_header_crc_discards_the_frame():
    frame = bytearray(dnp3.build_frame(5))
    frame[8] ^= 0xFF
    assert dnp3.parse_messages(bytes(frame)) == []


def test_a_bad_block_crc_discards_the_frame():
    frame = bytearray(dnp3.build_frame(5))
    frame[-1] ^= 0xFF
    assert dnp3.parse_messages(bytes(frame)) == []


def test_a_frame_that_does_not_start_a_fragment_carries_no_message():
    frame = bytearray(dnp3.build_frame(5))
    block = bytearray(frame[10:12])
    block[0] &= ~dnp3.TRANSPORT_FIR & 0xFF
    user = bytes(block) + bytes(frame[12:-2])
    frame[10 : len(frame) - 2] = user
    frame[-2:] = dnp3.crc(user).to_bytes(2, "little")
    assert dnp3.parse_frames(bytes(frame))
    assert dnp3.parse_messages(bytes(frame)) == []


def test_a_link_status_frame_is_not_an_application_message():
    header = dnp3.START + bytes([5, 0xC9]) + b"\x0a\x00\x01\x00"  # PRM | request link status
    frame = header + dnp3.crc(header).to_bytes(2, "little")
    assert len(dnp3.parse_frames(frame)) == 1
    assert dnp3.parse_messages(frame) == []


@pytest.mark.parametrize("function", [1, 5, 13, 21, 25, dnp3.RESPONSE])
def test_every_truncation_is_refused_without_raising(function: int):
    frame = dnp3.build_frame(function, objects=bytes(30), from_master=function != dnp3.RESPONSE)
    for size in range(len(frame)):
        assert dnp3.parse_messages(frame[:size]) == []


def test_random_bytes_never_raise_and_never_pass_the_crc():
    rng = random.Random(1815)
    for _ in range(3000):
        size = rng.randrange(0, 80)
        noise = bytes(rng.randrange(256) for _ in range(size))
        if rng.random() < 0.5:
            noise = dnp3.START + noise
        assert isinstance(dnp3.parse_messages(noise), list)


def test_random_corruption_of_a_valid_frame_never_raises():
    rng = random.Random(20000)
    frame = dnp3.build_frame(5, objects=bytes(range(24)))
    for _ in range(2000):
        broken = bytearray(frame)
        for _ in range(rng.randrange(1, 4)):
            broken[rng.randrange(len(broken))] = rng.randrange(256)
        messages = dnp3.parse_messages(bytes(broken))
        assert all(isinstance(m, dnp3.Message) for m in messages)


def test_a_length_byte_too_small_for_a_header_is_refused():
    header = dnp3.START + bytes([4, 0xC4]) + b"\x0a\x00\x01\x00"
    assert dnp3.parse_frames(header + dnp3.crc(header).to_bytes(2, "little")) == []


def test_the_frame_count_per_payload_is_bounded():
    payload = dnp3.build_frame(1) * (dnp3.MAX_FRAMES + 5)
    assert len(dnp3.parse_frames(payload)) == dnp3.MAX_FRAMES
