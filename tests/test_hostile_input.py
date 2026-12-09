"""Every byte parser, fed truncated, oversized and hostile input in one place.

The protocol tests each check their own decoder against their own corner
cases. This file holds the one promise they all make, so that a new decoder
cannot ship without it: whatever arrives off the wire, a parser returns
"not mine" or a partial answer, and never raises. The detection pipeline on
top (rules, inventory, learning, the baseline watcher) makes the same promise.

The corpus is the synthetic plant (Modbus, IEC-104, DNP3, EtherNet/IP), plus
S7comm frames from its own builders. Each frame is cut at every length, has its
length fields set to their maximum, is padded far past any real frame, and is
corrupted at random. Seeds are fixed, so a failure reproduces.
"""

from __future__ import annotations

import contextlib
import gzip
import random
import struct

import pytest

from pyscan.domain import dnp3, enip, iec104, modbus, s7comm, sensor_link, vulns
from pyscan.domain.inventory import Inventory
from pyscan.domain.learned_baseline import Learner, Watcher
from pyscan.domain.ot_detect import Detector
from pyscan.domain.ot_traffic import build_frames, build_normal_frames
from pyscan.domain.packet import LINKTYPE_ETHERNET, LINKTYPE_LINUX_SLL, LINKTYPE_RAW, decode, link_addresses

FRAMES = [frame for _, frame in build_normal_frames() + build_frames()]
PAYLOADS = [p for p in (decode(frame).payload for frame in FRAMES) if p] + [
    s7comm.build_connection_request(),
    s7comm.build_setup_communication(),
    s7comm.build_read_szl(),
    s7comm.build_szl_response("6ES7 315-2EH14-0AB0", (3, 2, 8)),
    modbus.build_device_id_request(),
    iec104.build_testfr_act(),
    enip.build_list_identity(),
]
OVERSIZED = 70_000  # past any length field a real frame can carry


def _parse_payload(payload: bytes) -> None:
    """Every protocol parser over one TCP or UDP payload; none may raise."""
    modbus.read_function_code(payload)
    modbus.parse_response(payload, tid=0)
    iec104.parse_response(payload)
    iec104.parse_apdus(payload)
    s7comm.parse_job(payload)
    s7comm.parse_szl(payload)
    s7comm.is_connection_confirm(payload)
    s7comm.is_s7_response(payload)
    dnp3.parse_messages(payload)
    enip.parse_messages(payload)
    enip.parse_cip(payload)
    enip.parse_identity(payload)
    enip.is_io(payload)


def _maxed(payload: bytes) -> list[bytes]:
    """The payload with each protocol's length field set as large as it goes."""
    out = []
    if len(payload) >= 6:  # Modbus MBAP length
        out.append(payload[:4] + b"\xff\xff" + payload[6:])
    if len(payload) >= 2:  # IEC-104 APDU length
        out.append(payload[:1] + b"\xff" + payload[2:])
    if len(payload) >= 4:  # TPKT length (S7comm), EtherNet/IP encapsulation length
        out.append(payload[:2] + b"\xff\xff" + payload[4:])
    if len(payload) >= 3:  # DNP3 link length
        out.append(payload[:2] + b"\xff" + payload[3:])
    return out


def _mutations(data: bytes, rng: random.Random, count: int) -> list[bytes]:
    out = []
    for _ in range(count):
        mutated = bytearray(data)
        for _ in range(rng.randint(1, 4)):
            if mutated:
                mutated[rng.randrange(len(mutated))] = rng.randrange(256)
        out.append(bytes(mutated))
    return out


def test_the_corpus_covers_every_protocol():
    ports = {port for p in (decode(frame) for frame in FRAMES) for port in (p.sport, p.dport)}
    assert {502, 2404, 20000, 44818} <= ports
    assert any(s7comm.parse_job(p) for p in PAYLOADS)


@pytest.mark.parametrize("linktype",[LINKTYPE_ETHERNET, LINKTYPE_LINUX_SLL, LINKTYPE_RAW])
def test_every_truncation_of_every_frame_decodes_without_raising(linktype):
    for frame in FRAMES:
        for cut in range(len(frame) + 1):
            decode(frame[:cut], linktype)
            link_addresses(frame[:cut], linktype)


def test_every_truncation_of_every_payload_parses_without_raising():
    for payload in PAYLOADS:
        for cut in range(len(payload) + 1):
            _parse_payload(payload[:cut])


def test_maxed_length_fields_and_oversized_payloads_parse_without_raising():
    for payload in PAYLOADS:
        for hostile in _maxed(payload):
            _parse_payload(hostile)
        _parse_payload(payload + b"\x00" * OVERSIZED)
        _parse_payload(payload * (OVERSIZED // max(len(payload), 1)))
    for frame in FRAMES:
        decode(frame + b"\xff" * OVERSIZED)


def test_random_bytes_and_corrupted_frames_never_raise():
    rng = random.Random(0x0DAC)
    for _ in range(3000):
        junk = rng.randbytes(rng.randrange(0, 600))
        decode(junk)
        _parse_payload(junk)
    for payload in PAYLOADS:
        for hostile in _mutations(payload, rng, 25):
            _parse_payload(hostile)
    for frame in FRAMES:
        for hostile in _mutations(frame, rng, 10):
            decode(hostile)


def test_the_detection_pipeline_survives_hostile_frames():
    """Rules, inventory, learning and the baseline watcher, on garbage."""
    learner = Learner()
    for frame in FRAMES:
        learner.observe(decode(frame))
    watcher = Watcher(learner.matrix())
    detector = Detector()
    inventory = Inventory()

    rng = random.Random(0x1C5)
    hostile = [frame[:cut] for frame in FRAMES[:40] for cut in range(0, len(frame), 7)]
    hostile += [h for frame in FRAMES for h in _mutations(frame, rng, 3)]
    hostile += [rng.randbytes(rng.randrange(14, 400)) for _ in range(500)]
    for frame in hostile:
        packet = decode(frame)
        detector.feed(packet)
        inventory.observe(packet, link_addresses(frame))
        learner.observe(packet)
        watcher.feed(packet)
    assert detector.packets >= 0  # reached the end: nothing raised


def test_the_sensor_link_refuses_hostile_frames_with_its_own_error_only():
    with pytest.raises(sensor_link.LinkError):
        sensor_link.body_length(struct.pack(">I", 0xFFFFFFFF), sensor_link.MAX_FRAME)
    with pytest.raises(sensor_link.LinkError):
        sensor_link.body_length(b"\x00\x00", sensor_link.MAX_FRAME)
    with pytest.raises(sensor_link.LinkError):
        sensor_link.body_length(struct.pack(">I", 0), sensor_link.MAX_FRAME)

    rng = random.Random(0x5E50)
    good = sensor_link.encode(sensor_link.ack(7))[sensor_link.HEADER.size :]
    bodies = [good[:cut] for cut in range(len(good))]
    bodies += _mutations(good, rng, 200)
    bodies += [rng.randbytes(rng.randrange(1, 300)) for _ in range(300)]
    bodies += [b"[" * 100_000, b'{"type":"ack","seq":' + b"9" * 5000 + b"}", b"\xff\xfe\x00"]
    for body in bodies:
        with contextlib.suppress(sensor_link.LinkError):
            sensor_link.read_ack(sensor_link.decode(body, frozenset({"ack"})))


def test_fleet_messages_refuse_hostile_bodies_with_their_own_error_only():
    """The console's command, the sensor's answer and the richer heartbeat: every mutation reads or is refused."""
    rng = random.Random(0xF1EE7)
    samples = [
        (sensor_link.command(3, "filter", "tcp port 502"), "command", sensor_link.read_command),
        (sensor_link.command(4, "pause"), "command", sensor_link.read_command),
        (sensor_link.done(3, False, "no such interface"), "done", sensor_link.read_done),
        (sensor_link.heartbeat(sensor_link.Status(True, 10, 0, 0, capture_dropped=2, paused=True, bpf="udp")),
         "heartbeat", sensor_link.read_heartbeat),
    ]
    for message, kind, reader in samples:
        good = sensor_link.encode(message)[sensor_link.HEADER.size :]
        assert reader(sensor_link.decode(good, frozenset({kind}))) is not None
        bodies = [good[:cut] for cut in range(len(good))]
        bodies += _mutations(good, rng, 300)
        bodies += [rng.randbytes(rng.randrange(1, 200)) for _ in range(200)]
        for body in bodies:
            with contextlib.suppress(sensor_link.LinkError):
                reader(sensor_link.decode(body, frozenset({kind})))
    for hostile in ({"type": "command", "request": 1, "action": "filter", "bpf": "tcp\x00"},
                    {"type": "command", "request": 1, "action": "filter", "bpf": "a" * 501},
                    {"type": "command", "request": 1, "action": "filter", "bpf": "port 1\nrm"},
                    {"type": "command", "request": 1, "action": "format-disk"},
                    {"type": "command", "request": True, "action": "pause"},
                    {"type": "command", "request": 0, "action": "pause"},
                    {"type": "done", "request": 1, "ok": "yes"},
                    {"type": "heartbeat", "status": {"capturing": True, "frames": 1, "spooled": 0, "dropped": 0,
                                                     "capture_dropped": -1}}):
        reader = {"command": sensor_link.read_command, "done": sensor_link.read_done,
                  "heartbeat": sensor_link.read_heartbeat}[str(hostile["type"])]
        with pytest.raises(sensor_link.LinkError):
            reader(hostile)


def test_a_feed_refuses_bombs_and_garbage_with_its_own_error_only():
    bomb = gzip.compress(b"\x00" * (4 * 1024**2))
    with pytest.raises(vulns.FeedError):
        vulns.decode(bomb, limit=1024**2)
    with pytest.raises(vulns.FeedError):
        vulns.decode(b"x" * 2048, limit=1024)

    rng = random.Random(0xFEED)
    samples = [rng.randbytes(rng.randrange(0, 400)) for _ in range(300)]
    samples += [b"\x1f\x8b" + rng.randbytes(64) for _ in range(50)]
    samples += [b"[" * 100_000, b'{"vulnerabilities": 5}', b'{"vulnerabilities": [1, "x", null]}']
    for raw in samples:
        with contextlib.suppress(vulns.FeedError):
            vulns.read_feed(vulns.decode(raw))
