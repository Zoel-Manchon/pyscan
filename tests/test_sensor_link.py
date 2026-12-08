"""The sensor link's language: every message a peer can send, built, read back, and broken.

All pure: no sockets. The fuzz tests feed truncated, random and hostile
frames to the readers and require one thing of each: LinkError or a value,
never another exception.
"""

from __future__ import annotations

import contextlib
import json
import random
import struct

import pytest

from pyscan.domain import ot_traffic, sensor_link
from pyscan.domain.inventory import Change, ChangeKind, Inventory, Sighting
from pyscan.domain.learned_baseline import Learner
from pyscan.domain.ot_detect import Alert, Severity
from pyscan.domain.packet import LINKTYPE_ETHERNET, decode
from pyscan.domain.sensor_link import (
    CONSOLE_MESSAGES,
    SENSOR_MESSAGES,
    EnrollmentToken,
    LinkError,
    Status,
)

ALERT = Alert(1_700_000_000.5, Severity.CRITICAL, "10.10.30.66", "10.10.30.10", "Modbus", "Write Single Coil",
              "T0855", "Isolate the source", "deviation", ("10.10.30.66", "10.10.30.10", "Modbus", "write"))
SIGHTING = Sighting("10.10.30.10", 1.0, 9.0, frozenset({"Modbus"}), frozenset({"10.10.30.20"}), "PLC",
                    "Answers Modbus requests on its server port", "00:1d:9c:00:00:01", "Rockwell Automation",
                    {"vendor": "Schneider", "product": "M340", "firmware": "3.1", "serial": None,
                     "source": "Modbus device identification"})
CHANGE = Change(5.0, ChangeKind.NEW_PROTOCOL, "10.10.30.10", "Now speaks S7comm", "S7comm", None, "S7comm")
TOKEN = EnrollmentToken("console.plant.example", 8765, "ab" * 32, 7, "s" * 43)


def frame_of(message: dict[str, object]) -> bytes:
    return sensor_link.encode(message)


def read(frame: bytes, expected: frozenset[str] = SENSOR_MESSAGES) -> dict[str, object]:
    length = sensor_link.body_length(frame[:4], sensor_link.MAX_FRAME)
    return sensor_link.decode(frame[4:4 + length], expected)


# -- framing ------------------------------------------------------------------
def test_a_frame_is_a_length_and_one_json_object() -> None:
    frame = frame_of({"type": "ack", "seq": 4})
    (length,) = struct.unpack(">I", frame[:4])
    assert length == len(frame) - 4
    assert read(frame, CONSOLE_MESSAGES) == {"type": "ack", "seq": 4}


def test_a_frame_over_the_limit_is_refused_before_its_body_is_read() -> None:
    with pytest.raises(LinkError, match="outside"):
        sensor_link.body_length(struct.pack(">I", sensor_link.MAX_ENROLL_FRAME + 1), sensor_link.MAX_ENROLL_FRAME)
    with pytest.raises(LinkError, match="outside"):
        sensor_link.body_length(struct.pack(">I", 0), 100)
    with pytest.raises(LinkError, match="cut short"):
        sensor_link.body_length(b"\x00\x00", 100)


def test_a_message_too_big_to_send_is_refused_in_words() -> None:
    with pytest.raises(LinkError, match="over the 64-byte limit"):
        sensor_link.encode({"type": "error", "message": "x" * 100}, limit=64)


@pytest.mark.parametrize("body", [
    b"not json", b"[1, 2]", b'"text"', b"{}", b'{"type": 3}', b'{"type": "welcome"}', b"\xff\xfe",
    b'{"type": "hello", "seq": NaN}', b"[" * 100_000,
])
def test_a_body_that_is_not_an_expected_message_is_refused(body: bytes) -> None:
    with pytest.raises(LinkError):
        sensor_link.decode(body, SENSOR_MESSAGES)


def test_truncated_and_random_frames_never_raise_anything_but_link_error() -> None:
    rng = random.Random(20261208)
    samples = [
        frame_of(sensor_link.events([(1, "alert", sensor_link.alert_body(ALERT)),
                                     (2, "asset", sensor_link.asset_body(SIGHTING))])),
        frame_of(sensor_link.hello("1.0", "session-123", "epoch-1234", "eth1")),
        frame_of(sensor_link.heartbeat(Status(True, 10, 2, 0))),
        frame_of(sensor_link.renew("-----BEGIN CERTIFICATE REQUEST-----\nMIIBkz")),
        frame_of(sensor_link.renewed("-----BEGIN CERTIFICATE-----\nMIIBkz")),
    ]
    readers = (sensor_link.read_events, sensor_link.read_hello, sensor_link.read_heartbeat,
               sensor_link.read_enroll, sensor_link.read_welcome, sensor_link.read_learn,
               sensor_link.read_renew, sensor_link.read_renewed)
    for sample in samples:
        for cut in range(len(sample)):
            garbled = bytearray(sample[:cut])
            if garbled and rng.random() < 0.5:
                garbled[rng.randrange(len(garbled))] = rng.randrange(256)
            _survives(bytes(garbled), readers)
    for _ in range(300):
        _survives(bytes(rng.randrange(256) for _ in range(rng.randrange(1, 200))), readers)


def _survives(frame: bytes, readers: tuple[object, ...]) -> None:
    try:
        message = read(frame, SENSOR_MESSAGES | CONSOLE_MESSAGES)
    except LinkError:
        return
    for reader in readers:
        with contextlib.suppress(LinkError):
            reader(message)  # type: ignore[operator]


def test_hostile_field_values_are_refused_not_trusted() -> None:
    body = sensor_link.alert_body(ALERT)
    for key, bad in [("ts", float("nan")), ("ts", -1), ("ts", True), ("severity", "PANIC"), ("severity", ["x"]),
                     ("src", "a" * 500), ("summary", None), ("category", "boom"), ("key", ["x"] * 20),
                     ("key", [1, 2])]:
        with pytest.raises(LinkError):
            sensor_link.read_alert({**body, key: bad})


# -- items --------------------------------------------------------------------
def test_an_alert_an_asset_and_a_change_come_back_as_they_left() -> None:
    assert sensor_link.read_alert(json.loads(json.dumps(sensor_link.alert_body(ALERT)))) == ALERT
    assert sensor_link.read_asset(json.loads(json.dumps(sensor_link.asset_body(SIGHTING)))) == SIGHTING
    assert sensor_link.read_change(json.loads(json.dumps(sensor_link.change_body(CHANGE)))) == CHANGE


def test_an_asset_with_a_made_up_role_or_reversed_times_is_handled() -> None:
    body = sensor_link.asset_body(SIGHTING)
    with pytest.raises(LinkError, match="role"):
        sensor_link.read_asset({**body, "role": "Overlord"})
    swapped = sensor_link.read_asset({**body, "first_seen": 9.0, "last_seen": 1.0})
    assert (swapped.first_seen, swapped.last_seen) == (1.0, 9.0)
    with pytest.raises(LinkError):
        sensor_link.read_asset({**body, "identity": "Schneider"})
    with pytest.raises(LinkError):
        sensor_link.read_change({**sensor_link.change_body(CHANGE), "kind": "moved house"})


def test_counters_are_read_into_a_run_summary_and_bounded() -> None:
    stats = {"frames": 9, "bytes": 900, "packets": 8, "alerts": 2, "assets": 3, "deviations": 1,
             "learned_version": 4, "severity_counts": {"HIGH": 2}, "technique_counts": {"T0855": 2},
             "hostile_sources": ["10.0.0.66", "10.0.0.66"], "observed_operations": ["Write"], "hmi": [], "plcs": []}
    read_back = sensor_link.read_stats(stats)
    assert read_back["hostile_sources"] == ["10.0.0.66"] and read_back["learned_version"] == 4
    with pytest.raises(LinkError):
        sensor_link.read_stats({**stats, "severity_counts": {"APOCALYPSE": 1}})
    with pytest.raises(LinkError):
        sensor_link.read_stats({**stats, "hostile_sources": ["x"] * 300})
    with pytest.raises(LinkError):
        sensor_link.read_stats({**stats, "frames": -1})


def test_events_must_count_up_and_bad_items_are_dropped_and_counted() -> None:
    good = sensor_link.alert_body(ALERT)
    message = sensor_link.events([(5, "alert", good), (6, "alert", {**good, "severity": "nope"}),
                                  (7, "teleport", {}), (9, "change", sensor_link.change_body(CHANGE))])
    read_back = sensor_link.read_events(message)
    assert [item.seq for item in read_back.items] == [5, 9]
    assert (read_back.last, read_back.rejected) == (9, 2)
    with pytest.raises(LinkError, match="count up"):
        sensor_link.read_events(sensor_link.events([(5, "alert", good), (5, "alert", good)]))
    with pytest.raises(LinkError):
        sensor_link.read_events({"type": "events", "items": []})
    with pytest.raises(LinkError):
        sensor_link.read_events({"type": "events", "items": ["x"]})


def test_a_learned_matrix_travels_bounded() -> None:
    learner = Learner()
    for ts, raw in ot_traffic.build_normal_frames():
        learner.observe(decode(raw, LINKTYPE_ETHERNET, ts))
    body = json.loads(json.dumps(sensor_link.learned_body(3, learner.matrix(), "600 s", "night shift", 100)))
    learned = sensor_link.read_learned(body)
    assert learned.request == 3 and learned.matrix.edges == learner.matrix().edges
    with pytest.raises(LinkError):
        sensor_link.read_learned({**body, "matrix": "edges"})


# -- the sensor's and the console's messages ---------------------------------
def test_hello_names_its_version_and_a_mismatch_is_said_in_words() -> None:
    hello = sensor_link.read_hello(sensor_link.hello("2.0", "session-123", "epoch-1234", "eth1"))
    assert (hello.session, hello.epoch, hello.source) == ("session-123", "epoch-1234", "eth1")
    with pytest.raises(LinkError, match="update the older"):
        sensor_link.read_hello({**sensor_link.hello("2.0", "session-123", "epoch-1234", "eth1"), "version": 2})
    with pytest.raises(LinkError):
        sensor_link.read_hello(sensor_link.hello("2.0", "short", "epoch-1234", "eth1"))


def test_heartbeat_enroll_and_the_console_messages_round_trip() -> None:
    status = Status(True, 10, 2, 1, learning=30, error=None)
    assert sensor_link.read_heartbeat(sensor_link.heartbeat(status)) == status
    enroll = sensor_link.read_enroll(sensor_link.enroll(4, "s" * 43, "-----BEGIN CERTIFICATE REQUEST-----\nx", "box"))
    assert enroll.enrollment == 4 and "s" * 43 not in repr(enroll)
    with pytest.raises(LinkError):
        sensor_link.read_enroll(sensor_link.enroll(4, "short", "-----BEGIN CERTIFICATE REQUEST-----", "box"))
    with pytest.raises(LinkError, match="PEM"):
        sensor_link.read_enroll(sensor_link.enroll(4, "s" * 43, "a request", "box"))
    assert sensor_link.read_ack(sensor_link.ack(12)) == 12
    order = sensor_link.read_learn(sensor_link.learn(2, 600, "after the outage"))
    assert (order.request, order.seconds) == (2, 600)
    with pytest.raises(LinkError):
        sensor_link.read_learn(sensor_link.learn(2, 1, ""))
    pem = "-----BEGIN CERTIFICATE-----\nx"
    enrolled = sensor_link.read_enrolled(sensor_link.enrolled(3, "sensor-a", "plant-a", pem, pem))
    assert (enrolled.sensor, enrolled.site) == (3, "plant-a")
    assert sensor_link.read_error(sensor_link.error("revoked")) == "revoked"
    assert "without saying why" in sensor_link.read_error({"type": "error"})


def test_a_renewal_is_a_request_out_and_a_certificate_back_both_checked_for_shape() -> None:
    request = "-----BEGIN CERTIFICATE REQUEST-----\nx"
    assert sensor_link.read_renew(sensor_link.renew(request)) == request
    pem = "-----BEGIN CERTIFICATE-----\nx"
    assert sensor_link.read_renewed(sensor_link.renewed(pem)) == pem
    for bad in [None, 7, ["x"], "a request", "-----BEGIN CERTIFICATE-----\nx", "-" * (sensor_link.MAX_CSR + 1)]:
        with pytest.raises(LinkError):
            sensor_link.read_renew({"type": "renew", "csr": bad})
    for bad in [None, {}, "a certificate", request, "-----BEGIN CERTIFICATE-----" + "x" * sensor_link.MAX_PEM]:
        with pytest.raises(LinkError):
            sensor_link.read_renewed({"type": "renewed", "certificate": bad})
    # Only a console that says so is asked; anything but a plain true is no.
    plain = sensor_link.welcome(1, "sensor-a", "plant-a", 0, None)
    assert "renews" not in plain and sensor_link.read_welcome(plain).renews is False
    assert sensor_link.read_welcome(sensor_link.welcome(1, "sensor-a", "plant-a", 0, None, renews=True)).renews
    for odd in ["yes", 1, [True], {"x": 1}]:
        assert sensor_link.read_welcome({**plain, "renews": odd}).renews is False


def test_the_welcome_carries_the_site_baseline_and_inventory() -> None:
    learner = Learner()
    inventory = Inventory()
    for ts, raw in ot_traffic.build_normal_frames():
        packet = decode(raw, LINKTYPE_ETHERNET, ts)
        learner.observe(packet)
        inventory.observe(packet)
    known = {asset.address: {"protocols": sorted(asset.protocols), "identity": None}
             for asset in inventory.assets.values()}
    message = json.loads(json.dumps(sensor_link.welcome(1, "sensor-a", "plant-a", 40,
                                                        sensor_link.baseline_json(2, learner.matrix().to_json()),
                                                        known)))
    welcome = sensor_link.read_welcome(message)
    assert welcome.baseline is not None and welcome.baseline.version == 2
    assert welcome.baseline.matrix.edges == learner.matrix().edges
    assert set(welcome.known) == set(known) and welcome.last_seq == 40
    assert sensor_link.read_baseline(sensor_link.baseline_message(None)) is None
    with pytest.raises(LinkError):
        sensor_link.read_baseline({"type": "baseline", "baseline": {"version": 1}})
    with pytest.raises(LinkError):
        sensor_link.read_welcome({**message, "site": "plant a"})


# -- names, hosts and the token -------------------------------------------------
@pytest.mark.parametrize("name", ["plant-a", "Line_3", "s1.north", "a" * 64])
def test_good_names(name: str) -> None:
    assert sensor_link.valid_name(name) == name


@pytest.mark.parametrize("name", ["", "-plant", "plant a", "a" * 65, "plänt", "../x", 7])
def test_bad_names(name: object) -> None:
    with pytest.raises(LinkError, match="1 to 64"):
        sensor_link.valid_name(name)


def test_hosts_and_ports_are_read_strictly() -> None:
    assert sensor_link.host_port("10.0.0.5", 8765) == ("10.0.0.5", 8765)
    assert sensor_link.host_port("console.example:9000", 8765) == ("console.example", 9000)
    assert sensor_link.host_port("[fe80::1]:9000", 8765) == ("fe80::1", 9000)
    assert sensor_link.host_port("[::1]", 8765) == ("::1", 8765)
    for bad in ("[::1", "[::1]x", "host:0", "host:99999", "bad_host!", "a..b"):
        with pytest.raises(LinkError):
            sensor_link.host_port(bad, 8765)


def test_a_token_round_trips_and_keeps_its_secret_out_of_repr() -> None:
    text = TOKEN.encode()
    assert text.startswith("pyscan1.") and "=" not in text
    assert sensor_link.read_token(f"  {text}\n") == TOKEN
    assert "s" * 43 not in repr(TOKEN)


@pytest.mark.parametrize("mangle", [
    lambda t: t.replace("pyscan1.", "pyscan2."),
    lambda t: t[:-6],
    lambda t: t + "!",
    lambda t: t[:20],
    lambda t: "pyscan1." + "A" * 2000,
])
def test_a_mangled_token_fails_in_words(mangle: object) -> None:
    with pytest.raises(LinkError, match="token"):
        sensor_link.read_token(mangle(TOKEN.encode()))  # type: ignore[operator]


def test_a_token_with_wrong_fields_is_refused() -> None:
    import base64

    def token_of(data: dict[str, object]) -> str:
        raw = json.dumps(data).encode()
        return "pyscan1." + base64.urlsafe_b64encode(raw).decode().rstrip("=")

    good = {"host": "10.0.0.1", "port": 8765, "fp": "ab" * 32, "id": 1, "secret": "s" * 43}
    assert sensor_link.read_token(token_of(good)).host == "10.0.0.1"
    for bad in ({**good, "fp": "AB" * 32}, {**good, "secret": "x"}, {**good, "port": 0}, {**good, "extra": 1},
                {**good, "host": "not a host"}):
        with pytest.raises(LinkError):
            sensor_link.read_token(token_of(bad))
