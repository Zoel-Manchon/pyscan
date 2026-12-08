"""The learned baseline: the matrix, its JSON, the suggestions, and the deviations."""

from __future__ import annotations

import json
import struct

import pytest

from pyscan.application.monitor_service import MonitorService
from pyscan.domain import dnp3, enip
from pyscan.domain.inventory import Inventory
from pyscan.domain.learned_baseline import (
    MAX_EDGES,
    Edge,
    EdgeStats,
    Learner,
    Matrix,
    Watcher,
    edge_from_key,
    edges_of,
)
from pyscan.domain.ot_detect import Baseline, Detector, Severity
from pyscan.domain.ot_operations import OpClass
from pyscan.domain.packet import Packet

HMI, EWS, PLC, OUTSTATION, ATTACKER = "10.10.30.10", "10.10.30.15", "10.10.30.21", "10.10.40.9", "10.10.30.142"


def packet(src: str, dst: str, dport: int, payload: bytes = b"", *, sport: int = 50000, flags: str = "PA",
           ts: float = 1.0) -> Packet:
    return Packet(ts=ts, length=60 + len(payload), protocol="TCP", src=src, dst=dst, sport=sport,
                  dport=dport, flags=flags, payload=payload, version=4)


def modbus(function: int) -> bytes:
    return struct.pack(">HHHB", 1, 0, 2, 1) + bytes([function])


def normal_day() -> list[Packet]:
    """An HMI polling and sometimes writing; an engineering station reading the program."""
    out = [packet(HMI, PLC, 502, flags="S", ts=0.0)]
    for n in range(20):
        out.append(packet(HMI, PLC, 502, modbus(3), ts=1.0 + n))
    out.append(packet(HMI, PLC, 502, modbus(6), ts=30.0))
    out.append(packet(HMI, OUTSTATION, 20000, dnp3.build_frame(1), ts=31.0))
    out.append(packet(EWS, PLC, 44818, enip.build_list_identity(), ts=40.0))
    upload = enip.build_send_rr_data(enip.build_request(0x4B, enip.build_path(enip.CLASS_FILE, 1)))
    out.append(packet(EWS, PLC, 44818, upload, ts=41.0))
    out.append(packet(PLC, HMI, 50000, modbus(3), sport=502, ts=42.0))  # a response: no edge
    return out


def learned() -> Matrix:
    learner = Learner()
    for item in normal_day():
        learner.observe(item)
    return learner.matrix()


def test_learning_builds_the_communication_matrix():
    matrix = learned()
    edges = {edge.key: stats.count for edge, stats in matrix.edges.items()}
    assert edges == {
        (HMI, PLC, "Modbus", "other"): 1,
        (HMI, PLC, "Modbus", "read"): 20,
        (HMI, PLC, "Modbus", "write"): 1,
        (HMI, OUTSTATION, "DNP3", "read"): 1,
        (EWS, PLC, "EtherNet/IP", "diagnostics"): 1,
        (EWS, PLC, "EtherNet/IP", "program"): 1,
    }
    assert matrix.packets == 25
    assert matrix.window == (0.0, 41.0)
    assert matrix.writers == frozenset({HMI})
    names = matrix.edges[Edge(HMI, PLC, "Modbus", OpClass.READ)].names
    assert names == ("FC3 Read Holding Registers",)


def test_the_matrix_suggests_who_drives_and_who_is_driven():
    suggestion = learned().suggest()
    assert suggestion.hmi == (HMI,)
    assert suggestion.engineering == (EWS,)
    assert suggestion.plcs == (PLC, OUTSTATION)
    assert suggestion.authorised == (HMI, EWS)
    assert "Polls" in suggestion.evidence[HMI]
    assert "program" in suggestion.evidence[EWS]


def test_a_plc_that_also_sends_requests_is_authorised_to_talk():
    learner = Learner()
    learner.observe(packet(HMI, PLC, 502, modbus(3)))
    learner.observe(packet(PLC, OUTSTATION, 20000, dnp3.build_frame(1)))
    suggestion = learner.matrix().suggest()
    assert PLC in suggestion.plcs
    assert PLC in suggestion.authorised


def test_nothing_deviates_when_the_day_repeats():
    watcher = Watcher(learned())
    assert [alert for item in normal_day() for alert in watcher.feed(item)] == []


def test_a_new_talker_pair_is_raised_once():
    watcher = Watcher(learned())
    first = watcher.feed(packet(ATTACKER, PLC, 502, flags="S"))
    again = watcher.feed(packet(ATTACKER, PLC, 502, flags="S"))
    [alert] = first
    assert again == []
    assert alert.severity is Severity.HIGH
    assert alert.category == "deviation"
    assert alert.technique.startswith("T0846")
    assert alert.key == (ATTACKER, PLC, "Modbus", "other")


def test_a_write_from_a_source_that_never_wrote_is_critical():
    watcher = Watcher(learned())
    alerts = watcher.feed(packet(EWS, PLC, 502, modbus(6)))
    kinds = [(a.severity, a.technique.split()[0], a.key) for a in alerts]
    assert kinds == [
        (Severity.HIGH, "T0846", (EWS, PLC, "Modbus", "other")),
        (Severity.CRITICAL, "T0855", (EWS, PLC, "Modbus", "write")),
    ]
    assert "never wrote" in alerts[1].summary


def test_a_new_pair_that_does_more_than_connect_is_not_called_known():
    watcher = Watcher(learned())
    pair, probe = watcher.feed(packet(ATTACKER, PLC, 502, modbus(0x2B)))
    assert pair.key[3] == "other" and probe.key[3] == "diagnostics"
    assert probe.action.startswith("A talker the site never had")


def test_a_known_pair_doing_something_new_is_a_new_operation():
    watcher = Watcher(learned())
    stop = enip.build_send_rr_data(enip.build_request(0x07, enip.build_path(0x8E, 1)))
    [alert] = watcher.feed(packet(EWS, PLC, 44818, stop))
    assert (alert.severity, alert.technique.split()[0]) == (Severity.CRITICAL, "T0858")
    assert "a mode change, which this pair never sent" in alert.summary
    assert alert.action.startswith("A known talker doing something new")

    [write] = watcher.feed(packet(HMI, OUTSTATION, 20000, dnp3.build_frame(5)))
    assert (write.severity, write.technique.split()[0]) == (Severity.HIGH, "T0855")

    [probe] = watcher.feed(packet(HMI, PLC, 502, modbus(0x2B)))
    assert (probe.severity, probe.technique.split()[0]) == (Severity.MEDIUM, "T0888")

    assert watcher.feed(packet(HMI, OUTSTATION, 20000, dnp3.build_frame(0))) == []  # other: not notable
    assert watcher.deviations == 3


def test_accepting_a_deviation_adds_exactly_that_edge():
    matrix = learned()
    key = (EWS, PLC, "Modbus", "write")
    accepted = matrix.accept(key, ts=99.0)
    assert len(accepted.edges) == len(matrix.edges) + 1
    assert accepted.edges[Edge(EWS, PLC, "Modbus", OpClass.WRITE)] == EdgeStats(0, 99.0, 99.0, ("accepted",))
    assert EWS in accepted.writers
    assert matrix.accept(next(iter(matrix.edges)).key, 5.0).edges == matrix.edges  # already there
    assert Watcher(accepted).feed(packet(EWS, PLC, 502, modbus(6))) == [
        alert for alert in Watcher(accepted).feed(packet(EWS, PLC, 502, modbus(6))) if alert.key[3] == "other"
    ]


@pytest.mark.parametrize(
    "key",
    [
        (EWS, PLC, "Modbus"),
        (EWS, PLC, "HTTP", "write"),
        (EWS, PLC, "Modbus", "explode"),
        ("", PLC, "Modbus", "write"),
        ("x" * 200, PLC, "Modbus", "write"),
        (EWS, PLC, "Modbus", 4),
    ],
)
def test_a_malformed_key_is_refused(key):
    assert edge_from_key(key) is None
    with pytest.raises(ValueError):
        learned().accept(key, 1.0)


def test_the_matrix_survives_a_json_round_trip():
    matrix = learned()
    again = Matrix.from_json(json.loads(json.dumps(matrix.to_json())))
    assert again == matrix


@pytest.mark.parametrize(
    "data",
    [
        None,
        [],
        {"edges": "nope"},
        {"edges": [None, 3, {"src": HMI}]},
        {"edges": [{"src": HMI, "dst": PLC, "protocol": "Modbus", "op": "read", "count": -1, "first": 0, "last": 0}]},
        {"edges": [{"src": HMI, "dst": PLC, "protocol": "Modbus", "op": "read", "count": 1, "first": True,
                    "last": 0}]},
        {"packets": -4, "window": ["a", 2]},
    ],
)
def test_stored_json_is_validated_not_trusted(data):
    matrix = Matrix.from_json(data)
    assert matrix.edges == {}
    assert matrix.packets == 0
    assert matrix.window is None


def test_stored_names_are_capped():
    data = {"edges": [{"src": HMI, "dst": PLC, "protocol": "Modbus", "op": "read", "count": 1, "first": 0,
                       "last": 1, "names": ["n" * 500] * 50 + [7]}]}
    [stats] = Matrix.from_json(data).edges.values()
    assert len(stats.names) <= 6 and all(len(name) <= 80 for name in stats.names)


def test_learning_is_bounded():
    learner = Learner()
    for n in range(MAX_EDGES + 5):
        learner.observe(packet(f"10.{n // 65000}.{n // 250 % 250}.{n % 250 + 1}", PLC, 502, modbus(3)))
    assert len(learner.edges) == MAX_EDGES
    assert learner.dropped == 5


def test_edges_skip_replies_and_name_connections():
    identity = enip.Identity(1, 0x0E, 1, "1.1", "0x00000001", "PLC")
    reply = Packet(ts=1.0, length=90, protocol="UDP", src=PLC, dst=EWS, sport=44818, dport=44818,
                   payload=enip.build_identity_reply(identity), version=4)
    assert edges_of(reply) == []
    [(edge, name)] = edges_of(packet(ATTACKER, PLC, 102, flags="S"))
    assert (edge.op, name) == (OpClass.OTHER, "connection")
    [(edge, name)] = edges_of(packet(ATTACKER, PLC, 102, b"garbage"))
    assert name == "unclassified"


def test_the_monitor_runs_rules_inventory_and_baseline_on_the_same_frames():
    from pyscan.domain.ot_traffic import Exchange, encode_frame

    exchanges = [
        Exchange(1.0, HMI, PLC, 50000, 502, modbus(3), "PA"),
        Exchange(2.0, ATTACKER, PLC, 51000, 502, modbus(6), "PA"),
    ]
    frames = [(e.ts, 1, encode_frame(e)) for e in exchanges]
    suggestion = learned().suggest()
    detector = Detector(baseline=Baseline.of(suggestion.authorised, suggestion.plcs))
    service = MonitorService(detector, Severity.INFO, inventory=Inventory(), watcher=Watcher(learned()))
    alerts = list(service.run(frames))
    categories = sorted({a.category for a in alerts})
    assert categories == ["asset", "deviation", "rule"]
    assert service.inventory is not None and set(service.inventory.assets) == {HMI, ATTACKER}
    assert service.watcher is not None and service.watcher.deviations == 2
    assert detector.alerts == len(alerts)
    assert ATTACKER in detector.hostile_sources
