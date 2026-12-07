"""The DNP3 and EtherNet/IP rules, and the port map every OT module shares."""

from __future__ import annotations

import struct

import pytest

from pyscan.domain import attack_ics, dnp3, enip, ot_ports
from pyscan.domain.ot_detect import Baseline, Detector, Severity
from pyscan.domain.packet import Packet

HMI, EWS, PLC, ATTACKER = "10.10.30.10", "10.10.30.15", "10.10.30.21", "10.10.30.142"


def packet(src: str, dst: str, dport: int, payload: bytes = b"", *, proto: str = "TCP",
           sport: int = 50000, flags: str = "PA") -> Packet:
    return Packet(ts=2.0, length=60 + len(payload), protocol=proto, src=src, dst=dst,
                  sport=sport, dport=dport, flags=flags if proto == "TCP" else "", payload=payload, version=4)


def detector() -> Detector:
    return Detector(baseline=Baseline.of(HMI, PLC))


def rules(alerts):
    return [(a.severity, a.technique.split()[0]) for a in alerts if "talker" not in a.summary]


@pytest.mark.parametrize(
    ("function", "severity", "technique"),
    [
        (5, Severity.CRITICAL, "T0855"),  # Direct Operate
        (4, Severity.CRITICAL, "T0855"),  # Operate
        (2, Severity.CRITICAL, "T0855"),  # Write
        (13, Severity.CRITICAL, "T0816"),  # Cold Restart
        (14, Severity.CRITICAL, "T0816"),  # Warm Restart
        (18, Severity.CRITICAL, "T0858"),  # Stop Application
        (21, Severity.HIGH, "T0804"),  # Disable Unsolicited
        (25, Severity.HIGH, "T0867"),  # Open File
        (31, Severity.CRITICAL, "T0843"),  # Activate Configuration
        (22, Severity.HIGH, "T0836"),  # Assign Class
    ],
)
def test_dnp3_requests_from_the_wrong_station_raise_their_rule(function, severity, technique):
    alerts = detector().feed(packet(ATTACKER, PLC, 20000, dnp3.build_frame(function)))
    assert rules(alerts) == [(severity, technique)]
    assert all(a.protocol == "DNP3" for a in alerts)


def test_dnp3_reads_and_selects_raise_no_rule():
    d = detector()
    assert rules(d.feed(packet(ATTACKER, PLC, 20000, dnp3.build_frame(1)))) == []
    assert rules(d.feed(packet(ATTACKER, PLC, 20000, dnp3.build_frame(3)))) == []
    assert "DNP3 Read" in d.observed_operations


def test_a_dnp3_operate_from_the_master_station_is_expected_operation():
    [alert] = detector().feed(packet(HMI, PLC, 20000, dnp3.build_frame(5)))
    assert alert.severity is Severity.INFO


def test_without_a_baseline_a_dnp3_operate_is_high_not_critical():
    [alert] = Detector().feed(packet(ATTACKER, PLC, 20000, dnp3.build_frame(5)))
    assert alert.severity is Severity.HIGH


def test_outstation_responses_raise_nothing():
    response = dnp3.build_frame(dnp3.RESPONSE, from_master=False)
    assert detector().feed(packet(PLC, HMI, 20000, response)) == []


def test_dnp3_over_udp_is_read_too():
    alerts = detector().feed(packet(ATTACKER, PLC, 20000, dnp3.build_frame(13), proto="UDP"))
    assert any("T0816" in a.technique for a in alerts)


def _cip(service: int, path: bytes, data: bytes = b"") -> bytes:
    return enip.build_send_rr_data(enip.build_request(service, path, data))


@pytest.mark.parametrize(
    ("payload", "severity", "technique"),
    [
        (_cip(0x4D, enip.build_symbol_path("Valve_3"), bytes(8)), Severity.CRITICAL, "T0855"),
        (_cip(0x10, enip.build_path(0xF5, 1, 3), b"\x01"), Severity.CRITICAL, "T0836"),
        (_cip(0x05, enip.build_path(0x01, 1)), Severity.CRITICAL, "T0816"),
        (_cip(0x07, enip.build_path(0x8E, 1)), Severity.CRITICAL, "T0858"),
        (_cip(0x4C, enip.build_path(enip.CLASS_FILE, 1)), Severity.CRITICAL, "T0843"),
        (_cip(0x4B, enip.build_path(enip.CLASS_FILE, 1)), Severity.HIGH, "T0845"),
    ],
)
def test_cip_services_from_the_wrong_station_raise_their_rule(payload, severity, technique):
    alerts = detector().feed(packet(ATTACKER, PLC, 44818, payload))
    assert rules(alerts) == [(severity, technique)]
    assert all(a.protocol == "EtherNet/IP" for a in alerts)


def test_a_cip_read_raises_no_rule():
    d = detector()
    assert rules(d.feed(packet(ATTACKER, PLC, 44818, _cip(0x4C, enip.build_symbol_path("A"), b"\x01\x00")))) == []
    assert "EtherNet/IP Read_Tag" in d.observed_operations


def test_a_bundle_of_writes_raises_one_alarm_that_counts_them():
    requests = [enip.build_request(0x4D, enip.build_symbol_path(f"T{n}"), bytes(8)) for n in range(3)]
    offsets, body = [], b""
    for request in requests:
        offsets.append(2 + 2 * len(requests) + len(body))
        body += request
    data = struct.pack("<4H", 3, *offsets) + body
    bundle = enip.build_request(enip.SERVICE_MULTIPLE, enip.build_path(enip.CLASS_MESSAGE_ROUTER, 1), data)
    [alert] = [a for a in detector().feed(packet(ATTACKER, PLC, 44818, enip.build_send_rr_data(bundle)))
               if "talker" not in a.summary]
    assert alert.summary == "WRITE to the process - Write_Tag on tag T0 (+2 more)"


def test_list_identity_from_an_unknown_source_is_reconnaissance_over_udp_too():
    for proto in ("TCP", "UDP"):
        alerts = detector().feed(packet(ATTACKER, PLC, 44818, enip.build_list_identity(), proto=proto))
        assert (Severity.MEDIUM, "T0888") in rules(alerts)


def test_list_identity_from_the_hmi_raises_nothing():
    assert detector().feed(packet(HMI, PLC, 44818, enip.build_list_identity())) == []


def test_a_list_identity_reply_on_port_44818_is_not_mistaken_for_a_request():
    identity = enip.Identity(1, 0x0E, 1, "1.1", "0x00000001", "PLC")
    reply = packet(PLC, ATTACKER, 44818, enip.build_identity_reply(identity), proto="UDP", sport=44818)
    d = Detector(baseline=Baseline.of(HMI))
    assert rules(d.feed(reply)) == []


def test_cyclic_io_on_2222_is_left_to_the_learned_baseline():
    assert detector().feed(packet(ATTACKER, PLC, 2222, b"\x02\x00\x02\x80", proto="UDP")) == []


def test_a_syn_to_the_new_ports_is_seen():
    alerts = detector().feed(packet(ATTACKER, PLC, 44818, flags="S"))
    assert [a.technique.split()[0] for a in alerts] == ["T0846"]


def test_every_technique_the_rules_raise_has_a_tactic():
    raised = {"T0855", "T0816", "T0858", "T0804", "T0867", "T0843", "T0836", "T0845", "T0888", "T0846", "T0839"}
    raised |= {text.split()[0] for text in attack_ics.DEVIATION_TECHNIQUES.values()}
    assert all(attack_ics.tactic_of(t) != attack_ics.OTHER for t in raised)


# --------------------------------------------------------------------------
# the port map
# --------------------------------------------------------------------------
def test_the_port_map_names_each_protocol_and_its_ports():
    assert ot_ports.ports_for("EtherNet/IP") == {"tcp": [44818], "udp": [2222, 44818]}
    assert ot_ports.ports_for("DNP3") == {"tcp": [20000], "udp": [20000]}
    assert set(ot_ports.OT_PORTS.values()) | set(ot_ports.OT_UDP_PORTS.values()) == set(ot_ports.OT_PROTOCOLS)
    assert 2222 in ot_ports.all_port_numbers()
    assert "udp/2222 (EtherNet/IP)" in ot_ports.describe_ports()


def test_direction_is_read_from_the_server_port():
    request = packet(HMI, PLC, 20000, sport=50000)
    reply = packet(PLC, HMI, 50000, sport=20000)
    assert ot_ports.to_server(request) == "DNP3" and ot_ports.from_server(request) is None
    assert ot_ports.from_server(reply) == "DNP3" and ot_ports.to_server(reply) is None
    assert ot_ports.ot_protocol(reply) == "DNP3"
    icmp = Packet(ts=0.0, length=40, protocol="ICMP", src=HMI, dst=PLC)
    assert ot_ports.ot_protocol(icmp) is None
