"""Passive inventory, operation classes, OUI lookup and MACs from link headers."""

from __future__ import annotations

import json
import struct

import pytest

from pyscan.domain import dnp3, enip, iec104, oui, s7comm
from pyscan.domain.inventory import (
    MAX_ASSETS,
    MAX_TEXT,
    ChangeKind,
    Identity,
    Inventory,
    Known,
    Role,
    as_alert,
    identity_of,
    infer_role,
    is_unicast,
    known_from_json,
    known_to_json,
    stronger_role,
)
from pyscan.domain.ot_detect import Severity
from pyscan.domain.ot_operations import OpClass, is_reply, operations
from pyscan.domain.packet import LINKTYPE_ETHERNET, LINKTYPE_LINUX_SLL, LINKTYPE_RAW, Packet, link_addresses

HMI, EWS, PLC, ATTACKER = "10.10.30.10", "10.10.30.15", "10.10.30.21", "10.10.30.142"
SIEMENS_MAC, DELL_MAC = "00:1b:1b:12:34:56", "00:14:22:ab:cd:ef"


def packet(src: str, dst: str, sport: int, dport: int, payload: bytes = b"", *, proto: str = "TCP",
           flags: str = "PA", ts: float = 1.0) -> Packet:
    return Packet(ts=ts, length=60 + len(payload), protocol=proto, src=src, dst=dst, sport=sport,
                  dport=dport, flags=flags if proto == "TCP" else "", payload=payload, version=4)


def modbus_request(function: int) -> bytes:
    return struct.pack(">HHHB", 1, 0, 2, 1) + bytes([function])


def device_id_reply(vendor: str, product: str, version: str) -> bytes:
    objects = b"".join(bytes([i, len(v)]) + v.encode() for i, v in enumerate((vendor, product, version)))
    pdu = bytes([0x2B, 0x0E, 0x01, 0x01, 0x00, 0x00, 3]) + objects
    return struct.pack(">HHHB", 1, 0, len(pdu) + 1, 1) + pdu


# --------------------------------------------------------------------------
# operation classes
# --------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("dport", "payload", "expected"),
    [
        (502, modbus_request(3), OpClass.READ),
        (502, modbus_request(6), OpClass.WRITE),
        (502, modbus_request(0x2B), OpClass.DIAGNOSTICS),
        (502, modbus_request(0x5A), OpClass.PROGRAM),
        (102, bytes([3, 0, 0, 25, 2, 0xF0, 0x80, 0x32, 1]) + bytes(8) + bytes([0x29]) + bytes(7), OpClass.MODE),
        (20000, dnp3.build_frame(1), OpClass.READ),
        (20000, dnp3.build_frame(5), OpClass.WRITE),
        (20000, dnp3.build_frame(13), OpClass.MODE),
        (20000, dnp3.build_frame(25), OpClass.PROGRAM),
        (44818, enip.build_list_identity(), OpClass.DIAGNOSTICS),
        (44818, enip.build_send_rr_data(enip.build_request(0x10, enip.build_path(1, 1, 7))), OpClass.WRITE),
        (44818, enip.build_send_rr_data(enip.build_request(0x07, enip.build_path(0x8E, 1))), OpClass.MODE),
    ],
)
def test_requests_are_put_in_one_vocabulary(dport, payload, expected):
    [operation] = operations(packet(HMI, PLC, 50000, dport, payload))
    assert operation.op is expected


def _apdu(type_id: int) -> bytes:
    asdu = bytes([type_id, 1, 6, 0, 1, 0, 0, 0, 0, 1])
    return bytes([0x68, 4 + len(asdu), 0, 0, 0, 0]) + asdu


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        (_apdu(45), OpClass.WRITE),
        (_apdu(100), OpClass.READ),
        (_apdu(103), OpClass.DIAGNOSTICS),
        (_apdu(105), OpClass.MODE),
        (bytes([0x68, 4, 0x13, 0, 0, 0]), OpClass.MODE),
    ],
)
def test_iec104_requests_are_classified(payload, expected):
    assert iec104.parse_apdus(payload)
    [operation] = operations(packet(HMI, PLC, 50000, 2404, payload))
    assert operation.op is expected


def test_responses_and_unrelated_traffic_are_no_operation():
    assert operations(packet(PLC, HMI, 502, 50000, modbus_request(3))) == []
    assert operations(packet(HMI, PLC, 50000, 502)) == []
    assert operations(packet(HMI, PLC, 50000, 80, b"GET /")) == []
    response = dnp3.build_frame(dnp3.RESPONSE, from_master=False)
    assert operations(packet(PLC, HMI, 50000, 20000, response)) == []


def test_cyclic_io_is_other():
    [operation] = operations(packet(PLC, HMI, 2222, 2222, b"\x02\x00", proto="UDP"))
    assert (operation.protocol, operation.op) == ("EtherNet/IP", OpClass.OTHER)


def test_a_list_identity_reply_on_the_request_port_is_a_reply():
    identity = enip.Identity(1, 0x0E, 1, "1.1", "0x00000001", "PLC")
    reply = packet(PLC, EWS, 44818, 44818, enip.build_identity_reply(identity), proto="UDP")
    assert is_reply(reply)
    assert operations(reply) == []
    assert not is_reply(packet(EWS, PLC, 50000, 44818, enip.build_list_identity()))


# --------------------------------------------------------------------------
# OUI and link addresses
# --------------------------------------------------------------------------
def test_the_oui_table_names_makers_and_flags_local_addresses():
    assert oui.vendor_of("00-1B-1B-AA-BB-CC") == "Siemens"
    assert oui.vendor_of("001d.9caa.bbcc") == "Rockwell Automation"
    assert oui.vendor_of("02:00:0a:0a:1e:0a") == oui.LOCALLY_ADMINISTERED
    assert oui.vendor_of("01:00:5e:00:00:01") is None  # multicast
    assert oui.vendor_of("3c:22:fb:00:00:01") is None  # not listed: unknown, not guessed
    assert oui.vendor_of("not a mac") is None
    assert oui.vendor_of(None) is None
    assert oui.normalise("00:1b:1b:aa:bb:cc:dd") is None


def test_every_oui_entry_is_a_well_formed_prefix():
    for prefix in oui.OUI:
        assert len(prefix) == 8 and prefix == prefix.lower()
        assert not int(prefix[:2], 16) & 0x03  # assigned, unicast


def test_link_addresses_come_from_the_ethernet_and_cooked_headers():
    frame = bytes.fromhex("001b1b123456" "001422abcdef") + b"\x08\x00" + bytes(20)
    assert link_addresses(frame, LINKTYPE_ETHERNET) == (DELL_MAC, SIEMENS_MAC)
    sll = struct.pack(">HHH", 0, 1, 6) + bytes.fromhex("001422abcdef") + bytes(2) + b"\x08\x00"
    assert link_addresses(sll, LINKTYPE_LINUX_SLL) == (DELL_MAC, None)
    assert link_addresses(sll[:10], LINKTYPE_LINUX_SLL) == (None, None)
    assert link_addresses(frame, LINKTYPE_RAW) == (None, None)
    assert link_addresses(b"\x00" * 5) == (None, None)


# --------------------------------------------------------------------------
# roles
# --------------------------------------------------------------------------
def test_roles_follow_what_a_station_does():
    assert infer_role({"Modbus"}, {})[0] is Role.PLC
    assert infer_role((), {OpClass.PROGRAM: 2, OpClass.READ: 40})[0] is Role.ENGINEERING
    assert infer_role((), {OpClass.READ: 40, OpClass.WRITE: 2})[0] is Role.HMI
    role, why = infer_role((), {OpClass.WRITE: 3, OpClass.DIAGNOSTICS: 2})
    assert role is Role.UNKNOWN and "not the pattern of an HMI" in why
    assert infer_role((), {})[1] == "Seen in OT traffic, but has sent no request yet"
    polls = infer_role((), {OpClass.READ: 1, OpClass.WRITE: 1})[1]
    assert polls == "Polls: sent 1 read and 1 write, nothing that changes logic"
    assert infer_role((), {OpClass.PROGRAM: 1, OpClass.MODE: 2})[1] == "Sent 3 program or mode-change operations"


def test_a_run_that_did_less_does_not_weaken_a_role():
    ews = ("Engineering workstation", "Sent 1 program or mode-change operation")
    writes = ("Unknown", "Sent 0 reads, 1 write and 0 diagnostic requests: not the pattern of an HMI")
    assert stronger_role(ews, writes) == ews
    assert stronger_role(("HMI", "Polls"), ews) == ews
    assert stronger_role(ews, ("PLC", "Answers Modbus")) == ("PLC", "Answers Modbus")
    # A tie takes the newer evidence; nothing on file takes whatever was seen.
    assert stronger_role(("HMI", "old"), ("HMI", "new")) == ("HMI", "new")
    assert stronger_role((None, None), writes) == writes
    # A role from an older release that this one does not know gives way.
    assert stronger_role(("Gateway", None), writes) == writes
    assert stronger_role(("PLC", None), writes) == ("PLC", "")


def test_unicast_excludes_broadcast_and_junk():
    assert is_unicast(PLC)
    assert not is_unicast("10.10.30.255")
    assert not is_unicast("224.0.0.1")
    assert not is_unicast("0.0.0.0")
    assert not is_unicast("nonsense")
    assert is_unicast("fe80::1")


# --------------------------------------------------------------------------
# the inventory
# --------------------------------------------------------------------------
def test_an_asset_appears_only_once_it_sends():
    inventory = Inventory()
    changes = inventory.observe(packet(ATTACKER, PLC, 50000, 502, flags="S"))
    assert [c.kind for c in changes] == [ChangeKind.NEW_ASSET]
    assert list(inventory.assets) == [ATTACKER]  # the PLC never answered


def test_the_inventory_learns_mac_vendor_protocols_peers_and_role():
    inventory = Inventory()
    for n in range(5):
        inventory.observe(packet(HMI, PLC, 50000, 502, modbus_request(3), ts=n), (DELL_MAC, SIEMENS_MAC))
        inventory.observe(packet(PLC, HMI, 502, 50000, b"\x00\x01\x00\x00\x00\x05\x01\x03\x02\x00\x07"),
                          (SIEMENS_MAC, DELL_MAC))
    hmi, plc = inventory.assets[HMI], inventory.assets[PLC]
    assert (hmi.mac, hmi.vendor, plc.vendor) == (DELL_MAC, "Dell", "Siemens")
    assert hmi.role[0] is Role.HMI and plc.role[0] is Role.PLC
    assert hmi.protocols == {"Modbus"} and plc.served == {"Modbus"}
    assert hmi.peers == {PLC} and hmi.sent == {OpClass.READ: 5}
    assert (hmi.first_seen, hmi.last_seen) == (0, 4)


def test_a_closed_port_does_not_make_a_plc():
    inventory = Inventory()
    inventory.observe(packet(PLC, ATTACKER, 502, 50000, flags="RA"))
    assert inventory.assets[PLC].served == set()
    inventory.observe(packet(PLC, ATTACKER, 502, 50000, flags="SA"))
    assert inventory.assets[PLC].served == {"Modbus"}


def test_identity_comes_from_each_protocols_own_response():
    modbus_reply = packet(PLC, HMI, 502, 50000, device_id_reply("Schneider Electric", "BMX P34 2020", "v2.9"))
    assert identity_of(modbus_reply) == Identity(
        "Schneider Electric", "BMX P34 2020", "v2.9", None, "Modbus device identification"
    )
    szl = packet(PLC, HMI, 102, 50000, s7comm.build_szl_response("6ES7 315-2EH14-0AB0", (3, 2, 6)))
    assert identity_of(szl) == Identity("Siemens", "6ES7 315-2EH14-0AB0", "V3.2.6", None, "S7 SZL 0x0011")
    found = enip.Identity(1, 0x0E, 55, "20.11", "0x00C0FFEE", "1756-L81E/B")
    reply = packet(PLC, EWS, 44818, 44818, enip.build_identity_reply(found), proto="UDP")
    assert identity_of(reply) == Identity(
        "Rockwell Automation/Allen-Bradley", "1756-L81E/B", "rev 20.11", "0x00C0FFEE", "EtherNet/IP ListIdentity"
    )
    assert identity_of(packet(HMI, PLC, 50000, 502, modbus_request(3))) is None
    assert identity_of(packet(PLC, HMI, 502, 50000, modbus_request(3))) is None
    assert identity_of(packet(PLC, HMI, 502, 50000)) is None


def test_a_list_identity_reply_marks_the_sender_as_the_device():
    found = enip.Identity(1, 0x0E, 55, "20.11", "0x00C0FFEE", "1756-L81E/B")
    inventory = Inventory()
    inventory.observe(packet(EWS, "10.10.30.255", 50000, 44818, enip.build_list_identity(), proto="UDP"))
    inventory.observe(packet(PLC, EWS, 44818, 44818, enip.build_identity_reply(found), proto="UDP"))
    assert inventory.assets[PLC].served == {"EtherNet/IP"}
    assert inventory.assets[PLC].identity is not None
    assert inventory.assets[EWS].served == set()
    assert inventory.assets[EWS].sent == {OpClass.DIAGNOSTICS: 1}
    assert "10.10.30.255" not in inventory.assets[EWS].peers


def test_changes_are_measured_against_what_was_known_before():
    before = Identity("Siemens", "6ES7 315-2EH14-0AB0", "V3.2.6", None, "S7 SZL 0x0011")
    inventory = Inventory(known={PLC: Known(frozenset({"S7comm"}), before)})
    upgraded = s7comm.build_szl_response("6ES7 315-2EH14-0AB0", (3, 3, 0))
    changes = inventory.observe(packet(PLC, EWS, 102, 50000, upgraded))
    assert [(c.kind, c.before, c.after) for c in changes] == [(ChangeKind.FIRMWARE, "V3.2.6", "V3.3.0")]

    swapped = s7comm.build_szl_response("6ES7 516-3AN01-0AB0", (2, 9, 0))
    [change] = inventory.observe(packet(PLC, EWS, 102, 50000, swapped))
    assert change.kind is ChangeKind.IDENTITY

    [change] = inventory.observe(packet(PLC, HMI, 502, 50000, b"\x00\x01\x00\x00\x00\x03\x01\x03\x00"))
    assert (change.kind, change.protocol, change.before) == (ChangeKind.NEW_PROTOCOL, "Modbus", "S7comm")


def test_what_the_inventory_knew_is_kept_as_json_and_read_back_warily():
    inventory = Inventory()
    inventory.observe(packet(PLC, EWS, 102, 50000, s7comm.build_szl_response("6ES7 315-2EH14-0AB0", (3, 2, 6))))
    inventory.observe(packet(HMI, PLC, 50000, 502, modbus_request(3)))
    known = known_from_json(json.loads(json.dumps(known_to_json(inventory.assets.values()))))
    assert known[HMI] == Known(frozenset({"Modbus"}), None)
    assert known[PLC].protocols == {"S7comm"}
    assert known[PLC].identity is not None and known[PLC].identity.firmware == "V3.2.6"

    # A firmware change is caught against what the file kept.
    later = Inventory(known=known)
    upgraded = s7comm.build_szl_response("6ES7 315-2EH14-0AB0", (3, 3, 0))
    [change] = later.observe(packet(PLC, EWS, 102, 50000, upgraded))
    assert (change.kind, change.before, change.after) == (ChangeKind.FIRMWARE, "V3.2.6", "V3.3.0")

    damaged = {
        "10.0.0.1": "junk",
        "10.0.0.2": {"protocols": "Modbus", "identity": ["x"]},
        "10.0.0.3": {"protocols": ["modbus", 5], "identity": {"vendor": "x" * 1000, "product": 9}},
        "10.0.0.4": {"identity": {"source": "S7 SZL 0x0011"}},
    }
    known = known_from_json(damaged)
    assert set(known) == {"10.0.0.2", "10.0.0.3", "10.0.0.4"}
    assert known["10.0.0.2"] == Known() and known["10.0.0.4"] == Known()
    assert known["10.0.0.3"].protocols == {"Modbus"}
    assert known["10.0.0.3"].identity is not None and len(known["10.0.0.3"].identity.vendor or "") == MAX_TEXT
    assert known_from_json(None) == {} and known_from_json([1, 2]) == {}
    assert len(known_from_json({f"10.1.{n // 256}.{n % 256}": {} for n in range(MAX_ASSETS + 5)})) == MAX_ASSETS


def test_an_asset_new_in_this_run_raises_no_protocol_change():
    inventory = Inventory()
    inventory.observe(packet(ATTACKER, PLC, 50000, 502, modbus_request(3)))
    assert inventory.observe(packet(ATTACKER, PLC, 50000, 102, flags="S")) == []
    assert inventory.assets[ATTACKER].protocols == {"Modbus", "S7comm"}


def test_identities_from_different_responses_are_not_compared():
    before = Identity("Schneider Electric", "BMX", "v1", None, "Modbus device identification")
    inventory = Inventory(known={PLC: Known(frozenset({"Modbus", "S7comm"}), before)})
    szl = s7comm.build_szl_response("6ES7 315-2EH14-0AB0", (3, 2, 6))
    assert inventory.observe(packet(PLC, EWS, 102, 50000, szl)) == []


def test_a_mac_behind_many_addresses_is_a_routers():
    inventory = Inventory()
    for n in range(8):
        inventory.observe(packet(f"10.20.0.{n + 1}", PLC, 50000, 502, modbus_request(3)), (SIEMENS_MAC, None))
    assert all(a.vendor is None and a.shared_mac for a in inventory.assets.values())


def test_the_table_is_bounded():
    inventory = Inventory()
    for n in range(MAX_ASSETS + 10):
        inventory.observe(packet(f"10.1.{n // 250}.{n % 250 + 1}", PLC, 50000, 502, flags="S"))
    assert len(inventory.assets) <= MAX_ASSETS
    assert inventory.dropped > 0


def test_non_ot_and_broadcast_sources_are_ignored():
    inventory = Inventory()
    assert inventory.observe(packet(HMI, PLC, 50000, 80, b"GET /")) == []
    assert inventory.observe(packet("10.10.30.255", PLC, 50000, 502)) == []
    assert inventory.assets == {}


def test_changes_become_alarms_that_say_what_changed():
    inventory = Inventory(known={PLC: Known(frozenset({"S7comm"}),
                                            Identity("Siemens", "X", "V1.0.0", None, "S7 SZL 0x0011"))})
    [change] = inventory.observe(packet(PLC, EWS, 102, 50000, s7comm.build_szl_response("X", (1, 1, 0))))
    alert = as_alert(change, learned=True)
    assert alert.category == "asset"
    assert alert.severity is Severity.HIGH
    assert alert.summary == f"Firmware on {PLC} changed: V1.0.0 -> V1.1.0"
    assert alert.technique == "T0839 Module Firmware"

    [new] = Inventory().observe(packet(ATTACKER, PLC, 50000, 502, flags="S"))
    assert as_alert(new, learned=False).severity is Severity.INFO
    assert as_alert(new, learned=True).severity is Severity.MEDIUM
    assert as_alert(new, learned=True).key == (ATTACKER, "new asset")
