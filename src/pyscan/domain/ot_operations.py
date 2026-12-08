"""What an OT request does, in one vocabulary for every protocol. PURE.

Each codec has its own classes: Modbus function classes, IEC-104 type
classes, S7 job classes, DNP3 function kinds, CIP service kinds. The
inventory and the learned baseline need one scale across all of them, the
operation classes an analyst reasons in:

    read         polling values: what an HMI does all day
    write        changing a value or driving an output
    program      logic, configuration or files moving to or from the device
    mode change  start, stop, restart, or switching reporting off
    diagnostics  identification and interrogation: what a scanner does
    other        session upkeep, cyclic I/O, anything unclassified

Only requests count: a request is what someone chose to do to a device.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from pyscan.domain import dnp3, enip, iec104, modbus, s7comm
from pyscan.domain.ot_ports import ENIP_IO_PORT, to_server
from pyscan.domain.packet import Packet


class OpClass(StrEnum):
    READ = "read"
    WRITE = "write"
    PROGRAM = "program"
    MODE = "mode change"
    DIAGNOSTICS = "diagnostics"
    OTHER = "other"


@dataclass(frozen=True, slots=True)
class Operation:
    protocol: str
    op: OpClass
    name: str  # what the protocol calls it, for evidence: "FC6 Write Single Register"


_MODBUS = {
    modbus.FunctionClass.READ: OpClass.READ,
    modbus.FunctionClass.WRITE: OpClass.WRITE,
    modbus.FunctionClass.PROGRAM: OpClass.PROGRAM,
    modbus.FunctionClass.RECON: OpClass.DIAGNOSTICS,
    modbus.FunctionClass.OTHER: OpClass.OTHER,
}
_S7 = {
    s7comm.JobClass.READ: OpClass.READ,
    s7comm.JobClass.WRITE: OpClass.WRITE,
    s7comm.JobClass.PROGRAM: OpClass.PROGRAM,
    s7comm.JobClass.CONTROL: OpClass.MODE,
    s7comm.JobClass.SETUP: OpClass.OTHER,
    s7comm.JobClass.OTHER: OpClass.OTHER,
}
_DNP3 = {
    dnp3.FunctionKind.READ: OpClass.READ,
    dnp3.FunctionKind.WRITE: OpClass.WRITE,
    dnp3.FunctionKind.MODE: OpClass.MODE,
    dnp3.FunctionKind.FILE: OpClass.PROGRAM,
    dnp3.FunctionKind.PROGRAM: OpClass.PROGRAM,
    dnp3.FunctionKind.OTHER: OpClass.OTHER,
}
_CIP = {
    enip.ServiceKind.READ: OpClass.READ,
    enip.ServiceKind.WRITE: OpClass.WRITE,
    enip.ServiceKind.SET_ATTRIBUTE: OpClass.WRITE,
    enip.ServiceKind.RESET: OpClass.MODE,
    enip.ServiceKind.MODE: OpClass.MODE,
    enip.ServiceKind.DOWNLOAD: OpClass.PROGRAM,
    enip.ServiceKind.UPLOAD: OpClass.PROGRAM,
    enip.ServiceKind.SESSION: OpClass.OTHER,
    enip.ServiceKind.OTHER: OpClass.OTHER,
}
# IEC-104 system messages: interrogations poll values, the rest is upkeep.
_IEC104_READS = frozenset({100, 101, 102})  # C_IC, C_CI, C_RD
_IEC104_RESET_PROCESS = 105  # C_RP: restarts the outstation's process
_STOPDT_ACT = 0x13


def _modbus(payload: bytes) -> list[Operation]:
    function = modbus.read_function_code(payload)
    if function is None:
        return []
    name = f"FC{function} {modbus.function_name(function)}"
    return [Operation("Modbus", _MODBUS[modbus.classify_function(function)], name)]


def _iec104(payload: bytes) -> list[Operation]:
    out: list[Operation] = []
    for apdu in iec104.parse_apdus(payload):
        if apdu.format is iec104.Format.U:
            if apdu.control == _STOPDT_ACT:
                out.append(Operation("IEC-104", OpClass.MODE, "STOPDT act"))
            continue
        if apdu.type_id is None:
            continue
        kind = iec104.classify_type_id(apdu.type_id)
        if apdu.type_id == _IEC104_RESET_PROCESS:
            op = OpClass.MODE
        elif kind is iec104.TypeClass.COMMAND:
            op = OpClass.WRITE
        elif apdu.type_id in _IEC104_READS:
            op = OpClass.READ
        elif kind is iec104.TypeClass.SYSTEM:
            op = OpClass.DIAGNOSTICS
        else:
            op = OpClass.OTHER  # monitor data sent towards the outstation: unusual, kept
        out.append(Operation("IEC-104", op, apdu.name))
    return out


def _s7(payload: bytes) -> list[Operation]:
    job = s7comm.parse_job(payload)
    if job is None:
        return []
    if job.rosctr == 0x07:  # userdata: SZL reads, block listings, diagnostics
        return [Operation("S7comm", OpClass.DIAGNOSTICS, "Userdata")]
    if job.rosctr != 0x01:
        return []
    return [Operation("S7comm", _S7[job.job_class], job.name)]


def _dnp3(payload: bytes) -> list[Operation]:
    return [
        Operation("DNP3", _DNP3.get(message.kind, OpClass.OTHER), message.name)
        for message in dnp3.parse_messages(payload)
        if message.from_master and not message.is_response
    ]


def _enip(payload: bytes) -> list[Operation]:
    out: list[Operation] = []
    for message in enip.parse_messages(payload):
        if message.reply:
            continue
        if message.discovery:
            out.append(Operation("EtherNet/IP", OpClass.DIAGNOSTICS, message.name))
            continue
        out += [Operation("EtherNet/IP", _CIP[request.kind], request.name) for request in message.requests]
    return out


_DECODERS = {"Modbus": _modbus, "IEC-104": _iec104, "S7comm": _s7, "DNP3": _dnp3, "EtherNet/IP": _enip}


def operations(packet: Packet) -> list[Operation]:
    """The requests a packet makes of an OT device, each once, in order."""
    protocol = to_server(packet)
    if protocol is None or not packet.payload:
        return []
    if packet.protocol == "UDP" and packet.dport == ENIP_IO_PORT:
        return [Operation(protocol, OpClass.OTHER, "Cyclic I/O")]
    decoder = _DECODERS.get(protocol)
    found = decoder(packet.payload) if decoder else []
    return list(dict.fromkeys(found))


def is_reply(packet: Packet) -> bool:
    """True for a device's answer that arrives on the port requests use.

    A ListIdentity reply over UDP often goes from port 44818 to port 44818,
    so the port alone would read it as a request to the asker.
    """
    if to_server(packet) != "EtherNet/IP" or not packet.payload:
        return False
    return any(message.reply for message in enip.parse_messages(packet.payload))
