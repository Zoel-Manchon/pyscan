"""OT intrusion detection rules — PURE logic, no sockets, no capture library.

This is the blue-team half of the project, and it is deliberately built on the
exact same protocol codecs the scanner uses: `modbus.read_function_code`,
`iec104.parse_apdus`, `s7comm.parse_job`, `dnp3.parse_messages`,
`enip.parse_messages`. One decoder, two products. A rule
engine that re-implemented MBAP framing for itself would drift away from the
scanner the first time either was fixed.

The rules encode one idea, the same one that runs through the whole project:
    reading a device is an audit; writing to it is an operation on the plant.

So severity is a function of two things — what the message does, and whether
the source is the station that is supposed to be doing it. A `Write Single
Coil` from the HMI is a Tuesday. The identical frame from an engineering laptop
that has never spoken to that PLC before is an incident.

Everything here is bytes-and-dataclasses in, alerts out, which is why it can be
tested exhaustively without a network, a PLC, or root.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import StrEnum

from pyscan.domain import dnp3, enip, iec104, modbus, s7comm
from pyscan.domain.attack_ics import split_techniques
from pyscan.domain.ot_ports import ENIP_IO_PORT, to_server
from pyscan.domain.packet import Packet

# Addresses arrive either as a CLI string or as an already-split iterable.
Addresses = str | Iterable[str] | None


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    INFO = "INFO"


_ORDER = {Severity.CRITICAL: 3, Severity.HIGH: 2, Severity.MEDIUM: 1, Severity.INFO: 0}


def at_least(severity: Severity, floor: Severity) -> bool:
    """True when `severity` is as serious as `floor` or worse."""
    return _ORDER[severity] >= _ORDER[floor]


@dataclass(frozen=True, slots=True)
class Alert:
    """One finding, ready to print, log to a timeline, or write into a report."""

    ts: float
    severity: Severity
    src: str
    dst: str
    protocol: str
    summary: str
    technique: str  # MITRE ATT&CK for ICS
    action: str  # what a responder should actually do
    # "rule" for these rules; "deviation" from a learned baseline; "asset" for
    # an inventory change. `key` names what the finding is about, so it can be
    # accepted into a baseline later: (source, destination, protocol, operation).
    category: str = "rule"
    key: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Baseline:
    """Who is allowed to talk to what.

    `hmi` is the set of stations that legitimately drive the process; `plcs` is
    the set of devices being protected. An empty `plcs` means "protect anything
    that is spoken to on an OT port", so the engine is useful before you have
    finished mapping the site.
    """

    hmi: frozenset[str] = frozenset()
    plcs: frozenset[str] = frozenset()

    @classmethod
    def of(cls, hmi: Addresses = (), plcs: Addresses = ()) -> Baseline:
        """Build from anything iterable or comma-separated, ignoring blanks."""
        return cls(hmi=_as_set(hmi), plcs=_as_set(plcs))

    @property
    def known(self) -> bool:
        return bool(self.hmi)


def _as_set(value: Addresses) -> frozenset[str]:
    if value is None:
        return frozenset()
    items = value.split(",") if isinstance(value, str) else list(value)
    return frozenset(item.strip() for item in items if item.strip())


@dataclass
class Detector:
    """Stateful only in what it has already reported — the rules stay pure.

    The state is one set: which (source, target) pairs have already produced a
    "new talker" alert, so a chatty attacker does not flood the console with the
    same finding a thousand times.
    """

    baseline: Baseline = field(default_factory=Baseline)
    packets: int = 0
    alerts: int = 0
    hostile_sources: set[str] = field(default_factory=set)
    observed_operations: set[str] = field(default_factory=set)
    # What the incident report needs to describe the run without keeping every
    # alert: how many of each priority, and how often each technique was seen.
    severity_counts: dict[Severity, int] = field(default_factory=dict)
    technique_counts: dict[str, int] = field(default_factory=dict)
    _seen_talkers: set[tuple[str, str]] = field(default_factory=set, repr=False)

    # -- rule helpers -------------------------------------------------------
    def _protected(self, host: str | None) -> bool:
        if host is None:
            return False
        return host in self.baseline.plcs if self.baseline.plcs else True

    def _unauthorised(self, host: str | None) -> bool:
        """True when the source is definitely not the station in charge."""
        return host is not None and self.baseline.known and host not in self.baseline.hmi

    def _severity(self, src: str | None, when_hostile: Severity) -> Severity:
        if self._unauthorised(src):
            return when_hostile
        if not self.baseline.known:
            # No baseline given: a write is still worth surfacing, but we cannot
            # honestly call it unauthorised.
            return Severity.HIGH if when_hostile is Severity.CRITICAL else Severity.MEDIUM
        return Severity.INFO  # it came from the HMI: expected operation

    def _alert(
        self,
        pkt: Packet,
        severity: Severity,
        protocol: str,
        summary: str,
        technique: str,
        action: str,
    ) -> Alert:
        alert = Alert(
            ts=pkt.ts,
            severity=severity,
            src=str(pkt.src),
            dst=str(pkt.dst),
            protocol=protocol,
            summary=summary,
            technique=technique,
            action=action,
        )
        self.record(alert)
        return alert

    def record(self, alert: Alert) -> None:
        """Count an alert in the run's totals: these rules' own, or a baseline deviation."""
        self.alerts += 1
        self.severity_counts[alert.severity] = self.severity_counts.get(alert.severity, 0) + 1
        for technique_id, name in split_techniques(alert.technique):
            key = f"{technique_id} {name}"
            self.technique_counts[key] = self.technique_counts.get(key, 0) + 1
        if self._unauthorised(alert.src) and alert.severity is not Severity.INFO:
            self.hostile_sources.add(alert.src)

    # -- the entry point ----------------------------------------------------
    def feed(self, pkt: Packet) -> list[Alert]:
        """Return every alert this packet justifies (usually none)."""
        protocol = to_server(pkt)
        if protocol is None or not self._protected(pkt.dst):
            return []
        if pkt.protocol == "UDP" and pkt.dport == ENIP_IO_PORT:
            # Cyclic I/O flows both ways on 2222, and a Forward_Open on 44818,
            # which the rules do read, set it up. The learned baseline still
            # sees a new pair here.
            return []

        self.packets += 1
        out: list[Alert] = []

        syn = pkt.protocol == "TCP" and "S" in pkt.flags and "A" not in pkt.flags
        if syn and self._unauthorised(pkt.src):
            out.append(
                self._alert(
                    pkt, Severity.MEDIUM, protocol,
                    f"New connection (SYN) to OT port {pkt.dport}",
                    "T0846 Remote System Discovery",
                    "Unexpected talker reaching OT. Watch it: this is the prelude.",
                )
            )

        if not pkt.payload:
            return out

        out.extend(self._new_talker(pkt, protocol))
        if protocol == "Modbus":
            out.extend(self._modbus(pkt))
        elif protocol == "IEC-104":
            out.extend(self._iec104(pkt))
        elif protocol == "S7comm":
            out.extend(self._s7comm(pkt))
        elif protocol == "DNP3":
            out.extend(self._dnp3(pkt))
        elif protocol == "EtherNet/IP":
            out.extend(self._enip(pkt))
        return out

    # -- per-protocol rules -------------------------------------------------
    def _new_talker(self, pkt: Packet, protocol: str) -> list[Alert]:
        pair = (str(pkt.src), str(pkt.dst))
        if not self._unauthorised(pkt.src) or pair in self._seen_talkers:
            return []
        self._seen_talkers.add(pair)
        return [
            self._alert(
                pkt, Severity.HIGH, protocol,
                "Unauthorised talker sending OT traffic to a protected device",
                "T0846 Remote System Discovery",
                "Isolate the SOURCE with an ACL at the IDMZ. The HMI should be the only one here.",
            )
        ]

    def _modbus(self, pkt: Packet) -> list[Alert]:
        function = modbus.read_function_code(pkt.payload)
        if function is None:
            return []
        name = modbus.function_name(function)
        kind = modbus.classify_function(function)
        self.observed_operations.add(f"Modbus FC{function}")

        if kind is modbus.FunctionClass.WRITE:
            return [
                self._alert(
                    pkt, self._severity(pkt.src, Severity.CRITICAL), "Modbus",
                    f"WRITE to the process - FC{function} {name}",
                    "T0855 Unauthorized Command Message / T0836 Modify Parameter",
                    "Confirm the source is not the HMI, then isolate it. Do NOT reboot the PLC; "
                    "coordinate any restoration with operations.",
                )
            ]
        if kind is modbus.FunctionClass.PROGRAM:
            return [
                self._alert(
                    pkt, self._severity(pkt.src, Severity.CRITICAL), "Modbus",
                    f"Logic/file operation - FC{function} {name}",
                    "T0843 Program Download",
                    "Someone is changing what the device runs. Isolate the source and preserve evidence.",
                )
            ]
        if kind is modbus.FunctionClass.RECON and self._unauthorised(pkt.src):
            return [
                self._alert(
                    pkt, Severity.MEDIUM, "Modbus",
                    f"Reconnaissance - FC{function} {name}",
                    "T0888 Remote System Information Discovery",
                    "Enumeration usually precedes the write. Track this source now.",
                )
            ]
        return []

    def _iec104(self, pkt: Packet) -> list[Alert]:
        out: list[Alert] = []
        for apdu in iec104.parse_apdus(pkt.payload):
            if apdu.format is iec104.Format.U:
                if apdu.control == 0x13:  # STOPDT act
                    self.observed_operations.add("IEC-104 STOPDT")
                    out.append(
                        self._alert(
                            pkt, Severity.MEDIUM, "IEC-104",
                            "STOPDT act - an attempt to stop the outstation reporting",
                            "T0804 Block Reporting Message",
                            "Telemetry is being silenced. Correlate with any commands just before it; "
                            "do not trust a quiet HMI.",
                        )
                    )
                continue
            if apdu.type_id is None:
                continue

            kind = iec104.classify_type_id(apdu.type_id)
            self.observed_operations.add(f"IEC-104 T{apdu.type_id}")
            if kind is iec104.TypeClass.COMMAND:
                out.append(
                    self._alert(
                        pkt, self._severity(pkt.src, Severity.CRITICAL), "IEC-104",
                        f"CONTROL COMMAND - {apdu.name}",
                        "T0855 Unauthorized Command Message",
                        "A legitimate command from an illegitimate source is the Industroyer signature. "
                        "Isolate the source; do not cut the process.",
                    )
                )
            elif kind is iec104.TypeClass.SYSTEM and self._unauthorised(pkt.src):
                out.append(
                    self._alert(
                        pkt, Severity.MEDIUM, "IEC-104",
                        f"Reconnaissance - {apdu.name}",
                        "T0888 Remote System Information Discovery",
                        "An interrogation from a non-HMI source usually precedes the command.",
                    )
                )
        return out

    def _s7comm(self, pkt: Packet) -> list[Alert]:
        job = s7comm.parse_job(pkt.payload)
        if job is None or job.rosctr != 0x01:  # only requests, not the PLC replies
            return []
        self.observed_operations.add(f"S7 {job.name}")

        if job.job_class is s7comm.JobClass.PROGRAM:
            return [
                self._alert(
                    pkt, self._severity(pkt.src, Severity.CRITICAL), "S7comm",
                    f"Block transfer - {job.name}",
                    "T0843 Program Download",
                    "Control logic is being read or replaced. Isolate the source and preserve the capture.",
                )
            ]
        if job.job_class is s7comm.JobClass.CONTROL:
            return [
                self._alert(
                    pkt, self._severity(pkt.src, Severity.CRITICAL), "S7comm",
                    f"CPU control - {job.name}",
                    "T0858 Change Operating Mode / T0813 Denial of Control",
                    "Someone is starting or stopping the CPU. Alert operations before anything else.",
                )
            ]
        if job.job_class is s7comm.JobClass.WRITE:
            return [
                self._alert(
                    pkt, self._severity(pkt.src, Severity.CRITICAL), "S7comm",
                    f"WRITE to the process - {job.name}",
                    "T0855 Unauthorized Command Message",
                    "Confirm the source, then isolate it. Do not stop the CPU yourself.",
                )
            ]
        return []

    def _dnp3(self, pkt: Packet) -> list[Alert]:
        out: list[Alert] = []
        for message in dnp3.parse_messages(pkt.payload):
            if message.is_response or not message.from_master:
                continue
            self.observed_operations.add(f"DNP3 {message.name}")
            rule = _DNP3_RULES.get(message.function) or _DNP3_KIND_RULES.get(message.kind)
            if rule is None or message.function == _DNP3_SELECT:
                continue
            when_hostile, summary, technique, action = rule
            out.append(
                self._alert(
                    pkt, self._severity(pkt.src, when_hostile), "DNP3",
                    f"{summary} - {message.name} (outstation {message.destination})",
                    technique, action,
                )
            )
        return out

    def _enip(self, pkt: Packet) -> list[Alert]:
        out: list[Alert] = []
        for message in enip.parse_messages(pkt.payload):
            if message.reply:
                continue  # a device answering ListIdentity, not anyone asking
            if message.discovery:
                self.observed_operations.add(f"EtherNet/IP {message.name}")
                if self._unauthorised(pkt.src):
                    out.append(
                        self._alert(
                            pkt, Severity.MEDIUM, "EtherNet/IP",
                            f"Reconnaissance - {message.name}",
                            "T0888 Remote System Information Discovery",
                            "The device just told this source its vendor, model and firmware. "
                            "Track the source: the next message is aimed.",
                        )
                    )
                continue
            # One alarm per kind of operation in a message, however many
            # requests a Multiple Service Packet bundles.
            grouped: dict[enip.ServiceKind, list[enip.CipRequest]] = {}
            for request in message.requests:
                self.observed_operations.add(f"EtherNet/IP {request.name}")
                if request.kind in _ENIP_RULES:
                    grouped.setdefault(request.kind, []).append(request)
            for kind, requests in grouped.items():
                when_hostile, summary, technique, action = _ENIP_RULES[kind]
                first = requests[0]
                more = f" (+{len(requests) - 1} more)" if len(requests) > 1 else ""
                target = f" on {first.target}" if first.target else ""
                out.append(
                    self._alert(
                        pkt, self._severity(pkt.src, when_hostile), "EtherNet/IP",
                        f"{summary} - {first.name}{target}{more}",
                        technique, action,
                    )
                )
        return out


# What each DNP3 function earns, when it comes from the wrong station:
# (severity, summary, technique, action).
_Rule = tuple[Severity, str, str, str]
_DNP3_OPERATE: _Rule = (
    Severity.CRITICAL, "CONTROL COMMAND", "T0855 Unauthorized Command Message",
    "An output was driven. Confirm with operations what moved, isolate the source, "
    "and do not trip the outstation yourself.",
)
_DNP3_RESTART: _Rule = (
    Severity.CRITICAL, "Outstation restart", "T0816 Device Restart/Shutdown",
    "The outstation is being restarted: it stops reporting while it boots. "
    "Isolate the source and watch for commands in the blind window.",
)
_DNP3_RULES: dict[int, _Rule] = {
    **dict.fromkeys(dnp3.OPERATE, _DNP3_OPERATE),
    **dict.fromkeys(dnp3.RESTART, _DNP3_RESTART),
    dnp3.DISABLE_UNSOLICITED: (
        Severity.HIGH, "Reporting silenced", "T0804 Block Reporting Message",
        "The outstation was told to stop reporting changes. Re-enable it from the master "
        "and treat a quiet HMI as untrustworthy until you have.",
    ),
}
_DNP3_KIND_RULES: dict[dnp3.FunctionKind, _Rule] = {
    dnp3.FunctionKind.MODE: (
        Severity.CRITICAL, "Application control", "T0858 Change Operating Mode",
        "Someone is initialising, starting or stopping the outstation's application. "
        "Alert operations before anything else.",
    ),
    dnp3.FunctionKind.FILE: (
        Severity.HIGH, "File transfer", "T0867 Lateral Tool Transfer",
        "Configuration or firmware is moving to or from the outstation. Preserve the capture "
        "and compare the device's files with a known-good copy.",
    ),
    dnp3.FunctionKind.PROGRAM: (
        Severity.CRITICAL, "Configuration change", "T0843 Program Download",
        "A configuration is being saved or activated on the outstation. Isolate the source "
        "and preserve evidence before anyone reverts it.",
    ),
    dnp3.FunctionKind.WRITE: (
        Severity.HIGH, "Value change", "T0836 Modify Parameter",
        "A value on the outstation was changed. Check it against the setpoint sheet.",
    ),
}
# Select is the first half of select-before-operate: the Operate that follows
# is what the rules alarm on, so a Select alone raises nothing.
_DNP3_SELECT = 3

_ENIP_RULES: dict[enip.ServiceKind, _Rule] = {
    enip.ServiceKind.WRITE: (
        Severity.CRITICAL, "WRITE to the process", "T0855 Unauthorized Command Message",
        "A tag in the controller was written. Confirm the source is not the HMI, then isolate it.",
    ),
    enip.ServiceKind.SET_ATTRIBUTE: (
        Severity.CRITICAL, "Device parameter changed", "T0836 Modify Parameter",
        "A CIP attribute on the device was set. Read it back and compare it with the configuration.",
    ),
    enip.ServiceKind.RESET: (
        Severity.CRITICAL, "Device reset", "T0816 Device Restart/Shutdown",
        "The device or one of its objects is being reset. Isolate the source; expect a gap in data.",
    ),
    enip.ServiceKind.MODE: (
        Severity.CRITICAL, "Controller mode change", "T0858 Change Operating Mode",
        "Someone is starting or stopping the controller. Alert operations before anything else.",
    ),
    enip.ServiceKind.DOWNLOAD: (
        Severity.CRITICAL, "Program download", "T0843 Program Download",
        "Logic or a file is being written to the device. Isolate the source and preserve the capture.",
    ),
    enip.ServiceKind.UPLOAD: (
        Severity.HIGH, "Program upload", "T0845 Program Upload",
        "The device's logic or files are being copied off it: the attacker is studying the process.",
    ),
}
