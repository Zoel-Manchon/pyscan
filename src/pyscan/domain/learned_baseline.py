"""A learned baseline: who talks to whom, and how, while nothing is wrong. PURE.

`--hmi` asks a person to know which station drives the process. A plant
often does not know, or knows it wrongly. So pyscan can learn it instead:
watch a capture of normal operation and record the communication matrix,

    source -> destination, protocol, operation class (read, write, program,
    mode change, diagnostics, other), with counts and first and last seen

and afterwards alarm on what departs from it:

    new talker pair      a source speaking a protocol to a device it never did
    new operation        a known pair doing something it never did: a write
                         where it only read, a program download, a mode change
    a write from a source that never wrote, to anything

Learning trusts what it sees: learn on a capture you believe is clean, and
review the matrix before relying on it. Accepting a deviation adds the one
edge it names, as a new version; nothing is ever edited in place.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, TypeGuard

from pyscan.domain.attack_ics import DEVIATION_TECHNIQUES
from pyscan.domain.inventory import Role, address_key, infer_role, is_unicast
from pyscan.domain.ot_detect import Alert, Severity
from pyscan.domain.ot_operations import OpClass, is_reply, operations
from pyscan.domain.ot_ports import OT_PROTOCOLS, to_server
from pyscan.domain.packet import Packet

FORMAT = 1
MAX_EDGES = 20_000  # a hostile capture must not grow the matrix without bound
MAX_NAMES = 6  # operation names kept per edge, as evidence
MAX_TEXT = 80  # characters kept of any string loaded from JSON

Key = tuple[str, str, str, str]  # source, destination, protocol, operation class


@dataclass(frozen=True, slots=True, order=True)
class Edge:
    src: str
    dst: str
    protocol: str
    op: OpClass

    @property
    def pair(self) -> tuple[str, str, str]:
        return self.src, self.dst, self.protocol

    @property
    def key(self) -> Key:
        return self.src, self.dst, self.protocol, self.op.value


@dataclass(frozen=True, slots=True)
class EdgeStats:
    count: int
    first: float
    last: float
    names: tuple[str, ...] = ()


def edges_of(packet: Packet) -> list[tuple[Edge, str]]:
    """Each (edge, operation name) a request to an OT device contributes."""
    protocol = to_server(packet)
    if protocol is None or packet.src is None or packet.dst is None or is_reply(packet):
        return []
    src, dst = packet.src, packet.dst
    found = operations(packet)
    if not found:
        name = "unclassified" if packet.payload else "connection"
        return [(Edge(src, dst, protocol, OpClass.OTHER), name)]
    return [(Edge(src, dst, protocol, item.op), item.name) for item in found]


@dataclass(frozen=True, slots=True)
class Suggestion:
    """Which stations the matrix says drive the process, and which are driven."""

    hmi: tuple[str, ...]
    engineering: tuple[str, ...]
    plcs: tuple[str, ...]
    others: tuple[str, ...]
    evidence: Mapping[str, str]

    @property
    def authorised(self) -> tuple[str, ...]:
        """Every station that sent requests while the site was learned: the `--hmi` set."""
        return tuple(sorted({*self.hmi, *self.engineering, *self.others}, key=address_key))


@dataclass(frozen=True)
class Matrix:
    """What normal looks like: the learned communication matrix."""

    edges: Mapping[Edge, EdgeStats] = field(default_factory=dict)
    packets: int = 0
    window: tuple[float, float] | None = None

    @property
    def pairs(self) -> frozenset[tuple[str, str, str]]:
        return frozenset(edge.pair for edge in self.edges)

    @property
    def writers(self) -> frozenset[str]:
        return frozenset(edge.src for edge in self.edges if edge.op is OpClass.WRITE)

    def suggest(self) -> Suggestion:
        served: dict[str, set[str]] = {}
        sent: dict[str, dict[OpClass, int]] = {}
        for edge, stats in self.edges.items():
            if is_unicast(edge.dst):
                served.setdefault(edge.dst, set()).add(edge.protocol)
            counts = sent.setdefault(edge.src, {})
            counts[edge.op] = counts.get(edge.op, 0) + stats.count
        roles: dict[Role, list[str]] = {role: [] for role in Role}
        evidence: dict[str, str] = {}
        for address in sorted({*served, *sent}, key=address_key):
            role, why = infer_role(served.get(address, ()), sent.get(address, {}))
            roles[role].append(address)
            evidence[address] = why
        # A PLC that also sends requests (peer-to-peer messaging) drives too.
        clients = sorted(set(sent) - set(roles[Role.HMI]) - set(roles[Role.ENGINEERING]), key=address_key)
        return Suggestion(
            hmi=tuple(roles[Role.HMI]),
            engineering=tuple(roles[Role.ENGINEERING]),
            plcs=tuple(roles[Role.PLC]),
            others=tuple(clients),
            evidence=evidence,
        )

    def accept(self, key: Iterable[object], ts: float) -> Matrix:
        """A new matrix with the edge `key` names added: accepting a deviation."""
        edge = edge_from_key(key)
        if edge is None:
            raise ValueError("not an edge of the matrix: (source, destination, protocol, operation)")
        edges = dict(self.edges)
        if edge not in edges:
            edges[edge] = EdgeStats(0, ts, ts, ("accepted",))
        return Matrix(edges, self.packets, self.window)

    def to_json(self) -> dict[str, Any]:
        return {
            "format": FORMAT,
            "packets": self.packets,
            "window": list(self.window) if self.window else None,
            "edges": [
                {
                    "src": edge.src, "dst": edge.dst, "protocol": edge.protocol, "op": edge.op.value,
                    "count": stats.count, "first": stats.first, "last": stats.last, "names": list(stats.names),
                }
                for edge, stats in sorted(self.edges.items())
            ],
        }

    @classmethod
    def from_json(cls, data: object) -> Matrix:
        """Load a stored matrix, keeping only well-formed edges."""
        if not isinstance(data, dict):
            return cls()
        edges: dict[Edge, EdgeStats] = {}
        raw_edges = data.get("edges")
        for item in raw_edges if isinstance(raw_edges, list) else []:
            if len(edges) >= MAX_EDGES:
                break
            parsed = _edge_from_json(item)
            if parsed is not None:
                edges[parsed[0]] = parsed[1]
        window = data.get("window")
        span = None
        if isinstance(window, list) and len(window) == 2 and all(_number(v) for v in window):
            span = (float(window[0]), float(window[1]))
        packets = data.get("packets")
        return cls(edges, packets if isinstance(packets, int) and packets >= 0 else 0, span)


def edge_from_key(key: Iterable[object]) -> Edge | None:
    parts = [part for part in key if isinstance(part, str)]
    if len(parts) != 4:
        return None
    src, dst, protocol, op = parts
    if protocol not in OT_PROTOCOLS or op not in {item.value for item in OpClass}:
        return None
    if not src or not dst or len(src) > MAX_TEXT or len(dst) > MAX_TEXT:
        return None
    return Edge(src, dst, protocol, OpClass(op))


def _number(value: object) -> TypeGuard[int | float]:
    return isinstance(value, int | float) and not isinstance(value, bool)


def _edge_from_json(item: object) -> tuple[Edge, EdgeStats] | None:
    if not isinstance(item, dict):
        return None
    edge = edge_from_key([item.get("src"), item.get("dst"), item.get("protocol"), item.get("op")])
    count, first, last = item.get("count"), item.get("first"), item.get("last")
    if edge is None or not isinstance(count, int) or count < 0 or not _number(first) or not _number(last):
        return None
    names = item.get("names")
    kept = tuple(name[:MAX_TEXT] for name in names if isinstance(name, str))[:MAX_NAMES] if isinstance(
        names, list
    ) else ()
    return edge, EdgeStats(count, float(first), float(last), kept)


@dataclass
class Learner:
    """Builds a matrix from packets, one at a time: a capture or a live window."""

    edges: dict[Edge, EdgeStats] = field(default_factory=dict)
    packets: int = 0
    dropped: int = 0
    first: float | None = None
    last: float | None = None

    def observe(self, packet: Packet) -> None:
        found = edges_of(packet)
        if not found:
            return
        self.packets += 1
        self.first = packet.ts if self.first is None else min(self.first, packet.ts)
        self.last = packet.ts if self.last is None else max(self.last, packet.ts)
        for edge, name in found:
            stats = self.edges.get(edge)
            if stats is None:
                if len(self.edges) >= MAX_EDGES:
                    self.dropped += 1
                    continue
                stats = EdgeStats(0, packet.ts, packet.ts)
            names = stats.names if name in stats.names or len(stats.names) >= MAX_NAMES else (*stats.names, name)
            first, last = min(stats.first, packet.ts), max(stats.last, packet.ts)
            self.edges[edge] = EdgeStats(stats.count + 1, first, last, names)

    def matrix(self) -> Matrix:
        window = (self.first, self.last) if self.first is not None and self.last is not None else None
        return Matrix(dict(self.edges), self.packets, window)


class DeviationKind(StrEnum):
    NEW_PAIR = "new pair"
    NEW_OPERATION = "new operation"
    NEVER_WROTE = "never wrote"


# The operation classes whose first appearance on a pair is worth an alarm.
_NOTABLE: dict[OpClass, Severity] = {
    OpClass.WRITE: Severity.HIGH,
    OpClass.PROGRAM: Severity.CRITICAL,
    OpClass.MODE: Severity.CRITICAL,
    OpClass.DIAGNOSTICS: Severity.MEDIUM,
}

# How a deviation's summary names each class of operation.
_NOUNS: dict[OpClass, str] = {
    OpClass.WRITE: "a write",
    OpClass.PROGRAM: "a program transfer",
    OpClass.MODE: "a mode change",
    OpClass.DIAGNOSTICS: "a diagnostic request",
    OpClass.READ: "a read",
    OpClass.OTHER: "a request",
}


@dataclass
class Watcher:
    """Compares live traffic with a matrix and alarms on what departs from it.

    Each deviation is raised once per run: a new pair that keeps talking is
    one finding, not ten thousand.
    """

    matrix: Matrix
    version: int = 0
    deviations: int = 0
    _raised: set[Key] = field(default_factory=set, repr=False)
    _pairs: frozenset[tuple[str, str, str]] = field(default=frozenset(), repr=False)
    _writers: frozenset[str] = field(default=frozenset(), repr=False)

    def __post_init__(self) -> None:
        self._pairs = self.matrix.pairs
        self._writers = self.matrix.writers

    def feed(self, packet: Packet) -> list[Alert]:
        out: list[Alert] = []
        for edge, name in edges_of(packet):
            if edge.pair not in self._pairs:
                pair_key: Key = (edge.src, edge.dst, edge.protocol, OpClass.OTHER.value)
                out += self._raise(packet, DeviationKind.NEW_PAIR, edge, name, pair_key)
            if edge.op is OpClass.WRITE and edge.src not in self._writers:
                out += self._raise(packet, DeviationKind.NEVER_WROTE, edge, name, edge.key)
            elif edge.op in _NOTABLE and edge not in self.matrix.edges:
                out += self._raise(packet, DeviationKind.NEW_OPERATION, edge, name, edge.key)
        return out

    def _raise(self, packet: Packet, kind: DeviationKind, edge: Edge, name: str, key: Key) -> list[Alert]:
        if key in self._raised:
            return []
        self._raised.add(key)
        self.deviations += 1
        severity, summary, technique, action = _describe(kind, edge, name, known=edge.pair in self._pairs)
        return [
            Alert(
                ts=packet.ts, severity=severity, src=edge.src, dst=edge.dst, protocol=edge.protocol,
                summary=summary, technique=technique, action=action, category="deviation", key=key,
            )
        ]


def _describe(kind: DeviationKind, edge: Edge, name: str, *, known: bool) -> tuple[Severity, str, str, str]:
    lead = "Not in the learned baseline"
    if kind is DeviationKind.NEW_PAIR:
        return (
            Severity.HIGH,
            f"{lead}: this source never spoke {edge.protocol} to this device ({name})",
            DEVIATION_TECHNIQUES["new pair"],
            "A talker the site never had. Identify the source; if nobody owns it, isolate it.",
        )
    if kind is DeviationKind.NEVER_WROTE:
        return (
            Severity.CRITICAL,
            f"{lead}: a write from a source that never wrote - {name}",
            DEVIATION_TECHNIQUES["never wrote"],
            "Nothing this source sent while the site was learned changed a value. Confirm with "
            "operations what moved, then isolate the source.",
        )
    severity = _NOTABLE.get(edge.op, Severity.MEDIUM)
    action = (
        "A known talker doing something new. Ask its owner whether it was planned; if it was, "
        "accept it into the baseline."
        if known
        else "A talker the site never had, and already doing more than connect. Identify the source; "
        "if nobody owns it, isolate it."
    )
    return (
        severity,
        f"{lead}: {_NOUNS[edge.op]}, which this pair never sent - {name}",
        DEVIATION_TECHNIQUES.get(edge.op.value, DEVIATION_TECHNIQUES["new pair"]),
        action,
    )
