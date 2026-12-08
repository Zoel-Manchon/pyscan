"""Learning a baseline: the one code path the CLI and the console both use."""

from __future__ import annotations

import json

from pyscan.application.learn_service import LearnService
from pyscan.domain import ot_traffic
from pyscan.domain.inventory import Inventory, known_from_json
from pyscan.domain.learned_baseline import Matrix
from pyscan.domain.packet import LINKTYPE_ETHERNET


def normal_frames() -> list[tuple[float, int, bytes]]:
    return [(ts, LINKTYPE_ETHERNET, raw) for ts, raw in ot_traffic.build_normal_frames()]


def test_a_normal_shift_becomes_a_matrix_and_an_inventory() -> None:
    frames = normal_frames()
    service = LearnService()
    matrix = service.run([None, *frames, None])  # heartbeats are not frames
    assert service.frames == len(frames)
    assert len(matrix.edges) == 13 and matrix.packets > 0
    assets = service.inventory.assets
    assert {ot_traffic.HMI, ot_traffic.EWS, ot_traffic.PLC, ot_traffic.LINE_PLC} <= set(assets)

    # The file it writes holds both, and reads back the same.
    document = json.loads(json.dumps(service.baseline_file()))
    assert Matrix.from_json(document).edges == matrix.edges
    known = known_from_json(document["assets"])
    plc = known[ot_traffic.PLC]
    assert plc.protocols == {"Modbus"} and plc.identity is not None and plc.identity.product == "BMX P34 2020"


def test_learning_stops_when_asked() -> None:
    service = LearnService()
    service.run(normal_frames(), cancelled=lambda: service.frames >= 5)
    assert service.frames == 5


def test_learning_continues_from_a_known_inventory() -> None:
    first = LearnService()
    first.run(normal_frames())
    known = known_from_json(first.baseline_file()["assets"])
    again = LearnService(Inventory(known=known))
    again.run(normal_frames())
    changes, _ = again.inventory.take()
    assert changes == []  # the same shift twice: nothing new, nothing changed
