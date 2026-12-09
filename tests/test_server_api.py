"""The console's API: who may reach it, and what it does once they have.

Everything runs in-process through Starlette's TestClient, against a real
Engine on a temporary data folder. The only network traffic is loopback: a
connect scan of a local listener, and SIEM events to a local collector.
"""

from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx2")  # what Starlette's TestClient is built on

from fastapi.testclient import TestClient  # noqa: E402
from starlette.websockets import WebSocketDisconnect  # noqa: E402

from pyscan.adapters.capture.pcap_writer import write_pcap  # noqa: E402
from pyscan.domain import ot_traffic  # noqa: E402
from pyscan.domain.ot_detect import Alert, Severity  # noqa: E402
from pyscan.server.api import Console  # noqa: E402
from pyscan.server.config import Mode, ServerConfig  # noqa: E402
from pyscan.server.engine import Engine  # noqa: E402
from pyscan.server.security import SUBPROTOCOL  # noqa: E402

PORT = 8750
BASE = f"http://127.0.0.1:{PORT}"
EVENTS = f"ws://127.0.0.1:{PORT}/api/v1/events"


def make_engine(tmp_path: Path, mode: Mode = Mode.DESKTOP) -> Engine:
    return Engine(ServerConfig(data_dir=tmp_path / "data", port=PORT, token="t0ken-for-tests", mode=mode))


@pytest.fixture
def engine(tmp_path: Path):
    engine = make_engine(tmp_path)
    try:
        yield engine
    finally:
        engine.close()


@pytest.fixture
def client(engine: Engine):
    with TestClient(Console(engine), base_url=BASE) as client:
        client.headers["Authorization"] = f"Bearer {engine.config.token}"
        yield client


def wait_for_run(client: TestClient, run_id: int, timeout: float = 10.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        run = client.get(f"/api/v1/runs/{run_id}").json()
        if run["status"] != "running":
            return run
        time.sleep(0.02)
    raise AssertionError(f"run {run_id} still running after {timeout} s")


def lab_capture(client: TestClient) -> dict[str, Any]:
    made = client.post("/api/v1/lab")
    assert made.status_code == 201
    return made.json()


def replay_lab(client: TestClient, **extra: Any) -> dict[str, Any]:
    lab = lab_capture(client)
    body = {"capture_id": lab["capture"]["id"], "hmi": lab["hmi"], "plcs": lab["plcs"], **extra}
    started = client.post("/api/v1/monitor/replay", json=body)
    assert started.status_code == 201, started.text
    return started.json()


# ---------------------------------------------------------------------------
# the gate: token, Host, Origin
# ---------------------------------------------------------------------------
def test_an_api_request_without_the_token_is_refused(engine: Engine) -> None:
    with TestClient(Console(engine), base_url=BASE) as anonymous:
        response = anonymous.get("/api/v1/status")
    assert response.status_code == 401
    assert "token" in response.text


def test_a_wrong_token_is_refused(engine: Engine) -> None:
    with TestClient(Console(engine), base_url=BASE) as client:
        response = client.get("/api/v1/status", headers={"Authorization": "Bearer not-the-token"})
    assert response.status_code == 401


def test_the_right_token_is_let_in(client: TestClient) -> None:
    response = client.get("/api/v1/status")
    assert response.status_code == 200
    body = response.json()
    assert body["version"] and body["mode"] == "desktop"
    assert body["schema"] == 8 and body["sites"] == ["local"] and body["sensors"] is None
    assert "Modbus" in body["captures"]["protocols"] and body["captures"]["local_files"] is True


def test_a_foreign_host_header_is_refused_even_with_the_token(client: TestClient) -> None:
    # DNS rebinding: an attacker's name, now resolving to 127.0.0.1.
    response = client.get("/api/v1/status", headers={"Host": f"attacker.example:{PORT}"})
    assert response.status_code == 421
    assert client.get("/api/v1/status", headers={"Host": "127.0.0.1:9999"}).status_code == 421


def test_localhost_and_ipv6_loopback_are_this_console(client: TestClient) -> None:
    for host in (f"localhost:{PORT}", f"[::1]:{PORT}"):
        assert client.get("/api/v1/status", headers={"Host": host}).status_code == 200


def test_a_request_from_another_origin_is_refused(client: TestClient) -> None:
    response = client.post(
        "/api/v1/scans",
        json={"target": "127.0.0.1", "confirmed": True},
        headers={"Origin": "https://evil.example"},
    )
    assert response.status_code == 403
    assert "access-control-allow-origin" not in response.headers
    assert client.get("/api/v1/runs").json() == []


def test_the_console_own_origin_is_accepted(client: TestClient) -> None:
    assert client.get("/api/v1/status", headers={"Origin": BASE}).status_code == 200


def test_the_page_needs_a_signed_in_session(engine: Engine) -> None:
    with TestClient(Console(engine), base_url=BASE, follow_redirects=False) as browser:
        assert browser.get("/").status_code == 401
        assert browser.get("/static/app.js").status_code == 401
        assert browser.get("/auth?token=wrong").status_code == 401

        signed_in = browser.get(f"/auth?token={engine.config.token}")
        assert signed_in.status_code == 303
        assert signed_in.headers["location"] == "/"
        cookie = signed_in.headers["set-cookie"].lower()
        assert "httponly" in cookie and "samesite=strict" in cookie

        page = browser.get("/")
        assert page.status_code == 200
        # The page gets its session's own key, never the per-launch token.
        assert engine.config.token not in page.text
        key = re.search(r'name="pyscan-key" content="([^"]+)"', page.text)
        assert key is not None
        script = browser.get("/static/app.js")
        assert script.status_code == 200
        assert script.headers["cache-control"] == "no-cache"  # an upgrade never mixes old and new modules
        # The session cookie opens the page, never the API: that needs the key, sent as a header.
        assert browser.get("/api/v1/status").status_code == 401
        assert browser.get("/api/v1/status", headers={"Authorization": f"Bearer {key[1]}"}).status_code == 200
        # The desktop window has no accounts and no sign-in page.
        assert browser.get("/api/v1/session", headers={"Authorization": f"Bearer {key[1]}"}).json()["accounts"] is False
        assert browser.get("/login").status_code == 404


def test_every_response_carries_the_security_headers(client: TestClient) -> None:
    response = client.get("/api/v1/status")
    csp = response.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "frame-ancestors 'none'" in csp
    assert f"ws://127.0.0.1:{PORT}" in csp
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["cache-control"] == "no-store"
    refused = client.get("/api/v1/status", headers={"Host": "evil.example"})
    assert refused.headers["x-frame-options"] == "DENY"


def test_the_websocket_needs_the_token_and_the_right_origin(client: TestClient, engine: Engine) -> None:
    with pytest.raises(WebSocketDisconnect), client.websocket_connect(EVENTS, subprotocols=[SUBPROTOCOL]):
        pass
    with (
        pytest.raises(WebSocketDisconnect),
        client.websocket_connect(EVENTS, subprotocols=[SUBPROTOCOL, f"bearer.{engine.config.token}"],
                                 headers={"Origin": "https://evil.example"}),
    ):
        pass
    with client.websocket_connect(
        EVENTS, subprotocols=[SUBPROTOCOL, f"bearer.{engine.config.token}"], headers={"Origin": BASE}
    ) as socket:
        assert socket.accepted_subprotocol == SUBPROTOCOL
        assert socket.receive_json()["kind"] == "hello"


# ---------------------------------------------------------------------------
# transmitting: consent first, and a record
# ---------------------------------------------------------------------------
def test_a_scan_is_refused_until_it_is_confirmed(client: TestClient) -> None:
    response = client.post("/api/v1/scans", json={"target": "127.0.0.1", "ports": "80,502", "retries": 1})
    assert response.status_code == 428
    assert "confirm" in response.json()["detail"]
    # The refusal says what would be sent, for the console to put to the operator.
    plan = response.json()["plan"]
    assert plan["what"] == "scan" and plan["targets"] == "127.0.0.1" and plan["addresses"] == 1
    assert plan["ports"] == 2 and plan["most_probes"] == 4
    assert plan["ot"] is True and plan["ot_ports"] == [502]
    assert plan["ot_names"] == ["Modbus (502)"]
    assert client.get("/api/v1/runs").json() == []
    assert client.get("/api/v1/audit").json() == []


def test_a_sweep_plan_counts_the_addresses(client: TestClient) -> None:
    response = client.post("/api/v1/sweeps", json={"network": "10.0.0.0/29", "ports": "22,80", "technique": "modbus"})
    assert response.status_code == 428
    plan = response.json()["plan"]
    assert plan["what"] == "sweep" and plan["addresses"] == 6 and plan["ports"] == 2
    assert plan["ot"] is True and plan["ot_ports"] == [] and plan["discovery"] is True
    assert client.get("/api/v1/runs").json() == []


def test_a_confirmed_scan_runs_and_is_audited(client: TestClient, tcp_server: tuple[str, int]) -> None:
    host, port = tcp_server
    started = client.post(
        "/api/v1/scans", json={"target": host, "ports": f"{port},1", "confirmed": True, "timeout": 0.5}
    )
    assert started.status_code == 201, started.text
    run = wait_for_run(client, started.json()["id"])
    assert run["status"] == "done"
    assert run["summary"]["open"] == 1

    results = client.get(f"/api/v1/runs/{run['id']}/results").json()
    assert [(r["port"], r["state"]) for r in results] == [(port, "open")]

    audit = client.get("/api/v1/audit").json()
    entry = next(e for e in audit if e["action"] == "scan.start")
    assert entry["target"] == host
    assert entry["detail"]["port_count"] == 2 and entry["detail"]["technique"] == "tcp-connect"
    assert entry["principal"] == "local operator"

    assets = client.get("/api/v1/assets").json()
    assert assets[0]["address"] == host and assets[0]["open_ports"] == [port]


def test_a_scan_of_a_range_points_to_the_sweep(client: TestClient) -> None:
    response = client.post("/api/v1/scans", json={"target": "10.0.0.0/30", "confirmed": True})
    assert response.status_code == 400
    assert "Sweep" in response.json()["detail"]


def test_bad_scan_input_fails_early_in_one_sentence(client: TestClient) -> None:
    bad_ports = client.post("/api/v1/scans", json={"target": "127.0.0.1", "ports": "99999", "confirmed": True})
    assert bad_ports.status_code == 400
    unknown = client.post("/api/v1/scans", json={"target": "127.0.0.1", "technique": "nope", "confirmed": True})
    assert unknown.status_code == 400 and "nope" in unknown.json()["detail"]
    assert client.get("/api/v1/runs").json() == []


def test_a_confirmed_sweep_builds_the_inventory(client: TestClient, tcp_server: tuple[str, int]) -> None:
    host, port = tcp_server
    # Two addresses, one listening. Without discovery, only an open port proves a host is there.
    network = f"{host}/30"
    started = client.post(
        "/api/v1/sweeps",
        json={"network": network, "ports": str(port), "discovery": False, "confirmed": True, "timeout": 0.5},
    )
    assert started.status_code == 201, started.text
    run = wait_for_run(client, started.json()["id"])
    assert run["status"] == "done" and run["summary"]["open"] == 1
    assert client.get("/api/v1/audit").json()[0]["action"] == "sweep.start"
    assert [a["address"] for a in client.get("/api/v1/assets").json()] == [host]


def test_a_sweep_too_large_is_refused(client: TestClient) -> None:
    response = client.post("/api/v1/sweeps", json={"network": "10.0.0.0/8", "confirmed": True})
    assert response.status_code == 400
    assert "too large" in response.json()["detail"]


# ---------------------------------------------------------------------------
# the monitor, alarms and the live stream
# ---------------------------------------------------------------------------
def test_the_lab_names_its_baseline_and_its_newest_capture(client: TestClient) -> None:
    before = client.get("/api/v1/lab").json()
    assert before["capture"] is None and before["hmi"] and before["plcs"]
    made = lab_capture(client)
    after = client.get("/api/v1/lab").json()
    assert after["capture"]["id"] == made["capture"]["id"]
    assert after["normal"]["id"] == made["normal"]["id"] and after["learned"] is False
    assert (after["hmi"], after["plcs"]) == (made["hmi"], made["plcs"])


def test_the_live_stream_carries_the_lab_attack(client: TestClient, engine: Engine) -> None:
    protocols = [SUBPROTOCOL, f"bearer.{engine.config.token}"]
    with client.websocket_connect(EVENTS, subprotocols=protocols) as socket:
        assert socket.receive_json()["kind"] == "hello"
        run = replay_lab(client)
        alerts: list[dict[str, Any]] = []
        finished = False
        deadline = time.monotonic() + 10
        while not finished and time.monotonic() < deadline:
            message = socket.receive_json()
            for event in message.get("events", []):
                if event["kind"] == "alert":
                    alerts.append(event["data"])
                if event["kind"] == "run" and event["data"]["id"] == run["id"] and event["data"]["status"] != "running":
                    finished = True
    assert finished
    severities = {alert["severity"] for alert in alerts}
    assert "CRITICAL" in severities
    assert any(alert["src"] == ot_traffic.ATTACKER for alert in alerts)
    assert all(alert["state"] == "new" for alert in alerts)


def test_alarms_are_acknowledged_closed_and_noted(client: TestClient) -> None:
    run = wait_for_run(client, replay_lab(client)["id"])
    assert run["status"] == "done"
    assert run["summary"]["alerts"] > 0 and ot_traffic.ATTACKER in run["summary"]["hostile_sources"]

    banner = client.get("/api/v1/alerts/banner").json()
    new_critical = banner["counts"]["new"]["CRITICAL"]
    assert new_critical > 0 and banner["newest"]["state"] == "new"

    alerts = client.get("/api/v1/alerts", params={"state": "new"}).json()
    first = alerts[-1]["id"]
    moved = client.post("/api/v1/alerts/state", json={"ids": [first], "state": "acknowledged"}).json()["moved"]
    assert moved == [first]
    # Acknowledging twice moves nothing; closing is allowed from acknowledged.
    assert client.post("/api/v1/alerts/state", json={"ids": [first], "state": "acknowledged"}).json()["moved"] == []
    assert client.post("/api/v1/alerts/state", json={"ids": [first], "state": "closed"}).json()["moved"] == [first]

    note = client.post(f"/api/v1/alerts/{first}/notes", json={"text": "Engineering laptop, unplugged at 14:02"})
    assert note.status_code == 201
    detail = client.get(f"/api/v1/alerts/{first}").json()
    assert detail["state"] == "closed" and detail["notes"][0]["text"].startswith("Engineering laptop")

    everything = client.post("/api/v1/alerts/acknowledge-all", json={}).json()["moved"]
    assert first not in everything and len(everything) == len(alerts) - 1
    after = client.get("/api/v1/alerts/banner").json()
    assert after["newest"] is None and not any(after["counts"]["new"].values())

    hostile = client.get("/api/v1/hostile", params={"run_id": run["id"]}).json()
    assert hostile[0]["src"] == ot_traffic.ATTACKER

    kinds = [entry["kind"] for entry in client.get("/api/v1/timeline").json()]
    assert "Alarm" in kinds and "Note" in kinds and "Run" in kinds


def test_a_note_goes_on_the_timeline(client: TestClient) -> None:
    assert client.post("/api/v1/timeline", json={"text": "Shift handover"}).status_code == 201
    assert client.get("/api/v1/timeline").json()[0]["detail"] == "Shift handover"
    assert client.post("/api/v1/timeline", json={"text": ""}).status_code == 422


def test_a_replay_at_capture_speed_can_be_stopped(client: TestClient) -> None:
    run = replay_lab(client, speed=0.05)  # the lab capture spans 14 s; this would take minutes
    time.sleep(0.3)
    assert client.post(f"/api/v1/runs/{run['id']}/stop").json() == {"stopping": True}
    finished = wait_for_run(client, run["id"], timeout=5)
    assert finished["status"] == "cancelled"
    assert client.post(f"/api/v1/runs/{run['id']}/stop").json() == {"stopping": False}


def test_a_replay_of_a_missing_capture_fails_early(client: TestClient) -> None:
    response = client.post("/api/v1/monitor/replay", json={"capture_id": 999})
    assert response.status_code == 404


def test_a_bad_priority_floor_is_refused(client: TestClient) -> None:
    lab = lab_capture(client)
    response = client.post("/api/v1/monitor/replay", json={"capture_id": lab["capture"]["id"], "min_severity": "x"})
    assert response.status_code == 422


def test_the_baseline_is_kept(client: TestClient) -> None:
    saved = client.put("/api/v1/baseline", json={"hmi": " 10.0.0.2, 10.0.0.1 ", "plcs": "10.0.0.9"}).json()
    assert saved == {"hmi": "10.0.0.1,10.0.0.2", "plcs": "10.0.0.9"}
    assert client.get("/api/v1/baseline").json() == saved


# ---------------------------------------------------------------------------
# the passive inventory and the learned baseline
# ---------------------------------------------------------------------------
LAB_PLCS = {ot_traffic.PLC, ot_traffic.LINE_PLC, ot_traffic.RTU, ot_traffic.OUTSTATION}


def learn_lab(client: TestClient) -> dict[str, Any]:
    lab = lab_capture(client)
    started = client.post("/api/v1/baselines/learn", json={"capture_id": lab["normal"]["id"], "note": "Normal shift"})
    assert started.status_code == 201, started.text
    run = wait_for_run(client, started.json()["id"])
    assert run["status"] == "done", run
    return {**lab, "run": run}


def replay_learned(client: TestClient) -> dict[str, Any]:
    lab = learn_lab(client)
    # No HMI given: the learned baseline's suggestion stands in for it.
    started = client.post("/api/v1/monitor/replay", json={"capture_id": lab["capture"]["id"]})
    assert started.status_code == 201, started.text
    run = wait_for_run(client, started.json()["id"])
    assert run["status"] == "done", run
    return run


def test_a_baseline_is_learned_from_the_normal_shift(client: TestClient) -> None:
    assert client.get("/api/v1/baselines").json() == {"site": "local", "local": True, "versions": [], "learning": [],
                                                       "current": None}
    assert client.get("/api/v1/baselines/1").status_code == 404
    lab = learn_lab(client)
    assert lab["normal"]["name"].startswith("Lab normal shift")
    assert lab["run"]["kind"] == "learn"
    assert (lab["run"]["summary"]["version"], lab["run"]["summary"]["edges"]) == (1, 13)

    learned = client.get("/api/v1/baselines").json()
    assert [version["version"] for version in learned["versions"]] == [1]
    current = learned["current"]
    assert (current["note"], current["edges"], current["author"]) == ("Normal shift", 13, "local operator")
    assert current["origin"] == f"capture {lab['normal']['name']}"
    suggestion = current["suggestion"]
    assert suggestion["hmi"] == [ot_traffic.HMI] and suggestion["engineering"] == [ot_traffic.EWS]
    assert set(suggestion["plcs"]) == LAB_PLCS and suggestion["evidence"][ot_traffic.HMI]

    matrix = client.get("/api/v1/baselines/1").json()
    assert len(matrix["edges"]) == 13 and all(edge["count"] > 0 for edge in matrix["edges"])
    assert {edge["protocol"] for edge in matrix["edges"]} >= {"Modbus", "DNP3", "EtherNet/IP"}
    assert client.get("/api/v1/baselines/2").status_code == 404
    assert client.get("/api/v1/lab").json()["learned"] is True

    actions = [entry["action"] for entry in client.get("/api/v1/audit").json()]
    assert "baseline.learn.start" in actions and "baseline.learn" in actions
    assert any(entry["kind"] == "Baseline" for entry in client.get("/api/v1/timeline").json())

    # Learning took stock of the shift's devices too.
    assets = {asset["address"]: asset for asset in client.get("/api/v1/assets").json()}
    assert set(assets) >= LAB_PLCS | {ot_traffic.HMI, ot_traffic.EWS}
    plc = assets[ot_traffic.PLC]
    assert plc["role"] == "PLC" and "Schneider" in plc["vendor"]
    assert plc["identity"]["product"] == "BMX P34 2020" and plc["sources"]["identity"] == ["passive"]
    assert assets[ot_traffic.EWS]["role"] == "Engineering workstation"
    assert assets[ot_traffic.LINE_PLC]["identity"]["product"] == "1756-L83E/B"


def test_learning_needs_ot_traffic_and_a_sane_window(client: TestClient, tmp_path: Path) -> None:
    # A capture with only an ARP frame in it has nothing to learn from.
    arp = bytes.fromhex("ffffffffffff" "001122334455" "0806") + bytes(28)
    path = tmp_path / "arp.pcap"
    write_pcap(path, [(1.0, arp)])
    capture = client.post("/api/v1/captures/open", json={"path": str(path)})
    assert capture.status_code == 201, capture.text
    started = client.post("/api/v1/baselines/learn", json={"capture_id": capture.json()["id"]})
    run = wait_for_run(client, started.json()["id"])
    assert run["status"] == "failed" and "nothing to learn" in run["error"]
    assert client.get("/api/v1/baselines").json()["current"] is None

    too_short = client.post("/api/v1/baselines/learn", json={"seconds": 5})
    assert too_short.status_code == 400 and "Learn from the wire" in too_short.json()["detail"]
    assert client.post("/api/v1/baselines/learn", json={"seconds": 0}).status_code == 422
    assert client.post("/api/v1/baselines/learn", json={"capture_id": 999}).status_code == 404


def test_a_replay_against_the_learned_baseline_catches_what_is_new(client: TestClient) -> None:
    run = replay_learned(client)
    assert run["params"]["learned_version"] == 1
    assert run["params"]["hmi"] == sorted([ot_traffic.HMI, ot_traffic.EWS])
    assert run["summary"]["deviations"] > 0 and run["summary"]["learned_version"] == 1
    # The operator's saved baseline is left as it was.
    assert client.get("/api/v1/baseline").json()["hmi"] != run["params"]["hmi"]

    deviations = client.get("/api/v1/alerts", params={"category": "deviation"}).json()
    assert deviations and all(alert["category"] == "deviation" and alert["key"] for alert in deviations)
    # The engineering workstation never wrote during the normal shift.
    assert any(alert["src"] == ot_traffic.EWS and alert["severity"] == "CRITICAL" for alert in deviations)
    assert any(alert["src"] == ot_traffic.ATTACKER for alert in deviations)

    assets = client.get("/api/v1/alerts", params={"category": "asset"}).json()
    new = [alert for alert in assets if alert["src"] == ot_traffic.ATTACKER]
    assert new and new[0]["severity"] == "MEDIUM"  # a new device, once there is a baseline to know better
    rules = client.get("/api/v1/alerts", params={"category": "rule"}).json()
    assert rules and all(alert["category"] == "rule" for alert in rules)
    assert client.get("/api/v1/alerts", params={"category": "other"}).status_code == 422

    changes = [change for change in client.get("/api/v1/assets/changes").json() if change["run_id"] == run["id"]]
    assert any(change["address"] == ot_traffic.ATTACKER and change["kind"] == "new asset" for change in changes)
    # Devices the normal shift already showed are not new to the replay.
    assert not any(change["address"] == ot_traffic.HMI for change in changes)
    mine = client.get("/api/v1/assets/changes", params={"address": ot_traffic.ATTACKER}).json()
    assert mine and {change["address"] for change in mine} == {ot_traffic.ATTACKER}


def test_a_deviation_is_accepted_only_once_confirmed(client: TestClient) -> None:
    replay_learned(client)
    deviations = client.get("/api/v1/alerts", params={"category": "deviation"}).json()
    first_write = next(alert for alert in deviations if alert["src"] == ot_traffic.EWS)

    asked = client.post(f"/api/v1/alerts/{first_write['id']}/accept", json={})
    assert asked.status_code == 428
    plan = asked.json()["plan"]
    assert plan["what"] == "accept" and (plan["from_version"], plan["to_version"]) == (1, 2)
    assert plan["edge"]["src"] == ot_traffic.EWS and plan["alert"] == first_write["id"]
    assert client.get("/api/v1/baselines").json()["current"]["version"] == 1

    done = client.post(f"/api/v1/alerts/{first_write['id']}/accept", json={"confirmed": True})
    assert done.status_code == 200, done.text
    assert done.json() == {"version": 2, "added": True, "closed": [first_write["id"]]}
    assert client.get(f"/api/v1/alerts/{first_write['id']}").json()["state"] == "closed"
    accepted = next(entry for entry in client.get("/api/v1/audit").json() if entry["action"] == "baseline.accept")
    assert accepted["target"] == "version 2"
    edges = client.get("/api/v1/baselines/2").json()["edges"]
    assert any(edge["src"] == ot_traffic.EWS and edge["op"] == plan["edge"]["op"] for edge in edges)
    assert len(edges) == 14

    # The edge is in the baseline now: accepting again changes nothing.
    again = client.post(f"/api/v1/alerts/{first_write['id']}/accept", json={"confirmed": True})
    assert again.json() == {"version": 2, "added": False, "closed": []}
    assert [v["version"] for v in client.get("/api/v1/baselines").json()["versions"]] == [2, 1]


def test_accepting_a_deviation_closes_every_open_alarm_like_it(client: TestClient, engine: Engine) -> None:
    replay_learned(client)
    attack = client.get("/api/v1/lab").json()["capture"]["id"]
    again = client.post("/api/v1/monitor/replay", json={"capture_id": attack})
    assert wait_for_run(client, again.json()["id"])["status"] == "done"
    writes = [alert for alert in client.get("/api/v1/alerts", params={"category": "deviation"}).json()
              if alert["src"] == ot_traffic.EWS]
    assert len(writes) == 2 and writes[0]["key"] == writes[1]["key"]
    client.post("/api/v1/alerts/state", json={"ids": [writes[0]["id"]], "state": "acknowledged"})

    plan = client.post(f"/api/v1/alerts/{writes[1]['id']}/accept", json={}).json()["plan"]
    assert plan["closes"] == 2
    done = client.post(f"/api/v1/alerts/{writes[1]['id']}/accept", json={"confirmed": True}).json()
    assert sorted(done["closed"]) == sorted(alert["id"] for alert in writes)
    assert {client.get(f"/api/v1/alerts/{alert['id']}").json()["state"] for alert in writes} == {"closed"}
    # Deviations of other pairs stay open.
    left = client.get("/api/v1/alerts", params={"category": "deviation", "state": "new"}).json()
    assert left and all(alert["src"] != ot_traffic.EWS for alert in left)

    # One raised before the accept and still open: the baseline already allows it, so it just closes.
    late = Alert(1.0, Severity.CRITICAL, ot_traffic.EWS, writes[0]["dst"], "Modbus", "Write", "T0855", "Check",
                 category="deviation", key=tuple(writes[0]["key"]))
    late_id = engine.store.add_alerts(None, [late])[0]["id"]
    closed = client.post(f"/api/v1/alerts/{late_id}/accept", json={})
    assert closed.status_code == 200, closed.text
    assert closed.json() == {"version": 2, "added": False, "closed": [late_id]}
    assert [v["version"] for v in client.get("/api/v1/baselines").json()["versions"]] == [2, 1]


def test_only_a_deviation_can_be_accepted(client: TestClient, engine: Engine) -> None:
    assert client.post("/api/v1/alerts/999/accept", json={"confirmed": True}).status_code == 404
    rule = Alert(1.0, Severity.HIGH, "10.0.0.66", "10.0.0.2", "Modbus", "Write", "T0855", "Isolate")
    loose = Alert(1.0, Severity.HIGH, "10.0.0.66", "10.0.0.2", "Modbus", "New pair", "T0846", "Check",
                  category="deviation", key=("10.0.0.66", "10.0.0.2", "Modbus", "write"))
    keyless = Alert(1.0, Severity.HIGH, "10.0.0.66", "10.0.0.2", "Modbus", "Odd", "T0846", "Check",
                    category="deviation")
    rule_id, loose_id, keyless_id = (row["id"] for row in engine.store.add_alerts(None, [rule, loose, keyless]))

    refused = client.post(f"/api/v1/alerts/{rule_id}/accept", json={"confirmed": True})
    assert refused.status_code == 400 and "Only a deviation" in refused.json()["detail"]
    keyless_refused = client.post(f"/api/v1/alerts/{keyless_id}/accept", json={"confirmed": True})
    assert keyless_refused.status_code == 400 and "talker pair" in keyless_refused.json()["detail"]
    no_baseline = client.post(f"/api/v1/alerts/{loose_id}/accept", json={"confirmed": True})
    assert no_baseline.status_code == 400 and "learn one first" in no_baseline.json()["detail"]
    assert engine.store.alert(loose_id)["state"] == "new"


def test_alarms_are_listed_and_acknowledged_by_site(client: TestClient, engine: Engine) -> None:
    alert = Alert(1.0, Severity.HIGH, "10.0.0.66", "10.0.0.2", "Modbus", "Write", "T0855", "Isolate")
    (here,) = (row["id"] for row in engine.store.add_alerts(None, [alert]))
    (there,) = (row["id"] for row in engine.store.for_site("plant-north", "line-2").add_alerts(None, [alert]))

    north = client.get("/api/v1/alerts", params={"site": "plant-north"}).json()
    assert [row["id"] for row in north] == [there]
    assert north[0]["site"] == "plant-north" and north[0]["sensor"] == "line-2"

    moved = client.post("/api/v1/alerts/acknowledge-all", json={"site": "plant-north"}).json()["moved"]
    assert moved == [there]
    assert engine.store.alert(here)["state"] == "new"
    assert client.post("/api/v1/alerts/acknowledge-all", json={}).json()["moved"] == [here]


# ---------------------------------------------------------------------------
# reports
# ---------------------------------------------------------------------------
def test_a_report_is_written_kept_and_downloaded(client: TestClient) -> None:
    run = wait_for_run(client, replay_lab(client)["id"])
    client.post("/api/v1/timeline", json={"text": "Isolated the laptop", "run_id": run["id"]})
    # What the operator did to the run's alarms belongs in its report too.
    first = client.get("/api/v1/alerts", params={"run_id": run["id"]}).json()[-1]["id"]
    client.post(f"/api/v1/alerts/{first}/notes", json={"text": "Engineer called"})
    client.post("/api/v1/alerts/acknowledge-all", json={})
    written = client.post("/api/v1/reports", json={"run_id": run["id"]})
    assert written.status_code == 201
    report = written.json()
    assert report["title"].startswith("INC-")
    assert ot_traffic.ATTACKER in report["body"] and "Isolated the laptop" in report["body"]
    assert "T0855" in report["body"]
    assert f"Alarm {first}: Engineer called" in report["body"]
    assert f"Acknowledged {run['summary']['alerts']} alarms" in report["body"]

    listed = client.get("/api/v1/reports").json()
    assert listed[0]["id"] == report["id"] and listed[0]["size"] == len(report["body"])
    download = client.get(f"/api/v1/reports/{report['id']}/download")
    assert download.headers["content-disposition"].startswith("attachment")
    assert download.text == report["body"]
    assert client.get("/api/v1/reports/999").status_code == 404


def test_a_report_needs_a_monitor_run(client: TestClient, tcp_server: tuple[str, int]) -> None:
    host, port = tcp_server
    run = client.post("/api/v1/scans", json={"target": host, "ports": str(port), "confirmed": True}).json()
    wait_for_run(client, run["id"])
    assert client.post("/api/v1/reports", json={"run_id": run["id"]}).status_code == 400
    assert client.post("/api/v1/reports", json={"run_id": 999}).status_code == 404


# ---------------------------------------------------------------------------
# captures
# ---------------------------------------------------------------------------
def write_lab(path: Path) -> Path:
    write_pcap(path, ot_traffic.build_frames())
    return path


def test_a_capture_is_uploaded_paged_and_filtered(client: TestClient, tmp_path: Path) -> None:
    data = write_lab(tmp_path / "lab.pcap").read_bytes()
    uploaded = client.put("/api/v1/captures/upload", params={"name": "../../evil name.pcap"}, content=data)
    assert uploaded.status_code == 201, uploaded.text
    capture = uploaded.json()
    assert capture["name"] == "evil name.pcap" and capture["origin"] == "upload"

    first = client.get(f"/api/v1/captures/{capture['id']}/packets", params={"limit": 5}).json()
    assert [row["number"] for row in first["items"]] == [1, 2, 3, 4, 5] and first["more"]
    following = client.get(f"/api/v1/captures/{capture['id']}/packets", params={"offset": 5, "limit": 5}).json()
    assert following["items"][0]["number"] == 6
    back = client.get(f"/api/v1/captures/{capture['id']}/packets", params={"offset": 0, "limit": 5}).json()
    assert back["items"] == first["items"]

    modbus = client.get(
        f"/api/v1/captures/{capture['id']}/packets", params={"protocol": "Modbus", "limit": 500}
    ).json()
    assert modbus["items"] and all(row["protocol"] == "Modbus" for row in modbus["items"]) and not modbus["more"]
    attacker = client.get(
        f"/api/v1/captures/{capture['id']}/packets", params={"host": ot_traffic.ATTACKER, "port": 502}
    ).json()
    assert all(ot_traffic.ATTACKER in (row["src"], row["dst"]) for row in attacker["items"])
    assert client.get(f"/api/v1/captures/{capture['id']}/packets", params={"protocol": "XYZ"}).status_code == 400

    detail = client.get(f"/api/v1/captures/{capture['id']}/packets/6").json()
    assert detail["number"] == 6 and detail["hex"][0]["offset"] == "0000"
    far = client.get(f"/api/v1/captures/{capture['id']}/packets/{len(ot_traffic.build_frames())}").json()
    assert far["number"] == len(ot_traffic.build_frames())
    assert client.get(f"/api/v1/captures/{capture['id']}/packets/9999").status_code == 404

    removed = client.delete(f"/api/v1/captures/{capture['id']}")
    assert removed.status_code == 204
    assert client.get("/api/v1/captures").json() == []
    again = client.delete(f"/api/v1/captures/{capture['id']}")
    assert again.status_code == 404


def test_an_upload_that_is_not_a_capture_is_refused_and_removed(client: TestClient, engine: Engine) -> None:
    response = client.put("/api/v1/captures/upload", params={"name": "notes.txt"}, content=b"hello, not a pcap")
    assert response.status_code == 400
    assert "not a capture" in response.json()["detail"]
    assert list(engine.config.captures_dir.iterdir()) == []
    assert client.put("/api/v1/captures/upload", params={"name": "empty.pcap"}, content=b"").status_code == 400


def test_an_upload_past_the_limit_is_refused(tmp_path: Path) -> None:
    config = ServerConfig(data_dir=tmp_path / "d", port=PORT, token="tok", max_upload=100)
    engine = Engine(config)
    try:
        with TestClient(Console(engine), base_url=BASE) as client:
            response = client.put(
                "/api/v1/captures/upload", params={"name": "big.pcap"}, content=b"x" * 500,
                headers={"Authorization": "Bearer tok"},
            )
        assert response.status_code == 400 and "limit" in response.json()["detail"]
        assert list(config.captures_dir.iterdir()) == []
    finally:
        engine.close()


def test_the_desktop_opens_a_capture_by_path(client: TestClient, tmp_path: Path) -> None:
    path = write_lab(tmp_path / "on disk.pcap")
    opened = client.post("/api/v1/captures/open", json={"path": str(path)})
    assert opened.status_code == 201
    assert opened.json()["path"] == str(path) and opened.json()["available"]
    assert client.post("/api/v1/captures/open", json={"path": str(tmp_path / "nope.pcap")}).status_code == 400
    # A capture opened by path is not pyscan's to delete from disk.
    client.delete(f"/api/v1/captures/{opened.json()['id']}")
    assert path.exists()


def test_a_served_console_does_not_open_server_files(tmp_path: Path) -> None:
    engine = make_engine(tmp_path, mode=Mode.SERVER)
    try:
        with TestClient(Console(engine), base_url=BASE) as client:
            client.headers["Authorization"] = f"Bearer {engine.config.token}"
            path = write_lab(tmp_path / "secret.pcap")
            assert client.post("/api/v1/captures/open", json={"path": str(path)}).status_code == 403
            lab = lab_capture(client)
            assert lab["capture"]["path"] is None  # where the server keeps files is not the browser's business
            assert client.get("/api/v1/status").json()["data_dir"] is None
            refused = client.post("/api/v1/siem/destinations", json={"url": str(tmp_path / "alerts.jsonl")})
            assert refused.status_code == 400
    finally:
        engine.close()


# ---------------------------------------------------------------------------
# SIEM
# ---------------------------------------------------------------------------
def test_alerts_are_forwarded_to_a_siem_destination(client: TestClient, udp_collector: Any) -> None:
    host, port = udp_collector.getsockname()
    added = client.post("/api/v1/siem/destinations", json={"url": f"udp://{host}:{port}", "format": "json"})
    assert added.status_code == 201, added.text
    run = wait_for_run(client, replay_lab(client)["id"])
    assert run["status"] == "done"
    line = udp_collector.recv(65535).decode()
    assert '"kind":"alert"' in line

    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        state = client.get("/api/v1/siem").json()
        if state["destinations"][0]["sent"] >= run["summary"]["alerts"]:
            break
        time.sleep(0.05)
    assert state["destinations"][0]["state"] == "Forwarding"
    assert state["summary"]["state"] == "Forwarding"

    entry = state["destinations"][0]["id"]
    paused = client.patch(f"/api/v1/siem/destinations/{entry}", json={"enabled": False})
    assert paused.json()["enabled"] is False
    assert client.get("/api/v1/siem").json()["summary"]["state"] == "Off"
    resumed = client.patch(f"/api/v1/siem/destinations/{entry}", json={"enabled": True})
    assert resumed.status_code == 200
    removed = client.delete(f"/api/v1/siem/destinations/{entry}")
    assert removed.status_code == 204
    assert client.get("/api/v1/siem").json()["destinations"] == []
    again = client.delete(f"/api/v1/siem/destinations/{entry}")
    assert again.status_code == 404


def test_a_siem_test_shows_the_exact_line(client: TestClient, udp_collector: Any) -> None:
    host, port = udp_collector.getsockname()
    result = client.post("/api/v1/siem/test", json={"url": f"udp://{host}:{port}"}).json()
    assert result["outcome"] == "sent" and "CEF:0|pyscan" in result["line"]
    assert udp_collector.recv(65535).decode() == result["line"]
    assert client.get("/api/v1/audit").json()[0]["action"] == "siem.test"


def test_a_bad_siem_destination_is_refused_in_one_sentence(client: TestClient) -> None:
    response = client.post("/api/v1/siem/destinations", json={"url": "ftp://nowhere"})
    assert response.status_code == 400 and response.json()["detail"]


def test_the_desktop_forwards_to_a_file(client: TestClient, tmp_path: Path) -> None:
    target = tmp_path / "alerts.jsonl"
    added = client.post("/api/v1/siem/destinations", json={"url": str(target)}).json()
    assert added["format"] == "json"
    result = client.post("/api/v1/siem/test", json={"url": str(target)}).json()
    assert result["outcome"] == "delivered"
    assert target.read_text(encoding="utf-8").strip()


# ---------------------------------------------------------------------------
# small things
# ---------------------------------------------------------------------------
def test_the_lists_the_console_reads(client: TestClient) -> None:
    names = [t["name"] for t in client.get("/api/v1/techniques").json()]
    assert {"tcp-connect", "modbus", "iec104", "s7comm"} <= set(names)
    assert isinstance(client.get("/api/v1/interfaces").json(), list)
    assert client.get("/api/v1/runs/999").status_code == 404
    assert client.get("/api/v1/alerts/999").status_code == 404
    assert client.get("/api/v1/openapi.json").json()["info"]["title"] == "pyscan console"
