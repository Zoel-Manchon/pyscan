"""Sensors and their console, end to end, over real loopback TLS.

A console with a sensor listener runs in-process on a temporary data folder;
sensors enroll with tokens it issues and report through the real uplink. The
hostile-peer tests talk to the listener directly, with and without a
certificate, and check it shrugs them off and keeps serving.
"""

from __future__ import annotations

import asyncio
import shutil
import socket
import ssl
import struct
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("cryptography")
pytest.importorskip("fastapi")
pytest.importorskip("httpx2")

from fastapi.testclient import TestClient  # noqa: E402
from typer.testing import CliRunner  # noqa: E402

from pyscan.adapters.capture.pcap_writer import write_pcap  # noqa: E402
from pyscan.adapters.sensor import identity as identities  # noqa: E402
from pyscan.adapters.sensor import pki  # noqa: E402
from pyscan.adapters.sensor.identity import Identity  # noqa: E402
from pyscan.adapters.sensor.spool import Spool  # noqa: E402
from pyscan.adapters.sensor.uplink import EnrollError, Uplink, enroll  # noqa: E402
from pyscan.adapters.sensor.wire import read_message, send  # noqa: E402
from pyscan.application.sensor_service import SensorService  # noqa: E402
from pyscan.cli.main import app as cli  # noqa: E402
from pyscan.domain import ot_traffic, sensor_link  # noqa: E402
from pyscan.domain.packet import LINKTYPE_ETHERNET  # noqa: E402
from pyscan.domain.sensor_link import CONSOLE_MESSAGES  # noqa: E402
from pyscan.server import sensors as sensors_module  # noqa: E402
from pyscan.server.api import Console  # noqa: E402
from pyscan.server.config import Mode, ServerConfig  # noqa: E402
from pyscan.server.engine import Engine  # noqa: E402
from pyscan.server.errors import ConfirmationRequired, EngineError  # noqa: E402
from pyscan.server.sensors import sensor_address  # noqa: E402
from pyscan.server.store import Actor  # noqa: E402

PORT = 8750
BASE = f"http://127.0.0.1:{PORT}"
ACTOR = Actor("tester", "127.0.0.1")
Frame = tuple[float, int, bytes]


def make_engine(folder: Path) -> Engine:
    return Engine(ServerConfig(data_dir=folder, port=PORT, token="t0ken-for-tests", mode=Mode.DESKTOP,
                               sensor_bind="127.0.0.1", sensor_port=0))


@pytest.fixture
def engine(tmp_path: Path) -> Iterator[Engine]:
    engine = make_engine(tmp_path / "console")
    try:
        yield engine
    finally:
        engine.close()


@pytest.fixture
def client(engine: Engine) -> Iterator[TestClient]:
    with TestClient(Console(engine), base_url=BASE) as client:
        client.headers["Authorization"] = f"Bearer {engine.config.token}"
        yield client


def hub_of(engine: Engine) -> Any:
    assert engine.sensors is not None
    return engine.sensors


def until(predicate: Callable[[], Any], timeout: float = 15.0) -> Any:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.02)
    raise AssertionError("condition not met in time")


def enrolled(engine: Engine, folder: Path, name: str = "sensor-a", site: str = "plant-a") -> Identity:
    issued = hub_of(engine).enroll(name, site, True, ACTOR)
    return asyncio.run(enroll(sensor_link.read_token(issued["token"]), folder, hostname="box"))


def frames(builder: Callable[[], list[tuple[float, bytes]]] = ot_traffic.build_frames) -> list[Frame]:
    return [(ts, LINKTYPE_ETHERNET, raw) for ts, raw in builder()]


class Running:
    """A sensor reporting from a thread: the service over `source`, and the uplink."""

    def __init__(self, identity: Identity, source: Any, *, spool: Spool | None = None,
                 service: SensorService | None = None, session: str | None = None) -> None:
        self.spool = spool or Spool(identity.spool_path)
        self.service = service or SensorService(self.spool)
        self.stop = threading.Event()
        self.finished = threading.Event()
        self.lines: list[str] = []
        self.uplink = Uplink(identity, self.spool, self.service, source="test", log=self.lines.append,
                             heartbeat=0.3, session=session)
        self._source = source
        self._threads = [threading.Thread(target=self._watch, daemon=True),
                         threading.Thread(target=self._report, daemon=True)]

    def _watch(self) -> None:
        try:
            self.service.run(self._after_welcome(), cancelled=self.stop.is_set)
        finally:
            self.finished.set()

    def _after_welcome(self) -> Iterator[Frame | None]:
        """Start on the site's baseline, as `pyscan sensor run --replay` does."""
        deadline = time.monotonic() + 15
        while not self.uplink.connected and time.monotonic() < deadline and not self.stop.is_set():
            time.sleep(0.02)
            yield None
        yield from self._source

    def _report(self) -> None:
        asyncio.run(self.uplink.run(self.stop.is_set))

    def __enter__(self) -> Running:
        for thread in self._threads:
            thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.stop.set()
        for thread in self._threads:
            thread.join(timeout=10)
        self.spool.close()

    def drained(self) -> bool:
        return self.finished.is_set() and self.spool.pending == 0


def quiet(stop: threading.Event) -> Iterator[Frame | None]:
    """A live capture on a quiet wire: heartbeats until stopped."""
    while not stop.is_set():
        time.sleep(0.02)
        yield None


# -- enrolling ----------------------------------------------------------------
def test_a_sensor_enrolls_reports_and_its_run_reads_like_any_other(engine: Engine, tmp_path: Path) -> None:
    identity = enrolled(engine, tmp_path / "sensor")
    assert (identity.name, identity.site, identity.port) == ("sensor-a", "plant-a", hub_of(engine).port)
    with Running(identity, frames()) as sensor:
        until(sensor.drained)
        until(lambda: any(s["state"] == "connected" for s in hub_of(engine).sensors()["sensors"]))
    alerts = engine.store.alerts(site="plant-a")
    assert len(alerts) == sensor.service.monitor.detector.alerts > 0
    assert {(a["site"], a["sensor"]) for a in alerts} == {("plant-a", "sensor-a")}
    assert engine.store.alerts(site="local") == []
    assert {a["address"] for a in engine.assets("plant-a")} >= {ot_traffic.PLC}
    assert engine.assets() == []
    run = until(lambda: next((r for r in engine.runs("sensor") if r["status"] == "done"), None))
    assert (run["site"], run["sensor"], run["summary"]["alerts"]) == ("plant-a", "sensor-a", len(alerts))
    assert "INC-" in engine.write_report(run["id"], ACTOR)["title"]
    actions = [row["action"] for row in engine.store.audit_log()]
    assert "sensor.enroll.issue" in actions and "sensor.enroll" in actions
    (row,) = hub_of(engine).sensors()["sensors"]
    assert row["state"] == "offline" and row["alerts"] == len(alerts) and row["hostname"] == "box"


def test_a_token_works_once_and_not_after_it_expires_or_is_cancelled(engine: Engine, tmp_path: Path) -> None:
    hub = hub_of(engine)
    issued = hub.enroll("sensor-a", "plant-a", True, ACTOR)
    token = sensor_link.read_token(issued["token"])
    asyncio.run(enroll(token, tmp_path / "one", hostname="box"))
    with pytest.raises(EnrollError, match="not valid here"):
        asyncio.run(enroll(token, tmp_path / "two", hostname="box"))
    late = sensor_link.read_token(hub.enroll("sensor-b", "plant-a", True, ACTOR)["token"])
    with engine.store._tx() as db:
        db.execute("UPDATE enrollments SET expires_at = 0 WHERE id = ?", (late.enrollment,))
    with pytest.raises(EnrollError, match="not valid here"):
        asyncio.run(enroll(late, tmp_path / "three", hostname="box"))
    cancelled = sensor_link.read_token(hub.enroll("sensor-c", "plant-a", True, ACTOR)["token"])
    hub.cancel_enrollment(cancelled.enrollment, ACTOR)
    with pytest.raises(EnrollError, match="not valid here"):
        asyncio.run(enroll(cancelled, tmp_path / "four", hostname="box"))
    forged = sensor_link.EnrollmentToken(token.host, token.port, token.fingerprint, late.enrollment + 1, "f" * 43)
    with pytest.raises(EnrollError, match="not valid here"):
        asyncio.run(enroll(forged, tmp_path / "five", hostname="box"))
    assert not (tmp_path / "two" / "sensor.json").exists()


def test_a_token_will_not_enroll_with_a_console_that_did_not_issue_it(engine: Engine, tmp_path: Path) -> None:
    other = make_engine(tmp_path / "other")
    try:
        token = sensor_link.read_token(hub_of(engine).enroll("sensor-a", "plant-a", True, ACTOR)["token"])
        with pytest.raises(EnrollError, match="not the one that issued"):
            asyncio.run(enroll(token, tmp_path / "s", hostname="box", address=("127.0.0.1", hub_of(other).port)))
    finally:
        other.close()
    with pytest.raises(EnrollError, match="Cannot reach"):
        asyncio.run(enroll(token, tmp_path / "s", hostname="box", address=("127.0.0.1", _free_port())))


def test_enrolling_needs_confirmation_and_a_free_name(engine: Engine) -> None:
    hub = hub_of(engine)
    with pytest.raises(ConfirmationRequired) as asked:
        hub.enroll("sensor-a", "plant-a", False, ACTOR)
    assert asked.value.plan["what"] == "enroll" and asked.value.plan["site"] == "plant-a"
    hub.enroll("sensor-a", "plant-a", True, ACTOR)
    with pytest.raises(EngineError, match="already has"):
        hub.enroll("sensor-a", "plant-a", True, ACTOR)
    hub.enroll("sensor-a", "plant-b", True, ACTOR)  # the same name at another site is another sensor
    with pytest.raises(EngineError, match="1 to 64"):
        hub.enroll("sensor a", "plant-a", True, ACTOR)


# -- once enrolled ----------------------------------------------------------------
def test_revoking_cuts_a_live_sensor_off_and_keeps_it_out(engine: Engine, tmp_path: Path) -> None:
    identity = enrolled(engine, tmp_path / "sensor")
    stop = threading.Event()
    with Running(identity, quiet(stop)) as sensor:
        sensor_id = until(lambda: next((s["id"] for s in hub_of(engine).sensors()["sensors"]
                                        if s["state"] == "connected"), None))
        with pytest.raises(ConfirmationRequired) as asked:
            hub_of(engine).revoke(sensor_id, False, ACTOR)
        assert asked.value.plan["connected"] is True
        revoked = hub_of(engine).revoke(sensor_id, True, ACTOR)
        assert revoked["state"] == "revoked"
        until(lambda: any("refused" in line for line in sensor.lines))
        stop.set()
    assert not hub_of(engine).connected(sensor_id)
    with pytest.raises(EngineError, match="already revoked"):
        hub_of(engine).revoke(sensor_id, True, ACTOR)
    assert "sensor.revoke" in [row["action"] for row in engine.store.audit_log()]


def _fingerprint(identity: Identity) -> str:
    return pki.fingerprint(pki.load_certificate(identity.cert_path.read_bytes()))


def test_a_sensor_near_its_certificate_end_renews_and_then_only_the_new_one_works(
        engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    identity = enrolled(engine, tmp_path / "sensor")
    old = _fingerprint(identity)
    shutil.copytree(identity.folder, tmp_path / "copy")  # the old pair, to try it after the switch
    (listed,) = hub_of(engine).sensors()["sensors"]
    assert listed["cert_expires"] > time.time() + 800 * pki.DAY and listed["renewal"] is None
    # Every certificate looks near its end, to both sides.
    monkeypatch.setattr(sensor_link, "RENEW_DAYS", pki.LEAF_DAYS + 10)
    monkeypatch.setattr(sensors_module, "RENEW_WINDOW_DAYS", pki.LEAF_DAYS + 40)
    stop = threading.Event()
    with Running(identity, quiet(stop)) as sensor:
        until(lambda: any("Certificate renewed" in line for line in sensor.lines))
        stop.set()
    assert sum("Asked the console to renew" in line for line in sensor.lines) == 1  # once per link
    new = _fingerprint(identity)
    assert new != old
    assert pki.issued_by(pki.load_certificate(identity.cert_path.read_bytes()), hub_of(engine).authority.ca)
    row = engine.store.sensor_by_fingerprint(old)
    assert row is not None and row["next_fingerprint"] == new  # both work until the sensor switches
    assert hub_of(engine).sensors()["sensors"][0]["renewal"]["expires"] > time.time()
    monkeypatch.setattr(sensor_link, "RENEW_DAYS", 60)
    again = threading.Event()
    with Running(identities.load(identity.folder), quiet(again)) as sensor:
        until(lambda: sensor.uplink.connected)
        until(lambda: (engine.store.sensor_by_fingerprint(new) or {}).get("fingerprint") == new)
        again.set()
    assert engine.store.sensor_by_fingerprint(old) is None
    (listed,) = hub_of(engine).sensors()["sensors"]
    assert listed["renewal"] is None and listed["fingerprint"] == new
    actions = [row["action"] for row in engine.store.audit_log()]
    assert "sensor.renew" in actions and "sensor.switch" in actions
    stale = threading.Event()
    with Running(identities.load(tmp_path / "copy"), quiet(stale)) as sensor:
        until(lambda: any("refused" in line for line in sensor.lines))
        stale.set()


def test_a_console_signs_no_renewal_for_a_certificate_far_from_its_end(
        engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    identity = enrolled(engine, tmp_path / "sensor")
    before = identity.cert_path.read_bytes()
    monkeypatch.setattr(sensor_link, "RENEW_DAYS", pki.LEAF_DAYS + 10)  # the sensor asks; the console says no
    stop = threading.Event()
    with Running(identity, quiet(stop)) as sensor:
        until(lambda: any("Asked the console to renew" in line for line in sensor.lines))
        listed = until(lambda: next((s for s in hub_of(engine).sensors()["sensors"] if s["rejected"]), None))
        assert listed["state"] == "connected" and listed["renewal"] is None
        stop.set()
    assert identity.cert_path.read_bytes() == before
    assert not any("Certificate renewed" in line for line in sensor.lines)
    assert "sensor.renew" not in [row["action"] for row in engine.store.audit_log()]


def test_the_console_renews_its_own_certificate_while_it_runs_and_sensors_notice_nothing(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sensors_module, "SERVER_RENEW_SECONDS", 0.05)
    engine = make_engine(tmp_path / "console")
    try:
        identity = enrolled(engine, tmp_path / "sensor")
        first = hub_of(engine).authority.fingerprint
        monkeypatch.setattr(pki, "RENEW_DAYS", pki.LEAF_DAYS + 10)  # due at the next look
        until(lambda: "sensor.console_renew" in [row["action"] for row in engine.store.audit_log()])
        monkeypatch.setattr(pki, "RENEW_DAYS", 60)
        renewed = hub_of(engine).authority.fingerprint
        assert renewed != first and hub_of(engine).sensors()["fingerprint"] == renewed
        stop = threading.Event()
        with Running(identity, quiet(stop)) as sensor:  # it trusts the CA, not one certificate
            until(lambda: sensor.uplink.connected)
            stop.set()
        enrolled(engine, tmp_path / "second", name="sensor-b")  # a new token pins the new certificate
    finally:
        engine.close()


def test_a_reconnect_within_one_sensor_run_continues_its_run(engine: Engine, tmp_path: Path) -> None:
    identity = enrolled(engine, tmp_path / "sensor")
    stop = threading.Event()
    with Running(identity, quiet(stop), session="session-one") as sensor:
        until(lambda: sensor.uplink.connected)
    stop.set()
    first = until(lambda: next((r for r in engine.runs("sensor") if r["status"] == "done"), None))
    again = threading.Event()
    with Running(identity, quiet(again), session="session-one") as sensor:
        until(lambda: sensor.uplink.connected)
        until(lambda: engine.run(first["id"])["status"] == "running")
        again.set()
    assert len(engine.runs("sensor")) == 1
    other = threading.Event()
    with Running(identity, quiet(other), session="session-two") as sensor:
        until(lambda: sensor.uplink.connected)
        other.set()
    assert len(engine.runs("sensor")) == 2


def test_items_resent_after_a_lost_ack_are_stored_once(engine: Engine, tmp_path: Path) -> None:
    identity = enrolled(engine, tmp_path / "sensor")
    alert = sensor_link.alert_body(_an_alert())

    async def report(epoch: str, items: list[tuple[int, str, dict[str, Any]]]) -> tuple[int, int]:
        context = pki.client_context(identity.cert_path, identity.key_path, identity.ca_path)
        reader, writer = await asyncio.open_connection(identity.host, identity.port, ssl=context)
        try:
            await send(writer, sensor_link.hello("test", "session-abc", epoch, "test"))
            welcome = sensor_link.read_welcome(await read_message(reader, CONSOLE_MESSAGES, limit=2**25, timeout=5))
            await send(writer, sensor_link.events(items))
            ack = sensor_link.read_ack(await read_message(reader, CONSOLE_MESSAGES, limit=2**25, timeout=5))
            return welcome.last_seq, ack
        finally:
            writer.close()

    assert asyncio.run(report("epoch-0001", [(1, "alert", alert), (2, "alert", alert)])) == (0, 2)
    assert asyncio.run(report("epoch-0001", [(2, "alert", alert), (3, "alert", alert)])) == (2, 3)
    assert len(engine.store.alerts(site="plant-a")) == 3
    # a wiped spool counts from 1 again, under a new epoch, and is not mistaken for old news
    assert asyncio.run(report("epoch-0002", [(1, "alert", alert)])) == (0, 1)
    assert len(engine.store.alerts(site="plant-a")) == 4


def test_a_sensor_learns_on_order_and_the_site_baseline_reaches_it(engine: Engine, tmp_path: Path) -> None:
    identity = enrolled(engine, tmp_path / "sensor")
    clock = {"now": 0.0}
    spool = Spool(identity.spool_path)
    service = SensorService(spool, clock=lambda: clock["now"])
    ordered = threading.Event()
    original = service.learn

    def learn(order: sensor_link.LearnOrder) -> None:
        original(order)
        ordered.set()

    service.learn = learn  # type: ignore[method-assign]
    stop = threading.Event()

    def source() -> Iterator[Frame | None]:
        while not ordered.is_set() and not stop.is_set():
            time.sleep(0.02)
            yield None
        for frame in frames(ot_traffic.build_normal_frames):
            clock["now"] += 0.1
            yield frame
        clock["now"] += 100
        yield from quiet(stop)

    with Running(identity, source(), spool=spool, service=service):
        sensor_id = until(lambda: next((s["id"] for s in hub_of(engine).sensors()["sensors"]
                                        if s["state"] == "connected"), None))
        with pytest.raises(EngineError, match="between 10 seconds"):
            hub_of(engine).learn(sensor_id, 5, "", ACTOR)
        hub_of(engine).learn(sensor_id, 30, "the night shift", ACTOR)
        current = until(lambda: engine.store.for_site("plant-a").baseline_version())
        assert current["version"] == 1 and current["edges"] > 0
        assert current["origin"] == "sensor sensor-a, 30 s"
        until(lambda: service.monitor.watcher is not None and service.monitor.watcher.version == 1)
        stop.set()
    assert engine.store.baseline_version() is None  # the console's own site learned nothing
    assert engine.learned("plant-a")["current"]["version"] == 1
    assert engine.learned_matrix(1, "plant-a")["edges"]
    cached, _known = identities.load_cache(identity)
    assert cached is not None and cached.version == 1


def test_a_deviation_a_sensor_raised_is_accepted_into_its_own_site(engine: Engine, tmp_path: Path) -> None:
    identity = enrolled(engine, tmp_path / "sensor")
    from pyscan.application.learn_service import LearnService

    learner = LearnService()
    learner.run(frames(ot_traffic.build_normal_frames))
    engine.store.for_site("plant-a").add_baseline(ACTOR, "test", "", learner.learner.matrix().to_json())
    with Running(identity, frames()) as sensor:
        until(sensor.drained)
        until(lambda: sensor.service.monitor.watcher is not None)
    deviation = next(a for a in engine.store.alerts(site="plant-a", category="deviation"))
    with pytest.raises(ConfirmationRequired) as asked:
        engine.accept_deviation(deviation["id"], False, ACTOR)
    assert asked.value.plan["site"] == "plant-a" and asked.value.plan["to_version"] == 2
    accepted = engine.accept_deviation(deviation["id"], True, ACTOR)
    assert accepted["added"] and accepted["version"] == 2
    assert engine.store.for_site("plant-a").baseline_version()["version"] == 2
    assert engine.store.baseline_version() is None


# -- hostile peers ------------------------------------------------------------------
def test_the_listener_shrugs_off_hostile_peers_and_keeps_serving(engine: Engine, tmp_path: Path) -> None:
    port = hub_of(engine).port

    def raw(payload: bytes, *, tls: bool = True) -> bytes:
        sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        try:
            if tls:
                sock = pki.pinning_context().wrap_socket(sock)
            sock.sendall(payload)
            chunks = []
            while True:
                try:
                    chunk = sock.recv(65536)
                except (ConnectionError, ssl.SSLError, TimeoutError):
                    break
                if not chunk:
                    break
                chunks.append(chunk)
            return b"".join(chunks)
        finally:
            sock.close()

    assert raw(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", tls=False) == b""  # not TLS: the handshake fails
    assert raw(b"not a frame at all") == b""
    assert raw(struct.pack(">I", 2**31) + b"x") == b""  # a length over the limit: dropped unread
    hello = raw(sensor_link.encode(sensor_link.hello("x", "session-123", "epoch-1234", "eth0")))
    assert hello == b""  # without a certificate, only enrolling is allowed
    refused = raw(sensor_link.encode(sensor_link.enroll(1, "s" * 43, "-----BEGIN CERTIFICATE REQUEST-----", "x")))
    assert b"not valid here" in refused
    identity = enrolled(engine, tmp_path / "sensor")
    with Running(identity, frames()) as sensor:
        until(sensor.drained)
    assert engine.store.alerts(site="plant-a")


def test_where_the_token_sends_sensors() -> None:
    assert sensor_address("10.0.0.5", (), None) == "10.0.0.5"
    assert sensor_address("0.0.0.0", ("console.plant.example",), None) == "console.plant.example"
    assert sensor_address("0.0.0.0", (), "10.1.1.1") == "10.1.1.1"
    with pytest.raises(EngineError, match="--sensor-address"):
        sensor_address("0.0.0.0", (), None)


def test_a_console_cannot_listen_where_something_already_does(tmp_path: Path) -> None:
    busy = socket.socket()
    busy.bind(("127.0.0.1", 0))
    busy.listen()
    try:
        with pytest.raises(EngineError, match="Cannot listen for sensors"):
            Engine(ServerConfig(data_dir=tmp_path, port=PORT, sensor_bind="127.0.0.1",
                                sensor_port=busy.getsockname()[1])).close()
    finally:
        busy.close()


# -- the API --------------------------------------------------------------------------
def test_the_api_enrolls_lists_learns_and_revokes(client: TestClient, engine: Engine, tmp_path: Path) -> None:
    asked = client.post("/api/v1/sensors/enroll", json={"name": "sensor-a", "site": "plant-a"})
    assert asked.status_code == 428 and asked.json()["plan"]["what"] == "enroll"
    made = client.post("/api/v1/sensors/enroll", json={"name": "sensor-a", "site": "plant-a", "confirmed": True})
    assert made.status_code == 201 and made.json()["command"].startswith("pyscan sensor enroll pyscan1.")
    listed = client.get("/api/v1/sensors").json()
    assert listed["enabled"] and listed["pending"][0]["name"] == "sensor-a" and listed["sensors"] == []
    assert "token" not in str(listed["pending"]) and "hash" not in str(listed)
    token = sensor_link.read_token(made.json()["token"])
    identity = asyncio.run(enroll(token, tmp_path / "sensor", hostname="<b>box</b>"))
    with Running(identity, frames()) as sensor:
        until(sensor.drained)
        (row,) = client.get("/api/v1/sensors").json()["sensors"]
        assert row["name"] == "sensor-a" and row["hostname"] == "<b>box</b>"
        learning = client.post(f"/api/v1/sensors/{row['id']}/learn", json={"seconds": 60, "note": "night"})
        assert learning.status_code == 201, learning.text
    sites = client.get("/api/v1/sites").json()
    assert [s["name"] for s in sites] == ["local", "plant-a"] and sites[1]["sensors"] == 1
    assert client.get("/api/v1/alerts", params={"site": "plant-a"}).json()
    assert client.get("/api/v1/alerts", params={"site": "local"}).json() == []
    assert client.get("/api/v1/assets", params={"site": "plant-a"}).json()
    assert client.get("/api/v1/assets/changes", params={"site": "plant-a"}).json()
    assert client.get("/api/v1/baselines", params={"site": "plant-a"}).json()["site"] == "plant-a"
    assert client.get("/api/v1/status").json()["sensors"]["enrolled"] == 1
    offline = client.post(f"/api/v1/sensors/{row['id']}/learn", json={"seconds": 60})
    assert offline.status_code == 400 and "not connected" in offline.json()["detail"]
    assert client.post(f"/api/v1/sensors/{row['id']}/revoke", json={}).status_code == 428
    assert client.post(f"/api/v1/sensors/{row['id']}/revoke", json={"confirmed": True}).json()["state"] == "revoked"
    pending = client.post("/api/v1/sensors/enroll", json={"name": "s2", "site": "plant-a", "confirmed": True})
    gone = client.delete(f"/api/v1/sensors/enrollments/{pending.json()['enrollment']['id']}")
    assert gone.status_code == 200 and client.get("/api/v1/sensors").json()["pending"] == []
    assert client.delete("/api/v1/sensors/enrollments/999").status_code == 404


def test_a_console_without_sensors_says_how_to_take_them(tmp_path: Path) -> None:
    engine = Engine(ServerConfig(data_dir=tmp_path, port=PORT, token="t0ken-for-tests"))
    try:
        with TestClient(Console(engine), base_url=BASE) as client:
            client.headers["Authorization"] = "Bearer t0ken-for-tests"
            assert client.get("/api/v1/sensors").json()["enabled"] is False
            refused = client.post("/api/v1/sensors/enroll", json={"name": "a", "site": "b", "confirmed": True})
            assert refused.status_code == 400 and "--sensors" in refused.json()["detail"]
    finally:
        engine.close()


# -- the CLI ---------------------------------------------------------------------------
def test_the_sensor_commands_enroll_report_and_tell(engine: Engine, tmp_path: Path) -> None:
    runner = CliRunner()
    folder = tmp_path / "sensor"
    missing = runner.invoke(cli, ["sensor", "status", "--dir", str(folder)])
    assert missing.exit_code == 1 and "Enroll one first" in missing.output
    token = hub_of(engine).enroll("sensor-a", "plant-a", True, ACTOR)["token"]
    done = runner.invoke(cli, ["sensor", "enroll", token, "--dir", str(folder)])
    assert done.exit_code == 0, done.output
    assert "Enrolled as sensor sensor-a at site plant-a" in done.output
    again = runner.invoke(cli, ["sensor", "enroll", token, "--dir", str(folder)])
    assert again.exit_code == 1 and "--force" in again.output
    bad = runner.invoke(cli, ["sensor", "enroll", "pyscan1.broken", "--dir", str(tmp_path / "x")])
    assert bad.exit_code == 2
    capture = tmp_path / "attack.pcap"
    write_pcap(capture, ot_traffic.build_frames())
    ran = runner.invoke(cli, ["sensor", "run", "--dir", str(folder), "--replay", str(capture)])
    assert ran.exit_code == 0, ran.output
    assert "everything was reported" in ran.output
    told = runner.invoke(cli, ["sensor", "status", "--dir", str(folder)])
    assert told.exit_code == 0 and "plant-a" in told.output and "0 items" in told.output
    assert "Certificate until" in told.output and "renewed on its own" in told.output
    assert engine.store.alerts(site="plant-a")


def test_the_console_commands_read_the_sensors_option() -> None:
    runner = CliRunner()
    bad = runner.invoke(cli, ["server", "--sensors", "host:99999"])
    assert bad.exit_code == 2
    worse = runner.invoke(cli, ["desktop", "--sensors", "999999"])
    assert worse.exit_code == 2


# -- helpers ------------------------------------------------------------------------
def _an_alert() -> Any:
    from pyscan.domain.ot_detect import Alert, Severity

    return Alert(1.0, Severity.HIGH, "10.0.0.66", "10.0.0.2", "Modbus", "Write", "T0855", "Isolate")


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


# -- the fleet: remote commands and health ----------------------------------------------------
def test_remote_commands_need_consent_reach_the_sensor_and_are_audited(engine: Engine, tmp_path: Path) -> None:
    identity = enrolled(engine, tmp_path / "sensor")
    stop = threading.Event()
    spool = Spool(identity.spool_path)
    service = SensorService(spool, bpf="tcp port 502", reopens=True)
    hub = hub_of(engine)
    with Running(identity, quiet(stop), spool=spool, service=service) as sensor:
        sensor_id = until(lambda: next((s["id"] for s in hub.sensors()["sensors"] if s["state"] == "connected"),
                                       None))
        with pytest.raises(ConfirmationRequired) as asked:
            hub.command(sensor_id, "pause", None, False, ACTOR)
        assert asked.value.plan["what"] == "pause" and not service.paused
        hub.command(sensor_id, "pause", None, True, ACTOR)
        until(lambda: service.paused)
        until(lambda: (hub.sensors()["sensors"][0]["last_command"] or {}).get("ok") is True)
        until(lambda: hub.sensors()["sensors"][0]["paused"])
        hub.command(sensor_id, "resume", None, True, ACTOR)
        until(lambda: not service.paused)
        with pytest.raises(EngineError, match="printable ASCII"):
            hub.command(sensor_id, "filter", "tcp\nport 1", True, ACTOR)
        hub.command(sensor_id, "filter", "tcp port 20000", True, ACTOR)
        until(lambda: service.bpf == "tcp port 20000" and service.restart.is_set())
        hub.command(sensor_id, "rotate", None, True, ACTOR)
        until(lambda: engine.store.sensor_by_id(sensor_id).get("next_fingerprint"))  # renewed outside the window
        with pytest.raises(EngineError, match="can be asked to"):
            hub.command(sensor_id, "selfdestruct", None, True, ACTOR)
        stop.set()
        assert any("asked to pause" in line for line in sensor.lines)
    actions = [(row["action"], row["detail"]) for row in engine.store.audit_chain()]
    commands = [detail for action, detail in actions if action == "sensor.command"]
    assert len(commands) == 4 and any("tcp port 20000" in str(d) for d in commands)
    assert sum(1 for action, _ in actions if action == "sensor.command_done") >= 4
    assert "sensor.renew" in {a for a, _ in actions}


def test_a_replaying_sensor_refuses_a_restart(engine: Engine, tmp_path: Path) -> None:
    identity = enrolled(engine, tmp_path / "sensor")
    stop = threading.Event()
    hub = hub_of(engine)
    with Running(identity, quiet(stop)):
        sensor_id = until(lambda: next((s["id"] for s in hub.sensors()["sensors"] if s["state"] == "connected"),
                                       None))
        hub.command(sensor_id, "restart", None, True, ACTOR)
        last = until(lambda: (hub.sensors()["sensors"][0]["last_command"] or {}).get("ok") is False
                     and hub.sensors()["sensors"][0]["last_command"])
        assert "replays a capture file" in last["error"]
        stop.set()
    with pytest.raises(EngineError, match="not connected"):
        hub.command(sensor_id, "pause", None, True, ACTOR)


def test_health_turns_silent_and_degraded_and_raises_alarms(engine: Engine, tmp_path: Path) -> None:
    from pyscan.server.sensors import health_of

    now = 1_000_000.0
    row = {"revoked_at": None, "last_seen": now - 10, "cert_expires": now + 365 * 86400}
    assert health_of(row, {"capturing": True, "frames": 10}, True, now) == ("ok", [])
    assert health_of(row, {"capturing": False, "error": "<b>no</b> iface"}, True, now)[0] == "degraded"
    assert health_of({**row, "last_seen": now - 500}, {}, False, now)[0] == "silent"
    assert health_of({**row, "last_seen": None}, {}, False, now)[0] == "waiting"
    assert health_of({**row, "revoked_at": now}, {}, False, now)[0] == "revoked"
    lossy = health_of(row, {"capturing": True, "frames": 900, "capture_dropped": 100}, True, now)
    assert lossy[0] == "degraded" and "10.0%" in lossy[1][0]
    assert "certificate ends" in health_of({**row, "cert_expires": now + 86400}, {"capturing": True}, True, now)[1][0]
    assert health_of(row, {"capturing": True, "spooled": 9999, "dropped": 3}, True, now)[1][:1] == \
        ["9999 items waiting to reach the console"]
    assert "paused" in health_of(row, {"capturing": False, "paused": True}, True, now)[1][0]

    identity = enrolled(engine, tmp_path / "sensor")
    stop = threading.Event()
    hub = hub_of(engine)
    with Running(identity, quiet(stop)):
        sensor_id = until(lambda: next((s["id"] for s in hub.sensors()["sensors"] if s["state"] == "connected"),
                                       None))
        until(lambda: hub.sensors()["sensors"][0]["frames"] == 0 and hub.sensors()["sensors"][0]["capturing"])
        assert [c["health"] for c in hub.check_health()] == ["ok"]
        stop.set()
    until(lambda: not hub.connected(sensor_id))
    changed = hub.check_health(time.time() + 600)
    assert [c["health"] for c in changed] == ["silent"]
    alarms = engine.store.for_site("plant-a").alerts(category="sensor")
    assert alarms and "silent" in alarms[0]["summary"] and alarms[0]["severity"] == "HIGH"
    assert hub.check_health(time.time() + 700) == []  # no new alarm while it stays silent
    assert engine.store.sensor_by_id(sensor_id)["health"] == "silent"


def test_the_api_asks_before_commanding_a_sensor(client: TestClient, engine: Engine, tmp_path: Path) -> None:
    identity = enrolled(engine, tmp_path / "sensor")
    stop = threading.Event()
    with Running(identity, quiet(stop)):
        sensor_id = until(lambda: next((s["id"] for s in hub_of(engine).sensors()["sensors"]
                                        if s["state"] == "connected"), None))
        asked = client.post(f"/api/v1/sensors/{sensor_id}/command", json={"action": "pause"})
        assert asked.status_code == 428 and "unwatched" in asked.json()["plan"]["words"]
        done = client.post(f"/api/v1/sensors/{sensor_id}/command", json={"action": "pause", "confirmed": True})
        assert done.status_code == 201
        bad = client.post(f"/api/v1/sensors/{sensor_id}/command", json={"action": "explode", "confirmed": True})
        assert bad.status_code == 422
        stop.set()
