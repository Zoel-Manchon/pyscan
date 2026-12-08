"""The console's parts on their own: the store, the event bus, jobs, the
launcher, live capture through the engine, and the CLI commands that start it.
"""

from __future__ import annotations

import asyncio
import re
import sqlite3
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("fastapi")

from typer.testing import CliRunner, Result  # noqa: E402

from pyscan.adapters.capture.pcap_reader import read_pcap  # noqa: E402
from pyscan.adapters.capture.pcap_writer import write_pcap  # noqa: E402
from pyscan.cli.main import app as cli  # noqa: E402
from pyscan.domain import ot_traffic  # noqa: E402
from pyscan.domain.inventory import Sighting  # noqa: E402
from pyscan.domain.ot_detect import Alert, Severity  # noqa: E402
from pyscan.domain.packet import LINKTYPE_ETHERNET  # noqa: E402
from pyscan.server import config as config_module  # noqa: E402
from pyscan.server import desktop, runner, system  # noqa: E402
from pyscan.server import engine as engine_module  # noqa: E402
from pyscan.server import store as store_module  # noqa: E402
from pyscan.server.config import Mode, ServerConfig, is_every_address, is_loopback  # noqa: E402
from pyscan.server.engine import Engine  # noqa: E402
from pyscan.server.errors import EngineError  # noqa: E402
from pyscan.server.events import EventBus  # noqa: E402
from pyscan.server.jobs import Job, JobError, JobManager  # noqa: E402
from pyscan.server.store import (  # noqa: E402
    SCHEMA_VERSION,
    SYSTEM,
    Actor,
    AlertState,
    RunStatus,
    Store,
    StoreError,
)

ACTOR = Actor("tester", "127.0.0.1")

_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def plain(result: Result) -> str:
    """A command's output without terminal styling, as tests/test_cli.py reads it.

    On a CI runner Typer and Rich colour their output, and the escape codes
    land inside words such as --allow-host, so a raw substring check passes on
    a laptop and fails in CI.
    """
    return _ANSI.sub("", result.output)


def alert(severity: Severity = Severity.CRITICAL, src: str = "10.0.0.66") -> Alert:
    return Alert(1.0, severity, src, "10.0.0.2", "Modbus", "WRITE", "T0855 Unauthorized Command Message", "Isolate")


# ---------------------------------------------------------------------------
# config
# ---------------------------------------------------------------------------
def test_the_hosts_and_origins_a_console_answers_to(tmp_path: Path) -> None:
    config = ServerConfig(data_dir=tmp_path, port=9000, token="x", extra_hosts=("pyscan.plant.example",))
    assert "127.0.0.1:9000" in config.allowed_hosts and "pyscan.plant.example:9000" in config.allowed_hosts
    assert "http://localhost:9000" in config.allowed_origins
    assert config.base_url == "http://pyscan.plant.example:9000"
    assert config.launch_url.endswith("/auth?token=x")
    assert "token='x'" not in repr(config)  # the secret never lands in a log line


def test_a_console_bound_to_one_address_answers_to_it(tmp_path: Path) -> None:
    config = ServerConfig(data_dir=tmp_path, port=9000, bind="10.1.2.3", mode=Mode.SERVER, tls=True)
    assert "10.1.2.3:9000" in config.allowed_hosts
    assert config.base_url == "https://10.1.2.3:9000"
    assert not config.local_paths
    v6 = ServerConfig(data_dir=tmp_path, port=9000, bind="fd00::5")
    assert "[fd00::5]:9000" in v6.allowed_hosts
    assert ServerConfig(data_dir=tmp_path, port=1, bind="0.0.0.0").base_url == "http://127.0.0.1:1"  # noqa: S104


def test_address_helpers() -> None:
    assert is_loopback("localhost") and is_loopback("127.0.0.5") and is_loopback("[::1]")
    assert not is_loopback("10.0.0.1") and not is_loopback("plant.example")
    assert is_every_address("0.0.0.0") and is_every_address("::")  # noqa: S104
    assert not is_every_address("127.0.0.1") and not is_every_address("name")


@pytest.mark.parametrize(
    ("platform", "env", "expected_tail"),
    [
        ("win32", {"LOCALAPPDATA": "C:/Users/a/AppData/Local"}, ("Local", "pyscan")),
        ("darwin", {}, ("Application Support", "pyscan")),
        ("linux", {"XDG_DATA_HOME": "/home/a/.data"}, (".data", "pyscan")),
    ],
)
def test_the_default_data_folder(monkeypatch: pytest.MonkeyPatch, platform: str, env: dict[str, str],
                                 expected_tail: tuple[str, str]) -> None:
    monkeypatch.setattr(config_module.sys, "platform", platform)
    for key in ("LOCALAPPDATA", "XDG_DATA_HOME"):
        monkeypatch.delenv(key, raising=False)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    assert config_module.default_data_dir().parts[-2:] == expected_tail


# ---------------------------------------------------------------------------
# the store
# ---------------------------------------------------------------------------
def test_the_schema_is_created_and_reopened(tmp_path: Path) -> None:
    path = tmp_path / "pyscan.db"
    store = Store(path)
    assert store.schema_version == SCHEMA_VERSION
    run_id = store.start_run("replay", ACTOR, {"capture": "lab"})
    added = store.add_alerts(run_id, [alert(), alert(Severity.INFO)])
    store.set_alert_state([added[0]["id"]], AlertState.ACKNOWLEDGED, ACTOR)
    store.close()

    again = Store(path)
    try:
        assert again.alert(added[0]["id"])["state"] == "acknowledged"
        assert again.alert(added[0]["id"])["state_by"] == "tester"
        assert again.run(run_id)["params"] == {"capture": "lab"}
        assert again.abandon_running() == 1
        assert again.run(run_id)["status"] == RunStatus.CANCELLED.value
    finally:
        again.close()


def test_a_database_from_a_newer_pyscan_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "pyscan.db"
    Store(path).close()
    with sqlite3.connect(path) as db:
        db.execute("UPDATE meta SET value = '99' WHERE key = 'schema_version'")
    with pytest.raises(StoreError, match="newer pyscan"):
        Store(path)


def test_a_database_that_cannot_be_opened_says_so(tmp_path: Path) -> None:
    (tmp_path / "pyscan.db").write_bytes(b"this is not sqlite" * 100)
    with pytest.raises(StoreError, match="Cannot"):
        Store(tmp_path / "pyscan.db")


def test_alarm_states_only_move_forward(tmp_path: Path) -> None:
    store = Store(tmp_path / "db")
    try:
        ids = [row["id"] for row in store.add_alerts(None, [alert(), alert(Severity.HIGH)])]
        assert store.set_alert_state(ids, AlertState.CLOSED, ACTOR) == ids
        assert store.set_alert_state(ids, AlertState.ACKNOWLEDGED, ACTOR) == []
        assert store.set_alert_state([999], AlertState.CLOSED, ACTOR) == []
        assert store.alerts(states=["closed"], severity="HIGH")[0]["id"] == ids[1]
        assert store.alerts(states=["new"]) == []
        assert store.add_alert_note(999, ACTOR, "x") is None
        assert store.alert(999) is None
        assert store.alert_counts()["closed"] == {"CRITICAL": 1, "HIGH": 1}
    finally:
        store.close()


def test_alerts_page_back_by_id(tmp_path: Path) -> None:
    store = Store(tmp_path / "db")
    try:
        ids = [row["id"] for row in store.add_alerts(None, [alert() for _ in range(5)])]
        page = store.alerts(limit=2)
        assert [row["id"] for row in page] == ids[:-3:-1]
        older = store.alerts(limit=2, before=page[-1]["id"])
        assert [row["id"] for row in older] == [ids[2], ids[1]]
    finally:
        store.close()


def test_an_asset_seen_twice_is_merged(tmp_path: Path) -> None:
    store = Store(tmp_path / "db")
    try:
        store.see_asset("10.0.0.5", "scan", open_ports=[502], services={"502": "modbus"}, protocols=["modbus"])
        store.see_asset("10.0.0.5", "monitor", protocols=["Modbus"], when=1.0)
        (asset,) = store.assets()
        assert asset["seen_by"] == ["monitor", "scan"]
        assert asset["open_ports"] == [502] and asset["services"] == {"502": "modbus"}
        assert asset["first_seen"] == 1.0
    finally:
        store.close()


def test_a_schema_1_database_is_brought_up_to_date(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "pyscan.db"
    monkeypatch.setattr(store_module, "SCHEMA_VERSION", 1)
    Store(path).close()
    db = sqlite3.connect(path)
    try:
        db.execute(
            "INSERT INTO alerts (site, sensor, ts, received_at, severity, src, dst, protocol, summary, technique, "
            "action, state) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ("local", "local", 1.0, 1.0, "HIGH", "10.0.0.66", "10.0.0.2", "Modbus", "Write", "T0855", "Isolate", "new"),
        )
        db.execute(
            "INSERT INTO assets (site, address, first_seen, last_seen, seen_by, open_ports, services, protocols) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            ("local", "10.0.0.5", 1.0, 1.0, '["scan"]', "[502]", "{}", '["modbus"]'),
        )
        db.commit()
    finally:
        db.close()
    monkeypatch.undo()

    store = Store(path)
    try:
        assert store.schema_version == SCHEMA_VERSION == 7
        assert store.sensors() == [] and store.sites() == ["local"] and store.count_users() == 0
        assert store.advisory_counts()["advisories"] == 0 and store.feeds() == []
        assert store.tokens() == [] and store.session_by(id_hash="x") is None
        (old,) = store.alerts()
        assert (old["category"], old["key"], old["summary"]) == ("rule", [], "Write")
        (asset,) = store.assets()
        assert asset["open_ports"] == [502] and asset["peers"] == [] and asset["sources"] == {}
        assert asset["identity"] is None and asset["role"] is None
        assert store.baselines() == [] and store.asset_changes() == [] and store.baseline_version() is None
    finally:
        store.close()


def test_alerts_keep_their_category_and_key(tmp_path: Path) -> None:
    store = Store(tmp_path / "db")
    try:
        deviation = Alert(2.0, Severity.CRITICAL, "10.0.0.7", "10.0.0.2", "Modbus", "First write", "T0855",
                          "Check", category="deviation", key=("10.0.0.7", "10.0.0.2", "Modbus", "write"))
        rule, added = store.add_alerts(None, [alert(), deviation])
        assert rule["category"] == "rule" and rule["key"] == []
        assert added["key"] == ["10.0.0.7", "10.0.0.2", "Modbus", "write"]
        assert [row["id"] for row in store.alerts(category="deviation")] == [added["id"]]
        assert store.alert(added["id"])["category"] == "deviation"
    finally:
        store.close()


def test_passive_and_active_sightings_keep_their_sources(tmp_path: Path) -> None:
    store = Store(tmp_path / "db")
    identity = {"vendor": "Schneider Electric", "product": "BMX P34 2020", "firmware": "3.1", "serial": None,
                "source": "Modbus device identification"}
    try:
        store.see_asset("10.0.0.5", "scan", open_ports=[502], services={"502": "modbus"}, protocols=["Modbus"],
                        when=3.0)
        store.see_passive(Sighting("10.0.0.5", 5.0, 9.0, frozenset({"Modbus", "S7comm"}),
                                       frozenset({"10.0.0.1"}), "PLC", "serves Modbus", mac="00:80:f4:01:02:03",
                                       vendor="Schneider Electric", identity=identity))
        # A later sighting without a MAC or an identity keeps the ones on file.
        store.see_passive(Sighting("10.0.0.5", 2.0, 12.0, frozenset({"Modbus"}), frozenset({"10.0.0.2"}),
                                       "PLC", "serves Modbus"))
        peers = frozenset(f"10.1.0.{n}" for n in range(100))
        store.see_passive(Sighting("10.0.0.9", 4.0, 4.0, frozenset({"DNP3"}), peers, "HMI", "reads"))

        merged, passive = store.assets()
        assert merged["seen_by"] == ["monitor", "scan"]
        assert (merged["first_seen"], merged["last_seen"]) == (2.0, 12.0)
        assert merged["protocols"] == ["Modbus", "S7comm"] and merged["peers"] == ["10.0.0.1", "10.0.0.2"]
        assert (merged["mac"], merged["vendor"]) == ("00:80:f4:01:02:03", "Schneider Electric")
        assert merged["identity"] == identity and merged["role"] == "PLC"
        assert merged["sources"]["protocols"] == ["active", "passive"]
        assert merged["sources"]["open_ports"] == ["active"]
        assert merged["sources"]["identity"] == ["passive"] and merged["sources"]["mac"] == ["passive"]

        assert passive["seen_by"] == ["monitor"] and passive["open_ports"] == []
        assert len(passive["peers"]) == store_module.MAX_PEERS
        assert "mac" not in passive["sources"]

        # A later run in which a station only wrote keeps what an earlier one showed it to be.
        store.see_passive(Sighting("10.0.0.7", 1.0, 1.0, frozenset({"Modbus"}), frozenset({"10.0.0.5"}),
                                       "Engineering workstation", "programs"))
        store.see_passive(Sighting("10.0.0.7", 8.0, 8.0, frozenset({"Modbus"}), frozenset({"10.0.0.5"}),
                                       "Unknown", "writes"))
        ews = next(row for row in store.assets() if row["address"] == "10.0.0.7")
        assert (ews["role"], ews["role_evidence"]) == ("Engineering workstation", "programs")

        known = store.known_assets()
        assert known["10.0.0.5"] == {"protocols": ["Modbus", "S7comm"], "identity": identity}
        assert known["10.0.0.9"]["identity"] is None
    finally:
        store.close()


def test_asset_changes_and_baseline_versions_are_kept(tmp_path: Path) -> None:
    store = Store(tmp_path / "db")
    try:
        store.add_asset_changes(None, [
            {"address": "10.0.0.5", "ts": 1.0, "kind": "firmware changed", "summary": "Firmware changed",
             "protocol": "S7comm", "old_value": "V3.1", "new_value": "V3.2"},
            {"address": "10.0.0.6", "ts": 2.0, "kind": "new asset", "summary": "New device"},
        ])
        assert [row["address"] for row in store.asset_changes()] == ["10.0.0.6", "10.0.0.5"]
        (firmware,) = store.asset_changes("10.0.0.5")
        assert (firmware["old_value"], firmware["new_value"]) == ("V3.1", "V3.2")
        assert store.asset_changes(limit=1)[0]["protocol"] is None

        first = store.add_baseline(ACTOR, "capture lab", "Normal shift", {"edges": [1, 2]})
        second = store.add_baseline(ACTOR, "accepted alert 4", "", {"edges": [1, 2, 3]})
        assert (first["version"], second["version"]) == (1, 2)
        assert (first["edges"], second["edges"], first["author"]) == (2, 3, "tester")
        assert [row["version"] for row in store.baselines()] == [2, 1]
        assert "matrix" not in store.baselines()[0]
        assert store.baseline_version()["matrix"] == {"edges": [1, 2, 3]}
        assert store.baseline_version(1)["note"] == "Normal shift"
        assert store.baseline_version(9) is None
    finally:
        store.close()


def test_settings_and_reports_round_trip(tmp_path: Path) -> None:
    store = Store(tmp_path / "db")
    try:
        assert store.get_setting("missing", "default") == "default"
        store.set_setting("k", {"a": [1, 2]})
        store.set_setting("k", {"a": [3]})
        assert store.get_setting("k") == {"a": [3]}
        report = store.add_report(None, SYSTEM, "INC", "# INC\n")
        assert store.report(report["id"])["body"] == "# INC\n"
        assert store.audit_log() == []
    finally:
        store.close()


# ---------------------------------------------------------------------------
# events and jobs
# ---------------------------------------------------------------------------
def test_a_client_that_stops_reading_loses_old_events_not_memory() -> None:
    async def scenario() -> tuple[list[int], bool]:
        bus = EventBus(limit=3)
        subscription = bus.subscribe()
        for n in range(10):
            bus.publish("tick", {"n": n})
        events, lagged = await subscription.next(timeout=1)
        bus.unsubscribe(subscription)
        assert bus.subscribers == 0
        return [event.data["n"] for event in events], lagged

    numbers, lagged = asyncio.run(scenario())
    assert numbers == [7, 8, 9] and lagged


def test_publishing_from_a_thread_wakes_the_reader() -> None:
    async def scenario() -> list[str]:
        bus = EventBus()
        subscription = bus.subscribe()
        threading.Thread(target=bus.publish, args=("alert", {"id": 1})).start()
        events, _ = await subscription.next()
        empty, _ = await subscription.next(timeout=0.01)
        assert empty == []
        return [event.kind for event in events]

    assert asyncio.run(scenario()) == ["alert"]


def test_a_failing_job_ends_failed_in_one_sentence(tmp_path: Path) -> None:
    store = Store(tmp_path / "db")
    bus = EventBus()
    jobs = JobManager(store, bus, limit=1)
    try:
        def boom(_job: Job) -> None:
            raise RuntimeError("the interface went away")

        run_id = store.start_run("watch", ACTOR, {})
        job = jobs.start(run_id, "watch", boom)
        assert job.wait(5)
        deadline = time.monotonic() + 5
        while store.run(run_id)["status"] == "running" and time.monotonic() < deadline:
            time.sleep(0.01)
        assert store.run(run_id)["status"] == "failed"
        assert store.run(run_id)["error"] == "the interface went away."
    finally:
        store.close()


def test_the_job_limit_is_a_sentence(tmp_path: Path) -> None:
    store = Store(tmp_path / "db")
    jobs = JobManager(store, EventBus(), limit=1)
    release = threading.Event()
    try:
        def hold(job: Job) -> dict[str, Any]:
            job.on_cancel(release.set)
            release.wait(5)
            return {"held": True}

        first = jobs.start(store.start_run("a", ACTOR, {}), "a", hold)
        with pytest.raises(JobError, match="already running"):
            jobs.start(store.start_run("b", ACTOR, {}), "b", hold)
        assert [job.run_id for job in jobs.running()] == [first.run_id]
        jobs.shutdown(timeout=2)
        assert first.wait(2)
        late: list[str] = []
        first.on_cancel(lambda: late.append("ran"))  # already cancelled: runs at once
        assert late == ["ran"]
    finally:
        store.close()


# ---------------------------------------------------------------------------
# live capture through the engine, with a stand-in for the interface
# ---------------------------------------------------------------------------
class FakeLive:
    """A live capture: the lab frames, heartbeats between them, then idling until closed."""

    def __init__(self, frames: list[tuple[float, bytes]], idle: bool = True) -> None:
        self.frames = frames
        self.idle = idle
        self.closed = False

    def __iter__(self) -> Any:
        return self.stream()

    def stream(self) -> Any:
        try:
            for ts, raw in self.frames:
                yield None
                yield ts, LINKTYPE_ETHERNET, raw
            while self.idle:
                time.sleep(0.01)
                yield None
        finally:
            self.closed = True


@pytest.fixture
def live_engine(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    sources: list[FakeLive] = []

    def fake_live_capture(iface: str | None, *, bpf: str | None = None, backend: str = "auto") -> Any:
        if iface == "missing":
            raise RuntimeError("Cannot capture on 'missing': no such device.")
        source = FakeLive(ot_traffic.build_frames())
        sources.append(source)
        return source.stream()

    monkeypatch.setattr(engine_module, "live_capture", fake_live_capture)
    engine = Engine(ServerConfig(data_dir=tmp_path / "data", port=8750, token="tok"))
    engine.sources = sources  # type: ignore[attr-defined]
    try:
        yield engine
    finally:
        engine.close()


def wait_done(engine: Engine, run_id: int) -> dict[str, Any]:
    deadline = time.monotonic() + 10
    while engine.run(run_id)["status"] == "running":
        assert time.monotonic() < deadline, "run did not end"
        time.sleep(0.02)
    return engine.run(run_id)


def test_watching_an_interface_raises_alerts_until_stopped(live_engine: Engine) -> None:
    run = live_engine.start_watch("eth9", None, "auto", ot_traffic.HMI, "", "medium", ACTOR)
    deadline = time.monotonic() + 5
    while live_engine.store.count_run_alerts(run["id"]) == 0:
        assert time.monotonic() < deadline
        time.sleep(0.02)
    time.sleep(0.3)  # the quiet capture still flushes and publishes on heartbeats
    assert live_engine.cancel(run["id"], ACTOR)
    finished = wait_done(live_engine, run["id"])
    assert finished["status"] == "cancelled"
    assert finished["summary"]["frames"] == len(ot_traffic.build_frames())
    assert live_engine.sources[0].closed  # type: ignore[attr-defined]
    assert live_engine.store.audit_log()[-1]["action"] in ("capture.live", "baseline.set")
    report = live_engine.write_report(run["id"], ACTOR)
    assert ot_traffic.ATTACKER in report["body"]


def test_learning_from_the_wire_keeps_to_its_window(live_engine: Engine, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(engine_module, "LEARN_SECONDS", (1, 60))
    with pytest.raises(EngineError, match="Learn from the wire"):
        live_engine.start_learning(None, "eth9", None, "auto", 61, "", ACTOR)

    stopped = live_engine.start_learning(None, "eth9", None, "auto", 60, "", ACTOR)
    time.sleep(0.2)
    assert live_engine.cancel(stopped["id"], ACTOR)
    cancelled = wait_done(live_engine, stopped["id"])
    assert cancelled["status"] == "cancelled" and cancelled["summary"]["version"] is None
    assert live_engine.store.baseline_version() is None

    run = live_engine.start_learning(None, "eth9", None, "auto", 1, "Night shift", ACTOR)
    finished = wait_done(live_engine, run["id"])
    assert finished["status"] == "done" and finished["summary"]["version"] == 1
    assert finished["summary"]["frames"] == len(ot_traffic.build_frames())
    assert all(source.closed for source in live_engine.sources)  # type: ignore[attr-defined]
    actions = {entry["action"] for entry in live_engine.store.audit_log()}
    assert {"capture.live", "baseline.learn.start", "baseline.learn"} <= actions
    current = live_engine.learned()["current"]
    assert current["origin"] == "1 s on eth9" and current["note"] == "Night shift"


def test_a_live_capture_that_cannot_open_fails_early(live_engine: Engine) -> None:
    with pytest.raises(EngineError, match="no such device"):
        live_engine.start_watch("missing", None, "auto", "", "", "medium", ACTOR)
    with pytest.raises(EngineError, match="no such device"):
        live_engine.start_recording("missing", None, "auto", 10, ACTOR)
    assert live_engine.runs() == []


def test_recording_writes_a_capture_and_stops_at_its_limit(live_engine: Engine) -> None:
    run = live_engine.start_recording("eth9", "tcp port 502", "rust", 5, ACTOR)
    finished = wait_done(live_engine, run["id"])
    assert finished["status"] == "done"
    assert finished["summary"]["packets"] == 5
    capture = live_engine.captures.get(finished["summary"]["capture_id"])
    assert capture["origin"] == "live" and capture["run_id"] == run["id"]
    assert len(list(read_pcap(capture["path"]))) == 5


def test_a_recording_stopped_before_any_packet_leaves_no_file(live_engine: Engine, monkeypatch: pytest.MonkeyPatch,
                                                              tmp_path: Path) -> None:
    monkeypatch.setattr(engine_module, "live_capture",
                        lambda iface, *, bpf=None, backend="auto": FakeLive([], idle=True).stream())
    run = live_engine.start_recording(None, None, "auto", 10, ACTOR)
    time.sleep(0.1)
    live_engine.cancel(run["id"], ACTOR)
    finished = wait_done(live_engine, run["id"])
    assert finished["status"] == "cancelled" and finished["summary"]["packets"] == 0
    assert list(live_engine.config.captures_dir.glob("live-*")) == []


def test_a_replay_at_capture_speed_paces_itself(live_engine: Engine, tmp_path: Path) -> None:
    frames = [(100.0, b"a" * 60), (100.2, b"b" * 60), (500.0, b"c" * 60)]  # the last gap is clipped
    path = tmp_path / "paced.pcap"
    write_pcap(path, frames)
    from pyscan.adapters.capture.pcap_reader import open_capture

    started = time.monotonic()
    items = list(Engine._paced(open_capture(path), speed=40.0))
    elapsed = time.monotonic() - started
    assert [item for item in items if item is not None] == [(ts, LINKTYPE_ETHERNET, raw) for ts, raw in frames]
    assert None in items and elapsed < 2.0


# ---------------------------------------------------------------------------
# what this computer can do
# ---------------------------------------------------------------------------
def test_system_status_is_complete() -> None:
    npcap = system.npcap()
    assert set(npcap) >= {"applies", "installed", "version", "admin_only", "url"}
    capture = system.capture()
    assert {b["name"] for b in capture["backends"]} == {"rust", "af_packet", "scapy"}
    assert (capture["backend"] is None) == (capture["problem"] is not None)
    assert isinstance(system.elevated(), bool)
    assert isinstance(system.interfaces(), list)


def test_without_npcap_windows_capture_says_what_to_install(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(system, "_windows", lambda: True)
    monkeypatch.setattr(system, "npcap", lambda: {"installed": False})
    capture = system.capture()
    assert capture["backend"] is None and "Npcap" in capture["problem"]


def test_npcap_does_not_apply_off_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(system, "_windows", lambda: False)
    assert system.npcap()["applies"] is False


def test_without_the_rust_core_interfaces_come_from_the_kernel(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(system.fast_capture, "load", lambda: None)
    monkeypatch.setattr(system, "_windows", lambda: False)
    monkeypatch.setattr(system.socket, "if_nameindex", lambda: [(1, "lo"), (2, "eth0")], raising=False)
    assert [i["name"] for i in system.interfaces()] == ["lo", "eth0"]
    monkeypatch.setattr(system, "_windows", lambda: True)
    assert system.interfaces() == []


def test_the_rust_core_lists_devices(monkeypatch: pytest.MonkeyPatch) -> None:
    module = SimpleNamespace(
        devices=lambda: [{"name": r"\Device\NPF_{X}", "alias": None, "description": "Wi-Fi", "loopback": False,
                          "up": True, "ipv4": ["192.168.1.5"]}],
        library_version=lambda: "Npcap version 1.88",
    )
    monkeypatch.setattr(system.fast_capture, "load", lambda: module)
    (device,) = system.interfaces()
    assert device["label"] == "Wi-Fi" and device["addresses"] == ["192.168.1.5"]


# ---------------------------------------------------------------------------
# serving and the window
# ---------------------------------------------------------------------------
def test_the_desktop_self_test_passes(tmp_path: Path) -> None:
    assert desktop.run_desktop(tmp_path, self_test=True) == 0
    assert desktop.main(["--self-test", "--data-dir", str(tmp_path)]) == 0


class FakeWindow:
    def __init__(self, answers: list[Any]) -> None:
        self.answers = answers
        self.asked: list[Any] = []

    def create_file_dialog(self, kind: int, **options: Any) -> Any:
        self.asked.append((kind, options))
        return self.answers.pop(0)


class FakeWebview:
    """pywebview as far as the launcher uses it: settings, one window, start()."""

    class FileDialog:
        OPEN = 10
        SAVE = 30

    def __init__(self) -> None:
        self.settings: dict[str, Any] = {}
        self.created: dict[str, Any] = {}
        self.window = FakeWindow([])
        self.started: dict[str, Any] | None = None

    def create_window(self, title: str, url: str, **options: Any) -> FakeWindow:
        self.created = {"title": title, "url": url, **options}
        return self.window

    def start(self, **options: Any) -> None:
        self.started = options
        status, body = runner.request(self.config, "/api/v1/status")  # the server is up while the window is
        assert status == 200 and body["mode"] == "desktop"

    config: ServerConfig


def test_the_window_opens_on_the_sign_in_link(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeWebview()
    real_open = desktop.open_window

    def remember(config: ServerConfig, engine: Engine, webview: Any) -> None:
        fake.config = config
        real_open(config, engine, webview)

    monkeypatch.setattr(desktop, "open_window", remember)
    assert desktop.run_desktop(tmp_path, webview=fake) == 0  # type: ignore[arg-type]
    assert fake.created["url"].startswith("http://127.0.0.1:") and "/auth?token=" in fake.created["url"]
    assert fake.created["min_size"] == desktop.MIN_WINDOW
    assert fake.settings["ALLOW_FILE_URLS"] is False
    assert fake.started == {"private_mode": True}


def test_the_bridge_opens_and_saves_through_native_dialogs(tmp_path: Path) -> None:
    engine = Engine(ServerConfig(data_dir=tmp_path / "d", port=1, token="t"))
    try:
        report = engine.store.add_report(None, SYSTEM, "INC", "# INC\n")
        bridge = desktop.Bridge(engine, FakeWebview())
        assert bridge.pick_capture() is None  # no window yet
        bridge._attach(FakeWindow([["C:/captures/plant.pcapng"], None, str(tmp_path / "out.md"), None]))
        assert bridge.pick_capture() == "C:/captures/plant.pcapng"
        assert bridge.pick_capture() is None
        assert bridge.save_report(report["id"]) == str(tmp_path / "out.md")
        assert (tmp_path / "out.md").read_text(encoding="utf-8") == "# INC\n"
        assert bridge.save_report(report["id"]) is None
        assert bridge.save_report(999) is None
    finally:
        engine.close()


def test_a_peer_reset_is_not_reported_but_anything_else_is() -> None:
    reported: list[dict[str, Any]] = []

    class Loop:
        def default_exception_handler(self, context: dict[str, Any]) -> None:
            reported.append(context)

    loop: Any = Loop()
    runner.quiet_resets(loop, {"message": "connection lost", "exception": ConnectionResetError(10054, "reset")})
    assert reported == []
    other = {"message": "callback failed", "exception": ValueError("bad")}
    runner.quiet_resets(loop, other)
    runner.quiet_resets(loop, {"message": "no exception at all"})
    assert reported == [other, {"message": "no exception at all"}]


def test_the_page_reaches_two_methods_of_the_bridge_and_nothing_else(tmp_path: Path) -> None:
    # pywebview publishes every public name of js_api to the page and walks into
    # what it finds. A public window let the page reach the window's methods, and
    # the walk recursed through the native form until the real window hung.
    engine = Engine(ServerConfig(data_dir=tmp_path / "d", port=1, token="t"))
    try:
        bridge = desktop.Bridge(engine, FakeWebview())
        bridge._attach(FakeWindow([]))
        public = sorted(name for name in dir(bridge) if not name.startswith("_"))
        assert public == sorted(desktop.BRIDGE_CALLS)
        assert all(callable(getattr(bridge, name)) for name in public)
    finally:
        engine.close()


def test_without_pywebview_the_window_says_what_to_install(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "webview", None)
    with pytest.raises(desktop.DesktopError, match="pywebview"):
        desktop.load_webview()
    assert desktop.main(["--data-dir", "unused"]) == 1


def test_browser_mode_prints_the_link_and_waits(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                capsys: pytest.CaptureFixture[str]) -> None:
    opened: list[str] = []
    monkeypatch.setattr(desktop.webbrowser, "open", opened.append)
    stop = threading.Event()
    stop.set()
    assert desktop.run_desktop(tmp_path, browser=True, stop=stop) == 0
    assert opened and "/auth?token=" in opened[0]
    assert "Keep this link private" in capsys.readouterr().out


def test_a_port_in_use_is_one_sentence() -> None:
    held = runner.bind("127.0.0.1", 0)
    try:
        held.listen()
        with pytest.raises(runner.ServeError, match="Cannot listen"):
            runner.bind("127.0.0.1", held.getsockname()[1])
    finally:
        held.close()


# ---------------------------------------------------------------------------
# the CLI commands that start it
# ---------------------------------------------------------------------------
def test_pyscan_desktop_hands_over_to_the_launcher(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    def fake_run(data_dir: Path | None, *, browser: bool = False, sensors: Any = None,
                 sensor_address: str | None = None) -> int:
        seen.update(data_dir=data_dir, browser=browser, sensors=sensors, sensor_address=sensor_address)
        return 0

    monkeypatch.setattr(desktop, "run_desktop", fake_run)
    result = CliRunner().invoke(cli, ["desktop", "--browser", "--data-dir", "here"])
    assert result.exit_code == 0
    assert seen == {"data_dir": Path("here"), "browser": True, "sensors": None, "sensor_address": None}
    result = CliRunner().invoke(cli, ["desktop", "--browser", "--sensors", "8765", "--sensor-address", "lab.example"])
    assert result.exit_code == 0 and seen["sensors"] == ("127.0.0.1", 8765) and seen["sensor_address"] == "lab.example"
    CliRunner().invoke(cli, ["desktop", "--browser", "--sensors", "10.0.0.5:9000"])
    assert seen["sensors"] == ("10.0.0.5", 9000)

    def broken(data_dir: Path | None, *, browser: bool = False, **_options: Any) -> int:
        raise desktop.DesktopError("The console window needs pywebview.")

    monkeypatch.setattr(desktop, "run_desktop", broken)
    result = CliRunner().invoke(cli, ["desktop"])
    assert result.exit_code == 1 and "pywebview" in plain(result)


def test_pyscan_server_refuses_unsafe_or_incomplete_options() -> None:
    every = CliRunner().invoke(cli, ["server", "--host", "0.0.0.0"])  # noqa: S104
    assert every.exit_code == 2 and "--allow-host" in plain(every)
    half = CliRunner().invoke(cli, ["server", "--tls-cert", "cert.pem"])
    assert half.exit_code == 2 and "together" in plain(half)


def test_pyscan_server_serves_until_stopped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    served: dict[str, Any] = {}

    def fake_serve(engine: Engine, sock: Any, *, certfile: Path | None, keyfile: Path | None) -> None:
        served["port"] = sock.getsockname()[1]
        served["mode"] = engine.config.mode
        sock.close()
        raise KeyboardInterrupt

    monkeypatch.setattr(runner, "serve_forever", fake_serve)
    result = CliRunner().invoke(cli, ["server", "--port", "0", "--data-dir", str(tmp_path)])
    assert result.exit_code == 0, plain(result)
    assert served["mode"] is Mode.SERVER and served["port"] > 0
    output = plain(result)
    assert "/auth?token=" in output and "Keep that link private" in output
