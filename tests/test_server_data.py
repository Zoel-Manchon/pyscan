"""The console's data: one console per folder, backups and restores, and how long things are kept."""

from __future__ import annotations

import hashlib
import json
import re
import threading
import zipfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient  # noqa: E402
from typer.testing import CliRunner  # noqa: E402

from pyscan.cli.main import app as cli  # noqa: E402
from pyscan.domain.ot_detect import Alert, Severity  # noqa: E402
from pyscan.server import backup as backup_module  # noqa: E402
from pyscan.server import maintenance as maintenance_module  # noqa: E402
from pyscan.server.api import Console  # noqa: E402
from pyscan.server.backup import BackupError, create, restore, rotate, verify  # noqa: E402
from pyscan.server.config import Mode, ServerConfig  # noqa: E402
from pyscan.server.datalock import DataLock, held_elsewhere  # noqa: E402
from pyscan.server.engine import Engine  # noqa: E402
from pyscan.server.store import Actor, AlertState, Store  # noqa: E402

ADMIN = Actor("root", "10.0.0.1")
DAY = 86_400.0
_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def plain(result: Any) -> str:
    return " ".join(_ANSI.sub("", result.output).split())


def a_folder(tmp_path: Path, *, sensors: bool = True, captures: bool = True) -> Path:
    """A data folder as a console leaves it: a database with an account, the sensors' keys, a capture."""
    folder = tmp_path / "data"
    store = Store(folder / "pyscan.db")
    try:
        store.add_user("ana", "Ana", "admin", "local", "scrypt$x", False, "test")
    finally:
        store.close()
    if sensors:
        (folder / "sensors").mkdir(parents=True)
        for name in ("ca.pem", "ca.key", "console.pem", "console.key"):
            (folder / "sensors" / name).write_text(f"-- {name} --\n", encoding="ascii")
    if captures:
        (folder / "captures").mkdir(parents=True)
        (folder / "captures" / "live-1.pcapng").write_bytes(b"\x0a\x0d\x0d\x0a" + b"\x00" * 100)
    return folder


# -- one console per folder ------------------------------------------------------------------
def test_one_console_holds_its_folder(tmp_path: Path) -> None:
    folder = tmp_path / "data"
    assert not held_elsewhere(folder)
    with DataLock(folder) as first:
        assert first.acquire() and first.acquire()  # holding it twice is holding it
        assert held_elsewhere(folder)
        assert not DataLock(folder).acquire()
    assert not held_elsewhere(folder)
    assert DataLock(folder).acquire()


def test_pyscan_server_refuses_a_folder_another_console_holds(tmp_path: Path) -> None:
    folder = tmp_path / "data"
    with DataLock(folder) as held:
        assert held.acquire()
        result = CliRunner().invoke(cli, ["server", "--port", "0", "--data-dir", str(folder)])
    assert result.exit_code == 1 and "Another console is running on" in plain(result)


# -- making a backup ---------------------------------------------------------------------------
def test_a_backup_holds_the_database_the_keys_and_a_manifest(tmp_path: Path) -> None:
    folder = a_folder(tmp_path)
    made = create(folder, tmp_path / "out.zip")
    assert made["files"] == 5 and made["schema"] >= 6 and not made["captures"]
    with zipfile.ZipFile(made["path"]) as archive:
        names = set(archive.namelist())
        manifest = json.loads(archive.read("manifest.json"))
        assert names == {"pyscan.db", "manifest.json", "sensors/ca.pem", "sensors/ca.key", "sensors/console.pem",
                         "sensors/console.key"}
        for entry in manifest["files"]:
            assert hashlib.sha256(archive.read(entry["name"])).hexdigest() == entry["sha256"]
    assert manifest["format"] == 1 and manifest["pyscan"] and manifest["created_at"].endswith("Z")
    assert verify(Path(made["path"]))["schema"] == made["schema"]

    with_captures = create(folder, tmp_path / "all.zip", captures=True)
    assert with_captures["files"] == 6
    with pytest.raises(BackupError, match="already exists"):
        create(folder, tmp_path / "all.zip")
    with pytest.raises(BackupError, match="no console database"):
        create(tmp_path / "empty", tmp_path / "x.zip")


def test_a_backup_is_safe_while_the_console_writes(tmp_path: Path) -> None:
    folder = a_folder(tmp_path)
    live = Store(folder / "pyscan.db")  # a running console's open connection, mid-WAL
    try:
        live.add_user("ben", "Ben", "viewer", "local", "scrypt$y", False, "test")
        made = create(folder, tmp_path / "live.zip")
    finally:
        live.close()
    restored = restore(Path(made["path"]), tmp_path / "elsewhere")
    assert restored["files"] == 5
    copy = Store(tmp_path / "elsewhere" / "pyscan.db")
    try:
        assert {user["name"] for user in copy.users()} == {"ana", "ben"}
    finally:
        copy.close()


def test_dated_backups_in_a_folder_and_keeping_the_newest(tmp_path: Path) -> None:
    folder = a_folder(tmp_path)
    shelf = tmp_path / "backups"
    shelf.mkdir()
    for day in range(4):
        create(folder, shelf, now=1_800_000_000 + day * DAY)
    names = sorted(path.name for path in shelf.iterdir())
    assert len(names) == 4 and all(name.startswith("pyscan-backup-") for name in names)
    same_second = create(folder, shelf, now=1_800_000_000 + 3 * DAY)
    assert same_second["path"].endswith("-2.zip")
    Path(same_second["path"]).unlink()
    assert rotate(shelf, 2) == names[:2]
    assert sorted(path.name for path in shelf.iterdir()) == names[2:]


# -- restoring ---------------------------------------------------------------------------------------
def test_a_restore_moves_what_was_there_aside(tmp_path: Path) -> None:
    folder = a_folder(tmp_path)
    made = create(folder, tmp_path / "b.zip", captures=True)
    store = Store(folder / "pyscan.db")
    try:
        store.add_user("later", "Later", "viewer", "local", "scrypt$z", False, "test")
    finally:
        store.close()
    (folder / "sensors" / "ca.key").write_text("a new key", encoding="ascii")

    done = restore(Path(made["path"]), folder, now=1_800_000_000)
    assert done["aside"] and set(done["moved"]) >= {"pyscan.db", "sensors", "captures"}
    aside = Path(done["aside"])
    assert (aside / "sensors" / "ca.key").read_text(encoding="ascii") == "a new key"
    assert (folder / "sensors" / "ca.key").read_text(encoding="ascii") == "-- ca.key --\n"
    assert (folder / "captures" / "live-1.pcapng").is_file()
    store = Store(folder / "pyscan.db")
    try:
        assert [user["name"] for user in store.users()] == ["ana"]
    finally:
        store.close()
    keeper = Store(aside / "pyscan.db")
    try:
        assert {user["name"] for user in keeper.users()} == {"ana", "later"}
    finally:
        keeper.close()
    assert not any(path.name.startswith(".restoring-") for path in folder.iterdir())


def test_a_restore_waits_for_the_console_to_stop(tmp_path: Path) -> None:
    folder = a_folder(tmp_path)
    made = create(folder, tmp_path / "b.zip")
    with DataLock(folder) as held:
        assert held.acquire()
        with pytest.raises(BackupError, match="stop it before restoring"):
            restore(Path(made["path"]), folder)


def rewrite(source: Path, target: Path, change: Any) -> Path:
    """A copy of a backup with its members and manifest changed by `change(members, manifest)`."""
    with zipfile.ZipFile(source) as archive:
        members = {name: archive.read(name) for name in archive.namelist() if name != "manifest.json"}
        manifest = json.loads(archive.read("manifest.json"))
    change(members, manifest)
    with zipfile.ZipFile(target, "w") as archive:
        for name, data in members.items():
            archive.writestr(name, data)
        archive.writestr("manifest.json", json.dumps(manifest))
    return target


def _entry(manifest: dict[str, Any], name: str) -> dict[str, Any]:
    return next(entry for entry in manifest["files"] if entry["name"] == name)


def _escape(members: dict[str, bytes], manifest: dict[str, Any]) -> None:
    members["../evil.txt"] = b"x"
    manifest["files"].append({"name": "../evil.txt", "size": 1, "sha256": hashlib.sha256(b"x").hexdigest()})


def _damaged(members: dict[str, bytes], _manifest: dict[str, Any]) -> None:
    members["sensors/ca.key"] = b"tampered"


def _grown(members: dict[str, bytes], manifest: dict[str, Any]) -> None:
    members["sensors/ca.pem"] = b"x" * 10_000
    _entry(manifest, "sensors/ca.pem")["sha256"] = hashlib.sha256(b"x" * 10_000).hexdigest()


def _unlisted(members: dict[str, bytes], _manifest: dict[str, Any]) -> None:
    members["sensors/console.pem.extra"] = b"x"


def _newer(_members: dict[str, bytes], manifest: dict[str, Any]) -> None:
    manifest["schema"] = 999


def _not_a_database(members: dict[str, bytes], manifest: dict[str, Any]) -> None:
    members["pyscan.db"] = b"not sqlite at all" * 10
    entry = _entry(manifest, "pyscan.db")
    entry["size"], entry["sha256"] = len(members["pyscan.db"]), hashlib.sha256(members["pyscan.db"]).hexdigest()


def _no_database(members: dict[str, bytes], manifest: dict[str, Any]) -> None:
    del members["pyscan.db"]
    manifest["files"] = [entry for entry in manifest["files"] if entry["name"] != "pyscan.db"]


def _twice(_members: dict[str, bytes], manifest: dict[str, Any]) -> None:
    manifest["files"].append(dict(_entry(manifest, "sensors/ca.pem")))


def _format(_members: dict[str, bytes], manifest: dict[str, Any]) -> None:
    manifest["format"] = 2


@pytest.mark.parametrize(("change", "words"), [
    (_escape, "does not restore"),
    (_damaged, "does not match its manifest"),
    (_grown, "larger than its manifest says"),
    (_unlisted, "does not list"),
    (_newer, "newer pyscan"),
    (_not_a_database, "cannot be opened|integrity"),
    (_no_database, "holds no database"),
    (_twice, "twice"),
    (_format, "not in a format"),
])
def test_a_crafted_or_damaged_backup_changes_nothing(tmp_path: Path, change: Any, words: str) -> None:
    folder = a_folder(tmp_path)
    made = create(folder, tmp_path / "good.zip")
    bad = rewrite(Path(made["path"]), tmp_path / "bad.zip", change)
    before = sorted(path.name for path in folder.rglob("*"))
    with pytest.raises(BackupError, match=words):
        restore(bad, folder)
    assert sorted(path.name for path in folder.rglob("*")) == before
    assert not (tmp_path / "evil.txt").exists()


def test_what_is_not_a_backup_is_refused_in_words(tmp_path: Path) -> None:
    junk = tmp_path / "junk.zip"
    junk.write_bytes(b"PK not really")
    with pytest.raises(BackupError, match="not a readable backup"):
        verify(junk)
    with pytest.raises(BackupError, match="no file"):
        verify(tmp_path / "missing.zip")
    plain_zip = tmp_path / "plain.zip"
    with zipfile.ZipFile(plain_zip, "w") as archive:
        archive.writestr("pyscan.db", b"x")
    with pytest.raises(BackupError, match="no manifest"):
        verify(plain_zip)
    for manifest in (b"{not json", json.dumps({"format": 1, "files": [], "schema": "six"}).encode()):
        with zipfile.ZipFile(plain_zip, "w") as archive:
            archive.writestr("manifest.json", manifest)
        with pytest.raises(BackupError, match="manifest"):
            verify(plain_zip)
    monkey_big = tmp_path / "big.zip"
    with zipfile.ZipFile(monkey_big, "w") as archive:
        archive.writestr("manifest.json", b" " * (backup_module.MAX_MANIFEST + 1))
    with pytest.raises(BackupError, match="too large"):
        verify(monkey_big)


# -- the command line --------------------------------------------------------------------------------
def test_backup_verify_and_restore_from_the_command_line(tmp_path: Path) -> None:
    folder = a_folder(tmp_path)
    shelf = tmp_path / "shelf"
    shelf.mkdir()
    runner = CliRunner()
    for _ in range(2):
        made = runner.invoke(cli, ["data", "backup", "--to", str(shelf), "--keep", "1", "--data-dir", str(folder)],
                             env={"COLUMNS": "300"})
        assert made.exit_code == 0, plain(made)
        assert "Backed up to" in plain(made) and "keep it like a key" in plain(made)
    assert "Removed 1 older backup" in plain(made)
    (only,) = shelf.iterdir()
    assert "is sound" in plain(runner.invoke(cli, ["data", "verify", str(only)]))
    refused = runner.invoke(cli, ["data", "restore", str(only), "--data-dir", str(folder)], input="n\n")
    assert refused.exit_code == 1 and "Nothing was changed" in plain(refused)
    done = runner.invoke(cli, ["data", "restore", str(only), "--yes", "--data-dir", str(folder)],
                         env={"COLUMNS": "300"})
    assert done.exit_code == 0, plain(done)
    assert "Restored 5 files" in plain(done) and "before-restore-" in plain(done)
    store = Store(folder / "pyscan.db")
    try:
        actions = [entry["action"] for entry in store.audit_log()]
    finally:
        store.close()
    assert actions[0] == "backup.restore"  # written into the restored database
    broken = runner.invoke(cli, ["data", "verify", str(tmp_path / "nope.zip")])
    assert broken.exit_code == 1 and "no file" in plain(broken)


# -- how long things are kept ----------------------------------------------------------------------
@pytest.fixture
def engine(tmp_path: Path) -> Iterator[Engine]:
    engine = Engine(ServerConfig(data_dir=tmp_path / "data", port=8752, token="launch-t0ken", mode=Mode.SERVER))
    try:
        yield engine
    finally:
        engine.close()


def an_alert(summary: str) -> Alert:
    return Alert(ts=1.0, severity=Severity.HIGH, src="10.0.0.9", dst="10.0.0.1", protocol="Modbus",
                 summary=summary, technique="T0855", action="Check it")


def test_nothing_is_purged_until_a_policy_says_so(engine: Engine) -> None:
    store = engine.store
    (alert,) = store.add_alerts(None, [an_alert("old")])
    store.set_alert_state([alert["id"]], AlertState.CLOSED, ADMIN)
    assert engine.maintenance.purge(now=10_000 * DAY)["removed"] == 0
    assert len(store.alerts()) == 1


def test_the_purge_keeps_what_is_still_being_worked(engine: Engine, monkeypatch: pytest.MonkeyPatch) -> None:
    store, maintenance = engine.store, engine.maintenance
    store.audit(ADMIN, "test.mark")
    old, closed_now, still_open = store.add_alerts(None, [an_alert("old"), an_alert("recent"), an_alert("open")])
    store.set_alert_state([old["id"], closed_now["id"]], AlertState.CLOSED, ADMIN)
    store.add_alert_note(old["id"], ADMIN, "looked at it")
    with store._tx() as db:  # closed 100 days ago, as far as the database knows
        db.execute("UPDATE alerts SET state_at = state_at - ? WHERE id = ?", (100 * DAY, old["id"]))
        db.execute("UPDATE alerts SET received_at = received_at - ? WHERE id = ?", (100 * DAY, still_open["id"]))
        db.execute("UPDATE audit SET at = at - ?", (400 * DAY,))
    status = maintenance.set_policy({"work_days": 90, "audit_days": 365}, ADMIN)
    assert status["policy"] == {"work_days": 90, "audit_days": 365, "capture_days": None}
    done = maintenance.purge(ADMIN)
    assert done["alerts"] == 1 and done["notes"] == 1 and done["audit"] >= 1
    assert {alert["summary"] for alert in store.alerts()} == {"recent", "open"}  # open alarms are never purged
    actions = [entry["action"] for entry in store.audit_log()]
    assert actions[0] == "retention.purge" and "retention.set" in actions  # the purge's own entry survives it
    last = maintenance.status()["last_purge"]
    assert last["alerts"] == 1 and last["by"] == "root"


def test_old_captures_the_console_made_are_deleted_but_never_a_file_opened_from_disk(
        engine: Engine, tmp_path: Path) -> None:
    made = engine.config.captures_dir / "upload-1-old.pcap"
    made.parent.mkdir(parents=True, exist_ok=True)
    made.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
    opened = tmp_path / "evidence.pcap"
    opened.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
    engine.captures.register(made, "old.pcap", "upload", ADMIN)
    engine.captures.register(opened, "evidence.pcap", "file", ADMIN)
    with engine.store._tx() as db:
        db.execute("UPDATE captures SET created_at = created_at - ?", (40 * DAY,))
    engine.maintenance.set_policy({"capture_days": 30}, ADMIN)
    assert engine.maintenance.purge(ADMIN)["captures"] == 1
    assert not made.exists() and opened.exists()
    assert [row["name"] for row in engine.store.captures()] == ["evidence.pcap"]


def test_a_policy_is_checked_and_changed_one_setting_at_a_time(engine: Engine) -> None:
    maintenance = engine.maintenance
    maintenance.set_policy({"work_days": 30}, ADMIN)
    maintenance.set_policy({"audit_days": 400}, ADMIN)
    assert maintenance.policy() == {"work_days": 30, "audit_days": 400, "capture_days": None}
    maintenance.set_policy({"work_days": None}, ADMIN)
    assert maintenance.policy()["work_days"] is None
    for change in ({"work_days": 3}, {"audit_days": 7}, {"capture_days": 9999}, {"work_days": True},
                   {"other": 5}):
        with pytest.raises(Exception, match="days|no retention setting"):
            maintenance.set_policy(change, ADMIN)


def test_the_purge_runs_on_a_timer(engine: Engine, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(maintenance_module, "FIRST_PURGE_SECONDS", 0.01)
    ran = threading.Event()
    fresh = maintenance_module.Maintenance(engine.store, engine.captures)
    monkeypatch.setattr(fresh, "purge", lambda *_args, **_kwargs: ran.set())
    fresh.start()
    fresh.start()  # once is enough
    try:
        assert ran.wait(5)
    finally:
        fresh.close()


def test_retention_over_the_api_is_for_administrators(engine: Engine) -> None:
    with TestClient(Console(engine), base_url="http://127.0.0.1:8752") as client:
        client.headers["Authorization"] = f"Bearer {engine.config.token}"
        status = client.get("/api/v1/maintenance").json()
        assert status["policy"]["work_days"] is None and status["database"]["size"] > 0
        assert status["captures"] == {"count": 0, "size": 0} and status["limits"]["audit_days"] == [30, 3650]
        assert status["folder"] is None  # a served console names no path on the server
        changed = client.put("/api/v1/retention", json={"work_days": 180})
        assert changed.status_code == 200 and changed.json()["policy"]["work_days"] == 180
        assert client.put("/api/v1/retention", json={"audit_days": 3}).status_code == 400
        assert client.put("/api/v1/retention", json={"audit_days": 99999}).status_code == 422
        assert client.post("/api/v1/retention/purge").json()["removed"] == 0
        assert client.get("/api/v1/maintenance").json()["last_purge"]["by"] == "launch link"


def test_the_desktop_window_shows_its_data_folder(tmp_path: Path) -> None:
    desktop = Engine(ServerConfig(data_dir=tmp_path / "data", port=8753, token="launch-t0ken", mode=Mode.DESKTOP))
    try:
        assert desktop.maintenance.status()["folder"] == str(tmp_path / "data")
    finally:
        desktop.close()
