"""Back up a console's data folder, and restore it.

A backup is one zip file:

- `pyscan.db`, a consistent copy made with SQLite's online backup, so it is
  safe to take while the console runs;
- `sensors/`, the console's certificate authority and its own certificate, so
  enrolled sensors still trust a restored console;
- `captures/`, only when asked: they can be large, and are evidence rather
  than state;
- `manifest.json`: the pyscan version, the schema, and each file's size and
  SHA-256.

A backup holds the password hashes, the session secret and the private key of
the sensors' certificate authority, so it is written readable by its owner
only, and should be kept like a key.

Restoring checks everything before it touches anything: the manifest, each
file's hash and size (a member that grows past its stated size is refused, so
a crafted archive cannot fill the disk), every name (no path leaves the data
folder), the schema (a backup from a newer pyscan is refused) and the
database's own integrity check. Only then is the current data moved aside, to
`before-restore-<time>/` in the data folder, never deleted. A restore refuses
to run while a console has the folder open.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shutil
import sqlite3
import tempfile
import time
import zipfile
from collections.abc import Iterator
from pathlib import Path
from typing import IO, Any

from pyscan import __version__
from pyscan.server.datalock import held_elsewhere
from pyscan.server.store import SCHEMA_VERSION

FORMAT = 1
MANIFEST = "manifest.json"
DATABASE = "pyscan.db"
SENSOR_FILES = ("ca.pem", "ca.key", "console.pem", "console.key")
PREFIX = "pyscan-backup-"
MAX_MANIFEST = 1024**2
CHUNK = 1024**2
_CAPTURE_NAME = re.compile(r"captures/[A-Za-z0-9][A-Za-z0-9._ ()+-]{0,200}")
Row = dict[str, Any]


class BackupError(Exception):
    """A backup could not be made or restored, said in one sentence."""


# -- making one -----------------------------------------------------------------------
def snapshot(database: Path, target: Path) -> int:
    """A consistent copy of a database another process may be writing; returns its schema version."""
    source = sqlite3.connect(str(database))
    try:
        copy = sqlite3.connect(str(target))
        try:
            source.backup(copy)
            row = copy.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()
        finally:
            copy.close()
    except sqlite3.Error as exc:
        raise BackupError(f"Cannot copy the database {database}: {exc}.") from exc
    finally:
        source.close()
    if row is None:
        raise BackupError(f"{database} is not a pyscan console database.")
    return int(row[0])


def _members(data_dir: Path, copy: Path, captures: bool) -> list[tuple[str, Path]]:
    members = [(DATABASE, copy)]
    sensors = data_dir / "sensors"
    members += [(f"sensors/{name}", sensors / name) for name in SENSOR_FILES if (sensors / name).is_file()]
    if captures and (data_dir / "captures").is_dir():
        for path in sorted((data_dir / "captures").iterdir()):
            name = f"captures/{path.name}"
            if path.is_file() and not path.is_symlink() and _CAPTURE_NAME.fullmatch(name):
                members.append((name, path))
    return members


def _private(path: Path) -> IO[bytes]:
    """A new file readable by its owner only."""
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    return os.fdopen(descriptor, "wb")


def create(data_dir: Path, destination: Path, *, captures: bool = False, now: float | None = None) -> Row:
    """Write a backup of the data folder; `destination` is a file, or a folder to put a dated one in."""
    database = data_dir / DATABASE
    if not database.is_file():
        raise BackupError(f"There is no console database in {data_dir}.")
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(now))
    if destination.is_dir():
        target = destination / f"{PREFIX}{stamp}.zip"
        serial = 1
        while target.exists():  # two in the same second: the later one gets a number
            serial += 1
            target = destination / f"{PREFIX}{stamp}-{serial}.zip"
    else:
        target = destination
    if target.exists():
        raise BackupError(f"{target} already exists: choose another name.")
    target.parent.mkdir(parents=True, exist_ok=True)
    files: list[Row] = []
    with tempfile.TemporaryDirectory(prefix="pyscan-backup-") as work:
        copy = Path(work) / DATABASE
        schema = snapshot(database, copy)
        partial = target.with_name(target.name + ".partial")
        partial.unlink(missing_ok=True)
        try:
            with _private(partial) as handle, zipfile.ZipFile(handle, "w", zipfile.ZIP_DEFLATED) as archive:
                for name, path in _members(data_dir, copy, captures):
                    digest = hashlib.sha256()
                    size = 0
                    with path.open("rb") as source, archive.open(name, "w", force_zip64=True) as sink:
                        while chunk := source.read(CHUNK):
                            digest.update(chunk)
                            size += len(chunk)
                            sink.write(chunk)
                    files.append({"name": name, "size": size, "sha256": digest.hexdigest()})
                manifest = {"format": FORMAT, "pyscan": __version__, "schema": schema,
                            "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
                            "captures": captures, "files": files}
                archive.writestr(MANIFEST, json.dumps(manifest, indent=2))
            os.replace(partial, target)
        except OSError as exc:
            partial.unlink(missing_ok=True)
            raise BackupError(f"Cannot write {target}: {exc.strerror or exc}.") from exc
    return {"path": str(target), "size": target.stat().st_size, "schema": schema, "files": len(files),
            "captures": captures}


def rotate(folder: Path, keep: int) -> list[str]:
    """Remove the oldest dated backups in a folder past the newest `keep`; returns what was removed."""
    dated = sorted(path for path in folder.glob(f"{PREFIX}*.zip") if path.is_file())
    removed = dated[: max(0, len(dated) - keep)]
    for path in removed:
        path.unlink(missing_ok=True)
    return [path.name for path in removed]


# -- checking and restoring one ---------------------------------------------------------------
def _allowed(name: str) -> bool:
    if name == DATABASE or name in {f"sensors/{file}" for file in SENSOR_FILES}:
        return True
    return bool(_CAPTURE_NAME.fullmatch(name)) and ".." not in name


def _manifest(archive: zipfile.ZipFile) -> Row:
    try:
        info = archive.getinfo(MANIFEST)
    except KeyError as exc:
        raise BackupError("This is not a pyscan backup: it has no manifest.") from exc
    if info.file_size > MAX_MANIFEST:
        raise BackupError("The backup's manifest is too large to be one pyscan wrote.")
    try:
        manifest = json.loads(archive.read(MANIFEST))
    except (ValueError, zipfile.BadZipFile) as exc:
        raise BackupError("The backup's manifest cannot be read.") from exc
    if (not isinstance(manifest, dict) or manifest.get("format") != FORMAT
            or not isinstance(manifest.get("files"), list)):
        raise BackupError("The backup's manifest is not in a format this pyscan reads.")
    schema = manifest.get("schema")
    if not isinstance(schema, int) or schema < 1:
        raise BackupError("The backup's manifest does not say which schema its database has.")
    if schema > SCHEMA_VERSION:
        raise BackupError(f"The backup was made by a newer pyscan (schema {schema}, this one reads up to "
                          f"{SCHEMA_VERSION}): update pyscan first.")
    names: set[str] = set()
    for entry in manifest["files"]:
        if (not isinstance(entry, dict) or not isinstance(entry.get("name"), str) or not _allowed(entry["name"])
                or not isinstance(entry.get("size"), int) or entry["size"] < 0
                or not isinstance(entry.get("sha256"), str) or not re.fullmatch(r"[0-9a-f]{64}", entry["sha256"])):
            raise BackupError("The backup's manifest lists a file pyscan does not restore.")
        if entry["name"] in names:
            raise BackupError(f"The backup's manifest lists {entry['name']} twice.")
        names.add(entry["name"])
    if DATABASE not in names:
        raise BackupError("The backup holds no database.")
    held = {name for name in archive.namelist() if name != MANIFEST}
    if held != names:
        raise BackupError("The backup holds files its manifest does not list, or lacks some it does.")
    return manifest


def _copy_checked(archive: zipfile.ZipFile, entry: Row, sink: IO[bytes] | None) -> None:
    """Read one member, never past its stated size, and check its hash."""
    digest = hashlib.sha256()
    size = 0
    with archive.open(entry["name"]) as source:
        while chunk := source.read(CHUNK):
            size += len(chunk)
            if size > entry["size"]:
                raise BackupError(f"{entry['name']} in the backup is larger than its manifest says.")
            digest.update(chunk)
            if sink is not None:
                sink.write(chunk)
    if size != entry["size"] or digest.hexdigest() != entry["sha256"]:
        raise BackupError(f"{entry['name']} in the backup does not match its manifest: the file is damaged.")


@contextlib.contextmanager
def _open(path: Path) -> Iterator[zipfile.ZipFile]:
    try:
        with zipfile.ZipFile(path) as archive:
            yield archive
    except FileNotFoundError as exc:
        raise BackupError(f"There is no file {path}.") from exc
    except (zipfile.BadZipFile, OSError) as exc:
        raise BackupError(f"{path} is not a readable backup: {exc}.") from exc


def verify(path: Path) -> Row:
    """Check a backup without restoring it: its manifest, and every file's size and hash."""
    with _open(path) as archive:
        manifest = _manifest(archive)
        for entry in manifest["files"]:
            _copy_checked(archive, entry, None)
    return manifest


def _integrity(database: Path) -> None:
    try:
        db = sqlite3.connect(str(database))
        try:
            verdict = db.execute("PRAGMA integrity_check").fetchone()
        finally:
            db.close()
    except sqlite3.Error as exc:
        raise BackupError(f"The backup's database cannot be opened: {exc}.") from exc
    if verdict is None or verdict[0] != "ok":
        raise BackupError("The backup's database fails SQLite's integrity check.")


def restore(path: Path, data_dir: Path, *, now: float | None = None) -> Row:
    """Replace the data folder's contents with a backup's, keeping what was there in `before-restore-<time>/`."""
    if held_elsewhere(data_dir):
        raise BackupError(f"A console is running on {data_dir}: stop it before restoring.")
    data_dir.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(now))
    staging = data_dir / f".restoring-{stamp}"
    aside = data_dir / f"before-restore-{stamp}"
    if staging.exists() or aside.exists():
        raise BackupError("A restore was started here less than a second ago: try again.")
    with _open(path) as archive:
        manifest = _manifest(archive)
        staging.mkdir()
        try:
            for entry in manifest["files"]:
                target = staging / entry["name"]
                target.parent.mkdir(parents=True, exist_ok=True)
                with _private(target) as sink:
                    _copy_checked(archive, entry, sink)
            _integrity(staging / DATABASE)
        except BaseException:
            shutil.rmtree(staging, ignore_errors=True)
            raise
    names = {entry["name"] for entry in manifest["files"]}
    moved: list[str] = []
    aside.mkdir()
    # What the backup replaces moves aside, whole: the database with its log, the sensors' keys if it has them,
    # and the captures folder if it has captures.
    replaced = [DATABASE, f"{DATABASE}-wal", f"{DATABASE}-shm"]
    if any(name.startswith("sensors/") for name in names):
        replaced.append("sensors")
    if any(name.startswith("captures/") for name in names):
        replaced.append("captures")
    for name in replaced:
        if (data_dir / name).exists():
            os.replace(data_dir / name, aside / name)
            moved.append(name)
    for child in staging.iterdir():
        os.replace(child, data_dir / child.name)
    staging.rmdir()
    if not moved:
        aside.rmdir()
    return {"files": len(names), "schema": manifest["schema"], "made": manifest.get("created_at"),
            "pyscan": manifest.get("pyscan"), "aside": str(aside) if moved else None, "moved": moved}
