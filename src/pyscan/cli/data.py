"""`pyscan data`: back up a console's data folder, check a backup, restore one, check the audit chain.

`pyscan data backup` is safe while the console runs (SQLite's online backup
copies a consistent database), so it can be scheduled: cron, a systemd timer,
or Windows Task Scheduler, with `--keep` to hold the last few. Restoring needs
the console stopped, and moves what it replaces aside rather than deleting it.
"""

from __future__ import annotations

import getpass
from pathlib import Path
from typing import Any

import typer
from rich.console import Console
from rich.text import Text

from pyscan.adapters.output import theme

_out = Console()
_err = Console(stderr=True)
_HINT = "Backups need the console's extra: pip install 'pyscan[server]'."

data_app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Back up the console's data folder, check a backup, or restore one.",
)


def _fail(message: str) -> None:
    line = Text("Error: ", style=f"bold {theme.CRITICAL}")
    line.append(message)
    _err.print(line)
    raise typer.Exit(code=1)


def _data_option() -> Any:
    return typer.Option(None, "--data-dir", help="The console's data folder (default: your user data folder).")


def _folder(data_dir: Path | None) -> Path:
    try:
        from pyscan.server.config import default_data_dir
    except ImportError:
        _fail(_HINT)
        raise  # unreachable: _fail exits
    return data_dir or default_data_dir()


def _actor() -> Any:
    from pyscan.server.store import Actor

    try:
        who = getpass.getuser()
    except Exception:  # no login name on this platform or service account
        who = "someone"
    return Actor(f"{who} (command line)", "local")


def _audit(folder: Path, action: str, target: str, **detail: Any) -> None:
    from pyscan.server.store import Store, StoreError

    try:
        store = Store(folder / "pyscan.db")
    except StoreError:  # pragma: no cover - the database was just read or written
        return
    try:
        store.audit(_actor(), action, target, **detail)
    finally:
        store.close()


def _files(count: int) -> str:
    return f"{count} file{'' if count == 1 else 's'}"


def _size(size: int) -> str:
    if size < 1024:
        return f"{size} bytes"
    scaled = size / 1024
    for unit in ("KiB", "MiB"):
        if scaled < 1024:
            return f"{scaled:.1f} {unit}"
        scaled /= 1024
    return f"{scaled:.1f} GiB"


@data_app.command("backup")
def backup(
    to: Path = typer.Option(Path("."), "--to", help="A file to write, or a folder to put a dated backup in."),
    keep: int | None = typer.Option(None, "--keep", min=1, help="In a folder, keep only the newest N backups."),
    with_captures: bool = typer.Option(False, "--with-captures", help="Include the captures (they can be large)."),
    data_dir: Path | None = _data_option(),
) -> None:
    """Write a backup of the console's data; safe while it runs."""
    from pyscan.server.backup import BackupError, create, rotate

    folder = _folder(data_dir)
    try:
        made = create(folder, to, captures=with_captures)
    except BackupError as exc:
        _fail(str(exc))
        return
    _audit(folder, "backup.create", Path(made["path"]).name, files=made["files"], captures=with_captures)
    _out.print(Text(f"Backed up to {made['path']} ({_size(made['size'])}, {_files(made['files'])}, schema "
                    f"{made['schema']})."))
    _out.print(Text("It holds password hashes and the sensors' CA key: keep it like a key.", style=theme.MUTED))
    if keep is not None and to.is_dir():
        removed = rotate(to, keep)
        if removed:
            _out.print(Text(f"Removed {len(removed)} older backup{'' if len(removed) == 1 else 's'}: "
                            f"{', '.join(removed)}.", style=theme.MUTED))


@data_app.command("verify")
def verify_backup(file: Path = typer.Argument(..., help="The backup to check.")) -> None:
    """Check a backup without restoring it: every file's size and hash."""
    from pyscan.server.backup import BackupError, verify

    try:
        manifest = verify(file)
    except BackupError as exc:
        _fail(str(exc))
        return
    _out.print(Text(f"{file.name} is sound: {_files(len(manifest['files']))}, schema {manifest['schema']}, made "
                    f"{manifest.get('created_at', '?')} by pyscan {manifest.get('pyscan', '?')}."))


@data_app.command("verify-audit")
def verify_audit(data_dir: Path | None = _data_option()) -> None:
    """Walk the audit log's hash chain and name the first row that breaks it. Changes nothing."""
    try:
        from pyscan.server import auditchain
        from pyscan.server.store import Store, StoreError
    except ImportError:
        _fail(_HINT)
        return
    path = _folder(data_dir) / "pyscan.db"
    if not path.is_file():
        _fail(f"There is no console database at {path}.")
    try:
        store = Store(path)
    except StoreError as exc:
        _fail(str(exc))
        return
    try:
        anchor = store.audit_anchor()
        result = auditchain.verify(store.audit_chain(), anchor)
    finally:
        store.close()
    if not result["ok"]:
        _fail(f"The audit chain breaks at row {result['broken_at']}: {result['reason']}. "
              f"{result['checked']} rows before it hold.")
    since = f", chained from the anchor of the purge through row {anchor['id']}" if anchor else ""
    _out.print(Text(f"The audit chain holds: {result['checked']} rows{since}."))
    _out.print(Text(f"Head: row {result['head_id']}, sha256 {result['head']}", style=theme.MUTED))


@data_app.command("restore")
def restore_backup(
    file: Path = typer.Argument(..., help="The backup to restore."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Do not ask first."),
    data_dir: Path | None = _data_option(),
) -> None:
    """Restore a backup into the data folder; the console must be stopped. What it replaces is moved aside."""
    from pyscan.server.backup import BackupError, restore, verify

    folder = _folder(data_dir)
    try:
        manifest = verify(file)
    except BackupError as exc:
        _fail(str(exc))
        return
    if not yes and not typer.confirm(
        f"Replace the console's data in {folder} with the backup made {manifest.get('created_at', '?')}? "
        "What is there now is moved aside, not deleted.",
        default=False,
    ):
        _out.print(Text("Nothing was changed.", style=theme.MUTED))
        raise typer.Exit(code=1)
    try:
        done = restore(file, folder)
    except BackupError as exc:
        _fail(str(exc))
        return
    _audit(folder, "backup.restore", file.name, made=done["made"], pyscan=done["pyscan"], aside=done["aside"])
    _out.print(Text(f"Restored {_files(done['files'])} from the backup made {done['made']}."))
    if done["aside"]:
        _out.print(Text(f"What was there before is in {done['aside']}.", style=theme.MUTED))
    _out.print(Text("Start the console again; sessions from before the backup are signed in as they were then.",
                    style=theme.MUTED))
