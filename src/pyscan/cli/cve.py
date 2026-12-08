"""`pyscan cve`: import published advisories and see which devices they name.

pyscan fetches nothing. On a machine with internet access, download the NVD's
CVE JSON 2.0 feeds (one file a year, gzipped) and CISA's Known Exploited
Vulnerabilities catalog, carry them in, and import them here. A console
running on the same data folder shows the matches on its Vulnerabilities
display at once.
"""

from __future__ import annotations

import getpass
import time
from pathlib import Path
from typing import Any

import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

from pyscan.adapters.output import theme
from pyscan.adapters.output.sanitize import safe_cell

_out = Console()
_err = Console(stderr=True)
_HINT = "Advisories need the console's extra: pip install 'pyscan[server]'."
_SEVERITY_STYLE = {"CRITICAL": theme.CRITICAL, "HIGH": theme.HIGH, "MEDIUM": theme.MEDIUM}

cve_app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Import published advisories (NVD, CISA KEV) and see which devices of the inventory they name.",
)


def _count(number: int, one: str, many: str) -> str:
    return f"{number} {one if number == 1 else many}"


def _fail(message: str) -> None:
    line = Text("Error: ", style=f"bold {theme.CRITICAL}")
    line.append(message)
    _err.print(line)
    raise typer.Exit(code=1)


def _data_option() -> Any:
    return typer.Option(None, "--data-dir", help="The console's data folder (default: your user data folder).")


def _open(data_dir: Path | None) -> tuple[Any, Any, Any]:
    """The store, the advisory book over it, and the actor the audit log records for this command line."""
    try:
        from pyscan.server.advisories import AdvisoryBook
        from pyscan.server.config import default_data_dir
        from pyscan.server.store import Actor, Store, StoreError
    except ImportError:
        _fail(_HINT)
        raise  # unreachable: _fail exits
    try:
        store = Store((data_dir or default_data_dir()) / "pyscan.db")
    except StoreError as exc:
        _fail(str(exc))
        raise
    try:
        who = getpass.getuser()
    except Exception:  # no login name on this platform or service account
        who = "someone"
    return store, AdvisoryBook(store), Actor(f"{who} (command line)", "local")


def _run(data_dir: Path | None, action: Any) -> Any:
    from pyscan.server.errors import ConsoleError

    store, book, actor = _open(data_dir)
    try:
        return action(store, book, actor)
    except ConsoleError as exc:
        _fail(str(exc))
    finally:
        store.close()


@cve_app.command("import")
def import_feeds(
    files: list[Path] = typer.Argument(..., help="NVD CVE JSON 2.0 files (.json or .json.gz) or the KEV catalog."),
    data_dir: Path | None = _data_option(),
) -> None:
    """Import advisory files: each is recognised by what it holds, and a newer revision of a CVE wins."""

    def action(_store: Any, book: Any, actor: Any) -> None:
        for path in files:
            try:
                raw = path.read_bytes()
            except OSError as exc:
                _fail(f"Cannot read {path}: {exc.strerror}.")
            done = book.import_bytes(raw, path.name, actor)
            if done["kind"] == "kev":
                entries = _count(done["items"], "entry", "entries")
                _out.print(Text(f"{path.name}: the known-exploited catalog, {entries} "
                                f"({done['added']} new, {done['updated']} updated)."))
            else:
                withdrawn = f", {done['withdrawn']} withdrawn" if done["withdrawn"] else ""
                advisories = _count(done["items"], "advisory", "advisories")
                _out.print(Text(f"{path.name}: {advisories} ({done['added']} new, {done['updated']} "
                                f"updated, {done['unchanged']} already newer here{withdrawn})."))
            if done["skipped"]:
                _out.print(Text(f"  {_count(done['skipped'], 'item', 'items')} could not be read and "
                                f"{'was' if done['skipped'] == 1 else 'were'} skipped.", style=theme.MUTED))

    _run(data_dir, action)


@cve_app.command("status")
def status(data_dir: Path | None = _data_option()) -> None:
    """What is on file: how many advisories, the known-exploited catalog, and the latest imports."""

    def action(_store: Any, book: Any, _actor: Any) -> None:
        held = book.status()
        on_file = _count(held["advisories"], "advisory", "advisories")
        _out.print(Text(f"{on_file} on file; {held['known_exploited']} known to be exploited "
                        f"({held['catalog']} from CISA's catalog)."))
        if not held["feeds"]:
            _out.print(Text("Nothing imported yet: pyscan cve import nvdcve-2.0-2025.json.gz "
                            "known_exploited_vulnerabilities.json", style=theme.MUTED))
            return
        table = Table(box=None, header_style=theme.MUTED, pad_edge=False)
        for column in ("Imported", "File", "Kind", "Items", "Newest change", "By"):
            table.add_column(column)
        for feed in held["feeds"]:
            table.add_row(time.strftime("%Y-%m-%d %H:%M", time.localtime(feed["imported_at"])), safe_cell(feed["name"]),
                          "KEV catalog" if feed["kind"] == "kev" else "NVD", str(feed["items"]),
                          safe_cell(feed["newest"][:10]), safe_cell(feed["imported_by"]))
        _out.print(table)

    _run(data_dir, action)


@cve_app.command("list")
def list_matches(
    site: str | None = typer.Option(None, "--site", help="A site's name; this console's own when left out."),
    exploited: bool = typer.Option(False, "--exploited", help="Only advisories known to be exploited."),
    data_dir: Path | None = _data_option(),
) -> None:
    """The advisories that name a device of the inventory, the most urgent first."""

    def action(store: Any, book: Any, _actor: Any) -> None:
        found = book.matches(store.for_site(site) if site else store)
        rows = [row for row in found["matches"] if row["exploited"] or not exploited]
        if not found["advisories"]:
            _out.print(Text("No advisories on file yet: import some with pyscan cve import.", style=theme.MUTED))
            return
        if not rows:
            named = len(found["devices"])
            if not named:
                _out.print(Text("No device here has said what it is yet.", style=theme.MUTED))
            else:
                which = "the one identified device" if named == 1 else f"any of the {named} identified devices"
                _out.print(Text(f"No advisory names {which}{' as exploited' if exploited else ''}.",
                                style=theme.MUTED))
        else:
            table = Table(box=None, header_style=theme.MUTED, pad_edge=False)
            for column in ("Device", "Address", "Firmware", "CVE", "Score", "Exploited", "Why"):
                table.add_column(column, overflow="fold")
            for row in rows:
                score = Text(f"{row['score']:.1f}" if row["score"] is not None else "-",
                             style=_SEVERITY_STYLE.get(row["severity"] or "", ""))
                table.add_row(safe_cell(row["device"]), safe_cell(row["address"]), safe_cell(row["firmware"] or "-"),
                              safe_cell(row["cve"]), score,
                              Text("yes", style=f"bold {theme.CRITICAL}") if row["exploited"] else Text("-"),
                              safe_cell(row["why"]))
            _out.print(table)
        if found["unidentified"]:
            one = found["unidentified"] == 1
            _out.print(Text(f"{_count(found['unidentified'], 'device has', 'devices have')} not said what "
                            f"{'it is' if one else 'they are'}, so no advisory can be matched to "
                            f"{'it' if one else 'them'}.", style=theme.MUTED))

    _run(data_dir, action)
