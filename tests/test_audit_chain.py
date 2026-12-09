"""The audit log as a hash chain: tampering shows, purges keep it whole, and the head can leave the computer."""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from pyscan.cli.main import app as cli
from pyscan.domain.ot_detect import Alert
from pyscan.server import auditchain
from pyscan.server.store import Actor, Store

ANA = Actor("ana", "10.0.0.5")


def filled(path: Path, rows: int = 5) -> Store:
    store = Store(path)
    for n in range(rows):
        store.audit(ANA, "scan.start", f"10.0.0.{n}", ports=n)
    return store


def check(store: Store) -> dict[str, Any]:
    return auditchain.verify(store.audit_chain(), store.audit_anchor())


def raw(path: Path, sql: str, *params: Any) -> None:
    db = sqlite3.connect(path)
    db.execute(sql, params)
    db.commit()
    db.close()


def test_an_untouched_chain_holds_and_names_its_head(tmp_path: Path) -> None:
    store = filled(tmp_path / "a.db")
    result = check(store)
    assert result["ok"] and result["checked"] == 5 and result["head"] == store.audit_head()["hash"]
    rows = list(store.audit_chain())
    assert rows[0]["prev_hash"] == auditchain.GENESIS
    assert all(b["prev_hash"] == a["hash"] for a, b in zip(rows, rows[1:], strict=False))
    store.close()


@pytest.mark.parametrize(("sql", "params", "row", "words"), [
    ("UPDATE audit SET target = ? WHERE id = 3", ("10.9.9.9",), 3, "was changed"),
    ("UPDATE audit SET detail = ? WHERE id = 2", ('{"ports":99}',), 2, "was changed"),
    ("UPDATE audit SET at = at + 1 WHERE id = 4", (), 4, "was changed"),
    ("DELETE FROM audit WHERE id = ?", (3,), 4, "removed or inserted"),
    ("UPDATE audit SET hash = NULL WHERE id = ?", (2,), 2, "no hash"),
])
def test_any_change_breaks_the_chain_at_that_row(tmp_path: Path, sql: str, params: tuple[Any, ...], row: int,
                                                 words: str) -> None:
    path = tmp_path / "a.db"
    filled(path).close()
    raw(path, sql, *params)
    store = Store(path)  # reopening does not seal what was written around pyscan
    result = check(store)
    assert not result["ok"] and result["broken_at"] == row and words in result["reason"]
    store.close()


def test_a_row_slipped_in_is_found(tmp_path: Path) -> None:
    path = tmp_path / "a.db"
    filled(path).close()
    raw(path, "INSERT INTO audit (at, site, principal, remote, action, target, detail, prev_hash, hash) "
              "VALUES (?, 'local', 'mallory', 'x', 'user.add', 'mallory', '{}', ?, ?)",
        time.time(), auditchain.GENESIS, "a" * 64)
    store = Store(path)
    result = check(store)
    assert not result["ok"] and result["broken_at"] == 6
    store.close()


def test_a_purge_keeps_the_chain_with_an_anchor(tmp_path: Path) -> None:
    store = filled(tmp_path / "a.db")
    cut = time.time() + 1
    store.audit(ANA, "later", "x")
    raw_rows = list(store.audit_chain())
    for row in raw_rows[:5]:
        raw(tmp_path / "a.db", "UPDATE audit SET at = ? WHERE id = ?", 1.0, row["id"])
    store.close()
    store = Store(tmp_path / "a.db")
    # The rows were back-dated above: that breaks them, which is the point of the chain; re-chain to test purge.
    with store._write_tx() as db:  # noqa: SLF001
        db.execute("UPDATE audit SET hash = NULL")
        db.execute("DELETE FROM settings WHERE key = ?", (auditchain.SEALED,))
    store.seal_audit()
    assert check(store)["ok"]
    dropped = store.purge_before(audit=cut - 1)["audit"]
    assert dropped == 5
    anchor = store.audit_anchor()
    assert anchor is not None and anchor["id"] == 5 and anchor["rows"] == 5
    rows = list(store.audit_chain())
    assert [r["action"] for r in rows] == ["later", "audit.purge"] and rows[0]["prev_hash"] == anchor["hash"]
    result = check(store)
    assert result["ok"] and result["anchored"] and result["checked"] == 2
    assert not auditchain.verify(store.audit_chain(), None)["ok"]  # without the anchor it does not hold
    assert store.purge_before(audit=0.5)["audit"] == 0
    store.close()


def test_rows_from_before_the_chain_are_sealed_once(tmp_path: Path) -> None:
    path = tmp_path / "a.db"
    filled(path).close()
    raw(path, "UPDATE audit SET hash = NULL, prev_hash = NULL")
    raw(path, "DELETE FROM settings WHERE key = ?", auditchain.SEALED)
    store = Store(path)
    assert check(store)["ok"]
    assert store.seal_audit() == 0
    store.audit(ANA, "after", "x")
    assert check(store)["checked"] == 6
    store.close()


def test_verify_never_raises_on_what_it_reads() -> None:
    hostile: list[dict[str, Any]] = [
        {}, {"id": "x", "prev_hash": 5, "hash": None}, {"id": 1, "at": True, "prev_hash": "z" * 64, "hash": "0" * 64},
        {"id": 1, "at": float("nan"), "prev_hash": auditchain.GENESIS, "hash": "0" * 64, "detail": object()},
    ]
    for row in hostile:
        assert auditchain.verify([row])["ok"] is False
    assert auditchain.verify([], {"hash": "not a hash"})["ok"] is True
    first = {"id": 2, "at": 1.0, "site": "s", "principal": "p", "remote": "r", "action": "a", "target": "t",
             "detail": "{}", "prev_hash": auditchain.GENESIS}
    first["hash"] = auditchain.row_hash(auditchain.GENESIS, first)
    again = {**first, "id": 1}
    again["prev_hash"] = first["hash"]
    again["hash"] = auditchain.row_hash(first["hash"], again)
    assert "out of order" in auditchain.verify([first, again])["reason"]


def test_the_cli_says_whether_the_chain_holds(tmp_path: Path) -> None:
    runner = CliRunner()
    folder = tmp_path / "data"
    folder.mkdir()
    filled(folder / "pyscan.db").close()
    held = runner.invoke(cli, ["data", "verify-audit", "--data-dir", str(folder)])
    assert held.exit_code == 0 and "holds: 5 rows" in held.output
    raw(folder / "pyscan.db", "UPDATE audit SET principal = 'someone else' WHERE id = 2")
    broken = runner.invoke(cli, ["data", "verify-audit", "--data-dir", str(folder)])
    assert broken.exit_code == 1 and "row 2" in broken.output
    missing = runner.invoke(cli, ["data", "verify-audit", "--data-dir", str(tmp_path / "nowhere")])
    assert missing.exit_code == 1


def test_the_head_goes_to_the_siem_when_turned_on(tmp_path: Path) -> None:
    from pyscan.server.captures import CaptureLibrary  # noqa: F401 - the maintenance module imports it
    from pyscan.server.maintenance import DAY, Maintenance

    sent: list[Alert] = []
    store = filled(tmp_path / "a.db")
    keeper = Maintenance(store, captures=None, siem=lambda alert: sent.append(alert) or 1)  # type: ignore[arg-type]
    assert keeper.export_head("daily") is False and not sent  # off until an administrator turns it on
    status = keeper.set_head_export(True, ANA)
    assert status["export"] and status["ok"] and len(sent) == 1
    assert "Audit chain head" in sent[0].summary and status["last_export"]["destinations"] == 1
    keeper._daily_head(time.time() + 60)  # noqa: SLF001 - not a day yet
    assert len(sent) == 1
    keeper._daily_head(time.time() + DAY + 1)  # noqa: SLF001
    assert len(sent) == 2
    quiet = Maintenance(store, captures=None)  # type: ignore[arg-type]
    assert quiet.export_head("daily") is False and quiet.chain()["siem"] is False
    keeper.set_head_export(False, ANA)
    assert keeper.export_head("daily") is False
    store.close()
