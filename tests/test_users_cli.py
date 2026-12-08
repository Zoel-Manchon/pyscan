"""`pyscan users`, and what `pyscan server` says about accounts when it starts."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from pyscan.cli.main import app as cli
from pyscan.server import accounts as accounts_module
from pyscan.server import runner as server_runner
from pyscan.server.accounts import Accounts, Session, verify_password
from pyscan.server.store import SYSTEM, Store

_ANSI = re.compile(r"\x1b\[[0-9;]*m")
GOOD = "correct horse battery staple"


def plain(result: Any) -> str:
    return " ".join(_ANSI.sub("", result.output).split())


@pytest.fixture(autouse=True)
def quick_scrypt(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(accounts_module, "SCRYPT_N", 2**10)


def users(tmp_path: Path, *args: str, stdin: str | None = None) -> Any:
    return CliRunner().invoke(cli, ["users", *args, "--data-dir", str(tmp_path)], input=stdin)


def stored(tmp_path: Path, name: str) -> dict[str, Any]:
    store = Store(tmp_path / "pyscan.db")
    try:
        user = store.user_by_name(name)
        assert user is not None
        return user
    finally:
        store.close()


def test_adding_an_account_prints_a_one_time_password(tmp_path: Path) -> None:
    result = users(tmp_path, "add", "Ana", "--role", "admin")
    assert result.exit_code == 0, plain(result)
    text = plain(result)
    assert "Added ana as admin" in text and "works once" in text
    password = re.search(r"([a-z2-9]{5}(?:-[a-z2-9]{5}){3})", text)
    assert password is not None
    user = stored(tmp_path, "ana")
    assert user["must_change"] == 1 and verify_password(password[1], user["password"])
    store = Store(tmp_path / "pyscan.db")
    try:
        (entry,) = [row for row in store.audit_log() if row["action"] == "user.add"]
        assert entry["principal"].endswith("(command line)") and entry["detail"]["password"] == "one-time"
    finally:
        store.close()


def test_a_password_can_come_from_standard_input(tmp_path: Path) -> None:
    result = users(tmp_path, "add", "ops", "--role", "operator", "--password-stdin", stdin=GOOD + "\n")
    assert result.exit_code == 0, plain(result)
    assert "with the password given" in plain(result) and GOOD not in result.output
    user = stored(tmp_path, "ops")
    assert user["must_change"] == 0 and verify_password(GOOD, user["password"])
    weak = users(tmp_path, "add", "weak", "--role", "viewer", "--password-stdin", stdin="short\n")
    assert weak.exit_code == 1 and "at least 12" in plain(weak)
    assert "weak" not in plain(users(tmp_path, "list"))  # nothing half made


def test_managing_accounts_from_the_command_line(tmp_path: Path) -> None:
    assert "No accounts yet" in plain(users(tmp_path, "list"))
    users(tmp_path, "add", "boss", "--role", "admin")
    users(tmp_path, "add", "vera", "--role", "viewer")
    listed = plain(users(tmp_path, "list"))
    assert "boss" in listed and "vera" in listed and "never" in listed and "must choose a password" in listed

    assert "vera is now engineer" in plain(users(tmp_path, "set-role", "vera", "engineer"))
    assert "vera is disabled" in plain(users(tmp_path, "disable", "VERA"))
    assert "disabled" in plain(users(tmp_path, "list"))
    assert "vera is enabled" in plain(users(tmp_path, "enable", "vera"))
    reset = users(tmp_path, "reset-password", "vera")
    assert reset.exit_code == 0 and "One-time password for vera" in plain(reset)

    for args, words in (
        (("set-role", "nobody", "viewer"), "no account named nobody"),
        (("set-role", "vera", "root"), "no role"),
        (("disable", "boss"), "last enabled administrator"),
        (("add", "vera", "--role", "viewer"), "already an account"),
        (("add", "bad name", "--role", "viewer"), "letters, digits"),
    ):
        result = users(tmp_path, *args)
        assert result.exit_code == 1 and words in plain(result), (args, plain(result))


def test_a_change_from_the_command_line_reaches_a_running_console(tmp_path: Path,
                                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    clock = [1000.0]
    monkeypatch.setattr(accounts_module.time, "monotonic", lambda: clock[0])
    store = Store(tmp_path / "pyscan.db")
    try:
        accounts = Accounts(store)
        made = accounts.add("vera", "viewer", SYSTEM, password=GOOD)
        assert made["password"] is None
        session: Session = accounts.sign_in("vera", GOOD, "10.0.0.2")
        assert accounts.current(session) is session

        users(tmp_path, "set-role", "vera", "analyst")
        assert accounts.current(session).principal.role == "viewer"  # not yet: read again within seconds
        clock[0] += accounts_module.RECHECK_SECONDS + 1
        assert accounts.current(session).principal.role == "analyst"

        users(tmp_path, "disable", "vera")
        clock[0] += accounts_module.RECHECK_SECONDS + 1
        assert accounts.current(session) is None
        assert accounts.sessions.by_key(session.key) is None
    finally:
        store.close()


def test_signing_an_account_out_from_the_command_line(tmp_path: Path) -> None:
    users(tmp_path, "add", "ana", "--role", "viewer", "--password-stdin", stdin=f"{GOOD}\n")
    store = Store(tmp_path / "pyscan.db")
    try:
        accounts = Accounts(store)
        session = accounts.sign_in("ana", GOOD, "10.0.0.2")
        result = users(tmp_path, "sign-out", "Ana")
        assert result.exit_code == 0 and "Signed ana out of 1 session." in plain(result)
        assert not accounts.sessions.still_kept(session)
    finally:
        store.close()
    assert users(tmp_path, "sign-out", "nobody").exit_code == 1


def test_service_tokens_from_the_command_line(tmp_path: Path) -> None:
    assert "No service tokens" in plain(users(tmp_path, "token", "list"))
    made = users(tmp_path, "token", "add", "SIEM", "--role", "analyst", "--days", "30")
    text = plain(made)
    assert made.exit_code == 0 and "Made the token siem, an analyst, valid for 30 days" in text
    secret = re.search(r"(pyscan_[A-Za-z0-9_-]{40,})", text)
    assert secret is not None and "shown this once" in text
    forever = plain(users(tmp_path, "token", "add", "cmdb", "--no-expiry"))
    assert "a viewer, valid until it is revoked" in forever
    refused = users(tmp_path, "token", "add", "scanner", "--role", "engineer")
    assert refused.exit_code == 1 and "never one that scans" in plain(refused)

    listed = plain(users(tmp_path, "token", "list"))
    assert "siem analyst pyscan_" in listed and "never active" in listed
    store = Store(tmp_path / "pyscan.db")
    try:
        assert Accounts(store).token_principal(secret[1], "x") is not None
        assert users(tmp_path, "token", "revoke", "siem").exit_code == 0
        assert Accounts(store).token_principal(secret[1], "x") is None
    finally:
        store.close()
    assert "revoked" in plain(users(tmp_path, "token", "list"))
    assert users(tmp_path, "token", "revoke", "nothing").exit_code == 1


def test_pyscan_server_says_how_people_sign_in(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_serve(engine: Any, sock: Any, *, certfile: Path | None, keyfile: Path | None) -> None:
        sock.close()
        raise KeyboardInterrupt

    monkeypatch.setattr(server_runner, "serve_forever", fake_serve)
    first = plain(CliRunner().invoke(cli, ["server", "--port", "0", "--data-dir", str(tmp_path)]))
    assert "Sign in as administrator" in first and "No accounts yet" in first and "pyscan users add" in first
    users(tmp_path, "add", "boss", "--role", "admin")
    later = plain(CliRunner().invoke(cli, ["server", "--port", "0", "--data-dir", str(tmp_path)]))
    assert "No accounts yet" not in later and "/login" in later
