"""`pyscan users`: the accounts of a served console, from the server's own command line.

For whoever runs the server: to make the first administrator before anyone
opens a browser, to script accounts in a deployment, and to get back in when
every administrator is locked out. It works on the data folder directly; a
console running on the same folder sees the change within seconds.
"""

from __future__ import annotations

import getpass
import sys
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
_HINT = "Accounts need the console's extra: pip install 'pyscan[server]'."

users_app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Add and manage the accounts people sign in to a served console with.",
)


def _fail(message: str) -> None:
    line = Text("Error: ", style=f"bold {theme.CRITICAL}")
    line.append(message)
    _err.print(line)
    raise typer.Exit(code=1)


def _data_option() -> Any:
    return typer.Option(None, "--data-dir", help="The console's data folder (default: your user data folder).")


def _open(data_dir: Path | None) -> tuple[Any, Any, Any]:
    """The store, the accounts service and the actor the audit log records for this command line."""
    try:
        from pyscan.server.accounts import Accounts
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
    return store, Accounts(store), Actor(f"{who} (command line)", "local")


def _user_id(store: Any, name: str) -> int:
    user = store.user_by_name(name.strip().lower())
    if user is None:
        _fail(f"There is no account named {name.strip()}: see `pyscan users list`.")
    return int(user["id"])


def _run(data_dir: Path | None, action: Any) -> Any:
    from pyscan.server.errors import ConsoleError

    store, accounts, actor = _open(data_dir)
    try:
        return action(store, accounts, actor)
    except ConsoleError as exc:
        _fail(str(exc))
    finally:
        store.close()


def _show_password(name: str, password: str) -> None:
    _out.print(Text(f"One-time password for {name}:", style=theme.MUTED))
    _out.print(Text(f"  {password}", style=f"bold {theme.ACCENT}"))
    _out.print(Text("Give it to them in person or over a channel you trust. It works once: they choose their own "
                    "password when they first sign in.", style=theme.MUTED))


@users_app.command("add")
def add(
    name: str = typer.Argument(..., help="The account name: letters, digits, dot, dash, underscore and @."),
    role: str = typer.Option(..., "--role", "-r", help="viewer, operator, analyst, engineer or admin."),
    password_stdin: bool = typer.Option(
        False, "--password-stdin", help="Read the password from standard input instead of making a one-time one."
    ),
    data_dir: Path | None = _data_option(),
) -> None:
    """Add an account and print its one-time password."""
    chosen = sys.stdin.readline().rstrip("\r\n") if password_stdin else None

    def action(_store: Any, accounts: Any, actor: Any) -> None:
        made = accounts.add(name, role, actor, password=chosen)
        if made["password"] is None:
            _out.print(Text(f"Added {made['user']['name']} as {made['user']['role']}, with the password given."))
            return
        _out.print(Text(f"Added {made['user']['name']} as {made['user']['role']}."))
        _show_password(made["user"]["name"], made["password"])

    _run(data_dir, action)


@users_app.command("list")
def list_users(data_dir: Path | None = _data_option()) -> None:
    """List the accounts, their roles, and when each last signed in."""

    def action(_store: Any, accounts: Any, _actor: Any) -> None:
        users = accounts.list()
        if not users:
            _out.print(Text("No accounts yet. Add the first administrator:  pyscan users add NAME --role admin",
                            style=theme.MUTED))
            return
        table = Table(box=None, header_style=theme.MUTED, pad_edge=False)
        for column in ("Name", "Role", "Signs in with", "Last sign-in", "State"):
            table.add_column(column)
        for user in users:
            seen = user["last_login"]
            last = time.strftime("%Y-%m-%d %H:%M", time.localtime(seen)) if seen else "never"
            state = "must choose a password" if user["must_change"] else "enabled"
            if user["disabled_at"]:
                state = "disabled"
            source = "identity provider" if user["source"] == "sso" else "password"
            table.add_row(safe_cell(user["name"]), user["role"], source, last,
                          Text(state, style=theme.HIGH if user["disabled_at"] else ""))
        _out.print(table)

    _run(data_dir, action)


@users_app.command("set-role")
def set_role(
    name: str = typer.Argument(..., help="The account name."),
    role: str = typer.Argument(..., help="viewer, operator, analyst, engineer or admin."),
    data_dir: Path | None = _data_option(),
) -> None:
    """Give an account another role."""

    def action(store: Any, accounts: Any, actor: Any) -> None:
        user = accounts.set_role(_user_id(store, name), role, actor)
        _out.print(Text(f"{user['name']} is now {user['role']}."))

    _run(data_dir, action)


@users_app.command("disable")
def disable(name: str = typer.Argument(..., help="The account name."), data_dir: Path | None = _data_option()) -> None:
    """Stop an account signing in; a running console ends its sessions within seconds."""

    def action(store: Any, accounts: Any, actor: Any) -> None:
        user = accounts.set_disabled(_user_id(store, name), True, actor)
        _out.print(Text(f"{user['name']} is disabled."))

    _run(data_dir, action)


@users_app.command("enable")
def enable(name: str = typer.Argument(..., help="The account name."), data_dir: Path | None = _data_option()) -> None:
    """Let a disabled account sign in again."""

    def action(store: Any, accounts: Any, actor: Any) -> None:
        user = accounts.set_disabled(_user_id(store, name), False, actor)
        _out.print(Text(f"{user['name']} is enabled."))

    _run(data_dir, action)


@users_app.command("reset-password")
def reset_password(
    name: str = typer.Argument(..., help="The account name."), data_dir: Path | None = _data_option()
) -> None:
    """Give an account a new one-time password, and end its sessions."""

    def action(store: Any, accounts: Any, actor: Any) -> None:
        made = accounts.reset_password(_user_id(store, name), actor)
        _show_password(made["user"]["name"], made["password"])

    _run(data_dir, action)


mfa_app = typer.Typer(add_completion=False, no_args_is_help=True, help="Two-factor sign-in of an account.")
users_app.add_typer(mfa_app, name="mfa")


@mfa_app.command("reset")
def mfa_reset(
    name: str = typer.Argument(..., help="The account name."), data_dir: Path | None = _data_option()
) -> None:
    """Clear an account's second factor (a lost phone), and end its sessions; it sets one up again."""

    def action(store: Any, accounts: Any, actor: Any) -> None:
        accounts.reset_mfa(_user_id(store, name), actor)
        _out.print(Text(f"Cleared the second factor of {name.strip().lower()} and signed it out everywhere."))

    _run(data_dir, action)


@users_app.command("sign-out")
def sign_out(name: str = typer.Argument(..., help="The account name."), data_dir: Path | None = _data_option()) -> None:
    """End every session of an account, at once in a running console too."""

    def action(store: Any, accounts: Any, actor: Any) -> None:
        closed = accounts.sign_out_everywhere(_user_id(store, name), actor)
        _out.print(Text(f"Signed {name.strip().lower()} out of {closed} session{'' if closed == 1 else 's'}."))

    _run(data_dir, action)


tokens_app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Service tokens: how another program (a SIEM, a SOAR, a CMDB) reads the console's API.",
)
users_app.add_typer(tokens_app, name="token")


@tokens_app.command("add")
def add_token(
    name: str = typer.Argument(..., help="What the token is for, e.g. siem or cmdb."),
    role: str = typer.Option("viewer", "--role", "-r", help="viewer, operator or analyst: a token never scans."),
    days: int = typer.Option(90, "--days", min=1, max=730, help="How many days it lasts."),
    no_expiry: bool = typer.Option(False, "--no-expiry", help="Make it last until it is revoked."),
    data_dir: Path | None = _data_option(),
) -> None:
    """Make a service token and print it, this once."""

    def action(_store: Any, accounts: Any, actor: Any) -> None:
        made = accounts.add_token(name, role, None if no_expiry else days, actor)
        token = made["token"]
        lasts = "until it is revoked" if no_expiry else f"for {days} day{'' if days == 1 else 's'}"
        article = "an" if token["role"][0] in "aeiou" else "a"
        _out.print(Text(f"Made the token {token['name']}, {article} {token['role']}, valid {lasts}:"))
        _out.print(Text(f"  {made['secret']}", style=f"bold {theme.ACCENT}"))
        _out.print(Text("It is shown this once. The program sends it as  Authorization: Bearer <token>",
                        style=theme.MUTED))

    _run(data_dir, action)


@tokens_app.command("list")
def list_tokens(data_dir: Path | None = _data_option()) -> None:
    """List the service tokens: role, expiry, and when each was last used."""

    def when(at: float | None, never: str) -> str:
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(at)) if at else never

    def action(_store: Any, accounts: Any, _actor: Any) -> None:
        tokens = accounts.tokens()
        if not tokens:
            _out.print(Text("No service tokens. Make one:  pyscan users token add siem --role viewer",
                            style=theme.MUTED))
            return
        table = Table(box=None, header_style=theme.MUTED, pad_edge=False)
        for column in ("Name", "Role", "Starts", "Expires", "Last used", "State"):
            table.add_column(column)
        for token in tokens:
            table.add_row(safe_cell(token["name"]), token["role"], safe_cell(f"{token['hint']}…"),
                          when(token["expires_at"], "never"), when(token["last_used"], "never"),
                          Text(token["state"], style=theme.HIGH if token["state"] != "active" else ""))
        _out.print(table)

    _run(data_dir, action)


@tokens_app.command("revoke")
def revoke_token(name: str = typer.Argument(..., help="The token's name."),
                 data_dir: Path | None = _data_option()) -> None:
    """Revoke a service token: it stops working at once."""

    def action(store: Any, accounts: Any, actor: Any) -> None:
        row = store.token_by_name(name.strip().lower())
        if row is None:
            _fail(f"There is no token named {name.strip()}: see `pyscan users token list`.")
        accounts.revoke_token(int(row["id"]), actor)
        _out.print(Text(f"Revoked the token {row['name']}."))

    _run(data_dir, action)
