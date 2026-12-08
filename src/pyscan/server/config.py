"""How one console instance is set up: where its data lives, who may reach it.

Everything that differs between the desktop window and a served console is
here, so the rest of the package reads one object and never asks which mode it
is in except through the flags below.
"""

from __future__ import annotations

import ipaddress
import os
import secrets
import sys
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

LOOPBACK = "127.0.0.1"
LOCAL_NAMES = ("127.0.0.1", "localhost", "[::1]")


class Mode(StrEnum):
    DESKTOP = "desktop"
    SERVER = "server"


def default_data_dir() -> Path:
    """The per-user data folder: the database, captures and nothing else."""
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
    return base / "pyscan"


def new_token() -> str:
    """A per-launch secret: 256 bits, URL-safe, valid as a WebSocket subprotocol."""
    return secrets.token_urlsafe(32)


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def is_every_address(host: str) -> bool:
    """True for the wildcard addresses that listen on every interface."""
    try:
        return ipaddress.ip_address(host.strip("[]")).is_unspecified
    except ValueError:
        return False


def _concrete_address(bind: str) -> str | None:
    """The bound address as a Host header spells it, or None for loopback and "every address"."""
    try:
        address = ipaddress.ip_address(bind.strip("[]"))
    except ValueError:
        return None
    if address.is_loopback or address.is_unspecified:
        return None
    return f"[{address}]" if address.version == 6 else str(address)


@dataclass(frozen=True, slots=True)
class OidcConfig:
    """Single sign-on through the organisation's OpenID Connect identity provider.

    `role_map` pairs a value of the `role_claim` claim (a group, usually) with a
    role at this console; someone holding none of the mapped values is refused.
    """

    issuer: str
    client_id: str
    client_secret: str = field(repr=False)
    role_map: tuple[tuple[str, str], ...] = ()
    role_claim: str = "groups"
    label: str = "your organisation"
    scopes: str = "openid profile email"


@dataclass(frozen=True, slots=True)
class ServerConfig:
    """One running console.

    `port` is the port actually bound (never 0 once serving): the Host check
    needs it, so the runner binds first and builds the config from the socket.
    `extra_hosts` are the names a served console answers to besides the
    loopback ones, e.g. `pyscan.plant.example`; nothing else passes the Host
    check, which is what stops DNS rebinding.
    """

    data_dir: Path
    port: int
    token: str = field(default_factory=new_token, repr=False)
    mode: Mode = Mode.DESKTOP
    bind: str = LOOPBACK
    extra_hosts: tuple[str, ...] = ()
    tls: bool = False
    site: str = "local"
    sensor: str = "local"
    # Largest capture a browser may upload, in bytes.
    max_upload: int = 2 * 1024**3
    # Where sensors at other sites connect, when this console takes them: None takes none.
    sensor_bind: str | None = None
    sensor_port: int | None = None
    sensor_address: str | None = None  # the address an enrollment token names; derived from the bind if None
    # Single sign-on for a served console: None signs in with passwords only.
    oidc: OidcConfig | None = None

    @property
    def scheme(self) -> str:
        return "https" if self.tls else "http"

    @property
    def allowed_hosts(self) -> frozenset[str]:
        """Every Host header value this console answers to, port included.

        The loopback names, the names given with --allow-host, and the address
        the server is bound to when that is one concrete address.
        """
        names = [*LOCAL_NAMES, *self.extra_hosts]
        bound = _concrete_address(self.bind)
        if bound is not None:
            names.append(bound)
        return frozenset(f"{name.lower()}:{self.port}" for name in names)

    @property
    def allowed_origins(self) -> frozenset[str]:
        return frozenset(f"{self.scheme}://{host}" for host in self.allowed_hosts)

    @property
    def local_paths(self) -> bool:
        """Whether the API may open files by path on this computer.

        True in the desktop window, where the person at the keyboard owns the
        files. A served console takes captures by upload instead, so a browser
        on another machine cannot name files on the server.
        """
        return self.mode is Mode.DESKTOP

    @property
    def accounts(self) -> bool:
        """Whether people sign in with their own accounts and roles.

        A served console is reached by several people, so it has accounts; the
        desktop window has one person, the one at the keyboard.
        """
        return self.mode is Mode.SERVER

    @property
    def base_url(self) -> str:
        host = self.extra_hosts[0] if self.extra_hosts else _concrete_address(self.bind) or LOOPBACK
        return f"{self.scheme}://{host}:{self.port}"

    @property
    def redirect_uri(self) -> str:
        """Where the identity provider sends a browser back: what to register with it."""
        return f"{self.base_url}/sso/callback"

    @property
    def launch_url(self) -> str:
        """The one link that signs a browser in: it carries the token once."""
        return f"{self.base_url}/auth?token={self.token}"

    @property
    def captures_dir(self) -> Path:
        return self.data_dir / "captures"

    @property
    def database(self) -> Path:
        return self.data_dir / "pyscan.db"
