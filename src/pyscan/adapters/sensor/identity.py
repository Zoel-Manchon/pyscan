"""A sensor's identity on disk: who it is, where its console is, and its keys.

One folder per sensor, made by `pyscan sensor enroll`:

    sensor.json    its number, name and site, and the console's address
    sensor.key     its private key, readable by its owner only
    sensor.pem     the certificate the console issued for that key
    ca.pem         the console's CA, the only one it trusts
    spool.db       what it found and the console has not yet acknowledged
    baseline.json  the site's learned baseline, as last received
    known.json     the site's inventory, as last received

The two caches let a sensor that starts while its console is out of reach
still watch against the site's last baseline, and still know which devices
are old friends.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pyscan.adapters.sensor.pki import write_private
from pyscan.domain import sensor_link
from pyscan.domain.inventory import Known, known_from_json
from pyscan.domain.sensor_link import Enrolled, LinkError, SiteBaseline

MAX_CACHE = 64 * 1024**2


class IdentityError(Exception):
    """The sensor folder cannot be used, with what to do about it."""


@dataclass(frozen=True, slots=True)
class Identity:
    folder: Path
    sensor: int
    name: str
    site: str
    host: str
    port: int
    enrolled_at: float

    @property
    def key_path(self) -> Path:
        return self.folder / "sensor.key"

    @property
    def cert_path(self) -> Path:
        return self.folder / "sensor.pem"

    @property
    def ca_path(self) -> Path:
        return self.folder / "ca.pem"

    @property
    def spool_path(self) -> Path:
        return self.folder / "spool.db"

    @property
    def console(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{host}:{self.port}"

    def with_console(self, host: str, port: int) -> Identity:
        return Identity(self.folder, self.sensor, self.name, self.site, host, port, self.enrolled_at)


def enrolled_in(folder: Path) -> bool:
    return (folder / "sensor.json").exists()


def save(folder: Path, enrolled: Enrolled, host: str, port: int, key: bytes) -> Identity:
    folder.mkdir(parents=True, exist_ok=True)
    write_private(folder / "sensor.key", key)
    (folder / "sensor.pem").write_text(enrolled.certificate, encoding="ascii")
    (folder / "ca.pem").write_text(enrolled.ca, encoding="ascii")
    for stale in ("spool.db", "spool.db-wal", "spool.db-shm", "baseline.json", "known.json"):
        (folder / stale).unlink(missing_ok=True)  # a new identity owes nothing to an old one
    identity = Identity(folder, enrolled.sensor, enrolled.name, enrolled.site, host, port, time.time())
    data = {"sensor": identity.sensor, "name": identity.name, "site": identity.site,
            "console": {"host": host, "port": port}, "enrolled_at": identity.enrolled_at}
    (folder / "sensor.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return identity


def load(folder: Path) -> Identity:
    path = folder / "sensor.json"
    if not path.exists():
        raise IdentityError(f"{folder} holds no sensor. Enroll one first: pyscan sensor enroll TOKEN --dir {folder}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        console = data["console"]
        identity = Identity(
            folder=folder,
            sensor=int(data["sensor"]),
            name=sensor_link.valid_name(data["name"]),
            site=sensor_link.valid_name(data["site"], "site"),
            host=sensor_link.valid_host(console["host"]),
            port=int(console["port"]),
            enrolled_at=float(data.get("enrolled_at", 0.0)),
        )
    except (OSError, ValueError, KeyError, TypeError, LinkError) as exc:
        raise IdentityError(f"{path} cannot be read ({exc}). Enroll this sensor again.") from exc
    for needed in (identity.key_path, identity.cert_path, identity.ca_path):
        if not needed.exists():
            raise IdentityError(f"{needed} is missing. Enroll this sensor again.")
    return identity


def save_cache(identity: Identity, baseline: dict[str, Any] | None, known: dict[str, Any] | None) -> None:
    """Keep the site's baseline and inventory as the console last sent them."""
    _write(identity.folder / "baseline.json", baseline)
    if known is not None:
        _write(identity.folder / "known.json", known)


def _write(path: Path, value: Any) -> None:
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, separators=(",", ":")), encoding="utf-8")
    temporary.replace(path)


def load_cache(identity: Identity) -> tuple[SiteBaseline | None, dict[str, Known]]:
    """The cached baseline and inventory; nothing, never an error, when they are missing or damaged."""
    baseline: SiteBaseline | None = None
    try:
        baseline = sensor_link.read_site_baseline(_read(identity.folder / "baseline.json"))
    except LinkError:
        baseline = None
    return baseline, known_from_json(_read(identity.folder / "known.json"))


def _read(path: Path) -> Any:
    try:
        if path.stat().st_size > MAX_CACHE:
            return None
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
