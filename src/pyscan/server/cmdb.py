"""The inventory, exported for a CMDB: a CSV for a spreadsheet, and JSON in a documented format.

JSON (`format: "pyscan-inventory"`, `version: 1`):

    {"format": "pyscan-inventory", "version": 1, "made_at": "2026-12-09T10:00:00Z",
     "site": "plant-a", "devices": [
        {"address": "10.0.0.5", "mac": "00:1d:9c:..", "vendor": "Rockwell", "product": "1756-L71",
         "firmware": "20.11", "serial": null, "role": "plc", "role_evidence": "...",
         "first_seen": "2026-...Z", "last_seen": "2026-...Z",
         "open_ports": [44818], "protocols": ["enip"], "peers": ["10.0.0.20"], "sources": ["passive"]}]}

Times are UTC in ISO 8601. A field pyscan does not know is null. Every text
came from the network and went through `safe_text`; a receiver still treats
it as untrusted. The CSV has the same columns, lists joined with spaces, and
every cell through `safe_cell`, so a device that names itself `=HYPERLINK(..)`
cannot become a formula in the spreadsheet that opens it.

`parse` reads the JSON back: it checks the envelope and every field's type,
refuses anything else in one sentence, and never raises anything but
CmdbError, whatever the bytes.
"""

from __future__ import annotations

import csv
import io
import json
import time
from typing import TYPE_CHECKING, Any

from pyscan.adapters.output.sanitize import safe_cell, safe_text

if TYPE_CHECKING:
    from pyscan.server.engine import Engine

FORMAT = "pyscan-inventory"
VERSION = 1
MAX_IMPORT = 32 * 1024 * 1024
COLUMNS = ("address", "mac", "vendor", "product", "firmware", "serial", "role", "role_evidence", "first_seen",
           "last_seen", "open_ports", "protocols", "peers", "sources")
_TEXT = ("address", "mac", "vendor", "product", "firmware", "serial", "role", "role_evidence", "first_seen",
         "last_seen")
_LISTS = ("protocols", "peers", "sources")


class CmdbError(ValueError):
    """An inventory file pyscan will not read."""


def _iso(ts: Any) -> str | None:
    if not isinstance(ts, (int, float)) or isinstance(ts, bool) or ts <= 0:
        return None
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def _text(value: Any) -> str | None:
    return safe_text(str(value)) if value not in (None, "") else None


def device(asset: dict[str, Any]) -> dict[str, Any]:
    found = asset.get("identity")
    identity: dict[str, Any] = found if isinstance(found, dict) else {}
    ports = sorted(int(p) for p in asset.get("open_ports") or () if str(p).isdigit())
    return {
        "address": _text(asset.get("address")),
        "mac": _text(asset.get("mac")),
        "vendor": _text(identity.get("vendor") or asset.get("vendor")),
        "product": _text(identity.get("product")),
        "firmware": _text(identity.get("firmware")),
        "serial": _text(identity.get("serial")),
        "role": _text(asset.get("role")),
        "role_evidence": _text(asset.get("role_evidence")),
        "first_seen": _iso(asset.get("first_seen")),
        "last_seen": _iso(asset.get("last_seen")),
        "open_ports": ports,
        "protocols": [safe_text(str(p)) for p in asset.get("protocols") or ()],
        "peers": [safe_text(str(p)) for p in asset.get("peers") or ()],
        "sources": [safe_text(str(p)) for p in asset.get("sources") or ()],
    }


def document(site: str, assets: list[dict[str, Any]], now: float | None = None) -> dict[str, Any]:
    return {"format": FORMAT, "version": VERSION, "made_at": _iso(time.time() if now is None else now),
            "site": safe_text(site), "devices": [device(asset) for asset in assets]}


def to_csv(doc: dict[str, Any]) -> str:
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\r\n")
    writer.writerow(COLUMNS)
    for row in doc["devices"]:
        cells = []
        for column in COLUMNS:
            value = row[column]
            if isinstance(value, list):
                value = " ".join(str(item) for item in value)
            cells.append(safe_cell(None if value is None else str(value)))
        writer.writerow(cells)
    return out.getvalue()


def export(engine: Engine, site: str | None, fmt: str) -> tuple[bytes, str, int]:
    store = engine.site_store(site)
    doc = document(store.site, store.assets())
    if fmt == "csv":
        return ("﻿" + to_csv(doc)).encode("utf-8"), "text/csv; charset=utf-8", len(doc["devices"])
    body = json.dumps(doc, indent=2, ensure_ascii=False)
    return body.encode("utf-8"), "application/json", len(doc["devices"])


def parse(raw: bytes) -> dict[str, Any]:
    """Read an inventory document. Untrusted bytes: CmdbError for anything that is not one, never another error."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) > MAX_IMPORT:
        raise CmdbError("An inventory file is JSON of at most 32 MiB.")
    try:
        doc = json.loads(bytes(raw).decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise CmdbError("That is not JSON in UTF-8.") from exc
    if not isinstance(doc, dict) or doc.get("format") != FORMAT:
        raise CmdbError(f"That is not a {FORMAT} document.")
    if doc.get("version") != VERSION:
        raise CmdbError(f"This pyscan reads {FORMAT} version {VERSION} only.")
    devices = doc.get("devices")
    if not isinstance(devices, list):
        raise CmdbError("The document has no list of devices.")
    out = []
    for index, item in enumerate(devices):
        if not isinstance(item, dict):
            raise CmdbError(f"Device {index + 1} is not an object.")
        row: dict[str, Any] = {}
        for key in _TEXT:
            value = item.get(key)
            if value is not None and not isinstance(value, str):
                raise CmdbError(f"Device {index + 1}: {key} is not text.")
            row[key] = safe_text(value)[:512] if value is not None else None
        if not row["address"]:
            raise CmdbError(f"Device {index + 1} has no address.")
        ports = item.get("open_ports") or []
        if not isinstance(ports, list) or not all(
                isinstance(p, int) and not isinstance(p, bool) and 0 < p < 65536 for p in ports):
            raise CmdbError(f"Device {index + 1}: open_ports is not a list of port numbers.")
        row["open_ports"] = ports
        for key in _LISTS:
            values = item.get(key) or []
            if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
                raise CmdbError(f"Device {index + 1}: {key} is not a list of text.")
            row[key] = [safe_text(v)[:256] for v in values]
        out.append(row)
    site = doc.get("site")
    return {"site": safe_text(site) if isinstance(site, str) else None, "devices": out}
