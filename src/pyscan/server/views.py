"""How rows leave the console: everything that came off a network is made inert.

The API and the live events send these shapes; an address, a summary or a
device's own words pass through `safe_text` on the way, so nothing a PLC, a
sensor or a capture said reaches a page as anything but text.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from pyscan.adapters.output.sanitize import safe_text
from pyscan.domain.learned_baseline import Suggestion

Row = dict[str, Any]

_ALERT_TEXT = ("src", "dst", "protocol", "summary", "technique", "action", "site", "sensor")


def alert_json(row: Row) -> Row:
    out = dict(row)
    for key in _ALERT_TEXT:
        out[key] = safe_text(out.get(key))
    out["key"] = texts(out.get("key") or ())
    for note in out.get("notes", []):
        note["text"] = safe_text(note["text"])
    return out


def texts(values: Iterable[Any]) -> list[str]:
    return [safe_text(str(value)) for value in values]


def asset_json(row: Row) -> Row:
    out = dict(row)
    for key in ("address", "mac", "vendor", "role", "role_evidence"):
        if out.get(key) is not None:
            out[key] = safe_text(out[key])
    out["services"] = {port: safe_text(text) for port, text in (out.get("services") or {}).items()}
    out["protocols"] = texts(out.get("protocols") or ())
    out["peers"] = texts(out.get("peers") or ())
    identity = out.get("identity")
    if isinstance(identity, dict):
        out["identity"] = {key: safe_text(value) for key, value in identity.items() if value is not None}
    return out


def change_json(row: Row) -> Row:
    out = dict(row)
    for key in ("address", "kind", "summary", "protocol", "old_value", "new_value"):
        if out.get(key) is not None:
            out[key] = safe_text(out[key])
    return out


def suggestion_json(suggestion: Suggestion) -> Row:
    return {
        "hmi": texts(suggestion.hmi),
        "engineering": texts(suggestion.engineering),
        "plcs": texts(suggestion.plcs),
        "others": texts(suggestion.others),
        "authorised": texts(suggestion.authorised),
        "evidence": {safe_text(address): safe_text(why) for address, why in suggestion.evidence.items()},
    }


def scan_json(row: Row) -> Row:
    out = dict(row)
    for key in ("host", "ip", "service", "product", "version", "banner"):
        if out.get(key) is not None:
            out[key] = safe_text(out[key])
    return out
