"""The advisories the console holds, and which of its devices they name.

Feeds are imported from files, never fetched: someone downloads the NVD's CVE
JSON 2.0 feeds and CISA's Known Exploited Vulnerabilities catalog on a
connected machine and carries them in (`pyscan cve import`, or the
Vulnerabilities display). Each import is audited.

Matches are worked out when asked, against the inventory as it is now, so a
device found or updated since the last import is checked too. The product
entries of each vendor are kept in memory between imports.
"""

from __future__ import annotations

import threading
import time
from collections.abc import AsyncIterator

from pyscan.adapters.output.sanitize import safe_text
from pyscan.domain.vulns import (
    Affected,
    Confidence,
    Feed,
    FeedError,
    decode,
    match,
    practice_feed,
    product_of,
    read_feed,
)
from pyscan.server.errors import EngineError, NotFound
from pyscan.server.events import EventBus
from pyscan.server.store import Actor, Row, Store

MAX_UPLOAD = 512 * 1024**2  # a feed sent through the page; the command line reads larger files from disk
SUMMARY_SHOWN = 400


class AdvisoryError(EngineError):
    """A feed could not be imported, said in one sentence."""


class AdvisoryBook:
    def __init__(self, store: Store, bus: EventBus | None = None) -> None:
        self._store = store
        self._bus = bus
        self._lock = threading.Lock()
        self._by_vendor: dict[str, list[tuple[str, Affected]]] = {}

    # -- importing -----------------------------------------------------------
    def import_bytes(self, raw: bytes, name: str, actor: Actor) -> Row:
        """Read a feed file's bytes and keep what it holds."""
        display = safe_text(name)[:200] or "feed"
        if not raw:
            raise AdvisoryError(f"{display} is empty.")
        try:
            feed = read_feed(decode(raw))
        except FeedError as exc:
            raise AdvisoryError(f"{display}: {exc}") from exc
        return self._keep(feed, display, actor)

    @staticmethod
    async def gather(name: str, chunks: AsyncIterator[bytes]) -> bytes:
        """Gather an upload, never past the limit; the caller imports it on a thread."""
        data = bytearray()
        async for chunk in chunks:
            data += chunk
            if len(data) > MAX_UPLOAD:
                raise AdvisoryError(f"{safe_text(name)[:200]} is larger than the {MAX_UPLOAD // 1024**2} MiB a page "
                                    "may send: import it with pyscan cve import on the console's machine.")
        return bytes(data)

    def import_practice(self, actor: Actor) -> Row:
        """The lab's practice feed: made-up advisories that name the lab's own controllers."""
        now = time.strftime("%Y-%m-%dT%H:%M:%S.000", time.gmtime())
        return self.import_bytes(practice_feed(now), "pyscan lab practice feed", actor)

    def _keep(self, feed: Feed, name: str, actor: Actor) -> Row:
        if not feed.items and not feed.rejected:
            raise AdvisoryError(f"{name} holds no advisory pyscan can read ({feed.skipped} skipped).")
        row = self._store.add_feed(feed.kind, name, actor, feed.items, feed.skipped, feed.newest)
        if feed.kind == "kev":
            counts = self._store.save_known_exploited(feed.known_exploited)
        else:
            counts = self._store.save_advisories(row["id"], feed.advisories, feed.rejected)
        with self._lock:
            self._by_vendor.clear()
        self._store.audit(actor, "advisories.import", name, kind=feed.kind, items=feed.items, skipped=feed.skipped,
                          **counts)
        if self._bus is not None:
            self._bus.publish("advisories", {"kind": feed.kind, "items": feed.items})
        return {**_feed_json(row), **counts}

    # -- reading ----------------------------------------------------------------
    def status(self) -> Row:
        return {**self._store.advisory_counts(), "feeds": [_feed_json(row) for row in self._store.feeds()]}

    def advisory(self, cve: str) -> Row:
        row = self._store.advisory(cve.strip().upper()[:32])
        if row is None:
            raise NotFound(f"There is no advisory {safe_text(cve)[:32]} on file.")
        return advisory_json(row)

    def _entries(self, vendor: str) -> list[tuple[str, Affected]]:
        with self._lock:
            held = self._by_vendor.get(vendor)
        if held is not None:
            return held
        entries = [(row["cve"], Affected(row["part"], row["vendor"], row["product"], row["version"],
                                         row["start_including"], row["start_excluding"], row["end_including"],
                                         row["end_excluding"]))
                   for row in self._store.affected_by_vendor(vendor)]
        with self._lock:
            self._by_vendor[vendor] = entries
        return entries

    def matches(self, store: Store, address: str | None = None) -> Row:
        """Every advisory that names a device of this site's inventory, the most urgent first."""
        found: list[Row] = []
        checked: list[Row] = []
        unknown = 0
        briefs: dict[str, Row | None] = {}
        for asset in store.assets():
            if address is not None and asset["address"] != address:
                continue
            identity = asset.get("identity") or {}
            product = product_of(identity.get("vendor"), identity.get("product"))
            if product is None:
                unknown += 1
                continue
            firmware = identity.get("firmware")
            entries = [entry for vendor in sorted(product.vendors) for entry in self._entries(vendor)]
            hits = match(product, firmware, entries)
            checked.append({"address": safe_text(asset["address"]), "device": safe_text(product.label),
                            "firmware": safe_text(firmware) if firmware else None, "advisories": len(hits)})
            for cve, hit in hits.items():
                if cve not in briefs:
                    briefs[cve] = self._store.advisory(cve, products=False)
                brief = briefs[cve]
                if brief is None:  # pragma: no cover - removed between the two reads
                    continue
                found.append({
                    "address": safe_text(asset["address"]),
                    "device": safe_text(product.label),
                    "firmware": safe_text(firmware) if firmware else None,
                    "cve": safe_text(cve),
                    "confidence": hit.confidence.value,
                    "why": safe_text(hit.why),
                    "score": brief["score"],
                    "severity": brief["severity"],
                    "summary": safe_text(brief["summary"])[:SUMMARY_SHOWN],
                    "published": safe_text(brief["published"]),
                    "exploited": brief["kev_added"] is not None,
                    "due": safe_text(brief["kev_due"]) if brief["kev_due"] else None,
                })
        found.sort(key=lambda r: (not r["exploited"], r["confidence"] != Confidence.AFFECTED.value,
                                  -(r["score"] or 0.0), r["address"], r["cve"]))
        return {
            "matches": found,
            "devices": checked,
            "unidentified": unknown,
            "affected_devices": len({r["address"] for r in found}),
            "exploited": sum(r["exploited"] for r in found),
            "advisories": self._store.advisory_counts()["advisories"],
        }


def _feed_json(row: Row) -> Row:
    out = dict(row)
    for key in ("name", "imported_by", "newest"):
        out[key] = safe_text(out[key])
    return out


def advisory_json(row: Row) -> Row:
    out = {key: row[key] for key in ("cve", "published", "modified", "summary", "vector", "cvss", "kev_name",
                                     "kev_added", "kev_due", "kev_action", "kev_ransomware")}
    out = {key: safe_text(value) if isinstance(value, str) else value for key, value in out.items()}
    out["score"] = row["score"]
    out["severity"] = row["severity"]
    out["exploited"] = row["kev_added"] is not None
    # Links stay links only when they are http(s): a feed is someone else's file.
    out["references"] = [safe_text(url) for url in row.get("refs") or []
                         if isinstance(url, str) and url.startswith(("https://", "http://"))]
    out["products"] = [
        {"product": safe_text(p["product"]), "vendor": safe_text(p["vendor"]),
         "versions": safe_text(Affected(p["part"], p["vendor"], p["product"], p["version"], p["start_including"],
                                        p["start_excluding"], p["end_including"], p["end_excluding"]).versions())}
        for p in row.get("products") or []
    ]
    return out
