"""Known vulnerabilities: which published advisories name the devices the inventory found. PURE.

pyscan never fetches anything. The advisories come from files someone carried
in from a connected machine:

- **NVD CVE JSON 2.0**: the National Vulnerability Database's records, as its
  API answers or as its yearly feed files (``nvdcve-2.0-2024.json``, gzipped
  or not). Each record names the products it affects as CPE names, with the
  versions affected.
- **The CISA Known Exploited Vulnerabilities catalog** (JSON): the CVEs known
  to be used in attacks, with the action CISA requires and its due date.

A device in the inventory says what it is in its own answers: a vendor, a
product (for a Siemens S7, its order number; for a Logix controller, its
catalog number) and a firmware version. Advisories name products differently,
so each device is first turned into the names advisories use for it: the CPE
vendor names, a product family (``s7-1200``, ``controllogix_5580``,
``modicon_m340``) and, where an advisory names models one by one, the model.

A match is only ever reported with what it rests on:

    affected         the product matches and its firmware is in the affected range,
                     or the advisory affects every version
    check firmware   the product matches, but the firmware is not known or cannot
                     be compared, so only someone at the device can tell

Firmware that is known and outside every affected range is not reported.

Feeds are someone else's files: every field is checked for type and size, an
item that fails is counted and skipped, and nothing here raises on a garbled
item. A file that is not a feed at all raises `FeedError` with one sentence.
"""

from __future__ import annotations

import gzip
import json
import re
import zlib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

MAX_FEED = 1024 * 1024 * 1024  # a decompressed feed, at most: a year of NVD is a few hundred MiB
MAX_SUMMARY = 2000
MAX_REFERENCES = 12
MAX_URL = 500
MAX_AFFECTED = 2000  # CPE entries kept for one CVE
MAX_FIELD = 200
MAX_VERSION = 64

CVE_ID = re.compile(r"CVE-\d{4}-\d{4,7}")
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE")
# Most analysts read CVSS 3.1; 4.0 next, then the older ones.
_METRICS = ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2")
_CVSS = {"cvssMetricV31": "3.1", "cvssMetricV40": "4.0", "cvssMetricV30": "3.0", "cvssMetricV2": "2.0"}


class FeedError(ValueError):
    """The file is not a feed pyscan reads, said in one sentence."""


class Confidence(StrEnum):
    AFFECTED = "affected"
    CHECK = "check firmware"


@dataclass(frozen=True, slots=True)
class Affected:
    """One product an advisory names as vulnerable, and which of its versions."""

    part: str  # a (application), o (operating system or firmware), h (hardware)
    vendor: str
    product: str
    version: str = "*"  # one exact version, or * (and -) for any
    start_including: str | None = None
    start_excluding: str | None = None
    end_including: str | None = None
    end_excluding: str | None = None

    @property
    def bounded(self) -> bool:
        return any((self.start_including, self.start_excluding, self.end_including, self.end_excluding)) or (
            self.version not in ("*", "-")
        )

    def versions(self) -> str:
        """The affected versions in words: "every version", "before 4.5.0", "from 2.0 up to 2.9"."""
        if self.version not in ("*", "-"):
            return f"version {self.version}"
        low = (f"from {self.start_including}" if self.start_including
               else f"after {self.start_excluding}" if self.start_excluding else "")
        high = (f"up to {self.end_including}" if self.end_including
                else f"before {self.end_excluding}" if self.end_excluding else "")
        return " ".join(part for part in (low, high) if part) or "every version"


@dataclass(frozen=True, slots=True)
class Advisory:
    cve: str
    published: str
    modified: str
    summary: str
    score: float | None = None
    severity: str | None = None
    vector: str | None = None
    cvss: str | None = None
    references: tuple[str, ...] = ()
    affected: tuple[Affected, ...] = ()
    kev: KnownExploited | None = None  # NVD repeats CISA's listing, when there is one


@dataclass(frozen=True, slots=True)
class KnownExploited:
    cve: str
    name: str
    added: str
    due: str
    action: str
    ransomware: str = ""  # "Known" or "Unknown", as CISA says it


@dataclass
class Feed:
    """What one file held: the advisories or the catalog entries, and how many items were skipped."""

    kind: str  # "nvd" or "kev"
    advisories: list[Advisory] = field(default_factory=list)
    known_exploited: list[KnownExploited] = field(default_factory=list)
    rejected: list[str] = field(default_factory=list)  # CVEs the NVD has withdrawn
    skipped: int = 0
    newest: str = ""  # the latest change any item in the file records

    @property
    def items(self) -> int:
        return len(self.advisories) + len(self.known_exploited)


# -- reading a file ------------------------------------------------------------------
def decode(raw: bytes, limit: int = MAX_FEED) -> Any:
    """A feed file's JSON, gunzipped first when it is gzip; never more than `limit` bytes of it."""
    if raw[:2] == b"\x1f\x8b":
        inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
        try:
            data = inflater.decompress(raw, limit + 1)
        except zlib.error as exc:
            raise FeedError(f"The file looks gzipped but cannot be unpacked: {exc}.") from exc
        if len(data) > limit or inflater.unconsumed_tail:
            raise FeedError(f"Unpacked, the file is larger than {limit // 1024**2} MiB.")
        raw = data
    elif len(raw) > limit:
        raise FeedError(f"The file is larger than {limit // 1024**2} MiB.")
    try:
        return json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise FeedError("The file is not JSON: pyscan reads NVD CVE JSON 2.0 and the CISA KEV catalog.") from exc


def read_feed(data: Any) -> Feed:
    """Recognise a decoded feed and read every item it holds."""
    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
        if isinstance(data, dict) and isinstance(data.get("CVE_Items"), list):
            raise FeedError("This is an NVD 1.1 feed, which the NVD retired in 2023: use its JSON 2.0 feeds.")
        raise FeedError("The file is neither NVD CVE JSON 2.0 nor the CISA KEV catalog.")
    items: list[Any] = data["vulnerabilities"]
    kev = "catalogVersion" in data or any(isinstance(item, dict) and "cveID" in item for item in items[:50])
    feed = Feed("kev" if kev else "nvd")
    if not kev and items and not any(isinstance(item, dict) and "cve" in item for item in items[:50]):
        raise FeedError("The file is neither NVD CVE JSON 2.0 nor the CISA KEV catalog.")
    for item in items:
        if kev:
            entry = _kev_item(item)
            if entry is None:
                feed.skipped += 1
                continue
            feed.known_exploited.append(entry)
            feed.newest = max(feed.newest, entry.added)
            continue
        advisory = _nvd_item(item)
        if isinstance(advisory, str):
            feed.rejected.append(advisory)
        elif advisory is None:
            feed.skipped += 1
        else:
            feed.advisories.append(advisory)
            feed.newest = max(feed.newest, advisory.modified)
    return feed


def _text(value: Any, limit: int = MAX_FIELD) -> str | None:
    if not isinstance(value, str):
        return None
    value = value.strip()
    return value[:limit] if value else None


def _kev_item(item: Any) -> KnownExploited | None:
    if not isinstance(item, dict):
        return None
    cve = _text(item.get("cveID"), 32)
    if cve is None or not CVE_ID.fullmatch(cve):
        return None
    return KnownExploited(
        cve=cve,
        name=_text(item.get("vulnerabilityName")) or "",
        added=_text(item.get("dateAdded"), 32) or "",
        due=_text(item.get("dueDate"), 32) or "",
        action=_text(item.get("requiredAction"), 1000) or "",
        ransomware=_text(item.get("knownRansomwareCampaignUse"), 32) or "",
    )


def _nvd_item(item: Any) -> Advisory | str | None:
    """One NVD record; its id when the NVD rejected it; None when it is not a record."""
    cve = item.get("cve") if isinstance(item, dict) else None
    if not isinstance(cve, dict):
        return None
    cve_id = _text(cve.get("id"), 32)
    if cve_id is None or not CVE_ID.fullmatch(cve_id):
        return None
    if cve.get("vulnStatus") == "Rejected":
        return cve_id
    published = _text(cve.get("published"), 32)
    if published is None:
        return None
    score, severity, vector, cvss = _metrics(cve.get("metrics"))
    return Advisory(
        cve=cve_id,
        published=published,
        modified=_text(cve.get("lastModified"), 32) or published,
        summary=_summary(cve.get("descriptions")),
        score=score,
        severity=severity,
        vector=vector,
        cvss=cvss,
        references=_references(cve.get("references")),
        affected=_affected(cve.get("configurations")),
        kev=_nvd_kev(cve_id, cve),
    )


def _nvd_kev(cve_id: str, cve: dict[str, Any]) -> KnownExploited | None:
    added = _text(cve.get("cisaExploitAdd"), 32)
    if added is None:
        return None
    return KnownExploited(cve_id, _text(cve.get("cisaVulnerabilityName")) or "", added,
                          _text(cve.get("cisaActionDue"), 32) or "", _text(cve.get("cisaRequiredAction"), 1000) or "")


def _summary(descriptions: Any) -> str:
    if not isinstance(descriptions, list):
        return ""
    texts = [d for d in descriptions if isinstance(d, dict) and isinstance(d.get("value"), str)]
    english = next((d for d in texts if d.get("lang") == "en"), texts[0] if texts else None)
    return (_text(english["value"], MAX_SUMMARY) or "") if english else ""


def _metrics(metrics: Any) -> tuple[float | None, str | None, str | None, str | None]:
    if not isinstance(metrics, dict):
        return None, None, None, None
    for key in _METRICS:
        entries = metrics.get(key)
        if not isinstance(entries, list):
            continue
        usable = [e for e in entries if isinstance(e, dict) and isinstance(e.get("cvssData"), dict)]
        chosen = next((e for e in usable if e.get("type") == "Primary"), usable[0] if usable else None)
        if chosen is None:
            continue
        data = chosen["cvssData"]
        score = data.get("baseScore")
        if isinstance(score, bool) or not isinstance(score, int | float) or not 0 <= score <= 10:
            continue
        severity = data.get("baseSeverity", chosen.get("baseSeverity"))
        severity = severity.upper() if isinstance(severity, str) and severity.upper() in SEVERITIES else None
        return float(score), severity or severity_of(float(score)), _text(data.get("vectorString")), _CVSS[key]
    return None, None, None, None


def severity_of(score: float) -> str:
    """The CVSS v3 band for a score, for a record that states only the number."""
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW" if score > 0 else "NONE"


def _references(references: Any) -> tuple[str, ...]:
    if not isinstance(references, list):
        return ()
    out: list[str] = []
    for reference in references:
        url = _text(reference.get("url"), MAX_URL + 1) if isinstance(reference, dict) else None
        if url and len(url) <= MAX_URL and re.match(r"https?://[^\s\"'<>]+$", url) and url not in out:
            out.append(url)
        if len(out) >= MAX_REFERENCES:
            break
    return tuple(out)


def _affected(configurations: Any) -> tuple[Affected, ...]:
    """Every CPE an advisory marks vulnerable. A platform it merely runs on (vulnerable: false) is not one."""
    if not isinstance(configurations, list):
        return ()
    out: list[Affected] = []
    for configuration in configurations:
        nodes = configuration.get("nodes") if isinstance(configuration, dict) else None
        if not isinstance(nodes, list):
            continue
        for node in nodes:
            if not isinstance(node, dict) or node.get("negate") is True or not isinstance(node.get("cpeMatch"), list):
                continue
            for entry in node["cpeMatch"]:
                found = _cpe_match(entry)
                if found is not None and found not in out:
                    out.append(found)
                if len(out) >= MAX_AFFECTED:
                    return tuple(out)
    return tuple(out)


def _cpe_match(entry: Any) -> Affected | None:
    if not isinstance(entry, dict) or entry.get("vulnerable") is not True:
        return None
    name = parse_cpe(entry.get("criteria"))
    if name is None:
        return None
    part, vendor, product, version = name

    def bound(key: str) -> str | None:
        return _text(entry.get(key), MAX_VERSION)

    return Affected(part, vendor, product, version, bound("versionStartIncluding"), bound("versionStartExcluding"),
                    bound("versionEndIncluding"), bound("versionEndExcluding"))


def parse_cpe(text: Any) -> tuple[str, str, str, str] | None:
    """A CPE 2.3 formatted name's part, vendor, product and version; None when it is not one."""
    if not isinstance(text, str) or len(text) > 500 or not text.startswith("cpe:2.3:"):
        return None
    fields: list[str] = []
    current: list[str] = []
    escaped = False
    for char in text:
        if escaped:
            current.append(char)
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == ":":
            fields.append("".join(current))
            current = []
        else:
            current.append(char)
    fields.append("".join(current))
    if len(fields) != 13 or fields[2] not in ("a", "o", "h"):
        return None
    vendor, product, version = (value.lower()[:MAX_FIELD] for value in fields[3:6])
    if vendor in ("", "*", "-") or product in ("", "*", "-"):
        return None
    return fields[2], vendor, product, version[:MAX_VERSION] or "*"


# -- versions --------------------------------------------------------------------------
_VERSION_PREFIX = re.compile(r"^(?:firmware|version|ver\.?|rev\.?|release|fw|v|r)\s*(?=\d)")
_VERSION_TOKEN = re.compile(r"\d{1,9}|[a-z]{1,16}")

VersionKey = tuple[tuple[int, int | str], ...]


def version_key(text: str | None) -> VersionKey | None:
    """A version as something to compare: "V4.2.3", "rev 33.11" and "4.2.3" read alike; None if it is not one.

    Numbers compare as numbers, and a missing part counts as 0, so 4.2 is
    4.2.0. A word ("sp1", "b") sorts after any number in the same place.
    """
    if not text:
        return None
    value = _VERSION_PREFIX.sub("", text.strip().lower()[:MAX_VERSION])
    if not value or not value[0].isdigit():
        return None
    tokens = _VERSION_TOKEN.findall(value)[:12]
    return tuple((0, int(token)) if token.isdigit() else (1, token) for token in tokens)


def compare(a: VersionKey, b: VersionKey) -> int:
    width = max(len(a), len(b))
    pad: tuple[int, int | str] = (0, 0)
    for left, right in zip(a + (pad,) * (width - len(a)), b + (pad,) * (width - len(b)), strict=True):
        if left != right:
            return -1 if _order(left) < _order(right) else 1
    return 0


def _order(token: tuple[int, int | str]) -> tuple[int, int, str]:
    kind, value = token
    return (kind, value, "") if isinstance(value, int) else (kind, 0, value)


def affects(affected: Affected, firmware: str | None) -> bool | None:
    """Whether this firmware is among the affected versions; None when that cannot be told."""
    if not affected.bounded:
        return True
    have = version_key(firmware)
    if have is None:
        return None
    if affected.version not in ("*", "-"):
        exact = version_key(affected.version)
        return None if exact is None else compare(have, exact) == 0
    # Each bound, and the sides of it (-1 below, 0 on it, 1 above) the firmware may be on.
    checks: tuple[tuple[str | None, frozenset[int]], ...] = (
        (affected.start_including, frozenset({0, 1})), (affected.start_excluding, frozenset({1})),
        (affected.end_including, frozenset({-1, 0})), (affected.end_excluding, frozenset({-1})))
    for bound, sides in checks:
        if bound is None:
            continue
        limit = version_key(bound)
        if limit is None:
            return None
        if compare(have, limit) not in sides:
            return False
    return True


# -- devices as advisories name them ---------------------------------------------------------
@dataclass(frozen=True, slots=True)
class Product:
    """A device as advisories name it."""

    vendors: frozenset[str]  # CPE vendor names
    names: frozenset[str]  # a CPE product name matches when it holds one of these as a whole part
    label: str  # how the analyst reads it: "Siemens SIMATIC S7-1200, CPU 1214C"
    model: str | None = None  # for families whose advisories also name models one by one
    model_pattern: str | None = None


_VENDORS: tuple[tuple[str, frozenset[str]], ...] = (
    ("siemens", frozenset({"siemens"})),
    ("rockwell", frozenset({"rockwellautomation", "rockwell_automation", "allen-bradley"})),
    ("allen-bradley", frozenset({"rockwellautomation", "rockwell_automation", "allen-bradley"})),
    ("schneider", frozenset({"schneider-electric", "schneider_electric", "schneiderelectric"})),
    ("telemecanique", frozenset({"schneider-electric", "schneider_electric"})),
    ("modicon", frozenset({"schneider-electric", "schneider_electric"})),
    ("mitsubishi", frozenset({"mitsubishielectric", "mitsubishi_electric", "mitsubishi"})),
    ("phoenix contact", frozenset({"phoenixcontact", "phoenix_contact"})),
    ("general electric", frozenset({"ge"})),
    ("omron", frozenset({"omron"})),
)
_CORPORATE = re.compile(r"\b(?:inc|ltd|llc|gmbh|ag|se|sa|co|corp|corporation|company|limited)\b\.?")


def vendor_names(vendor: str | None) -> frozenset[str]:
    """The names CPE uses for a vendor as a device states it."""
    if not vendor:
        return frozenset()
    lowered = vendor.strip().lower()[:MAX_FIELD]
    for key, names in _VENDORS:
        if key in lowered:
            return names
    if lowered.startswith("cip vendor"):
        return frozenset()  # a vendor id nobody named: nothing to look up
    words = re.findall(r"[a-z0-9]+", _CORPORATE.sub(" ", lowered))
    if not words:
        return frozenset()
    return frozenset({"".join(words), "_".join(words), "-".join(words)})


def _compact(product: str) -> str:
    """A product as one CPE-like word: lower case, a revision after "/" dropped, spaces gone."""
    head = product.split("/")[0].strip().lower()
    return re.sub(r"[^a-z0-9._-]+", "", head.replace(" ", ""))


def product_of(vendor: str | None, product: str | None) -> Product | None:
    """The names advisories use for a device, from what it says about itself; None when it says too little."""
    vendors = vendor_names(vendor)
    if not vendors or not product:
        return None
    text = product.strip()[:MAX_FIELD]
    upper = text.upper()
    compact = _compact(text)
    names = {compact} if len(compact) >= 4 else set()
    maker = sorted(vendors)[0]

    if maker == "siemens":
        found = re.match(r"6ES7\s*([2345])(\d)(\d)", upper)
        if found:
            family, second, third = found.groups()
            if family == "2" and second == "1":
                return Product(vendors, frozenset(names | {"s7-1200"}), f"Siemens SIMATIC S7-1200, CPU 121{third}C",
                               f"121{third}c", r"12\d\dc")
            if family == "5" and second == "1":
                return Product(vendors, frozenset(names | {"s7-1500"}), f"Siemens SIMATIC S7-1500, CPU 151{third}",
                               f"151{third}", r"15\d\d")
            if family == "3" and second == "1":
                return Product(vendors, frozenset(names | {"s7-300"}), f"Siemens SIMATIC S7-300, CPU 31{third}",
                               f"31{third}", r"3\d\d")
            if family == "4" and second == "1":
                return Product(vendors, frozenset(names | {"s7-400"}), f"Siemens SIMATIC S7-400, CPU 41{third}",
                               f"41{third}", r"4\d\d")
    elif "rockwellautomation" in vendors:
        series = re.search(r"LOGIX\s*55(\d)\d", upper) or re.match(r"1756-L(\d)", upper)
        if series:
            return Product(vendors, frozenset(names | {f"controllogix_55{series[1]}0"}),
                           f"Rockwell ControlLogix 55{series[1]}0 ({text})")
        series = re.match(r"5069-L(\d)", upper)
        if series:
            return Product(vendors, frozenset(names | {f"compactlogix_5{series[1]}80"}),
                           f"Rockwell CompactLogix 5{series[1]}80 ({text})")
    elif "schneider-electric" in vendors:
        for pattern, family in ((r"BMX\s*P34", "m340"), (r"BME\s*P58", "m580"), (r"BMX\s*P58", "m580"),
                                (r"TM221", "m221"), (r"TM241", "m241"), (r"TM251", "m251"), (r"TM258", "m258")):
            if re.match(pattern, upper):
                return Product(vendors, frozenset(names | {f"modicon_{family}"}),
                               f"Schneider Electric Modicon {family.upper()} ({text})")
    if not names:
        return None
    return Product(vendors, frozenset(names), f"{vendor} {text}".strip())


def _holds(cpe_product: str, name: str) -> bool:
    """Whether a CPE product name holds `name` as a whole part, between start, end, "_" or "-"."""
    start = cpe_product.find(name)
    while start >= 0:
        end = start + len(name)
        if (start == 0 or cpe_product[start - 1] in "_-") and (end == len(cpe_product) or cpe_product[end] in "_-"):
            return True
        start = cpe_product.find(name, start + 1)
    return False


def names_product(product: Product, affected: Affected) -> bool:
    """Whether an advisory's CPE names this device: its vendor, a family or model name, not another model."""
    if affected.vendor not in product.vendors:
        return False
    found = next((name for name in sorted(product.names, key=len, reverse=True) if _holds(affected.product, name)),
                 None)
    if found is None:
        return False
    if product.model and product.model_pattern:
        rest = affected.product.replace(found, " ")
        models = set(re.findall(rf"(?<![0-9a-z]){product.model_pattern}(?![0-9])", rest))
        if models and product.model not in models:
            return False  # the advisory lists models one by one, and this one is not among them
    return True


@dataclass(frozen=True, slots=True)
class Match:
    cve: str
    confidence: Confidence
    why: str


def match(product: Product, firmware: str | None, entries: Iterable[tuple[str, Affected]]) -> dict[str, Match]:
    """The advisories that name this device, the strongest reason for each."""
    found: dict[str, Match] = {}
    for cve, affected in entries:
        if not names_product(product, affected):
            continue
        verdict = affects(affected, firmware)
        if verdict is False:
            continue
        if verdict is True:
            why = (f"every version of {affected.product} is affected" if not affected.bounded
                   else f"firmware {firmware} is in the affected range: {affected.versions()}")
            found[cve] = Match(cve, Confidence.AFFECTED, why)
        elif cve not in found:
            known = f"firmware {firmware} cannot be compared" if firmware else "the firmware is not known"
            found[cve] = Match(cve, Confidence.CHECK, f"{known}; affected: {affected.versions()} of {affected.product}")
    return found


def entries_of(advisories: Iterable[Advisory]) -> list[tuple[str, Affected]]:
    return [(advisory.cve, affected) for advisory in advisories for affected in advisory.affected]


def by_vendor(entries: Iterable[tuple[str, Affected]]) -> Mapping[str, list[tuple[str, Affected]]]:
    out: dict[str, list[tuple[str, Affected]]] = {}
    for cve, affected in entries:
        out.setdefault(affected.vendor, []).append((cve, affected))
    return out


# -- a practice feed for the lab ---------------------------------------------------------------
PRACTICE_NOTE = "Practice advisory for the pyscan lab, made up for the exercise: not a real vulnerability."


def practice_feed(now: str) -> bytes:
    """An NVD JSON 2.0 file naming the lab's two controllers, gzipped as the NVD ships them.

    Its CVE numbers are in the year 0000, which no real CVE uses, and each one
    says it is practice. One names the Modicon M340's firmware below 3.2 (the
    lab's runs 3.1); one names every ControlLogix 5580 and is listed as
    exploited, as CISA would list it; one names an S7-1200 the lab does not have.
    """

    def record(number: str, summary: str, score: float, vector: str, criteria: str, *, exploited: bool = False,
               **bounds: str) -> dict[str, Any]:
        listed = {"cisaExploitAdd": now[:10], "cisaActionDue": now[:10],
                  "cisaRequiredAction": "Practice: isolate the controller from the network and apply the vendor's "
                                        "mitigations.",
                  "cisaVulnerabilityName": "Practice ControlLogix mode change"} if exploited else {}
        return {"cve": {
            "id": f"CVE-0000-{number}", "sourceIdentifier": "lab@pyscan", "published": now, "lastModified": now,
            "vulnStatus": "Analyzed", **listed,
            "descriptions": [{"lang": "en", "value": f"{PRACTICE_NOTE} {summary}"}],
            "metrics": {"cvssMetricV31": [{"source": "lab@pyscan", "type": "Primary", "cvssData": {
                "version": "3.1", "vectorString": vector, "baseScore": score,
                "baseSeverity": severity_of(score)}}]},
            "configurations": [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [
                {"vulnerable": True, "criteria": criteria, "matchCriteriaId": f"lab-{number}", **bounds}]}]}],
            "references": [{"url": "https://github.com/Zoel-Manchon/pyscan#known-vulnerabilities", "source": "lab"}],
        }}

    data = {"resultsPerPage": 3, "startIndex": 0, "totalResults": 3, "format": "NVD_CVE", "version": "2.0",
            "timestamp": now, "vulnerabilities": [
                record("0340", "A crafted Modbus write can stop the controller's program.", 7.5,
                       "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
                       "cpe:2.3:o:schneider-electric:modicon_m340_firmware:*:*:*:*:*:*:*:*",
                       versionEndExcluding="3.2"),
                record("5580", "An unauthenticated CIP request can change the controller's mode.", 9.8,
                       "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                       "cpe:2.3:o:rockwellautomation:controllogix_5580_firmware:*:*:*:*:*:*:*:*", exploited=True),
                record("1200", "A device this plant does not have, so it matches nothing.", 5.3,
                       "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                       "cpe:2.3:o:siemens:simatic_s7-1200_cpu_firmware:*:*:*:*:*:*:*:*",
                       versionEndExcluding="4.5"),
            ]}
    return gzip.compress(json.dumps(data).encode("utf-8"), mtime=0)
