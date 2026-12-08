"""Advisories against the inventory: reading NVD and KEV files, versions, products, and the match.

Every file here is built in code from the field layouts the NVD's CVE JSON 2.0
schema and CISA's KEV catalog schema give; nothing is downloaded.
"""

from __future__ import annotations

import contextlib
import gzip
import json
import random
from typing import Any

import pytest

from pyscan.domain import ot_traffic
from pyscan.domain import vulns as v
from pyscan.domain.vulns import Affected, Confidence, FeedError


# -- files built from the schemas ----------------------------------------------------------
def cpe_match(criteria: str, vulnerable: bool = True, **bounds: str) -> dict[str, Any]:
    return {"vulnerable": vulnerable, "criteria": criteria, "matchCriteriaId": "00000000-0000-0000-0000-000000000000",
            **bounds}


def nvd_record(cve: str = "CVE-2024-12345", *, matches: list[dict[str, Any]] | None = None,
               modified: str = "2024-05-02T10:00:00.000", **extra: Any) -> dict[str, Any]:
    record: dict[str, Any] = {
        "id": cve, "sourceIdentifier": "psirt@example.com", "published": "2024-05-01T10:00:00.000",
        "lastModified": modified, "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "es", "value": "Una descripcion."}, {"lang": "en", "value": "A description."}],
        "metrics": {"cvssMetricV31": [{"source": "nvd@nist.gov", "type": "Primary", "cvssData": {
            "version": "3.1", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "baseScore": 9.8,
            "baseSeverity": "CRITICAL"}, "exploitabilityScore": 3.9, "impactScore": 5.9}]},
        "weaknesses": [{"source": "nvd@nist.gov", "type": "Primary",
                        "description": [{"lang": "en", "value": "CWE-306"}]}],
        "configurations": [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": matches or [
            cpe_match("cpe:2.3:o:siemens:simatic_s7-1200_cpu_firmware:*:*:*:*:*:*:*:*", versionEndExcluding="4.5")]}]}],
        "references": [{"url": "https://cert-portal.example.com/ssa-1.html", "source": "psirt@example.com"}],
    }
    record.update(extra)
    return {"cve": record}


def nvd_file(*records: dict[str, Any]) -> dict[str, Any]:
    return {"resultsPerPage": len(records), "startIndex": 0, "totalResults": len(records), "format": "NVD_CVE",
            "version": "2.0", "timestamp": "2024-05-03T00:00:00.000", "vulnerabilities": list(records)}


def kev_entry(cve: str = "CVE-2024-12345", **extra: Any) -> dict[str, Any]:
    return {"cveID": cve, "vendorProject": "Siemens", "product": "SIMATIC S7-1200",
            "vulnerabilityName": "Siemens SIMATIC S7-1200 Missing Authentication", "dateAdded": "2024-06-01",
            "shortDescription": "...", "requiredAction": "Apply mitigations per vendor instructions.",
            "dueDate": "2024-06-22", "knownRansomwareCampaignUse": "Unknown", "notes": "", "cwes": ["CWE-306"],
            **extra}


def kev_file(*entries: dict[str, Any]) -> dict[str, Any]:
    return {"title": "CISA Catalog of Known Exploited Vulnerabilities", "catalogVersion": "2024.06.01",
            "dateReleased": "2024-06-01T00:00:00.000Z", "count": len(entries), "vulnerabilities": list(entries)}


def as_bytes(data: Any, *, gz: bool = False) -> bytes:
    raw = json.dumps(data).encode("utf-8")
    return gzip.compress(raw) if gz else raw


# -- reading files ---------------------------------------------------------------------------
def test_an_nvd_record_is_read_field_by_field() -> None:
    feed = v.read_feed(v.decode(as_bytes(nvd_file(nvd_record()), gz=True)))
    assert feed.kind == "nvd" and feed.skipped == 0 and feed.newest == "2024-05-02T10:00:00.000"
    (advisory,) = feed.advisories
    assert advisory.cve == "CVE-2024-12345" and advisory.summary == "A description."
    assert (advisory.score, advisory.severity, advisory.cvss) == (9.8, "CRITICAL", "3.1")
    assert advisory.vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert advisory.references == ("https://cert-portal.example.com/ssa-1.html",)
    assert advisory.affected == (Affected("o", "siemens", "simatic_s7-1200_cpu_firmware", "*", end_excluding="4.5"),)
    assert advisory.kev is None


def test_the_score_prefers_cvss_31_then_40_then_30_then_2() -> None:
    v2 = {"cvssMetricV2": [{"source": "nvd", "type": "Primary", "baseSeverity": "MEDIUM",
                            "cvssData": {"version": "2.0", "vectorString": "AV:N/AC:L/Au:N/C:P/I:N/A:N",
                                         "baseScore": 5.0}}]}
    v40 = {"cvssMetricV40": [{"source": "x", "type": "Secondary",
                              "cvssData": {"version": "4.0", "baseScore": 8.7, "baseSeverity": "HIGH"}}]}
    only_v2 = v.read_feed(nvd_file(nvd_record(metrics=v2))).advisories[0]
    assert (only_v2.score, only_v2.severity, only_v2.cvss) == (5.0, "MEDIUM", "2.0")
    both = v.read_feed(nvd_file(nvd_record(metrics={**v2, **v40}))).advisories[0]
    assert (both.score, both.cvss) == (8.7, "4.0")
    # A score with no band is given the band; a score out of range is not a score.
    banded = v.read_feed(nvd_file(nvd_record(metrics={"cvssMetricV30": [{"cvssData": {"baseScore": 7.2}}]})))
    assert banded.advisories[0].severity == "HIGH"
    wild = v.read_feed(nvd_file(nvd_record(metrics={"cvssMetricV31": [{"cvssData": {"baseScore": 11}}]})))
    assert wild.advisories[0].score is None
    assert [v.severity_of(s) for s in (9.0, 7.0, 4.0, 0.1, 0.0)] == ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"]


def test_only_vulnerable_cpes_of_plain_nodes_count() -> None:
    record = nvd_record(configurations=[
        {"operator": "AND", "nodes": [
            {"operator": "OR", "negate": False, "cpeMatch": [
                cpe_match("cpe:2.3:o:siemens:simatic_s7-1500_cpu_firmware:*:*:*:*:*:*:*:*",
                          versionStartIncluding="2.0", versionEndIncluding="2.9.4"),
                cpe_match("cpe:2.3:o:siemens:simatic_s7-1500_cpu_firmware:*:*:*:*:*:*:*:*",
                          versionStartIncluding="2.0", versionEndIncluding="2.9.4")]},  # repeated: kept once
            {"operator": "OR", "negate": False, "cpeMatch": [
                cpe_match("cpe:2.3:h:siemens:simatic_s7-1500_cpu_1511-1_pn:-:*:*:*:*:*:*:*", vulnerable=False)]},
            {"operator": "OR", "negate": True, "cpeMatch": [
                cpe_match("cpe:2.3:o:siemens:simatic_s7-1500_cpu_firmware:3.0:*:*:*:*:*:*:*")]},
        ]},
        "not a configuration", {"nodes": "nor this"}, {"nodes": [{"cpeMatch": [42, {"vulnerable": True}]}]},
    ])
    (advisory,) = v.read_feed(nvd_file(record)).advisories
    assert advisory.affected == (Affected("o", "siemens", "simatic_s7-1500_cpu_firmware", "*", "2.0", None, "2.9.4"),)
    assert advisory.affected[0].versions() == "from 2.0 up to 2.9.4"


def test_nvd_repeats_the_kev_listing_and_a_rejected_cve_is_withdrawn() -> None:
    listed = nvd_record("CVE-2024-0001", cisaExploitAdd="2024-06-01", cisaActionDue="2024-06-22",
                        cisaRequiredAction="Apply mitigations.", cisaVulnerabilityName="Something bad")
    rejected = nvd_record("CVE-2024-0002", vulnStatus="Rejected")
    feed = v.read_feed(nvd_file(listed, rejected))
    assert feed.rejected == ["CVE-2024-0002"]
    kev = feed.advisories[0].kev
    assert kev is not None and (kev.added, kev.due, kev.name) == ("2024-06-01", "2024-06-22", "Something bad")


def test_the_kev_catalog_is_read() -> None:
    feed = v.read_feed(v.decode(as_bytes(kev_file(kev_entry(), kev_entry("CVE-23-9"), {"cveID": 7}, "x"))))
    assert feed.kind == "kev" and feed.skipped == 3 and feed.items == 1 and feed.newest == "2024-06-01"
    (entry,) = feed.known_exploited
    assert (entry.cve, entry.due, entry.ransomware) == ("CVE-2024-12345", "2024-06-22", "Unknown")


def test_a_reference_is_kept_only_as_an_http_link() -> None:
    references = [{"url": "javascript:alert(1)"}, {"url": "https://ok.example/a"}, {"url": "https://ok.example/a"},
                  {"url": "http://also.example/b c"}, {"url": "https://" + "a" * 600}, {"url": 5}, "nope"]
    references += [{"url": f"https://ok.example/{n}"} for n in range(30)]
    advisory = v.read_feed(nvd_file(nvd_record(references=references))).advisories[0]
    assert advisory.references[0] == "https://ok.example/a"
    assert len(advisory.references) == v.MAX_REFERENCES
    assert all(u.startswith("https://ok.") for u in advisory.references)


@pytest.mark.parametrize(("data", "words"), [
    ({"CVE_Items": []}, "NVD 1.1"),
    ({"something": "else"}, "neither"),
    ([1, 2, 3], "neither"),
    ({"vulnerabilities": [{"neither": 1}]}, "neither"),
])
def test_a_file_that_is_not_a_feed_is_refused_in_words(data: Any, words: str) -> None:
    with pytest.raises(FeedError, match=words):
        v.read_feed(data)


def test_garbled_records_are_counted_not_raised() -> None:
    feed = v.read_feed(nvd_file(nvd_record(), {"cve": {"id": "CVE-NOPE"}}, {"cve": {"id": "CVE-2024-1111"}},
                                {"cve": "x"}, None, nvd_record("CVE-2024-22222", descriptions="x", metrics=[],
                                                               references={}, configurations=None)))
    assert [a.cve for a in feed.advisories] == ["CVE-2024-12345", "CVE-2024-22222"] and feed.skipped == 4
    assert feed.advisories[1].summary == "" and feed.advisories[1].affected == ()


def test_decoding_refuses_what_is_not_json_or_too_big() -> None:
    assert v.decode("﻿{\"a\": 1}".encode()) == {"a": 1}
    with pytest.raises(FeedError, match="not JSON"):
        v.decode(b"\xff\xfe garbage")
    with pytest.raises(FeedError, match="not JSON"):
        v.decode(b"[" * 100_000)
    with pytest.raises(FeedError, match="larger than"):
        v.decode(b"{}" * 10, limit=8)
    bomb = gzip.compress(b" " * 5_000_000)  # a few KiB that unpack to 5 MB
    with pytest.raises(FeedError, match="Unpacked"):
        v.decode(bomb, limit=1_000_000)
    with pytest.raises(FeedError, match="cannot be unpacked"):
        v.decode(b"\x1f\x8b\x08\x00" + b"\x00" * 6 + b"not deflate")
    with pytest.raises(FeedError):
        v.decode(gzip.compress(as_bytes(nvd_file(nvd_record())))[:40])  # cut short


# -- CPE names and versions ------------------------------------------------------------------
def test_a_cpe_name_is_split_on_unescaped_colons() -> None:
    assert v.parse_cpe("cpe:2.3:o:siemens:simatic_s7-1200_cpu_firmware:4.2:*:*:*:*:*:*:*") == (
        "o", "siemens", "simatic_s7-1200_cpu_firmware", "4.2")
    assert v.parse_cpe(r"cpe:2.3:a:vendor:pro\:duct:1\.0:*:*:*:*:*:*:*") == ("a", "vendor", "pro:duct", "1.0")
    for bad in (None, 5, "cpe:/o:siemens:x", "cpe:2.3:x:siemens:p:1:*:*:*:*:*:*:*", "cpe:2.3:o:*:p:1:*:*:*:*:*:*:*",
                "cpe:2.3:o:siemens:-:1:*:*:*:*:*:*:*", "cpe:2.3:o:siemens:p", "cpe:2.3:" + "a:" * 300):
        assert v.parse_cpe(bad) is None


def test_versions_read_alike_and_compare_as_numbers() -> None:
    key = v.version_key
    assert key("V4.2.3") == key("4.2.3") == key("firmware 4.2.3") == ((0, 4), (0, 2), (0, 3))
    assert key("rev 33.11") == key("33.011")
    assert v.compare(key("4.2") or (), key("4.2.0") or ()) == 0  # type: ignore[arg-type]
    assert v.compare(key("4.10") or (), key("4.9") or ()) == 1  # type: ignore[arg-type]
    assert v.compare(key("2.9") or (), key("2.9.sp1") or ()) == -1  # type: ignore[arg-type]
    assert v.compare(key("2.9.b") or (), key("2.9.a") or ()) == 1  # type: ignore[arg-type]
    for nothing in (None, "", "unknown", "-", "V", "x1.0"):
        assert key(nothing) is None


@pytest.mark.parametrize(("affected", "firmware", "verdict"), [
    (Affected("o", "s", "p"), None, True),
    (Affected("o", "s", "p", "-"), "1.0", True),
    (Affected("o", "s", "p", "4.2.3"), "V4.2.3", True),
    (Affected("o", "s", "p", "4.2.3"), "V4.2.4", False),
    (Affected("o", "s", "p", "beta"), "4.2.4", None),
    (Affected("o", "s", "p", end_excluding="4.5"), "V4.4.9", True),
    (Affected("o", "s", "p", end_excluding="4.5"), "V4.5", False),
    (Affected("o", "s", "p", end_including="4.5"), "V4.5.0", True),
    (Affected("o", "s", "p", start_including="2.0", end_including="2.9"), "1.8", False),
    (Affected("o", "s", "p", start_excluding="2.0"), "2.0", False),
    (Affected("o", "s", "p", start_excluding="2.0"), "2.0.1", True),
    (Affected("o", "s", "p", end_excluding="4.5"), None, None),
    (Affected("o", "s", "p", end_excluding="4.5"), "unknown", None),
    (Affected("o", "s", "p", end_excluding="latest"), "4.4", None),
])
def test_a_firmware_is_in_or_out_of_the_affected_range(affected: Affected, firmware: str | None,
                                                       verdict: bool | None) -> None:
    assert v.affects(affected, firmware) is verdict


def test_affected_versions_are_said_in_words() -> None:
    assert Affected("o", "s", "p").versions() == "every version"
    assert Affected("o", "s", "p", "3.1").versions() == "version 3.1"
    assert Affected("o", "s", "p", start_excluding="1", end_excluding="2").versions() == "after 1 before 2"


# -- devices as advisories name them ---------------------------------------------------------------
@pytest.mark.parametrize(("vendor", "product", "names", "model"), [
    ("Siemens", "6ES7 214-1AG40-0XB0", "s7-1200", "1214c"),
    ("Siemens", "6ES7 515-2AM01-0AB0", "s7-1500", "1515"),
    ("Siemens", "6ES7315-2EH14-0AB0", "s7-300", "315"),
    ("Siemens", "6ES7 416-3XR05-0AB0", "s7-400", "416"),
    ("Rockwell Automation/Allen-Bradley", "1756-L83E/B", "controllogix_5580", None),
    ("Rockwell Automation/Allen-Bradley", "1756-L71 LOGIX5571", "controllogix_5570", None),
    ("Allen-Bradley", "5069-L320ER", "compactlogix_5380", None),
    ("Schneider Electric", "BMX P34 2020", "modicon_m340", None),
    ("Schneider Electric", "BME P58 2040", "modicon_m580", None),
    ("Schneider Electric", "TM221CE16R", "modicon_m221", None),
])
def test_a_device_is_read_as_its_family(vendor: str, product: str, names: str, model: str | None) -> None:
    found = v.product_of(vendor, product)
    assert found is not None and names in found.names and found.model == model


def test_a_device_with_no_family_keeps_its_own_name() -> None:
    found = v.product_of("Phoenix Contact GmbH & Co. KG", "AXC F 2152")
    assert found is not None and found.vendors == {"phoenixcontact", "phoenix_contact"}
    assert found.names == {"axcf2152"}
    acme = v.product_of("ACME Controls, Inc.", "RTU-500/v2")
    assert acme is not None and acme.vendors == {"acmecontrols", "acme_controls", "acme-controls"}
    assert acme.names == {"rtu-500"}
    assert v.product_of("Siemens", "6ES7 521-1BL00-0AB0") is not None  # a module, not a CPU: by its own name
    for vendor, product in (("CIP vendor 1234", "Thing"), (None, "x"), ("Siemens", None), ("Inc.", "Thing"),
                            ("Acme", "ab")):
        assert v.product_of(vendor, product) is None


def test_a_model_named_one_by_one_must_be_this_one() -> None:
    cpu_1214c = v.product_of("Siemens", "6ES7 214-1AG40-0XB0")
    assert cpu_1214c is not None

    def names(cpe_product: str, vendor: str = "siemens") -> bool:
        return v.names_product(cpu_1214c, Affected("o", vendor, cpe_product))

    assert names("simatic_s7-1200_cpu_firmware")
    assert names("simatic_s7-1200_cpu_1214c_firmware")
    assert not names("simatic_s7-1200_cpu_1211c_firmware")
    assert not names("simatic_s7-12000_firmware")  # a different word
    assert not names("simatic_s7-1500_cpu_firmware")
    assert not names("simatic_s7-1200_cpu_firmware", vendor="notsiemens")


def test_the_match_gives_its_reasons_and_the_strongest_wins() -> None:
    product = v.product_of("Siemens", "6ES7 214-1AG40-0XB0")
    assert product is not None
    entries = [
        ("CVE-1", Affected("o", "siemens", "simatic_s7-1200_cpu_firmware", end_excluding="4.5")),
        ("CVE-2", Affected("o", "siemens", "simatic_s7-1200_cpu_firmware", end_excluding="4.0")),
        ("CVE-3", Affected("h", "siemens", "simatic_s7-1200_cpu_1214c")),
        ("CVE-4", Affected("o", "siemens", "simatic_s7-1200_cpu_firmware", end_excluding="later")),
        ("CVE-4", Affected("o", "siemens", "simatic_s7-1200_cpu_firmware", end_excluding="4.5")),
        ("CVE-5", Affected("o", "siemens", "simatic_s7-1500_cpu_firmware")),
    ]
    found = v.match(product, "V4.2.3", entries)
    assert set(found) == {"CVE-1", "CVE-3", "CVE-4"}
    assert found["CVE-1"].confidence is Confidence.AFFECTED and "before 4.5" in found["CVE-1"].why
    assert "every version" in found["CVE-3"].why
    assert found["CVE-4"].confidence is Confidence.AFFECTED
    unknown = v.match(product, None, entries)
    assert unknown["CVE-1"].confidence is Confidence.CHECK and "not known" in unknown["CVE-1"].why
    assert unknown["CVE-3"].confidence is Confidence.AFFECTED
    assert v.match(product, "nonsense", entries[:1])["CVE-1"].why.startswith("firmware nonsense cannot be compared")
    grouped = v.by_vendor(entries)
    assert list(grouped) == ["siemens"] and len(grouped["siemens"]) == 6


def test_the_practice_feed_names_the_lab_controllers_and_says_it_is_practice() -> None:
    feed = v.read_feed(v.decode(v.practice_feed("2026-01-01T00:00:00.000")))
    assert all(a.cve.startswith("CVE-0000-") and v.PRACTICE_NOTE in a.summary for a in feed.advisories)
    entries = v.entries_of(feed.advisories)
    vendor, product, firmware = ot_traffic.PLC_IDENTITY
    m340 = v.product_of(vendor, product)
    line = ot_traffic.LINE_PLC_IDENTITY
    logix = v.product_of(line.vendor, line.product_name)
    assert m340 is not None and logix is not None
    assert set(v.match(m340, firmware, entries)) == {"CVE-0000-0340"}
    assert set(v.match(m340, "3.2", entries)) == set()
    assert set(v.match(logix, f"rev {line.revision}", entries)) == {"CVE-0000-5580"}
    assert next(a for a in feed.advisories if a.cve == "CVE-0000-5580").kev is not None


# -- fuzz: someone else's file never raises anything but FeedError --------------------------------
def _junk(rng: random.Random, depth: int = 0) -> Any:
    choice = rng.randrange(8 if depth < 4 else 5)
    if choice == 0:
        return None
    if choice == 1:
        return rng.choice([True, False, rng.randint(-10**12, 10**12), rng.random() * 1e6])
    if choice in (2, 3):
        return rng.choice(["", "CVE-2024-1", "cpe:2.3:o:a:b:1:*:*:*:*:*:*:*", "\x00‮", "x" * rng.randrange(300)])
    if choice == 4:
        return "".join(chr(rng.randrange(0x20, 0x2FFF)) for _ in range(rng.randrange(20)))
    if choice in (5, 6):
        keys = ["cve", "id", "metrics", "configurations", "nodes", "cpeMatch", "vulnerable", "criteria",
                "descriptions", "references", "url", "cveID", "published", "vulnStatus", "cvssData", "baseScore"]
        return {rng.choice(keys): _junk(rng, depth + 1) for _ in range(rng.randrange(6))}
    return [_junk(rng, depth + 1) for _ in range(rng.randrange(6))]


def _mutate(rng: random.Random, value: Any) -> Any:
    if isinstance(value, dict) and value:
        key = rng.choice(list(value))
        return {**value, key: _junk(rng) if rng.random() < 0.4 else _mutate(rng, value[key])}
    if isinstance(value, list) and value:
        index = rng.randrange(len(value))
        return [*value[:index], _junk(rng) if rng.random() < 0.4 else _mutate(rng, value[index]), *value[index + 1:]]
    return _junk(rng)


def test_random_and_mutated_feeds_never_crash() -> None:
    rng = random.Random(20261208)
    good_nvd = nvd_file(nvd_record(), nvd_record("CVE-2024-0002", cisaExploitAdd="2024-01-01"))
    good_kev = kev_file(kev_entry())
    product = v.product_of("Siemens", "6ES7 214-1AG40-0XB0")
    assert product is not None
    for _ in range(3000):
        data = rng.choice([_junk(rng), {"vulnerabilities": _junk(rng)}, _mutate(rng, good_nvd), _mutate(rng, good_kev)])
        try:
            feed = v.read_feed(data)
        except FeedError:
            continue
        for advisory in feed.advisories:
            v.match(product, rng.choice([None, "V4.2.3", "x", "9" * 40]), v.entries_of([advisory]))


def test_random_bytes_and_cut_files_never_crash() -> None:
    rng = random.Random(7)
    whole = as_bytes(nvd_file(nvd_record()))
    packed = gzip.compress(whole)
    for _ in range(400):
        sample = rng.choice([
            bytes(rng.randrange(256) for _ in range(rng.randrange(64))),
            whole[: rng.randrange(len(whole))],
            packed[: rng.randrange(len(packed))],
            b"\x1f\x8b" + bytes(rng.randrange(256) for _ in range(rng.randrange(64))),
        ])
        with contextlib.suppress(FeedError):
            v.read_feed(v.decode(sample))
