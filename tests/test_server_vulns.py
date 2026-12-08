"""Advisories in the console: importing feeds, the matches against the inventory, and the cve commands."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx2")

from fastapi.testclient import TestClient  # noqa: E402
from typer.testing import CliRunner  # noqa: E402

from pyscan.cli.main import app as cli  # noqa: E402
from pyscan.domain import ot_traffic  # noqa: E402
from pyscan.domain.inventory import Sighting  # noqa: E402
from pyscan.server import advisories as advisories_module  # noqa: E402
from pyscan.server.api import Console  # noqa: E402
from pyscan.server.config import Mode, ServerConfig  # noqa: E402
from pyscan.server.engine import Engine  # noqa: E402
from pyscan.server.store import SCHEMA_VERSION, Store  # noqa: E402
from tests.test_vulns import as_bytes, cpe_match, kev_entry, kev_file, nvd_file, nvd_record  # noqa: E402

PORT = 8753
BASE = f"http://127.0.0.1:{PORT}"
M340 = "10.10.30.21"
LOGIX = "10.10.30.22"
S7 = "10.10.30.40"


@pytest.fixture
def engine(tmp_path: Path) -> Iterator[Engine]:
    engine = Engine(ServerConfig(data_dir=tmp_path / "data", port=PORT, token="t0ken", mode=Mode.DESKTOP))
    try:
        yield engine
    finally:
        engine.close()


@pytest.fixture
def client(engine: Engine) -> Iterator[TestClient]:
    with TestClient(Console(engine), base_url=BASE) as client:
        client.headers["Authorization"] = f"Bearer {engine.config.token}"
        yield client


def see(store: Store, address: str, vendor: str | None, product: str | None, firmware: str | None) -> None:
    identity = {"vendor": vendor, "product": product, "firmware": firmware, "serial": None, "source": "test"}
    store.see_passive(Sighting(address, 1.0, 2.0, frozenset({"Modbus"}), frozenset(), "PLC", "serves Modbus",
                               identity=identity if vendor or product else None))


def lab_plant(store: Store) -> None:
    vendor, product, firmware = ot_traffic.PLC_IDENTITY
    see(store, M340, vendor, product, firmware)
    line = ot_traffic.LINE_PLC_IDENTITY
    see(store, LOGIX, line.vendor, line.product_name, f"rev {line.revision}")
    see(store, S7, "Siemens", "6ES7 214-1AG40-0XB0", None)
    see(store, "10.10.30.99", None, None, None)  # never said what it is


def upload(client: TestClient, data: bytes, name: str = "nvdcve-2.0-2024.json") -> Any:
    return client.put("/api/v1/advisories/import", params={"name": name}, content=data,
                      headers={"Content-Type": "application/octet-stream"})


def test_the_lab_practice_feed_names_the_lab_controllers(engine: Engine, client: TestClient) -> None:
    lab_plant(engine.store)
    imported = client.post("/api/v1/lab/advisories")
    assert imported.status_code == 201, imported.text
    assert imported.json()["items"] == 3 and imported.json()["added"] == 3
    found = client.get("/api/v1/vulnerabilities").json()
    by = {(m["address"], m["cve"]): m for m in found["matches"]}
    assert set(by) == {(M340, "CVE-0000-0340"), (LOGIX, "CVE-0000-5580"), (S7, "CVE-0000-1200")}
    # The exploited one first, then those known to be affected, then the ones to check.
    assert [m["cve"] for m in found["matches"]] == ["CVE-0000-5580", "CVE-0000-0340", "CVE-0000-1200"]
    assert by[(LOGIX, "CVE-0000-5580")]["exploited"] is True and by[(LOGIX, "CVE-0000-5580")]["score"] == 9.8
    assert by[(M340, "CVE-0000-0340")]["confidence"] == "affected"
    assert "3.1 is in the affected range: before 3.2" in by[(M340, "CVE-0000-0340")]["why"]
    assert by[(S7, "CVE-0000-1200")]["confidence"] == "check firmware"
    assert found["affected_devices"] == 3 and found["exploited"] == 1 and found["unidentified"] == 1
    assert {d["address"] for d in found["devices"]} == {M340, LOGIX, S7}
    only = client.get("/api/v1/vulnerabilities", params={"address": M340}).json()
    assert [m["cve"] for m in only["matches"]] == ["CVE-0000-0340"]
    elsewhere = client.get("/api/v1/vulnerabilities", params={"site": "plant-b"}).json()
    assert elsewhere["matches"] == [] and elsewhere["advisories"] == 3
    audit = client.get("/api/v1/audit").json()
    assert audit[0]["action"] == "advisories.import" and audit[0]["target"] == "pyscan lab practice feed"


def test_an_advisory_reads_back_with_its_listing_and_products(engine: Engine, client: TestClient) -> None:
    client.post("/api/v1/lab/advisories")
    advisory = client.get("/api/v1/advisories/cve-0000-5580")
    assert advisory.status_code == 200
    body = advisory.json()
    assert body["cve"] == "CVE-0000-5580" and body["exploited"] is True and body["kev_action"].startswith("Practice")
    assert body["products"] == [{"vendor": "rockwellautomation", "product": "controllogix_5580_firmware",
                                 "versions": "every version"}]
    assert body["references"] == ["https://github.com/Zoel-Manchon/pyscan#known-vulnerabilities"]
    assert client.get("/api/v1/advisories/CVE-2099-0001").status_code == 404
    status = client.get("/api/v1/advisories").json()
    assert (status["advisories"], status["known_exploited"], status["catalog"]) == (3, 1, 0)
    assert status["feeds"][0]["kind"] == "nvd" and status["feeds"][0]["name"] == "pyscan lab practice feed"


def test_a_newer_revision_wins_and_a_rejected_one_is_withdrawn(engine: Engine, client: TestClient) -> None:
    newer = nvd_record("CVE-2024-0001", modified="2024-06-01T00:00:00.000",
                       descriptions=[{"lang": "en", "value": "New"}])
    older = nvd_record("CVE-2024-0001", modified="2024-05-01T00:00:00.000",
                       descriptions=[{"lang": "en", "value": "Old"}])
    assert upload(client, as_bytes(nvd_file(newer), gz=True), "2024.json.gz").json()["added"] == 1
    again = upload(client, as_bytes(nvd_file(older, nvd_record("CVE-2024-0002"))), "2023.json").json()
    assert (again["added"], again["unchanged"]) == (1, 1)
    assert client.get("/api/v1/advisories/CVE-2024-0001").json()["summary"] == "New"
    gone = upload(client, as_bytes(nvd_file(nvd_record("CVE-2024-0002", vulnStatus="Rejected")))).json()
    assert gone["withdrawn"] == 1 and client.get("/api/v1/advisories/CVE-2024-0002").status_code == 404


def test_the_kev_catalog_marks_what_is_exploited(engine: Engine, client: TestClient) -> None:
    see(engine.store, S7, "Siemens", "6ES7 214-1AG40-0XB0", "V4.2.3")
    upload(client, as_bytes(nvd_file(nvd_record("CVE-2024-12345"))))
    assert client.get("/api/v1/vulnerabilities").json()["matches"][0]["exploited"] is False
    imported = upload(client, as_bytes(kev_file(kev_entry("CVE-2024-12345"), kev_entry("CVE-2023-0001"))), "kev.json")
    assert imported.status_code == 201 and imported.json()["kind"] == "kev" and imported.json()["added"] == 2
    (hit,) = client.get("/api/v1/vulnerabilities").json()["matches"]
    assert hit["exploited"] is True and hit["due"] == "2024-06-22" and hit["confidence"] == "affected"
    # NVD's own copy of the listing never overwrites the catalog's.
    upload(client, as_bytes(nvd_file(nvd_record("CVE-2024-12345", modified="2025-01-01T00:00:00.000",
                                                cisaExploitAdd="2020-01-01", cisaActionDue="2020-01-02"))))
    assert client.get("/api/v1/advisories/CVE-2024-12345").json()["kev_due"] == "2024-06-22"


def test_device_and_feed_text_stays_text(engine: Engine, client: TestClient) -> None:
    see(engine.store, "10.0.0.5", "Acme\x1b[31m", "RTU-500<script>", "1.0")
    record = nvd_record("CVE-2024-0007", matches=[cpe_match("cpe:2.3:o:acme:rtu-500\\<script\\>:*:*:*:*:*:*:*:*")],
                        descriptions=[{"lang": "en", "value": "<img src=x onerror=alert(1)>\x07"}],
                        references=[{"url": "javascript:alert(1)"}])
    upload(client, as_bytes(nvd_file(record)))
    advisory = client.get("/api/v1/advisories/CVE-2024-0007").json()
    assert "\x07" not in advisory["summary"] and advisory["references"] == []
    found = client.get("/api/v1/vulnerabilities").json()
    assert all("\x1b" not in m["device"] for m in found["matches"])


@pytest.mark.parametrize(("data", "words"), [
    (b"", "is empty"),
    (b"not json", "not JSON"),
    (json.dumps({"CVE_Items": []}).encode(), "NVD 1.1"),
    (json.dumps({"vulnerabilities": [{"cve": {"id": "nope"}}]}).encode(), "no advisory"),
])
def test_a_file_that_is_not_a_feed_is_refused_in_words(client: TestClient, data: bytes, words: str) -> None:
    refused = upload(client, data, "odd<b>.json")
    assert refused.status_code == 400 and words in refused.json()["detail"]
    assert client.get("/api/v1/advisories").json()["feeds"] == []


def test_a_page_cannot_send_more_than_the_limit(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(advisories_module, "MAX_UPLOAD", 100)
    refused = upload(client, b" " * 500)
    assert refused.status_code == 400 and "pyscan cve import" in refused.json()["detail"]


def test_the_schema_holds_advisories(tmp_path: Path) -> None:
    store = Store(tmp_path / "x.db")
    try:
        assert store.schema_version == SCHEMA_VERSION == 5
        assert store.advisory_counts() == {"advisories": 0, "known_exploited": 0, "catalog": 0}
    finally:
        store.close()


# -- the command line ------------------------------------------------------------------------
def test_the_cve_commands_import_and_list(tmp_path: Path) -> None:
    runner = CliRunner()
    data = tmp_path / "data"
    store = Store(data / "pyscan.db")
    lab_plant(store)
    store.close()
    nvd = tmp_path / "nvdcve-2.0-2024.json.gz"
    nvd.write_bytes(as_bytes(nvd_file(nvd_record("CVE-2024-12345"), {"cve": "garbled"}), gz=True))
    kev = tmp_path / "known_exploited_vulnerabilities.json"
    kev.write_bytes(as_bytes(kev_file(kev_entry("CVE-2024-12345"))))

    empty = runner.invoke(cli, ["cve", "list", "--data-dir", str(data)])
    assert empty.exit_code == 0 and "No advisories on file" in empty.output
    assert "Nothing imported yet" in runner.invoke(cli, ["cve", "status", "--data-dir", str(data)]).output

    imported = runner.invoke(cli, ["cve", "import", str(nvd), str(kev), "--data-dir", str(data)],
                             env={"COLUMNS": "200"})
    assert imported.exit_code == 0, imported.output
    assert "1 advisory (1 new" in imported.output and "1 item could not be read and was skipped" in imported.output
    assert "known-exploited catalog, 1 entry (1 new" in imported.output

    status = runner.invoke(cli, ["cve", "status", "--data-dir", str(data)], env={"COLUMNS": "200"})
    assert "1 advisory on file; 1 known to be exploited (1 from CISA's catalog)" in status.output
    assert "KEV catalog" in status.output

    listed = runner.invoke(cli, ["cve", "list", "--data-dir", str(data)], env={"COLUMNS": "200"})
    assert listed.exit_code == 0 and "CVE-2024-12345" in listed.output and S7 in listed.output
    assert "1 device has not said what it is, so no advisory can be matched to it" in listed.output
    exploited = runner.invoke(cli, ["cve", "list", "--exploited", "--site", "elsewhere", "--data-dir", str(data)])
    assert "No device here has said what it is yet." in exploited.output
    # The catalog lists the S7's advisory, so it stays under --exploited.
    only_known = runner.invoke(cli, ["cve", "list", "--exploited", "--data-dir", str(data)], env={"COLUMNS": "200"})
    assert "CVE-2024-12345" in only_known.output and "yes" in only_known.output


def test_the_cve_import_refuses_a_missing_or_odd_file(tmp_path: Path) -> None:
    runner = CliRunner()
    data = tmp_path / "data"
    missing = runner.invoke(cli, ["cve", "import", str(tmp_path / "nope.json"), "--data-dir", str(data)])
    assert missing.exit_code == 1 and "Cannot read" in missing.output
    odd = tmp_path / "odd.json"
    odd.write_text("[1, 2]", encoding="utf-8")
    refused = runner.invoke(cli, ["cve", "import", str(odd), "--data-dir", str(data)])
    assert refused.exit_code == 1 and "neither NVD CVE JSON 2.0 nor the CISA KEV catalog" in refused.output
