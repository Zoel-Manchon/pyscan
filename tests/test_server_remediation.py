"""Remediation tasks, compliance reports, outgoing webhooks and the CMDB export (enterprise M7)."""

from __future__ import annotations

import contextlib
import csv
import io
import json
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx2")

from fastapi.testclient import TestClient  # noqa: E402

from pyscan.domain.ot_detect import Alert, Severity  # noqa: E402
from pyscan.server import cmdb, compliance, webhooks  # noqa: E402
from pyscan.server.api import Console  # noqa: E402
from pyscan.server.config import Mode, ServerConfig  # noqa: E402
from pyscan.server.engine import Engine  # noqa: E402
from pyscan.server.errors import EngineError  # noqa: E402
from pyscan.server.events import EventBus  # noqa: E402
from pyscan.server.store import Actor, Store  # noqa: E402
from pyscan.server.tasks import TaskBook  # noqa: E402
from tests.test_server_accounts import BASE as SERVED_BASE  # noqa: E402
from tests.test_server_accounts import PORT as SERVED_PORT  # noqa: E402
from tests.test_server_accounts import as_key, make_user, quick_scrypt  # noqa: E402, F401
from tests.test_server_vulns import LOGIX, M340, lab_plant, see  # noqa: E402

PORT = 8756
BASE = f"http://127.0.0.1:{PORT}"
ANA = Actor("ana", "test")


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


def raise_alert(engine: Engine, summary: str = "Write to a PLC from an unknown host") -> int:
    alert = Alert(ts=1.0, severity=Severity.HIGH, src="10.10.30.9", dst=M340, protocol="Modbus/TCP",
                  summary=summary, technique="T0855", action="Check the host")
    return int(engine.store.add_alerts(None, [alert])[0]["id"])


# -- tasks --------------------------------------------------------------------------
def test_an_alarm_becomes_a_task_once_and_moves_through_its_states(engine: Engine, client: TestClient) -> None:
    alarm = raise_alert(engine)
    made = client.post("/api/v1/tasks", json={"source": "alert", "ref": str(alarm), "owner": " Ana  López ",
                                              "due": time.time() + 86_400, "note": "Seen on the night shift"})
    assert made.status_code == 201, made.text
    task = made.json()
    assert task["existing"] is False and task["state"] == "open" and task["owner"] == "Ana López"
    assert task["title"].startswith(f"Alarm {alarm}: Write to a PLC") and task["address"] == "10.10.30.9"
    assert [n["kind"] for n in task["notes"]] == ["comment"]
    again = client.post("/api/v1/tasks", json={"source": "alert", "ref": str(alarm)}).json()
    assert again["existing"] is True and again["id"] == task["id"]

    moved = client.patch(f"/api/v1/tasks/{task['id']}", json={"state": "in_progress", "owner": "Luis"}).json()
    assert moved["state"] == "in_progress" and moved["owner"] == "Luis"
    assert any(n["text"] == "State: open -> in progress" for n in moved["notes"])
    evidence = client.post(f"/api/v1/tasks/{task['id']}/notes", json={"kind": "evidence",
                                                                      "text": "Firewall rule 12 added"})
    assert evidence.status_code == 201 and evidence.json()["notes"][-1]["kind"] == "evidence"
    done = client.patch(f"/api/v1/tasks/{task['id']}", json={"state": "done"}).json()
    assert done["state"] == "done" and done["closed_by"]
    unchanged = client.patch(f"/api/v1/tasks/{task['id']}", json={"state": "done"}).json()
    assert len(unchanged["notes"]) == len(done["notes"])
    # A done task is history: the alarm may have a new one.
    fresh = client.post("/api/v1/tasks", json={"source": "alert", "ref": str(alarm)}).json()
    assert fresh["existing"] is False and fresh["id"] != task["id"]

    actions = [row["action"] for row in client.get("/api/v1/audit", params={"limit": 50}).json()]
    assert actions.count("task.create") == 2 and actions.count("task.update") == 2 and "task.evidence" in actions
    listing = client.get("/api/v1/tasks").json()
    assert listing["open"] == 1 and [t["state"] for t in listing["tasks"]] == ["open", "done"]
    assert client.get("/api/v1/tasks", params={"state": "done"}).json()["tasks"][0]["id"] == task["id"]
    assert client.get("/api/v1/tasks", params={"state": "nope"}).status_code == 400


def test_a_vulnerability_becomes_a_task_and_accepting_its_risk_needs_a_reason(
        engine: Engine, client: TestClient) -> None:
    lab_plant(engine.store)
    client.post("/api/v1/lab/advisories")
    ref = f"CVE-0000-5580@{LOGIX}"
    made = client.post("/api/v1/tasks", json={"source": "vulnerability", "ref": ref.lower()})
    assert made.status_code == 201, made.text
    task = made.json()
    assert task["title"] == f"CVE-0000-5580 on {LOGIX}" and task["source_ref"] == ref
    for bad, status in (("CVE-0000-5580@10.9.9.9", 404), ("CVE-2099-0001@" + LOGIX, 404), ("nonsense", 400)):
        assert client.post("/api/v1/tasks", json={"source": "vulnerability", "ref": bad}).status_code == status
    assert client.post("/api/v1/tasks", json={"source": "alert", "ref": "99999"}).status_code == 404
    assert client.post("/api/v1/tasks", json={"source": "alert", "ref": "x"}).status_code == 400
    assert client.post("/api/v1/tasks", json={"source": "manual"}).status_code == 400

    short = client.post(f"/api/v1/tasks/{task['id']}/accept-risk", json={"reason": "fine"})
    assert short.status_code == 400
    accepted = client.post(f"/api/v1/tasks/{task['id']}/accept-risk",
                           json={"reason": "Isolated cell, replaced next outage", "until": time.time() + 9e6})
    assert accepted.status_code == 200, accepted.text
    body = accepted.json()
    assert body["state"] == "accepted_risk" and body["notes"][-1]["kind"] == "risk"
    assert client.post(f"/api/v1/tasks/{task['id']}/accept-risk",
                       json={"reason": "Isolated cell, replaced next outage"}).status_code == 400
    assert client.patch(f"/api/v1/tasks/{task['id']}", json={"state": "accepted_risk"}).status_code == 400
    # The desktop operator holds every permission, so may reopen.
    assert client.patch(f"/api/v1/tasks/{task['id']}", json={"state": "open"}).json()["state"] == "open"
    audit = client.get("/api/v1/audit").json()
    assert any(row["action"] == "task.accept_risk" and row["detail"]["reason"].startswith("Isolated")
               for row in audit)


def test_an_analyst_works_tasks_and_only_a_manager_accepts_risk(tmp_path: Path) -> None:
    engine = Engine(ServerConfig(data_dir=tmp_path / "data", port=SERVED_PORT, token="launch-t0ken",
                                 mode=Mode.SERVER))
    try:
        with TestClient(Console(engine), base_url=SERVED_BASE) as admin:
            admin.headers["Authorization"] = f"Bearer {engine.config.token}"
            keys = {role: make_user(admin, engine, f"u-{role}", role)[1] for role in ("viewer", "operator",
                                                                                    "analyst")}
            alarm = raise_alert(engine)
            with TestClient(Console(engine), base_url=SERVED_BASE) as client:
                def call(role: str, method: str, path: str, body: Any = None) -> Any:
                    return client.request(method, path, json=body, headers=as_key(keys[role]))

                assert call("viewer", "GET", "/api/v1/tasks").status_code == 200
                assert call("operator", "POST", "/api/v1/tasks", {"source": "manual", "title": "x"}).status_code == 403
                made = call("analyst", "POST", "/api/v1/tasks", {"source": "alert", "ref": str(alarm)})
                assert made.status_code == 201
                task_id = made.json()["id"]
                assert call("analyst", "PATCH", f"/api/v1/tasks/{task_id}", {"state": "in_progress"}).status_code == 200
                reason = {"reason": "Compensating control in place"}
                assert call("analyst", "POST", f"/api/v1/tasks/{task_id}/accept-risk", reason).status_code == 403
                accepted = admin.post(f"/api/v1/tasks/{task_id}/accept-risk", json=reason)
                assert accepted.status_code == 200, accepted.text
                reopen = call("analyst", "PATCH", f"/api/v1/tasks/{task_id}", {"state": "open"})
                assert reopen.status_code == 400 and "administrator" in reopen.json()["detail"]
                assert admin.patch(f"/api/v1/tasks/{task_id}", json={"state": "open"}).status_code == 200
                assert call("viewer", "GET", "/api/v1/webhooks").status_code == 403
                assert call("viewer", "GET", "/api/v1/compliance/nis2").status_code == 200
    finally:
        engine.close()


def test_the_task_book_checks_every_field(engine: Engine) -> None:
    book = TaskBook(engine.store)
    store = engine.store
    made = book.create(store, source="manual", ref=None, title="Patch the HMI", owner=None, due=None, note=None,
                       actor=ANA)
    for changes in ({"state": "sideways"}, {"owner": "x" * 65}, {"due": "tomorrow"}, {"due": True},
                    {"due": -1}, {"title": "   "}, {"note": "n" * 4001}):
        with pytest.raises(EngineError):
            book.update(made["id"], changes, ANA)
    assert book.update(made["id"], {"title": "Patch the HMI", "owner": None, "due": None}, ANA)["notes"] == []
    changed = book.update(made["id"], {"title": "Patch HMI 2", "owner": "Eva", "due": 1.8e9, "note": "ok"}, ANA)
    assert [n["text"].split(":")[0] for n in changed["notes"]] == ["Title", "Owner", "Due", "ok"]
    for kind, text in (("rumour", "x"), ("comment", "   ")):
        with pytest.raises(EngineError):
            book.add_note(made["id"], kind, text, ANA)
    with pytest.raises(EngineError):
        book.create(store, source="email", ref=None, title=None, owner=None, due=None, note=None, actor=ANA)
    with pytest.raises(EngineError):
        book.create(store, source="alert", ref="0", title=None, owner=None, due=None, note=None, actor=ANA)
    for missing in (lambda: book.get(999), lambda: book.update(999, {}, ANA),
                    lambda: book.accept_risk(999, "a long enough reason", None, ANA),
                    lambda: book.add_note(999, "comment", "x", ANA)):
        with pytest.raises(Exception, match="no task 999"):
            missing()
    overdue = book.create(store, source="manual", ref=None, title="Late", owner=None, due=1000.0, note=None,
                          actor=ANA)
    assert overdue["overdue"] is True and book.listing(store)["overdue"] == 1


def test_device_text_in_a_task_is_made_inert(engine: Engine, client: TestClient) -> None:
    alarm = raise_alert(engine, summary="pwn\x1b[2J‮evil")
    task = client.post("/api/v1/tasks", json={"source": "alert", "ref": str(alarm)}).json()
    assert "\x1b" not in task["title"] and "‮" not in task["title"]


# -- compliance ---------------------------------------------------------------------
def statuses(report: dict[str, Any]) -> dict[str, str]:
    return {row["ref"]: row["status"] for row in report["requirements"]}


def test_an_empty_console_measures_nothing_and_claims_nothing(client: TestClient) -> None:
    for framework in ("iec62443", "nis2"):
        report = client.get(f"/api/v1/compliance/{framework}").json()
        assert report["totals"]["covered"] == 0, report
        assert set(statuses(report).values()) <= {"not_measured", "partial"}
    assert client.get("/api/v1/compliance/sox").status_code == 404


def test_what_cannot_be_seen_is_never_covered(engine: Engine, client: TestClient) -> None:
    lab_plant(engine.store)
    client.post("/api/v1/lab/advisories")
    for cve, address in (("CVE-0000-5580", LOGIX), ("CVE-0000-0340", M340), ("CVE-0000-1200", "10.10.30.40")):
        client.post("/api/v1/tasks", json={"source": "vulnerability", "ref": f"{cve}@{address}"})
    report = client.get("/api/v1/compliance/nis2").json()
    found = statuses(report)
    assert found["21(2)(e)"] == "covered"
    for ref in ("21(2)(d)", "21(2)(g)", "21(2)(h)", "21(2)(j)"):
        assert found[ref] == "not_measured"
    iec = statuses(client.get("/api/v1/compliance/iec62443").json())
    assert iec["SR 7.8"] == "partial"  # 3 of 4 identified is under 80%
    see(engine.store, "10.10.30.50", "Siemens", "S7-1500", "2.9")
    see(engine.store, "10.10.30.51", "Siemens", "S7-1500", "2.9")
    facts = engine.compliance_facts()
    assert statuses(compliance.assess("iec62443", facts))["SR 7.8"] == "partial"  # identified, but seen long ago
    facts["inventory"]["last_seen"] = time.time()
    assert statuses(compliance.assess("iec62443", facts))["SR 7.8"] == "covered"
    for ref in ("SR 1.1", "SR 3.2", "SR 4.1", "SR 5.2"):
        assert iec[ref] == "not_measured"


def test_monitoring_against_a_baseline_and_worked_alarms_count(engine: Engine) -> None:
    now = time.time()
    facts = engine.compliance_facts()
    facts["monitoring"].update(running=True, last=now, raised=10, worked=10)
    facts["baseline"]["sites_with_baseline"] = 1
    facts["forwarding"]["webhooks"] = 1
    facts["tasks"].update(total=2, done=1, accepted=1)
    facts["backups"].update(count=1, last=now - 10 * 86_400)
    iec = statuses(compliance.assess("iec62443", facts))
    nis = statuses(compliance.assess("nis2", facts))
    assert iec["SR 6.2"] == "covered" and nis["21(2)(b)"] == "covered"
    assert iec["SR 5.1"] == "partial" and iec["SR 7.3"] == "partial" and nis["21(2)(f)"] == "partial"
    facts["monitoring"].update(running=False, last=now - 5 * 86_400)
    assert statuses(compliance.assess("iec62443", facts))["SR 6.2"] == "partial"


def test_the_exports_escape_device_text(engine: Engine, client: TestClient) -> None:
    see(engine.store, "10.0.0.1", "<script>alert(1)</script>", "x|y", None)
    md = client.get("/api/v1/compliance/iec62443/export")
    assert md.status_code == 200 and md.headers["content-type"].startswith("text/markdown")
    assert "attachment" in md.headers["content-disposition"] and "| SR 7.8" in md.text
    page = client.get("/api/v1/compliance/nis2/export", params={"format": "html"})
    assert page.status_code == 200 and "<script" not in page.text and "default-src 'none'" in page.text
    assert "Not measured" in page.text
    report = compliance.assess("iec62443", engine.compliance_facts())
    report["sites"] = ["<b>|plant"]
    assert "&lt;b&gt;" in compliance.page(report) and "\\|plant" in compliance.markdown(report)
    assert client.get("/api/v1/audit").json()[0]["action"] == "compliance.export"


# -- the CMDB export ---------------------------------------------------------------------
def test_the_inventory_exports_as_json_and_as_a_spreadsheet_safe_csv(engine: Engine, client: TestClient) -> None:
    see(engine.store, "10.0.0.7", "=HYPERLINK(\"http://x\")", "PLC", "1.0")
    lab_plant(engine.store)
    exported = client.get("/api/v1/assets/export")
    assert exported.status_code == 200, exported.text
    doc = exported.json()
    assert doc["format"] == "pyscan-inventory" and doc["version"] == 1 and len(doc["devices"]) == 5
    back = cmdb.parse(exported.content)
    assert [d["address"] for d in back["devices"]] == [d["address"] for d in doc["devices"]]
    sheet = client.get("/api/v1/assets/export", params={"format": "csv"})
    assert sheet.headers["content-type"].startswith("text/csv")
    rows = list(csv.reader(io.StringIO(sheet.content.decode("utf-8-sig"))))
    assert rows[0] == list(cmdb.COLUMNS) and len(rows) == 6
    vendor = next(r for r in rows if r[0] == "10.0.0.7")[2]
    assert not vendor.startswith("=")
    assert client.get("/api/v1/audit").json()[0]["action"] == "assets.export"


@pytest.mark.parametrize("raw", [
    b"", b"\xff\xfe", b"[]", b"{}", b'{"format":"pyscan-inventory"}',
    b'{"format":"pyscan-inventory","version":1}', b'{"format":"pyscan-inventory","version":1,"devices":[1]}',
    b'{"format":"pyscan-inventory","version":1,"devices":[{}]}',
    b'{"format":"pyscan-inventory","version":1,"devices":[{"address":5}]}',
    b'{"format":"pyscan-inventory","version":1,"devices":[{"address":"a","open_ports":[70000]}]}',
    b'{"format":"pyscan-inventory","version":1,"devices":[{"address":"a","peers":[1]}]}',
    b"[" * 100_000,
])
def test_an_inventory_file_that_is_not_one_is_refused_in_a_sentence(raw: bytes) -> None:
    with pytest.raises(cmdb.CmdbError):
        cmdb.parse(raw)


# -- webhooks ------------------------------------------------------------------------------
class Receiver:
    """A loopback HTTP receiver that answers with the statuses it is given, in turn."""

    def __init__(self, statuses: list[int]) -> None:
        self.statuses = statuses
        self.got: list[tuple[dict[str, str], bytes]] = []
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802 - the standard library's name
                body = self.rfile.read(int(self.headers["Content-Length"]))
                owner.got.append(({k.lower(): v for k, v in self.headers.items()}, body))
                status = owner.statuses.pop(0) if owner.statuses else 204
                self.send_response(status)
                if status in (301, 302):
                    self.send_header("Location", "http://127.0.0.1:1/elsewhere")
                self.end_headers()

            def log_message(self, *_args: Any) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/hook"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def receiver() -> Iterator[Receiver]:
    got = Receiver([])
    try:
        yield got
    finally:
        got.close()


def test_a_webhook_needs_consent_then_sends_signed_events_it_asked_for(
        engine: Engine, client: TestClient, receiver: Receiver) -> None:
    body = {"url": receiver.url, "events": ["alert.raised", "task.created"]}
    asked = client.post("/api/v1/webhooks", json=body)
    assert asked.status_code == 428 and asked.json()["plan"]["cleartext"] is True
    assert client.get("/api/v1/webhooks").json()["hooks"] == []
    added = client.post("/api/v1/webhooks", json={**body, "confirmed": True})
    assert added.status_code == 201, added.text
    secret = added.json()["secret"]
    hook = added.json()["hook"]
    assert secret.startswith("whsec_") and secret not in json.dumps(client.get("/api/v1/webhooks").json())

    engine.bus.publish("alerts.state", {"ids": [1], "state": "closed"})  # not asked for
    raise_alert(engine)
    engine.bus.publish("alert", {"id": 1, "summary": "from the bus"})
    engine.webhooks.deliver_due()
    assert len(receiver.got) == 1
    headers, raw = receiver.got[0]
    assert headers["x-pyscan-event"] == "alert.raised"
    assert webhooks.verify(secret, headers["x-pyscan-timestamp"], headers["x-pyscan-signature"], raw)
    assert not webhooks.verify("whsec_other", headers["x-pyscan-timestamp"], headers["x-pyscan-signature"], raw)
    assert not webhooks.verify(secret, headers["x-pyscan-timestamp"], headers["x-pyscan-signature"], raw + b" ")
    stale = float(headers["x-pyscan-timestamp"]) + 301
    assert not webhooks.verify(secret, headers["x-pyscan-timestamp"], headers["x-pyscan-signature"], raw, now=stale)
    assert json.loads(raw)["data"]["summary"] == "from the bus"

    tested = client.post(f"/api/v1/webhooks/{hook['id']}/test").json()
    assert tested["ok"] is True and receiver.got[-1][0]["x-pyscan-event"] == "ping"
    assert client.patch(f"/api/v1/webhooks/{hook['id']}", json={"enabled": False}).json()["enabled"] is False
    removed = client.delete(f"/api/v1/webhooks/{hook['id']}")
    assert removed.status_code == 204
    gone = client.delete(f"/api/v1/webhooks/{hook['id']}")
    assert gone.status_code == 404
    actions = {row["action"] for row in client.get("/api/v1/audit").json()}
    assert {"webhook.add", "webhook.test", "webhook.disable", "webhook.remove"} <= actions


def test_a_failing_receiver_is_retried_with_backoff_then_dead_lettered(tmp_path: Path, receiver: Receiver) -> None:
    store = Store(tmp_path / "w.sqlite")
    clock = [1_000_000.0]
    hub = webhooks.WebhookHub(store, EventBus(), clock=lambda: clock[0])
    try:
        made = hub.add(receiver.url, ["task.updated"], True, ANA)
        hook_id = made["hook"]["id"]
        receiver.statuses.extend([500] * webhooks.MAX_ATTEMPTS)
        hub.observe("tasks", {"event": "task.updated", "task": {"id": 1}})
        hub.observe("tasks", {"event": "task.deleted"})  # no such event: ignored
        hub.observe("runs", {})
        waits = []
        for _ in range(webhooks.MAX_ATTEMPTS):
            assert hub.deliver_due() == 0
            pending = store.due_deliveries(clock[0] + 1e9)
            if not pending:
                break
            waits.append(pending[0]["next_at"] - clock[0])
            clock[0] = pending[0]["next_at"]
        assert waits == [min(30.0 * 2**n, webhooks.LAST_RETRY) for n in range(webhooks.MAX_ATTEMPTS - 1)]
        listing = hub.hooks()
        assert len(listing["dead"]) == 1 and listing["dead"][0]["error"] == "HTTP 500"
        assert listing["hooks"][0]["dead"] == 1 and listing["hooks"][0]["last"]["ok"] is False
        dead = listing["dead"][0]["id"]
        hub.retry(dead, ANA)
        assert hub.deliver_due() == 1 and hub.hooks()["dead"] == []
        with pytest.raises(Exception, match="no dead letter"):
            hub.retry(dead, ANA)
        receiver.statuses.extend([302] * webhooks.MAX_ATTEMPTS)  # a redirect is not followed
        hub.observe("tasks", {"event": "task.updated", "task": {"id": 2}})
        for _ in range(webhooks.MAX_ATTEMPTS):
            hub.deliver_due()
            clock[0] += webhooks.LAST_RETRY
        dead = hub.hooks()["dead"][0]
        assert dead["error"] == "HTTP 302" and len(receiver.got) == 1 + 1 + webhooks.MAX_ATTEMPTS * 2 - 1
        hub.discard(dead["id"], ANA)
        with pytest.raises(Exception, match="no dead letter"):
            hub.discard(dead["id"], ANA)
        hub.remove(hook_id, ANA)
    finally:
        hub.close()
        store.close()


def test_an_unreachable_receiver_and_a_disabled_hook_wait(tmp_path: Path) -> None:
    store = Store(tmp_path / "w.sqlite")

    def refuse(_request: urllib.request.Request, _timeout: float) -> int:
        raise urllib.error.URLError(ConnectionRefusedError("refused"))

    def odd(_request: urllib.request.Request, _timeout: float) -> int:
        return 199

    hub = webhooks.WebhookHub(store, send=refuse)
    try:
        hook = hub.add("https://siem.example.test/hook", ["alert.raised"], True, ANA)["hook"]
        hub.observe("alert", {"id": 1})
        hub.deliver_due()
        assert "refused" in store.due_deliveries(1e12)[0]["error"]
        hub.set_enabled(hook["id"], False, ANA)
        hub.observe("alert", {"id": 2})  # a disabled hook takes nothing new
        assert hub.deliver_due() == 0 and len(store.due_deliveries(1e12)) == 1
        hub._send = odd  # noqa: SLF001
        assert hub.test(hook["id"], ANA)["error"] == "HTTP 199"
    finally:
        hub.close()
        store.close()


@pytest.mark.parametrize(("url", "words"), [
    ("ftp://x/hook", "http://"), ("http://user:pw@x/hook", "user name"), ("http://x/h#f", "fragment"),
    ("http://x:0/h", "Port 0"), ("http://x/a b", "spaces"), ("http://[::1/", "not a URL"), ("", "1 to"),
])
def test_a_webhook_url_is_checked(url: str, words: str) -> None:
    with pytest.raises(EngineError, match=words):
        webhooks.check_url(url)


def test_webhook_limits_and_events(tmp_path: Path) -> None:
    store = Store(tmp_path / "w.sqlite")
    hub = webhooks.WebhookHub(store)
    try:
        with pytest.raises(EngineError, match="Choose"):
            hub.add("https://a.test/", ["alert.exploded"], True, ANA)
        for n in range(webhooks.MAX_HOOKS):
            hub.add(f"https://a{n}.test/", ["alert.raised"], True, ANA)
        with pytest.raises(EngineError, match="at most"):
            hub.add("https://b.test/", ["alert.raised"], True, ANA)
        with pytest.raises(Exception, match="no such webhook"):
            hub.remove("nope", ANA)
    finally:
        hub.close()
        store.close()


@pytest.mark.parametrize("args", [
    (None, "v1=00", b""), ("12", None, b""), ("abc", "v1=" + "0" * 64, b""), ("1", "v1=" + "0" * 64, "str"),
    ("1", "x" * 2000, b""), ("9" * 13, "v1=" + "0" * 64, b""),
])
def test_verify_never_raises_on_hostile_headers(args: tuple[Any, Any, Any]) -> None:
    assert webhooks.verify("whsec_k", *args, now=1.0) is False


def test_verify_accepts_one_good_signature_among_several() -> None:
    body = b'{"x":1}'
    good = webhooks.sign("whsec_k", 1000, body)
    assert webhooks.verify("whsec_k", "1000", f"v1={'0' * 64}, {good}", body, now=1000.0)


def test_the_sender_thread_delivers_on_its_own(tmp_path: Path, receiver: Receiver) -> None:
    store = Store(tmp_path / "w.sqlite")
    bus = EventBus()
    hub = webhooks.WebhookHub(store, bus)
    bus.listen(hub.observe)
    bus.listen(lambda *_: 1 / 0)  # a broken listener does not stop the others
    try:
        hub.add(receiver.url, ["alert.changed"], True, ANA)
        hub.start()
        bus.publish("alerts.state", {"ids": [3], "state": "acknowledged"})
        deadline = time.monotonic() + 5
        while not receiver.got and time.monotonic() < deadline:
            time.sleep(0.02)
        assert receiver.got and receiver.got[0][0]["x-pyscan-event"] == "alert.changed"
    finally:
        hub.close()
        store.close()


def test_hostile_inventory_files_and_signature_headers_never_raise_anything_else() -> None:
    import random

    rng = random.Random(7)  # fixed: a failure reproduces
    good = json.dumps(cmdb.document("plant", [{"address": "10.0.0.1", "open_ports": [502],
                                                "protocols": ["Modbus"]}])).encode()
    corpus = [good[:cut] for cut in range(len(good))] + [good + b"x" * 70_000]
    for _ in range(400):
        mutated = bytearray(good)
        for _ in range(rng.randint(1, 4)):
            mutated[rng.randrange(len(mutated))] = rng.randrange(256)
        corpus.append(bytes(mutated))
    corpus += [bytes(rng.randrange(256) for _ in range(rng.randint(0, 300))) for _ in range(200)]
    for raw in corpus:
        with contextlib.suppress(cmdb.CmdbError):
            cmdb.parse(raw)
        stamp = raw[:14].decode("latin-1")
        assert webhooks.verify("whsec_k", stamp, raw.decode("latin-1"), raw, now=1.0) is False


def test_a_replayed_capture_is_an_exercise_not_monitoring(engine: Engine) -> None:
    engine.store.start_run("replay", ANA, {})
    facts = engine.compliance_facts()
    facts["baseline"]["sites_with_baseline"] = 1
    row = next(r for r in compliance.assess("iec62443", facts)["requirements"] if r["ref"] == "SR 6.2")
    assert row["status"] == "not_measured" and "an exercise" in row["evidence"][0]
    engine.store.start_run("watch", ANA, {})
    facts = engine.compliance_facts()
    facts["baseline"]["sites_with_baseline"] = 1
    assert statuses(compliance.assess("iec62443", facts))["SR 6.2"] == "covered"
    assert facts["database_size"] > 4096
