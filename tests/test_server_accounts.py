"""A served console with accounts: signing in, roles on every route, and the accounts API."""

from __future__ import annotations

import inspect
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx2")

from fastapi.routing import APIRoute, APIWebSocketRoute  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from starlette.websockets import WebSocketDisconnect  # noqa: E402

from pyscan.server import accounts as accounts_module  # noqa: E402
from pyscan.server import api as api_module  # noqa: E402
from pyscan.server.api import Console  # noqa: E402
from pyscan.server.config import Mode, ServerConfig  # noqa: E402
from pyscan.server.engine import Engine  # noqa: E402
from pyscan.server.security import SUBPROTOCOL  # noqa: E402
from pyscan.server.store import Actor  # noqa: E402

PORT = 8751
BASE = f"http://127.0.0.1:{PORT}"
EVENTS = f"ws://127.0.0.1:{PORT}/api/v1/events"
GOOD = "correct horse battery staple"


def origin() -> dict[str, str]:
    # A new dict each time: Starlette's websocket_connect adds its handshake headers to the one it is given.
    return {"Origin": BASE}


@pytest.fixture(autouse=True)
def quick_scrypt(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(accounts_module, "SCRYPT_N", 2**10)


@pytest.fixture
def engine(tmp_path: Path) -> Iterator[Engine]:
    engine = Engine(ServerConfig(data_dir=tmp_path / "data", port=PORT, token="launch-t0ken", mode=Mode.SERVER))
    try:
        yield engine
    finally:
        engine.close()


@pytest.fixture
def admin(engine: Engine) -> Iterator[TestClient]:
    """The launch link's holder: an administrator for making the first accounts."""
    with TestClient(Console(engine), base_url=BASE) as client:
        client.headers["Authorization"] = f"Bearer {engine.config.token}"
        yield client


def browser(engine: Engine) -> TestClient:
    return TestClient(Console(engine), base_url=BASE, follow_redirects=False)


def page_key(client: TestClient) -> str:
    page = client.get("/")
    assert page.status_code == 200, page.text
    found = re.search(r'name="pyscan-key" content="([^"]+)"', page.text)
    assert found is not None
    return found[1]


def sign_in(client: TestClient, name: str, password: str) -> str:
    """Sign in as a browser does, and return the key the console page is given."""
    response = client.post("/api/v1/session", json={"name": name, "password": password}, headers=origin())
    assert response.status_code == 201, response.text
    cookie = response.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    return page_key(client)


def make_user(admin: TestClient, engine: Engine, name: str, role: str) -> tuple[dict[str, Any], str]:
    """An account, signed in once to swap its one-time password for GOOD; returns it and a fresh key."""
    made = admin.post("/api/v1/users", json={"name": name, "role": role})
    assert made.status_code == 201, made.text
    body = made.json()
    with browser(engine) as client:
        key = sign_in(client, name, body["password"])
        changed = client.post("/api/v1/session/password", json={"current": body["password"], "new": GOOD},
                              headers={"Authorization": f"Bearer {key}"})
        assert changed.status_code == 204, changed.text
    return body["user"], key


def as_key(key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {key}"}


# -- the way in ---------------------------------------------------------------------
def test_a_browser_that_is_not_signed_in_is_sent_to_sign_in(engine: Engine) -> None:
    with browser(engine) as client:
        first = client.get("/")
        assert first.status_code == 303 and first.headers["location"] == "/login"
        login = client.get("/login")
        assert login.status_code == 200 and 'id="signin"' in login.text
        assert "content-security-policy" in login.headers and "<script>" not in login.text
        for path in ("/static/js/login.js", "/static/console.css", "/static/icon.svg"):
            assert client.get(path).status_code == 200, path
        for path in ("/static/app.js", "/static/js/api.js", "/api/v1/status", "/api/v1/session"):
            assert client.get(path).status_code == 401, path
        options = client.get("/api/v1/session/options")
        assert options.json() == {"accounts": True, "sso": None}


def test_signing_in_needs_the_console_own_origin(engine: Engine, admin: TestClient) -> None:
    password = admin.post("/api/v1/users", json={"name": "ana", "role": "viewer"}).json()["password"]
    with browser(engine) as client:
        body = {"name": "ana", "password": password}
        assert client.post("/api/v1/session", json=body).status_code == 403
        assert client.post("/api/v1/session", json=body, headers={"Origin": "https://evil.example"}).status_code == 403
        assert client.post("/api/v1/session", json=body, headers=origin()).status_code == 201


def test_a_wrong_password_is_refused_and_counted(engine: Engine, admin: TestClient) -> None:
    make_user(admin, engine, "ana", "viewer")
    with browser(engine) as client:
        for _ in range(5):
            refused = client.post("/api/v1/session", json={"name": "ana", "password": "nope nope nope"},
                                  headers=origin())
            assert refused.status_code == 401 and "do not match" in refused.json()["detail"]
            assert "set-cookie" not in refused.headers
        waited = client.post("/api/v1/session", json={"name": "ana", "password": GOOD}, headers=origin())
        assert waited.status_code == 429 and "try again" in waited.json()["detail"]
    log = admin.get("/api/v1/audit").json()
    assert sum(1 for row in log if row["action"] == "session.refused") == 5


def test_the_launch_link_is_an_audited_administrator_on_a_served_console(engine: Engine, admin: TestClient) -> None:
    with browser(engine) as client:
        opened = client.get(f"/auth?token={engine.config.token}")
        assert opened.status_code == 303
        key = page_key(client)
        assert key != engine.config.token
        who = client.get("/api/v1/session", headers=as_key(key)).json()
        assert who["name"] == "launch link" and who["role"] == "admin" and "manage" in who["permissions"]
        assert who["accounts"] is True and [role["role"] for role in who["roles"]][0] == "viewer"
    assert any(row["action"] == "session.open" and row["target"] == "launch link"
               for row in admin.get("/api/v1/audit").json())


def test_a_new_account_must_change_its_one_time_password_first(engine: Engine, admin: TestClient) -> None:
    made = admin.post("/api/v1/users", json={"name": "Ana", "role": "operator"})
    assert made.status_code == 201
    password = made.json()["password"]
    assert made.json()["user"]["must_change"] is True
    with browser(engine) as client:
        key = sign_in(client, "ana", password)
        who = client.get("/api/v1/session", headers=as_key(key)).json()
        assert who["must_change"] is True and who["permissions"] == []
        blocked = client.get("/api/v1/status", headers=as_key(key))
        assert blocked.status_code == 403 and "new password" in blocked.json()["detail"]
        with pytest.raises(WebSocketDisconnect), client.websocket_connect(
            EVENTS, subprotocols=[SUBPROTOCOL, f"bearer.{key}"], headers=origin()
        ):
            pass
        weak = client.post("/api/v1/session/password", json={"current": password, "new": "short"},
                           headers=as_key(key))
        assert weak.status_code == 400 and "at least" in weak.json()["detail"]
        changed = client.post("/api/v1/session/password", json={"current": password, "new": GOOD},
                              headers=as_key(key))
        assert changed.status_code == 204
        assert client.get("/api/v1/status", headers=as_key(key)).status_code == 200  # the same session, now able


def test_signing_out_ends_the_session(engine: Engine, admin: TestClient) -> None:
    make_user(admin, engine, "ana", "viewer")
    with browser(engine) as client:
        key = sign_in(client, "ana", GOOD)
        out = client.delete("/api/v1/session", headers=as_key(key))
        assert out.status_code == 204 and "pyscan_session_" in out.headers["set-cookie"]
        assert client.get("/api/v1/status", headers=as_key(key)).status_code == 401
        assert client.get("/").status_code == 303


# -- roles on routes -------------------------------------------------------------------
# The two API routes anyone may call: what the sign-in page offers, and signing in.
OPEN_ROUTES = {("GET", "/api/v1/session/options"), ("POST", "/api/v1/session")}
# Routes about the caller's own session, which any signed-in role may use.
OWN_SESSION_ROUTES = {("GET", "/api/v1/session"), ("DELETE", "/api/v1/session"),
                      ("POST", "/api/v1/session/password"), ("GET", "/api/v1/session/mfa"),
                      ("POST", "/api/v1/session/mfa"), ("POST", "/api/v1/session/mfa/confirm"),
                      ("POST", "/api/v1/session/mfa/disable")}


def route_permissions(route: APIRoute) -> set[str]:
    """What a route asks of its caller: each permission it requires, and 'signed in'."""
    found: set[str] = set()
    pending = list(route.dependant.dependencies)
    while pending:
        dependency = pending.pop()
        pending.extend(dependency.dependencies)
        call = dependency.call
        if call is api_module.signed_in:
            found.add("signed in")
        elif getattr(call, "__qualname__", "") == "requires.<locals>.check":
            found.add(inspect.getclosurevars(call).nonlocals["permission"].value)
    return found


def test_every_api_route_names_the_permission_it_needs(engine: Engine) -> None:
    console = Console(engine)
    seen = 0
    for route in console.app.routes:
        if isinstance(route, APIWebSocketRoute):
            assert route.path == "/api/v1/events"  # the guard lets only a role that may view open it
            continue
        if not isinstance(route, APIRoute) or not route.path.startswith("/api/"):
            continue
        for method in route.methods:
            seen += 1
            needs = route_permissions(route)
            if (method, route.path) in OPEN_ROUTES:
                assert not needs, (method, route.path)
            elif (method, route.path) in OWN_SESSION_ROUTES:
                assert needs == {"signed in"}, (method, route.path, needs)
            else:
                assert len(needs) == 1 and "signed in" not in needs, (method, route.path, needs)
                if method != "GET":  # anything that changes something needs more than reading
                    assert needs != {"view"}, (method, route.path)
    assert seen > 60


def test_a_viewer_reads_and_changes_nothing(engine: Engine, admin: TestClient) -> None:
    _, key = make_user(admin, engine, "vera", "viewer")
    headers = as_key(key)
    with TestClient(Console(engine), base_url=BASE) as client:
        assert client.get("/api/v1/status", headers=headers).status_code == 200
        assert client.get("/api/v1/alerts", headers=headers).status_code == 200
        assert client.get("/api/v1/vulnerabilities", headers=headers).status_code == 200
        assert client.get("/api/v1/advisories", headers=headers).status_code == 200
        for method, path, body in (
            ("POST", "/api/v1/lab", None),
            ("POST", "/api/v1/lab/advisories", None),
            ("PUT", "/api/v1/advisories/import?name=feed.json", {"vulnerabilities": []}),
            ("POST", "/api/v1/timeline", {"text": "hello"}),
            ("PUT", "/api/v1/baseline", {"hmi": "", "plcs": ""}),
            ("POST", "/api/v1/scans", {"target": "127.0.0.1", "confirmed": True}),
            ("GET", "/api/v1/users", None),
            ("GET", "/api/v1/audit", None),
            ("POST", "/api/v1/sensors/enroll", {"name": "s", "site": "x", "confirmed": True}),
        ):
            refused = client.request(method, path, json=body, headers=headers)
            assert refused.status_code == 403, (method, path, refused.text)
            assert "your role" in refused.json()["detail"]


def test_each_role_reaches_what_it_holds(engine: Engine, admin: TestClient) -> None:
    keys = {role: make_user(admin, engine, f"user-{role}", role)[1] for role in ("operator", "analyst", "engineer")}
    with TestClient(Console(engine), base_url=BASE) as client:
        def status(role: str, method: str, path: str, body: Any = None) -> int:
            return client.request(method, path, json=body, headers=as_key(keys[role])).status_code

        assert status("operator", "POST", "/api/v1/timeline", {"text": "shift handover"}) == 201
        assert status("operator", "PUT", "/api/v1/baseline", {"hmi": "", "plcs": ""}) == 403
        assert status("analyst", "PUT", "/api/v1/baseline", {"hmi": "", "plcs": ""}) == 200
        assert status("operator", "POST", "/api/v1/lab/advisories") == 403
        assert status("analyst", "POST", "/api/v1/lab/advisories") == 201
        assert status("analyst", "POST", "/api/v1/scans", {"target": "127.0.0.1", "ports": "1"}) == 403
        # The engineer may scan: unconfirmed, the console asks first, as for anyone.
        assert status("engineer", "POST", "/api/v1/scans", {"target": "127.0.0.1", "ports": "1"}) == 428
        assert status("engineer", "GET", "/api/v1/users") == 403


def test_work_is_recorded_under_the_account_name(engine: Engine, admin: TestClient) -> None:
    _, key = make_user(admin, engine, "otto", "operator")
    with TestClient(Console(engine), base_url=BASE) as client:
        noted = client.post("/api/v1/timeline", json={"text": "pump 3 restarted"}, headers=as_key(key))
        assert noted.status_code == 201
    (note,) = admin.get("/api/v1/timeline").json()
    assert note["author"] == "otto"  # who wrote it, by account name
    log = admin.get("/api/v1/audit").json()
    assert any(row["principal"] == "otto" and row["action"] == "session.open" for row in log)
    assert any(row["principal"] == "launch link" and row["action"] == "user.add" for row in log)


# -- the accounts API -----------------------------------------------------------------
def test_an_administrator_manages_accounts(engine: Engine, admin: TestClient) -> None:
    ana, ana_key = make_user(admin, engine, "ana", "viewer")
    listed = admin.get("/api/v1/users").json()
    assert [user["name"] for user in listed] == ["ana"] and listed[0]["signed_in"] == 1
    assert "password" not in listed[0]

    promoted = admin.patch(f"/api/v1/users/{ana['id']}", json={"role": "analyst"})
    assert promoted.status_code == 200 and promoted.json()["role"] == "analyst"
    assert admin.patch(f"/api/v1/users/{ana['id']}", json={}).status_code == 400
    assert admin.patch(f"/api/v1/users/{ana['id']}", json={"role": "root"}).status_code == 400
    assert admin.patch("/api/v1/users/999", json={"role": "viewer"}).status_code == 404

    disabled = admin.patch(f"/api/v1/users/{ana['id']}", json={"disabled": True})
    assert disabled.json()["disabled_at"] is not None
    with TestClient(Console(engine), base_url=BASE) as client:
        assert client.get("/api/v1/status", headers=as_key(ana_key)).status_code == 401
    admin.patch(f"/api/v1/users/{ana['id']}", json={"disabled": False})

    reset = admin.post(f"/api/v1/users/{ana['id']}/password")
    assert reset.status_code == 201 and reset.json()["user"]["must_change"] is True
    with browser(engine) as client:
        sign_in(client, "ana", reset.json()["password"])
        assert admin.delete(f"/api/v1/users/{ana['id']}/sessions").json() == {"closed": 1}

    assert admin.post("/api/v1/users", json={"name": "ana", "role": "viewer"}).status_code == 400
    assert admin.post("/api/v1/users", json={"name": "bad name", "role": "viewer"}).status_code == 400


def test_the_last_administrator_cannot_be_removed(engine: Engine, admin: TestClient) -> None:
    boss, _ = make_user(admin, engine, "boss", "admin")
    refused = admin.patch(f"/api/v1/users/{boss['id']}", json={"role": "viewer"})
    assert refused.status_code == 400 and "last enabled administrator" in refused.json()["detail"]
    assert admin.patch(f"/api/v1/users/{boss['id']}", json={"disabled": True}).status_code == 400


def test_a_disabled_session_loses_its_live_updates(engine: Engine, admin: TestClient,
                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    import pyscan.server.api as api_module

    monkeypatch.setattr(api_module, "HEARTBEAT_SECONDS", 0.05)
    ana, key = make_user(admin, engine, "ana", "viewer")
    with TestClient(Console(engine), base_url=BASE) as client, client.websocket_connect(
        EVENTS, subprotocols=[SUBPROTOCOL, f"bearer.{key}"], headers=origin()
    ) as socket:
        assert socket.receive_json()["kind"] == "hello"
        admin.patch(f"/api/v1/users/{ana['id']}", json={"disabled": True})
        with pytest.raises(WebSocketDisconnect):
            for _ in range(200):
                socket.receive_json()


def test_the_desktop_window_has_no_accounts(tmp_path: Path) -> None:
    engine = Engine(ServerConfig(data_dir=tmp_path / "data", port=PORT, token="launch-t0ken"))
    try:
        with TestClient(Console(engine), base_url=BASE, follow_redirects=False) as client:
            client.headers["Authorization"] = f"Bearer {engine.config.token}"
            assert client.get("/api/v1/users").status_code == 404
            refused = client.post("/api/v1/session", json={"name": "a", "password": "b"}, headers=origin())
            assert refused.status_code == 404
            who = client.get("/api/v1/session").json()
            assert who["name"] == "local operator" and who["accounts"] is False and who["role"] is None
            assert client.get("/api/v1/audit").status_code == 200  # the person at the keyboard holds everything
            anonymous = TestClient(Console(engine), base_url=BASE, follow_redirects=False)
            assert anonymous.get("/").status_code == 401  # no sign-in page to send anyone to
            assert anonymous.get("/api/v1/session/options").status_code == 401
    finally:
        engine.close()


# -- a restart signs nobody out --------------------------------------------------------------
def test_a_restart_keeps_everyone_signed_in(tmp_path: Path, engine: Engine, admin: TestClient) -> None:
    make_user(admin, engine, "ana", "analyst")
    with browser(engine) as client:
        key = sign_in(client, "ana", GOOD)
        cookie = client.cookies.get(f"pyscan_session_{PORT}")
    assert cookie
    engine.close()

    again = Engine(ServerConfig(data_dir=tmp_path / "data", port=PORT, token="a-new-launch-t0ken", mode=Mode.SERVER))
    try:
        with TestClient(Console(again), base_url=BASE, follow_redirects=False) as client:
            assert client.get("/api/v1/status", headers=as_key(key)).status_code == 200  # an open page goes on
            client.cookies.set(f"pyscan_session_{PORT}", cookie)
            assert page_key(client) == key  # a page that reloads gets the same key
            assert client.get("/api/v1/session", headers=as_key(key)).json()["name"] == "ana"
            signed_out = client.delete("/api/v1/session", headers=as_key(key))
            assert signed_out.status_code == 204
            assert client.get("/api/v1/status", headers=as_key(key)).status_code == 401
    finally:
        again.close()


# -- service tokens -------------------------------------------------------------------------------
def test_a_service_token_reads_the_api_with_its_role_and_nothing_else(engine: Engine, admin: TestClient,
                                                                       monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(api_module, "HEARTBEAT_SECONDS", 0.05)
    refused = admin.post("/api/v1/tokens", json={"name": "scanner", "role": "engineer", "days": 30})
    assert refused.status_code == 400 and "never one that scans" in refused.json()["detail"]
    made = admin.post("/api/v1/tokens", json={"name": "SIEM", "role": "analyst", "days": 90})
    assert made.status_code == 201, made.text
    secret, token = made.json()["secret"], made.json()["token"]
    assert token["name"] == "siem" and token["state"] == "active"
    assert "secret" not in admin.get("/api/v1/tokens").json()[0]

    bearer = {"Authorization": f"Bearer {secret}"}
    with TestClient(Console(engine), base_url=BASE, follow_redirects=False) as client:
        who = client.get("/api/v1/session", headers=bearer).json()
        assert who["name"] == "siem (token)" and who["source"] == "token" and who["role"] == "analyst"
        assert client.get("/api/v1/alerts", headers=bearer).status_code == 200
        assert client.put("/api/v1/baseline", json={"hmi": "10.10.10.5", "plcs": ""},
                          headers=bearer).status_code == 200
        assert client.post("/api/v1/scans", json={"target": "127.0.0.1", "confirmed": True},
                           headers=bearer).status_code == 403
        assert client.get("/api/v1/tokens", headers=bearer).status_code == 403
        assert client.get("/", headers=bearer).status_code in (303, 401)  # a token is for the API, not the page
        changed = [e for e in admin.get("/api/v1/audit").json() if e["action"] == "baseline.set"]
        assert changed and changed[0]["principal"] == "siem (token)"  # the audit names the token

        with client.websocket_connect(EVENTS, subprotocols=[SUBPROTOCOL, f"bearer.{secret}"],
                                      headers=origin()) as socket:
            assert socket.receive_json()["kind"] == "hello"
            revoked = admin.delete(f"/api/v1/tokens/{token['id']}")
            assert revoked.json()["state"] == "revoked"
            with pytest.raises(WebSocketDisconnect):  # revoking ends its stream too
                for _ in range(200):
                    socket.receive_json()
        refused = client.get("/api/v1/alerts", headers=bearer)
        assert refused.status_code == 401 and "service token is not valid" in refused.text
    listed = admin.get("/api/v1/tokens").json()
    assert listed[0]["state"] == "revoked" and listed[0]["last_used"] is not None


def test_a_viewer_cannot_see_or_make_tokens(engine: Engine, admin: TestClient) -> None:
    _, key = make_user(admin, engine, "vera", "viewer")
    with TestClient(Console(engine), base_url=BASE) as client:
        assert client.get("/api/v1/tokens", headers=as_key(key)).status_code == 403
        made = client.post("/api/v1/tokens", json={"name": "x", "role": "viewer"}, headers=as_key(key))
        assert made.status_code == 403


def test_the_desktop_window_has_no_tokens(tmp_path: Path) -> None:
    engine = Engine(ServerConfig(data_dir=tmp_path / "data", port=PORT, token="launch-t0ken"))
    try:
        with TestClient(Console(engine), base_url=BASE) as client:
            client.headers["Authorization"] = f"Bearer {engine.config.token}"
            assert client.get("/api/v1/tokens").status_code == 404
            secret = engine.accounts.add_token("t", "viewer", None, Actor("x"))["secret"]
            assert client.get("/api/v1/status", headers={"Authorization": f"Bearer {secret}"}).status_code == 401
    finally:
        engine.close()
