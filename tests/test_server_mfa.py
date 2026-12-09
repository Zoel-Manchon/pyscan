"""Two-factor sign-in: RFC 6238 codes, recovery codes, the policy, and a QR code made on the console itself."""

from __future__ import annotations

import time
from collections.abc import Iterator
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402
from typer.testing import CliRunner  # noqa: E402

from pyscan.cli.main import app as cli  # noqa: E402
from pyscan.server import accounts as accounts_module  # noqa: E402
from pyscan.server import qr, totp  # noqa: E402
from pyscan.server.api import Console  # noqa: E402
from pyscan.server.config import Mode, ServerConfig  # noqa: E402
from pyscan.server.engine import Engine  # noqa: E402

PORT = 8471
BASE = f"http://127.0.0.1:{PORT}"
GOOD = "correct horse battery staple"
ORIGIN = {"Origin": BASE}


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
    with TestClient(Console(engine), base_url=BASE) as client:
        client.headers["Authorization"] = f"Bearer {engine.config.token}"
        yield client


def client(engine: Engine) -> TestClient:
    return TestClient(Console(engine), base_url=BASE, follow_redirects=False)


def account(admin: TestClient, engine: Engine, name: str, role: str) -> int:
    made = admin.post("/api/v1/users", json={"name": name, "role": role}).json()
    with client(engine) as c:
        c.post("/api/v1/session", json={"name": name, "password": made["password"]}, headers=ORIGIN)
        key = c.get("/").text.split('name="pyscan-key" content="')[1].split('"')[0]
        changed = c.post("/api/v1/session/password", json={"current": made["password"], "new": GOOD},
                         headers={"Authorization": f"Bearer {key}"})
        assert changed.status_code == 204
    return int(made["user"]["id"])


def signed_in(c: TestClient, name: str, code: str | None = None) -> dict[str, str]:
    body = {"name": name, "password": GOOD} | ({"code": code} if code else {})
    response = c.post("/api/v1/session", json=body, headers=ORIGIN)
    assert response.status_code == 201, response.text
    key = c.get("/").text.split('name="pyscan-key" content="')[1].split('"')[0]
    return {"Authorization": f"Bearer {key}"}


# -- the algorithm ---------------------------------------------------------------------------
def test_codes_match_the_rfc_6238_vectors() -> None:
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # "12345678901234567890", the RFC's SHA-1 seed
    for at, expected in ((59, "94287082"), (1111111109, "07081804"), (1234567890, "89005924")):
        assert totp.code_at(secret, at // 30)[-6:] == expected[-6:]
    assert totp.matching_step(secret, "287082", 59) == 1
    assert totp.matching_step(secret, "287082", 59 + 30) == 1  # a step either side is forgiven
    assert totp.matching_step(secret, "287082", 59 + 90) is None
    assert totp.matching_step(secret, "287082", 59, after=1) is None  # a step is used once
    for junk in ("", "12345", "abcdef", "1234567", "28 70 82x"):
        assert totp.matching_step(secret, junk, 59) is None


def test_recovery_codes_are_hashed_and_forgiving_to_type() -> None:
    codes = totp.recovery_codes()
    assert len(set(codes)) == 10 and all(len(c) == 19 and totp.looks_like_recovery(c) for c in codes)
    assert totp.recovery_hash(codes[0]) == totp.recovery_hash(codes[0].lower().replace("-", " "))
    assert not totp.looks_like_recovery("123456")
    assert totp.link("JBSWY3DP", "ana b").startswith("otpauth://totp/pyscan:ana%20b?secret=JBSWY3DP")


def test_the_qr_code_has_its_finders_and_grows_with_its_text() -> None:
    small = qr.encode("HELLO")
    assert len(small) == 21 and all(len(row) == 21 for row in small)
    finder = [row[:7] for row in small[:7]]
    assert all(finder[0]) and all(finder[6]) and finder[3][3] and not finder[1][1]
    assert len(qr.encode("x" * 120)) > 21
    assert qr.rows("ab")[0][:7] == "1111111"
    big = qr.encode("x" * 200)
    assert len(big) == 57  # version 10
    with pytest.raises(qr.QrError):
        qr.encode("x" * 300)


# -- signing in ------------------------------------------------------------------------------
def test_enroll_then_sign_in_with_a_code_and_a_recovery_code(engine: Engine, admin: TestClient) -> None:
    account(admin, engine, "ana", "analyst")
    with client(engine) as c:
        key = signed_in(c, "ana")
        assert c.get("/api/v1/session/mfa", headers=key).json()["enabled"] is False
        started = c.post("/api/v1/session/mfa", headers=key).json()
        assert started["uri"].startswith("otpauth://") and started["qr"][0].startswith("1111111")
        secret = started["secret"].replace(" ", "")
        wrong = c.post("/api/v1/session/mfa/confirm", json={"code": "000000"}, headers=key)
        assert wrong.status_code == 400
        # One step for the whole test: read from the clock twice, a 30 s boundary
        # could fall between, and the "used" step would then be a fresh one.
        enrolled = totp.step_of()
        good = c.post("/api/v1/session/mfa/confirm", json={"code": totp.code_at(secret, enrolled)}, headers=key)
        assert good.status_code == 200
        recovery = good.json()["recovery"]
        assert c.post("/api/v1/session/mfa", headers=key).status_code == 400  # already on
    with client(engine) as c:
        needs = c.post("/api/v1/session", json={"name": "ana", "password": GOOD}, headers=ORIGIN)
        assert needs.status_code == 401 and needs.json()["second_factor"] is True
        same = totp.code_at(secret, enrolled)
        refused = c.post("/api/v1/session", json={"name": "ana", "password": GOOD, "code": same}, headers=ORIGIN)
        assert refused.status_code == 401  # the step that enrolled was used
        later = totp.code_at(secret, enrolled + 1)
        signed_in(c, "ana", later)
    with client(engine) as c:
        key = signed_in(c, "ana", recovery[0])
        assert c.get("/api/v1/session/mfa", headers=key).json()["recovery_left"] == 9
        again = c.post("/api/v1/session", json={"name": "ana", "password": GOOD, "code": recovery[0]}, headers=ORIGIN)
        assert again.status_code == 401
        off = c.post("/api/v1/session/mfa/disable", json={"code": recovery[1]}, headers=key)
        assert off.status_code == 204
    actions = [row["action"] for row in engine.store.audit_chain()]
    assert {"mfa.start", "mfa.enable", "mfa.recovery_used", "mfa.disable", "session.refused"} <= set(actions)


def test_wrong_codes_are_throttled_like_passwords(engine: Engine, admin: TestClient) -> None:
    uid = account(admin, engine, "bo", "analyst")
    engine.store.enable_mfa(uid, totp.new_secret(), 0, [], time.time())
    with client(engine) as c:
        codes = [c.post("/api/v1/session", json={"name": "bo", "password": GOOD, "code": "000000"},
                        headers=ORIGIN).status_code for _ in range(7)]
    assert codes[0] == 401 and 429 in codes


def test_the_policy_holds_managers_until_they_enroll(engine: Engine, admin: TestClient) -> None:
    account(admin, engine, "root", "admin")
    account(admin, engine, "eve", "viewer")
    assert admin.put("/api/v1/mfa/policy", json={"policy": "managers"}).json()["policy"] == "managers"
    with client(engine) as c:
        key = signed_in(c, "root")
        held = c.get("/api/v1/users", headers=key)
        assert held.status_code == 403 and "two-factor" in held.json()["detail"]
        assert c.get("/api/v1/session", headers=key).json()["must_enroll"] is True
        secret = c.post("/api/v1/session/mfa", headers=key).json()["secret"].replace(" ", "")
        enrolled = totp.step_of()
        c.post("/api/v1/session/mfa/confirm", json={"code": totp.code_at(secret, enrolled)}, headers=key)
        assert c.get("/api/v1/users", headers=key).status_code == 200
        off = c.post("/api/v1/session/mfa/disable", json={"code": totp.code_at(secret, enrolled + 1)},
                     headers=key)
        assert off.status_code == 400  # the policy keeps it on
    with client(engine) as c:
        assert c.get("/api/v1/session", headers=signed_in(c, "eve")).json()["must_enroll"] is False
    assert admin.put("/api/v1/mfa/policy", json={"policy": "nobody"}).status_code == 422


def test_an_administrator_resets_a_lost_factor(engine: Engine, admin: TestClient, tmp_path: Path) -> None:
    uid = account(admin, engine, "cy", "analyst")
    engine.store.enable_mfa(uid, totp.new_secret(), 0, [], time.time())
    reset = admin.post(f"/api/v1/users/{uid}/mfa/reset")
    assert reset.status_code == 200 and reset.json()["mfa"] is False
    with client(engine) as c:
        signed_in(c, "cy")
    engine.store.enable_mfa(uid, totp.new_secret(), 0, [], time.time())
    done = CliRunner().invoke(cli, ["users", "mfa", "reset", "cy", "--data-dir", str(engine.config.data_dir)])
    assert done.exit_code == 0, done.output
    assert engine.store.user_by_id(uid)["mfa_enabled_at"] is None


def test_sso_accounts_have_no_second_factor_here(engine: Engine) -> None:
    from pyscan.server.accounts import Principal, Role

    sso = Principal("sam", role=Role.ANALYST.value, user_id=99, source="sso")
    with pytest.raises(accounts_module.AccountError):
        engine.accounts.start_mfa(sso, "x")  # type: ignore[union-attr]
    assert accounts_module.mfa_required({"source": "sso", "role": "admin"}, "everyone") is False
