"""Single sign-on: the ID token checks, and the whole flow against an identity provider in this process.

The provider is a small HTTP server on 127.0.0.1 with keys generated here; it
speaks just enough OpenID Connect (discovery, a key set, a token endpoint that
checks the client secret and PKCE) for the console's side to be exercised.
"""

from __future__ import annotations

import base64
import functools
import hashlib
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx2")
pytest.importorskip("cryptography")

from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from typer.testing import CliRunner  # noqa: E402

from pyscan.cli.main import app as cli  # noqa: E402
from pyscan.server import oidc  # noqa: E402
from pyscan.server import runner as server_runner  # noqa: E402
from pyscan.server.accounts import Role  # noqa: E402
from pyscan.server.api import Console  # noqa: E402
from pyscan.server.config import Mode, OidcConfig, ServerConfig  # noqa: E402
from pyscan.server.engine import Engine  # noqa: E402
from pyscan.server.oidc import (  # noqa: E402
    Provider,
    SsoError,
    UnknownKey,
    account_name,
    check_issuer,
    parse_jwks,
    role_for,
    verify_id_token,
)

CLIENT_ID = "pyscan-console"
SECRET = "s3cret:with/odd chars"
PORT = 8752
BASE = f"http://127.0.0.1:{PORT}"


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64_int(value: int) -> str:
    return b64(value.to_bytes((value.bit_length() + 7) // 8, "big"))


class Keys:
    def __init__(self) -> None:
        self.rsa = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.ec = ec.generate_private_key(ec.SECP256R1())
        self.rsa_kid = "rsa-1"
        self.ec_kid = "ec-1"

    def jwks(self) -> dict[str, Any]:
        r = self.rsa.public_key().public_numbers()
        e = self.ec.public_key().public_numbers()
        return {"keys": [
            {"kty": "RSA", "kid": self.rsa_kid, "use": "sig", "alg": "RS256", "n": b64_int(r.n), "e": b64_int(r.e)},
            {"kty": "EC", "kid": self.ec_kid, "use": "sig", "crv": "P-256", "x": b64(e.x.to_bytes(32, "big")),
             "y": b64(e.y.to_bytes(32, "big"))},  # RFC 7518: fixed width, leading zeros kept
        ]}

    def public(self) -> dict[str, Any]:
        return parse_jwks(self.jwks())


def sign(claims: dict[str, Any], keys: Keys, *, alg: str = "RS256", kid: str | None = "default",
         header: dict[str, Any] | None = None) -> str:
    head: dict[str, Any] = {"alg": alg, "typ": "JWT"}
    if kid == "default":
        kid = keys.ec_kid if alg == "ES256" else keys.rsa_kid
    if kid is not None:
        head["kid"] = kid
    head.update(header or {})
    signing_input = f"{b64(json.dumps(head).encode())}.{b64(json.dumps(claims).encode())}".encode()
    if alg == "ES256":
        r, s = decode_dss_signature(keys.ec.sign(signing_input, ec.ECDSA(hashes.SHA256())))
        signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    elif alg == "RS256":
        signature = keys.rsa.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    else:
        signature = b""
    return f"{signing_input.decode()}.{b64(signature)}"


ISSUER_FOR_UNIT = "https://id.example"


def claims_for(nonce: str = "n0nce", **extra: Any) -> dict[str, Any]:
    now = time.time()
    return {"iss": ISSUER_FOR_UNIT, "aud": CLIENT_ID, "sub": "user-1", "iat": int(now), "exp": int(now) + 300,
            "nonce": nonce, **extra}


@functools.cache
def shared_keys() -> Keys:
    return Keys()  # an RSA key takes a moment to make: one for every test that does not roll its own


@pytest.fixture
def keys() -> Keys:
    return shared_keys()


def check(token: str, keys: Keys, nonce: str = "n0nce") -> dict[str, Any]:
    return verify_id_token(token, keys.public(), issuer=ISSUER_FOR_UNIT, client_id=CLIENT_ID, nonce=nonce,
                           now=time.time())


# -- the ID token ---------------------------------------------------------------
def test_a_good_token_is_accepted_with_either_algorithm(keys: Keys) -> None:
    assert check(sign(claims_for(), keys), keys)["sub"] == "user-1"
    assert check(sign(claims_for(), keys, alg="ES256"), keys)["sub"] == "user-1"
    several = claims_for(aud=[CLIENT_ID, "other"], azp=CLIENT_ID)
    assert check(sign(several, keys), keys)["azp"] == CLIENT_ID


@pytest.mark.parametrize(("change", "words"), [
    ({"iss": "https://evil.example"}, "someone else"),
    ({"aud": "another-client"}, "not meant for this console"),
    ({"aud": [CLIENT_ID, "other"]}, "several audiences"),
    ({"aud": None}, "not meant"),
    ({"exp": int(time.time()) - 3600}, "expired"),
    ({"exp": "tomorrow"}, "expired"),
    ({"exp": True}, "expired"),
    ({"iat": int(time.time()) + 3600}, "future"),
    ({"nonce": "another"}, "does not belong"),
    ({"nonce": None}, "does not belong"),
    ({"sub": ""}, "who signed in"),
    ({"sub": 42}, "who signed in"),
])
def test_a_token_with_a_wrong_claim_is_refused(keys: Keys, change: dict[str, Any], words: str) -> None:
    with pytest.raises(SsoError, match=words):
        check(sign(claims_for(**change), keys), keys)


def test_unsigned_and_confused_tokens_are_refused(keys: Keys) -> None:
    with pytest.raises(SsoError, match="RS256 or ES256"):
        check(sign(claims_for(), keys, alg="none"), keys)
    # An HMAC made with the public key as its secret: the classic algorithm confusion.
    pem = keys.rsa.public_key().public_bytes(serialization.Encoding.PEM,
                                             serialization.PublicFormat.SubjectPublicKeyInfo)
    import hmac as hmac_module

    head = b64(json.dumps({"alg": "HS256", "kid": keys.rsa_kid}).encode())
    body = b64(json.dumps(claims_for()).encode())
    mac = hmac_module.new(pem, f"{head}.{body}".encode(), hashlib.sha256).digest()
    with pytest.raises(SsoError, match="RS256 or ES256"):
        check(f"{head}.{body}.{b64(mac)}", keys)
    # An RS256 header naming the EC key, and the other way round.
    with pytest.raises(SsoError, match="does not match its key"):
        check(sign(claims_for(), keys, alg="RS256", kid=keys.ec_kid), keys)
    with pytest.raises(SsoError, match="does not match its key"):
        check(sign(claims_for(), keys, alg="ES256", kid=keys.rsa_kid), keys)


def test_a_bad_signature_or_an_unknown_key_is_refused(keys: Keys) -> None:
    token = sign(claims_for(), keys)
    head, body, signature = token.split(".")
    tampered = b64(json.dumps(claims_for(sub="admin")).encode())
    with pytest.raises(SsoError, match="does not verify"):
        check(f"{head}.{tampered}.{signature}", keys)
    with pytest.raises(UnknownKey):
        check(sign(claims_for(), keys, kid="rolled-key"), keys)
    with pytest.raises(UnknownKey):
        check(sign(claims_for(), keys, header={"kid": 7}), keys)
    # No key id: fine when exactly one key of the algorithm's type is published.
    assert check(sign(claims_for(), keys, kid=None), keys)["sub"] == "user-1"


@pytest.mark.parametrize("token", ["", "a.b", "a.b.c.d", "!!!.###.$$$", "e30.e30", "x" * 20_000,
                                   f"{b64(b'[1]')}.{b64(b'{}')}.{b64(b'')}", f"{b64(b'{}')}.{b64(b'nope')}.AA"])
def test_a_garbled_token_is_refused_without_a_crash(keys: Keys, token: str) -> None:
    with pytest.raises(SsoError):
        check(token, keys)


def test_random_and_truncated_tokens_never_crash(keys: Keys) -> None:
    import random

    good = sign(claims_for(), keys)
    rng = random.Random(4)
    for cut in range(0, len(good), 37):
        with pytest.raises(SsoError):
            check(good[:cut], keys)
    alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_."
    for _ in range(300):
        junk = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 400)))
        with pytest.raises(SsoError):
            check(junk, keys)


def test_odd_key_set_entries_are_skipped_not_trusted(keys: Keys) -> None:
    weak = rsa.generate_private_key(public_exponent=65537, key_size=1024).public_key().public_numbers()
    p384 = ec.generate_private_key(ec.SECP384R1()).public_key().public_numbers()
    document = {"keys": [
        *keys.jwks()["keys"],
        {"kty": "RSA", "kid": "weak", "n": b64_int(weak.n), "e": b64_int(weak.e)},
        {"kty": "EC", "kid": "p384", "crv": "P-384", "x": b64_int(p384.x), "y": b64_int(p384.y)},
        {"kty": "RSA", "kid": "enc", "use": "enc", "n": "AA", "e": "AQAB"},
        {"kty": "oct", "kid": "hmac", "k": "c2VjcmV0"},
        {"kty": "RSA", "kid": "broken", "n": "!!", "e": "AQAB"},
        {"kty": "RSA", "kid": ["not", "a", "string"]},
        "not an object",
    ]}
    assert set(parse_jwks(document)) == {keys.rsa_kid, keys.ec_kid}
    with pytest.raises(SsoError, match="no keys"):
        parse_jwks({"keys": "none"})


# -- roles and names from claims -------------------------------------------------------
def test_the_highest_mapped_role_wins() -> None:
    config = OidcConfig("https://id.example", CLIENT_ID, SECRET,
                        role_map=(("ot-viewers", "viewer"), ("ot-engineers", "engineer"), ("ot-admins", "admin")))
    assert role_for({"groups": ["staff", "ot-viewers", "ot-engineers"]}, config) is Role.ENGINEER
    assert role_for({"groups": "ot-admins"}, config) is Role.ADMIN
    assert role_for({"groups": ["staff"]}, config) is None
    assert role_for({"groups": [1, None, {"x": 1}]}, config) is None
    assert role_for({}, config) is None
    nested = OidcConfig("https://id.example", CLIENT_ID, SECRET, role_map=(("ot", "operator"),),
                        role_claim="realm_access.roles")
    assert role_for({"realm_access": {"roles": ["ot"]}}, nested) is Role.OPERATOR
    assert role_for({"realm_access": ["ot"]}, nested) is None


def test_an_account_name_is_made_to_fit() -> None:
    assert account_name({"preferred_username": "Ana.Garcia", "name": "Ana García"}) == ("ana.garcia", "Ana García")
    assert account_name({"email": "ana@plant.example"})[0] == "ana@plant.example"
    assert account_name({"preferred_username": "DOMAIN\\ana smith<script>"})[0] == "domain-ana-smith-script"
    assert account_name({"preferred_username": "x" * 300})[0] == "x" * 64
    assert account_name({"preferred_username": 7, "name": ["no"]}) == ("", "")


def test_an_issuer_must_be_https_or_loopback() -> None:
    assert check_issuer("https://login.example/realms/plant") == "https://login.example/realms/plant"
    assert check_issuer("http://127.0.0.1:9000") == "http://127.0.0.1:9000"
    for bad in ("http://login.example", "ftp://login.example", "login.example", "https://login.example/?x=1",
                "https://"):
        with pytest.raises(SsoError):
            check_issuer(bad)


# -- an identity provider in this process -------------------------------------------------
class FakeIdP:
    def __init__(self) -> None:
        self.keys = shared_keys()
        self.codes: dict[str, dict[str, Any]] = {}
        self.discovery_issuer: str | None = None
        self.token_requests = 0
        self.jwks_requests = 0
        self.sign_with: dict[str, Any] = {}
        idp = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args: Any) -> None:
                pass

            def reply(self, status: int, body: Any) -> None:
                data = body if isinstance(body, bytes) else json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self) -> None:  # noqa: N802 - the http.server API
                if self.path == "/.well-known/openid-configuration":
                    self.reply(200, {"issuer": idp.discovery_issuer or idp.issuer,
                                     "authorization_endpoint": f"{idp.issuer}/authorize",
                                     "token_endpoint": f"{idp.issuer}/token", "jwks_uri": f"{idp.issuer}/jwks"})
                elif self.path == "/jwks":
                    idp.jwks_requests += 1
                    self.reply(200, idp.keys.jwks())
                elif self.path == "/big":
                    self.reply(200, b" " * (oidc.MAX_RESPONSE + 10))
                elif self.path == "/list":
                    self.reply(200, [1, 2])
                elif self.path == "/text":
                    self.reply(200, b"<html>")
                else:
                    self.reply(404, {"error": "not_found"})

            def do_POST(self) -> None:  # noqa: N802 - the http.server API
                idp.token_requests += 1
                length = int(self.headers.get("Content-Length", "0"))
                form = dict(urllib.parse.parse_qsl(self.rfile.read(length).decode()))
                expected = base64.b64encode(
                    f"{urllib.parse.quote(CLIENT_ID, safe='')}:{urllib.parse.quote(SECRET, safe='')}".encode()
                ).decode()
                if self.headers.get("Authorization") != f"Basic {expected}":
                    return self.reply(401, {"error": "invalid_client"})
                grant = idp.codes.pop(form.get("code", ""), None)
                if grant is None or form.get("grant_type") != "authorization_code":
                    return self.reply(400, {"error": "invalid_grant"})
                challenge = b64(hashlib.sha256(form.get("code_verifier", "").encode()).digest())
                if challenge != grant["challenge"] or form.get("redirect_uri") != grant["redirect_uri"]:
                    return self.reply(400, {"error": "invalid_grant"})
                now = int(time.time())
                claims = {"iss": idp.issuer, "aud": CLIENT_ID, "sub": grant["sub"], "iat": now, "exp": now + 300,
                          "nonce": grant["nonce"], **grant["claims"]}
                self.reply(200, {"id_token": sign(claims, idp.keys, **idp.sign_with), "access_token": "opaque",
                                 "token_type": "Bearer"})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.issuer = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self.thread.start()

    def authorize(self, location: str, sub: str = "user-1", **claims: Any) -> str:
        """What the provider does after the person signs in there: a code for this console's request."""
        url = urllib.parse.urlsplit(location)
        assert f"{url.scheme}://{url.netloc}" == self.issuer and url.path == "/authorize"
        query = dict(urllib.parse.parse_qsl(url.query))
        assert query["response_type"] == "code" and query["client_id"] == CLIENT_ID
        assert query["code_challenge_method"] == "S256" and "openid" in query["scope"].split()
        code = f"code-{len(self.codes)}-{time.monotonic_ns()}"
        self.codes[code] = {"challenge": query["code_challenge"], "nonce": query["nonce"], "sub": sub,
                            "claims": claims, "redirect_uri": query["redirect_uri"]}
        return code

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def idp() -> Iterator[FakeIdP]:
    provider = FakeIdP()
    try:
        yield provider
    finally:
        provider.close()


def oidc_config(idp: FakeIdP) -> OidcConfig:
    return OidcConfig(idp.issuer, CLIENT_ID, SECRET, role_map=(("ot-operators", "operator"), ("ot-admins", "admin")),
                      label="Plant ID")


@pytest.fixture
def engine(tmp_path: Path, idp: FakeIdP) -> Iterator[Engine]:
    engine = Engine(ServerConfig(data_dir=tmp_path / "data", port=PORT, token="launch-t0ken", mode=Mode.SERVER,
                                 oidc=oidc_config(idp)))
    try:
        yield engine
    finally:
        engine.close()


def browser(engine: Engine) -> TestClient:
    return TestClient(Console(engine), base_url=BASE, follow_redirects=False)


def start(client: TestClient) -> str:
    started = client.get("/sso")
    assert started.status_code == 303, started.text
    cookie = started.headers["set-cookie"].lower()
    assert "samesite=lax" in cookie and "path=/sso" in cookie and "httponly" in cookie
    return str(started.headers["location"])


def callback(client: TestClient, location: str, code: str) -> Any:
    state = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(location).query))["state"]
    return client.get("/sso/callback", params={"code": code, "state": state})


def test_signing_in_through_the_provider(engine: Engine, idp: FakeIdP) -> None:
    with browser(engine) as client:
        assert client.get("/api/v1/session/options").json() == {"accounts": True, "sso": "Plant ID"}
        location = start(client)
        query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(location).query))
        assert query["redirect_uri"] == f"{BASE}/sso/callback"
        code = idp.authorize(location, preferred_username="Ana", name="Ana García", groups=["staff", "ot-operators"])
        done = callback(client, location, code)
        assert done.status_code == 200, done.text
        assert 'http-equiv="refresh" content="0; url=/"' in done.text  # a navigation from here sends the cookie
        assert "samesite=strict" in done.headers["set-cookie"].lower()
        page = client.get("/")
        key = re.search(r'name="pyscan-key" content="([^"]+)"', page.text)
        assert key is not None
        who = client.get("/api/v1/session", headers={"Authorization": f"Bearer {key[1]}"}).json()
        assert who["name"] == "ana" and who["role"] == "operator" and who["source"] == "sso"
        assert not who["must_change"]

        # The provider is the source of truth for the role: new groups, a new role at the next sign-in.
        location = start(client)
        callback(client, location, idp.authorize(location, preferred_username="Ana", groups=["ot-admins"]))
        key = re.search(r'name="pyscan-key" content="([^"]+)"', client.get("/").text)
        assert key is not None
        assert client.get("/api/v1/session", headers={"Authorization": f"Bearer {key[1]}"}).json()["role"] == "admin"
    assert engine.store.count_users() == 1
    actions = [row["action"] for row in engine.store.audit_log()]
    assert actions.count("session.open") == 2 and "user.add" in actions and "user.role" in actions


def test_someone_with_no_mapped_group_is_refused_and_audited(engine: Engine, idp: FakeIdP) -> None:
    with browser(engine) as client:
        location = start(client)
        refused = callback(client, location, idp.authorize(location, preferred_username="eve", groups=["staff"]))
        assert refused.status_code == 403 and "map one of your groups" in refused.text
        assert "set-cookie" not in refused.headers or "pyscan_session_" not in refused.headers["set-cookie"]
    assert engine.store.count_users() == 0
    (entry,) = [row for row in engine.store.audit_log() if row["action"] == "session.refused"]
    assert entry["principal"] == "eve" and entry["detail"]["reason"] == "no mapped role"


def test_a_callback_must_match_a_sign_in_this_browser_started(engine: Engine, idp: FakeIdP) -> None:
    with browser(engine) as client:
        location = start(client)
        code = idp.authorize(location, groups=["ot-operators"])
    with browser(engine) as other:  # another browser, without the state cookie: a forced sign-in
        assert callback(other, location, code).status_code == 400
    with browser(engine) as client:
        location = start(client)
        code = idp.authorize(location, groups=["ot-operators"])
        assert client.get("/sso/callback", params={"code": code, "state": "made-up"}).status_code == 400
        assert callback(client, location, code).status_code == 200
        replay = callback(client, location, code)  # the same state twice
        assert replay.status_code in (400, 401) and "pyscan_session_" not in replay.headers.get("set-cookie", "")


def test_the_provider_words_are_shown_as_text(engine: Engine) -> None:
    with browser(engine) as client:
        refused = client.get("/sso/callback", params={"error": "<script>alert(1)</script>"})
        assert refused.status_code == 401
        assert "<script>" not in refused.text and "&lt;script&gt;" in refused.text


def test_a_token_from_the_wrong_key_is_refused(engine: Engine, idp: FakeIdP) -> None:
    with browser(engine) as client:
        location = start(client)
        code = idp.authorize(location, groups=["ot-operators"])
        idp.keys, real = Keys(), idp.keys  # signs with a key the console has not seen...
        idp.keys.rsa_kid = real.rsa_kid  # ...under the published key id
        jwks = real.jwks()
        idp.keys.jwks = lambda: jwks  # type: ignore[method-assign]
        refused = callback(client, location, code)
        assert refused.status_code == 401 and "does not verify" in refused.text


def test_rolled_keys_are_fetched_again(engine: Engine, idp: FakeIdP, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(oidc, "JWKS_REFRESH", 0.0)  # in life, at most every few seconds
    with browser(engine) as client:
        location = start(client)
        assert callback(client, location, idp.authorize(location, groups=["ot-operators"])).status_code == 200
        fetched = idp.jwks_requests
        idp.keys = Keys()
        idp.keys.rsa_kid = "rsa-2"
        location = start(client)
        assert callback(client, location, idp.authorize(location, groups=["ot-operators"])).status_code == 200
        assert idp.jwks_requests == fetched + 1


def test_an_es256_provider_works_too(engine: Engine, idp: FakeIdP) -> None:
    idp.sign_with = {"alg": "ES256"}
    with browser(engine) as client:
        location = start(client)
        assert callback(client, location, idp.authorize(location, groups=["ot-admins"])).status_code == 200


def test_a_misconfigured_provider_says_so(tmp_path: Path, idp: FakeIdP) -> None:
    idp.discovery_issuer = "https://someone-else.example"
    engine = Engine(ServerConfig(data_dir=tmp_path / "data", port=PORT, token="t", mode=Mode.SERVER,
                                 oidc=oidc_config(idp)))
    try:
        with browser(engine) as client:
            broken = client.get("/sso")
            assert broken.status_code == 502 and "another issuer" in broken.text
    finally:
        engine.close()


def test_the_desktop_window_has_no_single_sign_on(tmp_path: Path, idp: FakeIdP) -> None:
    engine = Engine(ServerConfig(data_dir=tmp_path / "data", port=PORT, token="t", oidc=oidc_config(idp)))
    try:
        with browser(engine) as client:
            assert client.get("/sso").status_code == 401  # not public without accounts
            assert client.get("/sso", headers={"Authorization": "Bearer t"}).status_code == 404
    finally:
        engine.close()


# -- the provider's plumbing -------------------------------------------------------------
def test_fetch_caps_and_checks_what_it_reads(idp: FakeIdP, monkeypatch: pytest.MonkeyPatch) -> None:
    def get(path: str) -> bytes:
        return oidc.fetch(urllib.request.Request(f"{idp.issuer}{path}"))

    assert json.loads(get("/jwks"))["keys"]
    with pytest.raises(SsoError, match="more than"):
        get("/big")
    with pytest.raises(SsoError, match="answered 404"):
        get("/nowhere")
    with pytest.raises(SsoError, match="https"):
        oidc.fetch(urllib.request.Request("http://login.example/jwks"))

    def unreachable(*_args: Any, **_kwargs: Any) -> Any:
        raise urllib.error.URLError("connection refused")

    monkeypatch.setattr(oidc.urllib.request, "urlopen", unreachable)
    with pytest.raises(SsoError, match="Cannot reach"):
        get("/jwks")


def test_a_provider_document_must_be_a_json_object(idp: FakeIdP) -> None:
    provider = Provider(oidc_config(idp), f"{BASE}/sso/callback")
    with pytest.raises(SsoError, match="not a JSON object"):
        provider._get(f"{idp.issuer}/list", "test")
    with pytest.raises(SsoError, match="not JSON"):
        provider._get(f"{idp.issuer}/text", "test")


def test_a_discovery_document_missing_an_endpoint(idp: FakeIdP) -> None:
    def fetcher(request: urllib.request.Request) -> bytes:
        return json.dumps({"issuer": idp.issuer, "authorization_endpoint": f"{idp.issuer}/a"}).encode()

    with pytest.raises(SsoError, match="no token_endpoint"):
        Provider(oidc_config(idp), f"{BASE}/sso/callback", fetcher=fetcher).endpoints()

    def plain_http(request: urllib.request.Request) -> bytes:
        return json.dumps({"issuer": idp.issuer, "authorization_endpoint": "http://login.example/a",
                           "token_endpoint": f"{idp.issuer}/t", "jwks_uri": f"{idp.issuer}/j"}).encode()

    with pytest.raises(SsoError, match="https"):
        Provider(oidc_config(idp), f"{BASE}/sso/callback", fetcher=plain_http).endpoints()


def test_pending_sign_ins_are_bounded_and_expire(idp: FakeIdP, monkeypatch: pytest.MonkeyPatch) -> None:
    provider = Provider(oidc_config(idp), f"{BASE}/sso/callback")
    clock = [1000.0]
    monkeypatch.setattr(oidc.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(oidc, "MAX_PENDING", 2)
    _, first = provider.begin()
    provider.begin()
    with pytest.raises(SsoError, match="Too many"):
        provider.begin()
    clock[0] += oidc.PENDING_SECONDS + 1
    _, fresh = provider.begin()  # the stale ones are forgotten
    with pytest.raises(SsoError, match="out of date"):
        provider.take(first.state)
    assert provider.take(fresh.state) is fresh
    with pytest.raises(SsoError, match="no usable code"):
        provider.finish("", fresh)


def test_a_token_response_without_an_id_token(idp: FakeIdP) -> None:
    calls = []

    def fetcher(request: urllib.request.Request) -> bytes:
        calls.append(request.full_url)
        if request.full_url.endswith("/token"):
            return b'{"access_token": "x"}'
        return oidc.fetch(request)

    provider = Provider(oidc_config(idp), f"{BASE}/sso/callback", fetcher=fetcher)
    _, pending = provider.begin()
    with pytest.raises(SsoError, match="no ID token"):
        provider.finish("code", pending)


# -- the command line ------------------------------------------------------------------------
def test_pyscan_server_takes_single_sign_on_options(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                    idp: FakeIdP) -> None:
    seen: dict[str, Any] = {}

    def fake_serve(engine: Engine, sock: Any, *, certfile: Path | None, keyfile: Path | None) -> None:
        seen["oidc"] = engine.config.oidc
        sock.close()
        raise KeyboardInterrupt

    monkeypatch.setattr(server_runner, "serve_forever", fake_serve)
    secret = tmp_path / "secret.txt"
    secret.write_text(SECRET + "\n", encoding="utf-8")
    base = ["server", "--port", "0", "--data-dir", str(tmp_path / "data")]
    result = CliRunner().invoke(cli, [*base, "--oidc-issuer", idp.issuer, "--oidc-client-id", CLIENT_ID,
                                      "--oidc-client-secret-file", str(secret), "--oidc-role", "ot-ops=operator",
                                      "--oidc-role", "cn=admins,ou=x=admin", "--oidc-label", "Plant ID"])
    assert result.exit_code == 0, result.output
    config = seen["oidc"]
    assert config.client_secret == SECRET and config.label == "Plant ID"
    assert config.role_map == (("ot-ops", "operator"), ("cn=admins,ou=x", "admin"))
    output = " ".join(re.sub(r"\x1b\[[0-9;]*m", "", result.output).split())
    assert "Single sign-on through" in output and "/sso/callback" in output and SECRET not in output

    monkeypatch.setenv("PYSCAN_OIDC_CLIENT_SECRET", "from-env")
    result = CliRunner().invoke(cli, [*base, "--oidc-issuer", idp.issuer, "--oidc-client-id", CLIENT_ID,
                                      "--oidc-role", "ot-ops=viewer"])
    assert result.exit_code == 0 and seen["oidc"].client_secret == "from-env"


@pytest.mark.parametrize(("extra", "words"), [
    (["--oidc-issuer", "https://id.example"], "together"),
    (["--oidc-issuer", "https://id.example", "--oidc-client-id", "c"], "at least one group"),
    (["--oidc-issuer", "http://id.example", "--oidc-client-id", "c", "--oidc-role", "g=viewer"], "https"),
    (["--oidc-issuer", "https://id.example", "--oidc-client-id", "c", "--oidc-role", "g"], "VALUE=ROLE"),
    (["--oidc-issuer", "https://id.example", "--oidc-client-id", "c", "--oidc-role", "g=root"], "no role"),
    (["--oidc-client-secret-file", "missing.txt"], "Cannot read"),
])
def test_pyscan_server_refuses_incomplete_single_sign_on(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                         extra: list[str], words: str) -> None:
    monkeypatch.setenv("PYSCAN_OIDC_CLIENT_SECRET", "s")
    if "--oidc-role" not in extra and "--oidc-client-id" not in extra and "Cannot" not in words:
        monkeypatch.delenv("PYSCAN_OIDC_CLIENT_SECRET")
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(cli, ["server", "--port", "0", "--data-dir", str(tmp_path), *extra])
    assert result.exit_code == 2
    assert words in " ".join(re.sub(r"\x1b\[[0-9;]*m", "", result.output).split())
