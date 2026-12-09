"""Single sign-on through the organisation's OpenID Connect identity provider.

The authorization code flow with PKCE, as a confidential client:

1. `/sso` makes a state, a nonce and a PKCE verifier, keeps them here, puts
   the state in a short-lived cookie, and sends the browser to the provider.
2. The provider sends the browser back to `/sso/callback` with a code. The
   state must match the cookie (so no other site can start a sign-in for this
   browser) and a flow this console began.
3. The console trades the code for tokens at the provider's token endpoint,
   over its own connection, with the client secret and the PKCE verifier.
4. It checks the ID token itself: the signature with the provider's
   published keys (RS256 or ES256 only, the key's type matching the
   algorithm, so neither `none` nor a public key used as an HMAC secret gets
   through), then issuer, audience, expiry and the nonce.
5. The account is the provider's (issuer, subject) pair, made on first sign-in.
   Its role comes from a claim (groups, usually) through the console's role
   map; someone holding none of the mapped values is refused and audited.

Everything the provider sends is treated as hostile: sizes are capped, every
field is checked before use, and the provider's own words reach a page only
as escaped text.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from pyscan.server.accounts import MAX_NAME, RANK, Role, parse_role
from pyscan.server.config import OidcConfig, is_loopback

TIMEOUT = 10.0
MAX_RESPONSE = 1024 * 1024  # a discovery document, a key set or a token response
MAX_TOKEN = 16 * 1024
LEEWAY = 120.0  # clocks disagree; two minutes either way
PENDING_SECONDS = 600.0  # a sign-in started and not finished within ten minutes is forgotten
MAX_PENDING = 1000
JWKS_REFRESH = 10.0  # an unknown key id fetches the key set again, at most this often
ALGORITHMS = {"RS256": "RSA", "ES256": "EC"}


class SsoError(Exception):
    """Single sign-on did not work, in one sentence a person can act on."""


class UnknownKey(SsoError):
    """The token names a key id this console does not have: worth fetching the key set once more."""


Fetch = Callable[[urllib.request.Request], bytes]


def _check_url(url: str, what: str) -> str:
    """https, or http to a loopback address (a provider on this machine, or a test)."""
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError as exc:
        raise SsoError(f"The identity provider's {what} is not a URL.") from exc
    host = parts.hostname or ""
    if parts.scheme == "https" and host:
        return url
    if parts.scheme == "http" and is_loopback(host):
        return url
    raise SsoError(f"The identity provider's {what} must be an https:// URL, not {url[:200]!r}.")


def check_issuer(issuer: str) -> str:
    """The issuer as configured: an https:// URL with nothing after the path."""
    _check_url(issuer, "issuer")
    parts = urllib.parse.urlsplit(issuer)
    if parts.query or parts.fragment:
        raise SsoError("The identity provider's issuer has no query or fragment: copy it from its discovery document.")
    return issuer


def fetch(request: urllib.request.Request) -> bytes:
    """One request to the identity provider: a timeout, a size cap, https only."""
    _check_url(request.full_url, "address")
    try:
        # bandit B310: scheme checked above
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:  # nosec B310
            body: bytes = response.read(MAX_RESPONSE + 1)
    except urllib.error.HTTPError as exc:
        raise SsoError(f"The identity provider answered {exc.code} at {request.full_url[:200]}.") from exc
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        raise SsoError(f"Cannot reach the identity provider at {request.full_url[:200]}: {exc}.") from exc
    if len(body) > MAX_RESPONSE:
        raise SsoError("The identity provider sent more than this console reads.")
    return body


def _json_object(body: bytes, what: str) -> dict[str, Any]:
    try:
        value = json.loads(body)
    except (ValueError, UnicodeDecodeError) as exc:
        raise SsoError(f"The identity provider's {what} is not JSON.") from exc
    if not isinstance(value, dict):
        raise SsoError(f"The identity provider's {what} is not a JSON object.")
    return value


def _b64(text: str) -> bytes:
    if not isinstance(text, str) or len(text) > MAX_TOKEN:
        raise ValueError("not base64url text")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _b64_int(text: Any) -> int:
    return int.from_bytes(_b64(text), "big")


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


PublicKey = rsa.RSAPublicKey | ec.EllipticCurvePublicKey


def parse_jwks(document: dict[str, Any]) -> dict[str, PublicKey]:
    """The usable signing keys of a JWK set, by key id; anything odd is skipped, never trusted."""
    keys: dict[str, PublicKey] = {}
    entries = document.get("keys")
    if not isinstance(entries, list):
        raise SsoError("The identity provider's key set has no keys.")
    for index, entry in enumerate(entries[:100]):
        if not isinstance(entry, dict) or entry.get("use", "sig") != "sig":
            continue
        kid = entry.get("kid", f"#{index}")
        if not isinstance(kid, str) or len(kid) > 256:
            continue
        try:
            if entry.get("kty") == "RSA":
                public: PublicKey = rsa.RSAPublicNumbers(_b64_int(entry["e"]), _b64_int(entry["n"])).public_key()
                if public.key_size < 2048:
                    continue
            elif entry.get("kty") == "EC" and entry.get("crv") == "P-256":
                public = ec.EllipticCurvePublicNumbers(_b64_int(entry["x"]), _b64_int(entry["y"]),
                                                       ec.SECP256R1()).public_key()
            else:
                continue
        except (KeyError, ValueError, TypeError):
            continue
        keys[kid] = public
    return keys


def _verify_signature(algorithm: str, key: PublicKey, signing_input: bytes, signature: bytes) -> None:
    try:
        if algorithm == "RS256" and isinstance(key, rsa.RSAPublicKey):
            key.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
            return
        if algorithm == "ES256" and isinstance(key, ec.EllipticCurvePublicKey) and len(signature) == 64:
            r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
            key.verify(encode_dss_signature(r, s), signing_input, ec.ECDSA(hashes.SHA256()))
            return
    except InvalidSignature as exc:
        raise SsoError("The ID token's signature does not verify.") from exc
    raise SsoError("The ID token's algorithm does not match its key.")


def decode_token(token: str) -> tuple[dict[str, Any], dict[str, Any], bytes, bytes]:
    """A compact JWS split and decoded, every part checked; nothing in it is trusted yet."""
    if not isinstance(token, str) or len(token) > MAX_TOKEN:
        raise SsoError("The ID token is missing or too long.")
    parts = token.split(".")
    if len(parts) != 3:
        raise SsoError("The ID token is not a signed JWT.")
    try:
        header = json.loads(_b64(parts[0]))
        claims = json.loads(_b64(parts[1]))
        signature = _b64(parts[2])
    except (ValueError, UnicodeDecodeError) as exc:
        raise SsoError("The ID token is not valid base64url JSON.") from exc
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise SsoError("The ID token's header and claims must be JSON objects.")
    return header, claims, f"{parts[0]}.{parts[1]}".encode("ascii"), signature


def verify_id_token(token: str, keys: dict[str, PublicKey], *, issuer: str, client_id: str, nonce: str,
                    now: float) -> dict[str, Any]:
    """The ID token's claims, once its signature, issuer, audience, times and nonce all check out."""
    header, claims, signing_input, signature = decode_token(token)
    algorithm = header.get("alg")
    if algorithm not in ALGORITHMS:
        raise SsoError(f"The ID token is signed with {str(algorithm)[:20]!r}; this console takes RS256 or ES256.")
    kid = header.get("kid")
    if kid is not None:
        key = keys.get(kid) if isinstance(kid, str) else None
    else:
        candidates = [k for k in keys.values() if isinstance(k, rsa.RSAPublicKey if algorithm == "RS256"
                                                              else ec.EllipticCurvePublicKey)]
        key = candidates[0] if len(candidates) == 1 else None
    if key is None:
        raise UnknownKey("The ID token names a key the identity provider has not published.")
    _verify_signature(algorithm, key, signing_input, signature)

    if claims.get("iss") != issuer:
        raise SsoError("The ID token was issued by someone else.")
    audience = claims.get("aud")
    audiences = [audience] if isinstance(audience, str) else audience if isinstance(audience, list) else []
    if client_id not in audiences:
        raise SsoError("The ID token is not meant for this console.")
    if len(audiences) > 1 and claims.get("azp") != client_id:
        raise SsoError("The ID token has several audiences and does not name this console as its party.")
    expires, issued = claims.get("exp"), claims.get("iat")
    if not isinstance(expires, int | float) or isinstance(expires, bool) or expires + LEEWAY < now:
        raise SsoError("The ID token has expired: sign in again.")
    if isinstance(issued, int | float) and not isinstance(issued, bool) and issued - LEEWAY > now:
        raise SsoError("The ID token was issued in the future: check this server's clock.")
    if not isinstance(claims.get("nonce"), str) or not secrets.compare_digest(claims["nonce"], nonce):
        raise SsoError("The ID token does not belong to this sign-in.")
    subject = claims.get("sub")
    if not isinstance(subject, str) or not subject or len(subject) > 255:
        raise SsoError("The ID token does not say who signed in.")
    return claims


def _claim(claims: dict[str, Any], path: str) -> Any:
    """A claim by name, or by a dotted path into nested objects (e.g. realm_access.roles)."""
    if path in claims:
        return claims[path]
    value: Any = claims
    for part in path.split("."):
        if not isinstance(value, dict):
            return None
        value = value.get(part)
    return value


def role_for(claims: dict[str, Any], config: OidcConfig) -> Role | None:
    """The highest role any of the person's mapped claim values gives them; None when none is mapped."""
    value = _claim(claims, config.role_claim)
    held = {value} if isinstance(value, str) else {v for v in value if isinstance(v, str)} if isinstance(
        value, list) else set()
    roles = [parse_role(role) for group, role in config.role_map if group in held]
    return max(roles, key=lambda role: RANK[role]) if roles else None


def account_name(claims: dict[str, Any]) -> tuple[str, str]:
    """A name for the account, from what the provider says, made to fit this console's rules; and a display name."""
    allowed = set("abcdefghijklmnopqrstuvwxyz0123456789._-@")
    raw = next((claims[key] for key in ("preferred_username", "email", "upn") if isinstance(claims.get(key), str)), "")
    name = "".join(ch if ch in allowed else "-" for ch in raw.strip().lower())[:MAX_NAME].strip("-.")
    display = claims.get("name")
    return name, display[:200] if isinstance(display, str) else ""


@dataclass(slots=True)
class Pending:
    """A sign-in this console started: what the callback must match."""

    state: str
    nonce: str
    verifier: str
    created: float


@dataclass(slots=True)
class Endpoints:
    authorization: str
    token: str
    jwks: str


class Provider:
    """The identity provider as this console uses it."""

    def __init__(self, config: OidcConfig, redirect_uri: str, *, fetcher: Fetch = fetch,
                 clock: Callable[[], float] = time.time) -> None:
        self.config = config
        self.issuer = check_issuer(config.issuer)
        self.redirect_uri = redirect_uri
        self._fetch = fetcher
        self._clock = clock
        self._endpoints: Endpoints | None = None
        self._keys: dict[str, PublicKey] = {}
        self._keys_at = -JWKS_REFRESH
        self._pending: dict[str, Pending] = {}
        self._lock = threading.Lock()

    @property
    def label(self) -> str:
        return self.config.label

    # -- what the provider publishes --------------------------------------------
    def _get(self, url: str, what: str) -> dict[str, Any]:
        return _json_object(self._fetch(urllib.request.Request(url, headers={"Accept": "application/json"})), what)

    def endpoints(self) -> Endpoints:
        if self._endpoints is None:
            document = self._get(f"{self.issuer.rstrip('/')}/.well-known/openid-configuration", "discovery document")
            if document.get("issuer") != self.issuer:
                raise SsoError("The identity provider's discovery document names another issuer: check --oidc-issuer.")
            try:
                self._endpoints = Endpoints(
                    _check_url(str(document["authorization_endpoint"]), "authorization endpoint"),
                    _check_url(str(document["token_endpoint"]), "token endpoint"),
                    _check_url(str(document["jwks_uri"]), "key set address"),
                )
            except KeyError as exc:
                raise SsoError(f"The identity provider's discovery document has no {exc.args[0]}.") from exc
        return self._endpoints

    def keys(self, *, refresh: bool = False) -> dict[str, PublicKey]:
        now = time.monotonic()
        if not self._keys or (refresh and now - self._keys_at >= JWKS_REFRESH):
            self._keys = parse_jwks(self._get(self.endpoints().jwks, "key set"))
            self._keys_at = now
        return self._keys

    # -- the flow ---------------------------------------------------------------------
    def begin(self) -> tuple[str, Pending]:
        """Where to send the browser, and the flow to remember under its state."""
        endpoints = self.endpoints()
        pending = Pending(secrets.token_urlsafe(32), secrets.token_urlsafe(32), secrets.token_urlsafe(48),
                          time.monotonic())
        challenge = _b64e(hashlib.sha256(pending.verifier.encode("ascii")).digest())
        query = urllib.parse.urlencode({
            "response_type": "code",
            "client_id": self.config.client_id,
            "redirect_uri": self.redirect_uri,
            "scope": self.config.scopes,
            "state": pending.state,
            "nonce": pending.nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        })
        separator = "&" if "?" in endpoints.authorization else "?"
        with self._lock:
            self._forget_stale()
            if len(self._pending) >= MAX_PENDING:
                raise SsoError("Too many sign-ins are under way: try again in a few minutes.")
            self._pending[pending.state] = pending
        return f"{endpoints.authorization}{separator}{query}", pending

    def _forget_stale(self) -> None:
        now = time.monotonic()
        for state in [s for s, p in self._pending.items() if now - p.created > PENDING_SECONDS]:
            del self._pending[state]

    def take(self, state: str) -> Pending:
        """The flow a callback's state names, used once."""
        with self._lock:
            self._forget_stale()
            pending = self._pending.pop(state, None)
        if pending is None:
            raise SsoError("This sign-in is out of date or was not started here: start again from the sign-in page.")
        return pending

    def finish(self, code: str, pending: Pending) -> dict[str, Any]:
        """Trade the code for tokens and return the ID token's verified claims."""
        if not code or len(code) > 4096:
            raise SsoError("The identity provider sent no usable code.")
        credentials = (f"{urllib.parse.quote(self.config.client_id, safe='')}:"
                       f"{urllib.parse.quote(self.config.client_secret, safe='')}")
        body = urllib.parse.urlencode({
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self.redirect_uri,
            "code_verifier": pending.verifier,
        }).encode("ascii")
        request = urllib.request.Request(self.endpoints().token, data=body, method="POST", headers={
            "Authorization": "Basic " + base64.b64encode(credentials.encode("utf-8")).decode("ascii"),
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        })
        answer = _json_object(self._fetch(request), "token response")
        token = answer.get("id_token")
        if not isinstance(token, str):
            raise SsoError("The identity provider sent no ID token: is the openid scope allowed for this client?")
        now = self._clock()

        def check(keys: dict[str, PublicKey]) -> dict[str, Any]:
            return verify_id_token(token, keys, issuer=self.issuer, client_id=self.config.client_id,
                                   nonce=pending.nonce, now=now)

        try:
            return check(self.keys())
        except UnknownKey:
            # The provider may have rolled its keys since they were fetched.
            return check(self.keys(refresh=True))
