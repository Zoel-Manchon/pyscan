"""Who may drive this console, checked on every HTTP and WebSocket request.

The threat this answers: the console can transmit (scan, sweep), so a web
page the user happens to visit must never be able to drive it. Browsers will
happily send requests to 127.0.0.1 on a page's behalf; these checks are what
turn those requests away.

1. Host. The Host header must name this console (127.0.0.1, localhost or
   [::1] on its own port, or a name given with --allow-host). That defeats DNS
   rebinding, where an attacker's domain is re-pointed at 127.0.0.1 so the
   browser treats it as same-origin.
2. Origin. When a browser sends one, it must be this console's own. A
   cross-site WebSocket always carries an Origin, so this alone stops
   cross-site WebSocket hijacking; CORS is never enabled, so no other origin
   can read a response or send the custom header below.
3. The per-launch token, required on everything:
   - `/auth?token=...` is the one way in: it checks the token, sets an
     HttpOnly, SameSite=Strict session cookie and redirects to the console;
   - the page and its static files need that cookie (or the token);
   - every `/api` request needs the token itself, in `Authorization: Bearer`.
     A cookie alone is not enough there, because a cookie is sent on a
     page's behalf and a header is not;
   - a WebSocket offers the token as a subprotocol (`bearer.<token>`), since
     browsers cannot set headers on one.
   The page learns the token from a meta tag in the HTML, which only a page
   holding the session cookie, on this origin, can read.

Each request that passes carries a `Principal`. Today there is one, the local
operator, with every permission; sign-in and roles in a later milestone
replace `TokenAuthenticator` and keep every route as it is.
"""

from __future__ import annotations

import hmac
import secrets
from collections.abc import Awaitable, Callable, MutableMapping
from dataclasses import dataclass, field
from enum import StrEnum
from http.cookies import SimpleCookie
from typing import Any

from pyscan.server.config import ServerConfig
from pyscan.server.store import Actor

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

SUBPROTOCOL = "pyscan.v1"
BEARER_PROTOCOL = "bearer."
AUTH_PATH = "/auth"


class Permission(StrEnum):
    VIEW = "view"  # read anything
    OPERATE = "operate"  # acknowledge alarms, write notes, replay, record, reports
    TRANSMIT = "transmit"  # scan and sweep: put packets on someone's network
    CONFIGURE = "configure"  # SIEM destinations, the baseline, captures


@dataclass(frozen=True, slots=True)
class Principal:
    name: str
    permissions: frozenset[Permission] = field(default_factory=lambda: frozenset(Permission))

    def can(self, permission: Permission) -> bool:
        return permission in self.permissions


LOCAL_OPERATOR = Principal("local operator")


def actor_of(scope: Scope) -> Actor:
    principal: Principal = scope.get("state", {}).get("principal", LOCAL_OPERATOR)
    client = scope.get("client")
    remote = str(client[0]) if client else "local"
    return Actor(principal.name, remote)


class TokenAuthenticator:
    """The per-launch token, and the session cookie it buys."""

    def __init__(self, token: str, port: int) -> None:
        self._token = token
        self._session = secrets.token_urlsafe(32)
        # Cookies ignore ports, so two consoles on one machine need two names.
        self.cookie = f"pyscan_session_{port}"

    def token_ok(self, candidate: str | None) -> bool:
        return candidate is not None and hmac.compare_digest(candidate.encode(), self._token.encode())

    def session_ok(self, candidate: str | None) -> bool:
        return candidate is not None and hmac.compare_digest(candidate.encode(), self._session.encode())

    @property
    def session(self) -> str:
        return self._session

    def principal(self) -> Principal:
        return LOCAL_OPERATOR


def _headers(scope: Scope) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw_name, raw_value in scope.get("headers", []):
        name = raw_name.decode("latin-1").lower()
        value = raw_value.decode("latin-1")
        # Repeated headers are joined, as HTTP says; a repeated Host then fails the check.
        out[name] = f"{out[name]}, {value}" if name in out else value
    return out


def _cookie(headers: dict[str, str], name: str) -> str | None:
    jar: SimpleCookie = SimpleCookie()
    try:
        jar.load(headers.get("cookie", ""))
    except Exception:  # a malformed Cookie header is simply no cookie
        return None
    morsel = jar.get(name)
    return morsel.value if morsel is not None else None


def _bearer(headers: dict[str, str]) -> str | None:
    value = headers.get("authorization", "")
    scheme, _, credential = value.partition(" ")
    return credential.strip() if scheme.lower() == "bearer" and credential else None


def _offered_token(headers: dict[str, str]) -> str | None:
    for protocol in headers.get("sec-websocket-protocol", "").split(","):
        protocol = protocol.strip()
        if protocol.startswith(BEARER_PROTOCOL):
            return protocol[len(BEARER_PROTOCOL) :]
    return None


class Guard:
    """ASGI middleware: Host, Origin and token checks, before any route runs."""

    def __init__(self, app: ASGIApp, config: ServerConfig, auth: TokenAuthenticator) -> None:
        self.app = app
        self.config = config
        self.auth = auth
        self._hosts = config.allowed_hosts
        self._origins = config.allowed_origins

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        kind = scope["type"]
        if kind not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return
        headers = _headers(scope)
        refusal = self._refusal(scope, headers)
        if refusal is not None:
            status, message = refusal
            await _deny(kind, status, message, send)
            return
        scope.setdefault("state", {})["principal"] = self.auth.principal()
        await self.app(scope, receive, send)

    def _refusal(self, scope: Scope, headers: dict[str, str]) -> tuple[int, str] | None:
        if headers.get("host", "").lower() not in self._hosts:
            return 421, "This console does not answer to that host name."
        origin = headers.get("origin")
        if origin is not None and origin.lower() not in self._origins:
            return 403, "Requests from other sites are refused."
        path: str = scope.get("path", "")
        if scope["type"] == "websocket":
            if not self.auth.token_ok(_offered_token(headers)):
                return 403, "The token is missing or wrong."
            return None
        if path == AUTH_PATH:
            return None  # the route checks the token it carries
        if path.startswith("/api/"):
            if not self.auth.token_ok(_bearer(headers)):
                return 401, "The token is missing or wrong. Open the console from the link pyscan printed."
            return None
        if self.auth.session_ok(_cookie(headers, self.auth.cookie)) or self.auth.token_ok(_bearer(headers)):
            return None
        return 401, "Open the console from the link pyscan printed when it started."


async def _deny(kind: str, status: int, message: str, send: Send) -> None:
    if kind == "websocket":
        # Closing before accepting makes the server answer the handshake with 403.
        await send({"type": "websocket.close", "code": 1008, "reason": message})
        return
    body = message.encode()
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"text/plain; charset=utf-8"),
                (b"content-length", str(len(body)).encode()),
                (b"cache-control", b"no-store"),
                *SECURITY_HEADERS,
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})


SECURITY_HEADERS: tuple[tuple[bytes, bytes], ...] = (
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"no-referrer"),
    (b"x-frame-options", b"DENY"),
    (b"cross-origin-opener-policy", b"same-origin"),
    (b"cross-origin-resource-policy", b"same-origin"),
)


def content_security_policy(config: ServerConfig) -> str:
    """Scripts, styles and connections from this console only; no inline script, no framing."""
    # CSP has no syntax for an IPv6 literal; 'self' covers [::1] in current browsers.
    sockets = " ".join(
        sorted(f"{'wss' if config.tls else 'ws'}://{host}" for host in config.allowed_hosts if not host.startswith("["))
    )
    return (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        f"font-src 'self'; connect-src 'self' {sockets}; base-uri 'none'; form-action 'self'; "
        "frame-ancestors 'none'"
    )


class Headers:
    """ASGI middleware: the security headers on every response."""

    def __init__(self, app: ASGIApp, config: ServerConfig) -> None:
        self.app = app
        self._csp = content_security_policy(config).encode()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = str(scope.get("path", ""))
        api = path.startswith("/api/")
        static = path.startswith("/static/")

        async def with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                present = {name.lower() for name, _ in headers}
                extra = [*SECURITY_HEADERS, (b"content-security-policy", self._csp)]
                if api:
                    extra.append((b"cache-control", b"no-store"))
                elif static:
                    # Revalidate every time (the ETag makes that cheap), so an upgraded
                    # pyscan never runs a page that mixes old and new modules.
                    extra.append((b"cache-control", b"no-cache"))
                headers += [(name, value) for name, value in extra if name not in present]
                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, with_headers)
