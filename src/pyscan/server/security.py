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
   can read a response or send the custom header below. Signing in with a
   password needs an Origin, so no other site can sign a browser in either.
3. A session, required on everything else:
   - `/auth?token=...`, the link pyscan prints, opens one with the per-launch
     token. In the desktop window that is the person at the keyboard; on a
     served console it is the way in for whoever can read the server's
     output, to make the first accounts and to get back in.
   - On a served console, people sign in at `/login` with a password, or
     through the organisation's identity provider (`oidc.py`).
   - Either way the browser gets an HttpOnly, SameSite=Strict cookie for the
     page, and the page gets the session's own key from a meta tag, which only
     a page holding the cookie, on this origin, can read.
   - Every `/api` request needs that key, or the per-launch token, in
     `Authorization: Bearer`. A cookie alone is not enough there, because a
     cookie is sent on a page's behalf and a header is not.
   - Another program uses a service token, in the same header: it reaches
     the API and the event stream only, never the page.
   - A WebSocket offers the key as a subprotocol (`bearer.<key>`), since
     browsers cannot set headers on one.

Each request that passes carries a `Principal`, and every route names the
permission it needs (`api.py`); the role an account holds decides which
permissions its principal has (`accounts.py`).
"""

from __future__ import annotations

import hmac
from collections.abc import Awaitable, Callable, MutableMapping
from http.cookies import SimpleCookie
from typing import Any

from pyscan.server.accounts import (
    LAUNCH_ADMIN,
    LOCAL_OPERATOR,
    TOKEN_PREFIX,
    Accounts,
    Permission,
    Principal,
    Role,
    Session,
    Sessions,
)
from pyscan.server.config import ServerConfig
from pyscan.server.store import Actor

__all__ = [
    "LOCAL_OPERATOR",
    "SUBPROTOCOL",
    "Authenticator",
    "Guard",
    "Headers",
    "Permission",
    "Principal",
    "Role",
    "actor_of",
    "content_security_policy",
]

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

SUBPROTOCOL = "pyscan.v1"
BEARER_PROTOCOL = "bearer."
AUTH_PATH = "/auth"
LOGIN_PATH = "/login"
SESSION_PATH = "/api/v1/session"
NOBODY = Principal("nobody", frozenset())

# What a browser that is not signed in may fetch: the sign-in page and what it needs.
PUBLIC_PAGES = frozenset({LOGIN_PATH, "/static/js/login.js", "/static/console.css", "/static/icon.svg", "/sso",
                          "/sso/callback"})


def actor_of(scope: Scope) -> Actor:
    principal: Principal = scope.get("state", {}).get("principal", LOCAL_OPERATOR)
    return Actor(principal.name, remote_of(scope))


def remote_of(scope: Scope) -> str:
    client = scope.get("client")
    return str(client[0]) if client else "local"


class Authenticator:
    """The per-launch token, the sessions people have signed in to, and the cookie that names one."""

    def __init__(self, config: ServerConfig, accounts: Accounts | None = None) -> None:
        self._token = config.token
        self.accounts = accounts if config.accounts else None
        self.sessions = accounts.sessions if accounts is not None else Sessions()
        # The launch link is the person at the keyboard in the window, an administrator on a served console.
        self.launch = LAUNCH_ADMIN if config.accounts else LOCAL_OPERATOR
        # Cookies ignore ports, so two consoles on one machine need two names.
        self.cookie = f"pyscan_session_{config.port}"
        self.secure = config.tls

    def token_ok(self, candidate: str | None) -> bool:
        return candidate is not None and hmac.compare_digest(candidate.encode(), self._token.encode())

    def open_launch(self, remote: str) -> Session:
        """A session for whoever opened the launch link; the window's never times out."""
        return self.sessions.open(self.launch, remote, lasting=self.accounts is None)

    def by_key(self, candidate: str | None, remote: str = "local") -> tuple[Principal, Session | None] | None:
        """Who a bearer credential is: the per-launch token, a session's key, or a service token."""
        if self.token_ok(candidate):
            return self.launch, None
        if candidate and self.accounts is not None and candidate.startswith(TOKEN_PREFIX):
            principal = self.accounts.token_principal(candidate, remote)
            return (principal, None) if principal is not None else None
        session = self._current(self.sessions.by_key(candidate))
        return (session.principal, session) if session is not None else None

    def by_cookie(self, candidate: str | None) -> Session | None:
        return self._current(self.sessions.by_cookie(candidate))

    def alive(self, session: Session) -> bool:
        """Whether a session may still watch the console: what an open WebSocket asks now and then."""
        return self._current(session) is not None and self.sessions.alive(session)

    def _current(self, session: Session | None) -> Session | None:
        if session is None or self.accounts is None:
            return session
        return self.accounts.current(session)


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
    """ASGI middleware: Host, Origin and session checks, before any route runs."""

    def __init__(self, app: ASGIApp, config: ServerConfig, auth: Authenticator) -> None:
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
        state = scope.setdefault("state", {})
        state["principal"] = NOBODY
        state["session"] = None
        refusal = self._refusal(scope, headers, state)
        if refusal is not None:
            status, message = refusal
            await _deny(kind, status, message, send)
            return
        await self.app(scope, receive, send)

    def _refusal(self, scope: Scope, headers: dict[str, str], state: dict[str, Any]) -> tuple[int, str] | None:
        if headers.get("host", "").lower() not in self._hosts:
            return 421, "This console does not answer to that host name."
        origin = headers.get("origin")
        if origin is not None and origin.lower() not in self._origins:
            return 403, "Requests from other sites are refused."
        path: str = scope.get("path", "")
        if scope["type"] == "websocket":
            offered = _offered_token(headers)
            found = self.auth.by_key(offered, remote_of(scope))
            if found is None:
                return 403, "The session key is missing or wrong."
            if not found[0].can(Permission.VIEW):
                return 403, "This session cannot watch the console yet."
            state["principal"], state["session"] = found
            if found[0].source == "token":
                state["token"] = offered  # checked again while the stream is open, so revoking ends it
            return None
        if path == AUTH_PATH:
            return None  # the route checks the token it carries
        accounts = self.auth.accounts is not None
        if path.startswith("/api/"):
            bearer = _bearer(headers)
            found = self.auth.by_key(bearer, remote_of(scope))
            if found is not None:
                state["principal"], state["session"] = found
                return None
            if accounts and path == f"{SESSION_PATH}/options":
                return None
            if accounts and path == SESSION_PATH and scope.get("method") == "POST":
                # Signing in needs this console's own Origin, so no other site can sign a browser in.
                return None if origin is not None else (403, "Sign in from the console's own page.")
            if accounts and bearer and bearer.startswith(TOKEN_PREFIX):
                return 401, "This service token is not valid here: it was revoked, it expired, or it was never issued."
            if accounts:
                return 401, "You are signed out: sign in again."
            return 401, "The token is missing or wrong. Open the console from the link pyscan printed."
        session = self.auth.by_cookie(_cookie(headers, self.auth.cookie))
        if session is not None:
            state["principal"], state["session"] = session.principal, session
            return None
        found = self.auth.by_key(_bearer(headers), remote_of(scope))
        if found is not None and found[0].source != "token":  # a token is for the API, not the page
            state["principal"], state["session"] = found
            return None
        if accounts and path in PUBLIC_PAGES:
            return None
        if accounts and path == "/":
            return 303, LOGIN_PATH
        if accounts:
            return 401, "Sign in at /login first."
        return 401, "Open the console from the link pyscan printed when it started."


async def _deny(kind: str, status: int, message: str, send: Send) -> None:
    if kind == "websocket":
        # Closing before accepting makes the server answer the handshake with 403.
        await send({"type": "websocket.close", "code": 1008, "reason": message})
        return
    if status == 303:
        await send({"type": "http.response.start", "status": 303,
                    "headers": [(b"location", message.encode()), (b"content-length", b"0"),
                                (b"cache-control", b"no-store"), *SECURITY_HEADERS]})
        await send({"type": "http.response.body", "body": b""})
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
