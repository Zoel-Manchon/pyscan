"""The HTTP and WebSocket routes: thin, typed, and all under /api/v1.

Each route validates its input (pydantic, with lengths and ranges), checks the
caller's permission, and hands over to the engine. Engine errors are already
one sentence; they reach the console as `{"detail": "..."}` with a 4xx status.

The version in the path is there for the central console: sensors and
browsers of different releases will talk to one server, and v2 can live beside
v1 when the shape has to change.
"""

from __future__ import annotations

import asyncio
import contextlib
import hmac
import html
import sqlite3
import time
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any, Literal

from fastapi import Depends, FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from pyscan import __version__
from pyscan.adapters.output.sanitize import safe_text
from pyscan.adapters.output.siem import Format
from pyscan.server import cmdb, compliance
from pyscan.server.accounts import (
    MAX_NAME,
    MAX_PASSWORD,
    MAX_TOKEN_DAYS,
    ROLE_PERMISSIONS,
    ROLE_WORDS,
    TOKEN_ROLES,
    Accounts,
    CodeNeeded,
    Role,
    Session,
)
from pyscan.server.captures import PROTOCOL_CHOICES, PacketFilter
from pyscan.server.engine import Engine
from pyscan.server.errors import ConfirmationRequired, ConsoleError, EngineError, NotFound
from pyscan.server.oidc import PENDING_SECONDS, Provider, SsoError, account_name, role_for
from pyscan.server.security import (
    NOBODY,
    SUBPROTOCOL,
    Authenticator,
    Guard,
    Headers,
    Permission,
    Principal,
    actor_of,
    remote_of,
)
from pyscan.server.store import Actor, AlertState
from pyscan.server.system import interfaces
from pyscan.server.views import alert_json

if TYPE_CHECKING:
    from pyscan.server.sensors import SensorHub

STATIC = Path(__file__).parent / "static"
HTML_MARK = "__PYSCAN_SESSION__"  # where the page template takes its per-launch key
HEARTBEAT_SECONDS = 15.0
SIEM_POLL_SECONDS = 1.0

Address = Annotated[str, Field(max_length=4000)]
Backend = Literal["auto", "rust", "af_packet", "scapy"]
SeverityName = Literal["critical", "high", "medium", "info", "CRITICAL", "HIGH", "MEDIUM", "INFO"]


# ---------------------------------------------------------------------------
# request bodies
# ---------------------------------------------------------------------------
class BaselineIn(BaseModel):
    hmi: Address = ""
    plcs: Address = ""


class ReplayIn(BaselineIn):
    capture_id: int
    min_severity: SeverityName = "medium"
    speed: float = Field(0.0, ge=0.0, le=100.0, description="0 replays as fast as possible; 1 at capture speed.")
    learned: bool = Field(True, description="Watch for deviations from the newest learned baseline, if there is one.")


class LiveIn(BaseModel):
    iface: str | None = Field(None, max_length=512)
    bpf: str | None = Field(None, max_length=2000)
    backend: Backend = "auto"


class WatchIn(LiveIn, BaselineIn):
    min_severity: SeverityName = "medium"
    learned: bool = True


class LearnIn(LiveIn):
    capture_id: int | None = Field(None, description="Learn from this capture; leave it out to learn from the wire.")
    seconds: int = Field(3600, ge=1, le=7 * 24 * 3600)
    note: str = Field("", max_length=500)


class AcceptIn(BaseModel):
    confirmed: bool = False


class RecordIn(LiveIn):
    max_packets: int = Field(100_000, ge=1, le=1_000_000)


class AlertStateIn(BaseModel):
    ids: list[int] = Field(..., min_length=1, max_length=10_000)
    state: Literal["acknowledged", "closed"]


class AcknowledgeAllIn(BaseModel):
    severity: SeverityName | None = None
    site: str | None = Field(None, max_length=64)


class NoteIn(BaseModel):
    text: str = Field(..., min_length=1, max_length=4000)
    run_id: int | None = None


class AlertNoteIn(BaseModel):
    text: str = Field(..., min_length=1, max_length=4000)


class OpenPathIn(BaseModel):
    path: str = Field(..., min_length=1, max_length=4096)


class TransmitIn(BaseModel):
    technique: str = Field("tcp-connect", max_length=40)
    max_rate: float | None = Field(None, gt=0, le=100_000)
    timeout: float = Field(1.0, ge=0.05, le=30.0)
    retries: int = Field(0, ge=0, le=5)
    confirmed: bool = False


class ScanIn(TransmitIn):
    target: str = Field(..., min_length=1, max_length=255)
    ports: str = Field("1-1024", max_length=2000)
    top_ports: int | None = Field(None, ge=1, le=65535)
    banners: bool = True


class SweepIn(TransmitIn):
    network: str = Field(..., min_length=1, max_length=255)
    ports: str = Field("21,22,23,80,102,443,502,2404,3389,8080,20000,44818", max_length=2000)
    discovery: bool = True


class SiemIn(BaseModel):
    url: str = Field(..., min_length=1, max_length=1000)
    format: Literal["cef", "json"] | None = None


class EnabledIn(BaseModel):
    enabled: bool


class ReportIn(BaseModel):
    run_id: int


class TaskIn(BaseModel):
    source: Literal["alert", "vulnerability", "manual"]
    ref: str | None = Field(None, max_length=128)
    title: str | None = Field(None, max_length=400)
    owner: str | None = Field(None, max_length=128)
    due: float | None = None
    note: str | None = Field(None, max_length=8000)


class TaskPatch(BaseModel):
    title: str | None = Field(None, max_length=400)
    owner: str | None = Field(None, max_length=128)
    due: float | None = None
    state: Literal["open", "in_progress", "done", "accepted_risk"] | None = None
    note: str | None = Field(None, max_length=8000)


class TaskNoteIn(BaseModel):
    kind: Literal["comment", "evidence"] = "comment"
    text: str = Field(..., min_length=1, max_length=8000)


class RiskIn(BaseModel):
    reason: str = Field(..., min_length=1, max_length=8000)
    until: float | None = None


class WebhookIn(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048)
    events: list[str] = Field(..., min_length=1, max_length=16)
    confirmed: bool = False


Site = Annotated[str | None, Query(max_length=64, description="A site's name; this console's own when left out.")]


class EnrollIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=64)
    site: str = Field(..., min_length=1, max_length=64)
    confirmed: bool = False


class RevokeIn(BaseModel):
    confirmed: bool = False


class SensorCommandIn(BaseModel):
    action: Literal["restart", "rotate", "filter", "pause", "resume"]
    bpf: str | None = Field(None, max_length=500)
    confirmed: bool = False


class SensorLearnIn(BaseModel):
    seconds: int = Field(3600, ge=10, le=7 * 24 * 3600)
    note: str = Field("", max_length=500)


class SignInIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=MAX_NAME)
    password: str = Field(..., min_length=1, max_length=MAX_PASSWORD)
    code: str | None = Field(None, max_length=32)


class CodeIn(BaseModel):
    code: str = Field(..., min_length=1, max_length=32)


class MfaPolicyIn(BaseModel):
    policy: Literal["off", "managers", "everyone"]


class PasswordIn(BaseModel):
    current: str = Field(..., min_length=1, max_length=MAX_PASSWORD)
    new: str = Field(..., min_length=1, max_length=MAX_PASSWORD)


class UserIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=MAX_NAME)
    role: str = Field(..., min_length=1, max_length=20)


class UserPatch(BaseModel):
    role: str | None = Field(None, min_length=1, max_length=20)
    disabled: bool | None = None


class RetentionIn(BaseModel):
    work_days: int | None = Field(None, ge=1, le=3650)
    audit_days: int | None = Field(None, ge=1, le=3650)
    capture_days: int | None = Field(None, ge=1, le=3650)


class TokenIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=MAX_NAME)
    role: str = Field(..., min_length=1, max_length=20)
    days: int | None = Field(None, ge=1, le=MAX_TOKEN_DAYS)


# ---------------------------------------------------------------------------
# the application
# ---------------------------------------------------------------------------
class Console:
    """The FastAPI app, wrapped in the security middleware, over one engine."""

    def __init__(self, engine: Engine) -> None:
        self.engine = engine
        self.auth = Authenticator(engine.config, engine.accounts)
        self.app = build_app(engine, self.auth)
        self.asgi = Headers(Guard(self.app, engine.config, self.auth), engine.config)

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        await self.asgi(scope, receive, send)


def _principal(request: Request) -> Principal:
    principal: Principal = request.scope.get("state", {}).get("principal")
    return principal


def _session(request: Request) -> Session | None:
    session: Session | None = request.scope.get("state", {}).get("session")
    return session


def requires(permission: Permission) -> Callable[[Request], Actor]:
    """A dependency: the caller, if their principal holds `permission`."""

    def check(request: Request) -> Actor:
        principal = _principal(request)
        if principal is None or not principal.can(permission):
            if principal is not None and principal.must_change:
                raise HTTPException(403, "Choose a new password first: the one you signed in with was for once only.")
            if principal is not None and principal.must_enroll:
                raise HTTPException(403, "Set up two-factor sign-in first: this console asks it of your account.")
            raise HTTPException(403, f"This needs the {permission.value} permission, which your role does not have.")
        return actor_of(request.scope)

    return check


def signed_in(request: Request) -> Actor:
    """A dependency: anyone signed in, whatever their role (their own session, their own password)."""
    principal = _principal(request)
    if principal is None or principal is NOBODY:
        raise HTTPException(401, "You are signed out: sign in again.")
    return actor_of(request.scope)


Viewer = Annotated[Actor, Depends(requires(Permission.VIEW))]
Operator = Annotated[Actor, Depends(requires(Permission.OPERATE))]
Transmitter = Annotated[Actor, Depends(requires(Permission.TRANSMIT))]
Configurer = Annotated[Actor, Depends(requires(Permission.CONFIGURE))]
Manager = Annotated[Actor, Depends(requires(Permission.MANAGE))]
SignedIn = Annotated[Actor, Depends(signed_in)]


def _page(name: str) -> str:
    return (STATIC / name).read_text(encoding="utf-8")


def build_app(engine: Engine, auth: Authenticator) -> FastAPI:
    config = engine.config

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        async def watch_siem() -> None:
            # The forwarders count on their own threads; this turns a change into an event.
            while True:
                await asyncio.sleep(SIEM_POLL_SECONDS)
                try:
                    engine.siem.publish()
                except sqlite3.ProgrammingError:
                    return  # the engine was closed before this app's lifespan ended

        task = asyncio.create_task(watch_siem())
        try:
            yield
        finally:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

    app = FastAPI(
        title="pyscan console",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url="/api/v1/openapi.json",
        lifespan=lifespan,
    )
    index = _page("index.html")
    accounts = auth.accounts

    def need_accounts() -> Accounts:
        if accounts is None:
            raise NotFound("This console has no accounts: the desktop window is the person at its keyboard.")
        return accounts

    @app.exception_handler(ConsoleError)
    async def console_error(_request: Request, exc: ConsoleError) -> JSONResponse:
        body: dict[str, Any] = {"detail": str(exc)}
        if isinstance(exc, ConfirmationRequired):
            body["plan"] = exc.plan
        if isinstance(exc, CodeNeeded):
            body["second_factor"] = True
        return JSONResponse(body, status_code=exc.status)

    # -- the page -----------------------------------------------------------
    def with_cookie(response: Response, session: Session) -> Response:
        response.set_cookie(auth.cookie, session.id, httponly=True, samesite="strict", secure=config.tls, path="/")
        return response

    @app.get("/auth", include_in_schema=False)
    async def launch_link(request: Request, token: str = "") -> Response:
        if not auth.token_ok(token):
            return PlainTextResponse(
                "That link is out of date: open the console from the link pyscan printed when it started.",
                status_code=401,
            )
        session = auth.open_launch(remote_of(request.scope))
        if accounts is not None:
            engine.store.audit(Actor(auth.launch.name, remote_of(request.scope)), "session.open", "launch link")
        return with_cookie(RedirectResponse("/", status_code=303), session)

    @app.get("/", include_in_schema=False)
    async def page(request: Request) -> HTMLResponse:
        session = _session(request)
        key = session.key if session is not None else config.token  # a bearer of the token itself
        return HTMLResponse(index.replace(HTML_MARK, key), headers={"cache-control": "no-store"})

    @app.get("/login", include_in_schema=False)
    async def login_page(request: Request) -> Response:
        need_accounts()
        if _session(request) is not None:
            return RedirectResponse("/", status_code=303)
        return HTMLResponse(_page("login.html"), headers={"cache-control": "no-store"})

    app.mount("/static", StaticFiles(directory=STATIC), name="static")

    # -- single sign-on ---------------------------------------------------------
    provider: Provider | None = None
    if config.oidc is not None and accounts is not None:
        provider = Provider(config.oidc, config.redirect_uri)
    sso_cookie = f"pyscan_sso_{config.port}"

    def sso_label() -> str | None:
        return provider.label if provider is not None else None

    def sso_page(title: str, message: str, status: int, *, onward: str = "/login",
                 onward_text: str = "Back to sign-in") -> HTMLResponse:
        """A page of its own for the end of a sign-in: the provider's words are escaped, never markup."""
        refresh = f'<meta http-equiv="refresh" content="0; url={onward}">' if status == 200 else ""
        body = (
            '<!doctype html><html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            '<meta name="referrer" content="no-referrer"><meta name="color-scheme" content="dark">'
            f'{refresh}<title>Sign in · pyscan</title><link rel="icon" href="/static/icon.svg" type="image/svg+xml">'
            '<link rel="stylesheet" href="/static/console.css"></head><body class="signin-page"><main class="signin">'
            '<div class="signin-ident"><span class="wordmark">pyscan</span></div>'
            f'<div class="plate signin-form"><h1>{html.escape(title)}</h1><p>{html.escape(message)}</p>'
            f'<a class="button" href="{onward}">{html.escape(onward_text)}</a></div></main></body></html>'
        )
        return HTMLResponse(body, status_code=status, headers={"cache-control": "no-store"})

    def need_sso() -> Provider:
        if provider is None:
            raise NotFound("This console has no single sign-on.")
        return provider

    @app.get("/sso", include_in_schema=False)
    async def sso_start() -> Response:
        sso = need_sso()
        try:
            url, pending = await run_in_threadpool(sso.begin)
        except SsoError as exc:
            return sso_page("Single sign-on is not working", str(exc), 502)
        response = RedirectResponse(url, status_code=303)
        # Lax, not Strict: the provider sends the browser back from another site, and this must come with it.
        response.set_cookie(sso_cookie, pending.state, max_age=int(PENDING_SECONDS), httponly=True, samesite="lax",
                            secure=config.tls, path="/sso")
        return response

    @app.get("/sso/callback", include_in_schema=False)
    async def sso_callback(request: Request, code: str = Query("", max_length=4096),
                           state: str = Query("", max_length=256), error: str = Query("", max_length=200)) -> Response:
        sso = need_sso()
        accounts = need_accounts()
        remote = remote_of(request.scope)
        refused = Actor("identity provider", remote)
        if error:
            engine.store.audit(refused, "session.refused", "sso", reason=safe_text(error))
            return sso_page("Not signed in", f"{sso.label} did not sign you in ({safe_text(error)}).", 401)
        expected = request.cookies.get(sso_cookie, "")
        if not state or not hmac.compare_digest(state.encode(), expected.encode()):
            return sso_page("Not signed in", "This sign-in was not started in this browser: start again here.", 400)
        try:
            claims = await run_in_threadpool(sso.finish, code, sso.take(state))
        except SsoError as exc:
            engine.store.audit(refused, "session.refused", "sso", reason=str(exc))
            return sso_page("Not signed in", str(exc), 401)
        name, display = account_name(claims)
        role = role_for(claims, sso.config)
        if role is None:
            engine.store.audit(Actor(safe_text(name or claims["sub"])[:64], remote), "session.refused", "sso",
                               reason="no mapped role")
            return sso_page("No role at this console",
                            f"Your account at {sso.label} holds none of the groups this console gives a role to. "
                            "Ask an administrator to map one of your groups to a role.", 403)
        try:
            session = await run_in_threadpool(accounts.sign_in_sso, sso.issuer, claims["sub"], name, display, role,
                                              remote)
        except ConsoleError as exc:
            return sso_page("Not signed in", str(exc), exc.status)
        # A page, not a redirect: the session cookie is Strict, and the browser sends it only on a navigation
        # that starts here, not on one that began at the provider.
        page = sso_page("Signed in", "Opening the console.", 200, onward="/", onward_text="Open the console")
        with_cookie(page, session)
        page.delete_cookie(sso_cookie, path="/sso", httponly=True, samesite="lax", secure=config.tls)
        return page

    # -- who is signed in ----------------------------------------------------

    @app.get("/api/v1/session/options")
    async def session_options() -> dict[str, Any]:
        """What the sign-in page offers; the one API route that needs no session."""
        return {"accounts": accounts is not None, "sso": sso_label()}

    @app.get("/api/v1/session")
    async def who(request: Request, _actor: SignedIn) -> dict[str, Any]:
        principal = _principal(request)
        return {
            "name": principal.name,
            "user_id": principal.user_id,
            "role": principal.role,
            "permissions": sorted(p.value for p in principal.permissions),
            "source": principal.source,
            "must_change": principal.must_change,
            "must_enroll": principal.must_enroll,
            "accounts": accounts is not None,
            "sso": sso_label(),
            "roles": [{"role": role.value, "permissions": sorted(p.value for p in ROLE_PERMISSIONS[role]),
                       "words": ROLE_WORDS[role]} for role in Role],
            "token_roles": [role.value for role in TOKEN_ROLES],
        }

    @app.post("/api/v1/session", status_code=201)
    async def sign_in(request: Request, body: SignInIn) -> Response:
        accounts = need_accounts()
        session = await run_in_threadpool(accounts.sign_in, body.name, body.password, remote_of(request.scope),
                                          body.code)
        response = JSONResponse({"name": session.principal.name, "must_change": session.principal.must_change,
                                 "must_enroll": session.principal.must_enroll}, status_code=201)
        return with_cookie(response, session)

    @app.delete("/api/v1/session", status_code=204)
    async def sign_out(request: Request, _actor: SignedIn) -> Response:
        session = _session(request)
        if session is not None:
            if accounts is not None:
                accounts.sign_out(session)
            else:
                auth.sessions.close(session)
        response = Response(status_code=204)
        response.delete_cookie(auth.cookie, path="/", httponly=True, samesite="strict", secure=config.tls)
        return response

    @app.post("/api/v1/session/password", status_code=204)
    async def change_password(request: Request, body: PasswordIn, actor: SignedIn) -> Response:
        accounts = need_accounts()
        await run_in_threadpool(accounts.change_password, _principal(request), body.current, body.new, actor.remote)
        return Response(status_code=204)

    # -- accounts -------------------------------------------------------------
    @app.get("/api/v1/users")
    async def list_users(_actor: Manager) -> list[Any]:
        accounts = need_accounts()
        return accounts.list()

    @app.post("/api/v1/users", status_code=201)
    async def add_user(body: UserIn, actor: Manager) -> dict[str, Any]:
        accounts = need_accounts()
        return await run_in_threadpool(accounts.add, body.name, body.role, actor)

    @app.patch("/api/v1/users/{user_id}")
    async def change_user(user_id: int, body: UserPatch, actor: Manager) -> dict[str, Any]:
        accounts = need_accounts()
        if body.role is None and body.disabled is None:
            raise EngineError("Say what to change: a role, or whether the account is disabled.")
        user: dict[str, Any] = {}
        if body.role is not None:
            user = accounts.set_role(user_id, body.role, actor)
        if body.disabled is not None:
            user = accounts.set_disabled(user_id, body.disabled, actor)
        return user

    @app.post("/api/v1/users/{user_id}/password", status_code=201)
    async def reset_password(user_id: int, actor: Manager) -> dict[str, Any]:
        accounts = need_accounts()
        return await run_in_threadpool(accounts.reset_password, user_id, actor)

    @app.post("/api/v1/users/{user_id}/mfa/reset")
    async def reset_mfa(user_id: int, actor: Manager) -> dict[str, Any]:
        accounts = need_accounts()
        return await run_in_threadpool(accounts.reset_mfa, user_id, actor)

    @app.get("/api/v1/mfa/policy")
    async def mfa_policy(_actor: Manager) -> dict[str, Any]:
        return {"policy": need_accounts().mfa_policy()}

    @app.put("/api/v1/mfa/policy")
    async def set_mfa_policy(body: MfaPolicyIn, actor: Manager) -> dict[str, Any]:
        accounts = need_accounts()
        return {"policy": await run_in_threadpool(accounts.set_mfa_policy, body.policy, actor)}

    @app.get("/api/v1/session/mfa")
    async def my_mfa(request: Request, _actor: SignedIn) -> dict[str, Any]:
        return need_accounts().mfa_status(_principal(request))

    @app.post("/api/v1/session/mfa", status_code=201)
    async def start_mfa(request: Request, _actor: SignedIn) -> dict[str, Any]:
        return await run_in_threadpool(need_accounts().start_mfa, _principal(request), remote_of(request.scope))

    @app.post("/api/v1/session/mfa/confirm")
    async def confirm_mfa(request: Request, body: CodeIn, _actor: SignedIn) -> dict[str, Any]:
        return await run_in_threadpool(need_accounts().confirm_mfa, _principal(request), body.code,
                                       remote_of(request.scope))

    @app.post("/api/v1/session/mfa/disable", status_code=204)
    async def disable_mfa(request: Request, body: CodeIn, _actor: SignedIn) -> Response:
        await run_in_threadpool(need_accounts().disable_mfa, _principal(request), body.code, remote_of(request.scope))
        return Response(status_code=204)

    @app.delete("/api/v1/users/{user_id}/sessions")
    async def end_sessions(user_id: int, actor: Manager) -> dict[str, Any]:
        accounts = need_accounts()
        return {"closed": accounts.sign_out_everywhere(user_id, actor)}

    # -- what the console keeps ---------------------------------------------
    @app.get("/api/v1/maintenance")
    async def maintenance(_actor: Manager) -> dict[str, Any]:
        return await run_in_threadpool(engine.maintenance.status)

    @app.put("/api/v1/retention")
    async def set_retention(body: RetentionIn, actor: Manager) -> dict[str, Any]:
        # Only what the request names changes; null means "keep it for good".
        return await run_in_threadpool(engine.maintenance.set_policy, body.model_dump(exclude_unset=True), actor)

    @app.post("/api/v1/retention/purge")
    async def purge_now(actor: Manager) -> dict[str, Any]:
        return await run_in_threadpool(engine.maintenance.purge, actor)

    @app.get("/api/v1/audit/chain")
    async def audit_chain(_actor: Manager) -> dict[str, Any]:
        return await run_in_threadpool(engine.maintenance.chain)

    @app.put("/api/v1/audit/chain/export")
    async def audit_head_export(body: EnabledIn, actor: Manager) -> dict[str, Any]:
        return await run_in_threadpool(engine.maintenance.set_head_export, body.enabled, actor)

    # -- service tokens -------------------------------------------------------
    @app.get("/api/v1/tokens")
    async def list_tokens(_actor: Manager) -> list[Any]:
        accounts = need_accounts()
        return accounts.tokens()

    @app.post("/api/v1/tokens", status_code=201)
    async def add_token(body: TokenIn, actor: Manager) -> dict[str, Any]:
        accounts = need_accounts()
        return await run_in_threadpool(accounts.add_token, body.name, body.role, body.days, actor)

    @app.delete("/api/v1/tokens/{token_id}")
    async def revoke_token(token_id: int, actor: Manager) -> dict[str, Any]:
        accounts = need_accounts()
        return accounts.revoke_token(token_id, actor)

    # -- status -------------------------------------------------------------
    @app.get("/api/v1/status")
    async def status(_actor: Viewer) -> dict[str, Any]:
        return await run_in_threadpool(engine.status)

    @app.get("/api/v1/interfaces")
    async def list_interfaces(_actor: Viewer) -> list[dict[str, Any]]:
        return await run_in_threadpool(interfaces)

    @app.get("/api/v1/techniques")
    async def techniques(_actor: Viewer) -> list[dict[str, Any]]:
        return engine.techniques()

    @app.get("/api/v1/audit")
    async def audit(_actor: Manager, limit: int = Query(200, ge=1, le=1000), before: int | None = None) -> list[Any]:
        return engine.store.audit_log(limit, before)

    # -- runs ---------------------------------------------------------------
    @app.get("/api/v1/runs")
    async def runs(_actor: Viewer, kind: str | None = None, limit: int = Query(50, ge=1, le=500)) -> list[Any]:
        return engine.runs(kind, limit)

    @app.get("/api/v1/runs/{run_id}")
    async def run(run_id: int, _actor: Viewer) -> dict[str, Any]:
        return engine.run(run_id)

    @app.post("/api/v1/runs/{run_id}/stop")
    async def stop(run_id: int, actor: Operator) -> dict[str, Any]:
        return {"stopping": engine.cancel(run_id, actor)}

    # -- monitor ------------------------------------------------------------
    @app.get("/api/v1/baseline")
    async def get_baseline(_actor: Viewer) -> dict[str, str]:
        return engine.baseline()

    @app.put("/api/v1/baseline")
    async def put_baseline(body: BaselineIn, actor: Configurer) -> dict[str, str]:
        return engine.set_baseline(body.hmi, body.plcs, actor)

    @app.post("/api/v1/monitor/replay", status_code=201)
    async def replay(body: ReplayIn, actor: Operator) -> dict[str, Any]:
        return engine.start_replay(
            body.capture_id, body.hmi, body.plcs, body.min_severity, body.speed, actor, body.learned
        )

    @app.post("/api/v1/monitor/watch", status_code=201)
    async def watch(body: WatchIn, actor: Operator) -> dict[str, Any]:
        return await run_in_threadpool(
            engine.start_watch, body.iface, body.bpf, body.backend, body.hmi, body.plcs, body.min_severity, actor,
            body.learned,
        )

    # -- the learned baseline -----------------------------------------------
    @app.get("/api/v1/baselines")
    async def baselines(_actor: Viewer, site: Site = None) -> dict[str, Any]:
        return engine.learned(site)

    @app.get("/api/v1/baselines/{version}")
    async def baseline_matrix(version: int, _actor: Viewer, site: Site = None) -> dict[str, Any]:
        return engine.learned_matrix(version, site)

    @app.post("/api/v1/baselines/learn", status_code=201)
    async def learn(body: LearnIn, actor: Configurer) -> dict[str, Any]:
        return await run_in_threadpool(
            engine.start_learning, body.capture_id, body.iface, body.bpf, body.backend, body.seconds, body.note,
            actor,
        )

    @app.post("/api/v1/alerts/{alert_id}/accept")
    async def accept(alert_id: int, body: AcceptIn, actor: Configurer) -> dict[str, Any]:
        return engine.accept_deviation(alert_id, body.confirmed, actor)

    @app.get("/api/v1/alerts")
    async def alerts(
        _actor: Viewer,
        state: Annotated[list[str] | None, Query()] = None,
        severity: SeverityName | None = None,
        run_id: int | None = None,
        before: int | None = None,
        category: Literal["rule", "deviation", "asset", "sensor"] | None = None,
        site: Site = None,
        limit: int = Query(200, ge=1, le=1000),
    ) -> list[Any]:
        rows = engine.store.alerts(
            states=state or (),
            severity=severity.upper() if severity else None,
            run_id=run_id,
            before=before,
            category=category,
            site=site,
            limit=limit,
        )
        return [alert_json(row) for row in rows]

    @app.get("/api/v1/alerts/banner")
    async def banner(_actor: Viewer) -> dict[str, Any]:
        return engine.banner()

    @app.get("/api/v1/alerts/{alert_id}")
    async def alert(alert_id: int, _actor: Viewer) -> dict[str, Any]:
        row = engine.store.alert(alert_id)
        if row is None:
            raise NotFound(f"There is no alert {alert_id}.")
        return alert_json(row)

    @app.post("/api/v1/alerts/state")
    async def alert_state(body: AlertStateIn, actor: Operator) -> dict[str, Any]:
        moved = engine.set_alert_state(body.ids, AlertState(body.state), actor)
        return {"moved": moved}

    @app.post("/api/v1/alerts/acknowledge-all")
    async def acknowledge_all(body: AcknowledgeAllIn, actor: Operator) -> dict[str, Any]:
        moved = engine.acknowledge_all(body.severity.upper() if body.severity else None, actor, body.site)
        return {"moved": moved}

    @app.post("/api/v1/alerts/{alert_id}/notes", status_code=201)
    async def alert_note(alert_id: int, body: AlertNoteIn, actor: Operator) -> dict[str, Any]:
        return engine.add_alert_note(alert_id, body.text, actor)

    @app.get("/api/v1/hostile")
    async def hostile(_actor: Viewer, run_id: int | None = None) -> list[Any]:
        return engine.store.hostile_sources(run_id)

    @app.get("/api/v1/timeline")
    async def timeline(_actor: Viewer, run_id: int | None = None, limit: int = Query(300, ge=1, le=2000)) -> list[Any]:
        return engine.store.timeline(run_id, limit)

    @app.post("/api/v1/timeline", status_code=201)
    async def note(body: NoteIn, actor: Operator) -> dict[str, Any]:
        return engine.add_note(body.text, body.run_id, actor)

    # -- captures -----------------------------------------------------------
    @app.get("/api/v1/captures")
    async def captures(_actor: Viewer) -> list[Any]:
        return engine.captures.list()

    @app.put("/api/v1/captures/upload", status_code=201)
    async def upload(request: Request, actor: Configurer, name: str = Query(..., max_length=255)) -> dict[str, Any]:
        return await engine.captures.upload(name, request.stream(), actor)

    @app.post("/api/v1/captures/open", status_code=201)
    async def open_path(body: OpenPathIn, actor: Configurer) -> dict[str, Any]:
        return await run_in_threadpool(engine.captures.open_path, body.path, actor)

    @app.delete("/api/v1/captures/{capture_id}", status_code=204)
    async def delete_capture(capture_id: int, actor: Configurer) -> Response:
        engine.captures.delete(capture_id, actor)
        return Response(status_code=204)

    @app.get("/api/v1/captures/{capture_id}/packets")
    async def packets(
        capture_id: int,
        _actor: Viewer,
        offset: int = Query(0, ge=0),
        limit: int = Query(100, ge=1, le=500),
        protocol: str | None = Query(None, max_length=20),
        host: str | None = Query(None, max_length=64),
        port: int | None = Query(None, ge=0, le=65535),
    ) -> dict[str, Any]:
        if protocol and protocol not in PROTOCOL_CHOICES:
            raise EngineError(f"Filter by one of: {', '.join(PROTOCOL_CHOICES)}.")
        wanted = PacketFilter(protocol or None, (host or "").strip() or None, port)
        return await run_in_threadpool(engine.captures.packets, capture_id, offset, limit, wanted)

    @app.get("/api/v1/captures/{capture_id}/packets/{number}")
    async def packet(capture_id: int, number: int, _actor: Viewer) -> dict[str, Any]:
        return await run_in_threadpool(engine.captures.packet, capture_id, number)

    @app.post("/api/v1/captures/record", status_code=201)
    async def record(body: RecordIn, actor: Operator) -> dict[str, Any]:
        return await run_in_threadpool(
            engine.start_recording, body.iface, body.bpf, body.backend, body.max_packets, actor
        )

    # -- scan and sweep -----------------------------------------------------
    @app.post("/api/v1/scans", status_code=201)
    async def scan(body: ScanIn, actor: Transmitter) -> dict[str, Any]:
        return engine.start_scan(
            body.target, body.ports, body.top_ports, body.technique, body.max_rate, body.timeout, body.retries,
            body.banners, body.confirmed, actor,
        )

    @app.post("/api/v1/sweeps", status_code=201)
    async def sweep(body: SweepIn, actor: Transmitter) -> dict[str, Any]:
        return engine.start_sweep(
            body.network, body.ports, body.technique, body.discovery, body.max_rate, body.timeout, body.retries,
            body.confirmed, actor,
        )

    @app.get("/api/v1/runs/{run_id}/results")
    async def results(run_id: int, _actor: Viewer) -> list[Any]:
        return engine.scan_results(run_id)

    @app.get("/api/v1/assets")
    async def assets(_actor: Viewer, site: Site = None) -> list[Any]:
        return engine.assets(site)

    @app.get("/api/v1/assets/changes")
    async def asset_changes(
        _actor: Viewer, address: str | None = Query(None, max_length=64), limit: int = Query(200, ge=1, le=2000),
        site: Site = None,
    ) -> list[Any]:
        return engine.asset_changes(address, limit, site)

    # -- sites and sensors --------------------------------------------------
    @app.get("/api/v1/sites")
    async def sites(_actor: Viewer) -> list[Any]:
        return await run_in_threadpool(engine.sites)

    def hub() -> SensorHub:
        if engine.sensors is None:
            raise EngineError("This console takes no sensors: start it with --sensors [HOST:]PORT.")
        return engine.sensors

    @app.get("/api/v1/sensors")
    async def sensors(_actor: Viewer) -> dict[str, Any]:
        if engine.sensors is None:
            return {"enabled": False, "sensors": [], "pending": [], "listening": None, "fingerprint": None}
        return {"enabled": True, **await run_in_threadpool(engine.sensors.sensors)}

    @app.post("/api/v1/sensors/enroll", status_code=201)
    async def enroll(body: EnrollIn, actor: Manager) -> dict[str, Any]:
        return await run_in_threadpool(hub().enroll, body.name, body.site, body.confirmed, actor)

    @app.delete("/api/v1/sensors/enrollments/{enrollment_id}")
    async def cancel_enrollment(enrollment_id: int, actor: Manager) -> dict[str, Any]:
        return await run_in_threadpool(hub().cancel_enrollment, enrollment_id, actor)

    @app.post("/api/v1/sensors/{sensor_id}/revoke")
    async def revoke(sensor_id: int, body: RevokeIn, actor: Manager) -> dict[str, Any]:
        return await run_in_threadpool(hub().revoke, sensor_id, body.confirmed, actor)

    @app.post("/api/v1/sensors/{sensor_id}/learn", status_code=201)
    async def sensor_learn(sensor_id: int, body: SensorLearnIn, actor: Configurer) -> dict[str, Any]:
        return await run_in_threadpool(hub().learn, sensor_id, body.seconds, body.note, actor)

    @app.post("/api/v1/sensors/{sensor_id}/command", status_code=201)
    async def sensor_command(sensor_id: int, body: SensorCommandIn, actor: Manager) -> dict[str, Any]:
        return await run_in_threadpool(hub().command, sensor_id, body.action, body.bpf, body.confirmed, actor)

    # -- SIEM ---------------------------------------------------------------
    @app.get("/api/v1/siem")
    async def siem(_actor: Viewer) -> dict[str, Any]:
        return {"destinations": engine.siem.destinations(), "summary": engine.siem.summary(),
                "files_allowed": config.local_paths}

    @app.post("/api/v1/siem/destinations", status_code=201)
    async def add_destination(body: SiemIn, actor: Configurer) -> dict[str, Any]:
        fmt = Format(body.format) if body.format else None
        return await run_in_threadpool(engine.siem.add, body.url, fmt, actor)

    @app.delete("/api/v1/siem/destinations/{entry_id}", status_code=204)
    async def remove_destination(entry_id: str, actor: Configurer) -> Response:
        engine.siem.remove(entry_id, actor)
        return Response(status_code=204)

    @app.patch("/api/v1/siem/destinations/{entry_id}")
    async def enable_destination(entry_id: str, body: EnabledIn, actor: Configurer) -> dict[str, Any]:
        return await run_in_threadpool(engine.siem.set_enabled, entry_id, body.enabled, actor)

    @app.post("/api/v1/siem/test")
    async def siem_test(body: SiemIn, actor: Operator) -> dict[str, Any]:
        fmt = Format(body.format) if body.format else None
        return await run_in_threadpool(engine.siem.test, body.url, fmt, actor)

    # -- outgoing webhooks -------------------------------------------------------
    @app.get("/api/v1/webhooks")
    async def webhooks(_actor: Configurer) -> dict[str, Any]:
        return await run_in_threadpool(engine.webhooks.hooks)

    @app.post("/api/v1/webhooks", status_code=201)
    async def add_webhook(body: WebhookIn, actor: Configurer) -> dict[str, Any]:
        return await run_in_threadpool(engine.webhooks.add, body.url, body.events, body.confirmed, actor)

    @app.delete("/api/v1/webhooks/{hook_id}", status_code=204)
    async def remove_webhook(hook_id: str, actor: Configurer) -> Response:
        await run_in_threadpool(engine.webhooks.remove, hook_id, actor)
        return Response(status_code=204)

    @app.patch("/api/v1/webhooks/{hook_id}")
    async def enable_webhook(hook_id: str, body: EnabledIn, actor: Configurer) -> dict[str, Any]:
        return await run_in_threadpool(engine.webhooks.set_enabled, hook_id, body.enabled, actor)

    @app.post("/api/v1/webhooks/{hook_id}/test")
    async def test_webhook(hook_id: str, actor: Configurer) -> dict[str, Any]:
        return await run_in_threadpool(engine.webhooks.test, hook_id, actor)

    @app.post("/api/v1/webhooks/dead/{delivery_id}/retry", status_code=204)
    async def retry_delivery(delivery_id: int, actor: Configurer) -> Response:
        await run_in_threadpool(engine.webhooks.retry, delivery_id, actor)
        return Response(status_code=204)

    @app.delete("/api/v1/webhooks/dead/{delivery_id}", status_code=204)
    async def discard_delivery(delivery_id: int, actor: Configurer) -> Response:
        await run_in_threadpool(engine.webhooks.discard, delivery_id, actor)
        return Response(status_code=204)

    # -- remediation tasks ---------------------------------------------------------
    @app.get("/api/v1/tasks")
    async def tasks(
        _actor: Viewer, site: Site = None, state: str | None = Query(None, max_length=32),
    ) -> dict[str, Any]:
        return await run_in_threadpool(engine.tasks.listing, engine.site_store(site), state)

    @app.post("/api/v1/tasks", status_code=201)
    async def create_task(body: TaskIn, actor: Configurer, site: Site = None) -> dict[str, Any]:
        return await run_in_threadpool(lambda: engine.create_task(
            source=body.source, ref=body.ref, title=body.title, owner=body.owner, due=body.due, note=body.note,
            actor=actor, site=site))

    @app.get("/api/v1/tasks/{task_id}")
    async def task(task_id: int, _actor: Viewer) -> dict[str, Any]:
        return engine.tasks.get(task_id)

    @app.patch("/api/v1/tasks/{task_id}")
    async def update_task(task_id: int, body: TaskPatch, request: Request, actor: Configurer) -> dict[str, Any]:
        principal = _principal(request)
        manager = principal is not None and principal.can(Permission.MANAGE)
        return await run_in_threadpool(engine.tasks.update, task_id, body.model_dump(exclude_unset=True), actor,
                                       manager=manager)

    @app.post("/api/v1/tasks/{task_id}/notes", status_code=201)
    async def task_note(task_id: int, body: TaskNoteIn, actor: Configurer) -> dict[str, Any]:
        return await run_in_threadpool(engine.tasks.add_note, task_id, body.kind, body.text, actor)

    @app.post("/api/v1/tasks/{task_id}/accept-risk")
    async def accept_risk(task_id: int, body: RiskIn, actor: Manager) -> dict[str, Any]:
        return await run_in_threadpool(engine.tasks.accept_risk, task_id, body.reason, body.until, actor)

    # -- compliance and the CMDB export ---------------------------------------------
    @app.get("/api/v1/compliance/{framework}")
    async def compliance_report(framework: str, _actor: Viewer) -> dict[str, Any]:
        return await run_in_threadpool(engine.compliance, framework)

    @app.get("/api/v1/compliance/{framework}/export")
    async def compliance_export(
        framework: str, actor: Viewer, format: Literal["md", "html"] = Query("md"),  # noqa: A002
    ) -> Response:
        report = await run_in_threadpool(engine.compliance, framework, actor)
        name = f"pyscan-{framework}-{time.strftime('%Y%m%d', time.gmtime(report['made_at']))}"
        if format == "html":
            return HTMLResponse(compliance.page(report), headers={
                "Content-Disposition": f'attachment; filename="{name}.html"'})
        return PlainTextResponse(compliance.markdown(report), media_type="text/markdown; charset=utf-8",
                                 headers={"Content-Disposition": f'attachment; filename="{name}.md"'})

    @app.get("/api/v1/assets/export")
    async def export_assets(
        actor: Viewer, site: Site = None, format: Literal["csv", "json"] = Query("json"),  # noqa: A002
    ) -> Response:
        body, media, count = await run_in_threadpool(cmdb.export, engine, site, format)
        engine.store.audit(actor, "assets.export", site or config.site, format=format, devices=count)
        stamp = time.strftime("%Y%m%d")
        return Response(body, media_type=media, headers={
            "Content-Disposition": f'attachment; filename="pyscan-inventory-{stamp}.{format}"'})

    # -- lab and reports ----------------------------------------------------
    @app.get("/api/v1/lab")
    async def lab_state(_actor: Viewer) -> dict[str, Any]:
        return engine.lab()

    @app.post("/api/v1/lab", status_code=201)
    async def lab(actor: Operator) -> dict[str, Any]:
        made = await run_in_threadpool(engine.make_lab_capture, actor)
        return {"capture": made.capture, "normal": made.normal, "hmi": made.hmi, "plcs": made.plcs}

    @app.post("/api/v1/lab/advisories", status_code=201)
    async def lab_advisories(actor: Configurer) -> dict[str, Any]:
        return await run_in_threadpool(engine.advisories.import_practice, actor)

    # -- known vulnerabilities ------------------------------------------------
    @app.get("/api/v1/vulnerabilities")
    async def vulnerabilities(
        _actor: Viewer, site: Site = None, address: str | None = Query(None, max_length=64),
    ) -> dict[str, Any]:
        return await run_in_threadpool(engine.vulnerabilities, site, address)

    @app.get("/api/v1/advisories")
    async def advisories(_actor: Viewer) -> dict[str, Any]:
        return engine.advisories.status()

    @app.put("/api/v1/advisories/import", status_code=201)
    async def import_advisories(
        request: Request, actor: Configurer, name: str = Query(..., max_length=255),
    ) -> dict[str, Any]:
        raw = await engine.advisories.gather(name, request.stream())
        return await run_in_threadpool(engine.advisories.import_bytes, raw, name, actor)

    @app.get("/api/v1/advisories/{cve}")
    async def advisory(cve: str, _actor: Viewer) -> dict[str, Any]:
        return engine.advisories.advisory(cve)

    @app.get("/api/v1/reports")
    async def reports(_actor: Viewer) -> list[Any]:
        return engine.store.reports()

    @app.post("/api/v1/reports", status_code=201)
    async def write_report(body: ReportIn, actor: Operator) -> dict[str, Any]:
        return await run_in_threadpool(engine.write_report, body.run_id, actor)

    @app.get("/api/v1/reports/{report_id}")
    async def report(report_id: int, _actor: Viewer) -> dict[str, Any]:
        row = engine.store.report(report_id)
        if row is None:
            raise NotFound(f"There is no report {report_id}.")
        return row

    @app.get("/api/v1/reports/{report_id}/download")
    async def download(report_id: int, _actor: Viewer) -> Response:
        row = engine.store.report(report_id)
        if row is None:
            raise NotFound(f"There is no report {report_id}.")
        name = f"pyscan-report-{report_id}.md"
        return Response(
            row["body"],
            media_type="text/markdown; charset=utf-8",
            headers={"content-disposition": f'attachment; filename="{name}"'},
        )

    # -- live updates -------------------------------------------------------
    @app.websocket("/api/v1/events")
    async def events(socket: WebSocket) -> None:
        await socket.accept(subprotocol=SUBPROTOCOL)
        subscription = engine.bus.subscribe()
        session: Session | None = socket.scope.get("state", {}).get("session")
        token: str | None = socket.scope.get("state", {}).get("token")
        remote = remote_of(socket.scope)
        try:
            await socket.send_json({"kind": "hello", "at": time.time(), "version": __version__})
            while True:
                batch, lagged = await subscription.next(timeout=HEARTBEAT_SECONDS)
                ended = (session is not None and not auth.alive(session)) or (
                    token is not None and await run_in_threadpool(auth.by_key, token, remote) is None)
                if ended:
                    # Signed out, disabled, or its role no longer lets it watch: the stream ends with it.
                    await socket.close(code=1008, reason="The session ended: sign in again.")
                    return
                if not batch and not lagged:
                    await socket.send_json({"kind": "ping", "at": time.time()})
                    continue
                await socket.send_json(
                    {"kind": "batch", "lagged": lagged, "events": [event.as_json() for event in batch]}
                )
        except (WebSocketDisconnect, RuntimeError, OSError):
            pass
        finally:
            engine.bus.unsubscribe(subscription)

    return app

