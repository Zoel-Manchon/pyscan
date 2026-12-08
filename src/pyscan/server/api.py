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
from pyscan.adapters.output.siem import Format
from pyscan.server.captures import PROTOCOL_CHOICES, PacketFilter
from pyscan.server.engine import Engine
from pyscan.server.errors import ConfirmationRequired, ConsoleError, EngineError, NotFound
from pyscan.server.security import (
    SUBPROTOCOL,
    Guard,
    Headers,
    Permission,
    Principal,
    TokenAuthenticator,
    actor_of,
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


Site = Annotated[str | None, Query(max_length=64, description="A site's name; this console's own when left out.")]


class EnrollIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=64)
    site: str = Field(..., min_length=1, max_length=64)
    confirmed: bool = False


class RevokeIn(BaseModel):
    confirmed: bool = False


class SensorLearnIn(BaseModel):
    seconds: int = Field(3600, ge=10, le=7 * 24 * 3600)
    note: str = Field("", max_length=500)


# ---------------------------------------------------------------------------
# the application
# ---------------------------------------------------------------------------
class Console:
    """The FastAPI app, wrapped in the security middleware, over one engine."""

    def __init__(self, engine: Engine) -> None:
        self.engine = engine
        self.auth = TokenAuthenticator(engine.config.token, engine.config.port)
        self.app = build_app(engine, self.auth)
        self.asgi = Headers(Guard(self.app, engine.config, self.auth), engine.config)

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        await self.asgi(scope, receive, send)


def _principal(request: Request) -> Principal:
    principal: Principal = request.scope.get("state", {}).get("principal")
    return principal


def requires(permission: Permission) -> Callable[[Request], Actor]:
    """A dependency: the caller, if their principal holds `permission`."""

    def check(request: Request) -> Actor:
        principal = _principal(request)
        if principal is None or not principal.can(permission):
            raise HTTPException(403, f"This needs the {permission.value} permission.")
        return actor_of(request.scope)

    return check


Viewer = Annotated[Actor, Depends(requires(Permission.VIEW))]
Operator = Annotated[Actor, Depends(requires(Permission.OPERATE))]
Transmitter = Annotated[Actor, Depends(requires(Permission.TRANSMIT))]
Configurer = Annotated[Actor, Depends(requires(Permission.CONFIGURE))]


def _index_html(token: str) -> str:
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    return html.replace(HTML_MARK, token)


def build_app(engine: Engine, auth: TokenAuthenticator) -> FastAPI:
    config = engine.config

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        async def watch_siem() -> None:
            # The forwarders count on their own threads; this turns a change into an event.
            while True:
                await asyncio.sleep(SIEM_POLL_SECONDS)
                engine.siem.publish()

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
    index = _index_html(config.token)

    @app.exception_handler(ConsoleError)
    async def console_error(_request: Request, exc: ConsoleError) -> JSONResponse:
        body: dict[str, Any] = {"detail": str(exc)}
        if isinstance(exc, ConfirmationRequired):
            body["plan"] = exc.plan
        return JSONResponse(body, status_code=exc.status)

    # -- the page -----------------------------------------------------------
    @app.get("/auth", include_in_schema=False)
    async def sign_in(token: str = "") -> Response:
        if not auth.token_ok(token):
            return PlainTextResponse(
                "That link is out of date: open the console from the link pyscan printed when it started.",
                status_code=401,
            )
        response = RedirectResponse("/", status_code=303)
        response.set_cookie(
            auth.cookie, auth.session, httponly=True, samesite="strict", secure=config.tls, path="/"
        )
        return response

    @app.get("/", include_in_schema=False)
    async def page() -> HTMLResponse:
        return HTMLResponse(index, headers={"cache-control": "no-store"})

    app.mount("/static", StaticFiles(directory=STATIC), name="static")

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
    async def audit(_actor: Viewer, limit: int = Query(200, ge=1, le=1000), before: int | None = None) -> list[Any]:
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
        category: Literal["rule", "deviation", "asset"] | None = None,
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
    async def enroll(body: EnrollIn, actor: Configurer) -> dict[str, Any]:
        return await run_in_threadpool(hub().enroll, body.name, body.site, body.confirmed, actor)

    @app.delete("/api/v1/sensors/enrollments/{enrollment_id}")
    async def cancel_enrollment(enrollment_id: int, actor: Configurer) -> dict[str, Any]:
        return await run_in_threadpool(hub().cancel_enrollment, enrollment_id, actor)

    @app.post("/api/v1/sensors/{sensor_id}/revoke")
    async def revoke(sensor_id: int, body: RevokeIn, actor: Configurer) -> dict[str, Any]:
        return await run_in_threadpool(hub().revoke, sensor_id, body.confirmed, actor)

    @app.post("/api/v1/sensors/{sensor_id}/learn", status_code=201)
    async def sensor_learn(sensor_id: int, body: SensorLearnIn, actor: Configurer) -> dict[str, Any]:
        return await run_in_threadpool(hub().learn, sensor_id, body.seconds, body.note, actor)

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

    # -- lab and reports ----------------------------------------------------
    @app.get("/api/v1/lab")
    async def lab_state(_actor: Viewer) -> dict[str, Any]:
        return engine.lab()

    @app.post("/api/v1/lab", status_code=201)
    async def lab(actor: Operator) -> dict[str, Any]:
        made = await run_in_threadpool(engine.make_lab_capture, actor)
        return {"capture": made.capture, "normal": made.normal, "hmi": made.hmi, "plcs": made.plcs}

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
        try:
            await socket.send_json({"kind": "hello", "at": time.time(), "version": __version__})
            while True:
                batch, lagged = await subscription.next(timeout=HEARTBEAT_SECONDS)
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

