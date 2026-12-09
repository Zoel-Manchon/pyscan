"""A sensor's side of the link: enrolling once, then reporting for as long as it runs.

Enrolling connects with the console's certificate pinned by the token's
fingerprint, sends a certificate request with the token's one-time secret,
and keeps what comes back only if it holds together: the certificate is for
the key it just made, and both it and the console's certificate were issued
by the CA the console sent.

Reporting is one loop that never gives up while the sensor runs: connect,
say hello, take the welcome (the site's baseline and inventory, and how far
the console got), then send the spool's items a batch at a time, each batch
acknowledged before the next. A lost link is retried after a delay that
doubles up to five minutes, with jitter so a site's sensors do not all come
back at once; nothing is lost meanwhile, because the spool keeps it.

Renewing happens on the reporting link, at most once per link: when the
sensor's certificate has `RENEW_DAYS` or fewer left and the console said it
renews, the sensor makes a new key and asks. What comes back is kept only if
it is for that key and issued by the CA the sensor already trusts; the next
link presents it.
"""

from __future__ import annotations

import asyncio
import hmac
import secrets
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, Protocol

from cryptography import x509

from pyscan import __version__
from pyscan.adapters.sensor import identity as identities
from pyscan.adapters.sensor import pki
from pyscan.adapters.sensor.identity import Identity
from pyscan.adapters.sensor.spool import Spool
from pyscan.adapters.sensor.wire import LINK_ERRORS, close, describe, read_message, send
from pyscan.domain import sensor_link
from pyscan.domain.inventory import Known
from pyscan.domain.sensor_link import Command, EnrollmentToken, LearnOrder, LinkError, SiteBaseline, Status

CONNECT_SECONDS = 15.0
HEARTBEAT_SECONDS = 15.0
ACK_SECONDS = 60.0
FIRST_DELAY, LAST_DELAY = 1.0, 300.0
_JITTER = secrets.SystemRandom()
_FROM_CONSOLE = frozenset({"ack", "baseline", "learn", "renewed", "command", "error"})
DAY = 86_400.0


class EnrollError(Exception):
    """Enrolling failed, in one sentence that says what to do."""


class Refused(Exception):
    """The console ended the link and said why: a revoked certificate, say."""


class Controls(Protocol):
    """What the uplink hands the sensor service: the console's orders, and a question about its state."""

    def use_baseline(self, baseline: SiteBaseline | None) -> None: ...

    def use_known(self, known: Mapping[str, Known]) -> None: ...

    def learn(self, order: LearnOrder) -> None: ...

    def status(self, spooled: int, dropped: int) -> Status: ...

    def command(self, order: Command) -> str | None:
        """Carry out restart, filter, pause or resume; None when done, else why not, in one sentence."""
        ...


async def enroll(
    token: EnrollmentToken,
    folder: Path,
    *,
    hostname: str,
    address: tuple[str, int] | None = None,
    timeout: float = CONNECT_SECONDS,
) -> Identity:
    host, port = address or (token.host, token.port)
    key = pki.new_key()
    csr = pki.make_csr(key, hostname or "sensor")
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=pki.pinning_context()), timeout=timeout
        )
    except LINK_ERRORS as exc:
        raise EnrollError(f"Cannot reach the console at {host}:{port}: {describe(exc)}.") from exc
    try:
        ssl_object = writer.get_extra_info("ssl_object")
        der = ssl_object.getpeercert(binary_form=True) if ssl_object is not None else None
        if not der or not hmac.compare_digest(pki.fingerprint(der), token.fingerprint):
            raise EnrollError(
                f"The console at {host}:{port} is not the one that issued this token: its certificate does not "
                "match the token. Nothing was sent."
            )
        await send(writer, sensor_link.enroll(token.enrollment, token.secret, csr, hostname),
                   limit=sensor_link.MAX_ENROLL_FRAME)
        message = await read_message(reader, frozenset({"enrolled", "error"}), limit=sensor_link.MAX_ENROLL_FRAME,
                                     timeout=timeout)
    except LINK_ERRORS as exc:
        raise EnrollError(f"Enrolling with {host}:{port} failed: {describe(exc)}.") from exc
    finally:
        await close(writer)
    if message["type"] == "error":
        raise EnrollError(f"The console refused: {sensor_link.read_error(message)}")
    try:
        enrolled = sensor_link.read_enrolled(message)
        certificate = pki.load_certificate(enrolled.certificate)
        ca = pki.load_certificate(enrolled.ca)
        console = x509.load_der_x509_certificate(der)
    except (LinkError, pki.PkiError, ValueError) as exc:
        raise EnrollError(f"The console's answer cannot be read ({exc}). Nothing was saved.") from exc
    if not (pki.same_key(certificate, key) and pki.issued_by(certificate, ca) and pki.issued_by(console, ca)):
        raise EnrollError("The console's answer does not hold together (certificate, key and CA disagree). "
                          "Nothing was saved.")
    return identities.save(folder, enrolled, host, port, pki.key_pem(key))


class Uplink:
    def __init__(
        self,
        identity: Identity,
        spool: Spool,
        controls: Controls,
        *,
        source: str,
        session: str | None = None,
        log: Callable[[str], None] = lambda _line: None,
        heartbeat: float = HEARTBEAT_SECONDS,
    ) -> None:
        self.identity = identity
        self.spool = spool
        self.controls = controls
        self.source = source
        self.session = session or secrets.token_urlsafe(12)
        self.heartbeat = heartbeat
        self._log = log
        self.connected = False
        self.state = "starting"
        self.acked = 0
        self._acked = asyncio.Event()
        self._renews = False  # this link's console signs renewals
        self._asked = False  # a renewal was asked for on this link
        self._pending: pki.PrivateKey | None = None  # the key a renewal was asked for
        self._forced = False  # an administrator asked for a new certificate now
        self._outbox: list[dict[str, Any]] = []  # answers to commands, sent by the send loop

    def _say(self, state: str) -> None:
        if state != self.state:
            self.state = state
            self._log(state)

    async def run(self, stop: Callable[[], bool]) -> None:
        """Report until `stop()`; every failure short of that is retried."""
        delay = FIRST_DELAY
        while not stop():
            try:
                await self._report(stop)
                delay = FIRST_DELAY
            except Refused as exc:
                self._say(f"The console refused this sensor: {exc}")
                delay = LAST_DELAY
            except LINK_ERRORS as exc:
                self._say(f"Lost the console at {self.identity.console}: {describe(exc)}" if self.connected
                          else f"Cannot reach the console at {self.identity.console}: {describe(exc)}")
            finally:
                self.connected = False
            if stop():
                break
            wait = min(delay, LAST_DELAY) * (0.5 + _JITTER.random())
            await _sleep(wait, stop)
            delay = min(delay * 2, LAST_DELAY)

    async def _report(self, stop: Callable[[], bool]) -> None:
        context = pki.client_context(self.identity.cert_path, self.identity.key_path, self.identity.ca_path)
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(self.identity.host, self.identity.port, ssl=context), timeout=CONNECT_SECONDS
        )
        receiver: asyncio.Task[None] | None = None
        try:
            await send(writer, sensor_link.hello(__version__, self.session, self.spool.epoch, self.source))
            message = await read_message(reader, frozenset({"welcome", "error"}), limit=sensor_link.MAX_FRAME,
                                         timeout=ACK_SECONDS)
            if message["type"] == "error":
                raise Refused(sensor_link.read_error(message))
            welcome = sensor_link.read_welcome(message)
            identities.save_cache(self.identity, message.get("baseline"), message.get("known"))
            self.controls.use_baseline(welcome.baseline)
            self.controls.use_known(welcome.known)
            self.spool.ack(welcome.last_seq)
            self.acked = welcome.last_seq
            self._renews, self._asked, self._pending, self._outbox = welcome.renews, False, None, []
            self.connected = True
            version = f", baseline version {welcome.baseline.version}" if welcome.baseline else ", no baseline yet"
            self._say(f"Reporting to {self.identity.console} as {welcome.name} at site {welcome.site}{version}")
            receiver = asyncio.create_task(self._receive(reader))
            await self._send_loop(writer, receiver, stop)
        finally:
            if receiver is not None:
                receiver.cancel()
                await asyncio.gather(receiver, return_exceptions=True)
            await close(writer)

    async def _send_loop(self, writer: asyncio.StreamWriter, receiver: asyncio.Task[None],
                         stop: Callable[[], bool]) -> None:
        beat = 0.0
        while not stop():
            if receiver.done():
                receiver.result()  # raises what ended it
                return
            while self._outbox:
                await send(writer, self._outbox.pop(0))
            if self._forced:
                await self._maybe_renew(writer)
            now = time.monotonic()
            if now - beat >= self.heartbeat:
                beat = now
                status = self.controls.status(self.spool.pending, self.spool.dropped)
                await send(writer, sensor_link.heartbeat(status))
                await self._maybe_renew(writer)
            batch = self.spool.peek(after=self.acked)
            if not batch:
                await _sleep(0.5, stop, receiver)
                continue
            await send(writer, sensor_link.events(batch))
            await self._wait_ack(batch[-1][0], receiver)

    async def _maybe_renew(self, writer: asyncio.StreamWriter) -> None:
        """Ask for a new certificate when this one is near its end (or an administrator asked), once per link."""
        if not self._renews or self._asked:
            return
        ends = identities.certificate_expires(self.identity)
        forced, self._forced = self._forced, False
        if ends is None or (not forced and ends - time.time() > sensor_link.RENEW_DAYS * DAY):
            return
        self._asked = True
        key = pki.new_key()
        self._pending = key
        await send(writer, sensor_link.renew(pki.make_csr(key, self.identity.name)))
        self._log(f"Asked the console to renew this sensor's certificate, which ends {_day(ends)}")

    def _renewed(self, message: Mapping[str, Any]) -> None:
        key, self._pending = self._pending, None
        if key is None:
            self._log("The console sent a certificate this sensor did not ask for: ignored")
            return
        try:
            pem = sensor_link.read_renewed(message)
            certificate = pki.load_certificate(pem)
            ca = pki.load_certificate(self.identity.ca_path.read_bytes())
        except (LinkError, pki.PkiError, OSError) as exc:
            self._log(f"The renewed certificate cannot be read ({exc}): keeping the current one")
            return
        if not (pki.same_key(certificate, key) and pki.issued_by(certificate, ca)):
            self._log("The renewed certificate does not hold together (key and CA disagree): keeping the current one")
            return
        try:
            identities.stage_renewal(self.identity, pki.key_pem(key), pem)
            settled = identities.settle(self.identity)
        except OSError as exc:
            self._log(f"The renewed certificate cannot be saved ({exc}): keeping the current one")
            return
        if settled:
            self._log(f"Certificate renewed, valid until {_day(pki.expires(certificate))}; the next link uses it")

    def _command(self, message: Mapping[str, Any]) -> None:
        """An administrator's order: answered with done, whether it worked or not, never raised on."""
        try:
            order = sensor_link.read_command(message)
        except LinkError as exc:
            request = message.get("request")
            if isinstance(request, int) and not isinstance(request, bool) and 1 <= request < 2**31:
                self._outbox.append(sensor_link.done(request, False, f"The command cannot be read: {exc}"))
            self._log(f"A command from the console cannot be read ({exc}): ignored")
            return
        if order.action == "rotate":
            if not self._renews:
                self._outbox.append(sensor_link.done(order.request, False,
                                                     "This console does not renew over the link."))
                return
            self._forced, self._asked = True, False
            self._outbox.append(sensor_link.done(order.request, True))
            self._log("The console asked for a new certificate now")
            return
        try:
            problem = self.controls.command(order)
        except Exception as exc:  # the sensor's own failure: said to the console, not raised into the link
            problem = f"The sensor could not do it: {exc}"
        self._outbox.append(sensor_link.done(order.request, problem is None, problem))
        what = f"{order.action} ({order.bpf or 'everything'})" if order.action == "filter" else order.action
        self._log(f"The console asked to {what}: " + ("done" if problem is None else problem))

    async def _wait_ack(self, seq: int, receiver: asyncio.Task[None]) -> None:
        deadline = time.monotonic() + ACK_SECONDS
        while self.acked < seq:
            if receiver.done():
                receiver.result()
                raise LinkError("The console closed the link before acknowledging.")
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError
            self._acked.clear()
            waiter = asyncio.create_task(self._acked.wait())
            await asyncio.wait({waiter, receiver}, timeout=left, return_when=asyncio.FIRST_COMPLETED)
            waiter.cancel()

    async def _receive(self, reader: asyncio.StreamReader) -> None:
        while True:
            message = await read_message(reader, _FROM_CONSOLE, limit=sensor_link.MAX_FRAME,
                                         timeout=self.heartbeat * 4)
            kind = message["type"]
            if kind == "ack":
                seq = sensor_link.read_ack(message)
                if seq > self.acked:
                    self.acked = seq
                    self.spool.ack(seq)
                self._acked.set()
            elif kind == "baseline":
                baseline = sensor_link.read_baseline(message)
                identities.save_cache(self.identity, message.get("baseline"), None)
                self.controls.use_baseline(baseline)
                self._log(f"Baseline version {baseline.version} applied" if baseline else "Baseline removed")
            elif kind == "learn":
                order = sensor_link.read_learn(message)
                self.controls.learn(order)
                self._log(f"Learning for {order.seconds} s, as the console asked")
            elif kind == "renewed":
                self._renewed(message)
            elif kind == "command":
                self._command(message)
            else:
                raise Refused(sensor_link.read_error(message))


def _day(ts: float) -> str:
    return time.strftime("%Y-%m-%d", time.gmtime(ts))


async def _sleep(seconds: float, stop: Callable[[], bool], task: asyncio.Task[Any] | None = None) -> None:
    """Wait up to `seconds`, waking early on `stop()` or when `task` finishes."""
    ends = time.monotonic() + seconds
    while not stop() and (task is None or not task.done()):
        left = ends - time.monotonic()
        if left <= 0:
            return
        await asyncio.sleep(min(left, 0.25))
