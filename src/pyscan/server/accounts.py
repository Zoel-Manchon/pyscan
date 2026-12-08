"""Who is signed in, and what each of them may do.

A served console has accounts. Each person signs in, with a password kept
here or through the organisation's identity provider (`oidc.py`), and gets a
role. The role decides which permissions their requests carry; every route
names the one it needs (`api.py`). The desktop window keeps one principal,
the person at the keyboard, with every permission.

- Passwords are hashed with scrypt (stdlib), a salt per password, and
  compared in constant time. The policy follows NIST SP 800-63B: a length
  floor, no composition rules, and not the account's own name.
- An administrator never chooses someone's password: adding an account or
  resetting one makes a one-time password, shown once, which must be changed
  at the first sign-in. Until it is, the session carries no permission.
- Failed sign-ins are counted per account and per address; past the limit,
  the next attempt waits. A wrong name and a wrong password take the same
  time and get the same answer, so the answer says nothing about which names
  exist.
- Sessions live in memory: a restart signs everyone out. Each has its own
  cookie (the page) and its own key (the API), so signing one out, or
  disabling an account, ends exactly what it should.
- The last enabled administrator cannot be demoted or disabled, so the
  console never locks itself out; the launch link `pyscan server` prints is
  the way back in for whoever can read the server's output.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from enum import StrEnum
from typing import Any

from pyscan.adapters.output.sanitize import safe_text
from pyscan.server.errors import ConsoleError, EngineError, NotFound
from pyscan.server.events import EventBus
from pyscan.server.store import Actor, Row, Store


class Permission(StrEnum):
    VIEW = "view"  # read anything
    OPERATE = "operate"  # acknowledge alarms, write notes, replay, record, reports
    TRANSMIT = "transmit"  # scan and sweep: put packets on someone's network
    CONFIGURE = "configure"  # SIEM destinations, the baseline, captures, sensor learning
    MANAGE = "manage"  # accounts and roles, sensor credentials, the audit log


class Role(StrEnum):
    VIEWER = "viewer"
    OPERATOR = "operator"
    ANALYST = "analyst"
    ENGINEER = "engineer"
    ADMIN = "admin"


# Each role holds the one before it and adds to it; scanning is the
# engineer's, because on an OT network a scan can be the incident.
ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.VIEWER: frozenset({Permission.VIEW}),
    Role.OPERATOR: frozenset({Permission.VIEW, Permission.OPERATE}),
    Role.ANALYST: frozenset({Permission.VIEW, Permission.OPERATE, Permission.CONFIGURE}),
    Role.ENGINEER: frozenset({Permission.VIEW, Permission.OPERATE, Permission.CONFIGURE, Permission.TRANSMIT}),
    Role.ADMIN: frozenset(Permission),
}

ROLE_WORDS: dict[Role, str] = {
    Role.VIEWER: "Reads everything, changes nothing",
    Role.OPERATOR: "Works the alarms: acknowledges, notes, replays, records, writes reports",
    Role.ANALYST: "An operator who also sets the baseline, the captures, SIEM forwarding and sensor learning",
    Role.ENGINEER: "An analyst who may also scan and sweep",
    Role.ADMIN: "Everything, plus accounts, sensor credentials and the audit log",
}

RANK = {role: index for index, role in enumerate(Role)}


@dataclass(frozen=True, slots=True)
class Principal:
    """Who a request comes from, and what it may do."""

    name: str
    permissions: frozenset[Permission] = field(default_factory=lambda: frozenset(Permission))
    role: str | None = None
    user_id: int | None = None
    source: str = "launch"  # launch, local or sso
    must_change: bool = False

    def can(self, permission: Permission) -> bool:
        return permission in self.permissions


LOCAL_OPERATOR = Principal("local operator")
LAUNCH_ADMIN = Principal("launch link", role=Role.ADMIN.value)


class AccountError(EngineError):
    """A request about accounts that cannot be done, in one sentence (400)."""


class SignInRefused(ConsoleError):
    status = 401


class SlowDown(ConsoleError):
    status = 429


# -- passwords -------------------------------------------------------------
MIN_PASSWORD = 12
MAX_PASSWORD = 1024
MAX_NAME = 64
# scrypt at N=2^15, r=8: about 32 MiB and a tenth of a second per check.
SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 1
_SALT_BYTES = 16
_KEY_BYTES = 32


def _scrypt(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, maxmem=128 * r * n * 2,
                          dklen=_KEY_BYTES)


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(_SALT_BYTES)
    key = _scrypt(password, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P)
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${key.hex()}"


def verify_password(password: str, stored: str | None) -> bool:
    """True only for the right password; a malformed or missing hash never matches."""
    if not stored:
        return False
    try:
        scheme, n, r, p, salt, key = stored.split("$")
        if scheme != "scrypt":
            return False
        expected = bytes.fromhex(key)
        actual = _scrypt(password, bytes.fromhex(salt), int(n), int(r), int(p))
    except (ValueError, MemoryError):
        return False
    return hmac.compare_digest(actual, expected)


# Checked against when the name is unknown, so a wrong name costs what a wrong password does.
_DECOY = hash_password(secrets.token_urlsafe(24))


def check_password(name: str, password: str) -> None:
    if len(password) < MIN_PASSWORD:
        raise AccountError(f"A password needs at least {MIN_PASSWORD} characters; a few words together are easy to "
                           "remember and hard to guess.")
    if len(password) > MAX_PASSWORD:
        raise AccountError(f"A password can be at most {MAX_PASSWORD} characters.")
    if password.strip().lower() == name.strip().lower():
        raise AccountError("A password cannot be the account's own name.")


def one_time_password() -> str:
    """Four groups of five from an alphabet with no look-alikes: about 100 bits, easy to read out."""
    alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
    return "-".join("".join(secrets.choice(alphabet) for _ in range(5)) for _ in range(4))


def canonical_name(name: str) -> str:
    text = name.strip()
    if not text or len(text) > MAX_NAME:
        raise AccountError(f"An account name has between 1 and {MAX_NAME} characters.")
    allowed = set("abcdefghijklmnopqrstuvwxyz0123456789._-@")
    if not set(text.lower()) <= allowed:
        raise AccountError("An account name uses letters, digits, dot, dash, underscore and @ only.")
    return text.lower()


def parse_role(text: str) -> Role:
    try:
        return Role(text.strip().lower())
    except ValueError as exc:
        raise AccountError(f"There is no role {text!r}: choose {', '.join(role.value for role in Role)}.") from exc


def principal_for(user: Row) -> Principal:
    """The principal an account's sessions carry right now: none of its permissions while it must change."""
    role = Role(user["role"])
    must_change = bool(user["must_change"])
    return Principal(
        name=user["name"],
        permissions=frozenset() if must_change else ROLE_PERMISSIONS[role],
        role=role.value,
        user_id=int(user["id"]),
        source=user["source"],
        must_change=must_change,
    )


# -- throttling --------------------------------------------------------------
class Throttle:
    """Failures per key in a sliding window; past the limit, a wait that doubles with each further failure."""

    def __init__(self, limit: int, window: float, base_wait: float, max_wait: float,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.limit = limit
        self.window = window
        self.base_wait = base_wait
        self.max_wait = max_wait
        self._clock = clock
        self._failures: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def wait(self, key: str) -> float:
        """Seconds before `key` may try again; 0 when it may now."""
        now = self._clock()
        with self._lock:
            recent = [at for at in self._failures.get(key, []) if now - at < self.window]
            self._failures[key] = recent
            over = len(recent) - self.limit + 1
            if over <= 0:
                if not recent:
                    self._failures.pop(key, None)
                return 0.0
            pause = min(self.max_wait, self.base_wait * 2.0 ** (over - 1))
            return max(0.0, recent[-1] + pause - now)

    def failed(self, key: str) -> None:
        with self._lock:
            self._failures.setdefault(key, []).append(self._clock())
            if len(self._failures) > 10_000:  # bounded: the oldest keys go first
                for stale in list(self._failures)[:1000]:
                    del self._failures[stale]

    def clear(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)


# -- sessions ------------------------------------------------------------------
IDLE_SECONDS = 8 * 3600  # a shift
ABSOLUTE_SECONDS = 12 * 3600
MAX_SESSIONS = 10_000
# How soon a change made outside this process (`pyscan users` on the command line) reaches open sessions.
RECHECK_SECONDS = 15.0


@dataclass(slots=True)
class Session:
    id: str  # the page's cookie
    key: str  # the API's bearer
    principal: Principal
    remote: str
    created: float
    seen: float
    lasting: bool = False  # the desktop window's: it lasts as long as the console runs
    checked: float = 0.0  # when the account behind it was last read from the database (monotonic)


class Sessions:
    """Signed-in sessions, in memory, each found by its cookie or by its key."""

    def __init__(self, clock: Callable[[], float] = time.time, idle: float = IDLE_SECONDS,
                 absolute: float = ABSOLUTE_SECONDS) -> None:
        self._clock = clock
        self._idle = idle
        self._absolute = absolute
        self._by_id: dict[str, Session] = {}
        self._by_key: dict[str, Session] = {}
        self._lock = threading.Lock()

    def open(self, principal: Principal, remote: str, *, lasting: bool = False) -> Session:
        now = self._clock()
        session = Session(secrets.token_urlsafe(32), secrets.token_urlsafe(32), principal, remote, now, now, lasting)
        with self._lock:
            if len(self._by_id) >= MAX_SESSIONS:  # bounded: the longest idle goes first
                oldest = min(self._by_id.values(), key=lambda s: s.seen)
                self._by_id.pop(oldest.id, None)
                self._by_key.pop(oldest.key, None)
            self._by_id[session.id] = session
            self._by_key[session.key] = session
        return session

    def _live(self, session: Session | None) -> Session | None:
        if session is None:
            return None
        now = self._clock()
        if not session.lasting and (now - session.seen > self._idle or now - session.created > self._absolute):
            self._forget(session)
            return None
        session.seen = now
        return session

    def by_cookie(self, cookie: str | None) -> Session | None:
        if not cookie:
            return None
        with self._lock:
            session = self._by_id.get(cookie)
        return self._live(session)

    def by_key(self, key: str | None) -> Session | None:
        if not key:
            return None
        with self._lock:
            session = self._by_key.get(key)
        return self._live(session)

    def _forget(self, session: Session) -> None:
        with self._lock:
            self._by_id.pop(session.id, None)
            self._by_key.pop(session.key, None)

    def close(self, session: Session) -> None:
        self._forget(session)

    def alive(self, session: Session) -> bool:
        """Whether a session still stands and may watch, without counting the question as activity."""
        now = self._clock()
        with self._lock:
            known = self._by_id.get(session.id) is session
        expired = not session.lasting and (now - session.seen > self._idle or now - session.created > self._absolute)
        return known and not expired and session.principal.can(Permission.VIEW)

    def close_user(self, user_id: int) -> int:
        with self._lock:
            mine = [s for s in self._by_id.values() if s.principal.user_id == user_id]
        for session in mine:
            self._forget(session)
        return len(mine)

    def refresh_user(self, user_id: int, principal: Principal) -> None:
        """A role or a password changed: the account's open sessions carry what it holds now."""
        with self._lock:
            for session in self._by_id.values():
                if session.principal.user_id == user_id:
                    session.principal = principal

    def count(self, user_id: int) -> int:
        with self._lock:
            return sum(1 for s in self._by_id.values() if s.principal.user_id == user_id)


# -- the accounts service ----------------------------------------------------------
class Accounts:
    """Accounts, sign-in and roles: every change audited, and sessions kept in step."""

    def __init__(self, store: Store, bus: EventBus | None = None, sessions: Sessions | None = None) -> None:
        self.store = store
        self.bus = bus
        self.sessions = sessions or Sessions()
        self.by_name = Throttle(limit=5, window=900.0, base_wait=30.0, max_wait=900.0)
        self.by_remote = Throttle(limit=20, window=900.0, base_wait=30.0, max_wait=900.0)

    # -- reading -----------------------------------------------------------
    def exist(self) -> bool:
        return self.store.count_users() > 0

    def list(self) -> list[Row]:
        return [self._json(user) for user in self.store.users()]

    def _json(self, user: Row) -> Row:
        return {
            "id": user["id"],
            "name": safe_text(user["name"]),
            "display": safe_text(user["display"]),
            "role": user["role"],
            "source": user["source"],
            "must_change": bool(user["must_change"]),
            "created_at": user["created_at"],
            "created_by": safe_text(user["created_by"]),
            "last_login": user["last_login"],
            "disabled_at": user["disabled_at"],
            "disabled_by": safe_text(user["disabled_by"]) if user["disabled_by"] else None,
            "signed_in": self.sessions.count(int(user["id"])),
        }

    def _user(self, user_id: int) -> Row:
        user = self.store.user_by_id(user_id)
        if user is None:
            raise NotFound(f"There is no account {user_id}.")
        return user

    # -- signing in ----------------------------------------------------------
    def sign_in(self, name: str, password: str, remote: str) -> Session:
        """A session for the right name and password; one sentence, the same for every wrong one, otherwise."""
        key = name.strip().lower()[:MAX_NAME]
        wait = max(self.by_name.wait(key), self.by_remote.wait(remote))
        if wait > 0:
            raise SlowDown(f"Too many failed sign-ins: try again in {max(1, round(wait))} seconds.")
        user = self.store.user_by_name(key) if key else None
        stored = user["password"] if user is not None and user["source"] == "local" else None
        good = verify_password(password, stored if stored else _DECOY) and stored is not None
        if not good or user is None or user["disabled_at"] is not None:
            self.by_name.failed(key)
            self.by_remote.failed(remote)
            self.store.audit(Actor(safe_text(key) or "(no name)", remote), "session.refused", "password")
            raise SignInRefused("That name and password do not match an enabled account.")
        self.by_name.clear(key)
        return self._open(user, remote, "password")

    def sign_in_sso(self, issuer: str, subject: str, name: str, display: str, role: Role, remote: str) -> Session:
        """The identity provider vouched for `subject`: its account, made on first sign-in, with the mapped role."""
        user = self.store.user_by_subject(issuer, subject)
        actor = Actor("identity provider", remote)
        if user is None:
            wanted = canonical_name(name) if name else f"sso-{secrets.token_hex(4)}"
            chosen = wanted
            while self.store.user_by_name(chosen) is not None:
                chosen = f"{wanted}-{secrets.token_hex(2)}"
            user = self.store.add_user(chosen, display or chosen, role.value, "sso", None, False, actor.principal,
                                       issuer=issuer, subject=subject)
            self.store.audit(actor, "user.add", chosen, role=role.value, source="sso")
            self._changed()
        elif user["disabled_at"] is not None:
            self.store.audit(Actor(user["name"], remote), "session.refused", "sso", reason="disabled")
            raise SignInRefused("This account is disabled at this console: ask an administrator.")
        elif user["role"] != role.value:
            # The identity provider is the source of truth for an SSO account's role.
            self.store.set_user_role(int(user["id"]), role.value)
            self.store.audit(actor, "user.role", user["name"], role=role.value, source="sso")
            user = self._user(int(user["id"]))
            self._changed()
        return self._open(user, remote, "sso")

    def current(self, session: Session) -> Session | None:
        """The session as its account stands now, or None once the account is disabled or gone.

        Changes made through this console reach sessions at once; this re-reads
        the account now and then, so a change made with `pyscan users` while
        the console runs reaches them too.
        """
        user_id = session.principal.user_id
        if user_id is None:
            return session
        now = time.monotonic()
        if now - session.checked < RECHECK_SECONDS:
            return session
        session.checked = now
        user = self.store.user_by_id(user_id)
        if user is None or user["disabled_at"] is not None:
            self.sessions.close(session)
            return None
        principal = principal_for(user)
        if principal != session.principal:
            session.principal = principal
        return session

    def _open(self, user: Row, remote: str, how: str) -> Session:
        self.store.touch_login(int(user["id"]), time.time())
        session = self.sessions.open(principal_for(user), remote)
        self.store.audit(Actor(user["name"], remote), "session.open", how)
        return session

    def sign_out(self, session: Session) -> None:
        self.sessions.close(session)
        self.store.audit(Actor(session.principal.name, session.remote), "session.close")

    def change_password(self, principal: Principal, current: str, new: str, remote: str) -> None:
        if principal.user_id is None or principal.source != "local":
            raise AccountError("Only an account with a password kept here can change it here.")
        user = self._user(principal.user_id)
        wait = self.by_name.wait(user["name"])
        if wait > 0:
            raise SlowDown(f"Too many wrong passwords: try again in {max(1, round(wait))} seconds.")
        if not verify_password(current, user["password"]):
            self.by_name.failed(user["name"])
            raise AccountError("The current password is not right.")
        check_password(user["name"], new)
        if verify_password(new, user["password"]):
            raise AccountError("Choose a password other than the one you have.")
        self.store.set_user_password(int(user["id"]), hash_password(new), must_change=False)
        self.store.audit(Actor(user["name"], remote), "user.password", user["name"])
        self.sessions.refresh_user(int(user["id"]), principal_for(self._user(int(user["id"]))))
        self._changed()

    # -- managing --------------------------------------------------------------
    def add(self, name: str, role: str, actor: Actor, password: str | None = None) -> dict[str, Any]:
        """A new account with a one-time password; or, from the server's command line only, the password given."""
        canonical = canonical_name(name)
        chosen_role = parse_role(role)
        if self.store.user_by_name(canonical) is not None:
            raise AccountError(f"There is already an account named {canonical}.")
        if password is not None:
            check_password(canonical, password)
        given = password is not None
        secret = password if password is not None else one_time_password()
        user = self.store.add_user(canonical, name.strip(), chosen_role.value, "local", hash_password(secret),
                                   not given, actor.principal)
        self.store.audit(actor, "user.add", canonical, role=chosen_role.value, source="local",
                         password="given" if given else "one-time")
        self._changed()
        return {"user": self._json(user), "password": None if given else secret}

    def set_role(self, user_id: int, role: str, actor: Actor) -> Row:
        user = self._user(user_id)
        chosen = parse_role(role)
        if user["source"] == "sso":
            raise AccountError("This account's role comes from the identity provider: change its groups there.")
        if user["role"] == Role.ADMIN.value and chosen is not Role.ADMIN:
            self._keep_an_admin(user_id)
        self.store.set_user_role(user_id, chosen.value)
        self.store.audit(actor, "user.role", user["name"], role=chosen.value, was=user["role"])
        user = self._user(user_id)
        self.sessions.refresh_user(user_id, principal_for(user))
        self._changed()
        return self._json(user)

    def set_disabled(self, user_id: int, disabled: bool, actor: Actor) -> Row:
        user = self._user(user_id)
        if disabled:
            if user["disabled_at"] is not None:
                return self._json(user)
            if user["role"] == Role.ADMIN.value:
                self._keep_an_admin(user_id)
            self.store.set_user_disabled(user_id, time.time(), actor.principal)
            closed = self.sessions.close_user(user_id)
            self.store.audit(actor, "user.disable", user["name"], sessions_closed=closed)
        else:
            if user["disabled_at"] is None:
                return self._json(user)
            self.store.set_user_disabled(user_id, None, None)
            self.store.audit(actor, "user.enable", user["name"])
        self._changed()
        return self._json(self._user(user_id))

    def reset_password(self, user_id: int, actor: Actor) -> dict[str, Any]:
        user = self._user(user_id)
        if user["source"] != "local":
            raise AccountError("This account signs in through the identity provider: it has no password here.")
        password = one_time_password()
        self.store.set_user_password(user_id, hash_password(password), must_change=True)
        closed = self.sessions.close_user(user_id)
        self.store.audit(actor, "user.password.reset", user["name"], sessions_closed=closed)
        self._changed()
        return {"user": self._json(self._user(user_id)), "password": password}

    def sign_out_everywhere(self, user_id: int, actor: Actor) -> int:
        user = self._user(user_id)
        closed = self.sessions.close_user(user_id)
        self.store.audit(actor, "user.sessions.close", user["name"], sessions_closed=closed)
        self._changed()
        return closed

    def _keep_an_admin(self, user_id: int) -> None:
        others = [u for u in self.store.users()
                  if u["role"] == Role.ADMIN.value and u["disabled_at"] is None and int(u["id"]) != user_id]
        if not others:
            raise AccountError("This is the last enabled administrator: make another account an administrator first.")

    def _changed(self) -> None:
        if self.bus is not None:
            self.bus.publish("users", {"count": self.store.count_users()})


def with_permissions(principal: Principal, permissions: frozenset[Permission]) -> Principal:
    return replace(principal, permissions=permissions)
