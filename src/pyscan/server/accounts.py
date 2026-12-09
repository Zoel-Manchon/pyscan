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
- An account's session is kept in the database as well as in memory, so a
  restart or an upgrade signs nobody out. Only hashes of its cookie and key
  are kept: a copy of the database is not a way in. Each session has its own
  cookie (the page) and its own key (the API), so signing one out, or
  disabling an account, ends exactly what it should.
- Service tokens let another program (a SIEM, a SOAR, a CMDB) read the API
  without a person's account. A token holds a role up to analyst: it can never
  transmit or manage. It is shown once, kept as a hash, may expire, and is
  revoked with one click; each is audited.
- A local account may add a second factor: an authenticator app's six-digit
  code (TOTP, RFC 6238), with ten single-use recovery codes kept as hashes.
  An administrator may require it of administrators or of everyone; an
  account that must and has not yet gets a session with no permission until
  it sets one up. Wrong codes count against the same limits as wrong
  passwords. SSO accounts are left to the identity provider's own MFA.
- The last enabled administrator cannot be demoted or disabled, so the
  console never locks itself out; the launch link `pyscan server` prints is
  the way back in for whoever can read the server's output.
"""

from __future__ import annotations

import base64
import builtins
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
from pyscan.server import qr, totp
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
    must_enroll: bool = False  # the policy asks this account for a second factor it has not set up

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


class CodeNeeded(SignInRefused):
    """The password was right; the second factor is still to come. The page asks for it and sends both again."""

    code = "second_factor"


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


MFA_POLICIES = ("off", "managers", "everyone")


def mfa_required(user: Row, policy: str) -> bool:
    """Whether the policy asks this account for a second factor: local accounts only."""
    if user.get("source") != "local" or policy == "off":
        return False
    return policy == "everyone" or Permission.MANAGE in ROLE_PERMISSIONS[Role(user["role"])]


def principal_for(user: Row, policy: str = "off") -> Principal:
    """The principal an account's sessions carry right now: none of its permissions while it must change its
    password, or set up a second factor the policy asks for."""
    role = Role(user["role"])
    must_change = bool(user["must_change"])
    must_enroll = mfa_required(user, policy) and not user.get("mfa_enabled_at")
    return Principal(
        name=user["name"],
        permissions=frozenset() if must_change or must_enroll else ROLE_PERMISSIONS[role],
        role=role.value,
        user_id=int(user["id"]),
        source=user["source"],
        must_change=must_change,
        must_enroll=must_enroll,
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
# How often a session's last activity is written down: often enough for the idle limit, rarely enough to cost nothing.
TOUCH_SECONDS = 60.0
PURGE_SECONDS = 3600.0


def digest(secret: str) -> str:
    """What the database keeps of a bearer secret: enough to find it, not enough to use it."""
    return hashlib.sha256(secret.encode()).hexdigest()


@dataclass(slots=True)
class Session:
    id: str  # the page's cookie; empty for a session found again by its key alone
    key: str  # the API's bearer
    principal: Principal
    remote: str
    created: float
    seen: float
    lasting: bool = False  # the desktop window's: it lasts as long as the console runs
    checked: float = 0.0  # when the account behind it was last read from the database (monotonic)
    id_hash: str = ""
    key_hash: str = ""
    kept: bool = False  # written to the database, so it outlives a restart
    stored: float = 0.0  # the last activity written there

    def __post_init__(self) -> None:
        self.id_hash = self.id_hash or digest(self.id)
        self.key_hash = self.key_hash or digest(self.key)


class SessionVault:
    """Accounts' sessions in the database, so a restart or an upgrade signs nobody out.

    Only hashes of the cookie and the key are kept. The key is made from the
    cookie with a secret kept beside them, so a page that reloads after a
    restart is given its key again; the hash of a cookie gives nothing.
    """

    def __init__(self, store: Store, resolve: Callable[[int], Principal | None]) -> None:
        self.store = store
        self.resolve = resolve
        self._secret = bytes.fromhex(str(store.setting_once("session_secret", secrets.token_hex(32))))

    def key_for(self, session_id: str) -> str:
        mac = hmac.new(self._secret, b"pyscan session key\0" + session_id.encode(), hashlib.sha256).digest()
        return base64.urlsafe_b64encode(mac).rstrip(b"=").decode()

    def save(self, session: Session) -> None:
        user_id = session.principal.user_id
        if user_id is not None:
            self.store.save_session(session.id_hash, session.key_hash, user_id, session.remote, session.created,
                                    session.seen)


class Sessions:
    """Signed-in sessions, each found by its cookie or by its key: in memory, and in the database when there is one."""

    def __init__(self, clock: Callable[[], float] = time.time, idle: float = IDLE_SECONDS,
                 absolute: float = ABSOLUTE_SECONDS, vault: SessionVault | None = None) -> None:
        self._clock = clock
        self._idle = idle
        self._absolute = absolute
        self.vault = vault
        # Both indexes are by hash, so a session found again by its key alone is found by its cookie later too.
        self._by_id: dict[str, Session] = {}
        self._by_key: dict[str, Session] = {}
        self._lock = threading.Lock()
        self._purged = 0.0
        self._purge()

    def _purge(self) -> None:
        now = self._clock()
        if self.vault is not None and now - self._purged >= PURGE_SECONDS:
            self._purged = now
            self.vault.store.purge_sessions(now - self._idle, now - self._absolute)

    def open(self, principal: Principal, remote: str, *, lasting: bool = False) -> Session:
        now = self._clock()
        session_id = secrets.token_urlsafe(32)
        kept = self.vault is not None and principal.user_id is not None and not lasting
        key = self.vault.key_for(session_id) if self.vault is not None and kept else secrets.token_urlsafe(32)
        session = Session(session_id, key, principal, remote, now, now, lasting, kept=kept, stored=now)
        with self._lock:
            if len(self._by_id) >= MAX_SESSIONS:  # bounded: the longest idle leaves memory first
                oldest = min(self._by_id.values(), key=lambda s: s.seen)
                self._by_id.pop(oldest.id_hash, None)
                self._by_key.pop(oldest.key_hash, None)
            self._by_id[session.id_hash] = session
            self._by_key[session.key_hash] = session
        if kept and self.vault is not None:
            self.vault.save(session)
            self._purge()
        return session

    def _expired(self, session: Session, now: float) -> bool:
        return not session.lasting and (now - session.seen > self._idle or now - session.created > self._absolute)

    def _live(self, session: Session | None) -> Session | None:
        if session is None:
            return None
        now = self._clock()
        if self._expired(session, now):
            self._forget(session)
            return None
        session.seen = now
        if session.kept and self.vault is not None and now - session.stored >= TOUCH_SECONDS:
            session.stored = now
            self.vault.store.touch_session(session.id_hash, now)
        return session

    def _restore(self, row: Row | None, *, cookie: str = "", key: str = "") -> Session | None:
        """A session the database holds but this process has not seen since it started."""
        if row is None or self.vault is None:
            return None
        principal = self.vault.resolve(int(row["user_id"]))
        if principal is None:  # the account is gone or disabled
            self.vault.store.delete_session(row["id_hash"])
            return None
        key = key or self.vault.key_for(cookie)
        restored = Session(cookie, key, principal, row["remote"], float(row["created_at"]), float(row["seen_at"]),
                           id_hash=row["id_hash"], key_hash=row["key_hash"], kept=True, stored=float(row["seen_at"]))
        with self._lock:
            known = self._by_id.get(restored.id_hash)
            if known is not None:  # another request restored it first
                return known
            self._by_id[restored.id_hash] = restored
            self._by_key[restored.key_hash] = restored
        return restored

    def by_cookie(self, cookie: str | None) -> Session | None:
        if not cookie:
            return None
        hashed = digest(cookie)
        with self._lock:
            session = self._by_id.get(hashed)
        if session is None and self.vault is not None:
            session = self._restore(self.vault.store.session_by(id_hash=hashed), cookie=cookie)
        if session is not None and not session.id:
            session.id = cookie
        return self._live(session)

    def by_key(self, key: str | None) -> Session | None:
        if not key:
            return None
        hashed = digest(key)
        with self._lock:
            session = self._by_key.get(hashed)
        if session is None and self.vault is not None:
            session = self._restore(self.vault.store.session_by(key_hash=hashed), key=key)
        return self._live(session)

    def _drop(self, session: Session) -> None:
        with self._lock:
            self._by_id.pop(session.id_hash, None)
            self._by_key.pop(session.key_hash, None)

    def _forget(self, session: Session) -> None:
        self._drop(session)
        if session.kept and self.vault is not None:
            self.vault.store.delete_session(session.id_hash)

    def close(self, session: Session) -> None:
        self._forget(session)

    def still_kept(self, session: Session) -> bool:
        """Whether the database still holds a kept session: one signed out from another process is not."""
        if not session.kept or self.vault is None:
            return True
        return self.vault.store.session_by(id_hash=session.id_hash) is not None

    def alive(self, session: Session) -> bool:
        """Whether a session still stands and may watch, without counting the question as activity."""
        with self._lock:
            known = self._by_id.get(session.id_hash) is session
        return known and not self._expired(session, self._clock()) and session.principal.can(Permission.VIEW)

    def close_user(self, user_id: int) -> int:
        with self._lock:
            mine = [s for s in self._by_id.values() if s.principal.user_id == user_id]
        for session in mine:
            self._drop(session)
        if self.vault is not None:
            return max(self.vault.store.delete_user_sessions(user_id), len(mine))
        return len(mine)

    def refresh_user(self, user_id: int, principal: Principal) -> None:
        """A role or a password changed: the account's open sessions carry what it holds now."""
        with self._lock:
            for session in self._by_id.values():
                if session.principal.user_id == user_id:
                    session.principal = principal

    def count(self, user_id: int) -> int:
        if self.vault is not None:
            now = self._clock()
            return self.vault.store.count_sessions(user_id, now - self._idle, now - self._absolute)
        with self._lock:
            return sum(1 for s in self._by_id.values() if s.principal.user_id == user_id)


# -- service tokens -------------------------------------------------------------------
# bandit B105: the public mark every token starts with, not a secret
TOKEN_PREFIX = "pyscan_"  # nosec B105
# A token is for a program that reads and works alarms: never one that transmits or manages.
TOKEN_ROLES = (Role.VIEWER, Role.OPERATOR, Role.ANALYST)
MAX_TOKEN_DAYS = 730


# -- the accounts service ----------------------------------------------------------
class Accounts:
    """Accounts, sign-in and roles: every change audited, and sessions kept in step."""

    def __init__(self, store: Store, bus: EventBus | None = None, sessions: Sessions | None = None) -> None:
        self.store = store
        self.bus = bus
        self.sessions = sessions or Sessions(vault=SessionVault(store, self.principal_of))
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
            "mfa": bool(user.get("mfa_enabled_at")),
            "created_at": user["created_at"],
            "created_by": safe_text(user["created_by"]),
            "last_login": user["last_login"],
            "disabled_at": user["disabled_at"],
            "disabled_by": safe_text(user["disabled_by"]) if user["disabled_by"] else None,
            "signed_in": self.sessions.count(int(user["id"])),
        }

    def principal_of(self, user_id: int) -> Principal | None:
        """What an account may do now, or None once it is disabled or gone."""
        user = self.store.user_by_id(user_id)
        if user is None or user["disabled_at"] is not None:
            return None
        return self._principal(user)

    def _principal(self, user: Row) -> Principal:
        return principal_for(user, self.mfa_policy())

    def _user(self, user_id: int) -> Row:
        user = self.store.user_by_id(user_id)
        if user is None:
            raise NotFound(f"There is no account {user_id}.")
        return user

    # -- signing in ----------------------------------------------------------
    def sign_in(self, name: str, password: str, remote: str, code: str | None = None) -> Session:
        """A session for the right name and password (and code, once a second factor is set up); one sentence,
        the same for every wrong one, otherwise."""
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
        how = "password"
        if user["mfa_enabled_at"]:
            if not code:
                raise CodeNeeded("Enter the six-digit code from your authenticator app, or a recovery code.")
            how = self._second_factor(user, code, remote)
        self.by_name.clear(key)
        return self._open(user, remote, how)

    def _second_factor(self, user: Row, code: str, remote: str) -> str:
        """Check a code or a recovery code; counted like a wrong password when it is wrong."""
        user_id, now = int(user["id"]), time.time()
        if totp.looks_like_recovery(code):
            if self.store.use_recovery(user_id, totp.recovery_hash(code), now):
                left = self.store.recovery_left(user_id)
                self.store.audit(Actor(user["name"], remote), "mfa.recovery_used", user["name"], left=left)
                return "password and recovery code"
        else:
            step = totp.matching_step(str(user["mfa_secret"]), code, now, after=user["mfa_last_step"])
            if step is not None and self.store.use_mfa_step(user_id, step):
                return "password and code"
        self.by_name.failed(str(user["name"]))
        self.by_remote.failed(remote)
        self.store.audit(Actor(user["name"], remote), "session.refused", "second factor")
        raise SignInRefused("That code is not right, or was used already. Codes change every 30 seconds.")

    # -- second factors -------------------------------------------------------------------
    def mfa_policy(self) -> str:
        policy = self.store.get_setting("mfa.policy", "off")
        return policy if policy in MFA_POLICIES else "off"

    def set_mfa_policy(self, policy: str, actor: Actor) -> str:
        if policy not in MFA_POLICIES:
            raise AccountError("Ask for a second factor from nobody, from administrators, or from everyone.")
        self.store.set_setting("mfa.policy", policy)
        self.store.audit(actor, "mfa.policy", policy)
        for user in self.store.users():
            self.sessions.refresh_user(int(user["id"]), self._principal(user))
        self._changed()
        return policy

    def mfa_status(self, principal: Principal) -> Row:
        user = self._local(principal)
        return {"enabled": bool(user["mfa_enabled_at"]), "enabled_at": user["mfa_enabled_at"],
                "required": mfa_required(user, self.mfa_policy()), "policy": self.mfa_policy(),
                "recovery_left": self.store.recovery_left(int(user["id"])) if user["mfa_enabled_at"] else 0}

    def _local(self, principal: Principal) -> Row:
        if principal.user_id is None or principal.source != "local":
            raise AccountError("Only an account with a password kept here has a second factor here; an SSO "
                               "account's is set at the identity provider.")
        return self._user(principal.user_id)

    def start_mfa(self, principal: Principal, remote: str) -> Row:
        """A new secret, waiting for its first code; what the authenticator app reads."""
        user = self._local(principal)
        if user["mfa_enabled_at"]:
            raise AccountError("A second factor is already set up: turn it off first to set up another.")
        secret = totp.new_secret()
        self.store.set_mfa_pending(int(user["id"]), secret)
        self.store.audit(Actor(user["name"], remote), "mfa.start", user["name"])
        uri = totp.link(secret, user["name"])
        return {"secret": " ".join(secret[i:i + 4] for i in range(0, len(secret), 4)), "uri": uri,
                "qr": qr.rows(uri)}

    def confirm_mfa(self, principal: Principal, code: str, remote: str) -> Row:
        """Turn the second factor on with a first good code; returns the recovery codes, shown this once."""
        user = self._local(principal)
        actor = Actor(user["name"], remote)
        wait = self.by_name.wait(user["name"])
        if wait > 0:
            raise SlowDown(f"Too many wrong codes: try again in {max(1, round(wait))} seconds.")
        secret = user["mfa_pending"]
        if not secret:
            raise AccountError("Start setting up a second factor first.")
        step = totp.matching_step(secret, code)
        if step is None:
            self.by_name.failed(user["name"])
            self.store.audit(actor, "mfa.refused", user["name"])
            raise AccountError("That code is not right: check the phone's clock, and type the code shown now.")
        codes = totp.recovery_codes()
        self.store.enable_mfa(int(user["id"]), secret, step, [totp.recovery_hash(c) for c in codes], time.time())
        self.store.audit(actor, "mfa.enable", user["name"])
        self.sessions.refresh_user(int(user["id"]), self._principal(self._user(int(user["id"]))))
        self._changed()
        return {"recovery": codes}

    def disable_mfa(self, principal: Principal, code: str, remote: str) -> None:
        """Turn one's own second factor off, with a current code; not while the policy asks for it."""
        user = self._local(principal)
        if not user["mfa_enabled_at"]:
            raise AccountError("No second factor is set up.")
        if mfa_required(user, self.mfa_policy()):
            raise AccountError("The console's policy asks this account for a second factor: it stays on.")
        self._second_factor(user, code, remote)
        self.store.clear_mfa(int(user["id"]))
        self.store.audit(Actor(user["name"], remote), "mfa.disable", user["name"])
        self.sessions.refresh_user(int(user["id"]), self._principal(self._user(int(user["id"]))))
        self._changed()

    def reset_mfa(self, user_id: int, actor: Actor) -> Row:
        """An administrator clears someone's second factor (a lost phone); they set it up again at sign-in."""
        user = self._user(user_id)
        if user["source"] != "local":
            raise AccountError("An SSO account's second factor is managed at the identity provider.")
        self.store.clear_mfa(user_id)
        self.store.audit(actor, "mfa.reset", user["name"])
        self.sessions.close_user(user_id)
        self._changed()
        return self._json(self._user(user_id))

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
        if user is None or user["disabled_at"] is not None or not self.sessions.still_kept(session):
            self.sessions.close(session)
            return None
        principal = self._principal(user)
        if principal != session.principal:
            session.principal = principal
        return session

    def _open(self, user: Row, remote: str, how: str) -> Session:
        self.store.touch_login(int(user["id"]), time.time())
        session = self.sessions.open(self._principal(user), remote)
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
        self.sessions.refresh_user(int(user["id"]), self._principal(self._user(int(user["id"]))))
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
        self.sessions.refresh_user(user_id, self._principal(user))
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

    # -- service tokens ------------------------------------------------------------
    def tokens(self) -> builtins.list[Row]:
        return [_token_json(row) for row in self.store.tokens()]

    def add_token(self, name: str, role: str, days: int | None, actor: Actor) -> dict[str, Any]:
        """A new token, shown this once; the console keeps only its hash."""
        canonical = canonical_name(name)
        chosen = parse_role(role)
        if chosen not in TOKEN_ROLES:
            raise AccountError("A token may be a viewer, an operator or an analyst: never one that scans or manages.")
        if days is not None and not 1 <= days <= MAX_TOKEN_DAYS:
            raise AccountError(f"A token lasts from 1 to {MAX_TOKEN_DAYS} days, or until it is revoked.")
        if self.store.token_by_name(canonical) is not None:
            raise AccountError(f"There is already a token named {canonical}.")
        secret = TOKEN_PREFIX + secrets.token_urlsafe(32)
        expires = time.time() + days * 86400 if days is not None else None
        row = self.store.add_token(canonical, chosen.value, digest(secret), secret[: len(TOKEN_PREFIX) + 4], expires,
                                   actor.principal)
        self.store.audit(actor, "token.add", canonical, role=chosen.value, days=days)
        self._changed()
        return {"token": _token_json(row), "secret": secret}

    def revoke_token(self, token_id: int, actor: Actor) -> Row:
        row = self.store.token_by_id(token_id)
        if row is None:
            raise NotFound(f"There is no token {token_id}.")
        if row["revoked_at"] is None:
            self.store.revoke_token(token_id, time.time(), actor.principal)
            self.store.audit(actor, "token.revoke", row["name"])
            self._changed()
        return _token_json(self.store.token_by_id(token_id) or row)

    def token_principal(self, candidate: str, remote: str) -> Principal | None:
        """Who a service token is, if it is one this console issued and still honours."""
        if not candidate.startswith(TOKEN_PREFIX) or len(candidate) > 128:
            return None
        row = self.store.token_by_hash(digest(candidate))
        now = time.time()
        if row is None or row["revoked_at"] is not None or (row["expires_at"] is not None and row["expires_at"] <= now):
            return None
        role = Role(row["role"])
        if role not in TOKEN_ROLES:  # pragma: no cover - only TOKEN_ROLES are ever written
            return None
        if row["last_used"] is None or now - float(row["last_used"]) >= TOUCH_SECONDS or row["last_remote"] != remote:
            self.store.touch_token(int(row["id"]), now, remote)
        return Principal(f"{row['name']} (token)", ROLE_PERMISSIONS[role], role.value, None, "token")

    def _keep_an_admin(self, user_id: int) -> None:
        others = [u for u in self.store.users()
                  if u["role"] == Role.ADMIN.value and u["disabled_at"] is None and int(u["id"]) != user_id]
        if not others:
            raise AccountError("This is the last enabled administrator: make another account an administrator first.")

    def _changed(self) -> None:
        if self.bus is not None:
            self.bus.publish("users", {"count": self.store.count_users()})


def _token_json(row: Row) -> Row:
    now = time.time()
    state = ("revoked" if row["revoked_at"] is not None
             else "expired" if row["expires_at"] is not None and row["expires_at"] <= now else "active")
    return {
        "id": row["id"],
        "name": safe_text(row["name"]),
        "role": row["role"],
        "hint": safe_text(row["hint"]),
        "created_at": row["created_at"],
        "created_by": safe_text(row["created_by"]),
        "expires_at": row["expires_at"],
        "last_used": row["last_used"],
        "last_remote": safe_text(row["last_remote"]) if row["last_remote"] else None,
        "revoked_at": row["revoked_at"],
        "revoked_by": safe_text(row["revoked_by"]) if row["revoked_by"] else None,
        "state": state,
    }


def with_permissions(principal: Principal, permissions: frozenset[Permission]) -> Principal:
    return replace(principal, permissions=permissions)
