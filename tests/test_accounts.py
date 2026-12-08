"""Accounts: passwords, roles, sign-in, throttling and sessions, without a web server."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest

from pyscan.server import accounts as accounts_module
from pyscan.server.accounts import (
    LAUNCH_ADMIN,
    LOCAL_OPERATOR,
    ROLE_PERMISSIONS,
    AccountError,
    Accounts,
    Permission,
    Principal,
    Role,
    Sessions,
    SignInRefused,
    SlowDown,
    Throttle,
    canonical_name,
    check_password,
    hash_password,
    one_time_password,
    parse_role,
    principal_for,
    verify_password,
)
from pyscan.server.errors import NotFound
from pyscan.server.events import EventBus
from pyscan.server.store import Actor, Store

ADMIN = Actor("root", "10.0.0.1")
GOOD = "correct horse battery staple"


class Clock:
    def __init__(self, now: float = 1000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


@pytest.fixture(autouse=True)
def quick_scrypt(monkeypatch: pytest.MonkeyPatch) -> None:
    # The real cost is a tenth of a second a check; the tests check behaviour, not cost.
    monkeypatch.setattr(accounts_module, "SCRYPT_N", 2**10)


@pytest.fixture
def store() -> Iterator[Store]:
    store = Store(":memory:")
    try:
        yield store
    finally:
        store.close()


class Recorder(EventBus):
    """The bus, keeping what was published instead of sending it to a loop."""

    def __init__(self) -> None:
        super().__init__()
        self.kinds: list[str] = []

    def publish(self, kind: str, data: dict[str, Any]) -> None:
        self.kinds.append(kind)


@pytest.fixture
def bus() -> Recorder:
    return Recorder()


@pytest.fixture
def accounts(store: Store, bus: Recorder) -> Accounts:
    return Accounts(store, bus)


def add(accounts: Accounts, name: str, role: str = "viewer", password: str = GOOD) -> dict[str, Any]:
    """An account whose one-time password has already been changed to `password`."""
    made = accounts.add(name, role, ADMIN)
    session = accounts.sign_in(name, made["password"], "10.0.0.2")
    accounts.change_password(session.principal, made["password"], password, "10.0.0.2")
    accounts.sign_out(session)
    return made["user"]


# -- passwords -------------------------------------------------------------------
def test_a_password_hash_checks_the_right_password_only() -> None:
    stored = hash_password(GOOD)
    assert stored.startswith("scrypt$1024$8$1$")
    assert verify_password(GOOD, stored)
    assert not verify_password(GOOD + "!", stored)
    assert hash_password(GOOD) != stored  # a salt each time


@pytest.mark.parametrize("stored", [None, "", "plain", "bcrypt$1$2$3$aa$bb", "scrypt$x$8$1$aa$bb",
                                    "scrypt$1024$8$1$zz$bb", "scrypt$1024$8$1$aa", "scrypt$3$8$1$aa$bb"])
def test_a_malformed_hash_never_matches(stored: str | None) -> None:
    assert not verify_password(GOOD, stored)


def test_the_password_policy_is_length_and_not_the_name() -> None:
    check_password("ana", GOOD)
    with pytest.raises(AccountError, match="at least 12"):
        check_password("ana", "short")
    with pytest.raises(AccountError, match="at most"):
        check_password("ana", "x" * 1025)
    with pytest.raises(AccountError, match="own name"):
        check_password("operator-one", "  OPERATOR-ONE ")


def test_a_one_time_password_is_readable_and_passes_the_policy() -> None:
    password = one_time_password()
    groups = password.split("-")
    assert len(groups) == 4 and all(len(group) == 5 for group in groups)
    assert not set(password) & set("01ilo")
    check_password("anyone", password)
    assert one_time_password() != password


def test_account_names_are_lower_case_and_plain() -> None:
    assert canonical_name("  Ana.Garcia@plant ") == "ana.garcia@plant"
    for bad in ("", "   ", "x" * 65, "ana garcia", "ana<script>", "an\na"):
        with pytest.raises(AccountError):
            canonical_name(bad)


def test_roles_are_parsed_by_name() -> None:
    assert parse_role(" Engineer ") is Role.ENGINEER
    with pytest.raises(AccountError, match="viewer, operator"):
        parse_role("root")


def test_each_role_holds_the_one_before_it() -> None:
    order = list(Role)
    for lower, higher in zip(order, order[1:], strict=False):
        assert ROLE_PERMISSIONS[lower] < ROLE_PERMISSIONS[higher]
    assert ROLE_PERMISSIONS[Role.ADMIN] == frozenset(Permission)
    assert [role for role in Role if Permission.TRANSMIT in ROLE_PERMISSIONS[role]] == [Role.ENGINEER, Role.ADMIN]
    assert [role for role in Role if Permission.MANAGE in ROLE_PERMISSIONS[role]] == [Role.ADMIN]


def test_the_built_in_principals() -> None:
    assert LOCAL_OPERATOR.permissions == frozenset(Permission) and LOCAL_OPERATOR.role is None
    assert LAUNCH_ADMIN.can(Permission.MANAGE) and LAUNCH_ADMIN.role == "admin"


# -- throttling -------------------------------------------------------------------
def test_the_throttle_waits_after_the_limit_and_doubles() -> None:
    clock = Clock()
    throttle = Throttle(limit=3, window=60.0, base_wait=10.0, max_wait=25.0, clock=clock)
    for _ in range(2):
        throttle.failed("ana")
    assert throttle.wait("ana") == 0.0
    throttle.failed("ana")
    assert throttle.wait("ana") == pytest.approx(10.0)
    clock.now += 4
    assert throttle.wait("ana") == pytest.approx(6.0)
    throttle.failed("ana")
    assert throttle.wait("ana") == pytest.approx(20.0)
    throttle.failed("ana")
    assert throttle.wait("ana") == pytest.approx(25.0)  # never past the most
    assert throttle.wait("ben") == 0.0
    clock.now += 61
    assert throttle.wait("ana") == 0.0  # the window has passed
    throttle.failed("ana")
    throttle.clear("ana")
    assert throttle.wait("ana") == 0.0


def test_the_throttle_forgets_the_oldest_keys_past_its_bound() -> None:
    throttle = Throttle(limit=1, window=60.0, base_wait=1.0, max_wait=1.0, clock=Clock())
    for index in range(10_001):
        throttle.failed(f"key-{index}")
    assert throttle.wait("key-0") == 0.0  # forgotten
    assert throttle.wait("key-10000") > 0


# -- sessions -------------------------------------------------------------------------
def principal(user_id: int = 1, role: Role = Role.VIEWER) -> Principal:
    return Principal(f"user{user_id}", ROLE_PERMISSIONS[role], role.value, user_id, "local")


def test_a_session_is_found_by_its_cookie_or_its_key_and_not_by_the_other() -> None:
    sessions = Sessions(clock=Clock())
    session = sessions.open(principal(), "10.0.0.2")
    assert session.id != session.key
    assert sessions.by_cookie(session.id) is session and sessions.by_key(session.key) is session
    assert sessions.by_cookie(session.key) is None and sessions.by_key(session.id) is None
    assert sessions.by_cookie(None) is None and sessions.by_key("") is None
    sessions.close(session)
    assert sessions.by_key(session.key) is None and not sessions.alive(session)


def test_a_session_ends_when_idle_and_at_its_absolute_limit() -> None:
    clock = Clock()
    sessions = Sessions(clock=clock, idle=100.0, absolute=250.0)
    idle = sessions.open(principal(1), "a")
    busy = sessions.open(principal(2), "b")
    lasting = sessions.open(LOCAL_OPERATOR, "local", lasting=True)
    for _ in range(3):
        clock.now += 80
        assert sessions.by_key(busy.key) is busy
    assert sessions.by_key(idle.key) is None  # 240 s without a request
    clock.now += 20
    assert sessions.by_key(busy.key) is None  # 260 s since it opened, however busy
    clock.now += 10_000
    assert sessions.by_key(lasting.key) is lasting and sessions.alive(lasting)


def test_alive_does_not_count_as_activity() -> None:
    clock = Clock()
    sessions = Sessions(clock=clock, idle=100.0)
    session = sessions.open(principal(), "a")
    clock.now += 60
    assert sessions.alive(session)
    clock.now += 60
    assert not sessions.alive(session)


def test_a_user_sessions_change_together(monkeypatch: pytest.MonkeyPatch) -> None:
    sessions = Sessions(clock=Clock())
    first, second = sessions.open(principal(7), "a"), sessions.open(principal(7), "b")
    other = sessions.open(principal(8), "c")
    assert sessions.count(7) == 2
    sessions.refresh_user(7, principal(7, Role.ENGINEER))
    assert first.principal.can(Permission.TRANSMIT) and second.principal.can(Permission.TRANSMIT)
    assert not other.principal.can(Permission.TRANSMIT)
    assert sessions.close_user(7) == 2
    assert sessions.count(7) == 0 and sessions.by_key(other.key) is other


def test_sessions_are_bounded_and_the_longest_idle_goes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(accounts_module, "MAX_SESSIONS", 3)
    clock = Clock()
    sessions = Sessions(clock=clock)
    opened = []
    for index in range(3):
        clock.now += 1
        opened.append(sessions.open(principal(index), "a"))
    clock.now += 1
    sessions.by_key(opened[0].key)  # the first is the busiest now
    sessions.open(principal(9), "a")
    assert sessions.by_key(opened[1].key) is None
    assert sessions.by_key(opened[0].key) is opened[0]


# -- the accounts service -------------------------------------------------------------
def test_a_new_account_has_a_one_time_password_and_no_permission_until_it_changes(accounts: Accounts,
                                                                                    store: Store) -> None:
    made = accounts.add("Ana", "operator", ADMIN)
    assert made["user"]["name"] == "ana" and made["user"]["display"] == "Ana" and made["user"]["must_change"]
    assert accounts.exist()
    session = accounts.sign_in("ANA", made["password"], "10.0.0.2")
    assert session.principal.must_change and session.principal.permissions == frozenset()
    with pytest.raises(AccountError, match="not right"):
        accounts.change_password(session.principal, "wrong password", GOOD, "10.0.0.2")
    with pytest.raises(AccountError, match="at least"):
        accounts.change_password(session.principal, made["password"], "short", "10.0.0.2")
    with pytest.raises(AccountError, match="other than"):
        accounts.change_password(session.principal, made["password"], made["password"], "10.0.0.2")
    accounts.change_password(session.principal, made["password"], GOOD, "10.0.0.2")
    assert session.principal.permissions == ROLE_PERMISSIONS[Role.OPERATOR] and not session.principal.must_change
    assert store.user_by_name("ana")["password"].startswith("scrypt$")  # never the password itself
    actions = [row["action"] for row in store.audit_log()]
    assert {"user.add", "session.open", "user.password"} <= set(actions)
    assert all(GOOD not in str(row) and made["password"] not in str(row) for row in store.audit_log())


def test_a_name_is_taken_once(accounts: Accounts) -> None:
    accounts.add("ana", "viewer", ADMIN)
    with pytest.raises(AccountError, match="already"):
        accounts.add("ANA", "viewer", ADMIN)
    with pytest.raises(AccountError, match="no role"):
        accounts.add("ben", "superuser", ADMIN)


def test_a_wrong_name_and_a_wrong_password_get_the_same_answer(accounts: Accounts, store: Store) -> None:
    add(accounts, "ana")
    with pytest.raises(SignInRefused) as wrong_password:
        accounts.sign_in("ana", "not the password", "10.0.0.3")
    with pytest.raises(SignInRefused) as wrong_name:
        accounts.sign_in("nobody-here", GOOD, "10.0.0.3")
    with pytest.raises(SignInRefused):
        accounts.sign_in("", GOOD, "10.0.0.3")
    assert str(wrong_password.value) == str(wrong_name.value)
    refused = [row for row in store.audit_log() if row["action"] == "session.refused"]
    assert len(refused) == 3 and refused[0]["remote"] == "10.0.0.3"


def test_too_many_failures_make_the_next_attempt_wait(accounts: Accounts) -> None:
    add(accounts, "ana")
    for _ in range(5):
        with pytest.raises(SignInRefused):
            accounts.sign_in("ana", "not the password", "10.0.0.3")
    with pytest.raises(SlowDown, match="try again in"):
        accounts.sign_in("ana", GOOD, "10.0.0.4")  # even the right password, from elsewhere


def test_one_address_trying_many_names_is_slowed_too(accounts: Accounts) -> None:
    add(accounts, "ana")
    for index in range(20):
        with pytest.raises(SignInRefused):
            accounts.sign_in(f"guess{index}", "not the password", "10.0.0.9")
    with pytest.raises(SlowDown):
        accounts.sign_in("ana", GOOD, "10.0.0.9")
    assert accounts.sign_in("ana", GOOD, "10.0.0.10").principal.name == "ana"


def test_a_disabled_account_cannot_sign_in_and_its_sessions_end(accounts: Accounts, store: Store,
                                                              bus: Recorder) -> None:
    add(accounts, "boss", "admin")
    ana = add(accounts, "ana")
    session = accounts.sign_in("ana", GOOD, "10.0.0.2")
    bus.kinds.clear()
    disabled = accounts.set_disabled(ana["id"], True, ADMIN)
    assert disabled["disabled_at"] is not None and disabled["disabled_by"] == "root"
    assert accounts.sessions.by_key(session.key) is None
    with pytest.raises(SignInRefused):
        accounts.sign_in("ana", GOOD, "10.0.0.2")
    assert accounts.set_disabled(ana["id"], True, ADMIN)["disabled_at"] == disabled["disabled_at"]  # already
    assert accounts.set_disabled(ana["id"], False, ADMIN)["disabled_at"] is None
    assert accounts.set_disabled(ana["id"], False, ADMIN)["disabled_at"] is None  # already
    assert accounts.sign_in("ana", GOOD, "10.0.0.2").principal.name == "ana"
    assert bus.kinds and set(bus.kinds) == {"users"}
    actions = [row["action"] for row in store.audit_log()]
    assert "user.disable" in actions and "user.enable" in actions


def test_a_role_change_reaches_open_sessions(accounts: Accounts) -> None:
    ana = add(accounts, "ana")
    session = accounts.sign_in("ana", GOOD, "10.0.0.2")
    assert not session.principal.can(Permission.TRANSMIT)
    changed = accounts.set_role(ana["id"], "engineer", ADMIN)
    assert changed["role"] == "engineer" and changed["signed_in"] == 1
    assert session.principal.can(Permission.TRANSMIT)


def test_the_last_enabled_administrator_stays(accounts: Accounts) -> None:
    boss = add(accounts, "boss", "admin")
    with pytest.raises(AccountError, match="last enabled administrator"):
        accounts.set_role(boss["id"], "viewer", ADMIN)
    with pytest.raises(AccountError, match="last enabled administrator"):
        accounts.set_disabled(boss["id"], True, ADMIN)
    second = add(accounts, "deputy", "admin")
    accounts.set_disabled(second["id"], True, ADMIN)
    with pytest.raises(AccountError, match="last enabled administrator"):
        accounts.set_role(boss["id"], "viewer", ADMIN)  # a disabled administrator does not count
    accounts.set_disabled(second["id"], False, ADMIN)
    assert accounts.set_role(boss["id"], "viewer", ADMIN)["role"] == "viewer"


def test_a_reset_gives_a_new_one_time_password_and_ends_sessions(accounts: Accounts) -> None:
    ana = add(accounts, "ana")
    session = accounts.sign_in("ana", GOOD, "10.0.0.2")
    reset = accounts.reset_password(ana["id"], ADMIN)
    assert reset["user"]["must_change"] and reset["password"] != GOOD
    assert accounts.sessions.by_key(session.key) is None
    with pytest.raises(SignInRefused):
        accounts.sign_in("ana", GOOD, "10.0.0.2")
    assert accounts.sign_in("ana", reset["password"], "10.0.0.2").principal.must_change


def test_signing_out_everywhere(accounts: Accounts) -> None:
    ana = add(accounts, "ana")
    for _ in range(2):
        accounts.sign_in("ana", GOOD, "10.0.0.2")
    assert accounts.sign_out_everywhere(ana["id"], ADMIN) == 2
    assert accounts.list()[0]["signed_in"] == 0


def test_an_unknown_account_is_not_found(accounts: Accounts) -> None:
    for call in (lambda: accounts.set_role(99, "viewer", ADMIN), lambda: accounts.set_disabled(99, True, ADMIN),
                 lambda: accounts.reset_password(99, ADMIN), lambda: accounts.sign_out_everywhere(99, ADMIN)):
        with pytest.raises(NotFound):
            call()


def test_only_a_local_account_changes_its_password_here(accounts: Accounts) -> None:
    with pytest.raises(AccountError, match="kept here"):
        accounts.change_password(LAUNCH_ADMIN, "a", "b", "local")


def test_device_style_text_in_names_is_refused_before_it_is_stored(accounts: Accounts) -> None:
    with pytest.raises(AccountError):
        accounts.add("\x1b[31mred", "viewer", ADMIN)


# -- accounts from the identity provider ------------------------------------------------
ISSUER = "https://id.example"


def test_an_sso_account_is_made_on_first_sign_in_and_follows_the_provider(accounts: Accounts, store: Store) -> None:
    first = accounts.sign_in_sso(ISSUER, "sub-1", "ana", "Ana García", Role.OPERATOR, "10.0.0.2")
    assert first.principal.source == "sso" and first.principal.can(Permission.OPERATE)
    assert not first.principal.must_change
    user = store.user_by_subject(ISSUER, "sub-1")
    assert user["name"] == "ana" and user["password"] is None and user["display"] == "Ana García"
    again = accounts.sign_in_sso(ISSUER, "sub-1", "renamed", "Ana", Role.ENGINEER, "10.0.0.2")
    assert again.principal.user_id == first.principal.user_id and again.principal.can(Permission.TRANSMIT)
    assert store.count_users() == 1
    with pytest.raises(AccountError, match="identity provider"):
        accounts.set_role(int(user["id"]), "viewer", ADMIN)
    with pytest.raises(AccountError, match="no password here"):
        accounts.reset_password(int(user["id"]), ADMIN)
    with pytest.raises(AccountError, match="kept here"):
        accounts.change_password(again.principal, "a", "b", "10.0.0.2")
    # An SSO account has no password here to guess.
    with pytest.raises(SignInRefused):
        accounts.sign_in("ana", "", "10.0.0.2")


def test_an_sso_name_that_is_taken_gets_a_suffix(accounts: Accounts) -> None:
    add(accounts, "ana")
    session = accounts.sign_in_sso(ISSUER, "sub-2", "ana", "", Role.VIEWER, "10.0.0.2")
    assert session.principal.name.startswith("ana-") and session.principal.name != "ana"
    nameless = accounts.sign_in_sso(ISSUER, "sub-3", "", "", Role.VIEWER, "10.0.0.2")
    assert nameless.principal.name.startswith("sso-")


def test_a_disabled_sso_account_is_refused(accounts: Accounts, store: Store) -> None:
    session = accounts.sign_in_sso(ISSUER, "sub-1", "ana", "", Role.VIEWER, "10.0.0.2")
    assert session.principal.user_id is not None
    accounts.set_disabled(session.principal.user_id, True, ADMIN)
    with pytest.raises(SignInRefused, match="disabled"):
        accounts.sign_in_sso(ISSUER, "sub-1", "ana", "", Role.VIEWER, "10.0.0.2")


def test_principal_for_reads_the_row() -> None:
    row = {"id": 3, "name": "ana", "role": "analyst", "source": "local", "must_change": 0}
    principal = principal_for(row)
    assert principal.permissions == ROLE_PERMISSIONS[Role.ANALYST] and principal.user_id == 3
    assert principal_for({**row, "must_change": 1}).permissions == frozenset()
