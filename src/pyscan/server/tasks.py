"""Remediation: an alarm or a vulnerability becomes a task someone owns until it is dealt with.

A task has a title, an owner, a due date and a state:

    open -> in progress -> done
       \\________________-> accepted risk

and back to open from any of them. Who may do what follows the roles:
working a task (creating it, taking it, commenting, adding evidence, marking
it done) needs the configure permission, an analyst's; accepting a risk, or
reopening one that was accepted, needs the manage permission, and a reason in
words, because it is a decision someone answers for.

Each change is a line on the task (who, when, from what to what) and an entry
in the audit log. A task is never deleted: retention leaves tasks alone, as
it leaves reports and baselines.

One alarm, or one advisory on one device, has at most one task being worked:
asking for another returns the one that exists, so two people do not chase
the same thing.

Owners, titles, comments and evidence are someone's words; what came off the
network (an alarm's summary, a device's address) is device text. All of it is
stored as given, bounded, and leaves through `safe_text` like everything else.
"""

from __future__ import annotations

import re
import time
from enum import StrEnum
from typing import Any

from pyscan.adapters.output.sanitize import safe_text
from pyscan.server.errors import EngineError, NotFound
from pyscan.server.events import EventBus
from pyscan.server.store import Actor, Row, Store

MAX_TITLE = 200
MAX_OWNER = 64
MAX_NOTE = 4000
DAY = 86_400.0
CVE = re.compile(r"CVE-\d{4}-\d{4,7}")


class TaskState(StrEnum):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    DONE = "done"
    ACCEPTED_RISK = "accepted_risk"


WORKING = frozenset({TaskState.OPEN, TaskState.IN_PROGRESS})
WORDS = {TaskState.OPEN: "open", TaskState.IN_PROGRESS: "in progress", TaskState.DONE: "done",
         TaskState.ACCEPTED_RISK: "accepted risk"}
SOURCES = ("alert", "vulnerability", "manual")
NOTE_KINDS = ("comment", "evidence")


class TaskBook:
    def __init__(self, store: Store, bus: EventBus | None = None) -> None:
        self._store = store
        self._bus = bus

    # -- reading ---------------------------------------------------------------------
    def listing(self, store: Store, state: str | None = None) -> Row:
        if state is not None and state not in {s.value for s in TaskState}:
            raise EngineError(f"There is no task state called {safe_text(state)[:32]}.")
        rows = store.tasks(state)
        now = time.time()
        everything = store.tasks()
        return {
            "tasks": [task_json(row, now) for row in rows],
            "open": sum(row["state"] in WORKING for row in everything),
            "overdue": sum(_overdue(row, now) for row in everything),
            "accepted": sum(row["state"] == TaskState.ACCEPTED_RISK for row in everything),
        }

    def get(self, task_id: int) -> Row:
        row = self._store.task(task_id)
        if row is None:
            raise NotFound(f"There is no task {task_id}.")
        return task_json(row, time.time())

    # -- making one --------------------------------------------------------------------
    def create(self, store: Store, *, source: str, ref: str | None, title: str | None, owner: str | None,
               due: float | None, note: str | None, actor: Actor) -> Row:
        """A task for an alarm (ref: its id), a vulnerability (ref: CVE@address) or anything else (no ref)."""
        if source not in SOURCES:
            raise EngineError("A task comes from an alarm, a vulnerability, or nothing in particular.")
        owner, due, note = _owner(owner), _due(due), _note(note)
        address: str | None = None
        if source == "alert":
            alert = store.alert(_number(ref, "alarm"))
            if alert is None or alert["site"] != store.site:
                raise NotFound(f"There is no alarm {safe_text(str(ref))[:20]} at this site.")
            source_ref = str(alert["id"])
            address = alert["src"] if alert["src"] != "-" else alert["dst"]
            default = f"Alarm {alert['id']}: {alert['summary']}"
        elif source == "vulnerability":
            cve, address = _vulnerability(ref)
            if store.advisory(cve, products=False) is None:
                raise NotFound(f"There is no advisory {cve} on file.")
            if not any(asset["address"] == address for asset in store.assets()):
                raise NotFound(f"There is no device {safe_text(address)} in this site's inventory.")
            source_ref = f"{cve}@{address}"
            default = f"{cve} on {address}"
        else:
            source_ref = ""
            default = ""
        if source != "manual":
            live = store.live_task_for(source, source_ref)
            if live is not None:
                return {**self.get(int(live["id"])), "existing": True}
        chosen = _title(title or default)
        row = store.add_task(title=chosen, source=source, source_ref=source_ref, address=address, owner=owner,
                             due=due, actor=actor, note=note)
        store.audit(actor, "task.create", f"task {row['id']}", source=source, ref=source_ref, owner=owner, due=due)
        task = self.get(int(row["id"]))
        self._publish("task.created", task)
        return {**task, "existing": False}

    # -- working one ---------------------------------------------------------------------
    def update(self, task_id: int, changes: dict[str, Any], actor: Actor, *, manager: bool = False) -> Row:
        """Change the title, owner, due date or state. Accepting a risk goes through `accept_risk`."""
        row = self._store.task(task_id)
        if row is None:
            raise NotFound(f"There is no task {task_id}.")
        before = TaskState(row["state"])
        fields: dict[str, Any] = {}
        lines: list[tuple[str, str]] = []
        if "title" in changes and changes["title"] is not None:
            fields["title"] = _title(changes["title"])
            if fields["title"] != row["title"]:
                lines.append(("change", f"Title: {row['title']} -> {fields['title']}"))
        if "owner" in changes:
            fields["owner"] = _owner(changes["owner"])
            if fields["owner"] != row["owner"]:
                lines.append(("change", f"Owner: {row['owner'] or 'nobody'} -> {fields['owner'] or 'nobody'}"))
        if "due" in changes:
            fields["due"] = _due(changes["due"])
            if fields["due"] != row["due"]:
                lines.append(("change", f"Due: {_day(row['due'])} -> {_day(fields['due'])}"))
        note = _note(changes.get("note"))
        if "state" in changes and changes["state"] is not None:
            try:
                after = TaskState(changes["state"])
            except ValueError as exc:
                raise EngineError("A task is open, in progress, done or an accepted risk.") from exc
            if after is TaskState.ACCEPTED_RISK:
                raise EngineError("Accepting a risk is its own step, with a reason: use accept risk.")
            if before is TaskState.ACCEPTED_RISK and not manager:
                raise EngineError("Only an administrator reopens a risk someone accepted.")
            if after is not before:
                fields["state"] = after.value
                fields["closed_at"], fields["closed_by"] = (
                    (time.time(), actor.principal) if after is TaskState.DONE else (None, None))
                lines.append(("change", f"State: {WORDS[before]} -> {WORDS[after]}"))
        if note:
            lines.append(("comment", note))
        if not lines:
            return self.get(task_id)
        updated = self._store.update_task(task_id, fields, lines, actor)
        if updated is None:  # pragma: no cover - deleted meanwhile; tasks are never deleted
            raise NotFound(f"There is no task {task_id}.")
        detail = {key: value for key, value in fields.items() if key in {"title", "owner", "due", "state"}}
        self._store.audit(actor, "task.update", f"task {task_id}", **detail)
        task = self.get(task_id)
        self._publish("task.updated", task)
        return task

    def accept_risk(self, task_id: int, reason: str, until: float | None, actor: Actor) -> Row:
        """Close a task by accepting its risk: a manager's decision, with a reason, and when to look again."""
        row = self._store.task(task_id)
        if row is None:
            raise NotFound(f"There is no task {task_id}.")
        reason = _note(reason) or ""
        if len(reason) < 10:
            raise EngineError("Say why the risk is accepted, in a sentence: it is the record auditors read.")
        if row["state"] == TaskState.ACCEPTED_RISK:
            raise EngineError(f"Task {task_id} is already an accepted risk.")
        review = _due(until)
        lines = [("change", f"State: {WORDS[TaskState(row['state'])]} -> accepted risk"),
                 ("risk", reason + (f" (review by {_day(review)})" if review else ""))]
        fields: dict[str, Any] = {"state": TaskState.ACCEPTED_RISK.value, "closed_at": time.time(),
                                  "closed_by": actor.principal}
        if review is not None:
            fields["due"] = review
        self._store.update_task(task_id, fields, lines, actor)
        self._store.audit(actor, "task.accept_risk", f"task {task_id}", reason=reason, review=review)
        task = self.get(task_id)
        self._publish("task.updated", task)
        return task

    def add_note(self, task_id: int, kind: str, text: str, actor: Actor) -> Row:
        if kind not in NOTE_KINDS:
            raise EngineError("A note on a task is a comment or evidence.")
        note = _note(text)
        if not note:
            raise EngineError("Write something first.")
        if self._store.update_task(task_id, {}, [(kind, note)], actor) is None:
            raise NotFound(f"There is no task {task_id}.")
        self._store.audit(actor, f"task.{kind}", f"task {task_id}", length=len(note))
        task = self.get(task_id)
        self._publish("task.updated", task)
        return task

    def _publish(self, event: str, task: Row) -> None:
        if self._bus is not None:
            self._bus.publish("tasks", {"event": event, "task": task})


def task_json(row: Row, now: float) -> Row:
    out = {key: row[key] for key in ("id", "site", "source", "due", "state", "created_at", "updated_at",
                                     "closed_at")}
    for key in ("title", "source_ref", "address", "owner", "created_by", "closed_by"):
        out[key] = safe_text(row[key]) if row.get(key) is not None else None
    out["overdue"] = _overdue(row, now)
    if "notes" in row:
        out["notes"] = [{"id": n["id"], "at": n["at"], "principal": safe_text(n["principal"]), "kind": n["kind"],
                         "text": safe_text(n["text"])} for n in row["notes"]]
    return out


def _overdue(row: Row, now: float) -> bool:
    return row["state"] in WORKING and row["due"] is not None and row["due"] < now


def _number(ref: str | None, what: str) -> int:
    try:
        number = int(str(ref))
    except (TypeError, ValueError) as exc:
        raise EngineError(f"Name the {what} by its number.") from exc
    if not 1 <= number <= 2**53:
        raise EngineError(f"Name the {what} by its number.")
    return number


def _vulnerability(ref: str | None) -> tuple[str, str]:
    cve, _, address = str(ref or "").partition("@")
    cve = cve.strip().upper()
    if not CVE.fullmatch(cve) or not address or len(address) > 64:
        raise EngineError("Name the vulnerability as CVE-YYYY-NNNN@address.")
    return cve, address.strip()


def _title(text: str) -> str:
    title = " ".join(str(text).split())[:MAX_TITLE]
    if not title:
        raise EngineError("A task needs a title.")
    return title


def _owner(text: str | None) -> str | None:
    if text is None:
        return None
    owner = " ".join(str(text).split())
    if len(owner) > MAX_OWNER:
        raise EngineError(f"An owner's name is at most {MAX_OWNER} characters.")
    return owner or None


def _note(text: str | None) -> str | None:
    if text is None:
        return None
    note = str(text).strip()
    if len(note) > MAX_NOTE:
        raise EngineError(f"A note is at most {MAX_NOTE} characters.")
    return note or None


def _due(value: float | None) -> float | None:
    if value is None:
        return None
    if not isinstance(value, (int, float)) or isinstance(value, bool) or not 0 < value < 1e11:
        raise EngineError("A due date is a time in seconds since 1970.")
    return float(value)


def _day(ts: float | None) -> str:
    return time.strftime("%Y-%m-%d", time.gmtime(ts)) if ts else "none"
