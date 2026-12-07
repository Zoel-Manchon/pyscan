"""What can go wrong in a request, each kind with its HTTP status.

Every message is one sentence a person can act on; the API passes it through
as `{"detail": "..."}`. Python's own exceptions (a KeyError, an OSError) are
never mapped to these, so a bug still surfaces as a bug.
"""

from __future__ import annotations

from typing import Any


class ConsoleError(Exception):
    status = 400


class EngineError(ConsoleError):
    """A request the engine cannot carry out."""


class ConfirmationRequired(EngineError):
    """A transmitting job asked for without the operator's confirmation.

    It carries the plan: what would be sent, to how many addresses, so the
    console asks the operator about the engine's own figures, not its guess.
    """

    status = 428

    def __init__(self, message: str, plan: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.plan = plan or {}


class NotFound(ConsoleError):
    status = 404


class Forbidden(ConsoleError):
    status = 403
