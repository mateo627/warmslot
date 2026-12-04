"""Exception types. Each carries the CLI exit code it maps to."""
from __future__ import annotations


class WarmslotError(Exception):
    """Base class for every refusal warmslot makes."""

    exit_code = 1


class ConfigError(WarmslotError):
    """The pool or the command line is configured inconsistently."""

    exit_code = 2


class IntegrityError(WarmslotError):
    """An archive is corrupt, tampered with or inconsistent with its manifest."""

    exit_code = 3


class VerificationError(IntegrityError):
    """A directory tree does not match the manifest it should match."""

    def __init__(self, problems):
        self.problems = list(problems)
        shown = "; ".join(self.problems[:5])
        more = f" (+{len(self.problems) - 5} more)" if len(self.problems) > 5 else ""
        super().__init__(f"{len(self.problems)} verification problem(s): {shown}{more}")


class UnsupportedEntryError(WarmslotError):
    """A stack contains something a snapshot cannot represent safely."""


class ConcurrentModificationError(WarmslotError):
    """A file changed while it was being captured (is the stack still running?)."""


class SlotBusyError(WarmslotError):
    """The slot is leased by another holder."""

    exit_code = 4


class SlotNotLeasedError(SlotBusyError):
    """Restoring into a slot requires holding its lease."""


class SlotRunningError(SlotBusyError):
    """The stack in this slot still has running processes."""


class DirtySlotError(WarmslotError):
    """Only dirty or stale slots are available; run doctor()."""

    exit_code = 4

    def __init__(self, message, slots=()):
        super().__init__(message)
        self.slots = list(slots)


class LeaseTimeout(WarmslotError):
    """No slot became free before the timeout."""

    exit_code = 5


class LeaseLostError(WarmslotError):
    """The holder record no longer belongs to this lease."""


class DockerStreamError(WarmslotError):
    """The docker helper container failed."""
