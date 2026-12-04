"""warmslot: warm test-stack snapshots and a parallel N-slot lease manager."""
from __future__ import annotations

__version__ = "0.1.0"

from .errors import (  # noqa: E402
    ConcurrentModificationError,
    ConfigError,
    DirtySlotError,
    DockerStreamError,
    IntegrityError,
    LeaseLostError,
    LeaseTimeout,
    SlotBusyError,
    SlotNotLeasedError,
    SlotRunningError,
    UnsupportedEntryError,
    VerificationError,
    WarmslotError,
)
from .lease import Lease, LeaseManager, doctor  # noqa: E402
from .snapshot import capture, restore, verify, verify_archive, verify_tree  # noqa: E402

__all__ = [
    "__version__", "capture", "restore", "verify", "verify_archive", "verify_tree",
    "Lease", "LeaseManager", "doctor",
    "WarmslotError", "ConfigError", "IntegrityError", "VerificationError", "UnsupportedEntryError",
    "ConcurrentModificationError", "SlotBusyError", "SlotNotLeasedError", "SlotRunningError",
    "DirtySlotError", "LeaseTimeout", "LeaseLostError", "DockerStreamError",
]
