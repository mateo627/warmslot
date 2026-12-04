"""Parallel N-slot lease manager.

Pool layout under ``root``::

    warmslot.json          {"format": "warmslot-pool/1", "slots": N}
    locks/slot-I.lock      OS lock target, never deleted
    locks/slot-I.holder    holder record, created with O_EXCL by the lock owner
    locks/slot-I.dirty     present when the slot must be healed before reuse
    slots/slot-I/          the slot's stack data directories

The OS lock (``flock`` / ``msvcrt.locking``) is the lease. The kernel drops it
when the holder dies, so a crash can never leave a slot that looks leased
forever. A crash does leave the holder record behind, which marks the slot
stale: it is refused until ``doctor()`` heals it, because whatever the
crashed holder was doing to the data is unknown.
"""
from __future__ import annotations

import contextlib
import os
import random
import socket
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import _util, snapshot
from .errors import ConfigError, DirtySlotError, LeaseLostError, LeaseTimeout

POOL_FORMAT = "warmslot-pool/1"
MAX_SLOTS = 256


def _retry_windows(fn, *args):
    """Windows refuses to delete or replace a file another process has open
    for an instant (for example while it reads a holder record). Retry briefly."""
    deadline = time.monotonic() + 5
    while True:
        try:
            return fn(*args)
        except PermissionError:
            if not _util.IS_WINDOWS or time.monotonic() > deadline:
                raise
            time.sleep(0.005)


def _unlink(path) -> None:
    try:
        _retry_windows(os.remove, path)
    except FileNotFoundError:
        pass


def _create_exclusive(path: Path, data: bytes) -> bool:
    """Create path with full contents atomically; False if it already exists."""
    tmp = path.with_name(f".{path.name}.tmp-{_util.new_token()}")
    tmp.write_bytes(data)
    try:
        os.link(tmp, path)
        return True
    except FileExistsError:
        return False
    except OSError:  # filesystem without hard links
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
        except FileExistsError:
            return False
        try:
            os.write(fd, data)
        finally:
            os.close(fd)
        return True
    finally:
        _unlink(tmp)


def _read_json(path):
    try:
        return _retry_windows(_util.read_json, path)
    except PermissionError:
        return {"_corrupt": "unreadable"}


class Lease:
    """One held slot. Use ``LeaseManager.lease()`` to get guaranteed release."""

    def __init__(self, manager: "LeaseManager", slot: int, token: str, lock: _util.OsLock, record: dict):
        self.manager = manager
        self.slot = slot
        self.token = token
        self.record = record
        self._lock = lock
        self._state = "held"
        self._mutex = threading.Lock()

    def __repr__(self) -> str:
        return f"<Lease slot={self.slot} state={self._state} token={self.token[:8]}>"

    @property
    def held(self) -> bool:
        return self._state == "held"

    @property
    def slot_dir(self) -> Path:
        return self.manager.slot_dir(self.slot)

    def stack_dir(self, name: str) -> Path:
        return self.slot_dir / name

    def mark_running(self, pid=None) -> None:
        """Record that stack processes run in this slot (restore is refused)."""
        if not self.held:
            raise LeaseLostError(f"slot {self.slot}: lease is not held")
        record = {"pid": int(pid or os.getpid()), "token": self.token, "at": time.time()}
        _util.atomic_write_bytes(self.slot_dir / snapshot.RUNNING_MARKER, _util.canonical_json(record))

    def mark_stopped(self) -> None:
        _unlink(self.slot_dir / snapshot.RUNNING_MARKER)

    def release(self, dirty: bool = False, reason=None) -> None:
        """Release the slot. Idempotent.

        A dirty release writes the dirty marker *before* the holder record is
        removed and the lock dropped. If any step fails, the holder record
        stays behind so the slot reads as stale (never as clean).
        """
        with self._mutex:
            if self._state != "held":
                return
            self._state = "releasing"
            mgr, slot = self.manager, self.slot
            ok = False
            try:
                record = _read_json(mgr.holder_path(slot))
                if not record or record.get("token") != self.token:
                    raise LeaseLostError(
                        f"slot {slot}: holder record no longer belongs to this lease; leaving it untouched")
                marker = self.slot_dir / snapshot.RUNNING_MARKER
                running = _read_json(marker)
                still_running = running is not None and _util.pid_alive(running.get("pid"))
                if still_running and not dirty:
                    dirty = True
                    reason = f"released while stack pid {running.get('pid')} was still running"
                if dirty:
                    _util.atomic_write_bytes(mgr.dirty_path(slot), _util.canonical_json({
                        "reason": str(reason or "released dirty"), "pid": os.getpid(),
                        "token": self.token, "at": time.time(),
                    }))
                if running is not None and not still_running:
                    _unlink(marker)
                _retry_windows(os.remove, mgr.holder_path(slot))
                ok = True
            finally:
                self._lock.release()
                self._state = "released" if ok else "abandoned"

    def _abandon(self) -> None:
        """Drop the OS lock without any cleanup, exactly like a crash would."""
        with self._mutex:
            if self._state == "held":
                self._lock.release()
                self._state = "abandoned"


@dataclass
class DoctorReport:
    slots: list = field(default_factory=list)

    def _where(self, pred) -> list:
        return [s["slot"] for s in self.slots if pred(s)]

    @property
    def leased(self):
        return self._where(lambda s: s["state"] == "leased")

    @property
    def blocked(self):
        return self._where(lambda s: s["state"] == "blocked")

    @property
    def stale_leases(self):
        return self._where(lambda s: "stale-lease" in s["found"])

    @property
    def drifted(self):
        return self._where(lambda s: "drift" in s["found"])

    @property
    def healed(self):
        return self._where(lambda s: "healed" in s["actions"])

    @property
    def restored(self):
        return self._where(lambda s: "restored" in s["actions"])

    @property
    def cleaned(self):
        return self._where(lambda s: "removed-leftovers" in s["actions"])

    @property
    def dirty(self):
        return self._where(lambda s: s["state"] in ("dirty", "stale"))

    @property
    def orphaned(self):
        """Holder records with no live lock behind them, left after this run."""
        return self._where(lambda s: s["state"] == "stale")

    @property
    def ok(self) -> bool:
        return all(s["state"] in ("clean", "leased") for s in self.slots)

    def to_dict(self) -> dict:
        keys = ("ok", "leased", "blocked", "stale_leases", "drifted", "healed",
                "restored", "cleaned", "dirty", "orphaned")
        out = {k: getattr(self, k) for k in keys}
        out["slots"] = self.slots
        return out


class _SlotGrant:
    """What doctor() hands restore(): it holds the slot's OS lock itself."""

    held = True

    def __init__(self, slot_dir: Path):
        self.slot_dir = slot_dir


class LeaseManager:
    def __init__(self, root, slots=None):
        self.root = Path(root).absolute()
        self.root.mkdir(parents=True, exist_ok=True)
        config_path = self.root / "warmslot.json"
        config = _read_json(config_path)
        if config is None:
            count = 4 if slots is None else slots
            if not isinstance(count, int) or isinstance(count, bool) or not 1 <= count <= MAX_SLOTS:
                raise ConfigError(f"slots must be an integer from 1 to {MAX_SLOTS}")
            _create_exclusive(config_path, _util.canonical_json({"format": POOL_FORMAT, "slots": count}))
            config = _read_json(config_path)
        if not config or config.get("format") != POOL_FORMAT or not isinstance(config.get("slots"), int):
            raise ConfigError(f"{config_path} is not a warmslot pool config")
        if slots is not None and slots != config["slots"]:
            raise ConfigError(
                f"pool {self.root} has {config['slots']} slots, not {slots}; resizing a live pool is refused")
        self.slots = config["slots"]
        (self.root / "locks").mkdir(exist_ok=True)
        (self.root / "slots").mkdir(exist_ok=True)
        for i in range(self.slots):
            d = self.slot_dir(i)
            d.mkdir(exist_ok=True)
            ident = d / snapshot.SLOT_ID_FILE
            if not ident.exists():
                _create_exclusive(ident, _util.canonical_json({"slot": i}))

    # layout --------------------------------------------------------------
    def slot_dir(self, slot: int) -> Path:
        return self.root / "slots" / f"slot-{slot}"

    def lock_path(self, slot: int) -> Path:
        return self.root / "locks" / f"slot-{slot}.lock"

    def holder_path(self, slot: int) -> Path:
        return self.root / "locks" / f"slot-{slot}.holder"

    def dirty_path(self, slot: int) -> Path:
        return self.root / "locks" / f"slot-{slot}.dirty"

    # leasing -------------------------------------------------------------
    def _try_slot(self, slot: int):
        lock = _util.OsLock(self.lock_path(slot))
        if not lock.try_acquire():
            return None, "busy"
        try:
            if self.dirty_path(slot).exists():
                lock.release()
                return None, "dirty"
            if self.holder_path(slot).exists():
                lock.release()
                return None, "stale"
            token = _util.new_token()
            record = {"pid": os.getpid(), "token": token, "slot": slot,
                      "host": socket.gethostname(), "acquired_at": time.time()}
            try:
                fd = os.open(self.holder_path(slot), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
            except FileExistsError:
                lock.release()
                return None, "stale"
            try:
                os.write(fd, _util.canonical_json(record))
                os.fsync(fd)
            finally:
                os.close(fd)
        except BaseException:
            if lock.held:
                lock.release()
            raise
        return Lease(self, slot, token, lock, record), "ok"

    def acquire(self, slot=None, timeout: float = 30.0, poll: float = 0.02) -> Lease:
        """Lease a slot (any, or the one given). Fails fast with DirtySlotError
        when every candidate is dirty or stale, since waiting cannot help."""
        if slot is not None:
            if not 0 <= slot < self.slots:
                raise ConfigError(f"slot {slot} out of range 0..{self.slots - 1}")
            order = [slot]
        else:
            start = random.randrange(self.slots)
            order = [(start + i) % self.slots for i in range(self.slots)]
        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            unusable = []
            for candidate in order:
                lease, why = self._try_slot(candidate)
                if lease is not None:
                    return lease
                if why != "busy":
                    unusable.append(candidate)
            if len(unusable) == len(order):
                raise DirtySlotError(f"slots {unusable} are dirty or stale; run doctor", unusable)
            now = time.monotonic()
            if now >= deadline:
                if unusable:
                    raise DirtySlotError(f"no clean slot freed up; slots {unusable} need doctor", unusable)
                raise LeaseTimeout(f"all {len(order)} candidate slot(s) stayed leased for {timeout}s")
            time.sleep(min(deadline - now, poll * (0.5 + random.random())))

    @contextlib.contextmanager
    def lease(self, slot=None, timeout: float = 30.0):
        """Hold a slot for the body. A clean exit releases it clean; an
        exception marks it dirty first, then releases, then re-raises."""
        held = self.acquire(slot=slot, timeout=timeout)
        try:
            yield held
        except BaseException as exc:
            held.release(dirty=True, reason=f"{type(exc).__name__}: {exc}")
            raise
        else:
            held.release()

    # inspection and healing ----------------------------------------------
    def status(self) -> list:
        out = []
        for slot in range(self.slots):
            if _util.OsLock(self.lock_path(slot)).probe_locked():
                state = "leased"
            elif self.dirty_path(slot).exists():
                state = "dirty"
            elif self.holder_path(slot).exists():
                state = "stale"
            else:
                state = "free"
            out.append({
                "slot": slot, "state": state,
                "holder": _read_json(self.holder_path(slot)),
                "dirty": _read_json(self.dirty_path(slot)),
                "running": _read_json(self.slot_dir(slot) / snapshot.RUNNING_MARKER),
                "restored": _read_json(self.slot_dir(slot) / snapshot.RESTORED_RECORD),
            })
        return out

    def doctor(self, archive=None, heal: bool = True) -> DoctorReport:
        """Find and (with heal=True) fix stale leases, dirty slots, restore
        leftovers and, given a snapshot archive, manifest drift.

        Each slot is examined only while holding its OS lock, so doctor() is
        safe to run concurrently with live leases and with other doctors.
        """
        manifest = snapshot.verify_archive(archive) if archive is not None else None
        report = DoctorReport()
        for slot in range(self.slots):
            lock = _util.OsLock(self.lock_path(slot))
            if not lock.try_acquire():
                holder = _read_json(self.holder_path(slot)) or {}
                found = []
                if holder.get("pid") is not None and not _util.pid_alive(holder.get("pid")):
                    found.append("lock-held-by-other-process")
                report.slots.append({"slot": slot, "state": "leased", "found": found, "actions": [],
                                     "holder": holder})
                continue
            try:
                report.slots.append(self._doctor_slot(slot, archive, manifest, heal))
            finally:
                lock.release()
        return report

    def _doctor_slot(self, slot, archive, manifest, heal) -> dict:
        slot_dir = self.slot_dir(slot)
        found, actions = [], []
        holder_exists = self.holder_path(slot).exists()
        dirty = _read_json(self.dirty_path(slot))
        marker = slot_dir / snapshot.RUNNING_MARKER
        running = _read_json(marker)
        running_alive = running is not None and _util.pid_alive(running.get("pid"))
        leftovers = sorted(n for n in os.listdir(slot_dir)
                           if snapshot.STAGING_TAG in n or snapshot.OLD_TAG in n or ".tmp-" in n)
        if holder_exists:
            found.append("stale-lease")
        if dirty is not None:
            found.append("dirty")
        if running is not None:
            found.append("orphan-process" if running_alive else "stale-running-marker")
        if leftovers:
            found.append("leftovers")
        entry = {"slot": slot, "found": found, "actions": actions}
        if running_alive:
            entry["state"] = "blocked"  # never wipe data under a live process
            entry["detail"] = f"stack pid {running.get('pid')} still running; stop it, then rerun doctor"
            return entry

        needs_wipe = holder_exists or dirty is not None
        needs_restore = False
        if manifest is not None and not needs_wipe:
            restored = _read_json(slot_dir / snapshot.RESTORED_RECORD)
            if restored is None:
                found.append("unprepared")
                needs_restore = True
            elif restored.get("manifest_sha256") != manifest.sha256:
                found.append("drift")
                entry["detail"] = "slot holds a different snapshot"
                needs_restore = True
            else:
                problems = snapshot.verify_tree(manifest, {n: slot_dir / n for n in manifest.stacks})
                if problems:
                    found.append("drift")
                    entry["detail"] = problems[:5]
                    needs_restore = True

        if not heal:
            if holder_exists:
                entry["state"] = "stale"
            elif dirty is not None:
                entry["state"] = "dirty"
            elif needs_restore:
                entry["state"] = "drift" if "drift" in found else "unprepared"
            else:
                entry["state"] = "clean"
            return entry

        if leftovers:
            for name in leftovers:
                _util.rmtree_force(slot_dir / name)
            actions.append("removed-leftovers")
        if running is not None:
            _unlink(marker)
            actions.append("removed-stale-running-marker")
        if needs_wipe or needs_restore:
            if holder_exists and dirty is None:
                # record dirtiness before dropping the stale holder, so a crash
                # in the middle of healing still leaves the slot refused
                _util.atomic_write_bytes(self.dirty_path(slot), _util.canonical_json(
                    {"reason": "stale lease found by doctor", "at": time.time()}))
            _unlink(self.holder_path(slot))
            _util.clear_dir(slot_dir, keep={snapshot.SLOT_ID_FILE, snapshot.RUNNING_MARKER})
            actions.append("wiped")
            if needs_wipe:
                actions.append("healed")
            if manifest is not None:
                snapshot.restore(archive, {n: slot_dir / n for n in manifest.stacks},
                                 lease=_SlotGrant(slot_dir), expected_manifest_sha256=manifest.sha256)
                actions.append("restored")
            _unlink(self.dirty_path(slot))
        entry["state"] = "clean"
        return entry


def doctor(root, archive=None, heal: bool = True) -> DoctorReport:
    return LeaseManager(root).doctor(archive=archive, heal=heal)
