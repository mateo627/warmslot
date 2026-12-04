"""warmslot test suite.

Written before the implementation, from FAILURE_MODES.md. Every test drives
the public API or the CLI against real files, real OS locks and real
subprocesses; nothing is mocked except where noted (fault injection).
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import random
import stat
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import threading
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from warmslot import _util, docker, snapshot  # noqa: E402
from warmslot.errors import (  # noqa: E402
    ConcurrentModificationError,
    ConfigError,
    DirtySlotError,
    DockerStreamError,
    IntegrityError,
    LeaseLostError,
    SlotBusyError,
    SlotNotLeasedError,
    SlotRunningError,
    UnsupportedEntryError,
    VerificationError,
)
from warmslot.lease import LeaseManager  # noqa: E402

IS_WINDOWS = os.name == "nt"


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

def make_tmp(test: unittest.TestCase) -> Path:
    path = Path(tempfile.mkdtemp(prefix="warmslot-test-"))
    test.addCleanup(_util.rmtree_force, path)
    return path


def make_stacks(base: Path, seed: int = 7, files: int = 60) -> dict:
    """Build two fake stack data dirs with awkward content."""
    rng = random.Random(seed)
    pg = base / "pg"
    cache = base / "cache"
    for root in (pg, cache):
        root.mkdir(parents=True)
    (pg / "base" / "16384").mkdir(parents=True)
    (pg / "pg_wal").mkdir()
    (pg / "empty_dir").mkdir()
    (pg / "empty_file").write_bytes(b"")
    (pg / "PG_VERSION").write_bytes(b"16\n")
    long_dir = pg / ("d" * 60) / ("e" * 60)
    long_dir.mkdir(parents=True)
    (long_dir / ("f" * 40 + ".dat")).write_bytes(rng.randbytes(777))
    (pg / "datos-\u00f1.bin").write_bytes(rng.randbytes(1000))
    for i in range(files):
        sub = pg / "base" / "16384" if i % 2 else pg / "pg_wal"
        (sub / f"{1000 + i}").write_bytes(rng.randbytes(rng.randint(0, 9000)))
    (cache / "dump.rdb").write_bytes(rng.randbytes(4096))
    (cache / "appendonly.aof").write_bytes(b"*1\r\n$4\r\nPING\r\n" * 10)
    if IS_WINDOWS:
        os.chmod(pg / "PG_VERSION", stat.S_IREAD)
    else:
        os.chmod(pg / "PG_VERSION", 0o600)
        os.chmod(cache / "dump.rdb", 0o640)
        os.chmod(pg / "pg_wal", 0o700)
        os.chmod(cache / "appendonly.aof", 0o755)
    return {"pg": pg, "cache": cache}


def tree_digest(roots: dict) -> str:
    """Digest of everything a user could observe about the trees."""
    h = hashlib.sha256()
    for name in sorted(roots):
        root = Path(roots[name])
        if not root.exists():
            h.update(f"{name}:<absent>".encode())
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames.sort()
            for fn in sorted(filenames):
                p = Path(dirpath, fn)
                st = os.lstat(p)
                rel = p.relative_to(root).as_posix()
                h.update(f"{name}/{rel}|{st.st_size}|{stat.S_IMODE(st.st_mode)}|{st.st_mtime_ns}|".encode())
                h.update(hashlib.sha256(p.read_bytes()).digest())
            for dn in dirnames:
                h.update(f"{name}/{Path(dirpath, dn).relative_to(root).as_posix()}/".encode())
    return h.hexdigest()


def drop_sidecar(archive: Path) -> None:
    Path(str(archive) + ".sha256").unlink()


def flip(path: Path, offset: int) -> None:
    data = bytearray(path.read_bytes())
    data[offset] ^= 0xFF
    path.write_bytes(bytes(data))


def rebuild_archive(src: Path, dst: Path, edit_manifest=None, extra=(), duplicate=None) -> None:
    """Rewrite an archive member by member, optionally editing the manifest
    and recomputing its checksum the way a careful attacker would."""
    with tarfile.open(src, "r") as tin, tarfile.open(dst, "w", format=tarfile.PAX_FORMAT) as tout:
        members = tin.getmembers()
        manifest = json.loads(tin.extractfile(snapshot.MANIFEST_MEMBER).read())
        if edit_manifest:
            edit_manifest(manifest)
        mbytes = _util.canonical_json(manifest)
        for m in members:
            if m.name == snapshot.MANIFEST_MEMBER:
                info = tarfile.TarInfo(m.name)
                info.size = len(mbytes)
                tout.addfile(info, io.BytesIO(mbytes))
            elif m.name == snapshot.MANIFEST_SHA_MEMBER:
                line = (hashlib.sha256(mbytes).hexdigest() + "\n").encode()
                info = tarfile.TarInfo(m.name)
                info.size = len(line)
                tout.addfile(info, io.BytesIO(line))
            else:
                data = tin.extractfile(m).read() if m.isfile() else None
                tout.addfile(m, io.BytesIO(data) if data is not None else None)
                if duplicate and m.name == duplicate:
                    tout.addfile(m, io.BytesIO(data) if data is not None else None)
        for info, payload in extra:
            tout.addfile(info, io.BytesIO(payload) if payload is not None else None)


def patch_tar_mode(path: Path, member_name: str, new_mode: int) -> None:
    """Rewrite a ustar header's mode field and fix the header checksum."""
    data = bytearray(path.read_bytes())
    want = member_name.encode()
    for off in range(0, len(data), 512):
        block = data[off:off + 512]
        if block[:len(want)] == want and block[len(want)] == 0 and block[257:262] == b"ustar":
            data[off + 100:off + 108] = b"%07o\x00" % new_mode
            data[off + 148:off + 156] = b"        "
            chksum = sum(data[off:off + 512])
            data[off + 148:off + 156] = b"%06o\x00 " % chksum
            path.write_bytes(bytes(data))
            return
    raise AssertionError(f"header for {member_name} not found")


# --------------------------------------------------------------------------
# 1. 50 cycle capture / restore equivalence
# --------------------------------------------------------------------------

class CaptureRestoreEquivalenceTest(unittest.TestCase):
    def test_fifty_cycles_byte_identical(self):
        tmp = make_tmp(self)
        src = make_stacks(tmp / "src")
        first = snapshot.capture(src, tmp / "cycle-0.tar")
        reference = Path(first.archive).read_bytes()
        self.assertGreater(first.files, 60)
        hashes = []
        prev = Path(first.archive)
        for i in range(1, 51):
            side = "A" if i % 2 else "B"
            targets = {name: tmp / f"slot{side}" / name for name in src}
            snapshot.restore(prev, targets)
            snapshot.verify(prev, targets)
            out = tmp / f"cycle-{i % 2 + 1}.tar"
            res = snapshot.capture(targets, out)
            self.assertEqual(res.manifest_sha256, first.manifest_sha256, f"cycle {i}")
            self.assertEqual(res.archive_sha256, first.archive_sha256, f"cycle {i}")
            self.assertEqual(Path(res.archive).read_bytes(), reference, f"cycle {i}")
            hashes.append(res.manifest_sha256)
            prev = Path(res.archive)
        self.assertEqual(len(hashes), 50)
        self.assertEqual(len(set(hashes)), 1)

    def test_gzip_archive_is_deterministic(self):
        tmp = make_tmp(self)
        src = make_stacks(tmp / "src", files=10)
        a = snapshot.capture(src, tmp / "a.tar.gz")
        b = snapshot.capture(src, tmp / "b.tar.gz")
        self.assertEqual(Path(a.archive).read_bytes(), Path(b.archive).read_bytes())
        targets = {n: tmp / "out" / n for n in src}
        snapshot.restore(a.archive, targets)
        self.assertEqual(tree_digest(targets), tree_digest(src))


# --------------------------------------------------------------------------
# 2. mutation suite: every mutation is refused and the target is untouched
# --------------------------------------------------------------------------

class MutationSuiteTest(unittest.TestCase):
    def setUp(self):
        self.tmp = make_tmp(self)
        self.src = make_stacks(self.tmp / "src", files=12)
        self.archive = Path(snapshot.capture(self.src, self.tmp / "snap.tar").archive)
        # a pre-existing restore that refusals must leave alone
        self.targets = {n: self.tmp / "target" / n for n in self.src}
        snapshot.restore(self.archive, self.targets)
        self.before = tree_digest(self.targets)

    def assertUntouched(self):
        self.assertEqual(tree_digest(self.targets), self.before)
        leftovers = [p.name for p in (self.tmp / "target").iterdir() if p.name.startswith(".")]
        self.assertEqual(leftovers, [], "staging leftovers after refusal")

    # -- case 1: flipped byte -------------------------------------------
    def test_flipped_content_byte_refused(self):
        drop_sidecar(self.archive)
        content = (self.src["cache"] / "dump.rdb").read_bytes()
        raw = self.archive.read_bytes()
        start = raw.find(content)
        self.assertGreater(start, 0)
        # real restores from disk at 64 offsets spread over the whole file
        offsets = sorted({start + (i * (len(content) - 1)) // 63 for i in range(64)})
        bad = self.tmp / "bad.tar"
        for offset in offsets:
            data = bytearray(raw)
            data[offset] ^= 0x01
            bad.write_bytes(bytes(data))
            with self.assertRaises(IntegrityError, msg=f"offset {offset}"):
                snapshot.restore(bad, self.targets)
        self.assertEqual(len(offsets), 64)
        self.assertUntouched()

    def test_every_data_byte_of_every_file_refused_without_sidecar(self):
        drop_sidecar(self.archive)
        raw = self.archive.read_bytes()
        offsets = []
        for root in self.src.values():
            for p in sorted(Path(root).rglob("*")):
                if p.is_file() and p.stat().st_size >= 32:
                    body = p.read_bytes()
                    idx = raw.find(body)
                    self.assertGreaterEqual(idx, 0, p)
                    offsets.extend(range(idx, idx + len(body)))
        self.assertGreater(len(offsets), 10000)
        for offset in offsets:
            data = bytearray(raw)
            data[offset] ^= 0x80
            with self.assertRaises(IntegrityError, msg=f"offset {offset}"):
                snapshot.verify_archive(io.BytesIO(bytes(data)))
        self.assertUntouched()

    def test_every_single_byte_flip_refused_with_sidecar(self):
        tmp = self.tmp / "tiny"
        stack = tmp / "s"
        stack.mkdir(parents=True)
        (stack / "a").write_bytes(b"alpha" * 20)
        (stack / "b").write_bytes(b"")
        res = snapshot.capture({"s": stack}, tmp / "tiny.tar")
        archive = Path(res.archive)
        raw = archive.read_bytes()
        pinned = res.archive_sha256
        snapshot.verify_archive(io.BytesIO(raw), expected_archive_sha256=pinned)  # unflipped passes
        refused = 0
        for offset in range(len(raw)):
            data = bytearray(raw)
            data[offset] ^= 0xFF
            with self.assertRaises(IntegrityError, msg=f"offset {offset}"):
                snapshot.verify_archive(io.BytesIO(bytes(data)), expected_archive_sha256=pinned)
            refused += 1
        self.assertEqual(refused, len(raw))
        # the on-disk sidecar gives the same protection without pinning:
        # flips in the end-of-archive padding carry no data, only it sees them
        for offset in (0, 600, len(raw) // 2, len(raw) - 1):
            data = bytearray(raw)
            data[offset] ^= 0x01
            archive.write_bytes(bytes(data))
            with self.assertRaises(IntegrityError, msg=f"offset {offset}"):
                snapshot.restore(archive, {"s": tmp / "never"})
            self.assertFalse((tmp / "never").exists())
        archive.write_bytes(raw)
        snapshot.restore(archive, {"s": tmp / "restored"})

    def test_flipped_byte_in_restored_tree_refused_by_verify(self):
        victim = self.targets["pg"] / "PG_VERSION"
        os.chmod(victim, stat.S_IREAD | stat.S_IWRITE)
        st = os.stat(victim)
        data = bytearray(victim.read_bytes())
        data[0] ^= 0x01
        victim.write_bytes(bytes(data))
        os.utime(victim, ns=(st.st_atime_ns, st.st_mtime_ns))
        os.chmod(victim, st.st_mode)
        with self.assertRaises(VerificationError) as ctx:
            snapshot.verify(self.archive, self.targets)
        self.assertTrue(any("sha256" in p for p in ctx.exception.problems), ctx.exception.problems)

    # -- case 2: changed file mode ---------------------------------------
    def test_changed_mode_refused(self):
        victim = self.targets["cache"] / "dump.rdb"
        st = os.stat(victim)
        if IS_WINDOWS:
            os.chmod(victim, stat.S_IREAD)  # flips the only bit Windows has
        else:
            os.chmod(victim, 0o777)
        self.assertNotEqual(stat.S_IMODE(os.stat(victim).st_mode), stat.S_IMODE(st.st_mode))
        with self.assertRaises(VerificationError) as ctx:
            snapshot.verify(self.archive, self.targets)
        self.assertTrue(any("mode" in p for p in ctx.exception.problems), ctx.exception.problems)

    def test_changed_mode_in_archive_header_refused(self):
        drop_sidecar(self.archive)
        original = stat.S_IMODE(os.stat(self.src["cache"] / "dump.rdb").st_mode)
        patch_tar_mode(self.archive, "data/cache/dump.rdb", original ^ 0o200)
        with self.assertRaises(IntegrityError) as ctx:
            snapshot.restore(self.archive, self.targets)
        self.assertIn("mode", str(ctx.exception))
        self.assertUntouched()

    # -- case 3: missing manifest entry ----------------------------------
    def test_missing_manifest_entry_refused(self):
        drop_sidecar(self.archive)
        forged = self.tmp / "forged.tar"

        def drop_entry(manifest):
            before = len(manifest["entries"])
            manifest["entries"] = [e for e in manifest["entries"] if e["path"] != "dump.rdb"]
            self.assertEqual(len(manifest["entries"]), before - 1)

        rebuild_archive(self.archive, forged, edit_manifest=drop_entry)
        with self.assertRaises(IntegrityError) as ctx:
            snapshot.restore(forged, self.targets)
        self.assertIn("no manifest entry", str(ctx.exception))
        self.assertUntouched()

    def test_missing_file_in_restored_tree_refused(self):
        os.remove(self.targets["cache"] / "appendonly.aof")
        with self.assertRaises(VerificationError) as ctx:
            snapshot.verify(self.archive, self.targets)
        self.assertTrue(any("missing" in p for p in ctx.exception.problems))

    def test_extra_file_in_restored_tree_refused(self):
        (self.targets["pg"] / "intruder").write_bytes(b"x")
        with self.assertRaises(VerificationError) as ctx:
            snapshot.verify(self.archive, self.targets)
        self.assertTrue(any("unexpected" in p for p in ctx.exception.problems))

    def test_mtime_drift_refused(self):
        victim = self.targets["pg"] / "empty_file"
        os.utime(victim, ns=(1, 1_000_000_000))
        with self.assertRaises(VerificationError) as ctx:
            snapshot.verify(self.archive, self.targets)
        self.assertTrue(any("mtime" in p for p in ctx.exception.problems))

    # -- case 4: restore into an active / locked slot --------------------
    def _slot_targets(self, mgr, slot):
        return {n: mgr.slot_dir(slot) / n for n in self.src}

    def test_restore_into_leased_slot_refused(self):
        mgr = LeaseManager(self.tmp / "pool", slots=2)
        targets = self._slot_targets(mgr, 0)
        holder = subprocess.Popen(
            [sys.executable, "-c", textwrap.dedent(f"""
                import sys
                sys.path.insert(0, {str(REPO_ROOT)!r})
                from warmslot.lease import LeaseManager
                lease = LeaseManager({str(self.tmp / 'pool')!r}).acquire(slot=0, timeout=5)
                print("held", flush=True)
                sys.stdin.readline()
                lease.release()
            """)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        )
        try:
            self.assertEqual(holder.stdout.readline().strip(), "held")
            before = tree_digest(targets)
            with self.assertRaises(SlotBusyError):
                snapshot.restore(self.archive, targets)
            other = mgr.acquire(slot=1, timeout=5)
            with self.assertRaises(SlotBusyError):
                snapshot.restore(self.archive, targets, lease=other)
            other.release()
            self.assertEqual(tree_digest(targets), before)
        finally:
            holder.communicate("go\n", timeout=30)
        self.assertEqual(holder.returncode, 0)
        with mgr.lease(slot=0, timeout=5) as lease:
            snapshot.restore(self.archive, targets, lease=lease)
            snapshot.verify(self.archive, targets)

    def test_restore_into_unleased_slot_refused(self):
        mgr = LeaseManager(self.tmp / "pool", slots=1)
        targets = self._slot_targets(mgr, 0)
        with self.assertRaises(SlotNotLeasedError):
            snapshot.restore(self.archive, targets)
        self.assertFalse(any(t.exists() for t in targets.values()))

    def test_restore_into_running_slot_refused(self):
        mgr = LeaseManager(self.tmp / "pool", slots=1)
        targets = self._slot_targets(mgr, 0)
        with mgr.lease(timeout=5) as lease:
            snapshot.restore(self.archive, targets, lease=lease)
            before = tree_digest(targets)
            lease.mark_running(os.getpid())
            with self.assertRaises(SlotRunningError):
                snapshot.restore(self.archive, targets, lease=lease)
            self.assertEqual(tree_digest(targets), before)
            lease.mark_stopped()
            snapshot.restore(self.archive, targets, lease=lease)

    def test_restore_into_running_plain_dir_refused(self):
        marker = self.targets["pg"] / snapshot.RUNNING_MARKER
        marker.write_text(json.dumps({"pid": os.getpid()}))
        self.before = tree_digest(self.targets)
        with self.assertRaises(SlotRunningError):
            snapshot.restore(self.archive, self.targets)
        self.assertUntouched()

    # -- archive hygiene --------------------------------------------------
    def test_pinned_manifest_hash_mismatch_refused(self):
        with self.assertRaises(IntegrityError):
            snapshot.restore(self.archive, self.targets, expected_manifest_sha256="0" * 64)
        manifest = snapshot.verify_archive(self.archive)
        snapshot.restore(self.archive, self.targets, expected_manifest_sha256=manifest.sha256)

    def test_truncated_archive_refused(self):
        drop_sidecar(self.archive)
        raw = self.archive.read_bytes()
        self.archive.write_bytes(raw[: len(raw) // 2])
        with self.assertRaises(IntegrityError):
            snapshot.restore(self.archive, self.targets)
        self.assertUntouched()

    def test_member_removed_from_archive_refused(self):
        drop_sidecar(self.archive)
        forged = self.tmp / "short.tar"
        with tarfile.open(self.archive, "r") as tin, tarfile.open(forged, "w", format=tarfile.PAX_FORMAT) as tout:
            for m in tin.getmembers():
                if m.name == "data/cache/dump.rdb":
                    continue  # header, data and manifest stay otherwise intact
                tout.addfile(m, tin.extractfile(m) if m.isfile() else None)
        with self.assertRaises(IntegrityError) as ctx:
            snapshot.restore(forged, self.targets)
        self.assertIn("missing from archive", str(ctx.exception))
        self.assertUntouched()

    def test_traversal_member_refused(self):
        drop_sidecar(self.archive)
        for name in ("data/pg/../../escape", "/abs/escape", "data/pg/C:/x", "data/../escape"):
            forged = self.tmp / "forged.tar"
            info = tarfile.TarInfo(name)
            info.size = 3
            rebuild_archive(self.archive, forged, extra=[(info, b"bad")])
            with self.assertRaises(IntegrityError, msg=name):
                snapshot.restore(forged, self.targets)
        link = tarfile.TarInfo("data/pg/link")
        link.type = tarfile.SYMTYPE
        link.linkname = "../../outside"
        rebuild_archive(self.archive, self.tmp / "forged.tar", extra=[(link, None)])
        with self.assertRaises(IntegrityError):
            snapshot.restore(self.tmp / "forged.tar", self.targets)
        self.assertFalse((self.tmp / "escape").exists())
        self.assertUntouched()

    def test_duplicate_member_refused(self):
        drop_sidecar(self.archive)
        forged = self.tmp / "dup.tar"
        rebuild_archive(self.archive, forged, duplicate="data/cache/dump.rdb")
        with self.assertRaises(IntegrityError):
            snapshot.restore(forged, self.targets)
        self.assertUntouched()

    def test_manifest_rejects_unsafe_paths(self):
        base = {"stack": "s", "type": "file", "size": 0, "mode": 420, "mtime_ns": 0,
                "sha256": hashlib.sha256(b"").hexdigest()}
        for bad in ("..", ".", "../a", "/a", "a/./b", "a//b", "a\\b", "C:x", "", "a/", "a\x00b"):
            doc = {"format": snapshot.MANIFEST_FORMAT, "stacks": ["s"], "entries": [dict(base, path=bad)]}
            with self.assertRaises(IntegrityError, msg=repr(bad)):
                snapshot.Manifest.from_bytes(_util.canonical_json(doc))
        doc = {"format": snapshot.MANIFEST_FORMAT, "stacks": ["s"], "entries": [dict(base, path="ok")]}
        snapshot.Manifest.from_bytes(_util.canonical_json(doc))
        with self.assertRaises(IntegrityError):  # not canonical
            snapshot.Manifest.from_bytes(json.dumps(doc, indent=1).encode())


class CaptureFailureTest(unittest.TestCase):
    def test_capture_refuses_missing_stack_dir(self):
        tmp = make_tmp(self)
        with self.assertRaises(FileNotFoundError):
            snapshot.capture({"x": tmp / "nope"}, tmp / "out.tar")
        self.assertFalse((tmp / "out.tar").exists())

    def test_capture_refuses_duplicate_stack_names(self):
        tmp = make_tmp(self)
        (tmp / "a" / "data").mkdir(parents=True)
        (tmp / "b" / "data").mkdir(parents=True)
        with self.assertRaises(ValueError):
            snapshot.capture([tmp / "a" / "data", tmp / "b" / "data"], tmp / "out.tar")

    def test_capture_refuses_symlink(self):
        tmp = make_tmp(self)
        stack = tmp / "s"
        stack.mkdir()
        (tmp / "outside").write_text("secret")
        try:
            os.symlink(tmp / "outside", stack / "link")
        except (OSError, NotImplementedError):
            self.skipTest("symlinks not permitted on this host")
        with self.assertRaises(UnsupportedEntryError):
            snapshot.capture({"s": stack}, tmp / "out.tar")
        self.assertFalse((tmp / "out.tar").exists())

    @unittest.skipIf(IS_WINDOWS, "':' cannot appear in Windows filenames")
    def test_capture_refuses_unportable_name(self):
        tmp = make_tmp(self)
        stack = tmp / "s"
        stack.mkdir()
        (stack / "a:b").write_text("x")
        with self.assertRaises(UnsupportedEntryError):
            snapshot.capture({"s": stack}, tmp / "out.tar")

    def test_capture_detects_file_changed_between_passes(self):
        tmp = make_tmp(self)
        stack = tmp / "s"
        stack.mkdir()
        (stack / "wal").write_bytes(b"0" * 1000)
        original = snapshot._open_source

        def racing_open(path):
            with open(path, "ab") as fh:  # the "running database" appends
                fh.write(b"more")
            return original(path)

        snapshot._open_source = racing_open
        try:
            with self.assertRaises(ConcurrentModificationError):
                snapshot.capture({"s": stack}, tmp / "out.tar")
        finally:
            snapshot._open_source = original
        self.assertEqual(sorted(p.name for p in tmp.iterdir()), ["s"])


# --------------------------------------------------------------------------
# lease semantics
# --------------------------------------------------------------------------

class LeaseSemanticsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = make_tmp(self)
        self.mgr = LeaseManager(self.tmp / "pool", slots=2)

    def test_clean_release_frees_slot(self):
        with self.mgr.lease(timeout=5) as lease:
            slot = lease.slot
            self.assertTrue(lease.held)
        self.assertFalse(lease.held)
        again = self.mgr.acquire(slot=slot, timeout=0)
        again.release()

    def test_exception_in_body_marks_dirty_then_releases(self):
        with self.assertRaises(ValueError):
            with self.mgr.lease(slot=0, timeout=5):
                raise ValueError("test run exploded")
        status = {s["slot"]: s for s in self.mgr.status()}
        self.assertEqual(status[0]["state"], "dirty")
        self.assertIn("test run exploded", status[0]["dirty"]["reason"])
        with self.assertRaises(DirtySlotError):
            self.mgr.acquire(slot=0, timeout=0.2)
        report = self.mgr.doctor(heal=True)
        self.assertEqual(report.healed, [0])
        self.mgr.acquire(slot=0, timeout=0).release()

    def test_failed_dirty_marker_never_releases_clean(self):
        lease = self.mgr.acquire(slot=0, timeout=5)
        original = _util.atomic_write_bytes

        def broken(path, data):
            raise OSError("disk full")

        _util.atomic_write_bytes = broken
        try:
            with self.assertRaises(OSError):
                lease.release(dirty=True, reason="boom")
        finally:
            _util.atomic_write_bytes = original
        self.assertFalse(lease.held)
        self.assertTrue(self.mgr.holder_path(0).exists())
        with self.assertRaises(DirtySlotError):
            self.mgr.acquire(slot=0, timeout=0.2)
        self.assertEqual(self.mgr.doctor(heal=True).stale_leases, [0])

    def test_release_is_idempotent(self):
        lease = self.mgr.acquire(timeout=5)
        lease.release()
        lease.release()
        self.assertEqual(len([s for s in self.mgr.status() if s["state"] == "free"]), 2)

    def test_lost_lease_never_deletes_other_holder(self):
        lease = self.mgr.acquire(slot=0, timeout=5)
        foreign = _util.canonical_json({"pid": 1, "token": "someone-else", "slot": 0})
        self.mgr.holder_path(0).write_bytes(foreign)
        with self.assertRaises(LeaseLostError):
            lease.release()
        self.assertEqual(self.mgr.holder_path(0).read_bytes(), foreign)

    def test_release_while_running_marks_dirty(self):
        lease = self.mgr.acquire(slot=1, timeout=5)
        lease.mark_running(os.getpid())
        lease.release()
        status = {s["slot"]: s for s in self.mgr.status()}
        self.assertEqual(status[1]["state"], "dirty")

    def test_dirty_slot_refused(self):
        for slot in (0, 1):
            self.mgr.acquire(slot=slot, timeout=5).release(dirty=True, reason="left dirty")
        start = time.monotonic()
        with self.assertRaises(DirtySlotError):
            self.mgr.acquire(timeout=30)
        self.assertLess(time.monotonic() - start, 5, "all-dirty pool must fail fast")

    def test_stale_lease_detected_even_when_pid_is_alive(self):
        lease = self.mgr.acquire(slot=0, timeout=5)
        lease._abandon()  # crash: OS lock gone, holder record (our live pid) left
        with self.assertRaises(DirtySlotError):
            self.mgr.acquire(slot=0, timeout=0.2)
        report = self.mgr.doctor(heal=True)
        self.assertEqual(report.stale_leases, [0])
        self.assertTrue(report.ok)
        self.mgr.acquire(slot=0, timeout=0).release()

    def test_doctor_refuses_to_wipe_under_live_process(self):
        lease = self.mgr.acquire(slot=0, timeout=5)
        (lease.slot_dir / "db").mkdir()
        (lease.slot_dir / "db" / "data").write_text("live")
        lease.mark_running(os.getpid())
        lease._abandon()
        report = self.mgr.doctor(heal=True)
        self.assertFalse(report.ok)
        self.assertEqual(report.blocked, [0])
        self.assertEqual((self.mgr.slot_dir(0) / "db" / "data").read_text(), "live")
        (self.mgr.slot_dir(0) / snapshot.RUNNING_MARKER).unlink()
        report = self.mgr.doctor(heal=True)
        self.assertTrue(report.ok)
        self.assertFalse((self.mgr.slot_dir(0) / "db").exists())

    def test_doctor_removes_restore_leftovers(self):
        junk = self.mgr.slot_dir(1) / ".pg.warmslot-staging-deadbeef"
        (junk / "x").mkdir(parents=True)
        report = self.mgr.doctor(heal=True)
        self.assertFalse(junk.exists())
        self.assertIn(1, report.cleaned)

    def test_doctor_leaves_live_lease_alone(self):
        lease = self.mgr.acquire(slot=0, timeout=5)
        (lease.slot_dir / "keep").write_text("mine")
        report = self.mgr.doctor(heal=True)
        self.assertEqual(report.leased, [0])
        self.assertEqual((lease.slot_dir / "keep").read_text(), "mine")
        lease.release()

    def test_doctor_prewarms_and_heals_drift(self):
        src = make_stacks(self.tmp / "src", files=5)
        archive = snapshot.capture(src, self.tmp / "snap.tar").archive
        report = self.mgr.doctor(archive=archive, heal=True)
        self.assertEqual(sorted(report.restored), [0, 1])
        for slot in (0, 1):
            snapshot.verify(archive, {n: self.mgr.slot_dir(slot) / n for n in src})
        # a test run mutates slot 1, then releases cleanly
        with self.mgr.lease(slot=1, timeout=5) as lease:
            (lease.slot_dir / "pg" / "PG_VERSION").chmod(stat.S_IREAD | stat.S_IWRITE)
            (lease.slot_dir / "pg" / "PG_VERSION").write_bytes(b"17\n")
        report = self.mgr.doctor(archive=archive, heal=True)
        self.assertEqual(report.drifted, [1])
        self.assertEqual(report.restored, [1])
        snapshot.verify(archive, {n: self.mgr.slot_dir(1) / n for n in src})
        self.assertTrue(self.mgr.doctor(archive=archive, heal=False).ok)

    def test_slot_count_mismatch_refused(self):
        with self.assertRaises(ConfigError):
            LeaseManager(self.tmp / "pool", slots=3)
        self.assertEqual(LeaseManager(self.tmp / "pool").slots, 2)


# --------------------------------------------------------------------------
# 3. concurrency stress: 32 workers, 4 slots, simulated crashes
# --------------------------------------------------------------------------

WORKER = textwrap.dedent("""
    import json, os, random, sys, time
    sys.path.insert(0, sys.argv[1])
    from warmslot.lease import LeaseManager
    from warmslot.errors import DirtySlotError, LeaseTimeout
    root, idx, iters, crash_at, journal = sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5]), sys.argv[6]
    mgr = LeaseManager(root)
    rng = random.Random(idx)
    deadline = time.monotonic() + 240
    with open(journal, "w") as log:
        for it in range(iters):
            while True:
                if time.monotonic() > deadline:
                    sys.exit(4)
                try:
                    lease = mgr.acquire(timeout=0.5)
                    break
                except DirtySlotError:
                    mgr.doctor(heal=True)
                except LeaseTimeout:
                    pass
            acq = time.perf_counter_ns()
            occupant = lease.slot_dir / "OCCUPANT"
            try:
                fd = os.open(occupant, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            except FileExistsError:
                log.write(json.dumps({"violation": True, "slot": lease.slot, "it": it}) + "\\n")
                log.flush()
                os._exit(3)
            os.write(fd, str(os.getpid()).encode())
            os.close(fd)
            time.sleep(rng.uniform(0.001, 0.008))
            if it == crash_at:
                log.write(json.dumps({"slot": lease.slot, "acq": acq, "end": time.perf_counter_ns(), "crash": True}) + "\\n")
                log.flush()
                os._exit(77)
            end = time.perf_counter_ns()
            os.remove(occupant)
            lease.release()
            log.write(json.dumps({"slot": lease.slot, "acq": acq, "end": end, "crash": False}) + "\\n")
            log.flush()
""")


class ConcurrencyStressTest(unittest.TestCase):
    WORKERS = 32
    SLOTS = 4
    ITERS = 4

    def assert_disjoint(self, intervals):
        by_slot = {}
        for rec in intervals:
            by_slot.setdefault(rec["slot"], []).append((rec["acq"], rec["end"]))
        for slot, spans in by_slot.items():
            spans.sort()
            for (a0, e0), (a1, e1) in zip(spans, spans[1:]):
                self.assertLess(e0, a1, f"double lease on slot {slot}")
        return by_slot

    def assert_pool_pristine(self, mgr):
        mgr.doctor(heal=True)
        report = mgr.doctor(heal=False)
        self.assertTrue(report.ok, report.slots)
        self.assertEqual(report.stale_leases, [])
        self.assertEqual(report.dirty, [])
        self.assertEqual(report.leased, [])
        self.assertEqual(report.orphaned, [])
        leases = [mgr.acquire(timeout=0) for _ in range(self.SLOTS)]
        self.assertEqual(sorted(l.slot for l in leases), list(range(self.SLOTS)))
        for lease in leases:
            self.assertFalse((lease.slot_dir / "OCCUPANT").exists())
            lease.release()
        for slot in range(self.SLOTS):
            self.assertFalse(mgr.holder_path(slot).exists())

    def test_32_subprocess_workers_4_slots_with_crashes(self):
        tmp = make_tmp(self)
        root = tmp / "pool"
        mgr = LeaseManager(root, slots=self.SLOTS)
        procs = []
        crashers = 0
        for idx in range(self.WORKERS):
            crash_at = 1 if idx % 5 == 0 else -1
            crashers += crash_at >= 0
            journal = tmp / f"journal-{idx}.jsonl"
            procs.append((idx, crash_at, journal, subprocess.Popen(
                [sys.executable, "-c", WORKER, str(REPO_ROOT), str(root), str(idx),
                 str(self.ITERS), str(crash_at), str(journal)])))
        records = []
        for idx, crash_at, journal, proc in procs:
            code = proc.wait(timeout=300)
            self.assertEqual(code, 77 if crash_at >= 0 else 0, f"worker {idx}")
            lines = [json.loads(l) for l in journal.read_text().splitlines() if l.strip()]
            self.assertFalse(any(r.get("violation") for r in lines), f"worker {idx} saw a double lease")
            records.extend(lines)
        crashes = [r for r in records if r["crash"]]
        self.assertEqual(len(crashes), crashers)
        self.assertEqual(len(records), (self.WORKERS - crashers) * self.ITERS + crashers * 2)
        self.assert_disjoint(records)
        self.assert_pool_pristine(mgr)

    def test_32_threads_with_abandoned_leases(self):
        tmp = make_tmp(self)
        mgr = LeaseManager(tmp / "pool", slots=self.SLOTS)
        guard = threading.Lock()
        occupied = {}
        violations = []
        records = []
        errors = []

        deadline = time.monotonic() + 120

        def worker(idx):
            rng = random.Random(idx)
            try:
                for it in range(self.ITERS):
                    while True:
                        if time.monotonic() > deadline:
                            raise TimeoutError(f"worker {idx} starved")
                        try:
                            lease = mgr.acquire(timeout=0.5)
                            break
                        except DirtySlotError:
                            mgr.doctor(heal=True)
                        except Exception as exc:  # LeaseTimeout
                            if type(exc).__name__ != "LeaseTimeout":
                                raise
                    acq = time.perf_counter_ns()
                    with guard:
                        if lease.slot in occupied:
                            violations.append((idx, lease.slot))
                        occupied[lease.slot] = idx
                    time.sleep(rng.uniform(0.001, 0.006))
                    end = time.perf_counter_ns()
                    with guard:
                        occupied.pop(lease.slot, None)
                        records.append({"slot": lease.slot, "acq": acq, "end": end})
                    if idx % 5 == 0 and it == 1:
                        lease._abandon()  # simulated crash
                        return
                    lease.release()
            except BaseException as exc:  # surface thread failures
                errors.append(repr(exc))

        threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(self.WORKERS)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=300)
        self.assertEqual(errors, [])
        self.assertEqual(violations, [])
        self.assert_disjoint(records)
        self.assert_pool_pristine(mgr)


# --------------------------------------------------------------------------
# Docker volume streaming, through a fake docker program
# --------------------------------------------------------------------------

FAKE_DOCKER = textwrap.dedent("""
    import os, sys, tarfile
    args = sys.argv[1:]
    vol = next(a.split(":")[0] for i, a in enumerate(args) if i and args[i - 1] == "-v")
    root = os.path.join(os.environ["FAKE_VOLUMES"], vol)
    if os.environ.get("FAKE_EXIT"):
        sys.stdout.buffer.write(b"partial")
        sys.exit(int(os.environ["FAKE_EXIT"]))
    if "-i" in args:
        for dirpath, dirnames, filenames in os.walk(root, topdown=False):
            for f in filenames:
                os.remove(os.path.join(dirpath, f))
            for d in dirnames:
                os.rmdir(os.path.join(dirpath, d))
        os.makedirs(root, exist_ok=True)
        with tarfile.open(fileobj=sys.stdin.buffer, mode="r|") as tf:
            for m in tf:
                dest = os.path.join(root, m.name)
                if m.isdir():
                    os.makedirs(dest, exist_ok=True)
                else:
                    os.makedirs(os.path.dirname(dest), exist_ok=True)
                    with open(dest, "wb") as fh:
                        fh.write(tf.extractfile(m).read())
                    os.utime(dest, (m.mtime, m.mtime))
    else:
        with tarfile.open(fileobj=sys.stdout.buffer, mode="w|") as tf:
            tf.add(root, arcname=".")
            if os.environ.get("FAKE_SYMLINK"):
                info = tarfile.TarInfo("./evil")
                info.type = tarfile.SYMTYPE
                info.linkname = "/etc/passwd"
                tf.addfile(info)
""")


class DockerStreamTest(unittest.TestCase):
    def setUp(self):
        self.tmp = make_tmp(self)
        self.fake = self.tmp / "fake_docker.py"
        self.fake.write_text(FAKE_DOCKER)
        self.volumes = self.tmp / "volumes"
        self.cmd = (sys.executable, str(self.fake))
        self.env = dict(os.environ, FAKE_VOLUMES=str(self.volumes))
        vol = self.volumes / "pgdata"
        (vol / "base").mkdir(parents=True)
        (vol / "base" / "1").write_bytes(os.urandom(5000))
        (vol / "PG_VERSION").write_bytes(b"16\n")
        self._old_env = dict(os.environ)
        os.environ.update(self.env)
        self.addCleanup(self._restore_env)

    def _restore_env(self):
        os.environ.clear()
        os.environ.update(self._old_env)

    def test_volume_round_trip(self):
        dest = self.tmp / "export" / "pgdata"
        docker.export_volume("pgdata", dest, docker=self.cmd)
        self.assertEqual((dest / "PG_VERSION").read_bytes(), b"16\n")
        res = snapshot.capture({"pgdata": dest}, self.tmp / "vol.tar")
        restored = self.tmp / "restored" / "pgdata"
        snapshot.restore(res.archive, {"pgdata": restored})
        docker.import_volume(restored, "pgdata2", docker=self.cmd)
        self.assertEqual(
            (self.volumes / "pgdata2" / "base" / "1").read_bytes(),
            (self.volumes / "pgdata" / "base" / "1").read_bytes(),
        )

    def test_docker_stream_failure_cleans_up(self):
        os.environ["FAKE_EXIT"] = "3"
        dest = self.tmp / "export" / "pgdata"
        with self.assertRaises(DockerStreamError):
            docker.export_volume("pgdata", dest, docker=self.cmd)
        self.assertFalse(dest.exists())

    def test_docker_export_refuses_links(self):
        os.environ["FAKE_SYMLINK"] = "1"
        dest = self.tmp / "export" / "pgdata"
        with self.assertRaises(UnsupportedEntryError):
            docker.export_volume("pgdata", dest, docker=self.cmd)
        self.assertFalse(dest.exists())


# --------------------------------------------------------------------------
# CLI, end to end
# --------------------------------------------------------------------------

class CliTest(unittest.TestCase):
    def run_cli(self, *args, expect=0):
        proc = subprocess.run(
            [sys.executable, "-m", "warmslot", *map(str, args)],
            cwd=REPO_ROOT, capture_output=True, text=True, timeout=300,
        )
        self.assertEqual(proc.returncode, expect, proc.stdout + proc.stderr)
        return proc.stdout

    def test_cli_end_to_end(self):
        tmp = make_tmp(self)
        src = make_stacks(tmp / "src", files=6)
        archive = tmp / "snap.tar"
        out = json.loads(self.run_cli("capture", "-o", archive, f"pg={src['pg']}", f"cache={src['cache']}"))
        self.assertEqual(len(out["manifest_sha256"]), 64)
        self.run_cli("verify", archive)
        self.run_cli("verify", archive, "--expect", out["manifest_sha256"])
        self.run_cli("verify", archive, "--expect", "f" * 64, expect=3)
        self.run_cli("restore", archive, f"pg={tmp / 'out' / 'pg'}", f"cache={tmp / 'out' / 'cache'}")
        self.run_cli("verify", archive, f"pg={tmp / 'out' / 'pg'}", f"cache={tmp / 'out' / 'cache'}")
        (tmp / "out" / "pg" / "intruder").write_text("x")
        self.run_cli("verify", archive, f"pg={tmp / 'out' / 'pg'}", f"cache={tmp / 'out' / 'cache'}", expect=3)

        pool = tmp / "pool"
        script = "import os,sys; d=os.environ['WARMSLOT_DIR']; sys.exit(0 if os.path.isfile(os.path.join(d,'pg','PG_VERSION')) else 9)"
        self.run_cli("lease", "--root", pool, "--slots", "2", "--restore", archive, "--", sys.executable, "-c", script)
        self.run_cli("lease", "--root", pool, "--dirty-on-failure", "--", sys.executable, "-c", "raise SystemExit(5)", expect=5)
        report = json.loads(self.run_cli("doctor", "--root", pool, "--no-heal", expect=4))
        self.assertEqual(len(report["dirty"]), 1)
        report = json.loads(self.run_cli("doctor", "--root", pool, "--archive", archive))
        self.assertTrue(report["ok"])
        bench = json.loads(self.run_cli("bench", "--files", "40", "--size", "2048", "--cycles", "3"))
        self.assertTrue(bench["identical"])
        self.assertEqual(bench["cycles"], 3)


if __name__ == "__main__":
    unittest.main()
