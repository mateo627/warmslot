"""Deterministic snapshots of stack data directories.

Archive layout (a tar file, optionally gzip compressed):

    warmslot/MANIFEST.json     canonical JSON, every entry of every stack
    warmslot/MANIFEST.sha256   SHA-256 of MANIFEST.json, hex, newline
    data/<stack>/<path>        one member per directory and regular file

The manifest records, for every entry, its relative path, type, permission
bits and, for files, size, mtime (nanoseconds) and SHA-256. Capture also
writes ``<archive>.sha256``, a sha256sum style digest of the whole archive
file. Restore and verify check every member against the manifest, every
manifest entry against the archive, and the whole file against the sidecar
when it is present. Anything that does not match is refused before the
target is touched.
"""
from __future__ import annotations

import contextlib
import gzip
import hashlib
import io
import json
import os
import re
import stat
import tarfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping

from . import _util
from .errors import (
    ConcurrentModificationError,
    ConfigError,
    IntegrityError,
    SlotBusyError,
    SlotNotLeasedError,
    SlotRunningError,
    UnsupportedEntryError,
    VerificationError,
)

MANIFEST_FORMAT = "warmslot-manifest/1"
MANIFEST_MEMBER = "warmslot/MANIFEST.json"
MANIFEST_SHA_MEMBER = "warmslot/MANIFEST.sha256"
DATA_PREFIX = "data/"
SIDECAR_SUFFIX = ".sha256"

RUNNING_MARKER = ".warmslot-running"
SLOT_ID_FILE = ".warmslot-slot"
RESTORED_RECORD = ".warmslot-restored"
STAGING_TAG = ".warmslot-staging-"
OLD_TAG = ".warmslot-old-"

_CHUNK = 1 << 20
_MAX_MANIFEST = 512 << 20
_STACK_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_FILE_KEYS = frozenset({"stack", "path", "type", "size", "mode", "mtime_ns", "sha256"})
_DIR_KEYS = frozenset({"stack", "path", "type", "mode"})
_TAR_ERRORS = (tarfile.TarError, EOFError, zlib.error, gzip.BadGzipFile)
_REPARSE_LINK_TAGS = {0xA000000C, 0xA0000003}  # symlink, junction


# --------------------------------------------------------------------------
# manifest
# --------------------------------------------------------------------------

def _check_rel_path(path) -> str:
    if not isinstance(path, str) or not path:
        raise IntegrityError(f"empty or non-string path {path!r}")
    if any(c in "\\:" or ord(c) < 32 for c in path):
        raise IntegrityError(f"path {path!r} contains a backslash, colon or control character")
    parts = path.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise IntegrityError(f"path {path!r} is absolute, empty or escapes its stack")
    return path


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _check_entry(entry, stacks) -> None:
    if not isinstance(entry, dict):
        raise IntegrityError("manifest entry is not an object")
    kind = entry.get("type")
    keys = _FILE_KEYS if kind == "file" else _DIR_KEYS if kind == "dir" else None
    if keys is None or set(entry) != keys:
        raise IntegrityError(f"manifest entry has unexpected shape: {sorted(entry)}")
    if entry["stack"] not in stacks:
        raise IntegrityError(f"manifest entry names unknown stack {entry['stack']!r}")
    _check_rel_path(entry["path"])
    if not _is_int(entry["mode"]) or not 0 <= entry["mode"] <= 0o7777:
        raise IntegrityError(f"bad mode for {entry['path']!r}")
    if kind == "file":
        if not _is_int(entry["size"]) or entry["size"] < 0:
            raise IntegrityError(f"bad size for {entry['path']!r}")
        if not _is_int(entry["mtime_ns"]):
            raise IntegrityError(f"bad mtime for {entry['path']!r}")
        if not isinstance(entry["sha256"], str) or not _HEX64.fullmatch(entry["sha256"]):
            raise IntegrityError(f"bad sha256 for {entry['path']!r}")


@dataclass(frozen=True)
class Manifest:
    stacks: tuple
    entries: tuple
    raw: bytes = field(repr=False)
    sha256: str

    @classmethod
    def build(cls, stacks, entries) -> "Manifest":
        doc = {"format": MANIFEST_FORMAT, "stacks": list(stacks), "entries": list(entries)}
        raw = _util.canonical_json(doc)
        return cls(tuple(stacks), tuple(entries), raw, hashlib.sha256(raw).hexdigest())

    @classmethod
    def from_bytes(cls, raw: bytes) -> "Manifest":
        try:
            doc = json.loads(raw.decode("ascii"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise IntegrityError(f"manifest is not valid JSON: {exc}") from None
        if not isinstance(doc, dict) or set(doc) != {"format", "stacks", "entries"}:
            raise IntegrityError("manifest has unexpected top-level shape")
        if _util.canonical_json(doc) != raw:
            raise IntegrityError("manifest is not canonical JSON")
        if doc["format"] != MANIFEST_FORMAT:
            raise IntegrityError(f"unsupported manifest format {doc['format']!r}")
        stacks = doc["stacks"]
        if (not isinstance(stacks, list) or not stacks
                or not all(isinstance(s, str) and _STACK_RE.fullmatch(s) for s in stacks)
                or stacks != sorted(set(stacks))):
            raise IntegrityError("manifest stack list is empty, unsorted, duplicated or invalid")
        entries = doc["entries"]
        if not isinstance(entries, list):
            raise IntegrityError("manifest entries is not a list")
        stack_set = set(stacks)
        previous = None
        dirs = set()
        for entry in entries:
            _check_entry(entry, stack_set)
            key = (entry["stack"], entry["path"])
            if previous is not None and key <= previous:
                raise IntegrityError("manifest entries are unsorted or duplicated")
            previous = key
            parent = entry["path"].rpartition("/")[0]
            if parent and (entry["stack"], parent) not in dirs:
                raise IntegrityError(f"manifest entry {entry['path']!r} has no parent directory entry")
            if entry["type"] == "dir":
                dirs.add(key)
        return cls(tuple(stacks), tuple(entries), bytes(raw), hashlib.sha256(raw).hexdigest())

    def entry_map(self) -> dict:
        return {(e["stack"], e["path"]): e for e in self.entries}

    @property
    def files(self) -> int:
        return sum(1 for e in self.entries if e["type"] == "file")

    @property
    def total_bytes(self) -> int:
        return sum(e["size"] for e in self.entries if e["type"] == "file")


# --------------------------------------------------------------------------
# capture
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class CaptureResult:
    archive: str
    manifest_sha256: str
    archive_sha256: str
    files: int
    dirs: int
    bytes: int

    def to_dict(self) -> dict:
        return dict(self.__dict__)


def _open_source(path):
    """Open a stack file for archiving. Separate so tests can inject races."""
    return open(path, "rb")


def _normalize_stacks(stack_dirs) -> dict:
    if isinstance(stack_dirs, Mapping):
        items = [(str(k), Path(v)) for k, v in stack_dirs.items()]
    elif isinstance(stack_dirs, (str, os.PathLike)):
        items = [(Path(stack_dirs).absolute().name, Path(stack_dirs))]
    else:
        items = [(Path(p).absolute().name, Path(p)) for p in stack_dirs]
    if not items:
        raise ValueError("no stack directories given")
    names = [n for n, _ in items]
    if len(set(names)) != len(names):
        raise ValueError(f"duplicate stack names {names}; pass a {{name: dir}} mapping")
    for name in names:
        if not _STACK_RE.fullmatch(name):
            raise ValueError(f"invalid stack name {name!r} (letters, digits, '.', '_', '-')")
    return {n: p.absolute() for n, p in items}


def _is_link(st) -> bool:
    return stat.S_ISLNK(st.st_mode) or getattr(st, "st_reparse_tag", 0) in _REPARSE_LINK_TAGS


def _portable(stack: str, rel: str) -> str:
    try:
        rel.encode("utf-8")
        return _check_rel_path(rel)
    except (IntegrityError, UnicodeEncodeError) as exc:
        raise UnsupportedEntryError(f"{stack}/{rel!r}: name is not portable ({exc})") from None


def _check_running_marker(path: Path) -> None:
    record = _util.read_json(path) or {}
    if _util.pid_alive(record.get("pid")):
        raise SlotRunningError(f"{path.parent} has running stack processes (pid {record.get('pid')})")


def _hash_file(path: Path, before) -> str:
    h = hashlib.sha256()
    count = 0
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(_CHUNK)
            if not chunk:
                break
            h.update(chunk)
            count += len(chunk)
        after = os.fstat(fh.fileno())
    if count != before.st_size or after.st_size != before.st_size or after.st_mtime_ns != before.st_mtime_ns:
        raise ConcurrentModificationError(f"{path} changed while it was being hashed; stop the stack first")
    return h.hexdigest()


def _scan_stack(name: str, root: Path) -> list:
    st = os.lstat(root)
    if _is_link(st):
        raise UnsupportedEntryError(f"stack {name}: {root} is a link")
    if not stat.S_ISDIR(st.st_mode):
        raise NotADirectoryError(f"stack {name}: {root} is not a directory")

    def onerror(exc):
        raise exc

    entries = []
    for dirpath, dirnames, filenames in os.walk(root, onerror=onerror):
        dirnames.sort()
        filenames.sort()
        base = Path(dirpath)
        rel_base = base.relative_to(root).as_posix()
        prefix = "" if rel_base == "." else rel_base + "/"
        for d in dirnames:
            dst = os.lstat(base / d)
            if _is_link(dst) or not stat.S_ISDIR(dst.st_mode):
                raise UnsupportedEntryError(f"{name}/{prefix}{d}: symlinks and junctions are not supported")
            rel = _portable(name, prefix + d)
            entries.append({"stack": name, "path": rel, "type": "dir", "mode": stat.S_IMODE(dst.st_mode)})
        for f in filenames:
            p = base / f
            fst = os.lstat(p)
            if not prefix and f == RUNNING_MARKER:
                _check_running_marker(p)
                continue
            if _is_link(fst):
                raise UnsupportedEntryError(f"{name}/{prefix}{f}: symlinks are not supported")
            if not stat.S_ISREG(fst.st_mode):
                raise UnsupportedEntryError(f"{name}/{prefix}{f}: sockets, FIFOs and devices are not supported")
            rel = _portable(name, prefix + f)
            entries.append({
                "stack": name, "path": rel, "type": "file", "size": fst.st_size,
                "mode": stat.S_IMODE(fst.st_mode), "mtime_ns": fst.st_mtime_ns,
                "sha256": _hash_file(p, fst),
            })
    entries.sort(key=lambda e: e["path"])
    return entries


class _HashingWriter:
    def __init__(self, raw):
        self.raw = raw
        self.h = hashlib.sha256()
        self.pos = 0

    def write(self, data) -> int:
        self.raw.write(data)
        self.h.update(data)
        self.pos += len(data)
        return len(data)

    def tell(self) -> int:
        return self.pos

    def flush(self) -> None:
        self.raw.flush()


class _HashingReader:
    def __init__(self, raw):
        self.raw = raw
        self.h = hashlib.sha256()
        self.count = 0
        self._pushback = b""

    def _fresh(self, n) -> bytes:
        data = self.raw.read(n)
        self.h.update(data)
        self.count += len(data)
        return data

    def read(self, n=-1) -> bytes:
        if not self._pushback:
            return self._fresh(n)
        # pushback bytes were hashed when peek() first read them
        if n is None or n < 0:
            data, self._pushback = self._pushback, b""
            return data + self._fresh(-1)
        data, self._pushback = self._pushback[:n], self._pushback[n:]
        return data

    def peek(self, n: int) -> bytes:
        self._pushback = self._fresh(n)
        return self._pushback

    def drain(self) -> None:
        self._pushback = b""
        while self._fresh(_CHUNK):
            pass

    def hexdigest(self) -> str:
        return self.h.hexdigest()


def _tarinfo(name: str, mode: int) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    info.mode = mode
    info.mtime = 0
    return info


def _add_bytes(tf, name: str, data: bytes) -> None:
    info = _tarinfo(name, 0o644)
    info.size = len(data)
    tf.addfile(info, io.BytesIO(data))


def _add_entry(tf, root: Path, entry: dict) -> None:
    info = _tarinfo(f"{DATA_PREFIX}{entry['stack']}/{entry['path']}", entry["mode"])
    if entry["type"] == "dir":
        info.type = tarfile.DIRTYPE
        tf.addfile(info)
        return
    info.size = entry["size"]
    info.mtime = entry["mtime_ns"] // 1_000_000_000
    path = root.joinpath(*entry["path"].split("/"))
    changed = ConcurrentModificationError(f"{path} changed between hashing and archiving; stop the stack first")
    with _open_source(path) as fh:
        before = os.fstat(fh.fileno())
        if before.st_size != entry["size"] or before.st_mtime_ns != entry["mtime_ns"]:
            raise changed
        reader = _HashingReader(fh)
        try:
            tf.addfile(info, reader)
        except OSError:
            if reader.count < entry["size"]:
                raise changed from None
            raise
        after = os.fstat(fh.fileno())
    if (reader.count != entry["size"] or reader.hexdigest() != entry["sha256"]
            or after.st_size != entry["size"] or after.st_mtime_ns != entry["mtime_ns"]):
        raise changed


def sidecar_path(archive) -> Path:
    archive = Path(archive)
    return archive.with_name(archive.name + SIDECAR_SUFFIX)


def capture(stack_dirs, out_archive) -> CaptureResult:
    """Snapshot one or more stack directories into a deterministic archive.

    ``stack_dirs`` is a ``{name: dir}`` mapping or a list of directories
    (named by basename). An output name ending in ``.gz`` or ``.tgz`` is
    gzip compressed with a fixed header timestamp.
    """
    stacks = _normalize_stacks(stack_dirs)
    entries = []
    for name in sorted(stacks):
        entries.extend(_scan_stack(name, stacks[name]))
    manifest = Manifest.build(sorted(stacks), entries)

    out = Path(out_archive).absolute()
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(f".{out.name}.partial-{_util.new_token()}")
    try:
        with open(tmp, "wb") as raw:
            writer = _HashingWriter(raw)
            with contextlib.ExitStack() as stack:
                sink = writer
                if out.name.endswith((".gz", ".tgz")):
                    sink = stack.enter_context(
                        gzip.GzipFile(filename="", mode="wb", fileobj=writer, mtime=0, compresslevel=6))
                tf = stack.enter_context(tarfile.open(fileobj=sink, mode="w", format=tarfile.PAX_FORMAT))
                _add_bytes(tf, MANIFEST_MEMBER, manifest.raw)
                _add_bytes(tf, MANIFEST_SHA_MEMBER, (manifest.sha256 + "\n").encode("ascii"))
                for entry in entries:
                    _add_entry(tf, stacks[entry["stack"]], entry)
            raw.flush()
            os.fsync(raw.fileno())
        digest = writer.h.hexdigest()
        side = sidecar_path(out)
        if side.exists():
            side.unlink()
        os.replace(tmp, out)
        _util.atomic_write_bytes(side, f"{digest}  {out.name}\n".encode("utf-8"))
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    dirs = sum(1 for e in entries if e["type"] == "dir")
    return CaptureResult(str(out), manifest.sha256, digest, len(entries) - dirs, dirs, manifest.total_bytes)


# --------------------------------------------------------------------------
# reading archives
# --------------------------------------------------------------------------

def _read_sidecar(archive: Path):
    side = sidecar_path(archive)
    try:
        text = side.read_text("utf-8")
    except FileNotFoundError:
        return None
    token = text.split()[0] if text.split() else ""
    if not _HEX64.fullmatch(token):
        raise IntegrityError(f"{side} is not a sha256 digest file")
    return token


class _ArchiveReader:
    """Sequential, single pass reader that hashes every byte of the file."""

    def __init__(self, archive, expected_archive_sha256=None):
        self._own = None
        self.expected = []
        if expected_archive_sha256 is not None:
            pinned = str(expected_archive_sha256).strip().lower()
            if not _HEX64.fullmatch(pinned):
                raise ConfigError("expected archive sha256 must be 64 hex characters")
            self.expected.append(("pinned value", pinned))
        if hasattr(archive, "read"):
            raw = archive
        else:
            path = Path(archive)
            side = _read_sidecar(path)
            if side is not None:
                self.expected.append((".sha256 sidecar", side))
            raw = self._own = open(path, "rb")
        self.hasher = _HashingReader(raw)
        try:
            magic = self.hasher.peek(2)
            stream = gzip.GzipFile(fileobj=self.hasher, mode="rb") if magic == b"\x1f\x8b" else self.hasher
            self.tar = tarfile.open(fileobj=stream, mode="r|")
        except _TAR_ERRORS as exc:
            self.close()
            raise IntegrityError(f"archive is unreadable: {exc}") from None
        except BaseException:
            self.close()
            raise

    def next(self):
        try:
            return self.tar.next()
        except _TAR_ERRORS as exc:
            raise IntegrityError(f"archive is corrupt: {exc}") from None

    def extract(self, member):
        try:
            return self.tar.extractfile(member)
        except _TAR_ERRORS as exc:
            raise IntegrityError(f"archive is corrupt: {exc}") from None

    def finish(self) -> None:
        try:
            self.hasher.drain()
        except _TAR_ERRORS as exc:
            raise IntegrityError(f"archive is corrupt: {exc}") from None
        actual = self.hasher.hexdigest()
        for source, digest in self.expected:
            if actual != digest:
                raise IntegrityError(f"archive sha256 {actual} does not match its {source}")

    def close(self) -> None:
        if self._own is not None:
            self._own.close()
            self._own = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class _MemberReader:
    def __init__(self, fobj, size: int, name: str):
        self.fobj, self.remaining, self.name = fobj, size, name
        self.h = hashlib.sha256()

    def read(self, n: int = _CHUNK) -> bytes:
        if self.remaining <= 0:
            return b""
        try:
            chunk = self.fobj.read(min(n if n and n > 0 else _CHUNK, self.remaining))
        except _TAR_ERRORS as exc:
            raise IntegrityError(f"archive member {self.name!r} is corrupt: {exc}") from None
        if not chunk:
            raise IntegrityError(f"archive member {self.name!r} is truncated")
        self.remaining -= len(chunk)
        self.h.update(chunk)
        return chunk

    def drain(self) -> None:
        while self.read():
            pass


def _read_small(reader: _ArchiveReader, name: str, limit: int) -> bytes:
    member = reader.next()
    if member is None or member.name != name or not member.isreg() or member.size > limit:
        raise IntegrityError(f"archive does not start with {name}")
    data = _MemberReader(reader.extract(member), member.size, name)
    chunks = []
    while True:
        chunk = data.read()
        if not chunk:
            return b"".join(chunks)
        chunks.append(chunk)


def _read_header(reader: _ArchiveReader, expected_sha256) -> Manifest:
    raw = _read_small(reader, MANIFEST_MEMBER, _MAX_MANIFEST)
    line = _read_small(reader, MANIFEST_SHA_MEMBER, 200)
    try:
        recorded = line.decode("ascii").strip()
    except UnicodeDecodeError:
        raise IntegrityError("manifest checksum member is not ASCII") from None
    actual = hashlib.sha256(raw).hexdigest()
    if recorded != actual:
        raise IntegrityError("manifest sha256 does not match MANIFEST.sha256")
    if expected_sha256 is not None and expected_sha256.strip().lower() != actual:
        raise IntegrityError(f"manifest sha256 {actual} does not match the pinned {expected_sha256}")
    return Manifest.from_bytes(raw)


def _parse_member(member) -> tuple:
    name = member.name
    if not (member.isreg() or member.isdir()):
        raise IntegrityError(f"archive member {name!r} is a link or special file")
    if not name.startswith(DATA_PREFIX):
        raise IntegrityError(f"unexpected archive member {name!r}")
    stack, sep, rel = name[len(DATA_PREFIX):].partition("/")
    if not sep or not _STACK_RE.fullmatch(stack):
        raise IntegrityError(f"archive member {name!r} has no valid stack prefix")
    _check_rel_path(rel)
    return stack, rel


def _check_member(member, entry) -> None:
    name = member.name
    if entry["type"] == "dir":
        if not member.isdir():
            raise IntegrityError(f"archive member {name!r} should be a directory")
    else:
        if not member.isreg():
            raise IntegrityError(f"archive member {name!r} should be a regular file")
        if member.size != entry["size"]:
            raise IntegrityError(f"size of {name!r} in archive header differs from manifest")
        if int(member.mtime) != entry["mtime_ns"] // 1_000_000_000:
            raise IntegrityError(f"mtime of {name!r} in archive header differs from manifest")
    if member.mode & 0o7777 != entry["mode"]:
        raise IntegrityError(f"mode of {name!r} in archive header differs from manifest")


def _walk_archive(archive, expected_sha256, sink, expect_raw=None, expected_archive_sha256=None) -> Manifest:
    with _ArchiveReader(archive, expected_archive_sha256) as reader:
        manifest = _read_header(reader, expected_sha256)
        if expect_raw is not None and manifest.raw != expect_raw:
            raise IntegrityError("archive changed while it was being read")
        expected = manifest.entry_map()
        seen = set()
        while True:
            member = reader.next()
            if member is None:
                break
            key = _parse_member(member)
            if key in seen:
                raise IntegrityError(f"duplicate archive member {member.name!r}")
            entry = expected.get(key)
            if entry is None:
                raise IntegrityError(f"archive member {member.name!r} has no manifest entry")
            seen.add(key)
            _check_member(member, entry)
            if entry["type"] == "file":
                data = _MemberReader(reader.extract(member), entry["size"], member.name)
                sink(entry, data)
                data.drain()
                if data.h.hexdigest() != entry["sha256"]:
                    raise IntegrityError(f"content sha256 mismatch for {member.name!r}")
            else:
                sink(entry, None)
        missing = [k for k in expected if k not in seen]
        if missing:
            raise IntegrityError(
                f"{len(missing)} manifest entries missing from archive, first {missing[0][0]}/{missing[0][1]}")
        reader.finish()
    return manifest


def read_manifest(archive, expected_manifest_sha256=None) -> Manifest:
    """Read and check only the manifest (cheap). Use verify_archive for a full check."""
    with _ArchiveReader(archive) as reader:
        return _read_header(reader, expected_manifest_sha256)


def verify_archive(archive, expected_manifest_sha256=None, *, expected_archive_sha256=None) -> Manifest:
    """Fully verify an archive. Accepts a path or a binary file object.

    ``expected_archive_sha256`` pins the digest of the whole file, in
    addition to the ``.sha256`` sidecar when one sits next to a path.
    """
    return _walk_archive(archive, expected_manifest_sha256, lambda entry, data: None,
                         expected_archive_sha256=expected_archive_sha256)


# --------------------------------------------------------------------------
# verifying trees
# --------------------------------------------------------------------------

def _mode_matches(recorded: int, st_mode: int) -> bool:
    if _util.IS_WINDOWS:  # only the read-only attribute exists there
        return bool(recorded & stat.S_IWRITE) == bool(st_mode & stat.S_IWRITE)
    return recorded == stat.S_IMODE(st_mode)


def _sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(_CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def _resolve_targets(manifest: Manifest, target_dirs) -> dict:
    if isinstance(target_dirs, Mapping):
        mapping = {str(k): Path(v) for k, v in target_dirs.items()}
    else:
        if isinstance(target_dirs, (str, os.PathLike)):
            target_dirs = [target_dirs]
        dirs = [Path(d) for d in target_dirs]
        if len(dirs) == 1 and len(manifest.stacks) == 1:
            mapping = {manifest.stacks[0]: dirs[0]}
        else:
            mapping = {d.absolute().name: d for d in dirs}
            if len(mapping) != len(dirs):
                raise ConfigError("target directories share a basename; pass NAME=DIR")
    if set(mapping) != set(manifest.stacks):
        raise ConfigError(f"targets {sorted(mapping)} do not match snapshot stacks {list(manifest.stacks)}")
    resolved = {k: v.absolute() for k, v in mapping.items()}
    paths = sorted(resolved.values(), key=lambda p: len(p.parts))
    for i, outer in enumerate(paths):
        for inner in paths[i + 1:]:
            if inner == outer or outer in inner.parents:
                raise ConfigError(f"target {inner} is inside target {outer}")
    return resolved


def verify_tree(manifest: Manifest, roots) -> list:
    """Compare live directories with a manifest. Returns a list of problems."""
    roots = _resolve_targets(manifest, roots)
    problems = []
    expected = manifest.entry_map()
    seen = set()
    for stack in manifest.stacks:
        root = roots[stack]
        if not root.is_dir():
            problems.append(f"{stack}: missing stack directory {root}")
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames.sort()
            base = Path(dirpath)
            rel_base = base.relative_to(root).as_posix()
            prefix = "" if rel_base == "." else rel_base + "/"
            for name in list(dirnames) + sorted(filenames):
                if not prefix and name == RUNNING_MARKER:
                    continue
                rel = prefix + name
                p = base / name
                st = os.lstat(p)
                entry = expected.get((stack, rel))
                where = f"{stack}/{rel}"
                if entry is None:
                    problems.append(f"{where}: unexpected entry not in manifest")
                    if name in dirnames:
                        dirnames.remove(name)
                    continue
                seen.add((stack, rel))
                if _is_link(st):
                    problems.append(f"{where}: is a link")
                    continue
                if entry["type"] == "dir":
                    if not stat.S_ISDIR(st.st_mode):
                        problems.append(f"{where}: expected a directory")
                    elif not _mode_matches(entry["mode"], st.st_mode):
                        problems.append(f"{where}: mode {oct(stat.S_IMODE(st.st_mode))} != {oct(entry['mode'])}")
                    continue
                if not stat.S_ISREG(st.st_mode):
                    problems.append(f"{where}: expected a regular file")
                    continue
                if not _mode_matches(entry["mode"], st.st_mode):
                    problems.append(f"{where}: mode {oct(stat.S_IMODE(st.st_mode))} != {oct(entry['mode'])}")
                if st.st_mtime_ns != entry["mtime_ns"]:
                    problems.append(f"{where}: mtime {st.st_mtime_ns} != {entry['mtime_ns']}")
                if st.st_size != entry["size"]:
                    problems.append(f"{where}: size {st.st_size} != {entry['size']}")
                elif _sha256_of(p) != entry["sha256"]:
                    problems.append(f"{where}: sha256 differs from manifest")
    for key, entry in expected.items():
        if key not in seen and roots[key[0]].is_dir():
            problems.append(f"{key[0]}/{key[1]}: missing {entry['type']}")
    return problems


def verify(archive, targets=None, *, expected_manifest_sha256=None, expected_archive_sha256=None) -> Manifest:
    """Verify the archive fully and, when targets are given, the live trees."""
    manifest = verify_archive(archive, expected_manifest_sha256, expected_archive_sha256=expected_archive_sha256)
    if targets is not None:
        problems = verify_tree(manifest, targets)
        if problems:
            raise VerificationError(problems)
    return manifest


# --------------------------------------------------------------------------
# restore
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class RestoreResult:
    manifest_sha256: str
    files: int
    bytes: int
    targets: dict

    def to_dict(self) -> dict:
        return {"manifest_sha256": self.manifest_sha256, "files": self.files, "bytes": self.bytes,
                "targets": {k: str(v) for k, v in self.targets.items()}}


def find_slot_dir(target: Path):
    target = Path(target).absolute()
    for candidate in (target, *target.parents):
        if (candidate / SLOT_ID_FILE).is_file():
            return candidate
    return None


def _lease_covers(lease, slot_dir: Path) -> bool:
    if lease is None or not getattr(lease, "held", False):
        return False
    return Path(lease.slot_dir).absolute() == slot_dir.absolute()


def _guard_targets(targets: dict, lease) -> None:
    for target in targets.values():
        slot_dir = find_slot_dir(target)
        if slot_dir is not None:
            if not _lease_covers(lease, slot_dir):
                ident = _util.read_json(slot_dir / SLOT_ID_FILE) or {}
                slot = ident.get("slot")
                locks = slot_dir.parent.parent / "locks"
                if _util.OsLock(locks / f"slot-{slot}.lock").probe_locked():
                    holder = _util.read_json(locks / f"slot-{slot}.holder") or {}
                    raise SlotBusyError(
                        f"slot {slot} is leased by pid {holder.get('pid')}; restoring into it needs that lease")
                raise SlotNotLeasedError(f"slot {slot} is not leased; acquire its lease before restoring into it")
            marker = slot_dir / RUNNING_MARKER
        else:
            marker = target / RUNNING_MARKER
        record = _util.read_json(marker)
        if record is not None and _util.pid_alive(record.get("pid")):
            raise SlotRunningError(
                f"stack processes are still running in {marker.parent} (pid {record.get('pid')}); stop them first")


def _apply_metadata(manifest: Manifest, staging: dict) -> None:
    dirs = []
    for entry in manifest.entries:
        path = staging[entry["stack"]].joinpath(*entry["path"].split("/"))
        if entry["type"] == "dir":
            dirs.append((path, entry["mode"]))
        else:
            os.utime(path, ns=(entry["mtime_ns"], entry["mtime_ns"]))
            os.chmod(path, entry["mode"])
    for path, mode in reversed(dirs):
        os.chmod(path, mode)


def _swap(staging: dict, targets: dict, token: str) -> None:
    moved = {}
    installed = []
    try:
        for name, target in targets.items():
            if os.path.lexists(target):
                st = os.lstat(target)
                if _is_link(st) or not stat.S_ISDIR(st.st_mode):
                    raise ConfigError(f"restore target {target} exists and is not a directory")
                old = target.parent / f".{target.name}{OLD_TAG}{token}"
                os.replace(target, old)
                moved[name] = old
        for name, target in targets.items():
            os.replace(staging[name], target)
            installed.append(name)
    except BaseException:
        for name in installed:
            with contextlib.suppress(OSError):
                os.replace(targets[name], staging[name])
        for name, old in moved.items():
            with contextlib.suppress(OSError):
                os.replace(old, targets[name])
        raise
    for old in moved.values():
        _util.rmtree_force(old)


def restore(archive, target_dirs, *, lease=None, expected_manifest_sha256=None,
            expected_archive_sha256=None) -> RestoreResult:
    """Restore a snapshot into target directories, all or nothing.

    Every byte is verified while it is staged next to the target; the target
    is replaced only after the whole archive checked out. Targets inside a
    warmslot slot require that slot's ``lease``.
    """
    manifest = read_manifest(archive, expected_manifest_sha256)
    targets = _resolve_targets(manifest, target_dirs)
    _guard_targets(targets, lease)

    token = _util.new_token()
    staging = {n: t.parent / f".{t.name}{STAGING_TAG}{token}" for n, t in targets.items()}
    try:
        for path in staging.values():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.mkdir()

        def sink(entry, data):
            dest = staging[entry["stack"]].joinpath(*entry["path"].split("/"))
            if data is None:
                dest.mkdir(parents=True, exist_ok=True)
                return
            dest.parent.mkdir(parents=True, exist_ok=True)
            with open(dest, "xb") as fh:
                for chunk in iter(data.read, b""):
                    fh.write(chunk)

        _walk_archive(archive, expected_manifest_sha256, sink, expect_raw=manifest.raw,
                      expected_archive_sha256=expected_archive_sha256)
        _apply_metadata(manifest, staging)
        problems = verify_tree(manifest, staging)
        if problems:
            raise VerificationError(problems)
        _guard_targets(targets, lease)  # nothing started a stack meanwhile
        _swap(staging, targets, token)
    except BaseException:
        for path in staging.values():
            _util.rmtree_force(path)
        raise

    slot_dirs = {find_slot_dir(t) for t in targets.values()}
    for slot_dir in slot_dirs - {None}:
        names = sorted(n for n, t in targets.items() if t.parent == slot_dir.absolute())
        if names == sorted(targets):
            record = {"manifest_sha256": manifest.sha256, "stacks": names}
            _util.atomic_write_bytes(slot_dir / RESTORED_RECORD, _util.canonical_json(record))
    return RestoreResult(manifest.sha256, manifest.files, manifest.total_bytes, targets)
