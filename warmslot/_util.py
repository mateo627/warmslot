"""Internal helpers: canonical JSON, atomic writes, OS locks, PID liveness."""
from __future__ import annotations

import json
import os
import shutil
import stat
import sys
import uuid
from pathlib import Path

IS_WINDOWS = os.name == "nt"

if IS_WINDOWS:  # pragma: no cover - exercised on Windows CI
    import ctypes
    import msvcrt
    from ctypes import wintypes

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel32.OpenProcess.restype = wintypes.HANDLE
    _kernel32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    _kernel32.GetExitCodeProcess.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
    _kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
else:
    import fcntl

# Windows byte-range locks are mandatory, so the lock lives far past the
# record's bytes and other processes can still read the record.
LOCK_OFFSET = 1 << 30


def canonical_json(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def new_token() -> str:
    return uuid.uuid4().hex


def atomic_write_bytes(path, data: bytes) -> None:
    """Write data so readers see either the old file or the whole new one."""
    path = Path(path)
    tmp = path.with_name(f".{path.name}.tmp-{new_token()}")
    try:
        with open(tmp, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def read_json(path):
    """Return the parsed record, None when missing, or {"_corrupt": text}."""
    try:
        raw = Path(path).read_bytes()
    except FileNotFoundError:
        return None
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return {"_corrupt": raw[:200].decode("utf-8", "replace")}
    return value if isinstance(value, dict) else {"_corrupt": repr(value)[:200]}


def pid_alive(pid) -> bool:
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return False
    if pid <= 0:
        return False
    if IS_WINDOWS:
        handle = _kernel32.OpenProcess(0x1000, False, pid)  # QUERY_LIMITED_INFORMATION
        if not handle:
            return ctypes.get_last_error() == 5  # access denied: it exists
        try:
            code = wintypes.DWORD()
            if not _kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return True
            return code.value == 259  # STILL_ACTIVE
        finally:
            _kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


class OsLock:
    """Non-blocking exclusive lock on a file that is never deleted.

    POSIX uses flock (per open file description, so threads that open the
    file separately conflict correctly). Windows uses msvcrt.locking on a
    byte far past the end of the file. The OS drops either lock when the
    holding process dies, which is what makes crash detection reliable.
    """

    def __init__(self, path):
        self.path = Path(path)
        self.fd = None

    @property
    def held(self) -> bool:
        return self.fd is not None

    def try_acquire(self) -> bool:
        if self.fd is not None:
            raise RuntimeError("lock already held by this object")
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o644)
        try:
            if IS_WINDOWS:
                os.lseek(fd, LOCK_OFFSET, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(fd)
            return False
        self.fd = fd
        return True

    def release(self) -> None:
        fd, self.fd = self.fd, None
        if fd is None:
            return
        try:
            if IS_WINDOWS:
                os.lseek(fd, LOCK_OFFSET, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass  # closing the descriptor drops the lock anyway
        finally:
            os.close(fd)

    def probe_locked(self) -> bool:
        """True when some other handle holds the lock right now."""
        probe = OsLock(self.path)
        if probe.try_acquire():
            probe.release()
            return False
        return True


def _make_tree_writable(root: Path) -> None:
    try:
        st = os.lstat(root)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        return
    if stat.S_ISDIR(st.st_mode):
        os.chmod(root, stat.S_IMODE(st.st_mode) | stat.S_IRWXU)
        for dirpath, dirnames, filenames in os.walk(root):
            for name in dirnames:
                p = os.path.join(dirpath, name)
                s = os.lstat(p)
                if not stat.S_ISLNK(s.st_mode):
                    os.chmod(p, stat.S_IMODE(s.st_mode) | stat.S_IRWXU)
            if IS_WINDOWS:
                for name in filenames:
                    p = os.path.join(dirpath, name)
                    s = os.lstat(p)
                    if not s.st_mode & stat.S_IWRITE:
                        os.chmod(p, stat.S_IREAD | stat.S_IWRITE)
    elif IS_WINDOWS and not st.st_mode & stat.S_IWRITE:
        os.chmod(root, stat.S_IREAD | stat.S_IWRITE)


def rmtree_force(path) -> None:
    """Delete a tree even when it contains read-only files or directories."""
    path = Path(path)
    if not os.path.lexists(path):
        return
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode):
        _make_tree_writable(path)
        os.unlink(path)
        return
    _make_tree_writable(path)
    shutil.rmtree(path)


def clear_dir(path, keep=()) -> list:
    """Remove every child of path except the names in keep. Returns removed names."""
    path = Path(path)
    removed = []
    if not path.is_dir():
        return removed
    for child in sorted(os.listdir(path)):
        if child in keep:
            continue
        rmtree_force(path / child)
        removed.append(child)
    return removed


def eprint(*args) -> None:
    print(*args, file=sys.stderr)
