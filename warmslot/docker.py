"""Stream Docker named volumes to and from local directories.

A throwaway helper container mounts the volume and speaks plain tar over
stdin/stdout, so no files ever land inside the container image and nothing
is written to the volume except by ``import_volume``. The tar stream from a
volume goes through the same refusal rules as snapshot archives: regular
files and directories only, no traversal.
"""
from __future__ import annotations

import os
import re
import stat
import subprocess
import tarfile
import threading
from pathlib import Path

from . import _util, snapshot
from .errors import ConfigError, DockerStreamError, IntegrityError, UnsupportedEntryError

DEFAULT_IMAGE = "alpine:3.20"
_OWNER_RE = re.compile(r"\d+(:\d+)?")
_VOLUME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")


class _Stderr(threading.Thread):
    def __init__(self, stream):
        super().__init__(daemon=True)
        self.stream, self.chunks = stream, []
        self.start()

    def run(self):
        for chunk in iter(lambda: self.stream.read(4096), b""):
            self.chunks.append(chunk)

    def text(self) -> str:
        self.join(timeout=5)
        self.stream.close()
        return b"".join(self.chunks).decode("utf-8", "replace").strip()[-2000:]


def _check_volume(volume: str) -> None:
    if not _VOLUME_RE.fullmatch(volume):
        raise ConfigError(f"invalid docker volume name {volume!r}")


def _extract_stream(fileobj, root: Path) -> None:
    files, dirs = [], []
    with tarfile.open(fileobj=fileobj, mode="r|") as tf:
        for member in tf:
            name = member.name
            while name.startswith("./"):
                name = name[2:]
            name = name.rstrip("/")
            if name in ("", "."):
                continue
            if not (member.isreg() or member.isdir()):
                raise UnsupportedEntryError(f"volume entry {member.name!r} is a link or special file")
            snapshot._check_rel_path(name)
            dest = root.joinpath(*name.split("/"))
            if member.isdir():
                dest.mkdir(parents=True, exist_ok=True)
                dirs.append((dest, member.mode & 0o7777))
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            src = tf.extractfile(member)
            with open(dest, "xb") as fh:
                for chunk in iter(lambda: src.read(1 << 20), b""):
                    fh.write(chunk)
            files.append((dest, member.mode & 0o7777, member.mtime))
    for dest, mode, mtime in files:
        os.utime(dest, (mtime, mtime))
        os.chmod(dest, mode)
    for dest, mode in reversed(dirs):
        os.chmod(dest, mode | stat.S_IRWXU)


def export_volume(volume: str, dest_dir, *, image: str = DEFAULT_IMAGE, docker=("docker",)) -> Path:
    """Copy a named volume into dest_dir (which must be absent or empty)."""
    _check_volume(volume)
    dest = Path(dest_dir).absolute()
    if os.path.lexists(dest) and (not dest.is_dir() or any(dest.iterdir())):
        raise ConfigError(f"export destination {dest} must be absent or empty")
    staging = dest.parent / f".{dest.name}{snapshot.STAGING_TAG}{_util.new_token()}"
    staging.mkdir(parents=True)
    cmd = [*docker, "run", "--rm", "-v", f"{volume}:/v:ro", image, "tar", "-C", "/v", "-cf", "-", "."]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    errors = _Stderr(proc.stderr)
    try:
        parse_error = None
        try:
            _extract_stream(proc.stdout, staging)
        except (UnsupportedEntryError, IntegrityError):
            raise
        except (tarfile.TarError, EOFError) as exc:
            parse_error = exc
        for _ in iter(lambda: proc.stdout.read(1 << 16), b""):
            pass
        code = proc.wait()
        if code != 0:
            raise DockerStreamError(f"helper container exited with {code}: {errors.text()}")
        if parse_error is not None:
            raise IntegrityError(f"volume tar stream is corrupt: {parse_error}")
        errors.text()
        if dest.exists():
            dest.rmdir()
        os.replace(staging, dest)
    except BaseException:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        errors.text()
        _util.rmtree_force(staging)
        raise
    finally:
        proc.stdout.close()
    return dest


def _stream_dir(tf, root: Path) -> None:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        base = Path(dirpath)
        rel_base = base.relative_to(root).as_posix()
        prefix = "" if rel_base == "." else rel_base + "/"
        for name in dirnames + sorted(filenames):
            p = base / name
            st = os.lstat(p)
            if snapshot._is_link(st) or not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)):
                raise UnsupportedEntryError(f"{p}: links and special files are not supported")
            info = snapshot._tarinfo(prefix + name, stat.S_IMODE(st.st_mode))
            if stat.S_ISDIR(st.st_mode):
                info.type = tarfile.DIRTYPE
                tf.addfile(info)
            else:
                info.size = st.st_size
                info.mtime = st.st_mtime_ns // 1_000_000_000
                with open(p, "rb") as fh:
                    tf.addfile(info, fh)


def import_volume(src_dir, volume: str, *, image: str = DEFAULT_IMAGE, docker=("docker",), owner=None) -> None:
    """Replace the contents of a named volume with src_dir.

    ``owner`` ("uid" or "uid:gid") runs ``chown -R`` inside the helper,
    for images whose data directory must belong to a service user.
    """
    _check_volume(volume)
    src = Path(src_dir).absolute()
    if not src.is_dir():
        raise NotADirectoryError(str(src))
    script = "find /v -mindepth 1 -delete && tar -C /v -xpf -"
    if owner is not None:
        if not _OWNER_RE.fullmatch(str(owner)):
            raise ConfigError(f"owner must look like 999 or 999:999, not {owner!r}")
        script += f" && chown -R {owner} /v"
    cmd = [*docker, "run", "--rm", "-i", "-v", f"{volume}:/v", image, "sh", "-c", script]
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stderr=subprocess.PIPE)
    errors = _Stderr(proc.stderr)
    try:
        try:
            with tarfile.open(fileobj=proc.stdin, mode="w|", format=tarfile.PAX_FORMAT) as tf:
                _stream_dir(tf, src)
            proc.stdin.close()
        except BrokenPipeError:
            pass  # the exit code below explains why the helper stopped reading
        code = proc.wait()
    except BaseException:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        raise
    detail = errors.text()
    if code != 0:
        raise DockerStreamError(f"helper container exited with {code}: {detail}")
