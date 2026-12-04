"""Command line interface: capture, restore, verify, lease, doctor, bench.

Exit codes: 0 ok, 1 error, 2 bad usage or config, 3 integrity or
verification failure, 4 slot busy / running / dirty, 5 lease timeout.
A ``lease`` run exits with its command's exit code.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from . import __version__, _util, docker, snapshot
from .bench import run_bench
from .errors import VerificationError, WarmslotError
from .lease import LeaseManager


class _CommandFailed(Exception):
    def __init__(self, code: int):
        super().__init__(f"command exited with {code}")
        self.code = code


def _emit(obj) -> None:
    print(json.dumps(obj, indent=2, sort_keys=True))


def _targets(items):
    """Parse ``NAME=DIR`` or ``DIR`` arguments into a mapping or a list."""
    pairs, plain = {}, []
    for item in items:
        name, sep, path = item.partition("=")
        if sep and snapshot._STACK_RE.fullmatch(name):
            if name in pairs:
                raise ValueError(f"stack {name} given twice")
            pairs[name] = path
        else:
            plain.append(item)
    if pairs and plain:
        raise ValueError("use NAME=DIR for every directory or for none")
    return pairs or plain


def _volume_pairs(items) -> dict:
    out = {}
    for item in items or ():
        name, sep, volume = item.partition("=")
        if not sep or not snapshot._STACK_RE.fullmatch(name):
            raise ValueError(f"--docker-volume expects NAME=VOLUME, got {item!r}")
        out[name] = volume
    return out


def cmd_capture(args, _command) -> int:
    stacks = _targets(args.stacks)
    volumes = _volume_pairs(args.docker_volume)
    work = None
    try:
        if volumes:
            work = Path(tempfile.mkdtemp(prefix="warmslot-vol-"))
            if isinstance(stacks, list):
                stacks = {Path(p).absolute().name: p for p in stacks}
            for name, volume in volumes.items():
                stacks[name] = docker.export_volume(volume, work / name, image=args.docker_image)
        if not stacks:
            raise ValueError("nothing to capture")
        _emit(snapshot.capture(stacks, args.output).to_dict())
    finally:
        if work is not None:
            _util.rmtree_force(work)
    return 0


def cmd_restore(args, _command) -> int:
    manifest = snapshot.read_manifest(args.archive, args.expect)
    volumes = _volume_pairs(args.docker_volume)
    if args.root:
        mgr = LeaseManager(args.root)
        with mgr.lease(slot=args.slot, timeout=args.timeout) as lease:
            targets = {n: lease.slot_dir / n for n in manifest.stacks}
            result = snapshot.restore(args.archive, targets, lease=lease, expected_manifest_sha256=args.expect)
        _emit(dict(result.to_dict(), slot=lease.slot))
        return 0
    if volumes:
        work = Path(tempfile.mkdtemp(prefix="warmslot-vol-"))
        try:
            given = _targets(args.targets)
            given = dict(given) if isinstance(given, dict) else {Path(p).absolute().name: p for p in given}
            targets = {n: given.get(n, work / n) for n in manifest.stacks}
            result = snapshot.restore(args.archive, targets, expected_manifest_sha256=args.expect)
            for name, volume in volumes.items():
                docker.import_volume(targets[name], volume, image=args.docker_image, owner=args.owner)
        finally:
            _util.rmtree_force(work)
        _emit(dict(result.to_dict(), volumes=volumes))
        return 0
    if not args.targets:
        raise ValueError("give target directories, --root, or --docker-volume")
    result = snapshot.restore(args.archive, _targets(args.targets), expected_manifest_sha256=args.expect)
    _emit(result.to_dict())
    return 0


def cmd_verify(args, _command) -> int:
    targets = _targets(args.targets) if args.targets else None
    manifest = snapshot.verify(args.archive, targets, expected_manifest_sha256=args.expect)
    _emit({"ok": True, "manifest_sha256": manifest.sha256, "files": manifest.files,
           "bytes": manifest.total_bytes, "trees_checked": bool(targets)})
    return 0


def cmd_lease(args, command) -> int:
    if not command:
        raise ValueError("lease needs a command after --")
    mgr = LeaseManager(args.root, slots=args.slots)
    try:
        with mgr.lease(slot=args.slot, timeout=args.timeout) as lease:
            if args.restore:
                manifest = snapshot.read_manifest(args.restore, args.expect)
                snapshot.restore(args.restore, {n: lease.slot_dir / n for n in manifest.stacks},
                                 lease=lease, expected_manifest_sha256=args.expect)
            env = dict(os.environ, WARMSLOT_SLOT=str(lease.slot), WARMSLOT_DIR=str(lease.slot_dir),
                       WARMSLOT_TOKEN=lease.token, WARMSLOT_ROOT=str(mgr.root))
            proc = subprocess.Popen(command, env=env)
            lease.mark_running(proc.pid)
            try:
                code = proc.wait()
            except BaseException:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                raise
            lease.mark_stopped()
            if code != 0 and args.dirty_on_failure:
                raise _CommandFailed(code)
            return code
    except _CommandFailed as failed:
        return failed.code


def cmd_doctor(args, _command) -> int:
    report = LeaseManager(args.root).doctor(archive=args.archive, heal=not args.no_heal)
    _emit(report.to_dict())
    return 0 if report.ok else 4


def cmd_bench(args, _command) -> int:
    result = run_bench(files=args.files, size=args.size, cycles=args.cycles)
    _emit(result)
    return 0 if result["identical"] else 3


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="warmslot", description=__doc__.splitlines()[0])
    parser.add_argument("--version", action="version", version=f"warmslot {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("capture", help="snapshot stack directories into an archive")
    p.add_argument("-o", "--output", required=True)
    p.add_argument("stacks", nargs="*", help="DIR or NAME=DIR")
    p.add_argument("--docker-volume", action="append", metavar="NAME=VOLUME")
    p.add_argument("--docker-image", default=docker.DEFAULT_IMAGE)
    p.set_defaults(func=cmd_capture)

    p = sub.add_parser("restore", help="restore an archive, all or nothing")
    p.add_argument("archive")
    p.add_argument("targets", nargs="*", help="DIR or NAME=DIR")
    p.add_argument("--expect", help="pin the manifest sha256")
    p.add_argument("--root", help="restore into a slot of this pool (leases it)")
    p.add_argument("--slot", type=int)
    p.add_argument("--timeout", type=float, default=300.0)
    p.add_argument("--docker-volume", action="append", metavar="NAME=VOLUME")
    p.add_argument("--docker-image", default=docker.DEFAULT_IMAGE)
    p.add_argument("--owner", help="chown -R UID[:GID] inside the volume after import")
    p.set_defaults(func=cmd_restore)

    p = sub.add_parser("verify", help="verify an archive and optionally live directories")
    p.add_argument("archive")
    p.add_argument("targets", nargs="*", help="DIR or NAME=DIR")
    p.add_argument("--expect", help="pin the manifest sha256")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("lease", help="run a command while holding a slot: lease [opts] -- CMD")
    p.add_argument("--root", required=True)
    p.add_argument("--slots", type=int)
    p.add_argument("--slot", type=int)
    p.add_argument("--timeout", type=float, default=300.0)
    p.add_argument("--restore", metavar="ARCHIVE", help="restore this snapshot into the slot first")
    p.add_argument("--expect", help="pin the manifest sha256 of --restore")
    p.add_argument("--dirty-on-failure", action="store_true", help="mark the slot dirty if CMD fails")
    p.set_defaults(func=cmd_lease)

    p = sub.add_parser("doctor", help="heal stale leases, dirty slots and manifest drift")
    p.add_argument("--root", required=True)
    p.add_argument("--archive", help="snapshot idle slots should match (restores drifted ones)")
    p.add_argument("--no-heal", action="store_true", help="report only")
    p.set_defaults(func=cmd_doctor)

    p = sub.add_parser("bench", help="capture/restore throughput on synthetic data")
    p.add_argument("--files", type=int, default=200)
    p.add_argument("--size", type=int, default=16384)
    p.add_argument("--cycles", type=int, default=5)
    p.set_defaults(func=cmd_bench)
    return parser


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    command = []
    if "--" in argv:
        cut = argv.index("--")
        argv, command = argv[:cut], argv[cut + 1:]
    args = build_parser().parse_args(argv)
    try:
        return args.func(args, command)
    except VerificationError as exc:
        for problem in exc.problems:
            _util.eprint(f"warmslot: {problem}")
        _util.eprint(f"warmslot: VerificationError: {len(exc.problems)} problem(s)")
        return exc.exit_code
    except WarmslotError as exc:
        _util.eprint(f"warmslot: {type(exc).__name__}: {exc}")
        return exc.exit_code
    except (ValueError, NotADirectoryError) as exc:
        _util.eprint(f"warmslot: {exc}")
        return 2
    except OSError as exc:
        _util.eprint(f"warmslot: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
