"""Capture / restore throughput benchmark on synthetic stack data."""
from __future__ import annotations

import random
import statistics
import tempfile
import time
from pathlib import Path

from . import _util, snapshot


def run_bench(files: int = 200, size: int = 16384, cycles: int = 5, seed: int = 1) -> dict:
    if files < 1 or size < 0 or cycles < 1:
        raise ValueError("files and cycles must be positive, size non-negative")
    work = Path(tempfile.mkdtemp(prefix="warmslot-bench-"))
    try:
        rng = random.Random(seed)
        src = work / "src" / "bench"
        for i in range(files):
            d = src / f"part{i % 16:02d}"
            d.mkdir(parents=True, exist_ok=True)
            (d / f"f{i:06d}.dat").write_bytes(rng.randbytes(size))
        t0 = time.perf_counter()
        first = snapshot.capture({"bench": src}, work / "a.tar")
        capture_times = [time.perf_counter() - t0]
        restore_times = []
        digests = {first.archive_sha256}
        prev = Path(first.archive)
        for c in range(cycles):
            target = {"bench": work / f"slot{c % 2}" / "bench"}
            t0 = time.perf_counter()
            snapshot.restore(prev, target)
            restore_times.append(time.perf_counter() - t0)
            t0 = time.perf_counter()
            res = snapshot.capture(target, work / f"cycle{c % 2}.tar")
            capture_times.append(time.perf_counter() - t0)
            digests.add(res.archive_sha256)
            prev = Path(res.archive)
        total = first.bytes
        cap = statistics.median(capture_times)
        rest = statistics.median(restore_times)
        mb = total / (1 << 20)
        return {
            "files": first.files, "bytes": total, "cycles": cycles,
            "capture_seconds_median": round(cap, 4), "restore_seconds_median": round(rest, 4),
            "capture_mb_per_s": round(mb / cap, 2) if cap else None,
            "restore_mb_per_s": round(mb / rest, 2) if rest else None,
            "manifest_sha256": first.manifest_sha256, "archive_sha256": first.archive_sha256,
            "identical": len(digests) == 1,
        }
    finally:
        _util.rmtree_force(work)
