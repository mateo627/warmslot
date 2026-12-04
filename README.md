# warmslot

Warm test-stack snapshots and a crash-safe pool of parallel slots, in pure
Python standard library. No runtime dependencies. Windows, Linux and macOS.

Integration suites spend most of their time bringing a database, a cache or
an object store from empty to "seeded and migrated". warmslot captures that
warm state once as a deterministic, fully checksummed archive, and restores it
into one of N slots so N test workers can run in parallel, each on its own
pristine copy, without ever sharing a slot.

- **Snapshots** (`warmslot.snapshot`): `capture(stack_dirs, out_archive)` and
  `restore(archive, target_dirs)`. A canonical SHA-256 manifest records every
  file's path, size, permission bits, mtime (ns) and digest. Restores are all
  or nothing and refuse flipped bytes, changed modes, missing or extra
  entries, and slots that are leased by someone else or still running.
- **Leases** (`warmslot.lease`): `LeaseManager(root, slots=N)`. The lease is
  an OS lock (`flock` on POSIX, `msvcrt.locking` on Windows) plus an `O_EXCL`
  holder record. The kernel drops the lock when a holder dies, so crashes
  never leave a slot leased forever; they leave it *stale*, and stale or dirty
  slots are refused until `doctor()` heals them.
- **Docker volumes** (`warmslot.docker`): stream a named volume to a local
  directory (and back) through a throwaway helper container speaking tar on
  stdin/stdout, so database volumes can be snapshotted the same way.

## Install

```sh
pip install .          # or run in place: python -m warmslot --help
```

Python 3.11 or newer.

## Command line

```sh
# capture two stack data directories into one archive
python -m warmslot capture -o warm.tar pg=./data/pg cache=./data/redis

# verify the archive (and optionally live directories) against its manifest
python -m warmslot verify warm.tar
python -m warmslot verify warm.tar pg=./data/pg cache=./data/redis --expect <manifest-sha256>

# restore, all or nothing
python -m warmslot restore warm.tar pg=./restore/pg cache=./restore/redis

# run a test command in a leased slot of a 4-slot pool, restored first
python -m warmslot lease --root .warm-pool --slots 4 --restore warm.tar -- pytest -x
#   the command sees WARMSLOT_SLOT, WARMSLOT_DIR, WARMSLOT_TOKEN, WARMSLOT_ROOT

# heal stale leases and dirty slots; re-restore idle slots that drifted
python -m warmslot doctor --root .warm-pool --archive warm.tar

# Docker named volumes in and out
python -m warmslot capture -o pg.tar --docker-volume pgdata=myproject_pgdata
python -m warmslot restore pg.tar --docker-volume pgdata=myproject_pgdata --owner 999:999

# throughput benchmark on synthetic data
python -m warmslot bench --files 200 --size 16384 --cycles 5
```

Exit codes: `0` ok, `1` error, `2` usage or config, `3` integrity or
verification failure, `4` slot busy, running or dirty, `5` lease timeout.
`lease` exits with its command's code.

## Python API

```python
from warmslot import LeaseManager, capture, restore, verify

snap = capture({"pg": "data/pg", "cache": "data/redis"}, "warm.tar")

pool = LeaseManager(".warm-pool", slots=4)
with pool.lease(timeout=60) as lease:            # exception inside => slot marked dirty
    targets = {name: lease.stack_dir(name) for name in ("pg", "cache")}
    restore("warm.tar", targets, lease=lease)    # refused without the lease
    lease.mark_running(stack_pid)                # restore is refused while running
    run_tests(lease.slot_dir)
    lease.mark_stopped()

report = pool.doctor(archive="warm.tar")         # heal + prewarm idle slots
assert report.ok
```

## How it stays safe

**Archive format.** A tar file (gzip when the name ends in `.gz`/`.tgz`):
`warmslot/MANIFEST.json` (canonical JSON), `warmslot/MANIFEST.sha256`, then
`data/<stack>/<path>` members. Members are sorted, owners are zeroed and the
gzip header time is fixed, so capturing the same tree twice gives the same
bytes. Capture also writes `<archive>.sha256` (sha256sum format) for the
whole file.

**Restore order.** Read and check the manifest; check the slot guard (lease
held, nothing running); stream every member into a staging directory next to
the target while hashing it; require every manifest entry exactly once and
nothing else; apply modes and mtimes; verify the staged tree against the
manifest; check the guard again; swap the staging directory in by rename.
Any refusal deletes the staging directory and leaves the target as it was.

**Lease order.** A dirty release writes the dirty marker *before* removing
the holder record and dropping the lock. If writing the marker fails, the
holder record stays, so the slot reads as stale. A slot is never presented
as clean after an error.

Every failure mode and the test that proves it: [FAILURE_MODES.md](FAILURE_MODES.md).

## Evidence

```sh
python -m unittest discover -s tests -v      # 46 tests
python tests/mutation_check.py               # 15 mutants, each must be killed
```

The suite includes:

- 50 capture/restore cycles, each producing a byte-identical archive and the
  same manifest hash.
- Mutation cases, all refused with the target left untouched: every byte of
  every file flipped in turn, every byte of a whole archive flipped in turn
  (with a pinned digest), changed modes in the tree and in tar headers, a
  manifest entry removed with its checksum recomputed, a member dropped,
  truncation, traversal and link members, duplicates, and restores into
  leased, unleased and running slots.
- Concurrency stress: 32 subprocess workers and, separately, 32 threads
  competing for 4 slots with simulated crashes (`os._exit` while holding a
  lease). Each worker proves exclusivity with an `O_EXCL` occupancy file and
  timestamps; the run ends with 0 double leases and, after `doctor()`, 0
  stale, dirty or orphaned leases and all 4 slots acquirable at once.
- Docker streaming through a fake `docker` program that speaks the same tar
  protocol (no Docker needed in CI).
- `tests/mutation_check.py` disables each guard in a scratch copy and
  requires the tests that claim to cover it to fail on an assertion. It
  writes a JSON report.

CI runs both on Python 3.11 and 3.12, on `ubuntu-latest` and `windows-latest`.

## Limits

- Lease roots must be on a local filesystem (`flock` over NFS is unreliable).
- mtimes are compared to the nanosecond: FAT and HFS+ round them and will
  report drift.
- Windows can only represent the read-only bit, so only the owner write bit
  is compared there.
- Symlinks, junctions, sockets, FIFOs and devices are refused at capture.
- `mark_running` tracks one PID; services that daemonize away from it are
  not seen.
- Real Docker is not exercised by the test suite; the streaming code is.

## License

MIT, see [LICENSE](LICENSE).
