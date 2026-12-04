# warmslot failure modes

This catalog was written before the implementation. Every row names the
failure, what warmslot does about it, and the test that proves it (or why no
automated test can).

Behaviour rule for the whole tool: **fail closed**. When warmslot cannot prove
a snapshot, slot or lease is in the expected state, it refuses and leaves the
target untouched.

## Snapshot capture

| # | Failure | Handling | Proof |
|---|---------|----------|-------|
| C1 | A stack directory does not exist or is not a directory | `capture` raises before writing anything | `test_capture_refuses_missing_stack_dir` |
| C2 | A stack contains a symlink, Windows junction, socket, FIFO or device | Refused with `UnsupportedEntryError`; links could point outside the stack and are not portable | `test_capture_refuses_symlink` (skipped where the OS forbids creating symlinks) |
| C3 | A file changes while it is being hashed or archived (stack still running) | `ConcurrentModificationError`; the partial archive is deleted | `test_capture_detects_file_changed_between_passes` |
| C4 | Two stack directories share a basename | Refused; pass an explicit `{name: dir}` mapping | `test_capture_refuses_duplicate_stack_names` |
| C5 | The output path already holds an older archive | The new archive is written to a temp name and atomically renamed over it, so readers never see a half written archive | Covered by the 50 cycle test (overwrites in place) |
| C6 | A filename is not portable (contains `\`, `:` or NUL) | Refused at capture so a snapshot never fails later on another OS | Covered by name validation in the manifest parser (`test_manifest_rejects_unsafe_paths`) |
| C7 | Nondeterminism (walk order, timestamps, owner names, gzip header time) | Entries sorted, owner fields zeroed, gzip mtime fixed at 0, manifest is canonical JSON | 50 cycle test requires byte-identical archives |

## Archive integrity and restore

| # | Failure | Handling | Proof |
|---|---------|----------|-------|
| R1 | One flipped byte in a file inside the archive | Content digest mismatch, restore refused, target untouched | `test_flipped_content_byte_refused` |
| R2 | Any flipped byte anywhere in the archive file | The detached `<archive>.sha256` sidecar written at capture is checked first | `test_every_single_byte_flip_refused_with_sidecar` (exhaustive over every byte) |
| R3 | Manifest edited (entry removed) and its checksum recomputed by the attacker | The archive member without a manifest entry is refused | `test_missing_manifest_entry_refused` |
| R4 | Manifest pinned by the caller differs | `expected_manifest_sha256` mismatch refused | `test_pinned_manifest_hash_mismatch_refused` |
| R5 | Archive member missing (truncated archive, corrupt header) | Every manifest entry must be seen exactly once; missing entries refused | `test_truncated_archive_refused` |
| R6 | Path traversal (`../`, absolute, drive letters) or link members in the tar | Refused by the member name parser; warmslot never calls `extractall` | `test_traversal_member_refused` |
| R7 | Duplicate members for one path | Refused | `test_duplicate_member_refused` |
| R8 | Restore into a slot leased by another holder | `SlotBusyError`, target untouched | `test_restore_into_leased_slot_refused` |
| R9 | Restore into a slot nobody leased | `SlotNotLeasedError`; take the lease first so no one can grab it mid restore | `test_restore_into_unleased_slot_refused` |
| R10 | Restore while the stack's processes are running (live PID in `.warmslot-running`) | `SlotRunningError`, even for the lease holder | `test_restore_into_running_slot_refused` |
| R11 | Crash halfway through a restore | Data is staged in a sibling directory and swapped in by rename; the old tree stays intact until the swap; leftovers are removed by `doctor()` | `test_doctor_removes_restore_leftovers` |
| R12 | Restored tree differs from the manifest (flipped byte, mode change, deleted file, extra file, mtime change) | `verify()` reports every problem and raises `VerificationError` | `test_verify_*` mutation tests |
| R13 | Coarse timestamp filesystems (FAT: 2 s, HFS+: 1 s) | Not handled: `verify` reports mtime drift there. Use NTFS, ext4, XFS, APFS or btrfs | Documented limitation |
| R14 | Mode semantics on Windows | Windows can only represent the read-only bit, so on Windows only the owner write bit is compared. POSIX compares all permission bits | `test_changed_mode_refused` runs on both |
| R15 | Read-only files and directories block cleanup | Cleanup makes the tree writable first | Covered by mutation tests that restore read-only files |

## Leases

| # | Failure | Handling | Proof |
|---|---------|----------|-------|
| L1 | Two holders get the same slot | Lease authority is an OS lock (`flock` on POSIX, `msvcrt.locking` on Windows) held for the whole lease, plus an `O_EXCL` holder record; both must agree | Stress tests: 0 double leases across 32 workers |
| L2 | Holder crashes (kill -9, power loss of the process) | The OS drops the lock with the process. The holder record stays, so the slot reads as stale and is refused until `doctor()` heals it | Stress test with simulated crashes |
| L3 | PID reuse makes a dead holder look alive | Liveness comes from the OS lock, not the PID. The PID is only reported | `test_stale_lease_detected_even_when_pid_is_alive` |
| L4 | Body of `with lease()` raises | The slot is marked dirty **before** the holder record is removed and the lock dropped. The slot is never presented as clean after an error | `test_exception_in_body_marks_dirty_then_releases` |
| L5 | Writing the dirty marker itself fails | The holder record is left in place, so the slot reads as stale (dirty) rather than clean | `test_failed_dirty_marker_never_releases_clean` |
| L6 | Release called twice, or by code that lost the lease | Release is idempotent; a holder record with another token raises `LeaseLostError` and nothing of the other holder is deleted | `test_release_is_idempotent`, `test_lost_lease_never_deletes_other_holder` |
| L7 | Released while the stack is still running | Slot marked dirty with the reason | `test_release_while_running_marks_dirty` |
| L8 | Leftover dirty slot | `acquire` skips it; when no clean slot can ever free up it raises `DirtySlotError` immediately | `test_dirty_slot_refused` |
| L9 | Two `doctor()` runs at once, or `doctor()` racing workers | `doctor()` only touches a slot while holding that slot's OS lock | Stress test workers run `doctor()` concurrently |
| L10 | Stack process from a crashed holder still alive | `doctor()` reports it and refuses to wipe the slot under a running process | `test_doctor_refuses_to_wipe_under_live_process` |
| L11 | Slot count changed between runs | `ConfigError`; resizing a pool while leases may be live is refused | `test_slot_count_mismatch_refused` |
| L12 | Lock files on NFS or other network filesystems | Not handled: `flock` over NFS is unreliable. Keep the lease root on a local disk | Documented limitation |
| L13 | A lease's OS lock handle is inherited by a child process that outlives the holder | `doctor()` reports "lock held but holder pid dead" and leaves the slot alone | Documented; `subprocess` does not inherit the handle by default (`close_fds=True`) |

## Docker volume streaming

| # | Failure | Handling | Proof |
|---|---------|----------|-------|
| D1 | Helper container exits non zero | `DockerStreamError` with the exit code; partial local data deleted | `test_docker_stream_failure_cleans_up` (fake docker) |
| D2 | Volume tar contains links, devices or traversal names | Refused, same parser as archives | `test_docker_export_refuses_links` (fake docker) |
| D3 | Ownership (for example a database owned by uid 999) | Not recorded in the manifest. Pass `owner="999:999"` on import to `chown -R` inside the helper | Documented; needs a real Docker host |
| D4 | Docker not installed | Real Docker is not used in the test suite; the streaming code is exercised through a fake `docker` program that speaks the same tar protocol | `DockerStreamTest` |
