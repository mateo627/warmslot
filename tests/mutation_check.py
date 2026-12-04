"""Mutation proof: every guard the suite relies on must be load bearing.

For each mutant, the package and tests are copied to a scratch directory,
one guard is disabled by an exact source replacement, and the tests that
claim to cover that guard are run. The mutant must be killed (tests fail).
An unkilled mutant means a test passes on broken behaviour.

    python tests/mutation_check.py [--report mutation-report.json]

Exit 0 only when the unmutated baseline passes and every mutant is killed.
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
T = "test_warmslot."

MUTANTS = [
    {
        "id": "os-lock-fails-open",
        "file": "warmslot/_util.py",
        "old": "        except OSError:\n            os.close(fd)\n            return False\n        self.fd = fd",
        "new": "        except OSError:\n            pass\n        self.fd = fd",
        "tests": [T + "MutationSuiteTest.test_restore_into_leased_slot_refused",
                  T + "ConcurrencyStressTest.test_32_threads_with_abandoned_leases"],
    },
    {
        "id": "dirty-slot-not-refused",
        "file": "warmslot/lease.py",
        "old": "            if self.dirty_path(slot).exists():\n                lock.release()\n                return None, \"dirty\"\n",
        "new": "",
        "tests": [T + "LeaseSemanticsTest.test_dirty_slot_refused",
                  T + "LeaseSemanticsTest.test_exception_in_body_marks_dirty_then_releases"],
    },
    {
        "id": "error-exit-releases-clean",
        "file": "warmslot/lease.py",
        "old": "            held.release(dirty=True, reason=f\"{type(exc).__name__}: {exc}\")",
        "new": "            held.release()",
        "tests": [T + "LeaseSemanticsTest.test_exception_in_body_marks_dirty_then_releases"],
    },
    {
        "id": "failed-dirty-marker-releases-clean",
        "file": "warmslot/lease.py",
        "old": "                if dirty:\n                    _util.atomic_write_bytes(",
        "new": "                if dirty:\n                    with contextlib.suppress(OSError): _util.atomic_write_bytes(",
        "tests": [T + "LeaseSemanticsTest.test_failed_dirty_marker_never_releases_clean"],
    },
    {
        "id": "lost-lease-deletes-foreign-holder",
        "file": "warmslot/lease.py",
        "old": "                if not record or record.get(\"token\") != self.token:",
        "new": "                if False:",
        "tests": [T + "LeaseSemanticsTest.test_lost_lease_never_deletes_other_holder"],
    },
    {
        "id": "doctor-wipes-under-live-process",
        "file": "warmslot/lease.py",
        "old": "        if running_alive:\n            entry[\"state\"] = \"blocked\"",
        "new": "        if False:\n            entry[\"state\"] = \"blocked\"",
        "tests": [T + "LeaseSemanticsTest.test_doctor_refuses_to_wipe_under_live_process"],
    },
    {
        "id": "content-digest-ignored",
        "file": "warmslot/snapshot.py",
        "old": "                if data.h.hexdigest() != entry[\"sha256\"]:",
        "new": "                if False:",
        "tests": [T + "MutationSuiteTest.test_flipped_content_byte_refused",
                  T + "MutationSuiteTest.test_every_data_byte_of_every_file_refused_without_sidecar"],
    },
    {
        "id": "sidecar-ignored",
        "file": "warmslot/snapshot.py",
        "old": "            if actual != digest:",
        "new": "            if False:",
        "tests": [T + "MutationSuiteTest.test_every_single_byte_flip_refused_with_sidecar"],
    },
    {
        "id": "unlisted-member-accepted",
        "file": "warmslot/snapshot.py",
        "old": "            if entry is None:\n                raise IntegrityError(f\"archive member {member.name!r} has no manifest entry\")",
        "new": "            if entry is None:\n                continue",
        "tests": [T + "MutationSuiteTest.test_missing_manifest_entry_refused"],
    },
    {
        "id": "header-mode-ignored",
        "file": "warmslot/snapshot.py",
        "old": "    if member.mode & 0o7777 != entry[\"mode\"]:",
        "new": "    if False:",
        "tests": [T + "MutationSuiteTest.test_changed_mode_in_archive_header_refused"],
    },
    {
        "id": "tree-mode-ignored",
        "file": "warmslot/snapshot.py",
        "old": "def _mode_matches(recorded: int, st_mode: int) -> bool:\n",
        "new": "def _mode_matches(recorded: int, st_mode: int) -> bool:\n    return True\n",
        "tests": [T + "MutationSuiteTest.test_changed_mode_refused"],
    },
    {
        "id": "missing-entries-accepted",
        "file": "warmslot/snapshot.py",
        "old": "        if missing:\n            raise IntegrityError(",
        "new": "        if False:\n            raise IntegrityError(",
        "tests": [T + "MutationSuiteTest.test_member_removed_from_archive_refused"],
    },
    {
        "id": "slot-guard-disabled",
        "file": "warmslot/snapshot.py",
        "old": "def _guard_targets(targets: dict, lease) -> None:\n",
        "new": "def _guard_targets(targets: dict, lease) -> None:\n    return\n",
        "tests": [T + "MutationSuiteTest.test_restore_into_leased_slot_refused",
                  T + "MutationSuiteTest.test_restore_into_unleased_slot_refused",
                  T + "MutationSuiteTest.test_restore_into_running_slot_refused"],
    },
    {
        "id": "traversal-accepted",
        "file": "warmslot/snapshot.py",
        "old": "    if any(p in (\"\", \".\", \"..\") for p in parts):",
        "new": "    if any(p in (\"\",) for p in parts[:1]):",
        "tests": [T + "MutationSuiteTest.test_manifest_rejects_unsafe_paths",
                  T + "MutationSuiteTest.test_traversal_member_refused"],
    },
    {
        "id": "capture-race-ignored",
        "file": "warmslot/snapshot.py",
        "edits": [
            ("        if before.st_size != entry[\"size\"] or before.st_mtime_ns != entry[\"mtime_ns\"]:\n            raise changed",
             "        if False:\n            raise changed"),
            ("            or after.st_size != entry[\"size\"] or after.st_mtime_ns != entry[\"mtime_ns\"]):",
             "            or False):"),
        ],
        "tests": [T + "CaptureFailureTest.test_capture_detects_file_changed_between_passes"],
    },
]


def run_tests(workdir: Path, tests) -> tuple:
    started = time.monotonic()
    proc = subprocess.run(
        [sys.executable, "-m", "unittest", *tests],
        cwd=workdir / "tests", capture_output=True, text=True, timeout=900,
    )
    return proc.returncode, round(time.monotonic() - started, 1), proc.stderr[-1500:]


def stage(scratch: Path) -> Path:
    work = scratch / "repo"
    shutil.copytree(REPO / "warmslot", work / "warmslot", ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copytree(REPO / "tests", work / "tests", ignore=shutil.ignore_patterns("__pycache__"))
    return work


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", default="mutation-report.json")
    parser.add_argument("--only", action="append", help="run only these mutant ids")
    args = parser.parse_args()
    mutants = [m for m in MUTANTS if not args.only or m["id"] in args.only]
    results = []
    with tempfile.TemporaryDirectory(prefix="warmslot-mut-") as tmp:
        all_tests = sorted({t for m in mutants for t in m["tests"]})
        work = stage(Path(tmp) / "baseline")
        code, secs, err = run_tests(work, all_tests)
        baseline_ok = code == 0
        print(f"baseline ({len(all_tests)} tests): {'PASS' if baseline_ok else 'FAIL'} in {secs}s", flush=True)
        if not baseline_ok:
            print(err)
        for i, m in enumerate(mutants):
            work = stage(Path(tmp) / f"m{i}")
            target = work / m["file"]
            source = target.read_text(encoding="utf-8")
            edits = m.get("edits") or [(m["old"], m["new"])]
            counts = [source.count(old) for old, _ in edits]
            if counts != [1] * len(edits):
                results.append({"id": m["id"], "killed": False, "error": f"pattern counts {counts}"})
                print(f"{m['id']}: PATTERN MISSING {counts}", flush=True)
                continue
            for old, new in edits:
                source = source.replace(old, new)
            target.write_text(source, encoding="utf-8", newline="\n")
            code, secs, err = run_tests(work, m["tests"])
            # a mutant must die on a failed check, not on a broken import
            broken = any(word in err for word in ("SyntaxError", "ImportError", "NameError"))
            killed = code != 0 and not broken
            failure = [line for line in err.splitlines() if line.startswith(("FAIL:", "ERROR:", "AssertionError"))]
            results.append({"id": m["id"], "file": m["file"], "tests": m["tests"], "killed": killed,
                            "exit_code": code, "seconds": secs, "broken_mutant": broken,
                            "failure": failure[:4]})
            print(f"{m['id']}: {'killed' if killed else 'SURVIVED'} (exit {code}, {secs}s)", flush=True)
    report = {"baseline_passed": baseline_ok, "mutants": len(results),
              "killed": sum(r["killed"] for r in results), "results": results,
              "python": sys.version.split()[0], "platform": sys.platform}
    Path(args.report).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"{report['killed']}/{report['mutants']} mutants killed; report: {args.report}")
    return 0 if baseline_ok and report["killed"] == report["mutants"] else 1


if __name__ == "__main__":
    sys.exit(main())
