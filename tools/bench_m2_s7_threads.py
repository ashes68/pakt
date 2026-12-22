#!/usr/bin/env python3
"""M2-S7 threaded read benchmark: fresh-process probe, CLI verify, extract.

Examples (PowerShell):
  py -3 tools/bench_m2_s7_threads.py `
    --archive paktlz=target/tmp/m2-s7/paktlz.pakt `
    --archive paktlz-nohash=target/tmp/m2-s7/paktlz-nohash.pakt `
    --member big.bin --pairs 5 `
    --out-json docs/bench-results/m2/m2-s7-threads-local.json

The script does not pack archives, flush OS caches, or warm up processes.
Each sample is a new process. It records wall times, probe working-set/heap
peaks, effective slots, requested threads and output size checks, and keeps
every raw sample so medians can be recomputed.
"""

import argparse
import datetime
import hashlib
import json
import os
import platform
import shutil
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
THREADS = (1, 2, 4, 8)
OPERATIONS = ("probe_verify", "cli_verify", "full_extract", "member_extract")


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(4 * 1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run_timed(command):
    start = time.perf_counter_ns()
    proc = subprocess.run(command, cwd=ROOT, stdin=subprocess.DEVNULL, capture_output=True)
    elapsed = time.perf_counter_ns() - start
    if proc.returncode != 0:
        raise RuntimeError(
            f"exit {proc.returncode}: {subprocess.list2cmdline([str(c) for c in command])}\n"
            f"{proc.stderr.decode('utf-8', errors='replace') or proc.stdout.decode('utf-8', errors='replace')}"
        )
    return elapsed, proc.stdout.decode("utf-8", errors="replace")


def parse_archive_arg(text):
    if "=" not in text:
        raise argparse.ArgumentTypeError("expected LABEL=PATH")
    label, path = text.split("=", 1)
    if not label or not path:
        raise argparse.ArgumentTypeError("expected LABEL=PATH")
    return label, Path(path).resolve()


def directory_bytes(root):
    return sum(path.stat().st_size for path in root.rglob("*") if path.is_file())


def check_extract_tree(root, raw_bytes, output_is_dir):
    if output_is_dir:
        observed = directory_bytes(root)
    else:
        observed = root.stat().st_size
    if observed != raw_bytes:
        raise RuntimeError(f"extracted size {observed} != archive raw bytes {raw_bytes}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--pakt", type=Path, default=ROOT / "target" / "release" / "pakt.exe")
    parser.add_argument("--probe", type=Path,
                        default=ROOT / "target" / "release" / "examples" / "archive_threads_probe.exe")
    parser.add_argument("--archive", action="append", type=parse_archive_arg, required=True,
                        help="LABEL=PATH; repeat for derived codecs or hash A/B")
    parser.add_argument("--member", help="single regular member used for member_extract and full extract check")
    parser.add_argument("--member-size", type=int,
                        help="optional expected member size in bytes; checked on member_extract")
    parser.add_argument("--threads", default=",".join(map(str, THREADS)),
                        help="comma-separated thread ceilings (default 1,2,4,8)")
    parser.add_argument("--pairs", type=int, default=5)
    parser.add_argument("--out-json", type=Path, required=True)
    parser.add_argument("--workdir", type=Path, default=ROOT / "target" / "tmp")
    args = parser.parse_args()
    pakt = args.pakt.resolve(strict=True)
    probe = args.probe.resolve(strict=True)
    threads_list = tuple(int(part) for part in args.threads.split(","))
    if args.pairs < 1 or any(thread < 1 for thread in threads_list):
        parser.error("--pairs and --threads values must be positive")
    if args.member is None:
        parser.error("--member is required for full_extract/member_extract")
    out_json = args.out_json.resolve()
    if out_json.exists():
        parser.error(f"report already exists: {out_json}")
    case_names = [label for label, _ in args.archive]
    if len(case_names) != len(set(case_names)):
        parser.error("duplicate archive label")

    work_parent = args.workdir.resolve()
    work_parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="m2-s7-bench-", dir=work_parent) as temp:
        work = Path(temp)
        archives = {}
        for label, path in args.archive:
            if not path.is_file():
                raise SystemExit(f"missing archive {path}")
            archives[label] = {
                "path": path,
                "bytes": path.stat().st_size,
                "sha256": sha256(path),
                "rows": [],
            }
        sequence = 0
        for pair in range(1, args.pairs + 1):
            order = list(reversed(threads_list)) if pair % 2 == 0 else list(threads_list)
            for label in case_names:
                archive = archives[label]["path"]
                for threads in order:
                    sample_base = {"pair": pair, "threads_requested": threads}
                    # 1) Probe verify: RSS/heap/slots and internal verify time.
                    elapsed, stdout = run_timed([probe, archive, "--threads", str(threads)])
                    probe_row = json.loads(stdout.strip())
                    if probe_row["threads_requested"] != threads:
                        raise RuntimeError(f"probe thread echo mismatch: {probe_row}")
                    raw_bytes = probe_row["raw_bytes"]
                    sequence += 1
                    archives[label]["rows"].append({
                        **sample_base,
                        "operation": "probe_verify",
                        "sequence": sequence,
                        "wall_ns": elapsed,
                        "probe": probe_row,
                    })

                    # 2) CLI verify.
                    cli_args = ["verify", str(archive), "--plaintext"]
                    if threads != 1:
                        cli_args.extend(["--threads", str(threads)])
                    elapsed, stdout = run_timed([pakt, *cli_args])
                    if stdout.splitlines()[:1] != ["OK"]:
                        raise RuntimeError(f"CLI verify did not report OK: {stdout[:120]!r}")
                    sequence += 1
                    archives[label]["rows"].append({
                        **sample_base,
                        "operation": "cli_verify",
                        "sequence": sequence,
                        "wall_ns": elapsed,
                    })

                    # 3) Full extract.
                    full_dir = work / f"full-{pair}-{threads}-{label}"
                    cli_args = ["extract", str(archive), "-C", str(full_dir), "--plaintext"]
                    if threads != 1:
                        cli_args.extend(["--threads", str(threads)])
                    elapsed, _ = run_timed([pakt, *cli_args])
                    check_extract_tree(full_dir, raw_bytes, True)
                    shutil.rmtree(full_dir)
                    sequence += 1
                    archives[label]["rows"].append({
                        **sample_base,
                        "operation": "full_extract",
                        "sequence": sequence,
                        "wall_ns": elapsed,
                    })

                    # 4) Member extract.
                    member_dir = work / f"member-{pair}-{threads}-{label}"
                    cli_args = ["extract", str(archive), "-C", str(member_dir), "--plaintext",
                                args.member]
                    if threads != 1:
                        cli_args.extend(["--threads", str(threads)])
                    elapsed, _ = run_timed([pakt, *cli_args])
                    member_file = member_dir / args.member
                    if not member_file.is_file():
                        raise RuntimeError(f"member output missing: {member_file}")
                    member_size = member_file.stat().st_size
                    if args.member_size is not None and member_size != args.member_size:
                        raise RuntimeError(
                            f"member size {member_size} != expected {args.member_size}"
                        )
                    shutil.rmtree(member_dir)
                    sequence += 1
                    archives[label]["rows"].append({
                        **sample_base,
                        "operation": "member_extract",
                        "sequence": sequence,
                        "wall_ns": elapsed,
                    })

        cases = []
        for label in case_names:
            meta = archives[label]
            summaries = {}
            for operation in OPERATIONS:
                for threads in threads_list:
                    rows = [row for row in meta["rows"]
                            if row["operation"] == operation and row["threads_requested"] == threads]
                    wall_ms = [row["wall_ns"] / 1_000_000 for row in rows]
                    entry = {
                        "operation": operation,
                        "threads_requested": threads,
                        "runs": len(rows),
                        "median_wall_ms": statistics.median(wall_ms),
                        "min_wall_ms": min(wall_ms),
                        "max_wall_ms": max(wall_ms),
                        "wall_ms_samples": wall_ms,
                    }
                    if operation == "probe_verify":
                        probes = [row["probe"] for row in rows]
                        entry.update({
                            "effective_slots": probes[0]["effective_slots"],
                            "worker_threads_spawned": probes[0]["worker_threads_spawned"],
                            "worker_stack_bytes": probes[0]["worker_stack_bytes"],
                            "single_brick_limit_kib": probes[0]["single_brick_limit_kib"],
                            "window_budget_kib": probes[0]["window_budget_kib"],
                            "window_reserved_ceiling_kib": probes[0]["window_reserved_ceiling_kib"],
                            "total_bricks": probes[0]["total_bricks"],
                            "manifest_bricks": probes[0]["manifest_bricks"],
                            "entries": probes[0]["entries"],
                            "raw_bytes": probes[0]["raw_bytes"],
                            "median_internal_verify_ms": statistics.median(
                                p["verify_internal_nanos"] / 1_000_000 for p in probes),
                            "median_peak_rss_kib": statistics.median(
                                p["peak_rss_bytes"] for p in probes) / 1024,
                            "max_peak_rss_kib": max(p["peak_rss_bytes"] for p in probes) / 1024,
                            "median_heap_peak_kib": statistics.median(
                                p["heap_peak_bytes"] for p in probes) / 1024,
                            "max_heap_peak_kib": max(p["heap_peak_bytes"] for p in probes) / 1024,
                        })
                    summaries[f"{operation}:threads={threads}"] = entry
            cases.append({
                "label": label,
                "archive_bytes": meta["bytes"],
                "archive_sha256": meta["sha256"],
                "summary": summaries,
                "runs": meta["rows"],
            })

        report = {
            "schema": "pakt-m2-s7-threads-bench-v1",
            "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "platform": platform.platform(),
            "architecture": platform.machine(),
            "python": platform.python_version(),
            "binaries": {
                "pakt": {"path": str(pakt), "sha256": sha256(pakt)},
                "probe": {"path": str(probe), "sha256": sha256(probe)},
            },
            "threads": list(threads_list),
            "pairs": args.pairs,
            "member": args.member,
            "member_size": args.member_size,
            "method": (
                "Fresh process per sample. For each pair, thread ceilings are visited in "
                "ascending order on odd pairs and descending on even pairs. Each sample "
                "measures one operation: probe verify (working set, Rust heap, slots), CLI "
                "verify, full extract, or member extract. Wall time includes process startup, "
                "stdout/stderr capture, archive I/O and output writes/sync. No warm-up and no "
                "filesystem cache eviction; earlier samples can prime the OS cache. The probe "
                "heap metric tracks requested sizes from Rust global allocations; RSS includes "
                "startup, stacks, allocator retention and page cache in the process working set."
            ),
            "limits": (
                "Window reserved ceiling is effective_slots * single_brick_limit_kib, not "
                "process RSS. Effective slots are capped by 64, total bricks and the 96 MiB "
                "desktop window budget. Worker stacks are platform defaults and excluded from "
                "the window budget. Full-extract checks compare extracted tree bytes with "
                "archive raw_bytes; member_extract checks existence and, when --member-size is "
                "given, exact byte size (not per-file content hashes)."
            ),
            "cases": cases,
        }
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
        print(f"Written: {out_json}")


if __name__ == "__main__":
    main()