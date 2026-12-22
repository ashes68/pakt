#!/usr/bin/env python3
"""Measure Windows release full-archive verify working set (Python 3.10+, stdlib)."""

import argparse
import datetime
import hashlib
import json
import os
import platform
import random
import re
import shutil
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGET = ROOT / "target"
CORPUS_SIZE = 13_652_786
CORPUS_SHA = "3fa471ab6c516ef609b0343e48bb3791555306236afefd6e06b20239bd9876b1"
FRAME_RAW = 8 * 1024 * 1024
MODES = ("unfiltered", "shuffle:2")
PAIRS = 5
PHASES = ("other", "read_and_hash", "open", "decode", "filter", "aggregate")


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def assert_corpus(path):
    if path.stat().st_size != CORPUS_SIZE or sha256(path) != CORPUS_SHA:
        raise ValueError(f"not the frozen m2-codec-v1 concatenated corpus: {path}")


def executable(path):
    path = path.resolve()
    if path.suffix.lower() != ".exe" or not path.is_file():
        raise ValueError(f"expected a prebuilt Windows release executable: {path}")
    return path


def parse_sample(stdout, mode, pair, archive_size, raw_size, expected_data_bricks):
    lines = stdout.splitlines()
    if (len(lines) != 2 or not re.fullmatch(rb"RSS(?: [0-9]+){12}", lines[0])
            or not re.fullmatch(rb"PHASES(?: [0-9]+){6}", lines[1])):
        raise ValueError(f"invalid archive probe result ({mode} pair {pair}): {stdout!r}")
    (baseline, pre_peak, post, peak, archive_bytes, raw_bytes, max_frame_raw,
     budget, bricks, manifest_bricks, heap_baseline, heap_peak) = map(int, lines[0].split()[1:])
    if not (0 < baseline <= pre_peak <= peak and 0 < post <= peak
            and 0 <= heap_baseline < heap_peak
            and archive_bytes == archive_size and raw_bytes == raw_size
            and max_frame_raw == FRAME_RAW and 0 < manifest_bricks < bricks
            and bricks - manifest_bricks == expected_data_bricks):
        raise ValueError(f"unexpected metadata or working set ({mode} pair {pair}): {stdout!r}")
    phase_peaks = [int(value) for value in lines[1].split()[1:]]
    if not all(value >= heap_baseline for value in phase_peaks) or max(phase_peaks) != heap_peak:
        raise ValueError(f"inconsistent phase peaks ({mode} pair {pair}): {stdout!r}")
    return {
        "filter": mode,
        "pair": pair,
        "archive_bytes": archive_bytes,
        "max_frame_raw": max_frame_raw,
        "declared_max_decoder_mem_kib": budget,
        "data_bricks": bricks - manifest_bricks,
        "manifest_bricks": manifest_bricks,
        "baseline_ws_bytes": baseline,
        "pre_verify_peak_ws_bytes": pre_peak,
        "post_verify_ws_bytes": post,
        "peak_ws_bytes": peak,
        "delta_peak_ws_bytes": peak - baseline,
        "baseline_rust_heap_bytes": heap_baseline,
        "peak_rust_heap_bytes": heap_peak,
        "delta_peak_rust_heap_bytes": heap_peak - heap_baseline,
        "delta_peak_rust_heap_by_phase_bytes": {
            name: peak - heap_baseline for name, peak in zip(PHASES, phase_peaks)
        },
    }


def measure(corpus, pakt, probe, out_json, work, stress):
    input_file = work / "corpus.bin"
    if stress:
        seed = 20261222
        data = random.Random(seed).randbytes(FRAME_RAW)
        input_file.write_bytes(data)
        first, second = work / "part-a.bin", work / "part-b.bin"
        first.write_bytes(data[:FRAME_RAW // 2])
        second.write_bytes(data[FRAME_RAW // 2:])
        modes = ("single-frame", "two-frames")
        inputs = {modes[0]: [input_file], modes[1]: [first, second]}
        filters = dict.fromkeys(modes, "unfiltered")
        digest = sha256(input_file)
        if digest != "556d108061fb98cd2a13daab0f5074d58481614df7533dd092f31f332040b184":
            raise ValueError("generated stress input differs from the original fixture")
        corpus_info = {"name": "seeded low-compressibility bytes", "seed": seed,
                       "bytes": FRAME_RAW, "sha256": digest}
        scope = ("Production plaintext XZ pack and positional full verify. The same 8 MiB "
                 "is packed as one file, then as two 4 MiB files. Under the whole-brick "
                 "decoder budget the single 8 MiB frame retries to a 4 MiB XZ dictionary, "
                 "and the two-file layout splits into two data bricks because one brick "
                 "holding both 4 MiB frames would exceed 24 MiB.")
        data_bricks = {"single-frame": 1, "two-frames": 2}
    else:
        assert_corpus(corpus)
        shutil.copy2(corpus, input_file)
        assert_corpus(input_file)
        modes = MODES
        inputs = {mode: [input_file] for mode in modes}
        filters = {mode: mode for mode in modes}
        corpus_info = {"name": "m2-codec-v1 concatenated as one file", "bytes": CORPUS_SIZE,
                       "sha256": CORPUS_SHA}
        scope = ("Production plaintext XZ pack and positional full verify of the same file "
                 "with no filter and with shuffle:2 under the whole-brick decoder budget.")
        data_bricks = {"unfiltered": 2, "shuffle:2": 2}

    archives, sizes, pack_seconds = {}, {}, {}
    for mode in modes:
        archive = work / (mode.replace(":", "-") + ".pakt")
        cmd = [pakt, "pack", "-o", archive, "--plaintext", "--codec", "xz"]
        if filters[mode] != "unfiltered":
            cmd.extend(("--filter", filters[mode]))
        start = time.perf_counter()
        subprocess.run([*cmd, *inputs[mode]], cwd=ROOT, check=True)
        pack_seconds[mode] = time.perf_counter() - start
        archives[mode] = archive
        sizes[mode] = archive.stat().st_size

    rows = []
    for pair in range(1, PAIRS + 1):
        order = modes if pair % 2 else reversed(modes)
        for mode in order:
            start = time.perf_counter()
            sample = subprocess.run([probe, archives[mode]], cwd=ROOT, check=True,
                                    stdout=subprocess.PIPE)
            elapsed = time.perf_counter() - start
            row = parse_sample(sample.stdout, mode, pair, sizes[mode],
                               corpus_info["bytes"], data_bricks[mode])
            row["verify_wall_seconds"] = elapsed
            rows.append(row)

    case_key = "layout" if stress else "filter"
    if stress:
        for row in rows:
            row[case_key] = row.pop("filter")
    summary = []
    for mode in modes:
        samples = [row for row in rows if row[case_key] == mode]
        peak = [row["peak_ws_bytes"] for row in samples]
        delta = [row["delta_peak_ws_bytes"] for row in samples]
        heap_delta = [row["delta_peak_rust_heap_bytes"] for row in samples]
        summary.append({
            case_key: mode,
            "archive_bytes": sizes[mode],
            # Hash archives only after sampling, to avoid priming the file cache.
            "archive_sha256": sha256(archives[mode]),
            "runs": len(samples),
            "pack_wall_seconds": pack_seconds[mode],
            "median_verify_wall_seconds": statistics.median(row["verify_wall_seconds"] for row in samples),
            "median_peak_ws_kib": statistics.median(peak) / 1024,
            "max_peak_ws_kib": max(peak) / 1024,
            "median_delta_peak_ws_kib": statistics.median(delta) / 1024,
            "max_delta_peak_ws_kib": max(delta) / 1024,
            "median_delta_peak_rust_heap_kib": statistics.median(heap_delta) / 1024,
            "max_delta_peak_rust_heap_kib": max(heap_delta) / 1024,
            "median_delta_peak_rust_heap_by_phase_kib": {
                phase: statistics.median(row["delta_peak_rust_heap_by_phase_bytes"][phase]
                                         for row in samples) / 1024
                for phase in PHASES
            },
        })

    doc = {
        "probe": "M2-S6 Windows release plaintext full-archive verify working set",
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "platform": platform.platform(),
        "architecture": os.environ.get("PROCESSOR_ARCHITEW6432") or platform.machine(),
        "python": platform.python_version(),
        "binaries": {
            "pakt": {"name": pakt.name, "sha256": sha256(pakt)},
            "archive_rss_probe": {"name": probe.name, "sha256": sha256(probe)},
        },
        "corpus": corpus_info,
        "codec": "xz",
        "max_frame_raw": FRAME_RAW,
        "scope": scope,
        "method": ("Five alternating-order pairs; fresh release example process for every "
                   "invocation, no process warm-up or filesystem cache eviction. No in-memory "
                   "archive preload. Baseline is current process working set before archive "
                   "open; peak is lifetime high-water through successful full verification, "
                   "sampled before output. Rust heap samples count the requested sizes of "
                   "live Rust global allocations from just before archive open through verify. "
                   "Phase peaks are measured above that same baseline, including buffers live "
                   "on phase entry; repeated phases are combined by maximum. Timings are "
                   "wall-clock measurements including process startup and I/O; pack is sampled once."),
        "limits": ("Peak minus baseline is not a phase-local high-water or allocation count. "
                   "Process RSS includes startup, file I/O buffers, brick verification, codecs "
                   "and filters; excludes packing, extraction, password KDF and system page cache. "
                   "Rust heap sizes exclude allocator overhead, internal realloc transients, "
                   "stack, and allocations outside Rust's global allocator. Both are empirical "
                   "measurements for this corpus, not a worst-case bound."),
        "summary": summary,
        "runs": rows,
    }
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"Written: {out_json}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus", "--corpus-bin", type=Path,
                        default=Path(tempfile.gettempdir()) / "pakt-m2-bench" / "corpus.bin",
                        help="frozen m2-codec-v1 concatenation")
    parser.add_argument("--pakt", type=Path, default=TARGET / "release" / "pakt.exe",
                        help="prebuilt release pakt.exe")
    parser.add_argument("--probe", type=Path,
                        default=TARGET / "release" / "examples" / "archive_rss_probe.exe",
                        help="prebuilt release archive_rss_probe.exe")
    parser.add_argument("--out-json", type=Path, default=TARGET / "tmp" / "m2-s6-archive-rss.json",
                        help="output report path")
    parser.add_argument("--stress", action="store_true",
                        help="generate 8 MiB of low-compressibility input and test one vs two frames")
    args = parser.parse_args()
    if os.name != "nt":
        parser.error("this working-set probe requires Windows")
    try:
        temp_root = TARGET / "tmp"
        temp_root.mkdir(parents=True, exist_ok=True)
        corpus = None if args.stress else args.corpus.resolve(strict=True)
        with tempfile.TemporaryDirectory(prefix="m2-s6-archive-", dir=temp_root) as work:
            measure(corpus, executable(args.pakt), executable(args.probe),
                    args.out_json.resolve(), Path(work), args.stress)
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"{parser.prog}: {exc}\n")


if __name__ == "__main__":
    main()
