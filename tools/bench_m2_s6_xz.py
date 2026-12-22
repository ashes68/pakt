#!/usr/bin/env python3
"""Reproduce the M2-S6 codec-only XZ experiment (Python 3.10+, stdlib)."""

import argparse
import datetime
import hashlib
import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs/bench-results/m2"
MANIFEST = DOCS / "corpus-manifest.json"
BASELINE = DOCS / "7z-baseline-mx9.json"
OUT = DOCS / "m2-s6-xz-experiment.json"
FRAME = 8 * 1024 * 1024
RUNS = 5


def run(*cmd):
    return subprocess.check_output(cmd, cwd=ROOT, text=True).strip()


def prepare_corpus(work, frozen, corpus_bin):
    concat = work / "corpus.bin"
    if corpus_bin is None:
        generated = work / "manifest.json"
        run(sys.executable, ROOT / "tools/gen_m2_codec_corpus.py", "--output", work / "corpus",
            "--manifest", generated, "--concat-out", concat)
        actual = concat.read_bytes()
    else:
        actual = corpus_bin.read_bytes()
        concat.write_bytes(actual)
    off = 0
    for row in frozen["files"]:
        end = off + row["size"]
        if hashlib.sha256(actual[off:end]).hexdigest() != row["sha256"]:
            raise ValueError(f"frozen file hash mismatch: {row['path']}; "
                             "provide the exact frozen concatenation via --corpus-bin")
        off = end
    digest = hashlib.sha256(actual).hexdigest()
    if (len(actual), digest) != (frozen["total_bytes"], frozen["aggregate_sha256"]):
        raise ValueError("concatenated corpus SHA-256 or length mismatch")
    return concat, digest


def vli(data, off):
    value = 0
    for shift in range(0, 63, 7):
        byte = data[off]
        off += 1
        value |= (byte & 127) << shift
        if byte < 128:
            return value, off
    raise ValueError("invalid XZ VLI")


def xz_layout(path, expected_dict, raw_len):
    """Check the layout emitted by this writer, not arbitrary XZ streams."""
    data = path.read_bytes()
    if data[:8] != b"\xfd7zXZ\0\0\x04" or data[-4:] != b"\0\x04YZ":
        raise ValueError("expected XZ stream with CRC64")
    footer = len(data) - 12
    index_len = (int.from_bytes(data[-8:-4], "little") + 1) * 4
    index = footer - index_len
    if index <= 12 or data[index:index + 2] != b"\0\x01":
        raise ValueError("expected exactly one XZ block")
    unpadded, off = vli(data, index + 2)
    uncompressed, _ = vli(data, off)
    if uncompressed != raw_len or 12 + ((unpadded + 3) & ~3) != index:
        raise ValueError("inconsistent XZ block size")
    # No optional size fields and exactly one LZMA2 filter with one property byte.
    if data[13:16] != b"\0\x21\x01":
        raise ValueError("expected a single LZMA2 filter")
    prop = data[16]
    if prop > 39 or ((2 | (prop & 1)) << (prop // 2 + 11)) != expected_dict:
        raise ValueError("LZMA2 property differs from requested dictionary")
    return {"xz_blocks": 1, "xz_check": "CRC64", "lzma2_dict_bytes": expected_dict,
            "xz_sha256": hashlib.sha256(data).hexdigest()}


def rss_samples(probe, path, raw_len):
    samples = []
    for _ in range(RUNS):
        kind, *values = run(probe, "rss", path, str(raw_len)).split()
        before, peak_before, after, peak_after = map(int, values)
        if kind != "RSS" or not (0 < before <= peak_before <= peak_after and 0 < after <= peak_after):
            raise ValueError("invalid Win32 working-set sample")
        samples.append({"working_set_before_bytes": before, "peak_before_bytes": peak_before,
                        "working_set_after_bytes": after, "peak_after_bytes": peak_after,
                        "lifetime_peak_increase_bytes": peak_after - peak_before,
                        "peak_minus_baseline_bytes": peak_after - before})
    return {"samples": samples,
            "median_peak_bytes": statistics.median(s["peak_after_bytes"] for s in samples),
            "median_peak_minus_baseline_bytes": statistics.median(
                s["peak_minus_baseline_bytes"] for s in samples)}


def bench(probe, concat, work, raw_bytes, mib, baseline):
    frames = work / f"dict-{mib}"
    frames.mkdir()
    rows, timings = [], []
    for line in run(probe, "bench", concat, frames, str(mib)).splitlines():
        kind, *values = line.split()
        if kind == "FRAME":
            index, raw_len, encoded_len, encode_ns = map(int, values)
            path = frames / f"{index}.xz"
            if (index != len(rows) or raw_len != min(FRAME, raw_bytes - index * FRAME)
                    or raw_len <= 0 or encoded_len != path.stat().st_size):
                raise ValueError(f"unexpected FRAME: {line}")
            rows.append({"index": index, "raw_bytes": raw_len, "compressed_bytes": encoded_len,
                         "encode_ns": encode_ns, **xz_layout(path, mib * 1024 * 1024, raw_len)})
        elif kind == "RUN":
            run_index, ns = map(int, values)
            if run_index != len(timings) + 1 or ns <= 0:
                raise ValueError(f"unexpected RUN: {line}")
            timings.append(ns)
        else:
            raise ValueError(f"unexpected probe output: {line}")
    if len(timings) != RUNS or sum(row["raw_bytes"] for row in rows) != raw_bytes:
        raise ValueError("incomplete probe samples")
    for row in rows:
        row["rss"] = (rss_samples(probe, frames / f"{row['index']}.xz", row["raw_bytes"])
                      if os.name == "nt" else None)
    total = sum(row["compressed_bytes"] for row in rows)
    median_ns = statistics.median(timings)
    return {"dict_mib": mib, "frames": rows, "compressed_bytes": total,
            "compressed_to_raw_ratio": total / raw_bytes,
            "codec_bytes_to_frozen_7z_archive_ratio": total / baseline,
            "encode_total_ns": sum(row["encode_ns"] for row in rows),
            "hot_decode_ns": timings, "hot_decode_median_ns": median_ns,
            "hot_decode_median_decimal_mb_s": raw_bytes * 1000 / median_ns,
            "byte_for_byte_verified_every_run": True}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    executable = "xz_dict_probe.exe" if os.name == "nt" else "xz_dict_probe"
    ap.add_argument("--probe", type=Path, default=ROOT / "target/release/examples" / executable)
    ap.add_argument("--out-json", type=Path, default=OUT)
    ap.add_argument("--corpus-bin", type=Path,
                    help="reuse a frozen concatenation after per-file and aggregate hash checks")
    args = ap.parse_args()
    frozen = json.loads(MANIFEST.read_text(encoding="utf-8"))
    baseline = json.loads(BASELINE.read_text(encoding="utf-8"))
    raw_bytes = frozen["total_bytes"]
    if ((baseline["corpus_aggregate_sha256"], baseline["corpus_total_bytes"])
            != (frozen["aggregate_sha256"], raw_bytes) or baseline["archive_size_bytes"] <= 0):
        raise ValueError("7-Zip reference does not match frozen corpus")
    probe = args.probe.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="pakt-m2-s6-xz-") as temp:
        work = Path(temp)
        concat, digest = prepare_corpus(work, frozen, args.corpus_bin)
        dicts = [bench(probe, concat, work, raw_bytes, mib, baseline["archive_size_bytes"])
                 for mib in (8, 16, 32)]
    result = {
        "schema": "pakt-m2-s6-xz-experiment-v1", "codec_only": True,
        "measured_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "environment": {"platform": platform.platform(), "machine": platform.machine(),
                        "processor": platform.processor() or None,
                        "rustc": run("rustc", "--version"), "python": platform.python_version(),
                        "git_head": run("git", "rev-parse", "HEAD"),
                        "git_dirty": bool(run("git", "status", "--porcelain")),
                        "probe_sha256": hashlib.sha256(probe.read_bytes()).hexdigest()},
        "build_command": "cargo build --release --locked --offline -p pakt-cli --example xz_dict_probe",
        "run_command": ("python tools/bench_m2_s6_xz.py --corpus-bin <verified-frozen-corpus.bin>"
                        if args.corpus_bin is not None else "python tools/bench_m2_s6_xz.py"),
        "corpus": {"manifest": MANIFEST.relative_to(ROOT).as_posix(),
                   "source": "supplied concatenation" if args.corpus_bin is not None else "generated",
                   "version": frozen["corpus_version"], "total_bytes": raw_bytes,
                   "files_verified": len(frozen["files"]), "aggregate_sha256": digest,
                   "expected_aggregate_sha256": frozen["aggregate_sha256"]},
        "configuration": {"codec": "lzma-rust2 =0.27.0", "preset": 6, "check": "CRC64",
                          "blocks_per_frame": 1, "max_raw_frame_bytes": FRAME,
                          "warmups": 1, "timed_decode_runs": RUNS,
                          "rss_runs_per_frame": RUNS if os.name == "nt" else 0},
        "timing_scope": "In-memory XZ decoder setup, allocation, decode and finish; excludes input I/O, byte comparison, and dropping the output. One process per dictionary, frame times summed per run.",
        "rss_scope": ("Win32 process working set (resident bytes). Fresh process per frame/sample; encoded input preloaded before baseline, no original input or encoder in child. Kernel lifetime peak captured before and after decode with output retained; includes startup, and post-minus-baseline is an estimate, not a resettable phase peak."
                      if os.name == "nt" else None),
        "seven_zip_reference": {"file": BASELINE.relative_to(ROOT).as_posix(),
                                "archive_size_bytes": baseline["archive_size_bytes"],
                                "command": baseline["command"]},
        "dictionaries": dicts,
        "limitations": ["Codec only: excludes Pakt archive overhead, filtering/competition, budget preflight and full CLI process RSS. The ratio compares XZ stream bytes with a full single-block 7-Zip archive and is not an end-to-end gate result.",
                        "Independent frames have no history beyond 8 MiB; this does not test larger frames or solid cross-frame history.",
                        "One frozen corpus and one machine; encode time is one descriptive sample per frame."]
                        + ([] if os.name == "nt" else ["RSS unavailable off Windows."]),
    }
    args.out_json.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"Verified {digest}; wrote {args.out_json}")


if __name__ == "__main__":
    main()
