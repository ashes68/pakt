#!/usr/bin/env python3
"""M1-S5 10 GiB corpus benchmark: pack/verify/random-extract/round-trip.

Generates the deterministic mixed corpus (tools/gen_m1_s5_corpus.py), runs the
release CLI for STORE and XZ, records wall time + OS-reported peak working set
(Windows GetProcessMemoryInfo) and random single-member extraction 5-run
medians, then deletes the temporary corpus/archives while keeping the raw JSON.
"""

import argparse
import hashlib
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gen_m1_s5_corpus import generate  # noqa: E402

if os.name == "nt":
    import ctypes
    import ctypes.wintypes as wintypes

    class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("PageFaultCount", wintypes.DWORD),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t),
            ("PeakPagefileUsage", ctypes.c_size_t),
        ]

    PSAPI = ctypes.WinDLL("psapi", use_last_error=True)
    PSAPI.GetProcessMemoryInfo.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(PROCESS_MEMORY_COUNTERS),
        wintypes.DWORD,
    ]
    PSAPI.GetProcessMemoryInfo.restype = wintypes.BOOL

MIB = 1024 * 1024


def run_measured(cmd, cwd=None):
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        start = time.perf_counter()
        proc = subprocess.Popen(cmd, cwd=cwd, stdout=out, stderr=err)
        exit_code = proc.wait()
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        peak_kib = None
        if os.name == "nt":
            counters = PROCESS_MEMORY_COUNTERS()
            counters.cb = ctypes.sizeof(counters)
            ok = PSAPI.GetProcessMemoryInfo(
                wintypes.HANDLE(int(proc._handle)),
                ctypes.byref(counters),
                counters.cb,
            )
            if ok:
                peak_kib = round(int(counters.PeakWorkingSetSize) / 1024.0, 2)
        out.seek(0)
        err.seek(0)
        stdout = out.read().decode("utf-8", "replace")
        stderr = err.read().decode("utf-8", "replace")
    if exit_code != 0:
        raise RuntimeError(
            f"command failed rc={exit_code} stderr={stderr.strip()} cmd={cmd}"
        )
    lines = stdout.strip().splitlines()
    return {
        "elapsed_ms": round(elapsed_ms, 3),
        "peak_rss_kib": peak_kib,
        "exit_code": exit_code,
        "stdout_last_line": lines[-1] if lines else "",
        "stdout": stdout.strip(),
    }


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(4 * MIB), b""):
            h.update(chunk)
    return h.hexdigest()


def compare_tree(root: Path, manifest: dict) -> dict:
    expected = {f["path"]: f for f in manifest["files"]}
    actual_files = []
    actual_total = 0
    aggregate_hasher = hashlib.sha256()
    for p in sorted(root.rglob("*")):
        if p.is_file():
            rel = p.relative_to(root).as_posix()
            size = p.stat().st_size
            digest = sha256_file(p)
            actual_files.append((rel, size, digest))
    actual_set = {rel for rel, _, _ in actual_files}
    expected_set = set(expected)
    missing = sorted(expected_set - actual_set)
    extra = sorted(actual_set - expected_set)
    mismatches = []
    for rel, size, digest in actual_files:
        if rel in expected:
            exp = expected[rel]
            if size != exp["size"] or digest != exp["sha256"]:
                mismatches.append(
                    {"path": rel, "expected_size": exp["size"], "actual_size": size,
                     "expected_sha256": exp["sha256"], "actual_sha256": digest}
                )
            actual_total += size
            aggregate_hasher.update(f"{rel}\t{size}\t{digest}\n".encode("utf-8"))
    actual_aggregate = aggregate_hasher.hexdigest()
    return {
        "files_expected": len(expected),
        "files_actual": len(actual_files),
        "total_bytes": actual_total,
        "missing": missing[:10],
        "extra": extra[:10],
        "mismatches": mismatches[:10],
        "aggregate_sha256": actual_aggregate,
        "matches_corpus": (
            not missing and not extra and not mismatches
            and actual_aggregate == manifest["aggregate_sha256"]
        ),
    }


def parse_kv(text: str) -> dict:
    result = {}
    for line in text.splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            result[key.strip()] = value.strip()
    return result


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pakt", required=True)
    parser.add_argument("--out-json", required=True)
    parser.add_argument("--workdir", default=None)
    parser.add_argument("--seed", type=int, default=20261222)
    parser.add_argument("--random-runs", type=int, default=5)
    parser.add_argument("--codecs", default="store,xz")
    parser.add_argument("--keep-temp", action="store_true")
    parser.add_argument("--mem-evidence", default=None)
    args = parser.parse_args()

    pakt = str(Path(args.pakt).resolve())
    codecs = [c.strip() for c in args.codecs.split(",") if c.strip()]
    work = Path(args.workdir) if args.workdir else Path(tempfile.mkdtemp(prefix="pakt-m1-s5-"))
    work.mkdir(parents=True, exist_ok=True)
    corpus_root = work / "corpus"
    manifest_path = work / "corpus-manifest.json"

    def log(msg: str) -> None:
        print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)

    try:
        log(f"building corpus at {corpus_root}")
        corpus = generate(corpus_root, args.seed)
        manifest_path.write_text(json.dumps(corpus), encoding="utf-8")
        log(
            f"corpus ready: {corpus['file_count']} files, {corpus['total_bytes']} bytes, "
            f"aggregate {corpus['aggregate_sha256']} ({corpus['generation_seconds']}s)"
        )

        results = {}
        probe_members = [f"probe/p{i}.txt" for i in range(5)]
        # Pack each top-level category directory as its own input root so
        # archive paths (logs/..., json/..., probe/...) match the corpus
        # manifest and the random-access member names without a "corpus/" prefix.
        pack_inputs = sorted(str(p) for p in corpus_root.iterdir() if p.is_dir())
        for codec in codecs:
            archive = work / f"corpus-{codec}.pakt"
            out_full = work / f"extract-full-{codec}"
            shutil.rmtree(out_full, ignore_errors=True)
            archive.unlink(missing_ok=True)
            log(f"[{codec}] pack start")
            pack_cmd = [
                pakt, "pack", "-o", str(archive), "--plaintext", "--codec", codec,
                *pack_inputs,
            ]
            pack = run_measured(pack_cmd)
            log(f"[{codec}] pack done {pack['elapsed_ms']} ms -> {archive.stat().st_size} bytes")
            inspect = run_measured([pakt, "inspect", str(archive), "--all-fields"])
            inspect_fields = parse_kv(inspect["stdout"])
            log(f"[{codec}] verify start")
            verify = run_measured([pakt, "verify", str(archive), "--plaintext"])
            log(f"[{codec}] verify done {verify['elapsed_ms']} ms: {verify['stdout_last_line']}")

            # Warm-up random extraction (not counted), then 5 measured runs.
            warm_dir = work / f"probe-{codec}-warm"
            shutil.rmtree(warm_dir, ignore_errors=True)
            warm_cmd = [
                pakt, "extract", str(archive), "-C", str(warm_dir), "--plaintext",
                probe_members[0],
            ]
            warm = run_measured(warm_cmd)
            extracted_warm = warm_dir / probe_members[0]
            warm_ok = (
                extracted_warm.is_file()
                and extracted_warm.stat().st_size == 64 * 1024
                and sha256_file(extracted_warm) == sha256_file(corpus_root / probe_members[0])
            )
            shutil.rmtree(warm_dir, ignore_errors=True)
            samples = []
            for i in range(args.random_runs):
                member = probe_members[i % len(probe_members)]
                outdir = work / f"probe-{codec}-{i}"
                shutil.rmtree(outdir, ignore_errors=True)
                cmd = [
                    pakt, "extract", str(archive), "-C", str(outdir), "--plaintext", member,
                ]
                rec = run_measured(cmd)
                extracted = outdir / member
                ok = (
                    extracted.is_file()
                    and extracted.stat().st_size == (corpus_root / member).stat().st_size
                    and sha256_file(extracted) == sha256_file(corpus_root / member)
                )
                samples.append(
                    {
                        "run": i + 1,
                        "member": member,
                        "elapsed_ms": rec["elapsed_ms"],
                        "peak_rss_kib": rec["peak_rss_kib"],
                        "output_bytes": extracted.stat().st_size if extracted.is_file() else None,
                        "output_verified": ok,
                    }
                )
                shutil.rmtree(outdir, ignore_errors=True)
            if not all(s["output_verified"] for s in samples):
                raise RuntimeError(f"[{codec}] random extraction output mismatch")
            times = [s["elapsed_ms"] for s in samples]
            median_ms = round(statistics.median(times), 3)
            random_extract = {
                "method": (
                    "wall-clock around CLI subprocess (includes process startup, archive read, "
                    "single-file write/fsync); 1 uncounted warm-up then 5 measured runs rotating "
                    "probe/p0..p4.txt; warm OS page cache; plaintext archive"
                ),
                "warmup": {
                    "member": probe_members[0],
                    "elapsed_ms": warm["elapsed_ms"],
                    "peak_rss_kib": warm["peak_rss_kib"],
                    "output_verified": warm_ok,
                },
                "runs": len(samples),
                "samples": samples,
                "median_ms": median_ms,
                "min_ms": round(min(times), 3),
                "max_ms": round(max(times), 3),
                "target_ms": 100,
                "within_target": median_ms < 100.0,
            }
            log(f"[{codec}] random extract median {median_ms} ms (target <100 ms)")

            log(f"[{codec}] full extract start")
            out_full.mkdir(parents=True, exist_ok=True)
            roundtrip = run_measured(
                [pakt, "extract", str(archive), "-C", str(out_full), "--plaintext"]
            )
            cmp_result = compare_tree(out_full, corpus)
            log(
                f"[{codec}] full extract done {roundtrip['elapsed_ms']} ms, "
                f"matches={cmp_result['matches_corpus']}"
            )
            if not cmp_result["matches_corpus"]:
                raise RuntimeError(f"[{codec}] round-trip mismatch: {cmp_result}")
            # Clean big temporary artifacts before the next codec.
            archive_bytes = archive.stat().st_size
            archive.unlink(missing_ok=True)
            shutil.rmtree(out_full, ignore_errors=True)
            results[codec] = {
                "codec": codec,
                "archive_bytes": archive_bytes,
                "pack": pack,
                "inspect_fields": {
                    k: inspect_fields.get(k)
                    for k in (
                        "file_len", "total_bricks", "manifest_brick",
                        "manifest_brick_count", "max_decoder_mem_kib",
                        "max_frame_raw", "generation", "merkle_root", "used_mirror",
                    )
                },
                "verify": verify,
                "random_extract": random_extract,
                "roundtrip": {
                    "extract": roundtrip,
                    "comparison": cmp_result,
                },
            }

        corpus_brief = {k: v for k, v in corpus.items() if k != "files"}
        corpus_brief["manifest_path_during_run"] = "temp workdir/corpus-manifest.json (deleted)"
        evidence = {
            "schema": "pakt-m1-s5-bench-v1",
            "date": time.strftime("%Y-%m-%d %H:%M:%S %z"),
            "pakt": {"path_basename": Path(pakt).name, "mode": "release build"},
            "environment": {
                "os": f"{platform.system()} {platform.release()} ({platform.version()})",
                "python": platform.python_version(),
                "processor": os.environ.get("PROCESSOR_IDENTIFIER", platform.processor()),
                "filesystem": "local system-drive NTFS, temporary work directory (same volume as C:)",
                "cache_policy": (
                    "STORE/XZ pack and verify run once each over the 10 GiB corpus; "
                    "random-extraction samples use warm page cache; timings include CLI "
                    "startup and output fsync; full extract includes its internal full verify pass"
                ),
                "peak_rss_source": (
                    "Windows GetProcessMemoryInfo PeakWorkingSetSize per child process"
                    if os.name == "nt" else "unavailable on this platform"
                ),
            },
            "corpus": corpus_brief,
            "codecs": results,
            "temp_cleanup": "corpus, archives and extracted trees deleted after evidence capture",
        }
        if args.mem_evidence and Path(args.mem_evidence).exists():
            mem = json.loads(Path(args.mem_evidence).read_text(encoding="utf-8"))
            evidence["decoder_working_set_reference"] = {
                "source": str(args.mem_evidence).replace("\\", "/"),
                "declared_max_decoder_mem_kib": mem.get("local_declared_max_decoder_mem_kib"),
                "summary": mem.get("summary"),
                "note": (
                    "Frame decoder delta-peak was measured with the dedicated mem_probe "
                    "example in M1-S4; this file records it as reference. CLI peak RSS "
                    "in codecs.*.verify/roundtrip is the whole-process working set."
                ),
            }
        out = Path(args.out_json)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(evidence, indent=2, ensure_ascii=False), encoding="utf-8")
        log(f"wrote {out}")
    finally:
        if not args.keep_temp:
            shutil.rmtree(work, ignore_errors=True)
            log(f"removed temp workdir {work}")
        else:
            log(f"kept temp workdir {work}")


if __name__ == "__main__":
    main()