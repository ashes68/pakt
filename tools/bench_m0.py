#!/usr/bin/env python3
"""M0 CLI benchmark on Windows: 8 MiB STORE verify/extract RSS + Argon2 64 MiB tier.

Measures each child process's peak working set via GetProcessMemoryInfo so the
RSS number is the actual OS-reported peak, not an estimate from sampling.
"""
import argparse
import ctypes
import ctypes.wintypes as wintypes
import hashlib
import json
import os
import platform
import random
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path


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


def run_measured(cmd, cwd=None):
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        start = time.perf_counter()
        proc = subprocess.Popen(cmd, cwd=cwd, stdout=out, stderr=err)
        exit_code = proc.wait()
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        counters = PROCESS_MEMORY_COUNTERS()
        counters.cb = ctypes.sizeof(counters)
        ok = PSAPI.GetProcessMemoryInfo(
            wintypes.HANDLE(int(proc._handle)),
            ctypes.byref(counters),
            counters.cb,
        )
        peak_bytes = int(counters.PeakWorkingSetSize) if ok else None
        out.seek(0)
        err.seek(0)
        stdout = out.read().decode("utf-8", "replace")
        stderr = err.read().decode("utf-8", "replace")
    if exit_code != 0 or peak_bytes is None:
        raise RuntimeError(
            f"command failed rc={exit_code} rss_ok={ok} stderr={stderr.strip()} cmd={cmd}"
        )
    return {
        "elapsed_ms": round(elapsed_ms, 3),
        "peak_rss_bytes": peak_bytes,
        "peak_rss_kib": round(peak_bytes / 1024.0, 2),
        "exit_code": exit_code,
        "stdout_last_line": stdout.strip().splitlines()[-1] if stdout.strip() else "",
    }


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def bench_category(name, make_command, runs, keep_cleanup=None):
    records = []
    # One warm-up run, not counted.
    warm = run_measured(make_command(0, warmup=True))
    warm["warmup"] = True
    records.append(warm)
    for i in range(runs):
        rec = run_measured(make_command(i + 1, warmup=False))
        rec["run"] = i + 1
        records.append(rec)
    if keep_cleanup is not None:
        keep_cleanup()
    measured = [r for r in records if not r.get("warmup")]
    return records, {
        "runs": len(measured),
        "elapsed_ms_median": round(statistics.median(r["elapsed_ms"] for r in measured), 3),
        "elapsed_ms_min": round(min(r["elapsed_ms"] for r in measured), 3),
        "elapsed_ms_max": round(max(r["elapsed_ms"] for r in measured), 3),
        "peak_rss_kib_median": round(
            statistics.median(r["peak_rss_kib"] for r in measured), 2
        ),
        "peak_rss_kib_max": round(max(r["peak_rss_kib"] for r in measured), 2),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--pakt", default=r"C:\Users\ashes68\Desktop\pakt\target\release\pakt.exe")
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--out", default=r"C:\Users\ashes68\Desktop\pakt\docs\m0-bench-raw.json")
    args = parser.parse_args()

    pakt = str(Path(args.pakt).resolve())
    work = Path(tempfile.mkdtemp(prefix="pakt-bench-"))
    results = {}
    summaries = {}
    try:
        payload = work / "payload.bin"
        payload.write_bytes(random.Random(0x50414B54).randbytes(8 * 1024 * 1024))
        hello = work / "hello.txt"
        hello.write_bytes(b"hello")
        plain_archive = work / "payload_plain.pakt"
        pw_archive = work / "payload_pw.pakt"
        hello_archive = work / "hello_pw.pakt"

        def cleanup_outputs_plain():
            if plain_archive.exists():
                plain_archive.unlink()
            for d in work.glob("extract_*"):
                shutil.rmtree(d, ignore_errors=True)

        # plain pack (warm-up output removed before each measured run)
        def cmd_plain_pack(run_id, warmup):
            plain_archive.unlink(missing_ok=True)
            return [pakt, "pack", "-o", str(plain_archive), "--plaintext", str(payload)]

        results["plain_pack_8mib"], summaries["plain_pack_8mib"] = bench_category(
            "plain_pack_8mib", cmd_plain_pack, args.runs
        )
        if not plain_archive.exists():
            raise RuntimeError("plain archive missing after pack benchmark")

        results["plain_verify_8mib"], summaries["plain_verify_8mib"] = bench_category(
            "plain_verify_8mib",
            lambda _i, warmup=False: [pakt, "verify", str(plain_archive), "--plaintext"],
            args.runs,
        )

        def cmd_plain_extract(run_id, warmup):
            outdir = work / f"extract_{'warm' if warmup else run_id}"
            shutil.rmtree(outdir, ignore_errors=True)
            outdir.mkdir()
            return [pakt, "extract", str(plain_archive), "-C", str(outdir), "--plaintext"]

        def cleanup_extract():
            for d in work.glob("extract_*"):
                shutil.rmtree(d, ignore_errors=True)

        results["plain_extract_8mib"], summaries["plain_extract_8mib"] = bench_category(
            "plain_extract_8mib", cmd_plain_extract, args.runs, keep_cleanup=cleanup_extract
        )

        # Argon2 64 MiB tier: tiny file isolates KDF cost from payload copying.
        def cmd_argon2_pack(run_id, warmup):
            hello_archive.unlink(missing_ok=True)
            return [
                pakt, "pack", "-o", str(hello_archive),
                "-p", "pakt-test-password", str(hello),
            ]

        results["argon2_pack_hello"], summaries["argon2_pack_hello"] = bench_category(
            "argon2_pack_hello", cmd_argon2_pack, args.runs
        )
        if not hello_archive.exists():
            raise RuntimeError("hello password archive missing after pack benchmark")

        results["argon2_verify_hello"], summaries["argon2_verify_hello"] = bench_category(
            "argon2_verify_hello",
            lambda _i, warmup=False: [
                pakt, "verify", str(hello_archive), "-p", "pakt-test-password",
            ],
            args.runs,
        )

        for name, summary in summaries.items():
            if "8mib" in name and "plain" in name:
                summary["throughput_mib_s_median"] = round(
                    8.0 / (summary["elapsed_ms_median"] / 1000.0), 3
                )

        meta = {
            "date_local": time.strftime("%Y-%m-%d %H:%M:%S %z"),
            "host_os": platform.platform(),
            "machine": platform.machine(),
            "python": sys.version.split()[0],
            "pakt_binary": pakt,
            "pakt_sha256": sha256_file(pakt),
            "pakt_version": subprocess.run(
                [pakt, "--version"], capture_output=True, text=True, check=True
            ).stdout.strip(),
            "runs_per_category": args.runs,
            "warmup": "1 ignored run before the 5 measured runs per category",
            "cache_state": "warm (temp workdir on system temp filesystem)",
            "input_size_bytes": payload.stat().st_size,
            "input_sha256": sha256_file(payload),
            "plain_archive_size_bytes": plain_archive.stat().st_size,
            "policy": "M0 gate applies to 8 MiB plaintext decode peak RSS <= 24576 KiB",
        }
        output = {"meta": meta, "summary": summaries, "results": results}
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(output, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(json.dumps({"meta": meta, "summary": summaries}, indent=2, ensure_ascii=False))
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()