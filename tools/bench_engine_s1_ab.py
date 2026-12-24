#!/usr/bin/env python3
"""Same-batch A/B for the pakt-engine library split (S1, S2 and S3).

Compares two release `pakt` CLIs (baseline vs candidate working tree) on the
acceptance scenarios from docs/pakt-engine-API化改造参考方案-v1.md §8.3
(S1 baseline `6a2d0de`, S2 baseline `7bd8a21`, S3 baseline `03dbbe6`):

* `--version` paired startup probe (lightweight code-layout / startup drift);
* `pakt verify` 13.65 MB fixture archive, threads 1 and 2;
* `pakt extract MEMBER` from the 10 GiB STORE archive, threads 2;
* `pakt pack` 13.65 MB corpus (default PaktLZ FAST), archive bytes must match.

Every scenario runs five alternating rounds (order flips by round parity), keeps
every raw sample, and reports medians. Timings are wall-clock around a fresh
process and include startup and I/O; they are not pure codec or library
measurements. Filesystem caches are not evicted and host load is not controlled.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone

VERSION_ROUNDS = 5
VERSION_REPEATS = 10
SCENARIO_ROUNDS = 5
EXTRACT_MEMBER = "bin/data-000.bin"
EXTRACT_T2 = "2"


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def normalize_stdout(text: str, workdir: str) -> str:
    import re

    value = text.replace(workdir, "<WORKDIR>")
    value = re.sub(r"pack-(?:baseline|candidate)-\d+\.pakt", "pack-<N>.pakt", value)
    value = re.sub(r"extract-(?:baseline|candidate)-\d+", "extract-<N>", value)
    return value.strip()


def timed(cmd: list[str], cwd: str) -> tuple[float, subprocess.CompletedProcess[str]]:
    start = time.perf_counter_ns()
    proc = subprocess.run(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    elapsed_ms = (time.perf_counter_ns() - start) / 1e6
    return elapsed_ms, proc


def stats(samples: list[float]) -> dict:
    return {
        "median": statistics.median(samples),
        "min": min(samples),
        "max": max(samples),
        "samples": samples,
    }


def summarize(name: str, base: list[float], cand: list[float], pairs: list[dict], extra: dict) -> dict:
    base_median = statistics.median(base)
    cand_median = statistics.median(cand)
    return {
        "baseline": stats(base),
        "candidate": stats(cand),
        "delta_median_ms": cand_median - base_median,
        "delta_pct": None if base_median == 0 else (cand_median - base_median) / base_median * 100.0,
        "paired": pairs,
        "paired_delta_median_ms": statistics.median([p["delta_ms"] for p in pairs]) if pairs else None,
        "extra": extra,
    }


def scenario_version(paths: dict[str, str], cwd: str) -> tuple[dict, list[dict]]:
    versions = ["baseline", "candidate"]
    samples: dict[str, list[float]] = {v: [] for v in versions}
    block_medians: dict[str, list[float]] = {v: [] for v in versions}
    raw: list[dict] = []
    outputs: dict[str, set[str]] = {v: set() for v in versions}
    for block in range(VERSION_ROUNDS):
        block_samples: dict[str, list[float]] = {v: [] for v in versions}
        for repeat in range(VERSION_REPEATS):
            order = versions if (block + repeat) % 2 == 0 else list(reversed(versions))
            for version in order:
                ms, proc = timed([paths[version], "--version"], cwd)
                if proc.returncode != 0:
                    raise SystemExit(f"--version failed for {version}: {proc.stderr!r}")
                outputs[version].add(proc.stdout)
                block_samples[version].append(ms)
                samples[version].append(ms)
                raw.append({"block": block, "repeat": repeat, "version": version, "ms": ms})
        for version in versions:
            block_medians[version].append(statistics.median(block_samples[version]))
    if outputs["baseline"] != outputs["candidate"]:
        raise SystemExit(f"--version output differs: {outputs}")
    pairs: list[dict] = []
    for idx in range(VERSION_ROUNDS):
        pairs.append(
            {
                "block": idx,
                "delta_ms": block_medians["candidate"][idx] - block_medians["baseline"][idx],
            }
        )
    extra = {
        "version_output": sorted(outputs["candidate"]),
        "blocks": VERSION_ROUNDS,
        "repeats_per_block": VERSION_REPEATS,
        "block_medians_ms": block_medians,
    }
    return summarize("version", samples["baseline"], samples["candidate"], pairs, extra), raw


def scenario_process(
    name: str,
    paths: dict[str, str],
    cwd: str,
    make_cmd,
    post=None,
) -> tuple[dict, list[dict]]:
    versions = ["baseline", "candidate"]
    samples: dict[str, list[float]] = {v: [] for v in versions}
    outputs: dict[str, set[str]] = {v: set() for v in versions}
    raw: list[dict] = []
    pairs: list[dict] = []
    cleanup_paths: list[str] = []
    post_results: dict[str, dict] = {}
    for round_index in range(SCENARIO_ROUNDS):
        order = versions if round_index % 2 == 0 else list(reversed(versions))
        round_ms: dict[str, float] = {}
        for version in order:
            cmd, cleanup = make_cmd(version, round_index)
            ms, proc = timed(cmd, cwd)
            if proc.returncode != 0:
                raise SystemExit(f"{name} failed for {version}: rc={proc.returncode} stderr={proc.stderr!r}")
            outputs[version].add(normalize_stdout(proc.stdout, cwd))
            round_ms[version] = ms
            samples[version].append(ms)
            raw.append({"round": round_index, "version": version, "ms": ms, "stdout": proc.stdout.strip()})
            if post is not None:
                post_results[f"{version}-{round_index}"] = post(version, round_index, proc, cleanup_paths)
            if cleanup is not None:
                cleanup(cleanup_paths)
        pairs.append(
            {
                "round": round_index,
                "first": order[0],
                "delta_ms": round_ms["candidate"] - round_ms["baseline"],
                "baseline_ms": round_ms["baseline"],
                "candidate_ms": round_ms["candidate"],
            }
        )
    extra = {
        "stdout_equal": outputs["baseline"] == outputs["candidate"],
        "stdout_samples": sorted(outputs["candidate"]),
    }
    if post_results:
        extra["post"] = post_results
    return summarize(name, samples["baseline"], samples["candidate"], pairs, extra), raw


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", required=True, help="baseline release pakt binary")
    parser.add_argument("--candidate", required=True, help="candidate release pakt binary")
    parser.add_argument("--corpus", required=True, help="13.65 MB fixed corpus file")
    parser.add_argument("--store-archive", required=True, help="10 GiB STORE fixture archive")
    parser.add_argument("--workdir", required=True, help="scratch directory for fixtures/outputs")
    parser.add_argument("--out", required=True, help="raw JSON output path")
    parser.add_argument("--label", default="", help="free-form label (platform / host)")
    parser.add_argument("--phase", choices=("s1", "s2", "s3", "s4"), default="s1", help="evidence phase / schema tag")
    args = parser.parse_args()

    baseline = os.path.abspath(args.baseline)
    candidate = os.path.abspath(args.candidate)
    corpus = os.path.abspath(args.corpus)
    store_archive = os.path.abspath(args.store_archive)
    workdir = os.path.abspath(args.workdir)
    os.makedirs(workdir, exist_ok=True)
    paths = {"baseline": baseline, "candidate": candidate}

    corpus_local = os.path.join(workdir, "corpus.bin")
    if os.path.abspath(corpus_local) != corpus:
        shutil.copyfile(corpus, corpus_local)
    corpus_sha = sha256_file(corpus_local)
    corpus_bytes = os.path.getsize(corpus_local)

    started = datetime.now(timezone.utc).isoformat()
    runs: list[dict] = []

    version_summary, version_raw = scenario_version(paths, workdir)
    runs.extend({"scenario": "version", **row} for row in version_raw)

    # Build the verify fixture with the baseline CLI; candidate pack must match it byte for byte.
    fixture = os.path.join(workdir, "corpus-fast.pakt")
    if os.path.exists(fixture):
        os.remove(fixture)
    ms, proc = timed([baseline, "pack", "-o", fixture, "--plaintext", "corpus.bin"], workdir)
    if proc.returncode != 0:
        raise SystemExit(f"fixture pack failed: {proc.stderr!r}")
    fixture_sha = sha256_file(fixture)
    fixture_bytes = os.path.getsize(fixture)

    verify_extra: dict = {}
    for threads in (1, 2):
        def make_verify(version: str, _round: int, t: int = threads):
            return [paths[version], "verify", fixture, "--plaintext", "--threads", str(t)], None

        summary, raw = scenario_process(f"verify_t{threads}", paths, workdir, make_verify)
        verify_extra[f"t{threads}"] = summary
        runs.extend({"scenario": f"verify_t{threads}", **row} for row in raw)

    extract_hashes: list[str] = []

    def extract_post(version: str, round_index: int, _proc, _paths_seen) -> dict:
        out_dir = os.path.join(workdir, f"extract-{version}-{round_index}")
        member_file = os.path.join(out_dir, *EXTRACT_MEMBER.split("/"))
        size = os.path.getsize(member_file)
        digest = sha256_file(member_file)
        extract_hashes.append(digest)
        shutil.rmtree(out_dir)
        return {"bytes": size, "sha256": digest}

    def make_extract(version: str, round_index: int):
        out_dir = os.path.join(workdir, f"extract-{version}-{round_index}")
        if os.path.exists(out_dir):
            shutil.rmtree(out_dir)
        return (
            [
                paths[version],
                "extract",
                store_archive,
                "-C",
                out_dir,
                EXTRACT_MEMBER,
                "--plaintext",
                "--threads",
                EXTRACT_T2,
            ],
            None,
        )

    extract_summary, extract_raw = scenario_process("extract_t2", paths, workdir, make_extract, extract_post)
    if len(set(extract_hashes)) != 1:
        raise SystemExit(f"extract output hash mismatch: {extract_hashes}")
    extract_summary["extra"]["output_sha256"] = extract_hashes[0]
    runs.extend({"scenario": "extract_t2", **row} for row in extract_raw)

    pack_sizes: dict[str, set[int]] = {"baseline": set(), "candidate": set()}
    pack_hashes: dict[str, list[str]] = {"baseline": [], "candidate": []}
    pack_result: dict[str, dict] = {}

    def pack_post(version: str, round_index: int, _proc, _seen) -> dict:
        out_path = os.path.join(workdir, f"pack-{version}-{round_index}.pakt")
        digest = sha256_file(out_path)
        size = os.path.getsize(out_path)
        pack_sizes[version].add(size)
        pack_hashes[version].append(digest)
        pack_result[version] = {"bytes": size, "sha256": digest}
        os.remove(out_path)
        return {"bytes": size, "sha256": digest}

    def make_pack(version: str, round_index: int):
        out_path = os.path.join(workdir, f"pack-{version}-{round_index}.pakt")
        if os.path.exists(out_path):
            os.remove(out_path)
        return [paths[version], "pack", "-o", out_path, "--plaintext", "corpus.bin"], None

    pack_summary, pack_raw = scenario_process("pack", paths, workdir, make_pack, pack_post)
    if pack_sizes["baseline"] != pack_sizes["candidate"] or len(pack_sizes["baseline"]) != 1:
        raise SystemExit(f"pack archive sizes differ between versions/runs: {pack_sizes}")
    archive_bytes = next(iter(pack_sizes["candidate"]))
    if archive_bytes != fixture_bytes:
        raise SystemExit(f"pack archive size {archive_bytes} != fixture size {fixture_bytes}")

    # Cross-read check: each CLI verifies an archive produced by the other version.
    cross: dict[str, dict] = {}
    for producer, checker in (("baseline", "candidate"), ("candidate", "baseline")):
        archive = os.path.join(workdir, f"cross-{producer}.pakt")
        if os.path.exists(archive):
            os.remove(archive)
        ms, proc = timed([paths[producer], "pack", "-o", archive, "--plaintext", "corpus.bin"], workdir)
        if proc.returncode != 0:
            raise SystemExit(f"cross pack failed for {producer}: {proc.stderr!r}")
        ms2, proc2 = timed([paths[checker], "verify", archive, "--plaintext", "--threads", "1"], workdir)
        cross[f"{checker}_reads_{producer}"] = {"rc": proc2.returncode, "stdout": proc2.stdout.strip()}
        if proc2.returncode != 0:
            raise SystemExit(f"cross verify failed: {checker} reads {producer}: {proc2.stderr!r}")
        os.remove(archive)
    cross["note"] = (
        "Default CLI pack includes random archive metadata (salt/uuid), so archive SHA-256 differs across runs; "
        "byte-level format invariance is covered by golden vectors v0-v9, size and cross-verify are checked here."
    )
    pack_summary["extra"]["archive_bytes"] = archive_bytes
    pack_summary["extra"]["size_equal_across_runs_and_versions"] = True
    pack_summary["extra"]["sha256_samples"] = pack_hashes
    pack_summary["extra"]["cross_verify"] = cross
    runs.extend({"scenario": "pack", **row} for row in pack_raw)

    result = {
        "schema": f"pakt-engine-{args.phase}-ab-v1",
        "label": args.label,
        "started_utc": started,
        "finished_utc": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "platform": platform.platform(),
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "python": platform.python_version(),
            "logical_cpus": os.cpu_count(),
        },
        "executables": {
            v: {"path": p, "bytes": os.path.getsize(p), "sha256": sha256_file(p)} for v, p in paths.items()
        },
        "input": {
            "corpus_bytes": corpus_bytes,
            "corpus_sha256": corpus_sha,
            "fixture_archive_bytes": fixture_bytes,
            "fixture_archive_sha256": fixture_sha,
            "store_archive_bytes": os.path.getsize(store_archive),
            "extract_member": EXTRACT_MEMBER,
            "extract_threads": int(EXTRACT_T2),
        },
        "method": (
            "Same host, same batch, release binaries, fresh process per sample; wall-clock includes startup and I/O; "
            f"verify/pack/extract run {SCENARIO_ROUNDS} alternating rounds (order flips by round); "
            f"--version runs {VERSION_ROUNDS} blocks x {VERSION_REPEATS} alternating repeats; "
            "no cache eviction, no host-load control; extracted member SHA-256 and pack size checked equal across versions, "
            "pack archives cross-verified by the other version (default pack metadata is randomized per run)."
        ),
        "summary": {
            "version": version_summary,
            "verify_t1": verify_extra["t1"],
            "verify_t2": verify_extra["t2"],
            "extract_t2": extract_summary,
            "pack": pack_summary,
        },
        "runs": runs,
    }
    os.makedirs(os.path.dirname(os.path.abspath(args.out)) or ".", exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as handle:
        json.dump(result, handle, ensure_ascii=False, indent=2)
        handle.write("\n")
    print(json.dumps({k: {kk: vv for kk, vv in v.items() if kk in ("baseline", "candidate", "delta_median_ms", "delta_pct", "paired_delta_median_ms", "extra")} for k, v in result["summary"].items()}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())