#!/usr/bin/env python3
"""A/B plaintext STORE with and without --content-hash on the frozen 10 GiB corpus.

PowerShell (Python 3.9+): py -3 tools/bench_m2_s6_hash_large.py --out-json hash-large.json
No build is performed. Allow roughly 30 GiB plus overhead on the work volume,
or 20 GiB plus overhead when reusing a corpus with --corpus-root.
"""

import argparse
import hashlib
import json
import os
import platform
import stat
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path


TOOLS = Path(__file__).resolve().parent
GENERATOR = TOOLS / "gen_m1_s5_corpus.py"
RELEASE_PAKT = TOOLS.parent / "target" / "release" / "pakt.exe"
SEED = 20261222
FROZEN_BYTES = 10737745920
FROZEN_SHA256 = "77abad6f14fa02725fcf1cb5ebe0d080412f57196af3ab43be7a2b6e668487d8"
CATEGORIES = ("bin", "json", "logs", "probe", "random", "zeros")
MEMBERS = tuple(f"probe/p{i}.txt" for i in range(5))
VARIANTS = ("off", "on")


def elapsed_ms(start_ns):
    return (time.perf_counter_ns() - start_ns) / 1_000_000


def run_cli(args):
    command = [str(arg) for arg in args]
    start = time.perf_counter_ns()
    proc = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True)
    duration = elapsed_ms(start)
    stdout = proc.stdout.decode("utf-8", errors="replace").strip()
    if proc.returncode:
        stderr = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(
            f"exit {proc.returncode} from {subprocess.list2cmdline(command)}\n{stderr or stdout}"
        )
    return {"command": command, "elapsed_ms": duration, "exit_code": proc.returncode}, stdout


def check_entry(path, predicate):
    meta = path.lstat()
    if not predicate(meta.st_mode) or (
        getattr(meta, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise RuntimeError(f"unexpected corpus entry (type or reparse point): {path}")
    return meta


def fingerprint_external(root):
    # Match the generator's sorted paths and aggregate definition. Require the
    # same flat category layout, including no additional links/directories.
    categories = sorted(root.iterdir())
    if tuple(path.name for path in categories) != CATEGORIES:
        raise RuntimeError(f"unexpected corpus categories under {root}: {categories}")
    aggregate = hashlib.sha256()
    total = count = 0
    for directory in categories:
        check_entry(directory, stat.S_ISDIR)
        for path in sorted(directory.iterdir()):
            size = check_entry(path, stat.S_ISREG).st_size
            digest = hashlib.sha256()
            with path.open("rb") as source:
                for block in iter(lambda: source.read(4 * 1024 * 1024), b""):
                    digest.update(block)
            rel = path.relative_to(root).as_posix()
            aggregate.update(f"{rel}\t{size}\t{digest.hexdigest()}\n".encode("utf-8"))
            total += size
            count += 1
    return {"aggregate_sha256": aggregate.hexdigest(), "total_bytes": total, "file_count": count}


def get_corpus(work, external):
    start = time.perf_counter_ns()
    if external is None:
        root = work / "corpus"
        manifest = work / "corpus-manifest.json"
        run_cli([sys.executable, GENERATOR, "--root", root, "--manifest", manifest, "--seed", SEED])
        generated = json.loads(manifest.read_text(encoding="utf-8"))
        keys = ("aggregate_sha256", "total_bytes", "file_count")
        fingerprint = {key: generated[key] for key in keys}
    else:
        root = external
        fingerprint = fingerprint_external(root)
    if (fingerprint["total_bytes"], fingerprint["aggregate_sha256"]) != (FROZEN_BYTES, FROZEN_SHA256):
        raise RuntimeError(
            f"corpus does not match frozen {FROZEN_BYTES} bytes / {FROZEN_SHA256}: {fingerprint}"
        )
    return root, {
        **fingerprint,
        "source": "generated" if external is None else "external (independently rehashed)",
        "frozen_seed": SEED,
        "preflight_ms": elapsed_ms(start),
    }


def check_member(destination, member, expected):
    # Compare case-sensitive relative names as well as contents, even on a
    # case-insensitive filesystem. No other extracted entries are allowed.
    observed = sorted(path.relative_to(destination).as_posix() for path in destination.rglob("*"))
    if observed != ["probe", member] or not (destination / "probe").is_dir():
        raise RuntimeError(f"{member}: wrong extraction paths: {observed}")
    output = destination / member
    if not output.is_file() or output.stat().st_size != len(expected) or output.read_bytes() != expected:
        raise RuntimeError(f"{member}: extracted bytes differ from the frozen corpus at {output}")
    return len(expected)


def benchmark(pakt, work, external):
    _, help_text = run_cli([pakt, "pack", "--help"])
    if "--content-hash" not in help_text or "--no-content-hash" not in help_text:
        raise RuntimeError(f"{pakt} does not advertise content_hash options")
    _, version = run_cli([pakt, "--version"])
    print("Checking frozen corpus (generating one if not supplied)...", flush=True)
    root, corpus = get_corpus(work, external)
    expected = {member: (root / member).read_bytes() for member in MEMBERS}
    archives = {variant: work / f"hash-{variant}.pakt" for variant in VARIANTS}
    results = {}
    for variant, archive in archives.items():
        print(f"Packing STORE content_hash={variant}...", flush=True)
        enabled = variant == "on"
        # D-M2-09 makes hashes the default; the off arm now opts out explicitly.
        options = [] if enabled else ["--no-content-hash"]
        pack, _ = run_cli([
            pakt, "pack", "-o", archive, "--plaintext", "--codec", "store", *options,
            *(root / category for category in CATEGORIES),
        ])
        results[variant] = {
            "content_hash": enabled, "archive_bytes": archive.stat().st_size, "pack": pack,
            "verify": {"samples": []}, "member_extract": {"samples": []},
        }

    sequence = 0
    for index, member in enumerate(MEMBERS):
        round_number = index + 1
        order = VARIANTS if index % 2 == 0 else VARIANTS[::-1]
        print(f"Round {round_number}/{len(MEMBERS)}: {', '.join(order)} ({member})", flush=True)
        for variant in order:
            sample, stdout = run_cli([pakt, "verify", archives[variant], "--plaintext"])
            if stdout.splitlines()[:1] != ["OK"]:
                raise RuntimeError(f"verify {variant} did not report OK")
            sequence += 1
            results[variant]["verify"]["samples"].append(
                {**sample, "round": round_number, "sequence": sequence, "status": "OK"}
            )
        for variant in order:
            destination = work / f"member-{round_number}-{variant}"
            sample, _ = run_cli([
                pakt, "extract", archives[variant], "-C", destination, "--plaintext", member,
            ])
            sequence += 1
            results[variant]["member_extract"]["samples"].append({
                **sample, "round": round_number, "sequence": sequence, "member": member,
                "output_bytes": check_member(destination, member, expected[member]),
                "output_verified": True,
            })

    for result in results.values():
        for operation in ("verify", "member_extract"):
            measurement = result[operation]
            measurement["median_ms"] = statistics.median(s["elapsed_ms"] for s in measurement["samples"])

    return {
        "schema": "pakt-m2-s6-hash-large-v1",
        "date": time.strftime("%Y-%m-%d %H:%M:%S %z"),
        "pakt": {"path": str(pakt), "version": version},
        "environment": {
            "os": platform.platform(), "python": platform.python_version(),
            "processor": os.environ.get("PROCESSOR_IDENTIFIER") or platform.processor(),
            "work_volume": work.anchor,
        },
        "corpus": corpus,
        "method": {
            "pack": "Plaintext STORE, one pack per variant, off then on; archives reused.",
            "sampling": (
                "Five serial paired rounds: both verifies, then both single-member extracts. "
                "Off/on order reverses each round; off goes first in three rounds and on in two. "
                "Both extracts in a round target the same probe/p0..p4.txt in a fresh directory."
            ),
            "timing": (
                "Wall time includes CLI startup, stdout/stderr capture, archive I/O, and any output "
                "writes/sync; corpus checking and post-extract path/byte comparisons are excluded."
            ),
            "limits": (
                "No warm-up or cache flushing; preflight, prior packs and samples can affect OS "
                "cache. Pack times are single observations in fixed order. Results are local "
                "CLI timings, not isolated hash cost. No full-tree extraction or memory measurement. "
                "Keep an external corpus unchanged."
            ),
        },
        "variants": results,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--pakt", type=Path, default=RELEASE_PAKT, help="existing release pakt.exe")
    parser.add_argument("--out-json", type=Path, required=True, help="new persistent JSON report")
    parser.add_argument("--workdir", type=Path, help="existing parent for the cleaned-up temporary directory")
    parser.add_argument("--corpus-root", type=Path, help="existing frozen corpus, read-only")
    args = parser.parse_args()
    pakt = args.pakt.resolve()
    out = args.out_json.resolve()
    external = args.corpus_root.resolve() if args.corpus_root is not None else None
    parent = (args.workdir or Path(tempfile.gettempdir())).resolve()
    if not pakt.is_file():
        parser.error(f"existing release executable not found: {pakt}")
    if out.exists():
        parser.error(f"report already exists: {out}")
    if not parent.is_dir():
        parser.error(f"workdir must be an existing directory: {parent}")
    if external is not None:
        if not external.is_dir():
            parser.error(f"corpus-root must be an existing directory: {external}")
        if out.is_relative_to(external) or parent.is_relative_to(external):
            parser.error("report and temporary workdir must be outside the read-only external corpus")
    try:
        with tempfile.TemporaryDirectory(prefix="pakt-hash-large-", dir=parent) as work:
            evidence = benchmark(pakt, Path(work), external)
        out.parent.mkdir(parents=True, exist_ok=True)
        with out.open("x", encoding="utf-8") as report:
            json.dump(evidence, report, indent=2, ensure_ascii=False)
            report.write("\n")
    except (OSError, RuntimeError, ValueError) as exc:
        parser.exit(1, f"benchmark failed: {exc}\n")
    print(f"Wrote {out}")


if __name__ == "__main__":
    main()
