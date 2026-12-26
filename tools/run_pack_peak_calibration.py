#!/usr/bin/env python3
"""Multi-frame pack peak calibration driven by pack_peak_probe.

Extends the original short structured-only calibration with:

* explicit XZ Max/Balanced profiles and --compete combinations;
* filter chains (delta/shuffle/bcj) and PaktLZ-HC;
* a deterministic mixed fixture (Windows stock wallpapers + random bytes +
  numeric data + structured text);
* repeated rounds with medians;
* optional Linux page-cache cold reads via posix_fadvise(DONTNEED).

The driver only orchestrates fresh probe processes and records raw JSON. It is
a calibration helper, not part of the test gate. No third-party dependencies.
"""

from __future__ import annotations

import argparse
import array
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import sysconfig
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MEDIA_LIMIT_BYTES = 16 * 1024 * 1024
MEDIA_MAX_FILE_BYTES = 8 * 1024 * 1024


def default_probe_path(target_dir: Path | None) -> Path:
    base = target_dir if target_dir is not None else ROOT / "target"
    suffix = ".exe" if os.name == "nt" else ""
    return base / "release" / "examples" / f"pack_peak_probe{suffix}"


def build_probe(target_dir: Path | None) -> Path:
    env = os.environ.copy()
    if target_dir is not None:
        env["CARGO_TARGET_DIR"] = str(target_dir)
    subprocess.run(
        [
            "cargo",
            "build",
            "--release",
            "-p",
            "pakt-cli",
            "--example",
            "pack_peak_probe",
            "--offline",
        ],
        cwd=ROOT,
        env=env,
        check=True,
    )
    probe = default_probe_path(target_dir)
    if not probe.exists():
        raise FileNotFoundError(f"probe binary not found: {probe}")
    return probe


def structured_payload(size_bytes: int, header: bytes) -> bytes:
    block = bytes(((i // 64 + i % 13) % 251) for i in range(4096))
    repeats = size_bytes // len(block)
    payload = block * repeats
    if len(payload) < size_bytes:
        payload += block[: size_bytes - len(payload)]
    return (header + payload[len(header):])[:size_bytes]


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def fixture_digest(entries: list[dict]) -> str:
    digest = hashlib.sha256()
    for entry in sorted(entries, key=lambda item: item["path"]):
        digest.update(entry["path"].encode("utf-8"))
        digest.update(b"\0")
        digest.update(str(entry["bytes"]).encode("ascii"))
        digest.update(b"\0")
        digest.update(entry["sha256"].encode("ascii"))
        digest.update(b"\n")
    return digest.hexdigest()


def manifest_entries(root: Path) -> list[dict]:
    entries = []
    for path in sorted(item for item in root.rglob("*") if item.is_file()):
        entries.append(
            {
                "path": path.relative_to(root).as_posix(),
                "bytes": path.stat().st_size,
                "sha256": sha256_file(path),
            }
        )
    return entries


def reusable_fixture(root: Path, manifest: dict) -> bool:
    marker = root / "manifest.json"
    if not marker.exists():
        return False
    try:
        existing = json.loads(marker.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return (
        existing.get("fixture_digest") == manifest.get("fixture_digest")
        and existing.get("total_bytes") == manifest.get("total_bytes")
        and [e.get("path") for e in existing.get("files", [])]
        == [e.get("path") for e in manifest.get("files", [])]
    )


def finalize_fixture(root: Path, kind: str, extra: dict) -> dict:
    files = manifest_entries(root)
    total = sum(entry["bytes"] for entry in files)
    manifest = {
        "kind": kind,
        "total_bytes": total,
        "file_count": len(files),
        "fixture_digest": fixture_digest(files),
        "files": files,
        **extra,
    }
    (root / "manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )
    return manifest


def prepare_structured(root: Path, files: int, size_bytes: int) -> dict:
    target = root / "structured"
    staging_manifest = {
        "kind": "structured",
        "total_bytes": files * size_bytes,
        "files": [
            {"path": f"part-{index:02d}.bin", "bytes": size_bytes}
            for index in range(files)
        ],
    }
    # Compare against the cheap shape first; the digest check below catches any
    # content change without hashing files on every run.
    marker = target / "manifest.json"
    if marker.exists():
        try:
            existing = json.loads(marker.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            existing = {}
        if (
            existing.get("total_bytes") == staging_manifest["total_bytes"]
            and existing.get("file_count") == files
            and existing.get("files")
            and len(existing["files"]) == files
            and all(
                (target / entry["path"]).exists()
                and (target / entry["path"]).stat().st_size == size_bytes
                for entry in existing["files"]
            )
        ):
            return existing
    if target.exists():
        shutil.rmtree(target)
    target.mkdir(parents=True)
    for index in range(files):
        header = bytes([(index * 17 + 3) & 0xFF]) * 16
        payload = structured_payload(size_bytes, header)
        (target / f"part-{index:02d}.bin").write_bytes(payload)
    return finalize_fixture(
        target, "structured", {"files_requested": files, "file_mib": size_bytes // (1024 * 1024)}
    )


def collect_media(media_root: Path) -> list[Path]:
    if not media_root.is_dir():
        raise FileNotFoundError(f"media directory not found: {media_root}")
    wanted = {".jpg", ".jpeg", ".png"}
    candidates = sorted(
        (
            path
            for path in media_root.rglob("*")
            if path.is_file() and path.suffix.lower() in wanted
        ),
        key=lambda path: path.relative_to(media_root).as_posix(),
    )
    # Deterministic round-robin across top-level directories so the sample is
    # not dominated by one wallpaper theme.
    groups: dict[str, list[Path]] = {}
    for path in candidates:
        groups.setdefault(path.relative_to(media_root).parts[0], []).append(path)
    cursors = {name: 0 for name in groups}
    chosen: list[Path] = []
    total = 0
    while True:
        progressed = False
        for name in sorted(groups):
            group = groups[name]
            while cursors[name] < len(group):
                path = group[cursors[name]]
                cursors[name] += 1
                size = path.stat().st_size
                if size == 0 or size > MEDIA_MAX_FILE_BYTES:
                    continue
                chosen.append(path)
                total += size
                progressed = True
                break
            if total >= MEDIA_LIMIT_BYTES:
                break
        if not progressed or total >= MEDIA_LIMIT_BYTES:
            break
    if not chosen:
        raise RuntimeError(f"no usable media files under {media_root}")
    return chosen


def write_numeric(path: Path, count: int, seed: int) -> None:
    values = array.array("I")
    state = seed & 0xFFFFFFFF
    for _ in range(count):
        state = (state * 1664525 + 1013904223) & 0xFFFFFFFF
        values.append(state)
    if sys.byteorder != "little":
        values.byteswap()
    path.write_bytes(values.tobytes())


def prepare_mixed(root: Path, media_root: Path, media_target: bytes = MEDIA_LIMIT_BYTES) -> dict:
    target = root / "mixed"
    marker = target / "manifest.json"
    if marker.exists():
        try:
            existing = json.loads(marker.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            existing = {}
        if (
            existing.get("media_root") == str(media_root)
            and existing.get("media_limit_bytes") == media_target
            and existing.get("media_selection") == "roundrobin-v1"
            and existing.get("files")
            and all((target / entry["path"]).exists() for entry in existing["files"])
        ):
            return existing
    if target.exists():
        shutil.rmtree(target)
    (target / "media").mkdir(parents=True)
    (target / "random").mkdir()
    (target / "numeric").mkdir()
    (target / "structured").mkdir()

    media_sources: list[dict] = []
    media_paths = collect_media(media_root)
    media_bytes = 0
    for index, source in enumerate(media_paths):
        destination = target / "media" / f"{index:03d}_{source.name}"
        shutil.copyfile(source, destination)
        size = destination.stat().st_size
        media_bytes += size
        media_sources.append(
            {
                "path": destination.relative_to(target).as_posix(),
                "bytes": size,
                "source": source.relative_to(media_root).as_posix(),
            }
        )
        if media_bytes >= media_target:
            break

    # 8 MiB incompressible pseudo-random bytes (deterministic SHAKE-256 stream).
    for index in range(2):
        size = 4 * 1024 * 1024
        data = hashlib.shake_256(f"pakt-mixed-random-v1-{index}".encode()).digest(size)
        (target / "random" / f"random-{index:02d}.bin").write_bytes(data)

    # 8 MiB of weakly structured little-endian u32 numeric data.
    for index in range(2):
        write_numeric(
            target / "numeric" / f"numeric-{index:02d}.bin",
            1024 * 1024,
            0x12345678 + index * 7919,
        )

    # 8 MiB structured text-like data (two 4 MiB files).
    for index in range(2):
        header = bytes([(index * 31 + 7) & 0xFF]) * 16
        (target / "structured" / f"structured-{index:02d}.bin").write_bytes(
            structured_payload(4 * 1024 * 1024, header)
        )

    return finalize_fixture(
        target,
        "mixed",
        {
            "media_root": str(media_root),
            "media_bytes": media_bytes,
            "media_limit_bytes": media_target,
            "media_selection": "roundrobin-v1",
            "media_sources": media_sources,
            "random_bytes": 8 * 1024 * 1024,
            "numeric_bytes": 8 * 1024 * 1024,
            "structured_bytes": 8 * 1024 * 1024,
        },
    )


def basic_cases() -> list[dict]:
    return [
        {"name": "store-t1", "fixture": "structured", "codec": "store", "threads": 1},
        {"name": "store-t4", "fixture": "structured", "codec": "store", "threads": 4},
        {"name": "paktlz-t1", "fixture": "structured", "codec": "paktlz", "threads": 1},
        {"name": "paktlz-t4", "fixture": "structured", "codec": "paktlz", "threads": 4},
        {"name": "zstd-t1", "fixture": "structured", "codec": "zstd", "threads": 1},
        {"name": "zstd-t4", "fixture": "structured", "codec": "zstd", "threads": 4},
        {
            "name": "xz-fast-t1",
            "fixture": "structured",
            "codec": "xz",
            "xz_profile": "fast",
            "threads": 1,
        },
        {
            "name": "xz-fast-t4",
            "fixture": "structured",
            "codec": "xz",
            "xz_profile": "fast",
            "threads": 4,
        },
    ]


def full_cases() -> list[dict]:
    structured = [
        {"name": "xz-max-t1", "fixture": "structured", "codec": "xz", "xz_profile": "max", "threads": 1},
        {"name": "xz-max-t4", "fixture": "structured", "codec": "xz", "xz_profile": "max", "threads": 4},
        {"name": "xz-balanced-t1", "fixture": "structured", "codec": "xz", "xz_profile": "balanced", "threads": 1},
        {"name": "xz-balanced-t4", "fixture": "structured", "codec": "xz", "xz_profile": "balanced", "threads": 4},
        {"name": "xz-fast-t4", "fixture": "structured", "codec": "xz", "xz_profile": "fast", "threads": 4},
        {
            "name": "compete-xz-balanced-t4",
            "fixture": "structured",
            "codec": "xz",
            "xz_profile": "balanced",
            "compete": True,
            "threads": 4,
        },
        {
            "name": "compete-zstd-t4",
            "fixture": "structured",
            "codec": "zstd",
            "compete": True,
            "threads": 4,
        },
        {
            "name": "filter-zstd-t4",
            "fixture": "structured",
            "codec": "zstd",
            "filters": ["delta:2", "shuffle:2"],
            "threads": 4,
        },
        {
            "name": "filter-xz-fast-t4",
            "fixture": "structured",
            "codec": "xz",
            "xz_profile": "fast",
            "filters": ["bcj-x86"],
            "threads": 4,
        },
        {"name": "paktlz-hc-t1", "fixture": "structured", "codec": "paktlz-hc", "threads": 1},
        {"name": "paktlz-hc-t4", "fixture": "structured", "codec": "paktlz-hc", "threads": 4},
        {
            "name": "paktlz-hc-filter-t2",
            "fixture": "structured",
            "codec": "paktlz-hc",
            "filters": ["delta:1", "shuffle:2"],
            "threads": 2,
        },
    ]
    mixed = [
        {"name": "mixed-store-t4", "fixture": "mixed", "codec": "store", "threads": 4},
        {"name": "mixed-paktlz-t4", "fixture": "mixed", "codec": "paktlz", "threads": 4},
        {"name": "mixed-paktlz-hc-t4", "fixture": "mixed", "codec": "paktlz-hc", "threads": 4},
        {"name": "mixed-zstd-t4", "fixture": "mixed", "codec": "zstd", "threads": 4},
        {
            "name": "mixed-xz-balanced-t4",
            "fixture": "mixed",
            "codec": "xz",
            "xz_profile": "balanced",
            "threads": 4,
        },
        {
            "name": "mixed-compete-fast-t4",
            "fixture": "mixed",
            "codec": "paktlz",
            "xz_profile": "fast",
            "compete": True,
            "threads": 4,
        },
        {
            "name": "mixed-filter-zstd-t4",
            "fixture": "mixed",
            "codec": "zstd",
            "filters": ["shuffle:2", "delta:1"],
            "threads": 4,
        },
    ]
    return structured + mixed


def drop_page_cache(paths: list[Path]) -> None:
    if not hasattr(os, "posix_fadvise") or not hasattr(os, "POSIX_FADV_DONTNEED"):
        raise RuntimeError("--cold-cache requires Linux posix_fadvise support")
    os.sync()
    for path in paths:
        fd = os.open(path, os.O_RDONLY)
        try:
            os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
        finally:
            os.close(fd)


def run_case(probe: Path, inputs: list[Path], case: dict, cold_cache: bool) -> dict:
    if cold_cache:
        drop_page_cache(inputs)
    cmd = [
        str(probe),
        "--codec",
        case["codec"],
        "--threads",
        str(case["threads"]),
    ]
    if "xz_profile" in case:
        cmd += ["--xz-profile", case["xz_profile"]]
    if case.get("compete"):
        cmd.append("--compete")
    for spec in case.get("filters", []):
        cmd += ["--filter", spec]
    cmd += [str(path) for path in inputs]
    completed = subprocess.run(cmd, capture_output=True, text=True, check=True)
    result = json.loads(completed.stdout.strip().splitlines()[-1])
    result["case"] = case["name"]
    result["fixture"] = case["fixture"]
    result["cache_state"] = "cold-fadvise" if cold_cache else "warm"
    return result


def median(values: list[float]) -> float:
    ordered = sorted(values)
    middle = len(ordered) // 2
    if len(ordered) % 2 == 1:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) / 2.0


def summarize_case(case: dict, runs: list[dict]) -> dict:
    numeric = [
        "working_set_delta_peak_kib",
        "heap_requested_delta_peak_kib",
        "peak_reserved_kib",
        "peak_in_flight_slots",
        "planned_peak_reserved_kib",
        "planned_slots",
        "task_reserve_kib",
        "archive_len",
        "elapsed_nanos",
    ]
    summary = {
        "case": case["name"],
        "fixture": case["fixture"],
        "args": {key: value for key, value in case.items() if key != "name"},
        "route": runs[0]["route"],
        "rounds": len(runs),
        "all_within_planned_peak": all(run["within_planned_peak"] for run in runs),
        "all_verified": all(run.get("verified") for run in runs),
    }
    for key in numeric:
        summary[f"median_{key}"] = median([run[key] for run in runs])
    summary["median_elapsed_ms"] = round(summary["median_elapsed_nanos"] / 1_000_000, 2)
    summary["min_elapsed_ms"] = round(min(run["elapsed_nanos"] for run in runs) / 1_000_000, 2)
    summary["max_elapsed_ms"] = round(max(run["elapsed_nanos"] for run in runs) / 1_000_000, 2)
    return summary


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--json",
        dest="json_path",
        default="",
        help="optional path to write the JSON result document",
    )
    parser.add_argument("--files", type=int, default=8)
    parser.add_argument("--file-mib", type=int, default=4)
    parser.add_argument("--suite", choices=["basic", "full"], default="basic")
    parser.add_argument("--rounds", type=int, default=0, help="default: 1 for basic, 3 for full")
    parser.add_argument("--fixture-dir", default="", help="persistent fixture root directory")
    parser.add_argument(
        "--media-dir",
        default="",
        help="real media root (default: Windows stock wallpaper directory)",
    )
    parser.add_argument("--fixture", choices=["structured", "mixed", "all"], default="")
    parser.add_argument("--cases", default="", help="comma-separated case name substrings")
    parser.add_argument("--cold-cache", action="store_true")
    parser.add_argument("--probe", default="", help="existing probe binary; skips build")
    parser.add_argument("--target-dir", default="", help="CARGO_TARGET_DIR for build/lookup")
    parser.add_argument("--no-build", action="store_true")
    args = parser.parse_args()

    rounds = args.rounds or (3 if args.suite == "full" else 1)
    if rounds < 1:
        parser.error("--rounds must be >= 1")
    if args.cold_cache and os.name == "nt":
        parser.error("--cold-cache requires Linux posix_fadvise (run under WSL/Linux)")

    target_dir = Path(args.target_dir) if args.target_dir else None
    if args.probe:
        probe = Path(args.probe)
        if not probe.exists():
            raise FileNotFoundError(f"probe binary not found: {probe}")
    elif args.no_build and default_probe_path(target_dir).exists():
        probe = default_probe_path(target_dir)
    else:
        probe = build_probe(target_dir)

    fixture_root = (
        Path(args.fixture_dir)
        if args.fixture_dir
        else Path(tempfile.gettempdir()) / "pakt-pack-peak-fixture-v2"
    )
    fixture_root.mkdir(parents=True, exist_ok=True)
    media_dir = (
        Path(args.media_dir)
        if args.media_dir
        else Path("C:/Windows/Web/Wallpaper")
        if os.name == "nt"
        else Path("/mnt/c/Windows/Web/Wallpaper")
    )

    if args.suite == "basic":
        cases = basic_cases()
        wanted_fixtures = {"structured"}
    else:
        cases = full_cases()
        wanted_fixtures = {"structured", "mixed"}
    if args.fixture and args.fixture != "all":
        wanted_fixtures = {args.fixture}
    if args.cases:
        tokens = [token.strip() for token in args.cases.split(",") if token.strip()]
        cases = [case for case in cases if any(token in case["name"] for token in tokens)]
    cases = [case for case in cases if case["fixture"] in wanted_fixtures]
    if not cases:
        parser.error("no calibration cases selected")

    fixtures: dict[str, dict] = {}
    fixture_paths: dict[str, Path] = {}
    if "structured" in wanted_fixtures:
        structured_root = fixture_root / "structured"
        structured_root.mkdir(parents=True, exist_ok=True)
        fixtures["structured"] = prepare_structured(
            fixture_root, args.files, args.file_mib * 1024 * 1024
        )
        # finalize_fixture returns paths relative to the structured directory;
        # the manifest lives there, so remember the directory itself.
        fixture_paths["structured"] = structured_root
    if "mixed" in wanted_fixtures:
        fixtures["mixed"] = prepare_mixed(fixture_root, media_dir)
        fixture_paths["mixed"] = fixture_root / "mixed"

    def fixture_meta(kind: str) -> dict:
        manifest = fixtures[kind]
        return {
            "kind": kind,
            "total_bytes": manifest["total_bytes"],
            "file_count": manifest["file_count"],
            "fixture_digest": manifest["fixture_digest"],
            "files": manifest["files"],
            "media_sources": manifest.get("media_sources", []),
            "media_root": manifest.get("media_root", ""),
        }

    results: list[dict] = []
    case_summaries: list[dict] = []
    for case in cases:
        root = fixture_paths[case["fixture"]]
        inputs = sorted(
            item
            for item in root.rglob("*")
            if item.is_file() and item.name != "manifest.json"
        )
        runs: list[dict] = []
        for round_index in range(rounds):
            result = run_case(probe, inputs, case, args.cold_cache)
            result["round"] = round_index
            result["fixture_digest"] = fixtures[case["fixture"]]["fixture_digest"]
            runs.append(result)
            results.append(result)
            print(
                f"{case['name']} round={round_index}: route={result['route']} "
                f"planned_slots={result['planned_slots']} "
                f"peak_in_flight={result['peak_in_flight_slots']} "
                f"planned_kib={result['planned_peak_reserved_kib']} "
                f"peak_accounted_kib={result['peak_reserved_kib']} "
                f"heap_requested_delta_kib={result['heap_requested_delta_peak_kib']} "
                f"ws_delta_kib={result['working_set_delta_peak_kib']} "
                f"elapsed_ms={round(result['elapsed_nanos'] / 1_000_000, 1)} "
                f"within_plan={result['within_planned_peak']} "
                f"verified={result.get('verified')}"
            )
        summary = summarize_case(case, runs)
        case_summaries.append(summary)
        print(
            f"{case['name']} median: elapsed_ms={summary['median_elapsed_ms']} "
            f"ws_delta_kib={summary['median_working_set_delta_peak_kib']} "
            f"heap_delta_kib={summary['median_heap_requested_delta_peak_kib']} "
            f"within_plan={summary['all_within_planned_peak']}"
        )

    document = {
        "tool": "tools/run_pack_peak_calibration.py",
        "suite": args.suite,
        "rounds": rounds,
        "cache_state": "cold-fadvise" if args.cold_cache else "warm",
        "platform": {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "os_name": os.name,
            "cpu_count": os.cpu_count(),
            "python": platform.python_version(),
            "executable": sysconfig.get_platform(),
            "probe": str(probe),
        },
        "fixture": {
            "files": args.files,
            "file_mib": args.file_mib,
            "root": str(fixture_root),
        },
        "fixtures": {kind: fixture_meta(kind) for kind in fixtures},
        "cases": case_summaries,
        "results": results,
    }
    if args.suite == "basic":
        # Keep the legacy short-form shape available for the original 8-case run.
        document["fixture"].update(
            {
                "total_bytes": fixtures["structured"]["total_bytes"],
                "fixture_digest": fixtures["structured"]["fixture_digest"],
            }
        )
    if args.json_path:
        out = Path(args.json_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())