#!/usr/bin/env python3
"""Short multi-frame pack peak calibration driven by pack_peak_probe.

Generates one deterministic multi-file fixture in the system temp directory,
runs each configuration in a fresh probe process, and writes raw JSON results.
This is an explicit calibration helper, not part of the test gate.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def build_probe() -> Path:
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
        check=True,
    )
    suffix = ".exe" if os.name == "nt" else ""
    probe = ROOT / "target" / "release" / "examples" / f"pack_peak_probe{suffix}"
    if not probe.exists():
        raise FileNotFoundError(f"probe binary not found: {probe}")
    return probe


def make_fixture(files: int, size_bytes: int) -> Path:
    root = Path(tempfile.mkdtemp(prefix="pakt-pack-peak-fixture-"))
    block = bytes(((i // 64 + i % 13) % 251) for i in range(4096))
    repeats = size_bytes // len(block)
    payload = block * repeats
    if len(payload) < size_bytes:
        payload += block[: size_bytes - len(payload)]
    for index in range(files):
        path = root / f"part-{index:02d}.bin"
        # Vary the first bytes per file so per-file hashes differ while the
        # body stays compressible and deterministic.
        data = bytes([(index * 17 + 3) & 0xFF]) * 16 + payload[16:]
        path.write_bytes(data)
    return root


def run_case(probe: Path, inputs: list[Path], case: dict) -> dict:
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
    cmd += [str(path) for path in inputs]
    completed = subprocess.run(cmd, capture_output=True, text=True, check=True)
    result = json.loads(completed.stdout.strip().splitlines()[-1])
    result["case"] = case["name"]
    return result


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
    parser.add_argument("--no-build", action="store_true")
    args = parser.parse_args()

    probe = (
        ROOT / "target" / "release" / "examples" / (
            "pack_peak_probe.exe" if os.name == "nt" else "pack_peak_probe"
        )
    )
    if args.no_build and probe.exists():
        pass
    else:
        probe = build_probe()

    fixture = make_fixture(args.files, args.file_mib * 1024 * 1024)
    try:
        inputs = sorted(fixture.iterdir())
        cases = [
            {"name": "store-t1", "codec": "store", "threads": 1},
            {"name": "store-t4", "codec": "store", "threads": 4},
            {"name": "paktlz-t1", "codec": "paktlz", "threads": 1},
            {"name": "paktlz-t4", "codec": "paktlz", "threads": 4},
            {"name": "zstd-t1", "codec": "zstd", "threads": 1},
            {"name": "zstd-t4", "codec": "zstd", "threads": 4},
            {
                "name": "xz-fast-t1",
                "codec": "xz",
                "xz_profile": "fast",
                "threads": 1,
            },
            {
                "name": "xz-fast-t4",
                "codec": "xz",
                "xz_profile": "fast",
                "threads": 4,
            },
        ]
        results = []
        for case in cases:
            result = run_case(probe, inputs, case)
            results.append(result)
            print(
                f"{case['name']}: route={result['route']} "
                f"planned_slots={result['planned_slots']} "
                f"peak_in_flight={result['peak_in_flight_slots']} "
                f"planned_kib={result['planned_peak_reserved_kib']} "
                f"peak_accounted_kib={result['peak_reserved_kib']} "
                f"heap_requested_delta_kib={result['heap_requested_delta_peak_kib']} "
                f"ws_delta_kib={result['working_set_delta_peak_kib']} "
                f"within_plan={result['within_planned_peak']}"
            )
        document = {
            "tool": "tools/run_pack_peak_calibration.py",
            "fixture": {"files": args.files, "file_mib": args.file_mib},
            "results": results,
        }
        if args.json_path:
            out = Path(args.json_path)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
        return 0
    finally:
        shutil.rmtree(fixture, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())