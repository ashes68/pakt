#!/usr/bin/env python3
"""M2-S4 G1 benchmark runner (PaktLZ 0x01 FAST over m2-codec-v1).

Verifies the frozen m2-codec-v1 manifest, reuses the recorded 7-Zip -mx9
baseline, runs `pakt bench codec --runs 5 --json`, performs a CLI pack/verify/
extract round-trip on the concatenated corpus, and writes the raw JSON
evidence plus explicit G1 verdicts. No third-party Python packages are used.
"""

import argparse
import datetime
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MANIFEST = ROOT / "docs" / "bench-results" / "m2" / "corpus-manifest.json"
DEFAULT_BASELINE = ROOT / "docs" / "bench-results" / "m2" / "7z-baseline-mx9.json"
DEFAULT_OUT = ROOT / "docs" / "bench-results" / "m2" / "m2-s4-g1-bench-20261222.json"
FAST_MAX_FRAME_RAW = 4 * 1024 * 1024
DECODE_TARGET_MB_S = [500.0, 1000.0]
VOLUME_MAX_RATIO = 1.30
VOLUME_BETTER_RATIO = 1.15


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run(cmd):
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"command failed rc={proc.returncode}: {cmd}\n"
            f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    return proc.stdout


def git_info():
    try:
        head = run(["git", "rev-parse", "HEAD"]).strip()
        status = run(["git", "status", "--short"]).strip()
        return {"head": head, "dirty": bool(status)}
    except Exception:
        return None


def prepare_corpus(work: Path, manifest: dict, corpus_dir: Path | None):
    """Return (concat_path, manifest_path, generation_note)."""
    if corpus_dir is not None:
        corpus_dir = corpus_dir.resolve()
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from gen_m2_codec_corpus import collect_outputs, write_concat  # noqa: E402
        actual_manifest, files = collect_outputs(str(corpus_dir))
        if actual_manifest != manifest:
            raise RuntimeError("supplied --corpus-dir does not match frozen manifest")
        concat = work / "m2-codec-v1.bin"
        write_concat(files, concat)
        manifest_path = work / "manifest-check.json"
        manifest_path.write_text(
            json.dumps(actual_manifest, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        note = "reused --corpus-dir and verified against frozen manifest"
    else:
        corpus_dir = work / "corpus"
        concat = work / "m2-codec-v1.bin"
        manifest_path = work / "generated-manifest.json"
        output = run(
            [
                sys.executable,
                str(ROOT / "tools" / "gen_m2_codec_corpus.py"),
                "--output",
                str(corpus_dir),
                "--manifest",
                str(manifest_path),
                "--concat-out",
                str(concat),
            ]
        )
        actual_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if actual_manifest != manifest:
            raise RuntimeError(
                "generated corpus manifest differs from frozen corpus-manifest.json"
            )
        note = output.strip()
    concat_sha = sha256_file(concat)
    if concat_sha != manifest["aggregate_sha256"]:
        raise RuntimeError(
            f"concat sha256 mismatch: {concat_sha} != {manifest['aggregate_sha256']}"
        )
    if concat.stat().st_size != manifest["total_bytes"]:
        raise RuntimeError("concat byte count mismatch")
    return concat, manifest_path, note


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pakt", required=True)
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--manifest", default=str(DEFAULT_MANIFEST))
    parser.add_argument("--sevenzip-baseline", default=str(DEFAULT_BASELINE))
    parser.add_argument("--out-json", default=str(DEFAULT_OUT))
    parser.add_argument("--corpus-dir", default=None)
    parser.add_argument("--workdir", default=None)
    parser.add_argument("--keep-temp", action="store_true")
    args = parser.parse_args()

    pakt = str(Path(args.pakt).resolve())
    manifest_path = Path(args.manifest).resolve()
    baseline_path = Path(args.sevenzip_baseline).resolve()
    out_json = Path(args.out_json).resolve()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
    if baseline.get("corpus_aggregate_sha256") != manifest["aggregate_sha256"]:
        raise RuntimeError("7z baseline corpus hash does not match manifest")
    if baseline.get("corpus_total_bytes") != manifest["total_bytes"]:
        raise RuntimeError("7z baseline corpus size does not match manifest")
    sevenzip_bytes = int(baseline["archive_size_bytes"])
    if sevenzip_bytes <= 0:
        raise RuntimeError("7z baseline archive_size_bytes must be positive")

    work = (
        Path(args.workdir).resolve()
        if args.workdir
        else Path(tempfile.mkdtemp(prefix="pakt-m2-s4-bench-"))
    )
    work.mkdir(parents=True, exist_ok=True)
    created_work = args.workdir is None
    try:
        concat, generated_manifest_path, generation_note = prepare_corpus(
            work, manifest, Path(args.corpus_dir) if args.corpus_dir else None
        )
        print(
            f"corpus ok: {len(manifest['files'])} files, {manifest['total_bytes']} bytes, "
            f"sha256={manifest['aggregate_sha256']} ({generation_note})"
        )

        bench_cmd = [
            pakt,
            "bench",
            "codec",
            "--input",
            str(concat),
            "--codec",
            "paktlz",
            "--runs",
            str(args.runs),
            "--json",
        ]
        bench_stdout = run(bench_cmd)
        bench = json.loads(bench_stdout.strip().splitlines()[-1])
        if bench["codec"] != "paktlz" or bench["codec_id"] != 1:
            raise RuntimeError("unexpected bench codec identity")
        if bench["runs"] != args.runs:
            raise RuntimeError("unexpected bench runs count")
        if bench["input_bytes"] != manifest["total_bytes"]:
            raise RuntimeError("bench input_bytes mismatch")
        expected_frames = (
            manifest["total_bytes"] + FAST_MAX_FRAME_RAW - 1
        ) // FAST_MAX_FRAME_RAW
        if bench["frame_count"] != expected_frames:
            raise RuntimeError("bench frame_count mismatch")
        if len(bench["decode_mb_s_samples"]) != args.runs:
            raise RuntimeError("bench decode sample count mismatch")

        archive = work / "m2-codec-v1-cli.pakt"
        out_dir = work / "cli-extract"
        archive.unlink(missing_ok=True)
        shutil.rmtree(out_dir, ignore_errors=True)
        run(
            [
                pakt,
                "pack",
                "-o",
                str(archive),
                "--plaintext",
                "--codec",
                "paktlz",
                str(concat),
            ]
        )
        run([pakt, "verify", str(archive), "--plaintext"])
        run([pakt, "extract", str(archive), "-C", str(out_dir), "--plaintext"])
        extracted = out_dir / concat.name
        extracted_sha = sha256_file(extracted)
        cli_roundtrip = {
            "archive_bytes": archive.stat().st_size,
            "archive_overhead_bytes": archive.stat().st_size - bench["compressed_bytes"],
            "extracted_sha256": extracted_sha,
            "matches_corpus": extracted_sha == manifest["aggregate_sha256"],
            "commands": [
                "pakt pack -o <archive> --plaintext --codec paktlz <m2-codec-v1.bin>",
                "pakt verify <archive> --plaintext",
                "pakt extract <archive> -C <dir> --plaintext",
            ],
        }
        if not cli_roundtrip["matches_corpus"]:
            raise RuntimeError("CLI round-trip extracted hash mismatch")

        decode_median = float(bench["decode_mb_s_median"])
        decode_target_pass = DECODE_TARGET_MB_S[0] <= decode_median <= DECODE_TARGET_MB_S[1]
        paktlz_bytes = int(bench["compressed_bytes"])
        volume_ratio = round(paktlz_bytes / sevenzip_bytes, 6)
        volume_target_pass = volume_ratio <= VOLUME_MAX_RATIO
        verdict = {
            "decode_mb_s_median": decode_median,
            "decode_target_mb_s": DECODE_TARGET_MB_S,
            "decode_target_pass": decode_target_pass,
            "paktlz_bytes": paktlz_bytes,
            "sevenzip_mx9_bytes": sevenzip_bytes,
            "volume_ratio_vs_7z": volume_ratio,
            "volume_target_max_ratio": VOLUME_MAX_RATIO,
            "volume_target_pass": volume_target_pass,
            "volume_better_than_1_15": volume_ratio < VOLUME_BETTER_RATIO,
            "max_decoder_mem_kib_declared": 24576,
            "g1_pass": decode_target_pass and volume_target_pass,
        }
        if not verdict["g1_pass"]:
            raise RuntimeError(f"G1 gate not met: {json.dumps(verdict)}")

        git = git_info()
        rustc = None
        if shutil.which("rustc"):
            try:
                rustc = run(["rustc", "--version"]).strip()
            except Exception:
                rustc = None
        doc = {
            "schema": "pakt-m2-s4-g1-bench-v1",
            "date": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
            "gate": "G1 (M2-A3 / E-M2-10 / E-M2-11)",
            "environment": {
                "os": platform.platform(),
                "machine": platform.machine(),
                "processor": platform.processor(),
                "cpu": os.environ.get("PROCESSOR_IDENTIFIER"),
                "python": platform.python_version(),
                "rustc": rustc,
                "git": git,
                "pakt_path_basename": Path(pakt).name,
                "build": "release",
                "threads": 1,
                "cache": "warm",
                "speed_unit": "MB/s (10^6 bytes/s)",
                "timing_scope": "in-memory paktlz::encode_fast/decode over 4 MiB frames; no container, manifest, encryption or filter overhead",
            },
            "corpus": {
                "version": manifest["corpus_version"],
                "file_count": len(manifest["files"]),
                "total_bytes": manifest["total_bytes"],
                "aggregate_sha256": manifest["aggregate_sha256"],
                "manifest_sha256": sha256_file(manifest_path),
                "manifest_path": "docs/bench-results/m2/corpus-manifest.json",
                "generator_note": generation_note,
            },
            "codec_bench": bench,
            "codec_bench_command": bench_cmd,
            "sevenzip_baseline": baseline,
            "verdict": verdict,
            "cli_roundtrip": cli_roundtrip,
            "notes": [
                "Volume ratio target is monotone: <= 1.30x 7z -mx9 passes; < 1.15x is better than the nominal target band per E-M2-11 clarification.",
                "Decode speed target uses the 5-run median of decode_mb_s_samples (single-thread, warm cache, 10^6 bytes/s).",
                "Decoder working set is measured separately by tools/measure_m2_decoder_mem.ps1 and stored in decoder-mem-20261222.json.",
            ],
        }
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(
            json.dumps(doc, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        print(
            f"G1 PASS: decode_median={decode_median:.3f} MB/s, "
            f"paktlz={paktlz_bytes} B, 7z={sevenzip_bytes} B, "
            f"ratio={volume_ratio:.6f}x, written={out_json}"
        )
    finally:
        if created_work and not args.keep_temp:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()