#!/usr/bin/env python3
"""Paired codec frame A/B, optionally measuring the pakt CLI archive path."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import statistics
import subprocess
import tempfile
import time

CODECS = ("paktlz", "zstd", "xz")
PHASES = ("encode_ns", "decode_ns", "pack_ns", "verify_ns", "extract_ns")


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def run(exe, args, cwd=None):
    start = time.perf_counter_ns()
    proc = subprocess.run([str(exe), *map(str, args)], cwd=cwd, check=True,
                          capture_output=True, text=True, encoding="utf-8")
    return time.perf_counter_ns() - start, proc.stdout


def frame_sample(exe, codec, input_path, frame_bytes, *mode):
    _, out = run(exe, [codec, input_path, frame_bytes, *mode])
    return json.loads(out)


def pack_archive(exe, codec, input_path, archive):
    return run(exe, ["pack", "--plaintext", "--codec", codec, "--no-progress",
                     "-o", archive, input_path])[0]


def read_archive(exe, codec, archive, unpack, input_path, input_sha):
    verify, _ = run(exe, ["verify", archive, "--plaintext", "--no-progress"])
    extract, _ = run(exe, ["extract", archive, "-C", unpack, "--plaintext", "--no-progress"])
    if sha256(unpack / input_path.name) != input_sha:
        raise ValueError(f"{codec}: CLI extraction differs from input")
    return {"verify_ns": verify, "extract_ns": extract}


def archive_sample(exe, codec, input_path, input_sha, tmp):
    with tempfile.TemporaryDirectory(dir=tmp) as path:
        work = Path(path)
        archive = work / "sample.pakt"
        unpack = work / "out"
        pack = pack_archive(exe, codec, input_path, archive)
        return {"pack_ns": pack, **read_archive(exe, codec, archive, unpack, input_path, input_sha),
                "encoded_bytes": archive.stat().st_size}


def summarize(rows, mode, case, codec):
    selected = [r for r in rows if (r["mode"], r["case"], r["codec"]) == (mode, case, codec)]
    groups = {v: [r for r in selected if r["variant"] == v] for v in ("base", "new")}
    for samples in groups.values():
        keys = ("encoded_bytes", "encoded_sha256") if mode == "frame" else ("encoded_bytes",)
        if len({tuple(r[k] for k in keys) for r in samples}) != 1:
            raise ValueError(f"{case}/{codec}/{mode} non-deterministic encoded result")
    output = {"mode": mode, "case": case, "codec": codec,
              "samples_per_arm": len(groups["base"]),
              "base_bytes": groups["base"][0]["encoded_bytes"],
              "new_bytes": groups["new"][0]["encoded_bytes"]}
    if mode == "frame":
        output["same_frame_bytes"] = (groups["base"][0]["encoded_sha256"] ==
                                      groups["new"][0]["encoded_sha256"])
    for key in PHASES:
        if key not in selected[0]:
            continue
        a, b = (statistics.median(r[key] for r in groups[v]) for v in ("base", "new"))
        blocks = sorted({r["block"] for r in selected})
        ratios = [statistics.median(r[key] for r in groups["base"] if r["block"] == i) /
                  statistics.median(r[key] for r in groups["new"] if r["block"] == i)
                  for i in blocks]
        output[key.removesuffix("_ns")] = {"base_ms": round(a / 1e6, 3), "new_ms": round(b / 1e6, 3),
                                           "speedup": round(a / b, 5),
                                           "per_block_speedup": [round(r, 5) for r in ratios],
                                           "paired_median_speedup": round(statistics.median(ratios), 5)}
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path, required=True, help="baseline codec_ab binary")
    parser.add_argument("--new", type=Path, required=True, help="candidate codec_ab binary")
    parser.add_argument("--base-cli", type=Path)
    parser.add_argument("--new-cli", type=Path)
    parser.add_argument("--base-ref", required=True)
    parser.add_argument("--new-label", required=True)
    parser.add_argument("--toolchain", help="rustup toolchain used to build both arms")
    parser.add_argument("--input", nargs=2, action="append", metavar=("LABEL", "PATH"), required=True)
    parser.add_argument("--cli-case", action="append", default=[], help="input label to also benchmark via CLI")
    parser.add_argument("--codec", action="append", choices=CODECS)
    parser.add_argument("--frame-bytes", type=int, default=4 * 1024 * 1024)
    parser.add_argument("--blocks", type=int, default=5)
    parser.add_argument("--tmp", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    options = parser.parse_args()
    corpora = {label: Path(path).resolve(strict=True) for label, path in options.input}
    if len(corpora) != len(options.input) or options.blocks < 1 or options.frame_bytes < 1:
        parser.error("input labels must be unique; blocks and frame size must be positive")
    if not all(path.is_file() and path.stat().st_size > 0 for path in corpora.values()):
        parser.error("each input must be a nonempty regular file")
    if options.cli_case and (not options.base_cli or not options.new_cli or
                             set(options.cli_case) - corpora.keys()):
        parser.error("--cli-case requires both CLI binaries and a known input label")
    codecs = options.codec or CODECS
    frame = {"base": options.base.resolve(strict=True), "new": options.new.resolve(strict=True)}
    cli = {"base": options.base_cli, "new": options.new_cli} if options.cli_case else {}
    cli = {v: exe.resolve(strict=True) for v, exe in cli.items()}
    tmp = options.tmp.resolve()
    tmp.mkdir(parents=True, exist_ok=True)
    inputs = {label: {"file": path.name, "bytes": path.stat().st_size, "sha256": sha256(path)}
              for label, path in corpora.items()}
    rustc = ["rustc"] + (["+" + options.toolchain] if options.toolchain else []) + ["-Vv"]
    metadata = {"schema": 2, "platform": platform.platform(),
                "processor": platform.processor(), "logical_cpu_count": os.cpu_count(),
                "python": platform.python_version(),
                "rustc": subprocess.check_output(rustc, text=True).splitlines(),
                "base_ref": options.base_ref, "new_label": options.new_label,
                "frame_probe_sha256": {v: sha256(exe) for v, exe in frame.items()},
                "cli_sha256": {v: sha256(exe) for v, exe in cli.items()},
                "frame_bytes": options.frame_bytes, "blocks": options.blocks,
                "order": "Rotating ABBA/BAAB, deterministic shuffled case order (seed 20261224)",
                "method": "Fresh serial processes; one uncounted warmup per arm/case; cache not evicted; "
                          "codec timer excludes input I/O, output equality, digest and process start; "
                          "CLI timer includes process start and I/O, file hash checked outside timer.",
                "inputs": inputs}
    cases = [("frame", name, codec) for name in corpora for codec in codecs]
    cases.extend(("cli", name, codec) for name in options.cli_case for codec in codecs)

    def sample(mode, name, codec, version):
        if mode == "frame":
            return frame_sample(frame[version], codec, corpora[name], options.frame_bytes)
        return archive_sample(cli[version], codec, corpora[name], inputs[name]["sha256"], tmp)

    rows, cross = [], []
    for mode, name, codec in cases:
        for v in ("base", "new"):
            sample(mode, name, codec, v)
    rng = random.Random(20261224)
    for block in range(options.blocks):
        order = list(cases)
        rng.shuffle(order)
        for index, (mode, name, codec) in enumerate(order):
            arms = ("base", "new", "new", "base") if (block + index) % 2 == 0 else ("new", "base", "base", "new")
            for sample_index, v in enumerate(arms):
                result = sample(mode, name, codec, v)
                rows.append(dict(block=block + 1, sample=sample_index + 1, mode=mode,
                                 case=name, codec=codec, variant=v, **result))
        print(f"Finished block {block + 1}/{options.blocks}", flush=True)

    for mode, name, codec in cases:
        for v, other in (("base", "new"), ("new", "base")):
            with tempfile.TemporaryDirectory(dir=tmp) as dirname:
                path = Path(dirname)
                if mode == "frame":
                    frame_sample(frame[v], codec, corpora[name], options.frame_bytes, "write", path)
                    run(frame[other], [codec, corpora[name], options.frame_bytes, "read", path])
                else:
                    archive = path / "sample.pakt"
                    pack_archive(cli[v], codec, corpora[name], archive)
                    read_archive(cli[other], codec, archive, path / "out", corpora[name],
                                 inputs[name]["sha256"])
        cross.append({"mode": mode, "case": name, "codec": codec,
                      "base_reads_new": True, "new_reads_base": True})
    result = dict(**metadata, cross_decode=cross,
                  summary=[summarize(rows, mode, name, codec) for mode, name, codec in cases],
                  rows=rows)
    with options.output.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(result, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
    print(f"Wrote {len(rows)} samples: {options.output}", flush=True)


if __name__ == "__main__":
    main()
