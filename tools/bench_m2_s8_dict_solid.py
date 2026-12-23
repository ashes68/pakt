#!/usr/bin/env python3
"""M2-S8 dictionary/solid benchmark on a deterministic 64-file corpus.

The frozen m2-codec-v1 manifest has 55 files, below the --dict auto threshold
of 64 files, and its sqlite component is not byte-reproducible across SQLite
versions. This benchmark instead takes pure deterministic byte streams from
gen_m2_codec_corpus.py (gen_prose(4_000_000) + gen_logs(4_000_000)), splits
them into 64 sequential 125,000-byte files (<1 MiB each), and compares
--isolate against --dict auto for PaktLZ and Zstd with five alternating pairs,
new processes, default content hash and plaintext archives.
"""

import argparse
import hashlib
import importlib.util
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import time

FROZEN_TOTAL_BYTES = 8000000
FROZEN_AGGREGATE = "3ac85deb2b50f1f6dc03430d20637ec4145721cba6a8abe59ad0bd72671443d0"


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def aggregate_tree(root):
    digest = hashlib.sha256()
    total = 0
    files = 0
    for current, dirs, names in os.walk(root):
        dirs.sort()
        for name in sorted(names):
            full = os.path.join(current, name)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            files += 1
            data = open(full, "rb").read()
            total += len(data)
            digest.update(data)
    return files, total, digest.hexdigest()


def run_timed(cmd):
    start = time.perf_counter()
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return {
        "rc": proc.returncode,
        "elapsed_ms": elapsed_ms,
        "stdout": proc.stdout.decode("utf-8", "replace").strip(),
        "stderr": proc.stderr.decode("utf-8", "replace").strip(),
    }, proc.returncode


def prepare_corpus(workdir):
    gen = os.path.join(os.path.dirname(os.path.abspath(__file__)), "gen_m2_codec_corpus.py")
    spec = importlib.util.spec_from_file_location("pakt_gen_m2_codec_corpus", gen)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    data = module.gen_prose(4_000_000) + module.gen_logs(4_000_000)
    if len(data) != FROZEN_TOTAL_BYTES:
        raise SystemExit("unexpected corpus size")
    chunks = 64
    chunk_size = len(data) // chunks
    if len(data) % chunks != 0:
        raise SystemExit("corpus does not split evenly")
    corpus_dir = os.path.join(workdir, "dict-solid-corpus")
    if os.path.isdir(corpus_dir):
        shutil.rmtree(corpus_dir)
    os.makedirs(os.path.join(corpus_dir, "chunks"))
    for index in range(chunks):
        part = data[index * chunk_size:(index + 1) * chunk_size]
        if len(part) != chunk_size:
            raise SystemExit("bad chunk size")
        with open(os.path.join(corpus_dir, "chunks", "chunk_{:02d}.bin".format(index)), "wb") as handle:
            handle.write(part)
    files, total, aggregate = aggregate_tree(corpus_dir)
    if files != chunks or total != FROZEN_TOTAL_BYTES or aggregate != FROZEN_AGGREGATE:
        raise SystemExit("derived corpus changed aggregate")
    return {
        "corpus_version": "m2-dict-solid-v1",
        "method": "deterministic gen_prose(4,000,000) + gen_logs(4,000,000) from tools/gen_m2_codec_corpus.py, split into 64 sequential 125,000-byte files",
        "file_count": files,
        "total_bytes": total,
        "aggregate_sha256": aggregate,
        "chunk_size_bytes": chunk_size,
        "corpus_dir": corpus_dir,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pakt", required=True)
    parser.add_argument("--out-json", required=True)
    parser.add_argument("--workdir", required=True)
    parser.add_argument("--runs", type=int, default=5)
    args = parser.parse_args()
    if args.runs < 1:
        raise SystemExit("--runs must be >= 1")
    os.makedirs(args.workdir, exist_ok=True)
    os.makedirs(os.path.dirname(os.path.abspath(args.out_json)), exist_ok=True)
    pakt = os.path.abspath(args.pakt)
    corpus = prepare_corpus(args.workdir)
    corpus_dir = corpus.pop("corpus_dir")
    runs_out = []
    summary = {}
    for codec in ("paktlz", "zstd"):
        variants = {}
        for pair in range(args.runs):
            order = ["isolate", "dict_auto"] if pair % 2 == 0 else ["dict_auto", "isolate"]
            for variant in order:
                archive = os.path.join(args.workdir, "{}_{}_{}.pakt".format(codec, variant, pair))
                if os.path.exists(archive):
                    os.remove(archive)
                pack_cmd = [pakt, "pack", "-o", archive, "--plaintext", "--codec", codec]
                if variant == "isolate":
                    pack_cmd.append("--isolate")
                else:
                    pack_cmd.extend(["--dict", "auto"])
                pack_cmd.append(corpus_dir)
                pack_res, rc = run_timed(pack_cmd)
                if rc != 0:
                    raise SystemExit("pack failed: " + pack_res["stderr"])
                combined = pack_res["stdout"] + "\n" + pack_res["stderr"]
                if variant == "dict_auto" and "fallback" in combined.lower():
                    raise SystemExit("dict auto unexpectedly fell back: " + combined)
                archive_bytes = os.path.getsize(archive)
                archive_sha = sha256_file(archive)
                verify_res, rc = run_timed([pakt, "verify", archive, "--plaintext"])
                if rc != 0:
                    raise SystemExit("verify failed: " + verify_res["stderr"])
                out_dir = os.path.join(args.workdir, "out")
                if os.path.isdir(out_dir):
                    shutil.rmtree(out_dir)
                extract_res, rc = run_timed([pakt, "extract", archive, "-C", out_dir, "--plaintext"])
                if rc != 0:
                    raise SystemExit("extract failed: " + extract_res["stderr"])
                files, total, aggregate = aggregate_tree(out_dir)
                if files != corpus["file_count"] or total != corpus["total_bytes"] or aggregate != corpus["aggregate_sha256"]:
                    raise SystemExit("extracted bytes mismatch")
                if os.path.isdir(out_dir):
                    shutil.rmtree(out_dir)
                if os.path.exists(archive):
                    os.remove(archive)
                sample = {
                    "codec": codec,
                    "variant": variant,
                    "pair": pair + 1,
                    "pack_ms": round(pack_res["elapsed_ms"], 3),
                    "verify_ms": round(verify_res["elapsed_ms"], 3),
                    "extract_ms": round(extract_res["elapsed_ms"], 3),
                    "archive_bytes": archive_bytes,
                    "archive_sha256": archive_sha,
                    "pack_stdout": pack_res["stdout"],
                    "verify_stdout": verify_res["stdout"],
                }
                runs_out.append(sample)
                variants.setdefault(variant, []).append(sample)
        codec_summary = {}
        for variant in ("isolate", "dict_auto"):
            samples = variants[variant]
            codec_summary[variant] = {
                "runs": len(samples),
                "archive_bytes": samples[0]["archive_bytes"],
                "archive_sha256": samples[0]["archive_sha256"],
                "pack_ms_median": round(statistics.median([s["pack_ms"] for s in samples]), 3),
                "pack_ms_min": min(s["pack_ms"] for s in samples),
                "pack_ms_max": max(s["pack_ms"] for s in samples),
                "verify_ms_median": round(statistics.median([s["verify_ms"] for s in samples]), 3),
                "verify_ms_min": min(s["verify_ms"] for s in samples),
                "verify_ms_max": max(s["verify_ms"] for s in samples),
                "extract_ms_median": round(statistics.median([s["extract_ms"] for s in samples]), 3),
                "extract_ms_min": min(s["extract_ms"] for s in samples),
                "extract_ms_max": max(s["extract_ms"] for s in samples),
            }
        iso = codec_summary["isolate"]
        dic = codec_summary["dict_auto"]
        summary[codec] = {
            "variants": codec_summary,
            "archive_bytes_ratio_dict_vs_isolate": round(dic["archive_bytes"] / iso["archive_bytes"], 6),
            "pack_ms_ratio_dict_vs_isolate": round(dic["pack_ms_median"] / iso["pack_ms_median"], 4),
            "verify_ms_ratio_dict_vs_isolate": round(dic["verify_ms_median"] / iso["verify_ms_median"], 4),
        }
    result = {
        "schema": "pakt-m2-s8-dict-solid-bench-v1",
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "platform": platform.platform(),
        "python": sys.version.split()[0],
        "pakt_binary": pakt,
        "pakt_sha256": sha256_file(pakt),
        "corpus": corpus,
        "method": "new process per pack/verify/extract; alternating pair order; default codec frames, content_hash on, plaintext archives; no cache clearing",
        "limits": "shared Windows VM; wall-clock includes process startup and filesystem I/O; 64-file synthetic prose+log corpus is not the frozen 55-file m2-codec-v1 layout; dictionary training time is included in pack_ms",
        "summary": summary,
        "runs": runs_out,
    }
    with open(args.out_json, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(result, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    for codec in ("paktlz", "zstd"):
        iso = summary[codec]["variants"]["isolate"]
        dic = summary[codec]["variants"]["dict_auto"]
        print("{}: isolate archive={}B pack={}ms verify={}ms; dict_auto archive={}B pack={}ms verify={}ms; size_ratio={}".format(
            codec, iso["archive_bytes"], iso["pack_ms_median"], iso["verify_ms_median"],
            dic["archive_bytes"], dic["pack_ms_median"], dic["verify_ms_median"],
            summary[codec]["archive_bytes_ratio_dict_vs_isolate"]))
    print("OUT", args.out_json)


if __name__ == "__main__":
    main()