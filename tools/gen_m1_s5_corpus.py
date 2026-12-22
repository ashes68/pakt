#!/usr/bin/env python3
"""Generate the deterministic 10 GiB mixed M1-S5 benchmark corpus.

Layout (relative to --root):
  logs/      320 x 16 MiB   repetitive timestamped text logs
  json/      160 x 16 MiB   JSON-lines records
  binary/    256 x  4 MiB   structured little-endian/text records
  zeros/       1 x 1280 MiB all-zero file
  random/      1 x  256 MiB deterministic PRNG bytes
  probe/       5 x 64 KiB   small random-access extraction targets

Logical payload = 10 GiB + 320 KiB. The corpus is generated into a temporary
directory by tools/bench_m1_s5.py and deleted after evidence is captured; only
this script, the aggregate SHA-256 and the benchmark JSON are kept.
"""

import argparse
import hashlib
import json
import random
import struct
import time
from pathlib import Path

MIB = 1024 * 1024
GIB = 1024 * MIB

LOGS_FILES = 320
LOGS_SIZE = 16 * MIB
JSON_FILES = 160
JSON_SIZE = 16 * MIB
BIN_FILES = 256
BIN_SIZE = 4 * MIB
ZERO_SIZE = 1280 * MIB
RANDOM_SIZE = 256 * MIB
PROBE_FILES = 5
PROBE_SIZE = 64 * 1024


def write_repeated(path: Path, block: bytes, size: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    full = size // len(block)
    rem = size % len(block)
    with open(path, "wb", buffering=4 * MIB) as f:
        for _ in range(full):
            f.write(block)
        if rem:
            f.write(block[:rem])


def make_log_block(index: int) -> bytes:
    lines = []
    for j in range(512):
        lines.append(
            f"2026-12-22T12:{index % 60:02d}:{j % 60:02d}Z "
            f"src=node-{(index + j) % 64:02d} lvl=INFO seq={index * 100000 + j:08d} "
            f'msg="pakt m1 corpus log file={index:03d} event=checkpoint '
            f'latency_ms={(j * 7 + index) % 100} status=ok"\n'
        )
    return "".join(lines).encode("utf-8")


def make_json_block(index: int) -> bytes:
    lines = []
    for j in range(512):
        rec = {
            "ts": f"2026-12-22T12:00:{j % 60:02d}Z",
            "file": index,
            "seq": index * 100000 + j,
            "level": "info" if j % 17 else "warn",
            "service": f"pakt-svc-{index % 16:02d}",
            "payload": {
                "codec": "store" if j % 2 == 0 else "xz",
                "ok": True,
                "latency_ms": (j * 13 + index) % 250,
                "note": "deterministic m1 s5 mixed corpus record",
            },
        }
        lines.append(json.dumps(rec, separators=(",", ":"), sort_keys=True) + "\n")
    return "".join(lines).encode("utf-8")


def make_binary_block(index: int) -> bytes:
    out = bytearray()
    for j in range(2048):
        out.extend(struct.pack("<IIQ", index, j, (index << 32) ^ (j * 2654435761)))
        out.extend(f"|pakt-bin|{index:03d}|{j:04d}|".encode("ascii"))
    return bytes(out)


def make_probe_bytes(index: int) -> bytes:
    unit = (
        f"pakt m1-s5 random-access probe file {index} "
        "deterministic mixed-corpus marker line\n"
    ).encode("ascii")
    reps = PROBE_SIZE // len(unit) + 1
    return (unit * reps)[:PROBE_SIZE]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(4 * MIB), b""):
            h.update(chunk)
    return h.hexdigest()


def generate(root: Path, seed: int) -> dict:
    if root.exists():
        raise SystemExit(f"refusing to overwrite existing path: {root}")
    root.mkdir(parents=True)
    started = time.time()

    for i in range(LOGS_FILES):
        write_repeated(root / "logs" / f"log-{i:03d}.txt", make_log_block(i), LOGS_SIZE)
    for i in range(JSON_FILES):
        write_repeated(root / "json" / f"rec-{i:03d}.jsonl", make_json_block(i), JSON_SIZE)
    for i in range(BIN_FILES):
        write_repeated(root / "bin" / f"data-{i:03d}.bin", make_binary_block(i), BIN_SIZE)
    (root / "zeros").mkdir()
    with open(root / "zeros" / "zeros.bin", "wb", buffering=4 * MIB) as f:
        chunk = b"\x00" * MIB
        for _ in range(ZERO_SIZE // MIB):
            f.write(chunk)
    (root / "random").mkdir()
    rng = random.Random(seed ^ 0x52414E44)
    with open(root / "random" / "rand.bin", "wb", buffering=4 * MIB) as f:
        block = 16 * MIB
        for _ in range(RANDOM_SIZE // block):
            f.write(rng.randbytes(block))
    for i in range(PROBE_FILES):
        p = root / "probe" / f"p{i}.txt"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(make_probe_bytes(i))

    files = []
    for p in sorted(root.rglob("*")):
        if p.is_file():
            rel = p.relative_to(root).as_posix()
            files.append((rel, p.stat().st_size, sha256_file(p)))
    aggregate = hashlib.sha256()
    categories = {}
    total = 0
    for rel, size, digest in files:
        aggregate.update(f"{rel}\t{size}\t{digest}\n".encode("utf-8"))
        total += size
        cat = rel.split("/", 1)[0]
        entry = categories.setdefault(cat, {"files": 0, "bytes": 0})
        entry["files"] += 1
        entry["bytes"] += size
    manifest = {
        "generator": "tools/gen_m1_s5_corpus.py",
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S %z"),
        "seed": seed,
        "layout": {
            "logs": {"files": LOGS_FILES, "file_bytes": LOGS_SIZE},
            "json": {"files": JSON_FILES, "file_bytes": JSON_SIZE},
            "bin": {"files": BIN_FILES, "file_bytes": BIN_SIZE},
            "zeros": {"files": 1, "file_bytes": ZERO_SIZE},
            "random": {"files": 1, "file_bytes": RANDOM_SIZE},
            "probe": {"files": PROBE_FILES, "file_bytes": PROBE_SIZE},
        },
        "total_bytes": total,
        "logical_gib": round(total / GIB, 6),
        "file_count": len(files),
        "categories": categories,
        "aggregate_sha256": aggregate.hexdigest(),
        "aggregate_definition": (
            "sha256(concat(sorted rel_path + '\\t' + size + '\\t' + file_sha256 + '\\n'))"
        ),
        "files": [{"path": r, "size": s, "sha256": d} for r, s, d in files],
        "generation_seconds": round(time.time() - started, 3),
    }
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--seed", type=int, default=20261222)
    args = parser.parse_args()
    manifest = generate(Path(args.root), args.seed)
    out = Path(args.manifest)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    brief = {k: v for k, v in manifest.items() if k != "files"}
    print(json.dumps(brief, indent=2), flush=True)


if __name__ == "__main__":
    main()