#!/usr/bin/env python3
"""Generate the fixed synthetic corpora used in the PaktLZ FAST v2 A/B."""

import argparse
import hashlib
import json
import pathlib
import random


def make_corpora(outdir: pathlib.Path) -> dict[str, pathlib.Path]:
    outdir.mkdir(parents=True, exist_ok=True)
    paths = {}

    rng = random.Random(20261224)
    logs = outdir / "logs.bin"
    with logs.open("wb") as f:
        for i in range(180000):
            f.write(
                b"2026-12-24T12:00:%02d INFO worker-%02d req=%d route=/api/v1/items/%d status=%d latency_ms=%d\n"
                % (i % 60, i % 16, i, i % 5000, 200 + (i % 3), i % 97)
            )
            if i % 300 == 0:
                f.write(rng.randbytes(4096))
    paths["logs"] = logs

    rng = random.Random(20261225)
    code = outdir / "code.bin"
    with code.open("wb") as f:
        for i in range(90000):
            f.write(
                b"    pub fn compute_block_%d(state: &mut [u32; 8], input: &[u8]) -> Result<usize, CodecError> {\n"
                b"        let mut acc = %dusize; for (idx, chunk) in input.chunks_exact(4).enumerate() { acc = acc.wrapping_add(idx * %d); }\n"
                b"        state[%d] ^= acc as u32; Ok(acc)\n    }\n" % (i, i % 17, i % 13, i % 8)
            )
            if i % 150 == 0:
                f.write(rng.randbytes(8192))
    paths["code"] = code

    rng = random.Random(20261226)
    mixed = outdir / "mixed.bin"
    with mixed.open("wb") as f:
        for _ in range(4):
            f.write(rng.randbytes(2 * 1024 * 1024))
            f.write((b"The quick brown fox jumps over the lazy dog 0123456789. " * 48000)[:2 * 1024 * 1024])
    paths["mixed"] = mixed

    # Pure incompressible random data -> literal-only worst case
    rng = random.Random(20261227)
    rand_path = outdir / "random.bin"
    rand_path.write_bytes(rng.randbytes(16 * 1024 * 1024))
    paths["random"] = rand_path
    return paths


def make_frozen_m2(outdir: pathlib.Path) -> pathlib.Path:
    from gen_m2_codec_corpus import build_corpus

    manifest_path = (pathlib.Path(__file__).resolve().parents[1] /
                     "docs/bench-results/m2/corpus-manifest.json")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    source = outdir / "m2-files"
    build_corpus(source)
    concatenated = bytearray()
    for member in manifest["files"]:
        name = member["path"]
        data = (source / name).read_bytes()
        if name == "structured/records.sqlite":
            if not data.startswith(b"SQLite format 3\x00") or len(data) < 100:
                raise ValueError("invalid SQLite fixture header")
            # The producer version (header bytes 96..100) is informational.
            # The frozen corpus used SQLite 3.53.1, not the local runtime.
            data = data[:96] + (3_053_001).to_bytes(4, "big") + data[100:]
        if len(data) != member["size"] or hashlib.sha256(data).hexdigest() != member["sha256"]:
            raise ValueError(f"frozen m2-codec-v1 member differs: {name}")
        concatenated.extend(data)
    if (len(concatenated) != manifest["total_bytes"] or
            hashlib.sha256(concatenated).hexdigest() != manifest["aggregate_sha256"]):
        raise ValueError("frozen m2-codec-v1 aggregate differs")
    path = outdir / "real.bin"
    path.write_bytes(concatenated)
    return path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=pathlib.Path, help="new output directory")
    parser.add_argument("--with-m2", action="store_true", help="also rebuild and verify the frozen m2 corpus")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    paths = make_corpora(args.output)
    mib = 1024 * 1024
    random_bytes = paths["random"].read_bytes()
    mixed_bytes = paths["mixed"].read_bytes()
    for name, data in {
        "xz-random-8m": random_bytes[:8 * mib],
        "xz-mixed-8m": random_bytes[:6 * mib] + mixed_bytes[2 * mib:4 * mib],
        "xz-repeat-8m": random_bytes[:4 * mib] * 2,
        "xz-random-13m": random_bytes[:13 * mib],
    }.items():
        paths[name] = args.output / (name + ".bin")
        paths[name].write_bytes(data)
    if args.with_m2:
        paths["real"] = make_frozen_m2(args.output)
    for name, path in sorted(paths.items()):
        with path.open("rb") as stream:
            print(name, path.stat().st_size, hashlib.file_digest(stream, "sha256").hexdigest())


if __name__ == "__main__":
    main()
