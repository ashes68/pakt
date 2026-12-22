#!/usr/bin/env python3
"""Deterministic m2-codec-v1 corpus generator (PAKT M2-S4/E-M2-11).

Generates text, logs, source, executable-like binary, incompressible data,
small files and SQLite/structured data from fixed seeds only. The file list,
sizes, per-file SHA-256 and concatenation SHA-256 are written as JSON so the
corpus can be frozen in docs/bench-results/m2/corpus-manifest.json.
"""

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import sys


VERSION = "m2-codec-v1"


class Rng:
    """Deterministic xorshift64* stream (independent of Python's random)."""

    def __init__(self, seed):
        self.state = seed & 0xFFFFFFFFFFFFFFFF or 0x9E3779B97F4A7C15

    def next_u64(self):
        x = self.state
        x ^= (x >> 12) & 0xFFFFFFFFFFFFFFFF
        x ^= (x << 25) & 0xFFFFFFFFFFFFFFFF
        x ^= (x >> 27) & 0xFFFFFFFFFFFFFFFF
        self.state = x & 0xFFFFFFFFFFFFFFFF
        return (self.state * 0x2545F4914F6CDD1D) & 0xFFFFFFFFFFFFFFFF

    def next_u32(self):
        return self.next_u64() >> 32

    def byte(self):
        return self.next_u64() >> 56

    def bytes(self, count):
        out = bytearray(count)
        i = 0
        while i + 8 <= count:
            out[i:i + 8] = self.next_u64().to_bytes(8, "little")
            i += 8
        if i < count:
            tail = self.next_u64().to_bytes(8, "little")
            out[i:] = tail[:count - i]
        return bytes(out)

    def below(self, limit):
        return self.next_u64() % limit


def gen_prose(target_bytes):
    rng = Rng(0x1111000000000001)
    subjects = [
        "the archive", "this filter", "the compressor", "a frame", "the decoder",
        "each block", "the manifest", "the reader", "the checksum", "a brick",
    ]
    verbs = [
        "keeps", "checks", "restores", "limits", "records", "reads", "writes",
        "splits", "verifies", "protects",
    ]
    objects = [
        "the exact byte stream", "every frame boundary", "the declared length",
        "the working set", "the deterministic output", "the history window",
        "the table frequencies", "the trailing bytes", "the archive layout",
        "the repeated distance",
    ]
    endings = [
        "before the next block starts.",
        "without changing frozen vectors.",
        "while keeping memory bounded.",
        "so the result stays reproducible.",
        "and reports a stable error code.",
        "under a warm cache workload.",
    ]
    out = bytearray()
    line_no = 0
    while len(out) < target_bytes:
        sentence = "{:05d}. {} {} {} {}".format(
            line_no,
            rng.below(2) and "In this section" or "For this case",
            subjects[rng.below(len(subjects))],
            verbs[rng.below(len(verbs))],
            objects[rng.below(len(objects))],
        )
        if line_no % 3 == 0:
            sentence += ", " + endings[rng.below(len(endings))]
        else:
            sentence += "."
        out.extend(sentence.encode("utf-8"))
        out.append(10)
        if line_no % 7 == 0:
            out.extend(b"\n")
        line_no += 1
    return bytes(out[:target_bytes])


def gen_logs(target_bytes):
    rng = Rng(0x2222000000000002)
    levels = ["INFO", "INFO", "INFO", "DEBUG", "WARN", "ERROR"]
    services = [
        "packer", "verifier", "layout", "codec", "filters", "source", "stream",
        "manifest",
    ]
    messages = [
        "frame encoded raw_len={} body_len={} elapsed_us={}",
        "brick verified index={} bytes={} checksum=ok",
        "random read offset={} len={} hits={}",
        "rANS stream decoded symbols={} bytes={}",
        "match finder chain depth={} distance={} length={}",
        "filter applied id={} param={} bytes={}",
        "manifest decoded entries={} extents={}",
        "budget precheck need_kib={} limit_kib={}",
        "key slot processed count={} kind={} bytes={}",
        "thread pool queued={} completed={}",
    ]
    out = bytearray()
    ts = 1797897600
    index = 0
    while len(out) < target_bytes:
        ts += rng.below(3)
        msg = messages[rng.below(len(messages))].format(
            rng.below(4 * 1024 * 1024),
            rng.below(1024 * 1024),
            rng.below(5000),
            rng.below(65536),
        )
        line = "2026-12-22T{:02d}:{:02d}:{:02d}Z {} [{}] req={:08x} {}\n".format(
            (ts // 3600) % 24,
            (ts // 60) % 60,
            ts % 60,
            levels[rng.below(len(levels))],
            services[rng.below(len(services))],
            rng.next_u32(),
            msg,
        )
        out.extend(line.encode("ascii"))
        index += 1
    return bytes(out[:target_bytes])


def gen_source(target_bytes):
    rng = Rng(0x3333000000000003)
    nouns = [
        "frame", "block", "table", "stream", "window", "history", "match",
        "literal", "entry", "record", "buffer", "cursor",
    ]
    out = bytearray()
    fn = 0
    while len(out) < target_bytes:
        name = nouns[rng.below(len(nouns))]
        other = nouns[rng.below(len(nouns))]
        out.extend(("// case {}\n".format(fn)).encode("ascii"))
        out.extend((
            "fn encode_{}_{}(input: &[u8], limit: usize) -> Result<Vec<u8>, Error> {{\n"
            "    let mut {}_state = 0usize;\n"
            "    let mut out = Vec::with_capacity(input.len());\n"
            "    for (index, &byte) in input.iter().enumerate() {{\n"
            "        if index >= limit {{ return Err(Error::Limit); }}\n"
            "        {}_state = {}_state.wrapping_add(usize::from(byte));\n"
            "        out.push(byte ^ ({}_state as u8));\n"
            "    }}\n"
            "    Ok(out)\n"
            "}}\n\n"
        ).format(fn, name, other, name, name, name).encode("ascii"))
        fn += 1
    return bytes(out[:target_bytes])


def gen_executable_like(target_bytes):
    rng = Rng(0x4444000000000004)
    out = bytearray()
    funcs = 0
    while len(out) < target_bytes:
        # Repeated prologue, constants, E8/E9 calls and a small string table.
        prologue = bytes([
            0x55, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x20,
            0x48, 0x8D, 0x05,
        ])
        out.extend(prologue)
        out.extend((rng.next_u32() & 0x7FFFFFFF).to_bytes(4, "little"))
        out.extend(b"\x48\x85\xc0\x74")
        out.append((rng.below(60) + 8) & 0xFF)
        for _ in range(10 + rng.below(18)):
            kind = rng.below(7)
            if kind == 0:
                out.append(0xE8)
                out.extend((rng.below(0x2000) * 2 + 0x100).to_bytes(4, "little"))
            elif kind == 1:
                out.append(0xE9)
                out.extend((rng.below(0x1000) * 2 + 0x40).to_bytes(4, "little"))
            elif kind == 2:
                out.extend(b"\x48\x89\xC7")
            elif kind == 3:
                out.extend(b"\x48\x8B\x45")
                out.append(rng.below(0x40))
            elif kind == 4:
                out.extend(b"\x0F\x84")
                out.extend((rng.below(0x400)).to_bytes(4, "little"))
            elif kind == 5:
                out.extend(b"\x31\xC0\x90\x90")
            else:
                out.extend((rng.below(0x100000)).to_bytes(4, "little"))
        tail = "pakt_m2_executable_blob_function_{:04d}_payload_".format(funcs).encode("ascii")
        out.extend(tail * 2)
        out.extend(b"\xC3")
        pad = (64 - (len(out) % 64)) % 64
        out.extend(b"\x90" * pad)
        funcs += 1
    return bytes(out[:target_bytes])


def gen_incompressible(target_bytes):
    return Rng(0x5555000000000005).bytes(target_bytes)


def gen_jsonl(target_bytes):
    rng = Rng(0x6666000000000006)
    categories = ["alpha", "beta", "gamma", "delta", "epsilon", "zeta"]
    out = bytearray()
    index = 0
    while len(out) < target_bytes:
        row = {
            "id": index,
            "category": categories[rng.below(len(categories))],
            "active": bool(rng.below(2)),
            "score": rng.below(100000),
            "tag": "group-{:02d}".format(rng.below(32)),
            "note": "structured record for codec corpus {:04d}".format(index % 257),
        }
        out.extend(json.dumps(row, separators=(",", ":"), sort_keys=True).encode("ascii"))
        out.append(10)
        index += 1
    return bytes(out[:target_bytes])


def gen_sqlite(path, rows):
    if os.path.exists(path):
        os.remove(path)
    for suffix in ("-journal", "-wal", "-shm"):
        if os.path.exists(path + suffix):
            os.remove(path + suffix)
    conn = sqlite3.connect(path)
    try:
        conn.execute("PRAGMA page_size=4096")
        conn.execute("PRAGMA journal_mode=DELETE")
        conn.execute("PRAGMA synchronous=OFF")
        conn.execute("PRAGMA locking_mode=EXCLUSIVE")
        conn.execute(
            "CREATE TABLE records (id INTEGER PRIMARY KEY, category TEXT NOT NULL, "
            "score INTEGER NOT NULL, tag TEXT NOT NULL, note TEXT NOT NULL)"
        )
        rng = Rng(0x7777000000000007)
        categories = ["alpha", "beta", "gamma", "delta", "epsilon", "zeta"]
        conn.execute("BEGIN")
        rows_data = []
        for index in range(rows):
            rows_data.append((
                index,
                categories[rng.below(len(categories))],
                rng.below(100000),
                "group-{:02d}".format(rng.below(32)),
                "structured sqlite row {:05d} category payload repeated".format(index % 509),
            ))
        conn.executemany(
            "INSERT INTO records(id, category, score, tag, note) VALUES (?, ?, ?, ?, ?)",
            rows_data,
        )
        conn.execute(
            "CREATE INDEX records_category_score ON records(category, score)"
        )
        conn.execute("COMMIT")
        conn.execute("VACUUM")
    finally:
        conn.close()
    for suffix in ("-journal", "-wal", "-shm"):
        if os.path.exists(path + suffix):
            os.remove(path + suffix)


def gen_small_files(root):
    rng = Rng(0x8888000000000008)
    configs = [
        ("small/configs/app.ini", b"[codec]\ntier=fast\nwindow=8MiB\nmax_frame=4MiB\n" * 4),
        ("small/configs/rules.toml", b"filters=[\"delta:1\",\"shuffle:2\",\"bcj-x86\"]\nthreads=1\n" * 3),
        ("small/docs/readme.txt", b"small file set for m2-codec-v1\n" * 12),
    ]
    for rel, data in configs:
        write_file(root, rel, data)
    for index in range(45):
        size = 64 + (index * 97) % 3900
        if index % 3 == 0:
            data = ("small record {:03d} codec corpus line\n".format(index) * (size // 32 + 1)).encode("ascii")[:size]
        elif index % 3 == 1:
            data = bytes(((index * 17 + i * 29) & 0xFF) for i in range(size))
        else:
            data = Rng(0x8888000000000000 + index).bytes(size)
        write_file(root, "small/mixed/file_{:03d}.bin".format(index), data)


def write_file(root, rel, data):
    path = os.path.join(root, *rel.split("/"))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(data)


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def build_corpus(output_dir):
    if os.path.isdir(output_dir):
        shutil.rmtree(output_dir)
    os.makedirs(output_dir)
    write_file(output_dir, "text/prose.txt", gen_prose(1_500_000))
    write_file(output_dir, "text/archive.log", gen_logs(2_000_000))
    write_file(output_dir, "source/generated.rs", gen_source(1_500_000))
    write_file(output_dir, "binary/executable_like.bin", gen_executable_like(2_000_000))
    write_file(output_dir, "compressed/incompressible.bin", gen_incompressible(4_000_000))
    write_file(output_dir, "structured/records.jsonl", gen_jsonl(1_000_000))
    sqlite_path = os.path.join(output_dir, "structured", "records.sqlite")
    os.makedirs(os.path.dirname(sqlite_path), exist_ok=True)
    gen_sqlite(sqlite_path, 16_000)
    gen_small_files(output_dir)


def collect_outputs(output_dir):
    files = []
    for current, dirs, names in os.walk(output_dir):
        dirs.sort()
        for name in sorted(names):
            full = os.path.join(current, name)
            rel = os.path.relpath(full, output_dir).replace(os.sep, "/")
            files.append((rel, full))
    files.sort(key=lambda item: item[0].encode("utf-8"))
    entries = []
    aggregate = hashlib.sha256()
    total = 0
    for rel, full in files:
        data_hash = sha256_file(full)
        size = os.path.getsize(full)
        entries.append({"path": rel, "size": size, "sha256": data_hash})
        total += size
        with open(full, "rb") as handle:
            while True:
                chunk = handle.read(1024 * 1024)
                if not chunk:
                    break
                aggregate.update(chunk)
    manifest = {
        "corpus_version": VERSION,
        "concat_order": "file path UTF-8 byte order; raw file bytes concatenated without headers",
        "total_bytes": total,
        "aggregate_sha256": aggregate.hexdigest(),
        "files": entries,
    }
    return manifest, files


def write_concat(files, concat_out):
    with open(concat_out, "wb") as out:
        for _rel, full in files:
            with open(full, "rb") as handle:
                shutil.copyfileobj(handle, out, length=1024 * 1024)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, help="directory for corpus files")
    parser.add_argument("--manifest", help="write corpus manifest JSON here")
    parser.add_argument("--concat-out", help="also write concatenated corpus stream")
    args = parser.parse_args()
    build_corpus(args.output)
    manifest, files = collect_outputs(args.output)
    if args.concat_out:
        write_concat(files, args.concat_out)
    text = json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"
    if args.manifest:
        os.makedirs(os.path.dirname(os.path.abspath(args.manifest)), exist_ok=True)
        with open(args.manifest, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
    sys.stdout.write(
        "corpus={} files={} bytes={} sha256={}\n".format(
            VERSION, len(manifest["files"]), manifest["total_bytes"],
            manifest["aggregate_sha256"],
        )
    )


if __name__ == "__main__":
    main()