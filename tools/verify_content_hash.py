#!/usr/bin/env python3
"""Independent verifier for plaintext STORE archives with content hashes.

Usage: python tools/verify_content_hash.py ARCHIVE --input-root DIRECTORY

Uses the same independent BLAKE3 reference as the existing vector tools and
their Python dependencies. Use with trusted fixtures: pack a directory with
`--plaintext --codec store` (content_hash is on by default; pass
`--content-hash` explicitly if desired) and pass its parent as --input-root.

Checks unfiltered STORE frames and the expected FILES hash flags against the
original files. Empty and multi-extent files are included. Reads the archive
into memory and is not a general archive validator or extractor.
"""
import argparse
from collections import defaultdict
from hmac import compare_digest
import struct
import sys
from pathlib import Path

from verify_vectors import LABELS, blake3_keyed, check, hkdf_expand_32
from verify_vectors_v1 import (
    BRICK_DIR_ENTRY_LEN,
    BRICK_HEADER_LEN,
    LABEL_BRICK,
    SUPERBLOCK_LEN,
    SUPERBLOCK_TAIL_LEN,
    ZERO_DEK,
    brick_key,
    decrypt_brick,
    parse_brick_plaintext,
    parse_key_slots,
    parse_manifest,
    parse_superblock,
)


def read_store_archive(archive: bytes) -> tuple[dict, list[bytes]]:
    check(len(archive) >= SUPERBLOCK_TAIL_LEN, "archive too short")
    sb_off = len(archive) - SUPERBLOCK_TAIL_LEN
    tail = archive[sb_off:]
    check(tail[:SUPERBLOCK_LEN] == tail[SUPERBLOCK_LEN:], "superblock copies differ")
    sb = parse_superblock(tail[:SUPERBLOCK_LEN])
    count = sb["total_bricks"]
    dir_start = sb["brick_dir_offset"]
    dir_end = dir_start + count * BRICK_DIR_ENTRY_LEN
    check(dir_end == sb["key_slots_offset"] < sb_off, "directory/keyslot offsets invalid")
    parse_key_slots(archive[dir_end:sb_off], sb["key_slot_count"])
    directory = archive[dir_start:dir_end]
    manifest_start = sb["manifest_brick"]
    check(manifest_start + sb["manifest_brick_count"] == count, "expected manifest at end")
    data_bricks = []
    manifest_parts = []
    next_off = 0
    for i in range(count):
        off, stored, flags, reserved = struct.unpack_from("<QIHH", directory, i * BRICK_DIR_ENTRY_LEN)
        check(flags == reserved == 0, "unexpected directory flags/reserved")
        payload_off = off + BRICK_HEADER_LEN
        next_end = payload_off + stored
        check(off == next_off and next_end <= dir_start, "brick outside expected range")
        hdr = archive[off:payload_off]
        check(hdr == struct.pack("<QIHH", i, stored, 0, 0), "brick header mismatch")
        plain = decrypt_brick(archive[payload_off:next_end], LABEL_BRICK + hdr, brick_key(ZERO_DEK, i))
        parts = parse_brick_plaintext([], plain, sb)
        if i < manifest_start:
            data_bricks.append(b"".join(parts))
        else:
            check(len(parts) == 1, "expected one STORE frame per manifest brick")
            manifest_parts.extend(parts)
        next_off = next_end
    check(next_off == dir_start, "trailing bytes before brick directory")
    return parse_manifest(b"".join(manifest_parts)), data_bricks


def verify(archive_path: Path, input_root: Path) -> tuple[int, int, int]:
    parsed, bricks = read_store_archive(archive_path.read_bytes())
    files = parsed["files"]
    extents = defaultdict(list)
    for idx, brick, off, size in parsed["extents"]:
        check(idx < len(files) and files[idx]["kind"] == 1, "extent not assigned to a regular file")
        check(brick < len(bricks) and off + size <= len(bricks[brick]), "extent outside data brick")
        extents[idx].append((brick, off, size))
    key = hkdf_expand_32(ZERO_DEK, LABELS["LABEL_FILE_HASH"])
    checked = empty = multi_extent = 0
    input_root = input_root.resolve(strict=True)
    check(input_root.is_dir(), "input root must be a directory")
    for idx, entry in enumerate(files):
        path = entry["path"]
        if entry["kind"] == 2:
            check(entry["flags"] == 0 and entry["content_hash"] is None and entry["size"] == 0,
                  f"unexpected directory hash, flags or size: {path}")
            continue
        check(entry["flags"] == 1 and entry["content_hash"] is not None,
              f"expected a content hash with no other flags: {path}")
        file_extents = extents.get(idx, ())
        check(sum(size for _, _, size in file_extents) == entry["size"], f"extent size mismatch: {path}")
        source_path = (input_root / path).resolve()
        check(source_path.is_relative_to(input_root) and source_path.is_file(), f"invalid source path: {path}")
        original = bytearray()
        with source_path.open("rb") as source:
            for brick, off, size in file_extents:
                chunk = source.read(size)
                check(chunk == bricks[brick][off:off + size], f"source bytes differ from archive: {path}")
                original.extend(chunk)
            check(not source.read(1), f"source has trailing bytes: {path}")
        check(compare_digest(blake3_keyed(key, bytes(original)), entry["content_hash"]),
              f"content hash mismatch: {path}")
        checked += 1
        empty += entry["size"] == 0
        multi_extent += len(file_extents) > 1
    check(checked > 0, "manifest contains no hashed regular files")
    return checked, empty, multi_extent


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("archive", type=Path)
    ap.add_argument("--input-root", required=True, type=Path,
                    help="directory corresponding to archive-relative manifest paths")
    args = ap.parse_args()
    try:
        checked, empty, multi_extent = verify(args.archive, args.input_root)
    except (AssertionError, OSError, ValueError, struct.error) as exc:
        print(f"VERIFY FAILED: {exc}", file=sys.stderr)
        return 1
    print(f"OK {checked} content hashes ({empty} empty, {multi_extent} multi-extent): {args.archive}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
