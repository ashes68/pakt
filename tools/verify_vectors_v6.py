#!/usr/bin/env python3
"""Independent Python verifier for Pakt (PAKT-1) M2-S6 vectors/v6.

This script intentionally does NOT call any Pakt Rust code. It re-parses the
plaintext STORE archive bytes from vectors/v6 (V6.00 default content_hash on,
V6.01 explicitly off) using the pure-Python helpers from verify_vectors.py and
verify_vectors_v1.py, then independently checks the manifest flags, keyed
BLAKE3 content hashes, multi-extent file reassembly, Merkle root and archive
SHA-256.

Run from the repository root:
    python tools/verify_vectors_v6.py [vectors/v6]
Success prints: ALL 2 V6 VECTORS OK
"""

import argparse
import hashlib
import json
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from verify_vectors import (  # noqa: E402
    LABELS,
    blake3_hash,
    blake3_keyed,
    check,
    hkdf_expand_32,
)
from verify_vectors_v1 import (  # noqa: E402
    AEAD_TAG_LEN,
    BRICK_DIR_ENTRY_LEN,
    BRICK_HEADER_LEN,
    LABEL_BRICK,
    LABEL_SB_MAC,
    SUPERBLOCK_LEN,
    SUPERBLOCK_TAIL_LEN,
    ZERO_DEK,
    brick_key,
    decrypt_brick,
    merkle_root,
    parse_brick_plaintext,
    parse_key_slots,
    parse_manifest,
    parse_superblock,
    rd_u16,
    rd_u32,
    rd_u64,
)


def verify_archive(vec: dict) -> None:
    archive = bytes.fromhex(vec["archive_hex"])
    check(len(archive) == vec["archive_len"], f"{vec['id']}: archive_len mismatch")
    check(
        hashlib.sha256(archive).hexdigest() == vec["archive_sha256"],
        f"{vec['id']}: archive SHA-256 mismatch",
    )
    check(len(archive) > SUPERBLOCK_TAIL_LEN, "archive too short")
    sb_off = len(archive) - SUPERBLOCK_TAIL_LEN
    tail = archive[sb_off:]
    check(
        tail[:SUPERBLOCK_LEN] == tail[SUPERBLOCK_LEN:],
        "primary and mirror superblocks differ",
    )
    sb = parse_superblock(tail[:SUPERBLOCK_LEN])
    expected = vec["expected"]
    options = vec["options"]
    for key in ("total_bricks", "manifest_brick", "manifest_brick_count"):
        check(sb[key] == expected[key], f"{vec['id']}: superblock {key} mismatch")
    check(
        sb["manifest_brick"] == expected["data_bricks"],
        f"{vec['id']}: data_bricks mismatch",
    )
    check(sb["pad_unit"] == options["pad_unit"], "pad_unit mismatch")
    check(sb["max_frame_raw"] == options["max_frame_raw"], "max_frame_raw mismatch")
    check(
        sb["max_decoder_mem_kib"] == options["max_decoder_mem_kib"],
        "max_decoder_mem_kib mismatch",
    )

    dir_len = sb["total_bricks"] * BRICK_DIR_ENTRY_LEN
    check(sb["brick_dir_offset"] + dir_len == sb["key_slots_offset"], "directory gap")
    check(sb["key_slots_offset"] < sb_off, "keyslot region out of bounds")
    dir_bytes = archive[sb["brick_dir_offset"] : sb["brick_dir_offset"] + dir_len]
    slots_bytes = archive[sb["key_slots_offset"] : sb_off]
    check(
        blake3_hash(dir_bytes) == sb["brick_dir_hash"],
        "brick directory hash mismatch",
    )
    check(blake3_hash(slots_bytes) == sb["key_slots_hash"], "key slots hash mismatch")
    sb_key = hkdf_expand_32(ZERO_DEK, LABEL_SB_MAC)
    check(
        blake3_keyed(sb_key, archive[sb_off : sb_off + 240]) == sb["sb_mac"],
        "sb_mac mismatch",
    )
    slots = parse_key_slots(slots_bytes, sb["key_slot_count"])
    check(len(slots) == 1 and slots[0]["slot_kind"] == 0, "plaintext keyslot missing")

    bricks: list[bytes] = []
    leaves: list[bytes] = []
    total_span = 0
    for i in range(sb["total_bricks"]):
        entry = dir_bytes[i * BRICK_DIR_ENTRY_LEN : (i + 1) * BRICK_DIR_ENTRY_LEN]
        brick_offset = rd_u64(entry, 0)
        stored_len = rd_u32(entry, 8)
        check(rd_u16(entry, 12) == 0 and rd_u16(entry, 14) == 0, "directory flags")
        check(brick_offset == total_span, "bricks not contiguous")
        payload_off = brick_offset + BRICK_HEADER_LEN
        check(
            payload_off + stored_len <= sb["brick_dir_offset"],
            "brick out of range",
        )
        hdr = archive[brick_offset:payload_off]
        check(rd_u64(hdr, 0) == i, "brick index mismatch")
        check(rd_u32(hdr, 8) == stored_len, "brick stored_len mismatch")
        check(rd_u16(hdr, 12) == 0 and rd_u16(hdr, 14) == 0, "brick header flags")
        payload = archive[payload_off : payload_off + stored_len]
        total_span += BRICK_HEADER_LEN + stored_len
        leaves.append(blake3_hash(b"\x00" + hdr + payload))
        plain = decrypt_brick(payload, LABEL_BRICK + hdr, brick_key(ZERO_DEK, i))
        check(
            len(plain) == stored_len - AEAD_TAG_LEN,
            "brick plaintext length mismatch",
        )
        frames: list[tuple[int, int]] = []
        logical = parse_brick_plaintext(frames, plain, sb)
        bricks.append(b"".join(logical))
    check(total_span == sb["brick_dir_offset"], "brick area holes/trailing bytes")
    check(merkle_root(leaves) == sb["merkle_root"], "Merkle root mismatch")

    manifest_parts = []
    for k in range(sb["manifest_brick_count"]):
        idx = sb["manifest_brick"] + k
        check(idx < len(bricks), "manifest brick missing")
        manifest_parts.append(bricks[idx])
    manifest_raw = b"".join(manifest_parts)
    check(len(manifest_raw) == vec["manifest_len"], "manifest length mismatch")
    check(
        hashlib.sha256(manifest_raw).hexdigest() == vec["manifest_sha256"],
        "manifest SHA-256 mismatch",
    )
    parsed = parse_manifest(manifest_raw)
    meta = parsed["meta"]
    check(meta["archive_uuid"].hex() == vec["uuid_hex"], "META uuid mismatch")
    check(meta["created_ns"] == vec["created_ns"], "META created_ns mismatch")
    check(meta["tier_id"] == 0, "META tier_id mismatch")
    check(meta["pad_unit"] == options["pad_unit"], "META pad_unit mismatch")
    check(
        meta["max_decoder_mem_kib"] == options["max_decoder_mem_kib"],
        "META max_decoder_mem_kib mismatch",
    )
    check(meta["name_policy"] == options["name_policy"], "META name_policy mismatch")

    declared = vec["files"]
    files = parsed["files"]
    check(len(files) == len(declared), "manifest file count mismatch")
    for actual, want in zip(files, declared):
        check(actual["path"] == want["path"], "manifest path mismatch")
        check(actual["kind"] == want["kind"], "manifest kind mismatch")
        check(actual["size"] == want["size"], "manifest size mismatch")
        check(actual["flags"] == want["flags"], "manifest flags mismatch")
        want_hash = (
            bytes.fromhex(want["content_hash"])
            if want["content_hash"] is not None
            else None
        )
        check(actual["content_hash"] == want_hash, "manifest content_hash mismatch")

    extents = defaultdict(list)
    for idx, brick, off, size in parsed["extents"]:
        check(idx < len(files), "extent entry index out of range")
        check(files[idx]["kind"] == 1, "extent not assigned to regular file")
        check(brick < len(bricks) and off + size <= len(bricks[brick]), "extent out of range")
        extents[idx].append((brick, off, size))

    key = hkdf_expand_32(ZERO_DEK, LABELS["LABEL_FILE_HASH"])
    hashed_count = 0
    for idx, want in enumerate(declared):
        data = bytearray()
        for brick, off, size in extents[idx]:
            data.extend(bricks[brick][off : off + size])
        check(data.hex() == want["data_hex"], f"{want['path']}: archive data mismatch")
        check(len(data) == want["size"], f"{want['path']}: data length mismatch")
        if want["kind"] == 1:
            check(want["flags"] == (1 if options["content_hash"] else 0),
                  f"{want['path']}: unexpected flags")
            if options["content_hash"]:
                check(
                    len(want["content_hash"]) == 64,
                    f"{want['path']}: missing frozen content_hash",
                )
                derived = blake3_keyed(key, bytes(data))
                check(
                    derived.hex() == want["content_hash"],
                    f"{want['path']}: frozen content_hash mismatch",
                )
                check(
                    files[idx]["content_hash"] == derived,
                    f"{want['path']}: manifest content_hash mismatch",
                )
                hashed_count += 1
            else:
                check(files[idx]["content_hash"] is None,
                      f"{want['path']}: unexpected content_hash")
        else:
            check(want["flags"] == 0 and files[idx]["content_hash"] is None,
                  f"{want['path']}: directory hash/flags mismatch")
        if want["path"] == "multi.bin":
            check(len(extents[idx]) >= 2, "multi.bin must span multiple extents")
    check(hashed_count == expected["hashed_files"], "hashed file count mismatch")
    check(
        sum(1 for e in parsed["extents"] if e[0] == 2) >= 2,
        "multi.bin extents not covered across multiple bricks",
    )


def verify_vector(vec: dict) -> None:
    check(vec["vector_set"] == "v6", "unexpected vector_set")
    check(vec["secret"] == "plaintext", "v6 vectors must be plaintext")
    verify_archive(vec)
    print(f"OK  {vec['id']} ({vec['archive_len']} B, {vec['expected']['total_bricks']} bricks)")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("dir", type=Path, nargs="?", default=Path("vectors/v6"))
    args = ap.parse_args()
    names = [
        "v600_content_hash_default_archive.json",
        "v601_content_hash_opt_out_archive.json",
    ]
    try:
        for name in names:
            path = args.dir / name
            verify_vector(json.loads(path.read_text(encoding="utf-8")))
    except (AssertionError, OSError, ValueError, KeyError, IndexError) as exc:
        print(f"VERIFY FAILED: {exc}", file=sys.stderr)
        return 1
    print(f"ALL {len(names)} V6 VECTORS OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())