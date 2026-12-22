#!/usr/bin/env python3
"""Independent Python verifier for Pakt (PAKT-1) M1 v1 golden vectors.

This script intentionally does NOT call any Pakt Rust code. It re-parses the
archive bytes and re-derives every M1 v1 value from the frozen v0.7/M1 layout
using the pure-Python helpers in verify_vectors.py (BLAKE3, CRC32C,
HKDF-SHA-256, LEB128) plus pycryptodome XChaCha20-Poly1305.

Run from the repository root:
    python tools/verify_vectors_v1.py [vectors/v1]
Success prints: ALL 1 V1 VECTORS OK
"""

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from verify_vectors import (  # noqa: E402
    blake3_hash,
    blake3_keyed,
    check,
    crc32c,
    fail,
    hkdf_expand_32,
    varint_decode,
)

ZERO_DEK = bytes(32)
SUPERBLOCK_LEN = 512
SUPERBLOCK_TAIL_LEN = 1024
BRICK_HEADER_LEN = 16
BRICK_DIR_ENTRY_LEN = 16
AEAD_TAG_LEN = 16
FILE_MAGIC = b"PAKTARCH"
SUPERBLOCK_TRAILER_MAGIC = b"PAKTSB01"
LABEL_BRICK = b"pakt/brick/v1"
LABEL_SB_MAC = b"pakt/sb-mac/v1"


def rd_u16(data: bytes, off: int) -> int:
    return struct.unpack_from("<H", data, off)[0]


def rd_u32(data: bytes, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0]


def rd_u64(data: bytes, off: int) -> int:
    return struct.unpack_from("<Q", data, off)[0]


def rd_i64(data: bytes, off: int) -> int:
    return struct.unpack_from("<q", data, off)[0]


class Reader:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def take(self, n: int) -> bytes:
        check(0 <= n <= len(self.data) - self.pos, "record truncated")
        out = self.data[self.pos : self.pos + n]
        self.pos += n
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return struct.unpack("<H", self.take(2))[0]

    def u32(self) -> int:
        return struct.unpack("<I", self.take(4))[0]

    def u64(self) -> int:
        return struct.unpack("<Q", self.take(8))[0]

    def i64(self) -> int:
        return struct.unpack("<q", self.take(8))[0]

    def varint(self) -> int:
        value, used = varint_decode(self.data[self.pos :])
        self.pos += used
        return value

    def done(self) -> bool:
        return self.pos == len(self.data)


def parse_superblock(raw: bytes) -> dict:
    check(len(raw) == SUPERBLOCK_LEN, "superblock must be 512 bytes")
    check(raw[:8] == FILE_MAGIC, "superblock leading magic mismatch")
    check(raw[504:512] == SUPERBLOCK_TRAILER_MAGIC, "superblock trailer magic mismatch")
    check(crc32c(raw[:140]) == rd_u32(raw, 140), "superblock CRC32C mismatch")
    check(raw[106:108] == b"\x00\x00", "superblock reserved1 must be zero")
    check(raw[272:504] == bytes(232), "superblock reserved area must be zero")
    sb = {
        "format_version": rd_u16(raw, 8),
        "suite_id": rd_u16(raw, 10),
        "flags": rd_u32(raw, 12),
        "total_bricks": rd_u64(raw, 16),
        "manifest_brick": rd_u64(raw, 24),
        "manifest_brick_count": rd_u32(raw, 32),
        "pad_unit": rd_u32(raw, 36),
        "prev_superblock": rd_u64(raw, 40),
        "generation": rd_u64(raw, 48),
        "merkle_root": raw[56:88],
        "brick_dir_offset": rd_u64(raw, 88),
        "key_slots_offset": rd_u64(raw, 96),
        "key_slot_count": rd_u16(raw, 104),
        "max_decoder_mem_kib": rd_u32(raw, 108),
        "max_frame_raw": rd_u32(raw, 112),
        "fec_table_offset": rd_u64(raw, 116),
        "fec_table_len": rd_u32(raw, 124),
        "signature_offset": rd_u64(raw, 128),
        "signature_len": rd_u32(raw, 136),
        "brick_dir_hash": raw[144:176],
        "fec_table_hash": raw[176:208],
        "key_slots_hash": raw[208:240],
        "sb_mac": raw[240:272],
    }
    check(sb["format_version"] == 1, "unexpected format_version")
    check(sb["suite_id"] == 1, "unexpected suite_id")
    check(sb["flags"] == 8, "v1 plaintext vector must have flags=PLAINTEXT")
    check(sb["pad_unit"] in (512, 4096, 65536, 1048576), "illegal pad_unit")
    check(0 < sb["max_frame_raw"] <= 8 * 1024 * 1024, "max_frame_raw out of range")
    check(sb["total_bricks"] >= 1 and sb["manifest_brick_count"] >= 1, "zero bricks")
    check(sb["key_slot_count"] == 1, "v1 vector must carry one plain keyslot")
    check(sb["manifest_brick"] + sb["manifest_brick_count"] <= sb["total_bricks"], "manifest range")
    check(sb["fec_table_offset"] == 0 and sb["fec_table_len"] == 0, "unexpected FEC")
    check(sb["fec_table_hash"] == bytes(32), "unexpected FEC hash")
    check(sb["signature_offset"] == 0 and sb["signature_len"] == 0, "unexpected signature")
    return sb


def decrypt_brick(plaintext_with_pad: bytes, aad: bytes, key: bytes) -> bytes:
    from Crypto.Cipher import ChaCha20_Poly1305

    check(len(plaintext_with_pad) >= AEAD_TAG_LEN, "brick ciphertext too short")
    cipher = ChaCha20_Poly1305.new(key=key, nonce=bytes(24))
    cipher.update(aad)
    try:
        return cipher.decrypt_and_verify(
            plaintext_with_pad[:-AEAD_TAG_LEN], plaintext_with_pad[-AEAD_TAG_LEN:]
        )
    except ValueError as exc:
        fail(f"brick AEAD authentication failed: {exc}")


def brick_key(dek: bytes, index: int) -> bytes:
    return hkdf_expand_32(dek, LABEL_BRICK + struct.pack("<Q", index))


def parse_brick_plaintext(frames: list[bytes], plaintext: bytes, sb: dict) -> list[bytes]:
    check(len(plaintext) % sb["pad_unit"] == 0, "brick plaintext not pad_unit aligned")
    rd = Reader(plaintext)
    logical = []
    while rd.pos < len(plaintext):
        if rd.pos == 0 or any(plaintext[rd.pos :]):
            check(len(plaintext) - rd.pos >= 4, "frame header truncated")
            start = rd.pos
            codec_id = rd.u8()
            frame_flags = rd.u8()
            filter_count = rd.u8()
            param_count = rd.varint()
            check(codec_id == 0, "v1 STORE vector contains non-STORE frame")
            check(frame_flags == 0 and filter_count == 0 and param_count == 0, "illegal M1 frame")
            raw_len = rd.varint()
            body_len = rd.varint()
            check(raw_len >= 1, "zero-length STORE frame")
            check(raw_len == body_len, "STORE raw_len/body_len mismatch")
            check(raw_len <= sb["max_frame_raw"], "frame raw_len exceeds max_frame_raw")
            body = rd.take(body_len)
            logical.append(body)
            frames.append((start, rd.pos))
        # After the last frame, the rest of the brick must be zero padding.
        # We only stop when the remainder is empty or all zero; the loop's
        # `any(...)` guard above prevents parsing padding as frames.
        if all(b == 0 for b in plaintext[rd.pos :]):
            break
    return logical


def parse_key_slots(region: bytes, count: int) -> list[dict]:
    rd = Reader(region)
    slots = []
    for _ in range(count):
        slot_len = rd.u16()
        raw = rd.take(slot_len - 2)
        check(58 <= slot_len <= 2048, "keyslot length out of range")
        check(raw[0] == 0, "v1 vector expected plaintext keyslot kind=0")
        check(raw[1:13] == bytes(12) and raw[13:20] == bytes(7), "plain keyslot non-zero KDF fields/pad0")
        check(raw[20:52] == bytes(32), "plain keyslot non-zero salt")
        label_len = struct.unpack_from("<H", raw, 52)[0]
        label = raw[54 : 54 + label_len].decode("utf-8")
        payload_len = struct.unpack_from("<H", raw, 54 + label_len)[0]
        check(payload_len == 0 and slot_len == 58 + label_len, "plain keyslot payload/length")
        slots.append({"slot_kind": 0, "label": label, "payload": b""})
    check(rd.done(), "keyslot region has trailing bytes")
    return slots


def parse_manifest(raw: bytes) -> dict:
    rd = Reader(raw)
    sections = {}
    prev_id = None
    while not rd.done():
        sid = rd.u8()
        if prev_id is not None:
            check(sid > prev_id, "manifest sections must be strictly ascending")
        prev_id = sid
        body = rd.take(rd.varint())
        sections[sid] = body
    check(set(sections) >= {1, 2, 3}, "manifest missing required sections")

    m = Reader(sections[1])
    uuid = m.take(16)
    created_ns = m.i64()
    generator = m.take(m.u8()).decode("utf-8")
    tier_id = m.u16()
    pad_unit = m.u32()
    max_mem = m.u32()
    cover_ratio_bp = m.u16()
    dedupe_id = m.u8()
    name_policy = m.u8()
    check(m.done(), "META trailing bytes")
    check(tier_id <= 3 and pad_unit in (512, 4096, 65536, 1048576), "META tier/pad invalid")
    check(0 < max_mem <= 24576 and cover_ratio_bp <= 2000, "META limits invalid")
    check(dedupe_id <= 1 and name_policy <= 1, "META policy invalid")

    f = Reader(sections[2])
    file_count = f.varint()
    files = []
    prev_path = None
    for _ in range(file_count):
        kind = f.u8()
        path = f.take(f.varint()).decode("utf-8")
        mode = f.u16()
        mtime_ns = f.i64()
        size = f.u64()
        flags = f.u8()
        content_hash = f.take(32) if flags & 1 else None
        check(kind in (1, 2), "file kind invalid")
        check(prev_path is None or prev_path < path.encode(), "FILES not strictly sorted")
        prev_path = path.encode()
        files.append(
            {
                "kind": kind,
                "path": path,
                "mode": mode,
                "mtime_ns": mtime_ns,
                "size": size,
                "flags": flags,
                "content_hash": content_hash,
            }
        )
    check(f.done(), "FILES trailing bytes")

    e = Reader(sections[3])
    extent_count = e.varint()
    extents = []
    prev_key = None
    for _ in range(extent_count):
        ext = (e.varint(), e.varint(), e.varint(), e.varint())
        key = ext[:3]
        check(prev_key is None or prev_key < key, "EXTENTS not strictly sorted")
        prev_key = key
        check(ext[3] > 0, "zero-length extent")
        extents.append(ext)
    check(e.done(), "EXTENTS trailing bytes")
    return {
        "meta": {
            "archive_uuid": uuid,
            "created_ns": created_ns,
            "generator": generator,
            "tier_id": tier_id,
            "pad_unit": pad_unit,
            "max_decoder_mem_kib": max_mem,
            "cover_ratio_bp": cover_ratio_bp,
            "dedupe_id": dedupe_id,
            "name_policy": name_policy,
        },
        "files": files,
        "extents": extents,
    }


def merkle_root(leaves: list[bytes]) -> bytes:
    check(len(leaves) >= 1, "empty Merkle tree")
    layer = list(leaves)
    while len(layer) > 1:
        nxt = []
        i = 0
        while i + 1 < len(layer):
            nxt.append(blake3_hash(b"\x01" + layer[i] + layer[i + 1]))
            i += 2
        if i < len(layer):
            nxt.append(blake3_hash(b"\x02" + layer[i]))
        layer = nxt
    return layer[0]


def verify_vector(vec: dict, manifest_line: str | None) -> None:
    manifest = bytes.fromhex(vec["manifest"]["hex"])
    archive = bytes.fromhex(vec["archive"]["hex"])
    check(len(manifest) == vec["manifest"]["len"], "manifest len mismatch")
    check(len(archive) == vec["archive"]["file_len"], "archive file_len mismatch")
    check(
        hashlib.sha256(archive).hexdigest() == vec["archive"]["sha256"],
        "archive SHA-256 mismatch",
    )

    # Tail superblock pair: primary and mirror must be identical and valid.
    sb_off = len(archive) - SUPERBLOCK_TAIL_LEN
    check(sb_off == vec["archive"]["superblock_offset"], "superblock_offset mismatch")
    tail = archive[sb_off:]
    check(tail[:SUPERBLOCK_LEN] == tail[SUPERBLOCK_LEN:], "primary/mirror superblock differ")
    sb = parse_superblock(tail[:SUPERBLOCK_LEN])
    a = vec["archive"]
    for key in ("format_version", "flags", "total_bricks", "brick_dir_offset", "key_slots_offset"):
        check(sb[key] == a[key], f"superblock {key} disagrees with vector JSON")
    check(sb["merkle_root"].hex() == a["merkle_root"], "merkle_root field mismatch")
    check(sb["brick_dir_hash"].hex() == a["brick_dir_hash"], "brick_dir_hash field mismatch")
    check(sb["key_slots_hash"].hex() == a["key_slots_hash"], "key_slots_hash field mismatch")
    check(sb["sb_mac"].hex() == a["sb_mac"], "sb_mac field mismatch")
    check(
        sb["pad_unit"] == vec["file"].get("pad_unit", sb["pad_unit"]),
        "file pad_unit mismatch",
    )

    # Region offsets: bricks -> directory -> keyslots -> superblock tail.
    dir_len = sb["total_bricks"] * BRICK_DIR_ENTRY_LEN
    check(sb["brick_dir_offset"] + dir_len == sb["key_slots_offset"], "directory/keyslot gap")
    check(sb["key_slots_offset"] < sb_off, "keyslot region out of bounds")
    dir_bytes = archive[sb["brick_dir_offset"] : sb["brick_dir_offset"] + dir_len]
    slots_bytes = archive[sb["key_slots_offset"] : sb_off]
    check(blake3_hash(dir_bytes) == sb["brick_dir_hash"], "brick directory hash mismatch")
    check(blake3_hash(slots_bytes) == sb["key_slots_hash"], "key slots region hash mismatch")

    derived_sb_key = hkdf_expand_32(ZERO_DEK, LABEL_SB_MAC)
    check(
        blake3_keyed(derived_sb_key, archive[sb_off : sb_off + 240]) == sb["sb_mac"],
        "sb_mac keyed hash mismatch",
    )

    slots = parse_key_slots(slots_bytes, sb["key_slot_count"])
    check(len(slots) == 1 and slots[0]["slot_kind"] == 0, "plaintext keyslot missing")

    # Decrypt and validate every brick; collect logical bytes and Merkle leaves.
    bricks = []
    leaves = []
    total_span = 0
    for i in range(sb["total_bricks"]):
        entry = dir_bytes[i * BRICK_DIR_ENTRY_LEN : (i + 1) * BRICK_DIR_ENTRY_LEN]
        brick_offset = rd_u64(entry, 0)
        stored_len = rd_u32(entry, 8)
        d_flags = rd_u16(entry, 12)
        d_reserved = rd_u16(entry, 14)
        check(d_flags == 0 and d_reserved == 0, "unexpected directory flags/reserved")
        file_pos = brick_offset
        check(file_pos + BRICK_HEADER_LEN + stored_len <= sb["brick_dir_offset"], "brick out of range")
        hdr = archive[file_pos : file_pos + BRICK_HEADER_LEN]
        check(rd_u64(hdr, 0) == i, "brick header index mismatch")
        check(rd_u32(hdr, 8) == stored_len, "brick header stored_len mismatch")
        check(rd_u16(hdr, 12) == 0 and rd_u16(hdr, 14) == 0, "brick header flags/reserved")
        check(stored_len % 16 == 0, "stored_len must be 16-byte multiple")
        payload = archive[file_pos + BRICK_HEADER_LEN : file_pos + BRICK_HEADER_LEN + stored_len]
        total_span += BRICK_HEADER_LEN + stored_len
        leaves.append(blake3_hash(b"\x00" + hdr + payload))
        plaintext = decrypt_brick(payload, LABEL_BRICK + hdr, brick_key(ZERO_DEK, i))
        check(len(plaintext) == stored_len - AEAD_TAG_LEN, "brick plaintext length mismatch")
        frames: list[tuple[int, int]] = []
        logical = parse_brick_plaintext(frames, plaintext, sb)
        bricks.append({"logical": b"".join(logical), "frames": frames, "size": len(logical)})

    check(total_span == sb["brick_dir_offset"], "brick area has hole/trailing data")
    check(merkle_root(leaves) == sb["merkle_root"], "Merkle root mismatch")

    # Reassemble the manifest from its designated bricks and verify it.
    manifest_count = sb["manifest_brick_count"]
    slices = []
    for k in range(manifest_count):
        idx = sb["manifest_brick"] + k
        check(idx < len(bricks), "manifest brick missing")
        check(bricks[idx]["size"] == 1, "manifest brick must hold exactly one frame")
        slices.append(bricks[idx]["logical"])
    check([len(s) for s in slices] == vec["manifest"]["slice_raw_lens"], "manifest slice lens mismatch")
    for slice_bytes in slices:
        check(len(slice_bytes) <= sb["max_frame_raw"], "manifest slice exceeds max_frame_raw")
    check(b"".join(slices) == manifest, "reassembled manifest bytes mismatch")
    check(vec["manifest"]["max_frame_raw"] == sb["max_frame_raw"], "manifest max_frame_raw mismatch")
    check(vec["manifest"]["manifest_brick"] == sb["manifest_brick"], "manifest_brick mismatch")
    check(
        vec["manifest"]["manifest_brick_count"] == sb["manifest_brick_count"],
        "manifest_brick_count mismatch",
    )

    parsed = parse_manifest(manifest)
    meta = parsed["meta"]
    check(meta["pad_unit"] == sb["pad_unit"], "manifest pad_unit disagrees with superblock")
    check(
        meta["max_decoder_mem_kib"] == sb["max_decoder_mem_kib"],
        "manifest max_decoder_mem_kib disagrees with superblock",
    )
    check(len(parsed["files"]) == 1, "v100 expected one file entry")
    file_entry = parsed["files"][0]
    check(file_entry["path"] == vec["file"]["path"], "file path mismatch")
    check(file_entry["size"] == vec["file"]["size"], "file size mismatch")
    check(len(parsed["extents"]) == 1, "v100 expected one extent")
    entry_idx, brick_idx, raw_off, length = parsed["extents"][0]
    check(entry_idx == 0 and brick_idx == 0 and raw_off == 0, "unexpected v100 extent")
    check(length == vec["file"]["size"], "extent length mismatch")
    check(brick_idx < len(bricks), "extent brick out of range")
    data = bricks[brick_idx]["logical"][raw_off : raw_off + length]
    check(data == bytes.fromhex(vec["file"]["data_hex"]), "extracted file data mismatch")
    check(
        raw_off + length == len(bricks[brick_idx]["logical"]),
        "v100 has unexpected trailing logical data",
    )

    if manifest_line is not None:
        expected = manifest_line.split()[0]
        check(hashlib.sha256(Path(vec["_path"]).read_bytes()).hexdigest() == expected, "MANIFEST.txt hash mismatch")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("vec_dir", nargs="?", default="vectors/v1")
    args = parser.parse_args()
    vec_dir = Path(args.vec_dir)
    manifest_txt = vec_dir / "MANIFEST.txt"
    lines = {}
    if manifest_txt.exists():
        for line in manifest_txt.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line:
                digest, name = line.split()
                lines[name] = line
    vectors = sorted(vec_dir.glob("v*.json"))
    check(vectors, f"no v1 vectors found in {vec_dir}")
    for path in vectors:
        vec = json.loads(path.read_text(encoding="utf-8"))
        vec["_path"] = str(path)
        check(vec.get("vector_set") == "v1", f"{path.name}: vector_set != v1")
        verify_vector(vec, lines.get(path.name))
        check(path.name in lines, f"{path.name}: missing from MANIFEST.txt")
        print(f"OK {path.name}")
    check(set(lines) == {p.name for p in vectors}, "MANIFEST.txt file list mismatch")
    print(f"ALL {len(vectors)} V1 VECTORS OK")


if __name__ == "__main__":
    main()