#!/usr/bin/env python3
"""Independent v8 fixture verifier; deliberately not a general archive reader."""

import argparse
import hashlib
import json
import struct
from pathlib import Path

from verify_vectors import (
    LABELS, blake3_hash, blake3_keyed, check, gf_inv, gf_mul,
    hkdf_expand_32, rs_eval_points, u32le, xchacha_open,
)
from verify_vectors_v1 import (
    LABEL_BRICK, ZERO_DEK, brick_key, merkle_root, parse_brick_plaintext, parse_key_slots,
)
from verify_vectors_v3 import parse_manifest_struct
from verify_vectors_v7 import (
    SIGNATURE_BLOCK_LEN, SIGNATURE_MESSAGE_LEN, parse_signed_superblock, verify_signature_block,
)

MAX_BLOCK = 20 * 1024 * 1024
ENTRY = struct.Struct("<IHHQQII32s")
ROW = struct.Struct("<QIHH")
ERROR_CODE = {
    "E_FORMAT": 1, "E_TRUNCATED": 2, "E_FLAG_UNKNOWN": 5, "E_CANON": 6,
    "E_HASH_MISMATCH": 10, "E_SB_MAC": 11, "E_BRICK_HEADER": 12,
    "E_BRICK_AUTH": 13, "E_MERKLE": 18, "E_ARG": 0x14,
}


class Rejected(ValueError):
    """Expected validation failure; ordinary Python errors must not count as passes."""


def require(condition, code, detail):
    if not condition:
        raise Rejected(code, detail)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def table(raw):
    require(len(raw) >= 4, "E_FORMAT", "FEC count missing")
    count, = struct.unpack_from("<I", raw)
    require(count > 0 and len(raw) == 4 + count * ENTRY.size, "E_FORMAT", "FEC count/length")
    entries = []
    for stripe, k, r, data, parity, size, reserved, mac in ENTRY.iter_unpack(raw[4:]):
        require(not reserved and 4 <= k <= 64 and 1 <= r <= 8 and 16 <= size <= MAX_BLOCK
                and data + k < 2**64 and parity + r < 2**64, "E_FORMAT", "FEC entry")
        require(not entries or stripe > entries[-1][0], "E_CANON", "stripe order")
        entries.append((stripe, k, r, data, parity, size, mac))
    return entries


def directory_row(raw):
    require(len(raw) >= ROW.size, "E_TRUNCATED", "directory row")
    row = ROW.unpack_from(raw)
    _, size, flags, reserved = row
    require(0 < size <= MAX_BLOCK and flags in (0, 1) and not reserved,
            "E_BRICK_HEADER", "directory row fields")
    return row


def directory(raw):
    require(len(raw) % ROW.size == 0, "E_FORMAT", "directory length")
    return [directory_row(raw[i:i + ROW.size]) for i in range(0, len(raw), ROW.size)]


def layout(entries, rows, total, manifest, manifest_count):
    require(manifest_count > 0 and manifest + manifest_count == total == len(rows),
            "E_FORMAT", "manifest or directory count")
    data_count = manifest - sum(entry[2] for entry in entries)
    require(data_count > 0, "E_FORMAT", "empty data region")
    for idx, (_, _, flags, _) in enumerate(rows):
        require(flags == int(data_count <= idx < manifest), "E_FORMAT", "directory region flags")
    cursor = data_count
    covered = set()
    for _, k, r, d, p, size, _ in entries:
        data = set(range(d, d + k))
        require(d + k <= data_count and not covered & data, "E_FORMAT", "data range")
        require(p == cursor and p + r <= manifest, "E_FORMAT", "parity ranges")
        require(max(row[1] for row in rows[d:d + k]) == size
                and all(row[1] == size for row in rows[p:p + r]), "E_FORMAT", "block length")
        covered.update(data)
        cursor += r
    return data_count, covered


def offsets(raw, file_len, slot_len):
    sb = parse_signed_superblock(raw)
    sb.update(zip(("manifest_brick", "manifest_brick_count", "pad_unit"),
                  struct.unpack_from("<QII", raw, 24)))
    sb.update(zip(("max_decoder_mem_kib", "max_frame_raw"), struct.unpack_from("<II", raw, 108)))
    sb["prev_superblock"], = struct.unpack_from("<Q", raw, 40)
    sb["fec_table_hash"] = raw[176:208]
    require(not sb["flags"] & ~11, "E_FLAG_UNKNOWN", "superblock flags")
    require(sb["flags"] in (10, 11) and raw[8:12] == b"\x01\0\x01\0",
            "E_FORMAT", "expected plaintext suite-1 FEC fixture")
    require(sb["pad_unit"] in (1024, 2048, 4096, 8192, 16384, 32768, 65536)
            and 0 < sb["max_frame_raw"] <= 16 * 1024 * 1024
            and sb["max_decoder_mem_kib"] > 0 and sb["generation"] == 1
            and sb["prev_superblock"] == 0 and sb["key_slot_count"] == 1
            and 0 < sb["manifest_brick_count"]
            and sb["manifest_brick"] + sb["manifest_brick_count"] <= sb["total_bricks"],
            "E_FORMAT", "superblock field ranges")
    length = sb["fec_table_len"]
    require(length >= 68 and (length - 4) % 64 == 0
            and sb["brick_dir_offset"] + sb["total_bricks"] * ROW.size == sb["fec_table_offset"]
            and sb["fec_table_offset"] + length == sb["key_slots_offset"]
            and 0 < slot_len <= 65536, "E_FORMAT", "metadata region lengths")
    primary = file_len - 1024
    slot_end = sb["key_slots_offset"] + slot_len
    if sb["flags"] & 1:
        require(sb["signature_len"] == SIGNATURE_BLOCK_LEN and sb["signature_offset"] == slot_end
                and slot_end + SIGNATURE_BLOCK_LEN == primary, "E_FORMAT", "signature placement")
    else:
        require(sb["signature_offset"] == sb["signature_len"] == 0 and slot_end == primary,
                "E_FORMAT", "unsigned tail placement")
    sb["superblock_offset"] = primary
    sb["superblock_mirror_offset"] = primary + 512
    return sb


def metadata(raw, keyed):
    check(len(raw) >= 1024 and raw[-1024:-512] == raw[-512:], "superblock copies")
    primary = raw[-1024:-512]
    fields = parse_signed_superblock(primary)
    d, t, s = (fields[name] for name in ("brick_dir_offset", "fec_table_offset", "key_slots_offset"))
    slot_end = fields["signature_offset"] or len(raw) - 1024
    sb = offsets(primary, len(raw), slot_end - s)
    fingerprint = None
    if sb["flags"] & 1:
        fingerprint, error = verify_signature_block(raw[slot_end:-1024], primary[:SIGNATURE_MESSAGE_LEN])
        require(error is None, error, "fixture signature")
    if keyed:
        key = hkdf_expand_32(ZERO_DEK, LABELS["LABEL_SB_MAC"])
        require(blake3_keyed(key, primary[:240]) == sb["sb_mac"], "E_SB_MAC", "sb_mac")
    for region, name in ((raw[d:t], "brick_dir_hash"), (raw[t:s], "fec_table_hash"),
                         (raw[s:slot_end], "key_slots_hash")):
        require(blake3_hash(region) == sb[name], "E_HASH_MISMATCH", name)
    parse_key_slots(raw[s:slot_end], sb["key_slot_count"])
    rows, entries = directory(raw[d:t]), table(raw[t:s])
    count, covered = layout(entries, rows, sb["total_bricks"], sb["manifest_brick"], sb["manifest_brick_count"])
    cursor = 0
    for offset, size, _, _ in rows:
        check(cursor == offset, "fixture bricks must be contiguous")
        cursor += ROW.size + size
    check(cursor == d, "fixture brick area must abut directory")
    return sb, rows, entries, count, covered, fingerprint


def expected_header(rows, idx):
    _, size, flags, reserved = rows[idx]
    return ROW.pack(idx, size, flags, reserved)


def payload(raw, rows, idx):
    offset, size, _, _ = rows[idx]
    return raw[offset + ROW.size:offset + ROW.size + size]


def header_ok(raw, rows, idx):
    offset = rows[idx][0]
    return raw[offset:offset + ROW.size] == expected_header(rows, idx)


def open_brick(raw, rows, idx):
    return xchacha_open(brick_key(ZERO_DEK, idx), bytes(24),
                        LABEL_BRICK + expected_header(rows, idx), payload(raw, rows, idx))


def authenticate_brick(raw, rows, idx):
    try:
        open_brick(raw, rows, idx)
    except ValueError:
        return False
    return True


def leaves(raw, rows):
    return [blake3_hash(b"\x00" + raw[off:off + ROW.size + length]) for off, length, _, _ in rows]


def parity_mac(stripe, blocks):
    key = hkdf_expand_32(ZERO_DEK, b"pakt/fec/v1" + u32le(stripe))
    return blake3_keyed(key, b"".join(blocks))


def verify_payloads(raw, sb, rows, entries, keyed):
    for idx, (_, _, flags, _) in enumerate(rows):
        require(header_ok(raw, rows, idx), "E_BRICK_HEADER", f"brick {idx} header")
        if keyed and not flags:
            require(authenticate_brick(raw, rows, idx), "E_BRICK_AUTH", f"brick {idx} AEAD")
    if keyed:
        for stripe, _, r, _, p, _, mac in entries:
            require(parity_mac(stripe, [payload(raw, rows, i) for i in range(p, p + r)]) == mac,
                    "E_BRICK_AUTH", f"stripe {stripe} parity_mac")
    hashes = leaves(raw, rows)
    require(merkle_root(hashes) == sb["merkle_root"], "E_MERKLE", "archive Merkle root")
    return hashes


def combine(points, blocks, target):
    """Interpolate one shard; calculate weights once using the v0 GF helpers."""
    out = bytearray(len(blocks[0]))
    for i, (x, block) in enumerate(zip(points, blocks)):
        num = den = 1
        for j, other in enumerate(points):
            if i != j:
                num = gf_mul(num, target ^ other)
                den = gf_mul(den, x ^ other)
        weight = gf_mul(num, gf_inv(den))
        multiples = bytes(gf_mul(weight, n) for n in range(256))
        for pos, value in enumerate(block.translate(multiples)):
            out[pos] ^= value
    return bytes(out)


def indices(entry):
    _, k, r, d, p, _, _ = entry
    return list(range(d, d + k)) + list(range(p, p + r))


def recover(raw, rows, entry, missing):
    _, k, r, _, _, size, _ = entry
    require(len(missing) <= r, "E_FORMAT", "too many erasures")
    shard_ids = indices(entry)
    points = rs_eval_points(k + r)
    available = [i for i, idx in enumerate(shard_ids) if idx not in missing][:k]
    blocks = [payload(raw, rows, shard_ids[i]).ljust(size, b"\0") for i in available]
    return {idx: combine([points[i] for i in available], blocks, points[i])
            for i, idx in enumerate(shard_ids) if idx in missing}


def repair(raw, known_missing=None):
    keyed = known_missing is None
    sb, rows, entries, _, _, _ = metadata(raw, keyed)
    output = bytearray(raw)
    changed = set()
    if not keyed:
        all_shards = {idx for entry in entries for idx in indices(entry)}
        require(known_missing and len(set(known_missing)) == len(known_missing)
                and set(known_missing) <= all_shards, "E_ARG", "missing indexes")
        for idx in set(range(len(rows))) - set(known_missing):
            require(header_ok(raw, rows, idx), "E_BRICK_HEADER", f"brick {idx} header")
    for entry in entries:
        stripe, k, r, d, p, _, mac = entry
        parity = set(range(p, p + r))
        if keyed:
            bad_data = {idx for idx in range(d, d + k) if not authenticate_brick(raw, rows, idx)}
            require(len(bad_data) <= r, "E_FORMAT", "too many data erasures")
            good_parity = parity_mac(stripe, [payload(raw, rows, i) for i in range(p, p + r)]) == mac
            require(good_parity or not bad_data, "E_BRICK_AUTH", "unusable parity with data erasures")
            missing = bad_data if good_parity else parity
            fix_headers = {idx for idx in indices(entry) if not header_ok(raw, rows, idx)}
        else:
            missing = set(known_missing) & set(indices(entry))
            fix_headers = missing
        restored = recover(raw, rows, entry, missing) if missing else {}
        for idx in restored.keys() | fix_headers:
            offset, length, _, _ = rows[idx]
            old = raw[offset:offset + ROW.size + length]
            new = expected_header(rows, idx) + (restored[idx][:length] if idx in restored else old[ROW.size:])
            output[offset:offset + len(new)] = new
            if new != old or not keyed:
                changed.add(idx)
    result = bytes(output)
    verify_payloads(result, sb, rows, entries, keyed)
    return result, changed


def patched(raw, patches):
    resized = bytearray(raw)
    for patch in patches:
        off, data = patch["offset"], bytes.fromhex(patch["hex"])
        check(data and 0 <= off <= len(raw) - len(data), "invalid vector patch")
        resized[off:off + len(data)] = data
    return bytes(resized)


def verify_files(raw, sb, rows, data_count, vec):
    def unpack_brick(idx):
        plain = open_brick(raw, rows, idx)
        return parse_brick_plaintext([], plain, sb)

    manifest_frames = [unpack_brick(i) for i in range(sb["manifest_brick"], sb["total_bricks"])]
    check(all(len(frames) == 1 for frames in manifest_frames), "manifest brick frame count")
    manifest = b"".join(frames[0] for frames in manifest_frames)
    files, extents, solid, dicts, sections = parse_manifest_struct(manifest)
    meta = dict(sections)[1]
    check(meta[:16].hex() == vec["uuid_hex"] and struct.unpack_from("<q", meta, 16)[0] == vec["created_ns"],
          "archive metadata identity")
    check(not solid and not dicts, "v8 fixture unexpectedly uses SOLID/DICTS")
    plain_data = [b"".join(unpack_brick(i)) for i in range(data_count)]
    rebuilt = [bytearray() for _ in files]
    for extent in extents:
        entry, idx, offset, length = (extent[key] for key in ("entry_index", "brick_index", "raw_offset", "length"))
        check(entry < len(files) and idx < data_count and 0 < length <= len(plain_data[idx]) - offset,
              "file extent must reference existing data bytes")
        rebuilt[entry].extend(plain_data[idx][offset:offset + length])
    observed = []
    for file, data in zip(files, rebuilt):
        check(file["kind"] == 1 and file["size"] == len(data), "file size or kind")
        observed.append({"path": file["path"].decode("utf-8"), "size": len(data), "sha256": sha(data)})
    check(observed == vec["files"], "manifest file data SHA-256")


def verify_positive(vec):
    raw = bytes.fromhex(vec["archive_hex"])
    check(len(raw) == vec["archive_len"] and sha(raw) == vec["archive_sha256"], "archive bytes")
    check(vec["secret"] == "plaintext" and bytes.fromhex(vec["dek_hex"]) == ZERO_DEK, "fixture DEK")
    sb, rows, entries, count, covered, fp = metadata(raw, True)
    for name, value in vec["superblock"].items():
        check((sb[name[:-4]].hex() if name.endswith("_hex") else sb[name]) == value, name)
    check(vec["pad_unit"] == sb["pad_unit"] and vec["max_frame_raw"] == sb["max_frame_raw"], "archive dimensions")
    check([dict(zip(("brick", "brick_offset", "stored_len", "flags", "reserved"), (i, *row)))
           for i, row in enumerate(rows)] == vec["directory"], "directory JSON")
    check([dict(zip(("stripe_id", "data_count", "parity_count", "data_start_brick",
                     "parity_start_brick", "block_len", "parity_mac_hex"), (*entry[:-1], entry[-1].hex())))
           for entry in entries] == vec["fec_table"], "FEC table JSON")
    check(count == vec["data_brick_count"] and [row[1] for row in rows[:count]] == vec["data_brick_stored_lens"],
          "data region metadata")
    check(len(entries) == vec["fec"]["stripes"] and all(entry[1:3] == (vec["fec"]["k"], vec["fec"]["r"])
          for entry in entries), "stripe configuration")
    check(sorted(set(range(count)) - covered) == vec.get("uncovered_tail_bricks", []), "uncovered data bricks")
    check([h.hex() for h in verify_payloads(raw, sb, rows, entries, True)] == vec["leaf_hashes_hex"], "leaves")
    verify_files(raw, sb, rows, count, vec)
    parity = {}
    for entry in entries:
        parity_ids = set(indices(entry)[entry[1]:])
        for idx, block in recover(raw, rows, entry, parity_ids).items():
            check(block == payload(raw, rows, idx), f"independent parity for brick {idx}")
            parity[str(idx)] = block.hex()
    check(parity == vec["parity_payloads_hex"], "parity payload JSON")
    check((fp is not None) == (vec["id"] == "V8.01"), "signed fixture flag")
    if fp is not None:
        check(fp.hex() == vec["key_fingerprint_hex"] and vec["signature_message_len"] == SIGNATURE_MESSAGE_LEN
              and sb["signature_len"] == vec["signature_block_len"]
              and raw[sb["signature_offset"]:-1024].hex() == vec["signature_block_hex"], "signature metadata")
    return raw


def expect_rejection(case, action, prefix=""):
    try:
        action()
    except Rejected as exc:
        code, detail = exc.args
        check(code == case[prefix + "expected_error"] and ERROR_CODE[code] == case[prefix + "expected_error_code"],
              f"{case.get('name', 'parity MAC fixture')}: got {code} ({detail})")
        return
    check(False, f"accepted {case.get('name', 'parity MAC fixture')}")


def verify_archive(raw):
    verify_payloads(raw, *metadata(raw, True)[:3], keyed=True)


def verify_derived(vectors, base):
    positive, structural, failures = vectors
    for vec in vectors:
        check(vec["source"] == "V8.00" and sha(base) == vec["source_archive_sha256"], "base fixture identity")
    damaged = patched(base, positive["patches"])
    check(sha(damaged) == positive["damaged_archive_sha256"], "damaged archive SHA-256")
    check(positive["no_key"]["missing"] == positive["damaged_bricks"], "repair missing indexes")
    for mode in ("no_key", "keyed"):
        case = positive[mode]
        result, changed = repair(damaged, case.get("missing"))
        check(result == base and sha(result) == case["expected_repaired_sha256"]
              and len(changed) == case["expected_repaired_bricks"]
              and changed == set(positive["damaged_bricks"]), f"{mode}: recovery bytes and count")
    for case in structural["fec_table_decode_cases"]:
        expect_rejection(case, lambda: table(bytes.fromhex(case["fec_table_hex"])))
    for case in structural["directory_entry_decode_cases"]:
        expect_rejection(case, lambda: directory_row(bytes.fromhex(case["directory_entry_hex"])))
    for case in structural["fec_table_layout_cases"]:
        entries = table(bytes.fromhex(case["fec_table_hex"]))
        rows = directory(bytes.fromhex(case["directory_hex"]))
        expect_rejection(case, lambda: layout(entries, rows, case["total_bricks"], case["manifest_brick"],
                                              case["manifest_brick_count"]))
    for case in structural["superblock_offset_cases"]:
        expect_rejection(case, lambda: offsets(bytes.fromhex(case["superblock_hex"]), case["file_len"],
                                               case["key_slots_bytes"]))
    for case in structural["archive_verify_cases"]:
        expect_rejection(case, lambda: verify_archive(patched(base, case["patches"])))
    case = failures["parity_mac_tamper_archive"]
    tampered = patched(base, case["patches"])
    check(sha(tampered) == case["archive_sha256"], "parity MAC case SHA-256")
    expect_rejection(case, lambda: verify_archive(tampered), prefix="verify_")
    for case in failures["repair_cases"]:
        tampered = patched(base, case["patches"])
        check(sha(tampered) == case["damaged_archive_sha256"] and case["expected_archive_unchanged"], case["name"])
        missing = case["missing"] if case["mode"] == "no_key" else None
        expect_rejection(case, lambda: repair(tampered, missing))
        check(sha(tampered) == case["damaged_archive_sha256"], "repair must not mutate input")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, nargs="?", default=Path(__file__).resolve().parents[1] / "vectors/v8")
    root = parser.parse_args().directory
    manifest = {}
    for line in (root / "MANIFEST.txt").read_text(encoding="utf-8").splitlines():
        digest, name = line.split("  ", 1)
        check(name not in manifest, "duplicate manifest filename")
        manifest[name] = digest
    paths = sorted(root.glob("v8*.json"))
    check(len(paths) == 6 and set(manifest) == {p.name for p in paths}, "v8 manifest file set")
    vectors = []
    for i, path in enumerate(paths):
        data = path.read_bytes()
        check(sha(data) == manifest[path.name], f"{path.name}: manifest SHA-256")
        vec = json.loads(data)
        check(vec["vector_set"] == "v8" and vec["id"] == f"V8.{i:02d}", f"{path.name}: vector identity")
        vectors.append(vec)
    base, _, _ = [verify_positive(vec) for vec in vectors[:3]]
    verify_derived(vectors[3:], base)
    print("ALL 6 V8 VECTORS OK")


if __name__ == "__main__":
    main()
