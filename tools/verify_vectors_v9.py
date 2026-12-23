#!/usr/bin/env python3
"""Verify E-M3-05 fixtures without invoking Rust or the Pakt CLI."""

import argparse
import json
import struct
from functools import lru_cache
from pathlib import Path

from verify_vectors import (
    LABELS, argon2id, blake3_hash, blake3_keyed, check, crc32c,
    hkdf_expand_32, hkdf_salted_32, parse_keyslot_full, u32le, xchacha_open,
)
from verify_vectors_v1 import (
    FILE_MAGIC, LABEL_BRICK, SUPERBLOCK_TRAILER_MAGIC, brick_key,
    merkle_root, parse_brick_plaintext,
)
from verify_vectors_v3 import parse_manifest_struct
from verify_vectors_v4 import mlkem_from_seed, open_recipient_slot
from verify_vectors_v7 import SIGNATURE_BLOCK_LEN, parse_signed_superblock, verify_signature_block
from verify_vectors_v8 import Rejected, directory, expected_header, layout, leaves, payload, require, sha, table

PASSWORD = b"pakt-v9-public-fixture"
WRONG_PASSWORD = b"pakt-v9-wrong-fixture"
PLAIN = None
RECIPIENTS = (0x11, 0x21, 0x31)
NAMES = (
    "v900_plain_rekey.json", "v901_recipient_history.json", "v902_shredded_history.json",
    "v903_resigned.json", "v904_dropped_signature.json", "v905_fec_rekey.json",
    "v906_negative.json",
)
ERRORS = {"E_FORMAT": 1, "E_MAGIC": 3, "E_UNLOCK_FAILED": 9,
          "E_HASH_MISMATCH": 10, "E_ARG": 0x14}


def block_at(raw, end):
    require(1024 <= end <= len(raw), "E_FORMAT", "tail bounds")
    tail = raw[end - 1024:end]
    copies = tail[:512], tail[512:]
    candidates = [copy for copy in copies if copy[504:] == SUPERBLOCK_TRAILER_MAGIC]
    require(candidates, "E_MAGIC", "both historical trailers")
    valid = [copy for copy in candidates if crc32c(copy[:140]) == struct.unpack_from("<I", copy, 140)[0]]
    require(valid and all(copy == valid[0] for copy in valid), "E_FORMAT", "duplicate superblock disagreement")
    block = valid[0]
    require(block[:8] == FILE_MAGIC, "E_MAGIC", "superblock magic")
    require(block[8:10] == b"\x01\0", "E_VERSION", "format version")
    check(block[10:12] == b"\x01\0", "v9 uses suite 1")
    sb = parse_signed_superblock(block)
    for name, fmt, off in (("manifest_brick", "Q", 24), ("manifest_brick_count", "I", 32),
                           ("pad_unit", "I", 36), ("prev", "Q", 40), ("max_mem", "I", 108),
                           ("max_frame_raw", "I", 112)):
        sb[name], = struct.unpack_from("<" + fmt, block, off)
    sb.update(block=block, pair=tuple(copies), end=end, fec_hash=block[176:208])
    return sb


def regions(raw, sb):
    flags, end = sb["flags"], sb["end"]
    d, s, f, fl = (sb[name] for name in ("brick_dir_offset", "key_slots_offset", "fec_table_offset", "fec_table_len"))
    n, m, mc = (sb[name] for name in ("total_bricks", "manifest_brick", "manifest_brick_count"))
    primary = end - 1024
    e = sb["signature_offset"] if flags & 1 else primary
    require(not flags & ~11 and 0 < mc <= n and m + mc == n and d + 16 * n <= s < e <= primary
            and 0 < e - s <= 65536 and 0 < sb["key_slot_count"] <= (e - s) // 58,
            "E_FORMAT", "metadata bounds")
    if flags & 2:
        require(f == d + 16 * n and fl > 0 and f + fl == s, "E_FORMAT", "FEC range")
    else:
        require(f == fl == 0 and sb["fec_hash"] == bytes(32) and d + 16 * n == s, "E_FORMAT", "unsigned FEC fields")
    if flags & 1:
        require(sb["signature_len"] == SIGNATURE_BLOCK_LEN and e + SIGNATURE_BLOCK_LEN == primary,
                "E_FORMAT", "signature range")
    else:
        require(sb["signature_offset"] == sb["signature_len"] == 0, "E_FORMAT", "unsigned signature fields")
    return raw[d:d + 16 * n], raw[f:s] if fl else b"", raw[s:e], (s, e)


def records(region, count):
    offset = 0
    slots = []
    for _ in range(count):
        require(offset + 2 <= len(region), "E_FORMAT", "slot length absent")
        length, = struct.unpack_from("<H", region, offset)
        require(58 <= length <= min(2048, len(region) - offset), "E_FORMAT", "slot length")
        slot = parse_keyslot_full(region[offset:offset + length])
        check(slot["label_len"] <= 64 and slot["kdf_flags"] == 0, "slot header")
        ids = slot["kdf_id"], slot["wrap_id"], slot["payload_len"]
        params = slot["m_kib"], slot["t"], slot["p"]
        if slot["kind"] == 1:
            check(ids == (1, 1, 48) and params == (262144, 4, 2) and any(slot["salt"]), "fixture password KDF")
        else:
            check(slot["kind"] in (0, 4) and params == (0, 0, 0) and slot["salt"] == bytes(32)
                  and ids == ((0, 0, 0) if slot["kind"] == 0 else (0, 3, 1168)), "plain/recipient slot header")
        slots.append(slot)
        offset += length
    require(offset == len(region), "E_FORMAT", "slot records do not consume region")
    return slots


@lru_cache(maxsize=8)
def password_kek(password, salt, m, t, p):
    return hkdf_salted_32(salt, argon2id(password, salt, m, t, p), LABELS["LABEL_KEK"])


@lru_cache(maxsize=3)
def identity(seed):
    return bytes([seed]) * 32, mlkem_from_seed(bytes([seed + 1]) * 64).expanded_dk


def open_slot(slot, credential):
    kind = slot["kind"]
    if kind == 0 and credential is None:
        return bytes(32)
    if kind == 1 and isinstance(credential, bytes):
        kek = password_kek(credential, slot["salt"], slot["m_kib"], slot["t"], slot["p"])
        return xchacha_open(kek, bytes(24), slot["aad"], slot["payload"])
    if kind == 4 and isinstance(credential, int):
        return open_recipient_slot(slot["record"], 58 + slot["label_len"], *identity(credential))
    return None


def unlock(slots, credential):
    for slot in slots:
        try:
            dek = open_slot(slot, credential)
        except ValueError:
            continue  # AEAD rejects a wrong fixture credential.
        if dek is not None:
            return dek
    raise Rejected("E_UNLOCK_FAILED", "no slot matches credential")


def authenticate(raw, sb, dek):
    block = sb["block"]
    fingerprint = None
    if sb["flags"] & 1:
        start = sb["signature_offset"]
        fingerprint, error = verify_signature_block(raw[start:sb["end"] - 1024], block[:272])
        require(error is None, error, "dual signature")
    key = hkdf_expand_32(dek, LABELS["LABEL_SB_MAC"])
    require(blake3_keyed(key, block[:240]) == sb["sb_mac"], "E_SB_MAC", "superblock MAC")
    return fingerprint


def walk(raw, credentials, cleared=()):
    sb = block_at(raw, len(raw))
    require(sb["generation"] == len(credentials), "E_FORMAT", "fixture generation count")
    _, _, slot_bytes, _ = regions(raw, sb)
    dek = unlock(records(slot_bytes, sb["key_slot_count"]), credentials[-1][0])
    chain = []
    while True:
        generation = sb["generation"]
        require(1 <= generation <= len(credentials), "E_FORMAT", "generation range")
        d, f, s, interval = regions(raw, sb)
        fp = authenticate(raw, sb, dek)
        require(blake3_hash(d) == sb["brick_dir_hash"] and (not f or blake3_hash(f) == sb["fec_hash"]),
                "E_HASH_MISMATCH", "directory or FEC hash")
        if generation in cleared:
            check(s == bytes(len(s)) and blake3_hash(s) != sb["key_slots_hash"], "historic slots must be zero, never the saved digest")
        else:
            require(blake3_hash(s) == sb["key_slots_hash"], "E_HASH_MISMATCH", "slot hash")
            slots = records(s, sb["key_slot_count"])
            secrets = credentials[generation - 1]
            check(len(slots) == len(secrets), "every slot must be matched by a fixture credential")
            for slot, credential in zip(slots, secrets):
                check(open_slot(slot, credential) == dek, "credential order or preserved DEK mismatch")
            check(bool(sb["flags"] & 8) == (secrets == (PLAIN,)), "plaintext flag/slot")
        chain.append(dict(sb, directory=d, fec=f, slots=s, slot_interval=interval, fingerprint=fp))
        if generation == 1:
            require(sb["prev"] == 0, "E_FORMAT", "root has a parent")
            return list(reversed(chain)), dek
        end = sb["prev"] + 1024
        require(end == sb["brick_dir_offset"] and end < sb["end"], "E_FORMAT", "append or parent bounds")
        parent = block_at(raw, end)
        require(parent["generation"] == generation - 1, "E_FORMAT", "nonconsecutive generation")
        sb = parent


def reject(name, action):
    try:
        action()
    except Rejected as exc:
        check(exc.args[0] == name, f"expected {name}, got {exc}")
    else:
        raise AssertionError(f"expected {name}, got success")


def verify_bricks(raw, chain, dek):
    root = chain[0]
    rows = directory(root["directory"])
    entries = table(root["fec"]) if root["fec"] else []
    manifest_index = root["manifest_brick"]
    if entries:
        data_count, _ = layout(entries, rows, root["total_bricks"], manifest_index, root["manifest_brick_count"])
    else:
        check(all(not row[2] for row in rows), "unexpected PARITY brick")
        data_count = manifest_index
    cursor = 0
    opened = {}
    for index, (offset, size, flags, _) in enumerate(rows):
        header = expected_header(rows, index)
        check(offset == cursor and raw[offset:offset + 16] == header, "brick layout/header")
        cursor = offset + 16 + size
        check(cursor <= root["brick_dir_offset"], "brick overlaps metadata")
        if not flags:
            plain = xchacha_open(brick_key(dek, index), bytes(24), LABEL_BRICK + header, payload(raw, rows, index))
            opened[index] = b"".join(parse_brick_plaintext([], plain, root))
    check(cursor == root["brick_dir_offset"] and merkle_root(leaves(raw, rows)) == root["merkle_root"], "brick extent or Merkle")
    for stripe, _, r, _, p, _, mac in entries:
        key = hkdf_expand_32(dek, LABELS["LABEL_FEC"] + u32le(stripe))
        check(blake3_keyed(key, b"".join(payload(raw, rows, i) for i in range(p, p + r))) == mac, "FEC parity MAC")
    manifest = b"".join(opened[i] for i in range(manifest_index, len(rows)))
    files, extents, solid, dicts, sections = parse_manifest_struct(manifest)
    check(not solid and not dicts and dict(sections)[1][:16] == bytes([0x91]) * 16, "v9 manifest identity")
    rebuilt = [bytearray() for _ in files]
    for row in extents:
        i, brick, off, n = (row[k] for k in ("entry_index", "brick_index", "raw_offset", "length"))
        check(i < len(files) and brick < data_count and 0 < n <= len(opened[brick]) - off, "manifest extent bounds")
        rebuilt[i].extend(opened[brick][off:off + n])
    check(len(files) == (4 if entries else 1), "fixture file count")
    for i, (file, data) in enumerate(zip(files, rebuilt)):
        check(file["path"] == f"v9-{i}.bin".encode() and file["size"] == len(data) == 1024
              and data == bytes([65 + i]) * 1024, "manifest path or reconstructed data")
    expected = ("total_bricks", "manifest_brick", "manifest_brick_count", "pad_unit", "max_mem",
                "max_frame_raw", "merkle_root", "directory", "fec")
    for gen in chain:
        check(all(gen[field] == root[field] for field in expected), "generation changed immutable archive fields")
        check(gen["pair"][0] == gen["pair"][1], "fixture primary/mirror byte identity")
    return files


def verify_negative(case, raw, plain, chain, credentials):
    name, error, code, exit, flips = (case[key] for key in ("case", "error", "code", "exit", "xor_one_offsets"))
    check(ERRORS[error] == code and exit == (2 if error == "E_ARG" else code), "error name/numeric/exit mapping")
    if name == "missing_confirmation":
        check(not flips and error == "E_ARG", "CLI-only parameter case; Rust checks actual parser")
        return
    if name == "protection_mode_change":
        check(not flips and error == "E_ARG" and block_at(plain, len(plain))["flags"] & 8,
              "plain → protected violates the fixture's frozen mode rule")
        return
    if name == "wrong_password":
        check(not flips, "wrong password case must use intact slot")
        reject(error, lambda: unlock(records(chain[0]["slots"], 1), WRONG_PASSWORD))
        return
    start = chain[0]["end"] - 1024
    expected = {"deep_trailer_magic": [start + 504, start + 1016],
                "deep_slot_hash": [chain[0]["slot_interval"][0] + 60]}
    check(flips == expected[name], "historical fixture edit locations")
    mutated = bytearray(raw)
    for offset in flips:
        mutated[offset] ^= 1
    reject(error, lambda: walk(bytes(mutated), credentials))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", nargs="?", default="vectors/v9", type=Path)
    directory_path = parser.parse_args().directory
    docs = []
    manifest = []
    for name in NAMES:
        content = (directory_path / name).read_bytes()
        manifest.append(f"{sha(content)}  {name}\n")
        docs.append(json.loads(content))
    check(sorted(p.name for p in directory_path.glob("*.json")) == sorted(NAMES), "unexpected/missing v9 vector")
    check((directory_path / "MANIFEST.txt").read_text(encoding="ascii") == "".join(manifest), "v9 SHA-256 manifest")
    credentials = ((PASSWORD,), RECIPIENTS[:2], RECIPIENTS[2:])
    plain = ((PLAIN,), (PLAIN,))
    archives = []
    metadata = []
    for i, doc in enumerate(docs[:6]):
        raw = bytes.fromhex(doc["archive_hex"])
        check(doc["vector"] == f"V9.0{i}" and len(raw) == doc["archive_len"] and sha(raw) == doc["archive_sha256"], "vector bytes")
        chain, dek = walk(raw, credentials if i in (1, 2) else plain, cleared=(1, 2) if i == 2 else ())
        verify_bricks(raw, chain, dek)
        archives.append(raw)
        metadata.append(chain)
    intact, shredded = metadata[1:3]
    expected = bytearray(archives[1])
    for gen in intact[:-1]:
        start, end = gen["slot_interval"]
        expected[start:end] = bytes(end - start)
    check(bytes(expected) == archives[2], "shred changed bytes outside historical slot ranges")
    for gen, credential in zip(shredded[:-1], (PASSWORD, RECIPIENTS[0])):
        reject("E_FORMAT", lambda: unlock(records(gen["slots"], gen["key_slot_count"]), credential))
    reject("E_UNLOCK_FAILED", lambda: unlock(records(intact[-1]["slots"], 1), RECIPIENTS[1]))
    r, d = metadata[3:5]
    check(r[0]["fingerprint"] and r[1]["fingerprint"] and r[0]["fingerprint"] != r[1]["fingerprint"], "re-signing changed signer")
    check(d[0]["fingerprint"] == r[0]["fingerprint"] and d[1]["fingerprint"] is None
          and archives[3][:r[0]["end"]] == archives[4][:d[0]["end"]], "drop preserves historical signature")
    check(not any(g["fec"] for c in metadata[:5] for g in c) and all(g["fec"] for g in metadata[5]), "FEC fixture coverage")
    check(docs[6]["vector"] == "V9.06" and [c["case"] for c in docs[6]["cases"]] == [
        "missing_confirmation", "protection_mode_change", "wrong_password", "deep_trailer_magic", "deep_slot_hash",
    ], "negative vector case list")
    for case in docs[6]["cases"]:
        verify_negative(case, archives[1], archives[0], intact, credentials)
    print("ALL 7 V9 VECTORS OK")


if __name__ == "__main__":
    main()
