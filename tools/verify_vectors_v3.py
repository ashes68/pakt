#!/usr/bin/env python3
"""Independent Python verification of Pakt golden vectors v3 (M2-S5 DICTS/SOLID).

No pakt Rust crates or binaries are invoked. Reuses the pure-Python crypto helpers
in verify_vectors.py and decode_paktlz from verify_vectors_v2.py, plus standard library.
"""
from __future__ import annotations

import hashlib
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_vectors as v1
import verify_vectors_v2 as v2
from verify_vectors import check, fail, from_hex, load_json, varint_decode

ERRORS = {"E_FORMAT", "E_CANON", "E_TRUNCATED", "E_CODEC", "E_FRAME"}


def uvarint(n: int) -> bytes:
    check(n >= 0, "negative uvarint")
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def section(sec_id: int, body: bytes) -> bytes:
    return bytes([sec_id]) + uvarint(len(body)) + body


class Buf:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise SemErr("E_TRUNCATED")
        b = self.data[self.pos:self.pos + n]
        self.pos += n
        return b

    def u8(self) -> int:
        return self.take(1)[0]

    def varint(self) -> int:
        v = 0
        shift = 0
        for _ in range(10):
            b = self.u8()
            v |= (b & 0x7F) << shift
            if not (b & 0x80):
                if shift > 0 and b == 0:
                    raise SemErr("E_CANON")
                return v
            shift += 7
        raise SemErr("E_CANON")

    def done(self) -> bool:
        return self.pos == len(self.data)


class SemErr(Exception):
    def __init__(self, code: str):
        self.code = code


def decode_solid(body: bytes):
    b = Buf(body)
    count = b.varint()
    if count < 1:
        raise SemErr("E_FORMAT")
    groups = []
    prev_first = None
    for _ in range(count):
        mc = b.varint()
        if mc < 1:
            raise SemErr("E_FORMAT")
        members = []
        prev = None
        for _ in range(mc):
            m = b.varint()
            if prev is not None and m <= prev:
                raise SemErr("E_CANON")
            members.append(m)
            prev = m
        first = b.varint()
        bc = b.varint()
        if bc < 1:
            raise SemErr("E_FORMAT")
        if prev_first is not None and first <= prev_first:
            raise SemErr("E_CANON")
        prev_first = first
        groups.append({"members": members, "first_brick": first, "brick_count": bc})
    if not b.done():
        raise SemErr("E_FORMAT")
    return groups


def decode_dicts(body: bytes):
    b = Buf(body)
    count = b.varint()
    if count < 1:
        raise SemErr("E_FORMAT")
    dicts = []
    seen = set()
    for _ in range(count):
        codec = b.u8()
        if codec not in (0x01, 0x02, 0x10):
            raise SemErr("E_FORMAT")
        brick = b.varint()
        if brick in seen:
            raise SemErr("E_FORMAT")
        seen.add(brick)
        dicts.append({"codec": codec, "brick_index": brick})
    if not b.done():
        raise SemErr("E_FORMAT")
    return dicts


def decode_files(body: bytes):
    b = Buf(body)
    count = b.varint()
    files = []
    prev_path = None
    for _ in range(count):
        kind = b.u8()
        plen = b.varint()
        path = b.take(plen)
        if prev_path is not None and path <= prev_path:
            raise SemErr("E_CANON")
        prev_path = path
        mode = int.from_bytes(b.take(2), "little")
        mtime = int.from_bytes(b.take(8), "little", signed=True)
        size = int.from_bytes(b.take(8), "little")
        flags = b.u8()
        if flags & 1:
            b.take(32)
        files.append({"kind": kind, "path": path, "mode": mode, "mtime_ns": mtime,
                      "size": size, "flags": flags})
    if not b.done():
        raise SemErr("E_FORMAT")
    return files


def decode_extents(body: bytes):
    b = Buf(body)
    count = b.varint()
    exts = []
    prev_key = None
    for _ in range(count):
        e = b.varint()
        brick = b.varint()
        off = b.varint()
        ln = b.varint()
        key = (e, brick, off)
        if prev_key is not None and key <= prev_key:
            raise SemErr("E_CANON")
        prev_key = key
        exts.append({"entry_index": e, "brick_index": brick, "raw_offset": off, "length": ln})
    if not b.done():
        raise SemErr("E_FORMAT")
    return exts


def parse_sections(manifest: bytes):
    secs = []
    pos = 0
    while pos < len(manifest):
        sid = manifest[pos]
        pos += 1
        ln, used = varint_decode(manifest[pos:])
        pos += used
        if pos + ln > len(manifest):
            raise SemErr("E_TRUNCATED")
        body = manifest[pos:pos + ln]
        pos += ln
        if secs and sid <= secs[-1][0]:
            raise SemErr("E_CANON")
        secs.append((sid, body))
    return secs


def parse_manifest_struct(manifest: bytes):
    secs = parse_sections(manifest)
    ids = [s[0] for s in secs]
    if ids != sorted(ids) or len(set(ids)) != len(ids):
        raise SemErr("E_CANON")
    d = dict(secs)
    for req in (1, 2, 3):
        if req not in d:
            raise SemErr("E_FORMAT")
    if any(i not in (1, 2, 3, 4, 6) for i in ids):
        raise SemErr("E_FORMAT")
    if (4 in d) != (6 in d):
        raise SemErr("E_FORMAT")
    files = decode_files(d[2])
    extents = decode_extents(d[3])
    solid = decode_solid(d[4]) if 4 in d else []
    dicts = decode_dicts(d[6]) if 6 in d else []
    return files, extents, solid, dicts, secs


def validate_cross_table(manifest: bytes, total_bricks: int, manifest_brick: int,
                         manifest_brick_count: int):
    files, extents, solid, dicts, _ = parse_manifest_struct(manifest)
    if manifest_brick_count < 1 or manifest_brick + manifest_brick_count > total_bricks:
        raise SemErr("E_FORMAT")
    m_start = manifest_brick
    m_end = manifest_brick + manifest_brick_count
    dict_bricks = set()
    for d in dicts:
        if d["brick_index"] >= total_bricks or m_start <= d["brick_index"] < m_end:
            raise SemErr("E_FORMAT")
        if d["brick_index"] in dict_bricks:
            raise SemErr("E_FORMAT")
        dict_bricks.add(d["brick_index"])
    for f in files:
        if f["kind"] == 1 and f["size"] < 1:
            raise SemErr("E_FORMAT")
    for e in extents:
        if e["entry_index"] >= len(files) or e["brick_index"] >= total_bricks:
            raise SemErr("E_FORMAT")
        if e["brick_index"] in dict_bricks or m_start <= e["brick_index"] < m_end:
            raise SemErr("E_FORMAT")
        if files[e["entry_index"]]["kind"] != 1:
            raise SemErr("E_FORMAT")
    # Regular files: total extent length equals size and extents sorted per file.
    for i, f in enumerate(files):
        if f["kind"] != 1:
            continue
        if sum(e["length"] for e in extents if e["entry_index"] == i) != f["size"]:
            raise SemErr("E_FORMAT")
    solid_by_member = {m: gi for gi, g in enumerate(solid) for m in g["members"]}
    ranges = []
    prev_first = -1
    for gi, g in enumerate(solid):
        first = g["first_brick"]
        end = first + g["brick_count"]
        if first < 0 or first + g["brick_count"] > total_bricks:
            raise SemErr("E_FORMAT")
        if first <= prev_first:
            raise SemErr("E_CANON")
        prev_first = first
        if m_start < end and first < m_end:
            raise SemErr("E_FORMAT")
        if any(first <= db < end for db in dict_bricks):
            raise SemErr("E_FORMAT")
        if any(a < end and first < b for a, b in ranges):
            raise SemErr("E_FORMAT")
        ranges.append((first, end))
        for m in g["members"]:
            if m >= len(files) or files[m]["kind"] != 1 or files[m]["size"] < 1:
                raise SemErr("E_FORMAT")
            mexts = [e for e in extents if e["entry_index"] == m]
            if not mexts:
                raise SemErr("E_FORMAT")
            if any(e["brick_index"] < first or e["brick_index"] >= end for e in mexts):
                raise SemErr("E_FORMAT")
            if len({e["brick_index"] for e in mexts}) != 1:
                raise SemErr("E_FORMAT")
        if len(set(g["members"])) != len(g["members"]):
            raise SemErr("E_FORMAT")
    for e in extents:
        gi = solid_by_member.get(e["entry_index"])
        if gi is None and any(a <= e["brick_index"] < b for a, b in ranges):
            raise SemErr("E_FORMAT")
    return files, extents, solid, dicts


def encode_sections_from_json(v):
    meta = v["meta"]
    gen = meta["generator"].encode()
    mb = bytearray()
    mb += from_hex(meta["archive_uuid_hex"])
    mb += int(meta["created_ns"]).to_bytes(8, "little", signed=True)
    mb += bytes([len(gen)]) + gen
    mb += int(meta["tier_id"]).to_bytes(2, "little")
    mb += int(meta["pad_unit"]).to_bytes(4, "little")
    mb += int(meta["max_decoder_mem_kib"]).to_bytes(4, "little")
    mb += int(meta["cover_ratio_bp"]).to_bytes(2, "little")
    mb += bytes([meta["dedupe_id"], meta["name_policy"]])
    fb = bytearray(uvarint(len(v["files"])))
    for f in v["files"]:
        path = f["path"].encode()
        fb += bytes([f["kind"]]) + uvarint(len(path)) + path
        fb += int(f["mode"]).to_bytes(2, "little")
        fb += int(f["mtime_ns"]).to_bytes(8, "little", signed=True)
        fb += int(f["size"]).to_bytes(8, "little")
        fb += bytes([f["flags"]])
    eb = bytearray(uvarint(len(v["extents"])))
    for e in v["extents"]:
        for n in (e["entry_index"], e["brick_index"], e["raw_offset"], e["length"]):
            eb += uvarint(n)
    out = section(1, bytes(mb)) + section(2, bytes(fb)) + section(3, bytes(eb))
    if v.get("solid_groups"):
        sb = bytearray(uvarint(len(v["solid_groups"])))
        for g in v["solid_groups"]:
            sb += uvarint(len(g["members"]))
            for m in g["members"]:
                sb += uvarint(m)
            sb += uvarint(g["first_brick"]) + uvarint(g["brick_count"])
        out += section(4, bytes(sb))
    if v.get("dicts"):
        db = bytearray(uvarint(len(v["dicts"])))
        for d in v["dicts"]:
            db += bytes([d["codec_id"]]) + uvarint(d["brick_index"])
        out += section(6, bytes(db))
    return out


def expect_sem(fn, expected: str, label: str):
    try:
        fn()
    except SemErr as e:
        check(e.code == expected, f"{label}: expected {expected}, got {e.code}")
        return
    check(False, f"{label}: expected error {expected}, but passed")


def verify_v300(vdir: Path):
    v = load_json(vdir, "v300_dicts_solid_manifest.json")
    check(v["id"] == "V3.00", "V3.00 id mismatch")
    raw = from_hex(v["manifest_hex"])
    check(len(raw) == v["manifest_len"], "V3.00 len")
    check(hashlib.sha256(raw).hexdigest() == v["manifest_sha256"], "V3.00 sha256")
    check(encode_sections_from_json(v) == raw, "V3.00 independent manifest re-encode mismatch")
    check(v["section_order"] == [1, 2, 3, 4, 6], "V3.00 section order")
    secs = dict(parse_sections(raw))
    check(secs[4].hex() == v["solid_section_hex"], "V3.00 solid section hex")
    check(secs[6].hex() == v["dicts_section_hex"], "V3.00 dicts section hex")
    ct = v["cross_table"]
    validate_cross_table(raw, ct["total_bricks"], ct["manifest_brick"], ct["manifest_brick_count"])
    for case in v["negative_sections"]:
        body = from_hex(case["body_hex"])
        if case["kind"] == "solid":
            expect_sem(lambda b=body: decode_solid(b), case["expected_error"], f"V3.00 section {case['label']}")
        else:
            expect_sem(lambda b=body: decode_dicts(b), case["expected_error"], f"V3.00 section {case['label']}")
    for case in v["negative_manifests"]:
        m = from_hex(case["manifest_hex"])
        expect_sem(lambda m=m, c=case: validate_cross_table(
            m, c["total_bricks"], c["manifest_brick"], c["manifest_brick_count"]),
            case["expected_error"], f"V3.00 manifest {case['label']}")


def parse_frame_header(data: bytes, expected_codec: int):
    b = Buf(data)
    codec = b.u8()
    if codec != expected_codec:
        raise SemErr("E_CODEC")
    flags = b.u8()
    if flags != 0:
        raise SemErr("E_FRAME")
    fcount = b.u8()
    if fcount != 0:
        raise SemErr("E_FRAME")
    pcount = b.varint()
    if pcount > 1:
        raise SemErr("E_FRAME")
    params = [b.varint() for _ in range(pcount)]
    dict_ref = params[0] if pcount == 1 else 0
    if dict_ref != 0 and codec in (0x00, 0x11):
        raise SemErr("E_FRAME")
    raw_len = b.varint()
    if raw_len < 1:
        raise SemErr("E_FRAME")
    body_len = b.varint()
    if body_len < 1:
        raise SemErr("E_FRAME")
    if not b.done():
        raise SemErr("E_FORMAT")
    return {"codec_id": codec, "filter_count": fcount, "param_count": pcount,
            "dict_ref": dict_ref, "raw_len": raw_len, "body_len": body_len}


def verify_v301(vdir: Path):
    v = load_json(vdir, "v301_frame_dict_ref_params.json")
    check(v["id"] == "V3.01", "V3.01 id mismatch")
    for p in v["positive"]:
        h = from_hex(p["header_hex"])
        got = parse_frame_header(h, p["codec_id"])
        for key in ("codec_id", "filter_count", "dict_ref", "raw_len", "body_len"):
            check(got[key] == p[key], f"V3.01 {p['label']} {key} mismatch")
        if p["dict_ref"] != 0:
            check(p.get("legacy_decode_m1_error") == "E_CODEC",
                  f"V3.01 {p['label']} legacy strict error marker")
    for case in v["negative"]:
        h = from_hex(case["header_hex"])
        expect_sem(lambda h=h: parse_frame_header(h, h[0]),
                   case["expected_error"], f"V3.01 {case['label']}")


def parse_plaintext_frames(pt: bytes, max_raw: int):
    frames = []
    pos = 0
    while pos < len(pt):
        if all(x == 0 for x in pt[pos:]):
            return frames
        start = pos
        rd = Buf(pt[pos:])
        codec = rd.u8()
        flags = rd.u8()
        if flags != 0:
            fail("frame flags nonzero")
        fc = rd.u8()
        if fc != 0:
            fail("filters present in v3 fixture")
        pc = rd.varint()
        params = [rd.varint() for _ in range(pc)]
        raw_len = rd.varint()
        body_len = rd.varint()
        if raw_len < 1 or raw_len > max_raw:
            fail("raw_len out of range")
        body = rd.take(body_len)
        pos += rd.pos
        frames.append({"codec_id": codec, "param_count": pc, "params": params,
                       "dict_ref": params[0] if pc == 1 else 0, "raw_len": raw_len,
                       "body": body, "body_len": body_len, "start": start})
    return frames


def verify_v302(vdir: Path):
    v = load_json(vdir, "v302_dicts_solid_paktlz_archive.json")
    check(v["id"] == "V3.02", "V3.02 id mismatch")
    raw_archive = from_hex(v["archive_hex"])
    exp = v["expected"]
    check(len(raw_archive) == v["archive_len"], "V3.02 archive length")
    check(hashlib.sha256(raw_archive).hexdigest() == v["archive_sha256"], "V3.02 archive sha256")
    dictionary = from_hex(v["dictionary_hex"])
    check(hashlib.sha256(dictionary).hexdigest() == v["dictionary_sha256"], "V3.02 dictionary sha256")
    # Superblock trailer: last 1024 B = sb(512) || mirror(512).
    sb_bytes = raw_archive[-1024:-512]
    mirror = raw_archive[-512:]
    check(sb_bytes == mirror, "V3.02 superblock mirror mismatch")
    check(sb_bytes[:8] == b"PAKTARCH", "V3.02 superblock magic")
    check(sb_bytes[504:512] == b"PAKTSB01", "V3.02 superblock trailer magic")
    u16 = lambda off: int.from_bytes(sb_bytes[off:off + 2], "little")
    u32 = lambda off: int.from_bytes(sb_bytes[off:off + 4], "little")
    u64 = lambda off: int.from_bytes(sb_bytes[off:off + 8], "little")
    check(u16(8) == 1 and u16(10) == 1, "V3.02 superblock version/suite")
    flags = u32(12)
    total = u64(16)
    manifest_brick = u64(24)
    manifest_count = u32(32)
    pad_unit = u32(36)
    check(flags == 8, "V3.02 flags must be plaintext bit")
    check(total == exp["total_bricks"] == 3, "V3.02 total bricks")
    check(manifest_brick == exp["manifest_brick"] == 2, "V3.02 manifest brick")
    check(manifest_count == exp["manifest_brick_count"] == 1, "V3.02 manifest brick count")
    check(pad_unit == 4096, "V3.02 pad_unit")
    check(u64(40) == 0 and u64(48) == 1, "V3.02 prev/generation")
    check(u32(140) == v1.crc32c(sb_bytes[:140]), "V3.02 superblock CRC32C")
    dir_off = u64(88)
    slots_off = u64(96)
    slot_count = u16(104)
    check(slot_count == 1, "V3.02 key slot count")
    dir_len = total * 16
    check(slots_off == dir_off + dir_len, "V3.02 directory/slot adjacency")
    dir_bytes = raw_archive[dir_off:dir_off + dir_len]
    check(v1.blake3_hash(dir_bytes) == sb_bytes[144:176], "V3.02 brick directory hash")
    slot_region = raw_archive[slots_off:len(raw_archive) - 1024]
    check(v1.blake3_hash(slot_region) == sb_bytes[208:240], "V3.02 key slots hash")
    slot_len = int.from_bytes(slot_region[0:2], "little")
    check(len(slot_region) == 63 and slot_len == 63 and slot_region[2] == 0,
          "V3.02 plaintext kind-0 63 B key slot")
    dek = bytes(32)  # plaintext archives use the fixed all-zero DEK
    check(from_hex(v["dek_hex"]) == dek, "V3.02 fixture DEK assumption")
    brick_offsets = []
    stored_lens = []
    leaves = []
    plains = []
    for i in range(total):
        off, stored, bflags, reserved = struct.unpack_from("<QIHH", dir_bytes, i * 16)
        check(bflags == 0 and reserved == 0, f"V3.02 dir entry {i} flags/reserved")
        check(off + 16 + stored <= dir_off, f"V3.02 brick {i} overlaps directory")
        hdr = raw_archive[off:off + 16]
        hidx, hstored, hflags, hreserved = struct.unpack("<QIHH", hdr)
        check((hidx, hstored, hflags, hreserved) == (i, stored, 0, 0),
              f"V3.02 brick {i} header mismatch")
        payload = raw_archive[off + 16:off + 16 + stored]
        key = v1.hkdf_expand_32(dek, b"pakt/brick/v1" + i.to_bytes(8, "little"))
        pt = v1.xchacha_open(key, bytes(24), b"pakt/brick/v1" + hdr, payload)
        check(pt is not None, f"V3.02 brick {i} AEAD open failed")
        check(len(pt) % pad_unit == 0, f"V3.02 brick {i} not pad-aligned")
        check(len(pt) + 16 == stored, f"V3.02 brick {i} stored_len != plain + tag")
        leaves.append(v1.blake3_hash(b"\x00" + hdr + payload))
        plains.append(pt)
        brick_offsets.append(off)
        stored_lens.append(stored)
    # Merkle root for 3 leaves: node(leaf0, leaf1), then node(node01, lift(leaf2)).
    n01 = v1.blake3_hash(b"\x01" + leaves[0] + leaves[1])
    lift2 = v1.blake3_hash(b"\x02" + leaves[2])
    root = v1.blake3_hash(b"\x01" + n01 + lift2)
    check(root == sb_bytes[56:88], "V3.02 merkle root mismatch")
    sb_mac_key = v1.hkdf_expand_32(dek, v1.LABELS["LABEL_SB_MAC"])
    mac = v1.blake3_keyed(sb_mac_key, sb_bytes[:240])
    check(mac == sb_bytes[240:272], "V3.02 superblock MAC mismatch")
    frames0 = parse_plaintext_frames(plains[0], 256)
    check(len(frames0) == 1, "V3.02 brick0 must be single STORE dictionary frame")
    f0 = frames0[0]
    check(f0["codec_id"] == 0x00 and f0["param_count"] == 0, "V3.02 dict brick codec/params")
    check(f0["raw_len"] == f0["body_len"] == len(dictionary), "V3.02 dict brick raw len")
    check(f0["body"] == dictionary, "V3.02 dict brick payload")
    frames1 = parse_plaintext_frames(plains[1], 256)
    check(len(frames1) == 1, "V3.02 brick1 must be single solid PaktLZ frame")
    f1 = frames1[0]
    check(f1["codec_id"] == 0x01 and f1["dict_ref"] == 1, "V3.02 solid frame codec/dict_ref")
    members = v["members"]
    solid_raw = b"".join(from_hex(m["data_hex"]) for m in members)
    check(f1["raw_len"] == len(solid_raw), "V3.02 solid raw_len")
    dec = v2.decode_paktlz(f1["body"], f1["raw_len"], dictionary=dictionary)
    check(dec == solid_raw, "V3.02 PaktLZ dictionary decode mismatch")
    frames2 = parse_plaintext_frames(plains[2], 256)
    check(len(frames2) == 1, "V3.02 brick2 must be single STORE manifest frame")
    f2 = frames2[0]
    check(f2["codec_id"] == 0x00 and f2["param_count"] == 0, "V3.02 manifest frame")
    manifest = f2["body"]
    check(len(manifest) == v["manifest_len"], "V3.02 manifest len")
    check(hashlib.sha256(manifest).hexdigest() == v["manifest_sha256"], "V3.02 manifest sha256")
    files, extents, solid, dicts = validate_cross_table(manifest, 3, 2, 1)
    check(solid == [{"members": [0, 1, 2], "first_brick": 1, "brick_count": 1}],
          "V3.02 solid groups")
    check(dicts == [{"codec": 1, "brick_index": 0}], "V3.02 dicts")
    check([f["path"] for f in files] == [m["path"].encode() for m in members], "V3.02 paths")
    check([f["size"] for f in files] == [len(from_hex(m["data_hex"])) for m in members], "V3.02 sizes")
    off = 0
    for i, m in enumerate(members):
        data = from_hex(m["data_hex"])
        check(hashlib.sha256(data).hexdigest() == m["sha256"], f"V3.02 member {i} sha")
        me = [e for e in extents if e["entry_index"] == i]
        check(len(me) == 1, f"V3.02 member {i} extent count")
        check(me[0]["brick_index"] == 1 and me[0]["raw_offset"] == off
              and me[0]["length"] == len(data), f"V3.02 member {i} extent")
        off += len(data)
    check(off == len(solid_raw), "V3.02 extents cover solid raw")


def main():
    vdir = Path(sys.argv[1] if len(sys.argv) > 1 else "vectors/v3")
    manifest_txt = (vdir / "MANIFEST.txt").read_text(encoding="utf-8")
    for line in manifest_txt.splitlines():
        if not line.strip():
            continue
        digest, name = line.split()
        data = (vdir / name).read_bytes()
        check(hashlib.sha256(data).hexdigest() == digest, f"MANIFEST sha mismatch {name}")
        check(name in ("v300_dicts_solid_manifest.json", "v301_frame_dict_ref_params.json",
                       "v302_dicts_solid_paktlz_archive.json"), f"unexpected v3 file {name}")
    verify_v300(vdir)
    verify_v301(vdir)
    verify_v302(vdir)
    print("vectors/v3 independent Python verification PASS (V3.00, V3.01, V3.02)")


if __name__ == "__main__":
    main()
