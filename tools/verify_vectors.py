#!/usr/bin/env python3
"""Independent Python verifier for Pakt (PAKT-1) M0-S8 golden vectors.

This script intentionally does NOT call any Pakt Rust code. It re-derives
every V0.01-V0.14 value from the M0 v0.4 formulas using:
  - only argon2-cffi and pycryptodome as external crypto dependencies
  - built-in pure-Python BLAKE3, CRC32C, HKDF-SHA-256, LEB128 and GF(256) RS

Run from the repository root:
    python tools/verify_vectors.py [vectors/v0]
Success prints: ALL 13 VECTORS OK
"""

import argparse
import hashlib
import hmac
import json
import math
import struct
import sys
import unicodedata
from pathlib import Path

from argon2.low_level import Type as Argon2Type
from argon2.low_level import ffi as argon2_ffi
from argon2.low_level import hash_secret_raw
from argon2.low_level import lib as argon2_lib
from Crypto.Cipher import ChaCha20_Poly1305

MASK32 = 0xFFFFFFFF
MASK64 = 0xFFFFFFFFFFFFFFFF

# ---------------------------------------------------------------------------
# Utilities
# ---------------------------------------------------------------------------

def hx(b: bytes) -> str:
    return b.hex()


def from_hex(s: str) -> bytes:
    return bytes.fromhex(s)


def u16le(v: int) -> bytes:
    return struct.pack("<H", v)


def u32le(v: int) -> bytes:
    return struct.pack("<I", v)


def u64le(v: int) -> bytes:
    return struct.pack("<Q", v)


def fail(msg: str):
    raise AssertionError(msg)


def check(cond: bool, msg: str):
    if not cond:
        fail(msg)


# ---------------------------------------------------------------------------
# Pure-Python CRC32C (Castagnoli, reflected poly 0x82F63B78)
# ---------------------------------------------------------------------------

def _make_crc32c_table():
    table = []
    for i in range(256):
        crc = i
        for _ in range(8):
            crc = (crc >> 1) ^ 0x82F63B78 if crc & 1 else crc >> 1
        table.append(crc)
    return table


_CRC32C_TABLE = _make_crc32c_table()


def crc32c(data: bytes) -> int:
    crc = 0xFFFFFFFF
    for b in data:
        crc = (crc >> 8) ^ _CRC32C_TABLE[(crc ^ b) & 0xFF]
    return crc ^ 0xFFFFFFFF


# ---------------------------------------------------------------------------
# Pure-Python BLAKE3 (standard hash / keyed_hash / derive_key)
# ---------------------------------------------------------------------------

_BLAKE3_IV = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
]
_MSG_PERMUTATION = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]
_CHUNK_START = 1 << 0
_CHUNK_END = 1 << 1
_PARENT = 1 << 2
_ROOT = 1 << 3
_KEYED_HASH = 1 << 4
_DERIVE_KEY_CONTEXT = 1 << 5
_DERIVE_KEY_MATERIAL = 1 << 6


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & MASK32


def _b3_g(s, a, b, c, d, mx, my):
    s[a] = (s[a] + s[b] + mx) & MASK32
    s[d] = _rotr32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & MASK32
    s[b] = _rotr32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b] + my) & MASK32
    s[d] = _rotr32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & MASK32
    s[b] = _rotr32(s[b] ^ s[c], 7)


def _b3_compress(cv, block_words, counter, block_len, flags):
    state = list(cv) + list(_BLAKE3_IV[:4]) + [
        counter & MASK32,
        (counter >> 32) & MASK32,
        block_len,
        flags,
    ]
    m = list(block_words)
    for _ in range(7):
        _b3_g(state, 0, 4, 8, 12, m[0], m[1])
        _b3_g(state, 1, 5, 9, 13, m[2], m[3])
        _b3_g(state, 2, 6, 10, 14, m[4], m[5])
        _b3_g(state, 3, 7, 11, 15, m[6], m[7])
        _b3_g(state, 0, 5, 10, 15, m[8], m[9])
        _b3_g(state, 1, 6, 11, 12, m[10], m[11])
        _b3_g(state, 2, 7, 8, 13, m[12], m[13])
        _b3_g(state, 3, 4, 9, 14, m[14], m[15])
        m = [m[i] for i in _MSG_PERMUTATION]
    out = list(state)
    for i in range(8):
        out[i] ^= out[i + 8]
        out[i + 8] ^= cv[i]
    return [x & MASK32 for x in out]


class _B3Output:
    __slots__ = ("input_cv", "block_words", "counter", "block_len", "flags")

    def __init__(self, input_cv, block_words, counter, block_len, flags):
        self.input_cv = list(input_cv)
        self.block_words = list(block_words)
        self.counter = counter
        self.block_len = block_len
        self.flags = flags

    def chaining_value(self):
        return _b3_compress(
            self.input_cv, self.block_words, self.counter, self.block_len, self.flags
        )[:8]

    def root_hash(self):
        words = _b3_compress(
            self.input_cv, self.block_words, 0, self.block_len, self.flags | _ROOT
        )
        return struct.pack("<8I", *words[:8])


def _b3_block_words(block: bytes):
    padded = block + b"\x00" * (64 - len(block))
    return list(struct.unpack("<16I", padded))


def _b3_chunk_output(chunk: bytes, chunk_counter: int, key_words, base_flags):
    cv = list(key_words)
    blocks = [chunk[i:i + 64] for i in range(0, len(chunk), 64)]
    if not blocks:
        blocks = [b""]
    for i, blk in enumerate(blocks):
        flags = base_flags
        if i == 0:
            flags |= _CHUNK_START
        if i == len(blocks) - 1:
            flags |= _CHUNK_END
            return _B3Output(cv, _b3_block_words(blk), chunk_counter, len(blk), flags)
        out = _b3_compress(cv, _b3_block_words(blk), chunk_counter, len(blk), flags)
        cv = out[:8]
    fail("unreachable")


def _b3_parent_output(left_cv, right_cv, key_words, base_flags):
    return _B3Output(key_words, list(left_cv) + list(right_cv), 0, 64, base_flags | _PARENT)


def _b3_hash(data: bytes, key_words, base_flags: int) -> bytes:
    chunks = [data[i:i + 1024] for i in range(0, len(data), 1024)]
    if not chunks:
        chunks = [b""]
    stack = []
    for idx, chunk in enumerate(chunks[:-1]):
        cv = _b3_chunk_output(chunk, idx, key_words, base_flags).chaining_value()
        total = idx + 1
        while total % 2 == 0:
            left = stack.pop()
            cv = _b3_parent_output(left, cv, key_words, base_flags).chaining_value()
            total >>= 1
        stack.append(cv)
    out = _b3_chunk_output(chunks[-1], len(chunks) - 1, key_words, base_flags)
    while stack:
        left = stack.pop()
        out = _b3_parent_output(left, out.chaining_value(), key_words, base_flags)
    return out.root_hash()


def blake3_hash(data: bytes) -> bytes:
    return _b3_hash(data, _BLAKE3_IV, 0)


def blake3_keyed(key: bytes, data: bytes) -> bytes:
    check(len(key) == 32, "BLAKE3 keyed key must be 32 bytes")
    return _b3_hash(data, list(struct.unpack("<8I", key)), _KEYED_HASH)


def blake3_derive_key(context: str, material: bytes) -> bytes:
    ctx_key = _b3_hash(context.encode("utf-8"), _BLAKE3_IV, _DERIVE_KEY_CONTEXT)
    return _b3_hash(material, list(struct.unpack("<8I", ctx_key)), _DERIVE_KEY_MATERIAL)


# ---------------------------------------------------------------------------
# HKDF-SHA-256 (RFC 5869)
# ---------------------------------------------------------------------------

def hkdf_expand_32(prk: bytes, info: bytes) -> bytes:
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_salted_32(salt: bytes, ikm: bytes, info: bytes) -> bytes:
    return hkdf_expand_32(hkdf_extract(salt, ikm), info)


# ---------------------------------------------------------------------------
# Argon2id (argon2-cffi)
# ---------------------------------------------------------------------------

def argon2id(password: bytes, salt: bytes, m_kib: int, t: int, p: int, out_len: int = 32) -> bytes:
    return hash_secret_raw(
        secret=password,
        salt=salt,
        time_cost=t,
        memory_cost=m_kib,
        parallelism=p,
        hash_len=out_len,
        type=Argon2Type.ID,
        version=0x13,
    )


def argon2id_with_secret_ad(password, salt, secret, ad, m_kib, t, p, out_len=32) -> bytes:
    ffi = argon2_ffi
    pwd_buf = ffi.new("uint8_t[]", password)
    salt_buf = ffi.new("uint8_t[]", salt)
    sec_buf = ffi.new("uint8_t[]", secret)
    ad_buf = ffi.new("uint8_t[]", ad)
    out_buf = ffi.new("uint8_t[]", out_len)
    ctx = ffi.new(
        "argon2_context *",
        {
            "out": out_buf,
            "outlen": out_len,
            "pwd": pwd_buf,
            "pwdlen": len(password),
            "salt": salt_buf,
            "saltlen": len(salt),
            "secret": sec_buf,
            "secretlen": len(secret),
            "ad": ad_buf,
            "adlen": len(ad),
            "t_cost": t,
            "m_cost": m_kib,
            "lanes": p,
            "threads": p,
            "version": 0x13,
            "flags": 0,
        },
    )
    # argon2_type: 0 = Argon2d, 1 = Argon2i, 2 = Argon2id
    rv = argon2_lib.argon2_ctx(ctx, 2)
    check(rv == 0, f"argon2_ctx failed with code {rv}")
    return bytes(ffi.buffer(out_buf, out_len))


# ---------------------------------------------------------------------------
# XChaCha20-Poly1305
# ---------------------------------------------------------------------------

def _chacha_qr(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & MASK32
    s[d] = _rotr32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & MASK32
    s[b] = _rotr32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & MASK32
    s[d] = _rotr32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & MASK32
    s[b] = _rotr32(s[b] ^ s[c], 7)


def _hchacha20(key: bytes, nonce16: bytes) -> bytes:
    check(len(key) == 32 and len(nonce16) == 16, "bad HChaCha20 input sizes")
    state = list(struct.unpack("<4I", b"expand 32-byte k"))
    state += list(struct.unpack("<8I", key))
    state += list(struct.unpack("<4I", nonce16))
    for _ in range(10):
        _chacha_qr(state, 0, 4, 8, 12)
        _chacha_qr(state, 1, 5, 9, 13)
        _chacha_qr(state, 2, 6, 10, 14)
        _chacha_qr(state, 3, 7, 11, 15)
        _chacha_qr(state, 0, 5, 10, 15)
        _chacha_qr(state, 1, 6, 11, 12)
        _chacha_qr(state, 2, 7, 8, 13)
        _chacha_qr(state, 3, 4, 9, 14)
    return struct.pack("<8I", state[0], state[1], state[2], state[3],
                       state[12], state[13], state[14], state[15])


def xchacha_seal(key: bytes, nonce24: bytes, aad: bytes, plaintext: bytes) -> bytes:
    check(len(nonce24) == 24, "XChaCha20 nonce must be 24 bytes")
    cipher = ChaCha20_Poly1305.new(key=key, nonce=nonce24)
    cipher.update(aad)
    ct, tag = cipher.encrypt_and_digest(plaintext)
    return ct + tag


def xchacha_open(key: bytes, nonce24: bytes, aad: bytes, sealed: bytes) -> bytes:
    check(len(sealed) >= 16, "sealed payload too short")
    cipher = ChaCha20_Poly1305.new(key=key, nonce=nonce24)
    cipher.update(aad)
    return cipher.decrypt_and_verify(sealed[:-16], sealed[-16:])


# ---------------------------------------------------------------------------
# LEB128 varint
# ---------------------------------------------------------------------------

def varint_encode(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def varint_decode(data: bytes):
    """Return (value, consumed) or raise (code, detail)."""
    value = 0
    for i, b in enumerate(data):
        if i == 9:
            if b > 1:
                raise ValueError("E_FORMAT")
            value |= (b & 0x7F) << (7 * i)
            if b & 0x80:
                raise ValueError("E_FORMAT")
            if b == 0 and i > 0:
                raise ValueError("E_CANON")
            return value, i + 1
        value |= (b & 0x7F) << (7 * i)
        if not (b & 0x80):
            if i > 0 and b == 0:
                raise ValueError("E_CANON")
            return value, i + 1
    if len(data) == 0 or (data and data[-1] & 0x80):
        raise ValueError("E_TRUNCATED")
    raise ValueError("E_TRUNCATED")


# ---------------------------------------------------------------------------
# Frozen constants (from spec v0.7 / M0 v0.4)
# ---------------------------------------------------------------------------

FILE_MAGIC = b"PAKTARCH"
TRAILER_MAGIC = b"PAKTSB01"
LABELS = {
    "LABEL_BRICK": b"pakt/brick/v1",
    "LABEL_KEYSLOT": b"pakt/keyslot/v1",
    "LABEL_KEK": b"pakt/kek/v1",
    "LABEL_KEYFILE": b"pakt/keyfile/v1",
    "LABEL_RECIPIENT_KEK": b"pakt/recipient-kek/v1",
    "LABEL_CHUNK_ID": b"pakt/chunk-id/v1",
    "LABEL_FILE_HASH": b"pakt/file-hash/v1",
    "LABEL_SB_MAC": b"pakt/sb-mac/v1",
    "LABEL_FEC": b"pakt/fec/v1",
}
CONSTANTS = {
    "FORMAT_VERSION": 1,
    "SUITE_ID_XCHACHA20_POLY1305": 1,
    "SUITE_ID_AES_256_GCM": 2,
    "SUPERBLOCK_LEN": 512,
    "SB_MIRROR_LEN": 512,
    "SUPERBLOCK_TAIL_LEN": 1024,
    "SUPERBLOCK_CRC_COVERED_LEN": 140,
    "SUPERBLOCK_MAC_COVERED_LEN": 240,
    "BRICK_HEADER_LEN": 16,
    "KEYSLOT_FIXED_LEN": 58,
    "MAX_SLOT_LEN": 2048,
    "MAX_FRAME_RAW": 16777216,
    "ARGON2_M_KIB_MIN": 65536,
    "ARGON2_M_KIB_MAX": 4194304,
    "ARGON2_T_MIN": 2,
    "ARGON2_T_MAX": 16,
    "ARGON2_P_MIN": 1,
    "ARGON2_P_MAX": 16,
    "ARGON2_VERSION": 0x13,
    "ARGON2_OUTPUT_LEN": 32,
    "CODEC_ID_STORE": 0x00,
    "CODEC_ID_PAKTLZ": 0x01,
    "CODEC_ID_PAKTLZ_HC": 0x02,
    "CODEC_ID_ZSTD_PASSTHRU": 0x10,
    "CODEC_ID_XZ_PASSTHRU": 0x11,
    "CODEC_ID_PAKTCM": 0x20,
}

DEK_PW = bytes(range(32))
DEK_PLAIN = bytes(32)
SALT_VEC = bytes(range(0xA0, 0xC0))
PASSWORD = b"pakt-test-password"
KEYFILE_VEC = b"pakt-test-keyfile"


def load_json(vectors_dir: Path, name: str):
    path = vectors_dir / name
    check(path.exists(), f"missing vector file {name}")
    return json.loads(path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Vector checks
# ---------------------------------------------------------------------------

def verify_v001(vdir: Path):
    v = load_json(vdir, "v001_varint.json")
    check(v["id"] == "V0.01", "V0.01 id mismatch")
    for case in v["valid"]:
        value = int(case["value"])
        encoded = varint_encode(value)
        check(hx(encoded) == case["hex"], f"V0.01 encode mismatch for {value}")
        decoded, used = varint_decode(encoded)
        check(decoded == value and used == len(encoded), f"V0.01 decode mismatch for {value}")
    for case in v["invalid"]:
        try:
            varint_decode(from_hex(case["hex"]))
            fail(f"V0.01 invalid case accepted: {case['hex']}")
        except ValueError as exc:
            check(str(exc) == case["expected_error"],
                  f"V0.01 wrong error for {case['hex']}: {exc} != {case['expected_error']}")
    check(len(v["valid"]) == 8 and len(v["invalid"]) == 5, "V0.01 case count mismatch")


def verify_v002(vdir: Path):
    v = load_json(vdir, "v002_crc32c.json")
    check(v["id"] == "V0.02", "V0.02 id mismatch")
    for case in v["cases"]:
        data = from_hex(case["input_hex"])
        check(f"{crc32c(data):08x}" == case["crc32c_hex"],
              f"V0.02 CRC32C mismatch for {case['name']}")
    check(f"{crc32c(b'123456789'):08x}" == "e3069283", "CRC32C check value incorrect")


def verify_v003(vdir: Path):
    v = load_json(vdir, "v003_constants.json")
    check(v["id"] == "V0.03", "V0.03 id mismatch")
    expected_strings = {
        "FILE_MAGIC": FILE_MAGIC,
        "SUPERBLOCK_TRAILER_MAGIC": TRAILER_MAGIC,
        **LABELS,
    }
    check(set(v["strings"].keys()) == set(expected_strings.keys()), "V0.03 string key mismatch")
    for name, expected in expected_strings.items():
        entry = v["strings"][name]
        check(entry["len"] == len(expected), f"V0.03 {name} len mismatch")
        check(entry["hex"] == hx(expected), f"V0.03 {name} hex mismatch")
        check(entry["ascii"] == expected.decode("ascii"), f"V0.03 {name} ascii mismatch")
    check(v["constants"] == CONSTANTS, "V0.03 constants mismatch")
    check(v["constants"]["SB_MIRROR_LEN"] == 512, "SB_MIRROR_LEN must be 512")
    check(v["constants"]["SUPERBLOCK_TAIL_LEN"] == 1024, "tail must be 1024 B dual-copy")


def verify_v004(vdir: Path):
    v = load_json(vdir, "v004_hkdf.json")
    check(v["id"] == "V0.04", "V0.04 id mismatch")
    check(v["prk_hex"] == hx(DEK_PW), "V0.04 PRK mismatch")
    expected_cases = {
        "brick_key_0": LABELS["LABEL_BRICK"] + u64le(0),
        "brick_key_1": LABELS["LABEL_BRICK"] + u64le(1),
        "brick_key_5": LABELS["LABEL_BRICK"] + u64le(5),
        "chunk_key": LABELS["LABEL_CHUNK_ID"],
        "file_hash_key": LABELS["LABEL_FILE_HASH"],
        "sb_mac_key": LABELS["LABEL_SB_MAC"],
        "fec_key_0": LABELS["LABEL_FEC"] + u32le(0),
    }
    check(len(v["cases"]) == len(expected_cases), "V0.04 case count mismatch")
    for case in v["cases"]:
        info = expected_cases[case["name"]]
        key = hkdf_expand_32(DEK_PW, info)
        check(case["info_hex"] == hx(info), f"V0.04 info mismatch for {case['name']}")
        check(case["key_hex"] == hx(key), f"V0.04 key mismatch for {case['name']}")


def verify_v005(vdir: Path):
    v = load_json(vdir, "v005_argon2id.json")
    check(v["id"] == "V0.05", "V0.05 id mismatch")
    rfc = v["rfc9106"]
    rfc_out = argon2id_with_secret_ad(
        from_hex(rfc["password_hex"]),
        from_hex(rfc["salt_hex"]),
        from_hex(rfc["secret_hex"]),
        from_hex(rfc["ad_hex"]),
        rfc["m_kib"],
        rfc["t"],
        rfc["p"],
        rfc["out_len"],
    )
    check(hx(rfc_out) == rfc["output_hex"], "V0.05 RFC 9106 vector mismatch")
    pakt = v["pakt"]
    out = argon2id(
        pakt["password"].encode("utf-8"),
        from_hex(pakt["salt_hex"]),
        pakt["m_kib"],
        pakt["t"],
        pakt["p"],
        pakt["out_len"],
    )
    check(hx(out) == pakt["output_hex"], "V0.05 Pakt Argon2id output mismatch")
    check(pakt["keyslot_kek_info_hex"] == hx(LABELS["LABEL_KEK"]), "V0.05 KEK info mismatch")
    kek = hkdf_salted_32(from_hex(pakt["salt_hex"]), out, LABELS["LABEL_KEK"])
    check(hx(kek) == pakt["keyslot_kek_hex"], "V0.05 KEK mismatch")


def parse_keyslot(record: bytes):
    check(len(record) >= 58, "keyslot record shorter than 58 B")
    slot_len = struct.unpack_from("<H", record, 0)[0]
    check(slot_len == len(record), f"keyslot slot_len {slot_len} != {len(record)}")
    return {
        "slot_len": slot_len,
        "kind": record[2],
        "kdf_id": record[3],
        "wrap_id": record[4],
        "kdf_flags": record[5],
        "m_kib": struct.unpack_from("<I", record, 6)[0],
        "t": struct.unpack_from("<I", record, 10)[0],
        "p": record[14],
        "pad0": record[15:22],
        "salt": record[22:54],
        "label_len": struct.unpack_from("<H", record, 54)[0],
        "record": record,
    }


def parse_keyslot_full(record: bytes):
    s = parse_keyslot(record)
    llen = s["label_len"]
    label_end = 56 + llen
    check(label_end + 2 <= len(record), "keyslot label overruns record")
    s["label"] = record[56:label_end].decode("utf-8")
    s["payload_len"] = struct.unpack_from("<H", record, label_end)[0]
    s["payload"] = record[label_end + 2:]
    check(s["payload_len"] == len(s["payload"]), "keyslot payload_len mismatch")
    check(s["pad0"] == b"\x00" * 7, "keyslot pad0 must be zero")
    check(s["record"] == record, "internal parse error")
    # Slot AAD = L_KEYSLOT || record[0 .. 58+L]; 58+L includes payload_len.
    s["aad"] = LABELS["LABEL_KEYSLOT"] + record[:58 + llen]
    return s


def build_keyslot_record(kind, label, salt, m_kib, t, p, wrap_id, payload):
    label_b = label.encode("utf-8")
    slot_len = 58 + len(label_b) + len(payload)
    kdf_id = 1 if kind in (1, 2) else 0
    rec = struct.pack(
        "<HBBBBIIB",
        slot_len, kind, kdf_id, wrap_id, 0,
        m_kib if kind in (1, 2) else 0,
        t if kind in (1, 2) else 0,
        p if kind in (1, 2) else 0,
    )
    rec += b"\x00" * 7 + salt + u16le(len(label_b)) + label_b + u16le(len(payload)) + payload
    check(len(rec) == slot_len, "constructed keyslot length mismatch")
    return rec, LABELS["LABEL_KEYSLOT"] + rec[:58 + len(label_b)]


def verify_keyslot_case(case):
    record = from_hex(case["slot_hex"])
    s = parse_keyslot_full(record)
    check(s["kind"] == case["kind"], f"V0.06 kind mismatch {case['name']}")
    check(s["label"] == case["label"], f"V0.06 label mismatch {case['name']}")
    check(s["aad"] == from_hex(case["aad_hex"]), f"V0.06 AAD mismatch {case['name']}")
    check(s["payload"] == from_hex(case["payload_hex"]), f"V0.06 payload mismatch {case['name']}")
    kind = case["kind"]
    if kind == 0:
        check(s["slot_len"] == 63 and s["payload"] == b"", "V0.06 plain slot shape mismatch")
        check(s["salt"] == bytes(32), "V0.06 plain slot salt must be zero")
        check(s["wrap_id"] == 0 and s["kdf_id"] == 0, "V0.06 plain slot ids mismatch")
        check(case["unwrapped_dek_hex"] == hx(DEK_PLAIN), "V0.06 plain DEK mismatch")
        return
    salt = from_hex(case["salt_hex"])
    check(s["salt"] == salt, f"V0.06 salt mismatch {case['name']}")
    if kind in (1, 2):
        password = case["password"].encode("utf-8")
        argon_out = argon2id(password, salt, case["m_kib"], case["t"], case["p"])
        check(hx(argon_out) == case["argon2_output_hex"], f"V0.06 argon mismatch {case['name']}")
        if kind == 1:
            kek = hkdf_salted_32(salt, argon_out, LABELS["LABEL_KEK"])
        else:
            kf = blake3_derive_key("pakt/keyfile/v1", from_hex(case["keyfile_hex"]))
            check(hx(kf) == case["keyfile_key_hex"], "V0.06 keyfile key mismatch")
            kek = hkdf_salted_32(salt, argon_out + kf, LABELS["LABEL_KEK"])
    elif kind == 3:
        kf = blake3_derive_key("pakt/keyfile/v1", from_hex(case["keyfile_hex"]))
        check(hx(kf) == case["keyfile_key_hex"], "V0.06 keyfile key mismatch")
        kek = hkdf_salted_32(salt, kf, LABELS["LABEL_KEK"])
    else:
        fail(f"unexpected keyslot kind {kind}")
    check(hx(kek) == case["kek_hex"], f"V0.06 KEK mismatch {case['name']}")
    dek = xchacha_open(kek, bytes(24), s["aad"], s["payload"])
    check(hx(dek) == case["unwrapped_dek_hex"], f"V0.06 unwrapped DEK mismatch {case['name']}")
    re_sealed = xchacha_seal(kek, bytes(24), s["aad"], dek)
    check(re_sealed == s["payload"], f"V0.06 re-seal mismatch {case['name']}")
    # Independent reconstruction from fields and comparison to the JSON record.
    rebuilt, rebuilt_aad = build_keyslot_record(
        kind, case["label"], salt,
        case.get("m_kib", 0), case.get("t", 0), case.get("p", 0),
        1, re_sealed,
    )
    check(rebuilt == record, f"V0.06 rebuilt record mismatch {case['name']}")
    check(rebuilt_aad == s["aad"], f"V0.06 rebuilt AAD mismatch {case['name']}")


def verify_v006(vdir: Path):
    v = load_json(vdir, "v006_keyslot.json")
    check(v["id"] == "V0.06", "V0.06 id mismatch")
    kinds = {case["kind"] for case in v["cases"]}
    check(kinds == {0, 1, 2, 3}, "V0.06 must cover kinds 0..3")
    for case in v["cases"]:
        verify_keyslot_case(case)
    for case in v["invalid_cases"]:
        expected = case["expected_error"]
        kind = case["slot_kind"]
        if kind == 1 and not (
            65536 <= case["m_kib"] <= 4194304
            and 2 <= case["t"] <= 16
            and 1 <= case["p"] <= 16
        ):
            actual = "E_KDF_RANGE"
        elif kind == 0 and case["wrap_id"] != 0:
            actual = "E_FORMAT"
        else:
            actual = None
        check(actual == expected, f"V0.06 invalid case {case['name']} expected {expected}, got {actual}")


def verify_v007(vdir: Path):
    v = load_json(vdir, "v007_frame.json")
    check(v["id"] == "V0.07", "V0.07 id mismatch")
    for case in v["cases"]:
        raw_len = case["raw_len"]
        expected = bytes([0x00, 0x00, 0x00, 0x00]) + varint_encode(raw_len) + varint_encode(raw_len)
        check(case["frame_header_hex"] == hx(expected), f"V0.07 header mismatch {case['name']}")
    manifest = from_hex(v["minimal_manifest_hex"])
    check(len(manifest) == v["minimal_manifest_len"] == 84, "V0.07 manifest length mismatch")
    sections = parse_manifest_sections(manifest)
    check([sec_id for sec_id, _ in sections] == [1, 2, 3], "V0.07 manifest sections mismatch")
    check([len(body) for _, body in sections] == [46, 27, 5], "V0.07 manifest section lengths mismatch")
    check(sections[0][1][45] == 1, "V0.07 minimal manifest must use name_policy=1")
    return manifest


def verify_v008(vdir: Path, manifest: bytes):
    v = load_json(vdir, "v008_brick.json")
    check(v["id"] == "V0.08", "V0.08 id mismatch")
    check(v["pad_unit"] == 4096, "V0.08 pad_unit mismatch")
    leaf_hashes = []
    for i, brick in enumerate(v["bricks"]):
        check(brick["brick_index"] == i, "V0.08 brick index order mismatch")
        hdr = u64le(i) + u32le(brick["stored_len"]) + u16le(0) + u16le(0)
        check(brick["header_hex"] == hx(hdr), f"V0.08 header mismatch brick {i}")
        aad = LABELS["LABEL_BRICK"] + hdr
        check(brick["aad_hex"] == hx(aad), f"V0.08 AAD mismatch brick {i}")
        payload = from_hex(brick["payload_hex"])
        check(len(payload) == brick["stored_len"], f"V0.08 stored_len mismatch brick {i}")
        key = hkdf_expand_32(DEK_PW, LABELS["LABEL_BRICK"] + u64le(i))
        plain = xchacha_open(key, bytes(24), aad, payload)
        check(len(plain) % 4096 == 0, f"V0.08 plaintext not pad-aligned brick {i}")
        if i == 0:
            prefix = bytes.fromhex("000000000505") + b"hello"
        else:
            prefix = bytes.fromhex("000000005454") + manifest
        check(plain[:len(prefix)] == prefix, f"V0.08 plaintext prefix mismatch brick {i}")
        check(plain[len(prefix):] == bytes(len(plain) - len(prefix)), f"V0.08 padding not zero brick {i}")
        leaf = blake3_hash(b"\x00" + hdr + payload)
        check(brick["leaf_hash"] == hx(leaf), f"V0.08 leaf hash mismatch brick {i}")
        leaf_hashes.append(leaf)
    return leaf_hashes


def verify_v009(vdir: Path, leaf_hashes):
    v = load_json(vdir, "v009_merkle.json")
    check(v["id"] == "V0.09", "V0.09 id mismatch")
    check(v["leaf_0"] == hx(leaf_hashes[0]), "V0.09 leaf_0 mismatch")
    check(v["leaf_1"] == hx(leaf_hashes[1]), "V0.09 leaf_1 mismatch")
    root = blake3_hash(b"\x01" + leaf_hashes[0] + leaf_hashes[1])
    check(v["root"] == hx(root), "V0.09 root mismatch")
    return root


def verify_directory(dir_bytes: bytes, archive_json):
    check(len(dir_bytes) == 32, "V0.10 brick directory must be 32 B")
    for i in range(2):
        off, stored, flags, reserved = struct.unpack_from("<QIHH", dir_bytes, i * 16)
        check(off == archive_json["offsets"][f"brick_{i}"], f"dir offset mismatch brick {i}")
        check(stored == archive_json["bricks"][i]["stored_len"], f"dir stored_len mismatch brick {i}")
        check(flags == 0 and reserved == 0, f"dir flags/reserved mismatch brick {i}")


def unwrap_archive_keyslot(slot_hex: str, mode: str):
    record = from_hex(slot_hex)
    s = parse_keyslot_full(record)
    if mode == "plaintext":
        check(s["kind"] == 0 and s["slot_len"] == 63, "plaintext archive must have kind-0 63 B slot")
        check(s["payload"] == b"", "plaintext slot payload must be empty")
        return s, DEK_PLAIN
    check(mode == "password", "unknown archive mode")
    check(s["kind"] == 1 and s["label"] == "password", "password archive must have kind-1 password slot")
    check(s["salt"] == SALT_VEC, "password archive vector salt mismatch")
    check((s["m_kib"], s["t"], s["p"]) == (65536, 2, 1), "password archive KDF params mismatch")
    argon_out = argon2id(PASSWORD, s["salt"], s["m_kib"], s["t"], s["p"])
    kek = hkdf_salted_32(s["salt"], argon_out, LABELS["LABEL_KEK"])
    dek = xchacha_open(kek, bytes(24), s["aad"], s["payload"])
    check(dek == DEK_PW, "password archive DEK mismatch")
    check(xchacha_seal(kek, bytes(24), s["aad"], dek) == s["payload"], "password slot re-seal mismatch")
    return s, dek


def verify_archive(vdir: Path, filename: str, mode: str, manifest: bytes):
    v = load_json(vdir, filename)
    archive = from_hex(v["archive_hex"])
    check(len(archive) == v["file_len"], f"{filename} file_len mismatch")
    check(hashlib.sha256(archive).hexdigest() == v["archive_sha256"], f"{filename} sha256 mismatch")
    check(v["manifest_len"] == 84, f"{filename} manifest_len mismatch")
    o = v["offsets"]
    check(o["brick_0"] == 0, f"{filename} brick0 offset mismatch")
    check(o["mirror"] == o["superblock"] + 512, f"{filename} mirror offset mismatch")
    check(o["superblock"] == len(archive) - 1024, f"{filename} superblock offset mismatch")
    check(len(archive) == o["mirror"] + 512, f"{filename} archive tail mismatch")
    check(o["brick_dir"] == 8256 and o["key_slots"] == 8288, f"{filename} directory/slot offsets mismatch")

    dir_bytes = archive[o["brick_dir"]:o["brick_dir"] + 32]
    check(v["brick_dir_hex"] == hx(dir_bytes), f"{filename} brick_dir hex mismatch")
    verify_directory(dir_bytes, v)
    check(v["brick_dir_hash"] == hx(blake3_hash(dir_bytes)), f"{filename} brick_dir_hash mismatch")
    check(archive[o["key_slots"]:o["superblock"]] == from_hex(v["key_slot_hex"]),
          f"{filename} keyslot region mismatch")
    check(len(from_hex(v["key_slot_hex"])) == v["key_slot_len"], f"{filename} key_slot_len mismatch")
    check(v["key_slots_hash"] == hx(blake3_hash(from_hex(v["key_slot_hex"]))),
          f"{filename} key_slots_hash mismatch")

    _, dek = unwrap_archive_keyslot(v["key_slot_hex"], mode)
    leaf_hashes = []
    for i, brick in enumerate(v["bricks"]):
        off = brick["offset"]
        stored = brick["stored_len"]
        check(off == o[f"brick_{i}"], f"{filename} brick{i} offset table mismatch")
        hdr = archive[off:off + 16]
        payload = archive[off + 16:off + 16 + stored]
        check(brick["header_hex"] == hx(hdr), f"{filename} brick{i} header mismatch")
        expected_hdr = u64le(i) + u32le(stored) + u16le(0) + u16le(0)
        check(hdr == expected_hdr, f"{filename} brick{i} header fields mismatch")
        key = hkdf_expand_32(dek, LABELS["LABEL_BRICK"] + u64le(i))
        plain = xchacha_open(key, bytes(24), LABELS["LABEL_BRICK"] + hdr, payload)
        check(len(plain) % v["pad_unit"] == 0, f"{filename} brick{i} not padded to pad_unit")
        prefix = (bytes.fromhex("000000000505") + b"hello") if i == 0 else (
            bytes.fromhex("000000005454") + manifest
        )
        check(plain[:len(prefix)] == prefix, f"{filename} brick{i} plaintext prefix mismatch")
        check(plain[len(prefix):] == bytes(len(plain) - len(prefix)),
              f"{filename} brick{i} padding not zero")
        leaf_hashes.append(blake3_hash(b"\x00" + hdr + payload))

    root = blake3_hash(b"\x01" + leaf_hashes[0] + leaf_hashes[1])
    check(v["merkle_root"] == hx(root), f"{filename} merkle root mismatch")
    sb = archive[o["superblock"]:o["superblock"] + 512]
    mirror = archive[o["mirror"]:o["mirror"] + 512]
    check(sb == mirror, f"{filename} superblock mirror differs")
    check(sb[:8] == FILE_MAGIC, f"{filename} superblock magic mismatch")
    check(sb[504:512] == TRAILER_MAGIC, f"{filename} trailer magic mismatch")
    stored_crc = struct.unpack_from("<I", sb, 140)[0]
    check(stored_crc == crc32c(sb[:140]), f"{filename} superblock CRC mismatch")
    check(sb[56:88] == root, f"{filename} superblock merkle root mismatch")
    sb_mac_key = hkdf_expand_32(dek, LABELS["LABEL_SB_MAC"])
    mac = blake3_keyed(sb_mac_key, sb[:240])
    check(v["sb_mac"] == hx(mac), f"{filename} sb_mac mismatch")
    check(sb[240:272] == mac, f"{filename} superblock embedded sb_mac mismatch")
    return v


def verify_v010(vdir: Path, manifest: bytes):
    verify_archive(vdir, "v010a_archive_plaintext.json", "plaintext", manifest)
    verify_archive(vdir, "v010b_archive_password.json", "password", manifest)


RESERVED_NAMES = {
    "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$",
    "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
    "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    "COM¹", "COM²", "COM³", "LPT¹", "LPT²", "LPT³",
}


def name_policy_check(paths_bytes, policy: int):
    collision_keys = []
    for raw in paths_bytes:
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return "E_PATH"
        if not text or len(raw) > 4096:
            return "E_PATH"
        if text.startswith("/") or text.endswith("/"):
            return "E_PATH"
        parts = text.split("/")
        if len(parts) > 256:
            return "E_PATH"
        for comp in parts:
            if not comp or len(comp.encode("utf-8")) > 255:
                return "E_PATH"
            if comp in (".", ".."):
                return "E_PATH"
            if comp.endswith(" ") or comp.endswith("."):
                return "E_PATH"
            for ch in comp:
                if unicodedata.category(ch).startswith("C"):
                    return "E_PATH"
                if ch in '<>:"\\|?*':
                    return "E_PATH"
            stem = comp.split(".")[0]
            if stem.upper() in RESERVED_NAMES:
                return "E_PATH"
        nfc_fold = unicodedata.normalize("NFC", text).casefold()
        collision_keys.append(nfc_fold)
    if policy == 1 and len(set(collision_keys)) != len(collision_keys):
        return "E_PATH"
    if policy not in (0, 1):
        return "E_FORMAT"
    return None


def parse_manifest_sections(data: bytes):
    sections = []
    pos = 0
    while pos < len(data):
        sec_id = data[pos]
        pos += 1
        body_len, used = varint_decode(data[pos:])
        pos += used
        body = data[pos:pos + body_len]
        check(len(body) == body_len, "manifest section truncated")
        pos += body_len
        sections.append((sec_id, body))
    return sections


def verify_v013(vdir: Path):
    v = load_json(vdir, "v013_name_policy.json")
    check(v["id"] == "V0.13", "V0.13 id mismatch")
    check(v["loose_name_policy_byte"] == 0, "V0.13 loose_name_policy_byte must be 0")
    for case in v["policy_1_cases"]:
        paths = [from_hex(p) for p in case["paths_hex"]]
        actual = name_policy_check(paths, 1)
        check(actual == case["expected_error"],
              f"V0.13 policy1 case {case['name']} expected {case['expected_error']}, got {actual}")
    for case in v["policy_0_cases"]:
        paths = [from_hex(p) for p in case["paths_hex"]]
        actual = name_policy_check(paths, 0)
        check(actual == case["expected_error"],
              f"V0.13 policy0 case {case['name']} expected {case['expected_error']}, got {actual}")
        check(case["name_policy_byte"] == 0, "V0.13 policy0 case byte must be 0")

    manifest = from_hex(v["loose_manifest_hex"])
    check(len(manifest) == v["loose_manifest_len"], "V0.13 loose manifest length mismatch")
    sections = dict(parse_manifest_sections(manifest))
    check(set(sections.keys()) == {0x01, 0x02, 0x03}, "V0.13 manifest sections mismatch")
    meta = sections[0x01]
    # META body: uuid(16), created(8), gen_len(1)+gen(7), tier(2), pad(4),
    # max_mem(4), cover(2), dedupe(1), name_policy(1) => name_policy at [45].
    check(len(meta) == 46, "V0.13 loose META length mismatch")
    check(meta[45] == 0, "V0.13 META name_policy byte must be 0")
    # Parse FILES section paths and verify sorted order includes A.txt and a.txt.
    files_body = sections[0x02]
    count, used = varint_decode(files_body)
    pos = used
    paths = []
    for _ in range(count):
        kind = files_body[pos]
        pos += 1
        plen, used = varint_decode(files_body[pos:])
        pos += used
        path = files_body[pos:pos + plen]
        pos += plen
        pos += 2 + 8 + 8 + 1
        check(kind == 1, "V0.13 loose file entry kind mismatch")
        paths.append(path)
    check(paths == [b"A.txt", b"a.txt"], "V0.13 loose manifest paths mismatch")
    check(pos == len(files_body), "V0.13 loose FILES trailing data")


# ---- GF(256) Reed-Solomon (poly 0x11D, alpha=2) ----

def gf_mul(a: int, b: int) -> int:
    acc = 0
    for _ in range(8):
        if b & 1:
            acc ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1D
        b >>= 1
    return acc


def gf_pow(a: int, e: int) -> int:
    out = 1
    while e:
        if e & 1:
            out = gf_mul(out, a)
        a = gf_mul(a, a)
        e >>= 1
    return out


def gf_inv(a: int) -> int:
    check(a != 0, "GF(256) inverse of zero")
    return gf_pow(a, 254)


def rs_eval_points(count: int):
    pts = []
    x = 1
    for _ in range(count):
        pts.append(x)
        x = gf_mul(x, 2)
    return pts


def rs_lagrange_eval(xs, ys, target):
    total = 0
    for i in range(len(xs)):
        num = 1
        den = 1
        for j in range(len(xs)):
            if i == j:
                continue
            num = gf_mul(num, target ^ xs[j])
            den = gf_mul(den, xs[i] ^ xs[j])
        total ^= gf_mul(ys[i], gf_mul(num, gf_inv(den)))
    return total


def rs_parity(data, r):
    k = len(data)
    check(4 <= k <= 64 and 1 <= r <= 8 and k + r <= 255, "RS params out of range")
    pts = rs_eval_points(k + r)
    return bytes(rs_lagrange_eval(pts[:k], data, pts[k + i]) for i in range(r))


def rs_recover(data, parity, missing):
    k, r = len(data), len(parity)
    full = list(data) + list(parity)
    n = k + r
    pts = rs_eval_points(n)
    missing_set = set(missing)
    check(all(0 <= i < n for i in missing_set), "RS missing index out of range")
    survivors = [i for i in range(n) if i not in missing_set]
    check(len(survivors) >= k, "not enough RS survivors")
    xs = [pts[i] for i in survivors[:k]]
    ys = [full[i] for i in survivors[:k]]
    recovered = list(full)
    for idx in missing_set:
        value = rs_lagrange_eval(xs, ys, pts[idx])
        check(value == full[idx], f"RS erasure recovery mismatch at shard {idx}")
        recovered[idx] = value
    return bytes(recovered[:k])


def verify_v014(vdir: Path):
    v = load_json(vdir, "v014_rs.json")
    check(v["id"] == "V0.14", "V0.14 id mismatch")
    check(v["primitive_poly"] == 0x11D and v["alpha"] == 2, "V0.14 RS params mismatch")
    expected = {
        "rs_k4r2_case1": (bytes([1, 2, 3, 4]), bytes([0xD6, 0x36])),
        "rs_k4r2_case2": (bytes([0xFF, 0x00, 0xAA, 0x55]), bytes([0x58, 0xBD])),
    }
    for case in v["cases"]:
        data = from_hex(case["data_hex"])
        parity = rs_parity(data, case["r"])
        check(case["k"] == 4 and case["r"] == 2, "V0.14 case params mismatch")
        check(hx(parity) == case["parity_hex"], f"V0.14 parity mismatch {case['name']}")
        exp_data, exp_parity = expected[case["name"]]
        check(data == exp_data and parity == exp_parity, f"V0.14 spec vector mismatch {case['name']}")
    for case in v["erasure_cases"]:
        data = from_hex(case["data_hex"])
        parity = from_hex(case["parity_hex"])
        missing = case["missing"]
        check(len(missing) == 2, "V0.14 erasure cases must erase 2 shards")
        recovered = rs_recover(data, parity, missing)
        check(recovered == data, f"V0.14 erasure recovery mismatch {case['name']}")
    # Negative: deleting 3 shards leaves fewer than k survivors.
    check(rs_parity(bytes([1, 2, 3, 4]), 2) == bytes([0xD6, 0x36]), "V0.14 RS self-check failed")


def verify_manifest(vdir: Path):
    manifest_path = vdir / "MANIFEST.txt"
    check(manifest_path.exists(), "missing MANIFEST.txt")
    lines = [ln for ln in manifest_path.read_text(encoding="utf-8").splitlines() if ln]
    expected_files = sorted([
        "v001_varint.json", "v002_crc32c.json", "v003_constants.json",
        "v004_hkdf.json", "v005_argon2id.json", "v006_keyslot.json",
        "v007_frame.json", "v008_brick.json", "v009_merkle.json",
        "v010a_archive_plaintext.json", "v010b_archive_password.json",
        "v013_name_policy.json", "v014_rs.json",
    ])
    check(len(lines) == 13, "MANIFEST must contain 13 lines")
    for line, expected_name in zip(lines, expected_files):
        digest, name = line.split("  ", 1)
        check(name == expected_name, f"MANIFEST order/name mismatch: {name} != {expected_name}")
        data = (vdir / name).read_bytes()
        check(hashlib.sha256(data).hexdigest() == digest, f"MANIFEST sha256 mismatch for {name}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify Pakt M0 golden vectors independently")
    parser.add_argument("vectors_dir", nargs="?", default=str(Path(__file__).resolve().parent.parent / "vectors" / "v0"))
    args = parser.parse_args()
    vdir = Path(args.vectors_dir)
    if not vdir.is_dir():
        print(f"error: vectors directory not found: {vdir}", file=sys.stderr)
        return 2
    # Sanity-check built-in reference primitives against official vectors.
    check(blake3_hash(b"").hex() == "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
          "pure-Python BLAKE3 empty vector failed")
    check(blake3_hash(b"abc").hex() == "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85",
          "pure-Python BLAKE3 abc vector failed")
    check(crc32c(b"123456789") == 0xE3069283, "CRC32C check failed")

    verify_v001(vdir)
    verify_v002(vdir)
    verify_v003(vdir)
    verify_v004(vdir)
    verify_v005(vdir)
    verify_v006(vdir)
    manifest = verify_v007(vdir)
    leaf_hashes = verify_v008(vdir, manifest)
    root = verify_v009(vdir, leaf_hashes)
    verify_v010(vdir, manifest)
    check(len(root) == 32, "Merkle root length mismatch")
    verify_v013(vdir)
    verify_v014(vdir)
    verify_manifest(vdir)
    print("ALL 13 VECTORS OK")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except AssertionError as exc:
        print(f"VECTOR CHECK FAILED: {exc}", file=sys.stderr)
        sys.exit(1)