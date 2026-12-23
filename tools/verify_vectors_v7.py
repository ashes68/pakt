#!/usr/bin/env python3
"""Independent pure-Python verifier for Pakt (PAKT-1) M3-S1 vectors/v7.

This script does NOT call any Pakt Rust code and does NOT use external crypto
packages for signatures. It implements:
  * PAKSIGN1 80 B key-file layout checks
  * SignatureBlock 5405 B strict layout checks (E_FORMAT)
  * BLAKE3 key fingerprint verification
  * Ed25519 RFC 8032 pure-Python verification
  * ML-DSA-65 (FIPS 204) pure-Python verification with deterministic empty
    context (mu = SHAKE256(tr || 0x00 || 0x00 || M))
  * signed superblock layout, CRC32C and sb_mac checks, plus tamper/T22 checks

Run from the repository root:
    python tools/verify_vectors_v7.py [vectors/v7]
Success prints: ALL 7 V7 VECTORS OK
"""

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from verify_vectors import (  # noqa: E402
    LABELS,
    blake3_hash,
    blake3_keyed,
    check,
    crc32c,
    fail,
    hkdf_expand_32,
)
from verify_vectors_v1 import (  # noqa: E402
    FILE_MAGIC,
    SUPERBLOCK_LEN,
    SUPERBLOCK_TAIL_LEN,
    SUPERBLOCK_TRAILER_MAGIC,
    ZERO_DEK,
    rd_u16,
    rd_u32,
    rd_u64,
)

SIGNATURE_BLOCK_LEN = 5405
SIGNATURE_MESSAGE_LEN = 272
PKEY_FILE_LEN = 80
KEY_FINGERPRINT_LEN = 32

# ---------------------------------------------------------------------------
# Ed25519 verification (RFC 8032, pure Python)
# ---------------------------------------------------------------------------

ED_P = 2**255 - 19
ED_L = 2**252 + 27742317777372353535851937790883648493
ED_D = (-121665 * pow(121666, ED_P - 2, ED_P)) % ED_P
ED_I = pow(2, (ED_P - 1) // 4, ED_P)


def _ed_xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(ED_D * y * y + 1, ED_P - 2, ED_P) % ED_P
    x = pow(xx, (ED_P + 3) // 8, ED_P)
    if (x * x - xx) % ED_P != 0:
        x = x * ED_I % ED_P
    if (x * x - xx) % ED_P != 0:
        raise ValueError("invalid Ed25519 point")
    return x


def _ed_decode_point(enc: bytes):
    if len(enc) != 32:
        raise ValueError("invalid Ed25519 point length")
    y = int.from_bytes(enc, "little") & ((1 << 255) - 1)
    if y >= ED_P:
        raise ValueError("non-canonical Ed25519 y")
    sign = (enc[31] >> 7) & 1
    x = _ed_xrecover(y)
    if x == 0 and sign:
        raise ValueError("invalid Ed25519 sign bit")
    if (x & 1) != sign:
        x = ED_P - x
    return (x, y, 1, x * y % ED_P)


def _ed_add(p1, p2):
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = (y1 - x1) * (y2 - x2) % ED_P
    b = (y1 + x1) * (y2 + x2) % ED_P
    c = 2 * ED_D * t1 * t2 % ED_P
    dd = 2 * z1 * z2 % ED_P
    e = (b - a) % ED_P
    f = (dd - c) % ED_P
    g = (dd + c) % ED_P
    h = (b + a) % ED_P
    return (e * f % ED_P, g * h % ED_P, f * g % ED_P, e * h % ED_P)


def _ed_scalar_mult(s: int, point):
    result = (0, 1, 1, 0)
    addend = point
    while s:
        if s & 1:
            result = _ed_add(result, addend)
        addend = _ed_add(addend, addend)
        s >>= 1
    return result


def _ed_point_equal(p1, p2) -> bool:
    return (
        (p1[0] * p2[2] - p2[0] * p1[2]) % ED_P == 0
        and (p1[1] * p2[2] - p2[1] * p1[2]) % ED_P == 0
    )


_ED_BY = 4 * pow(5, ED_P - 2, ED_P) % ED_P
_ED_BX = _ed_xrecover(_ED_BY)
if _ED_BX & 1:
    _ED_BX = ED_P - _ED_BX
_ED_B = (_ED_BX, _ED_BY, 1, _ED_BX * _ED_BY % ED_P)


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    if len(public_key) != 32 or len(signature) != 64:
        return False
    try:
        r_point = _ed_decode_point(signature[:32])
        a_point = _ed_decode_point(public_key)
    except ValueError:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= ED_L:
        return False
    k = int.from_bytes(
        hashlib.sha512(signature[:32] + public_key + message).digest(), "little"
    ) % ED_L
    lhs = _ed_scalar_mult(s, _ED_B)
    rhs = _ed_add(r_point, _ed_scalar_mult(k, a_point))
    return _ed_point_equal(lhs, rhs)


# ---------------------------------------------------------------------------
# ML-DSA-65 verification (FIPS 204, pure Python)
# ---------------------------------------------------------------------------

ML_Q = 8380417
ML_N = 256
ML_K = 6
ML_L = 5
ML_ETA = 4
ML_TAU = 49
ML_BETA = ML_TAU * ML_ETA
ML_GAMMA1 = 1 << 19
ML_GAMMA2 = (ML_Q - 1) // 32
ML_TWO_GAMMA2 = 2 * ML_GAMMA2
ML_D = 13
ML_OMEGA = 55
ML_C_TILDE_LEN = 48
ML_PK_LEN = 32 + ML_K * 320
ML_SIG_LEN = ML_C_TILDE_LEN + ML_L * 640 + (ML_OMEGA + ML_K)


def _bitrev8(x: int) -> int:
    r = 0
    for _ in range(8):
        r = (r << 1) | (x & 1)
        x >>= 1
    return r


ML_ZETAS = [pow(1753, _bitrev8(i), ML_Q) for i in range(256)]
ML_INV_N = pow(ML_N, ML_Q - 2, ML_Q)


def ml_ntt(poly):
    a = list(poly)
    k = 1
    length = 128
    while length >= 1:
        start = 0
        while start < ML_N:
            zeta = ML_ZETAS[k]
            k += 1
            for j in range(start, start + length):
                t = zeta * a[j + length] % ML_Q
                a[j + length] = (a[j] - t) % ML_Q
                a[j] = (a[j] + t) % ML_Q
            start += 2 * length
        length //= 2
    return a


def ml_intt(poly):
    a = list(poly)
    k = 255
    length = 1
    while length < ML_N:
        start = 0
        while start < ML_N:
            zeta = ML_ZETAS[k]
            k -= 1
            for j in range(start, start + length):
                t = a[j]
                a[j] = (t + a[j + length]) % ML_Q
                a[j + length] = zeta * (a[j + length] - t) % ML_Q
            start += 2 * length
        length *= 2
    return [x * ML_INV_N % ML_Q for x in a]


def _unpack_bits(data: bytes, bits: int, count: int) -> list[int]:
    out = []
    acc = 0
    nbits = 0
    idx = 0
    mask = (1 << bits) - 1
    for _ in range(count):
        while nbits < bits:
            if idx >= len(data):
                raise ValueError("bit unpack truncated")
            acc |= data[idx] << nbits
            nbits += 8
            idx += 1
        out.append(acc & mask)
        acc >>= bits
        nbits -= bits
    return out


def _pack_w1(w1: list[list[int]]) -> bytes:
    out = bytearray()
    for poly in w1:
        for i in range(0, ML_N, 2):
            out.append((poly[i] & 0x0F) | ((poly[i + 1] & 0x0F) << 4))
    return bytes(out)


def _rej_ntt_poly(rho: bytes, r: int, s: int) -> list[int]:
    xof = hashlib.shake_128(rho + bytes([s, r]))
    stream = xof.digest(2520)
    vals = []
    for i in range(0, len(stream) - 2, 3):
        b0, b1, b2 = stream[i], stream[i + 1], stream[i + 2]
        b2p = b2 - 128 if b2 > 127 else b2
        z = b0 + (b1 << 8) + (b2p << 16)
        if z < ML_Q:
            vals.append(z)
            if len(vals) == ML_N:
                return vals
    raise ValueError("rejection sampling did not fill polynomial")


def _sample_in_ball(c_tilde: bytes) -> list[int]:
    stream = hashlib.shake_256(c_tilde).digest(8 + 1024)
    s = stream[:8]
    pos = 8
    c = [0] * ML_N
    for i in range(ML_N - ML_TAU, ML_N):
        j = stream[pos]
        pos += 1
        while j > i:
            j = stream[pos]
            pos += 1
        c[i] = c[j]
        bit_index = i + ML_TAU - ML_N
        bit = (s[bit_index >> 3] >> (bit_index & 7)) & 1
        c[j] = (ML_Q - 1) if bit else 1
    return c


def _decompose(r: int):
    r %= ML_Q
    raw = r % ML_TWO_GAMMA2
    r0 = raw - ML_TWO_GAMMA2 if raw > ML_GAMMA2 else raw
    diff = (r - r0) % ML_Q
    if diff == ML_Q - 1:
        return 0, (r0 - 1) % ML_Q
    return diff // ML_TWO_GAMMA2, r0 % ML_Q


def _use_hint(h: bool, r: int) -> int:
    r1, r0 = _decompose(r)
    if not h:
        return r1
    m = (ML_Q - 1) // ML_TWO_GAMMA2
    if 0 < r0 <= ML_GAMMA2:
        return (r1 + 1) % m
    return (r1 + m - 1) % m


def _decode_hint(h: bytes):
    if len(h) != ML_OMEGA + ML_K:
        return None
    indices = list(h[:ML_OMEGA])
    cuts = list(h[ML_OMEGA:])
    if any(cuts[i] > cuts[i + 1] for i in range(ML_K - 1)):
        return None
    max_cut = cuts[-1]
    if max_cut > ML_OMEGA or any(indices[max_cut:]):
        return None
    out = [[False] * ML_N for _ in range(ML_K)]
    start = 0
    for i, end in enumerate(cuts):
        seg = indices[start:end]
        if any(seg[j] >= seg[j + 1] for j in range(len(seg) - 1)):
            return None
        for j in seg:
            out[i][j] = True
        start = end
    return out


def mldsa65_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    if len(public_key) != ML_PK_LEN or len(signature) != ML_SIG_LEN:
        return False
    try:
        rho = public_key[:32]
        t1_flat = _unpack_bits(public_key[32:], 10, ML_K * ML_N)
        t1 = [t1_flat[i * ML_N : (i + 1) * ML_N] for i in range(ML_K)]
        c_tilde = signature[:ML_C_TILDE_LEN]
        z_flat = _unpack_bits(
            signature[ML_C_TILDE_LEN : ML_C_TILDE_LEN + ML_L * 640], 20, ML_L * ML_N
        )
        z = []
        for i in range(ML_L):
            poly = []
            for j in range(ML_N):
                val = ML_GAMMA1 - z_flat[i * ML_N + j]
                if abs(val) >= ML_GAMMA1 - ML_BETA:
                    return False
                poly.append(val % ML_Q)
            z.append(poly)
        hint_bytes = signature[ML_C_TILDE_LEN + ML_L * 640 :]
        hints = _decode_hint(hint_bytes)
        if hints is None:
            return False
    except ValueError:
        return False

    tr = hashlib.shake_256(public_key).digest(64)
    # Pure ML-DSA with empty context: M' = 0x00 || 0x00 || M.
    mu = hashlib.shake_256(tr + b"\x00\x00" + message).digest(64)
    c = _sample_in_ball(c_tilde)
    c_hat = ml_ntt(c)
    z_hat = [ml_ntt(p) for p in z]
    t1_hat = [ml_ntt([(v << ML_D) % ML_Q for v in poly]) for poly in t1]
    a_hat = [
        [_rej_ntt_poly(rho, r, s) for s in range(ML_L)] for r in range(ML_K)
    ]

    w1 = []
    for r in range(ML_K):
        acc = [0] * ML_N
        for s in range(ML_L):
            a_rs = a_hat[r][s]
            z_s = z_hat[s]
            for j in range(ML_N):
                acc[j] = (acc[j] + a_rs[j] * z_s[j]) % ML_Q
        t_r = t1_hat[r]
        for j in range(ML_N):
            acc[j] = (acc[j] - c_hat[j] * t_r[j]) % ML_Q
        wp = ml_intt(acc)
        w1.append([_use_hint(hints[r][j], wp[j]) for j in range(ML_N)])

    cp = hashlib.shake_256(mu + _pack_w1(w1)).digest(ML_C_TILDE_LEN)
    return cp == c_tilde


# ---------------------------------------------------------------------------
# Pakt SignatureBlock / PAKSIGN1 / signed superblock parsing
# ---------------------------------------------------------------------------

def parse_signature_block(raw: bytes) -> dict:
    if len(raw) != SIGNATURE_BLOCK_LEN:
        raise ValueError("E_FORMAT: SignatureBlock length")
    if rd_u16(raw, 0) != 2:
        raise ValueError("E_FORMAT: alg_count")
    if rd_u16(raw, 2) != 0:
        raise ValueError("E_FORMAT: reserved")
    if rd_u16(raw, 4) != 1 or rd_u16(raw, 6) != 32:
        raise ValueError("E_FORMAT: Ed25519 entry header")
    ed_pk = raw[8:40]
    if rd_u16(raw, 40) != 64:
        raise ValueError("E_FORMAT: Ed25519 sig_len")
    ed_sig = raw[42:106]
    if rd_u16(raw, 106) != 2 or rd_u16(raw, 108) != 1952:
        raise ValueError("E_FORMAT: ML-DSA-65 entry header")
    ml_pk = raw[110:2062]
    if rd_u16(raw, 2062) != 3309:
        raise ValueError("E_FORMAT: ML-DSA-65 sig_len")
    ml_sig = raw[2064:5373]
    fp = raw[5373:5405]
    return {
        "ed25519_pk": ed_pk,
        "ed25519_sig": ed_sig,
        "mldsa65_pk": ml_pk,
        "mldsa65_sig": ml_sig,
        "key_fingerprint": fp,
    }


def verify_signature_block(raw: bytes, message: bytes):
    """Return (fingerprint, error). error is None or 'E_FORMAT'/'E_SIGNATURE'."""
    try:
        block = parse_signature_block(raw)
    except ValueError as exc:
        return None, str(exc).split(":", 1)[0]
    fp = blake3_hash(block["ed25519_pk"] + block["mldsa65_pk"])
    if fp != block["key_fingerprint"]:
        return None, "E_SIGNATURE"
    if not ed25519_verify(block["ed25519_pk"], message, block["ed25519_sig"]):
        return None, "E_SIGNATURE"
    if not mldsa65_verify(block["mldsa65_pk"], message, block["mldsa65_sig"]):
        return None, "E_SIGNATURE"
    return fp, None


def parse_key_file(raw: bytes) -> dict:
    if len(raw) != PKEY_FILE_LEN:
        raise ValueError("E_FORMAT: PAKSIGN1 length")
    if raw[:8] != b"PAKSIGN1":
        raise ValueError("E_MAGIC: PAKSIGN1 magic")
    if rd_u16(raw, 8) != 1:
        raise ValueError("E_VERSION: PAKSIGN1 version")
    if rd_u16(raw, 10) != 1:
        raise ValueError("E_FORMAT: PAKSIGN1 kind")
    if raw[12:16] != b"\x00\x00\x00\x00":
        raise ValueError("E_FORMAT: PAKSIGN1 reserved")
    return {"ed25519_seed": raw[16:48], "ml_dsa_65_seed": raw[48:80]}


def parse_signed_superblock(raw: bytes) -> dict:
    check(len(raw) == 512, "superblock length")
    check(raw[:8] == FILE_MAGIC, "superblock leading magic")
    check(raw[504:512] == SUPERBLOCK_TRAILER_MAGIC, "superblock trailer magic")
    check(crc32c(raw[:140]) == rd_u32(raw, 140), "superblock CRC32C")
    check(raw[106:108] == b"\x00\x00", "superblock reserved1")
    check(raw[272:504] == bytes(232), "superblock reserved area")
    sb = {
        "flags": rd_u32(raw, 12),
        "total_bricks": rd_u64(raw, 16),
        "generation": rd_u64(raw, 48),
        "merkle_root": raw[56:88],
        "brick_dir_offset": rd_u64(raw, 88),
        "key_slots_offset": rd_u64(raw, 96),
        "key_slot_count": rd_u16(raw, 104),
        "fec_table_offset": rd_u64(raw, 116),
        "fec_table_len": rd_u32(raw, 124),
        "signature_offset": rd_u64(raw, 128),
        "signature_len": rd_u32(raw, 136),
        "brick_dir_hash": raw[144:176],
        "key_slots_hash": raw[208:240],
        "sb_mac": raw[240:272],
    }
    return sb


def verify_signed_archive(archive: bytes, allow_sig_failure=False):
    """Validate signed layout; return (sb, signature_offset, error)."""
    if len(archive) < SUPERBLOCK_TAIL_LEN:
        return None, 0, "E_TRUNCATED"
    sb_off = len(archive) - SUPERBLOCK_TAIL_LEN
    tail = archive[sb_off:]
    if tail[:SUPERBLOCK_LEN] != tail[SUPERBLOCK_LEN:]:
        return None, 0, "E_FORMAT"
    try:
        sb = parse_signed_superblock(tail[:SUPERBLOCK_LEN])
    except Exception as exc:  # noqa: BLE001
        return None, 0, str(exc)
    if (sb["flags"] & 1) == 0 or (sb["flags"] & 2) != 0:
        return None, 0, "E_FORMAT"
    if sb["signature_len"] != SIGNATURE_BLOCK_LEN:
        return None, 0, "E_FORMAT"
    sig_off = sb["signature_offset"]
    if sig_off + SIGNATURE_BLOCK_LEN != sb_off:
        return None, 0, "E_FORMAT"
    if sb["fec_table_offset"] != 0 or sb["fec_table_len"] != 0:
        return None, 0, "E_FLAG_UNKNOWN"
    sig_bytes = archive[sig_off : sig_off + SIGNATURE_BLOCK_LEN]
    message = tail[:SIGNATURE_MESSAGE_LEN]
    # E-M3-03 order: signature verification happens before sb_mac.
    fp, err = verify_signature_block(sig_bytes, message)
    if err is not None:
        return sb, sig_off, err
    sig_key = hkdf_expand_32(ZERO_DEK, LABELS["LABEL_SB_MAC"])
    if blake3_keyed(sig_key, archive[sb_off : sb_off + 240]) != sb["sb_mac"]:
        return sb, sig_off, "E_SB_MAC"
    return sb, sig_off, None


def check_signature_vectors(vectors_dir: Path) -> None:
    paths = sorted(vectors_dir.glob("v7*.json"))
    check(len(paths) == 7, f"expected 7 v7 vectors, got {len(paths)}")
    docs = {}
    for path in paths:
        with path.open("r", encoding="utf-8") as f:
            docs[path.name] = json.load(f)

    v700 = docs["v700_signed_archive.json"]
    base = bytes.fromhex(v700["archive_hex"])
    check(len(base) == v700["archive_len"], "V7.00 archive_len mismatch")
    check(hashlib.sha256(base).hexdigest() == v700["archive_sha256"], "V7.00 SHA-256")
    key_file = bytes.fromhex(v700["key_file_hex"])
    key_parsed = parse_key_file(key_file)
    check(
        key_parsed["ed25519_seed"].hex() == v700["ed25519_seed_hex"]
        and key_parsed["ml_dsa_65_seed"].hex() == v700["ml_dsa_65_seed_hex"],
        "V7.00 PAKSIGN1 seeds",
    )

    base_sb, sig_off, err = verify_signed_archive(base)
    check(err is None, f"V7.00 valid archive failed: {err}")
    check(sig_off == v700["signature_offset"], "V7.00 signature_offset")
    check(base_sb["signature_len"] == 5405, "V7.00 signature_len")
    check(base_sb["flags"] == 9, "V7.00 flags")
    check(
        v700["signature_block_hex"]
        == base[sig_off : sig_off + SIGNATURE_BLOCK_LEN].hex(),
        "V7.00 signature block bytes",
    )
    check(
        v700["superblock_prefix272_hex"]
        == base[len(base) - SUPERBLOCK_TAIL_LEN : len(base) - SUPERBLOCK_TAIL_LEN + 272].hex(),
        "V7.00 superblock prefix272",
    )
    fp, err = verify_signature_block(
        bytes.fromhex(v700["signature_block_hex"]),
        bytes.fromhex(v700["superblock_prefix272_hex"]),
    )
    check(err is None, f"V7.00 cryptographic verification failed: {err}")
    check(fp.hex() == v700["key_fingerprint_hex"], "V7.00 fingerprint")
    check(
        fp.hex() == v700["expected_key_fingerprint_hex"],
        "V7.00 expected fingerprint",
    )

    # V7.01–V7.03: exact one-byte tamper of V7.00, each E_SIGNATURE.
    for name, block_off, stage in [
        ("v701_tampered_ed25519_signature.json", 42, "ed25519"),
        ("v702_tampered_ml_dsa_65_signature.json", 2064, "mldsa65"),
        ("v703_tampered_key_fingerprint.json", 5373, "fingerprint"),
    ]:
        doc = docs[name]
        archive = bytearray(base)
        archive[sig_off + block_off] ^= 1
        check(bytes(archive).hex() == doc["archive_hex"], f"{doc['id']}: tamper bytes")
        check(doc["expected_error"] == "E_SIGNATURE", f"{doc['id']}: expected error")
        sb, _, err = verify_signed_archive(bytes(archive))
        check(err == "E_SIGNATURE", f"{doc['id']}: got {err}")
        raw21 = bytes(archive)[sig_off : sig_off + SIGNATURE_BLOCK_LEN]
        msg21 = bytes(archive)[
            len(archive) - SUPERBLOCK_TAIL_LEN : len(archive) - SUPERBLOCK_TAIL_LEN + 272
        ]
        if stage == "ed25519":
            block = parse_signature_block(raw21)
            check(ed25519_verify(block["ed25519_pk"], msg21, block["ed25519_sig"]) is False,
                  "V7.01 Ed25519 must fail")
            check(mldsa65_verify(block["mldsa65_pk"], msg21, block["mldsa65_sig"]) is True,
                  "V7.01 ML-DSA-65 must remain valid")
        elif stage == "mldsa65":
            block = parse_signature_block(raw21)
            check(ed25519_verify(block["ed25519_pk"], msg21, block["ed25519_sig"]) is True,
                  "V7.02 Ed25519 must remain valid")
            check(mldsa65_verify(block["mldsa65_pk"], msg21, block["mldsa65_sig"]) is False,
                  "V7.02 ML-DSA-65 must fail")
        else:
            block = parse_signature_block(raw21)
            check(blake3_hash(block["ed25519_pk"] + block["mldsa65_pk"]) != block["key_fingerprint"],
                  "V7.03 fingerprint must mismatch")
            check(ed25519_verify(block["ed25519_pk"], msg21, block["ed25519_sig"]) is True,
                  "V7.03 Ed25519 signature must remain valid")
            check(mldsa65_verify(block["mldsa65_pk"], msg21, block["mldsa65_sig"]) is True,
                  "V7.03 ML-DSA-65 signature must remain valid")
        check(sb["flags"] == 9, f"{doc['id']}: flags")

    # V7.04: structural negative SignatureBlock and key-file cases.
    v704 = docs["v704_structural_negative_blocks.json"]
    base_block = bytes.fromhex(v704["base_signature_block_hex"])
    for case in v704["signature_block_negative"]:
        if "patch_hex" in case:
            mutated = bytearray(base_block)
            patch = bytes.fromhex(case["patch_hex"])
            off = case["offset"]
            mutated[off : off + len(patch)] = patch
            raw = bytes(mutated)
        elif "truncate_len" in case:
            raw = base_block[: case["truncate_len"]]
        elif "append_hex" in case:
            raw = base_block + bytes.fromhex(case["append_hex"])
        else:
            fail(f"V7.04 unknown SignatureBlock mutation: {case['name']}")
        check(case["expected_error"] == "E_FORMAT", f"V7.04 {case['name']} expected")
        _, err = verify_signature_block(raw, bytes.fromhex(v700["superblock_prefix272_hex"]))
        check(err == "E_FORMAT", f"V7.04 {case['name']} got {err}")

    base_key = bytes.fromhex(v704["base_key_file_hex"])
    for case in v704["key_file_negative"]:
        if "patch_hex" in case:
            mutated = bytearray(base_key)
            patch = bytes.fromhex(case["patch_hex"])
            off = case["offset"]
            mutated[off : off + len(patch)] = patch
            raw = bytes(mutated)
        elif "truncate_len" in case:
            raw = base_key[: case["truncate_len"]]
        elif "append_hex" in case:
            raw = base_key + bytes.fromhex(case["append_hex"])
        else:
            fail(f"V7.04 unknown key-file mutation: {case['name']}")
        try:
            parse_key_file(raw)
            fail(f"V7.04 {case['name']} unexpectedly parsed")
        except ValueError as exc:
            code = str(exc).split(":", 1)[0]
            check(code == case["expected_error"], f"V7.04 {case['name']} got {code}")

    # V7.05: signed T22 — sb_mac flipped in both copies with recomputed CRC32C.
    v705 = docs["v705_tampered_sb_mac.json"]
    t22 = bytearray(base)
    for sb_pos in [len(t22) - SUPERBLOCK_TAIL_LEN, len(t22) - SUPERBLOCK_LEN]:
        sb_copy = bytearray(t22[sb_pos : sb_pos + SUPERBLOCK_LEN])
        sb_copy[240] ^= 1
        crc = crc32c(bytes(sb_copy[:140]))
        sb_copy[140:144] = struct.pack("<I", crc)
        t22[sb_pos : sb_pos + SUPERBLOCK_LEN] = sb_copy
    check(bytes(t22).hex() == v705["archive_hex"], "V7.05 tamper bytes")
    check(v705["expected_error"] == "E_SIGNATURE", "V7.05 expected error")
    sb22, _, err = verify_signed_archive(bytes(t22))
    check(err == "E_SIGNATURE", f"V7.05 T22 got {err}")
    check(sb22["flags"] == 9, "V7.05 flags")
    block22 = parse_signature_block(
        bytes(t22)[sig_off : sig_off + SIGNATURE_BLOCK_LEN]
    )
    msg22 = bytes(t22)[
        len(t22) - SUPERBLOCK_TAIL_LEN : len(t22) - SUPERBLOCK_TAIL_LEN + 272
    ]
    check(blake3_hash(block22["ed25519_pk"] + block22["mldsa65_pk"]) == block22["key_fingerprint"],
          "V7.05 fingerprint remains valid")
    check(ed25519_verify(block22["ed25519_pk"], msg22, block22["ed25519_sig"]) is False,
          "V7.05 Ed25519 must fail over tampered sb_mac")
    check(mldsa65_verify(block22["mldsa65_pk"], msg22, block22["mldsa65_sig"]) is False,
          "V7.05 ML-DSA-65 must fail over tampered sb_mac")

    # V7.06: deterministic re-sign byte identity summary.
    v706 = docs["v706_resign_determinism.json"]
    sb_prefix = base[len(base) - SUPERBLOCK_TAIL_LEN : len(base) - SUPERBLOCK_TAIL_LEN + 512]
    check(v706["byte_identical"] is True, "V7.06 byte_identical")
    check(v706["source"] == "V7.00", "V7.06 source")
    check(
        v706["source_archive_sha256"]
        == v706["resigned_archive_sha256"]
        == v700["archive_sha256"],
        "V7.06 archive SHA-256",
    )
    check(
        v706["superblock_sha256"] == hashlib.sha256(sb_prefix).hexdigest(),
        "V7.06 superblock SHA-256",
    )
    check(
        v706["signature_block_sha256"]
        == hashlib.sha256(base[sig_off : sig_off + SIGNATURE_BLOCK_LEN]).hexdigest(),
        "V7.06 signature block SHA-256",
    )
    check(v706["ed25519_seed_hex"] == v700["ed25519_seed_hex"], "V7.06 Ed25519 seed")
    check(v706["ml_dsa_65_seed_hex"] == v700["ml_dsa_65_seed_hex"], "V7.06 ML-DSA seed")
    check(v706["key_fingerprint_hex"] == fp.hex(), "V7.06 fingerprint")

    print("ALL 7 V7 VECTORS OK")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("dir", nargs="?", default="vectors/v7")
    args = parser.parse_args()
    check_signature_vectors(Path(args.dir))


if __name__ == "__main__":
    main()