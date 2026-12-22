#!/usr/bin/env python3
"""Independent Python verifier for Pakt (PAKT-1) M2-S2 v4 golden vectors.

This script intentionally does NOT call any Pakt Rust code. It re-implements
PAKTKEY1 parsing, lowercase standard bech32 (HRP `pakt`), X25519+ML-KEM-768
recipient key derivation, HKDF-SHA-256 and XChaCha20-Poly1305 slot opening
using only the Python standard library and pycryptodome.

Run from the repository root:
    python tools/verify_vectors_v4.py [vectors/v4]
Success prints: ALL 2 V4 VECTORS OK
"""

import argparse
import hashlib
import hmac
import json
import struct
import sys
from pathlib import Path

from Crypto.Cipher import ChaCha20_Poly1305
from Crypto.Protocol.DH import (
    import_x25519_private_key,
    import_x25519_public_key,
    key_agreement,
)
from Crypto.PublicKey import MLKEM

ZERO32 = bytes(32)
ZERO24 = bytes(24)
LABEL_KEYSLOT = b"pakt/keyslot/v1"
LABEL_RECIPIENT_KEK = b"pakt/recipient-kek/v1"
PAKTKEY1_LEN = 2448
PUBLIC_KEY_LEN = 1216
BECH32_LEN = 1957
RECIPIENT_HRP = "pakt"
CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


class VectorError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def need(condition: bool, message: str):
    if not condition:
        raise AssertionError(message)


def hkdf_salted_32(salt: bytes, ikm: bytes, info: bytes) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()


def xchacha_seal(key: bytes, aad: bytes, plaintext: bytes) -> bytes:
    cipher = ChaCha20_Poly1305.new(key=key, nonce=ZERO24)
    cipher.update(aad)
    ct, tag = cipher.encrypt_and_digest(plaintext)
    return ct + tag


def xchacha_open(key: bytes, aad: bytes, sealed: bytes) -> bytes:
    cipher = ChaCha20_Poly1305.new(key=key, nonce=ZERO24)
    cipher.update(aad)
    return cipher.decrypt_and_verify(sealed[:-16], sealed[-16:])


# ---- Independent bech32 (standard constant 1, HRP pakt, lowercase only) ----


def _polymod(values):
    chk = 1
    generator = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    for value in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ value
        for i in range(5):
            if (top >> i) & 1:
                chk ^= generator[i]
    return chk


def _hrp_expand(hrp: str):
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _convertbits(data, frombits: int, tobits: int, pad: bool):
    acc = 0
    bits = 0
    out = []
    maxv = (1 << tobits) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            raise ValueError("invalid value for convertbits")
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            out.append((acc >> bits) & maxv)
    if pad:
        if bits:
            out.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        raise ValueError("non-zero bech32 padding")
    return out


def bech32_encode_pakt(payload: bytes) -> str:
    data = _convertbits(payload, 8, 5, True)
    values = _hrp_expand(RECIPIENT_HRP) + data
    polymod = _polymod(values + [0] * 6) ^ 1
    checksum = [(polymod >> (5 * (5 - i))) & 31 for i in range(6)]
    return RECIPIENT_HRP + "1" + "".join(CHARSET[d] for d in data + checksum)


def bech32_decode_pakt(text: str) -> bytes:
    if not isinstance(text, str) or len(text) != BECH32_LEN:
        raise ValueError("unexpected bech32 length")
    if text != text.lower():
        raise ValueError("bech32 must be lowercase")
    if any(ord(c) < 33 or ord(c) > 126 for c in text):
        raise ValueError("bech32 contains non-printable ASCII")
    sep = text.rfind("1")
    if sep < 1 or sep + 7 > len(text):
        raise ValueError("invalid bech32 separator")
    hrp = text[:sep]
    if hrp != RECIPIENT_HRP:
        raise ValueError("bech32 HRP must be pakt")
    try:
        values = [CHARSET.index(c) for c in text[sep + 1 :]]
    except ValueError as exc:
        raise ValueError("invalid bech32 character") from exc
    if _polymod(_hrp_expand(hrp) + values) != 1:
        raise ValueError("bad bech32 checksum or variant")
    payload = bytes(_convertbits(values[:-6], 5, 8, False))
    if len(payload) != PUBLIC_KEY_LEN:
        raise ValueError("public key must decode to 1216 bytes")
    if bech32_encode_pakt(payload) != text:
        raise ValueError("non-canonical bech32 encoding")
    return payload


# ---- PAKTKEY1 and recipient cryptography ----


def parse_paktkey1(data: bytes):
    if len(data) != PAKTKEY1_LEN:
        raise VectorError("E_FORMAT", "PAKTKEY1 must be 2448 bytes")
    if data[:8] != b"PAKTKEY1":
        raise VectorError("E_MAGIC", "PAKTKEY1 magic mismatch")
    version = struct.unpack_from("<H", data, 8)[0]
    if version != 1:
        raise VectorError("E_VERSION", "PAKTKEY1 version unsupported")
    kind = struct.unpack_from("<H", data, 10)[0]
    if kind != 1:
        raise VectorError("E_FORMAT", "PAKTKEY1 kind must be 1")
    if data[12:16] != bytes(4):
        raise VectorError("E_FORMAT", "PAKTKEY1 reserved must be zero")
    x25519_sk = data[16:48]
    dk = data[48:]
    ek = dk[1152 : 1152 + 1184]
    h = dk[1152 + 1184 : 1152 + 1184 + 32]
    if hashlib.sha3_256(ek).digest() != h:
        raise VectorError("E_FORMAT", "expanded key H(ek) mismatch")
    return x25519_sk, dk


def x25519_public(secret: bytes) -> bytes:
    return import_x25519_private_key(secret).public_key()._export_montgomery_public()


def x25519_shared(secret: bytes, public: bytes) -> bytes:
    return key_agreement(
        static_priv=import_x25519_private_key(secret),
        static_pub=import_x25519_public_key(public),
        kdf=lambda raw: raw,
    )


def mlkem_from_seed(seed: bytes):
    return MLKEM.construct(param_set=MLKEM.ML_KEM_768, seed=seed)


def mlkem_from_expanded(dk: bytes):
    return MLKEM.construct(param_set=MLKEM.ML_KEM_768, expanded_dk=dk)


def recipient_public_key(x_sk: bytes, mlkem_ek: bytes) -> bytes:
    return x25519_public(x_sk) + mlkem_ek


def open_recipient_slot(
    slot: bytes,
    payload_offset: int,
    x_sk: bytes,
    dk: bytes,
) -> bytes:
    if len(slot) <= payload_offset:
        raise ValueError("truncated slot")
    aad = LABEL_KEYSLOT + slot[:payload_offset]
    payload = slot[payload_offset:]
    if len(payload) != 1168:
        raise ValueError("payload must be 1168 bytes")
    eph_pk = payload[:32]
    ct = payload[32:1120]
    wrapped = payload[1120:]
    x_ss = x25519_shared(x_sk, eph_pk)
    if x_ss == ZERO32:
        raise ValueError("non-contributory X25519 shared secret")
    ss_mlk = mlkem_from_expanded(dk)._decaps(ct)
    kek = hkdf_salted_32(
        ZERO32, x_ss + ss_mlk, LABEL_RECIPIENT_KEK + eph_pk + ct
    )
    return xchacha_open(kek, aad, wrapped)


def verify_manifest(directory: Path):
    json_files = sorted(directory.glob("*.json"))
    manifest_path = directory / "MANIFEST.txt"
    lines = [
        line for line in manifest_path.read_text("utf-8").splitlines() if line.strip()
    ]
    need(len(lines) == len(json_files), "MANIFEST line count mismatch")
    seen = set()
    for line in lines:
        digest, name = line.split("  ", 1)
        need(name not in seen, f"duplicate manifest entry: {name}")
        seen.add(name)
        path = directory / name
        need(path.is_file(), f"manifest file missing: {name}")
        need(
            hashlib.sha256(path.read_bytes()).hexdigest() == digest,
            f"manifest sha256 mismatch: {name}",
        )
    need(seen == {path.name for path in json_files}, "MANIFEST does not cover all JSON files")


def verify_v400(obj: dict) -> int:
    x_sk = bytes.fromhex(obj["x25519_sk_hex"])
    seed = bytes.fromhex(obj["mlkem_seed_hex"])
    need(len(x_sk) == 32 and len(seed) == 64, "seed lengths")
    paktkey1 = bytes.fromhex(obj["paktkey1_hex"])
    need(len(paktkey1) == obj["paktkey1_len"] == PAKTKEY1_LEN, "PAKTKEY1 length")
    need(hashlib.sha256(paktkey1).hexdigest() == obj["paktkey1_sha256"], "PAKTKEY1 sha256")
    parsed_x, parsed_dk = parse_paktkey1(paktkey1)
    need(parsed_x == x_sk, "PAKTKEY1 x25519 secret mismatch")

    expanded = mlkem_from_seed(seed)
    need(len(expanded.expanded_dk) == 2400, "expanded ML-KEM key length")
    need(expanded.expanded_dk == parsed_dk, "PAKTKEY1 must store full expanded ML-KEM key")
    public_key = recipient_public_key(x_sk, expanded.ek)
    need(len(public_key) == PUBLIC_KEY_LEN, "public key length")
    need(public_key.hex() == obj["public_key_hex"], "public key bytes mismatch")
    need(public_key[:32].hex() == obj["x25519_pk_hex"], "X25519 public key mismatch")
    need(public_key[32:].hex() == obj["mlkem_pk_hex"], "ML-KEM public key mismatch")
    need(hashlib.sha256(public_key).hexdigest() == obj["public_key_sha256"], "public key sha256")

    bech32 = bech32_encode_pakt(public_key)
    need(len(bech32) == obj["bech32_len"] == BECH32_LEN, "bech32 length")
    need(bech32 == obj["bech32"], "bech32 encoding mismatch")
    need(bech32_decode_pakt(bech32) == public_key, "bech32 roundtrip mismatch")
    need(bech32_decode_pakt(obj["bech32"]) == public_key, "bech32 decode")

    for mutation in obj["identity_mutations"]:
        mutated = bytearray(paktkey1)
        mutated[mutation["offset"]] ^= mutation["xor"]
        try:
            parse_paktkey1(bytes(mutated))
        except VectorError as exc:
            need(
                exc.code == mutation["expected_error"],
                f"{mutation['label']}: expected {mutation['expected_error']} got {exc.code}",
            )
        else:
            raise AssertionError(f"{mutation['label']}: mutation unexpectedly accepted")

    for invalid in obj["invalid_identities"]:
        if invalid["kind"] == "truncate_1":
            bad = paktkey1[:-1]
        elif invalid["kind"] == "append_zero":
            bad = paktkey1 + b"\x00"
        else:
            raise AssertionError(f"unknown invalid identity kind {invalid['kind']}")
        try:
            parse_paktkey1(bad)
        except VectorError as exc:
            need(exc.code == invalid["expected_error"], f"{invalid['label']}: {exc.code}")
        else:
            raise AssertionError(f"{invalid['label']}: invalid identity accepted")

    for case in obj["invalid_bech32"]:
        try:
            bech32_decode_pakt(case["text"])
        except ValueError:
            pass
        else:
            raise AssertionError(f"invalid bech32 accepted: {case['label']}")
    return len(paktkey1)


def verify_v401(obj: dict) -> int:
    x_sk = bytes.fromhex(obj["x25519_sk_hex"])
    seed = bytes.fromhex(obj["mlkem_seed_hex"])
    wrong_x = bytes.fromhex(obj["wrong_x25519_sk_hex"])
    wrong_seed = bytes.fromhex(obj["wrong_mlkem_seed_hex"])
    dek = bytes.fromhex(obj["dek_hex"])
    need(len(dek) == 32, "DEK length")
    eph_sk = bytes.fromhex(obj["eph_x25519_secret_hex"])
    encaps_random = bytes.fromhex(obj["mlkem_encaps_random_hex"])
    need(len(eph_sk) == 32 and len(encaps_random) == 32, "randomness lengths")

    identity = mlkem_from_seed(seed)
    pk_from_identity = recipient_public_key(x_sk, identity.ek)
    recipient_pk = bytes.fromhex(obj["recipient_public_key_hex"])
    need(recipient_pk == pk_from_identity, "recipient public key mismatch")
    bech32 = bech32_encode_pakt(recipient_pk)
    need(bech32 == obj["recipient_bech32"], "recipient bech32 mismatch")
    need(bech32_decode_pakt(obj["recipient_bech32"]) == recipient_pk, "decode recipient bech32")

    slot = bytes.fromhex(obj["slot_record_hex"])
    need(len(slot) == obj["slot_len"], "slot length")
    need(hashlib.sha256(slot).hexdigest() == obj["slot_record_sha256"], "slot sha256")
    slot_len = struct.unpack_from("<H", slot, 0)[0]
    label = obj["label"].encode("utf-8")
    need(slot_len == len(slot), "slot_len field mismatch")
    need(slot[2] == 4, "slot_kind must be 4")
    need(slot[3] == 0 and slot[4] == 3 and slot[5] == 0, "kind4 header fields")
    need(slot[6:15] == bytes(9), "m/t/p/pad0 must be zero")
    need(slot[15:22] == bytes(7), "pad0 must be zero")
    need(slot[22:54] == bytes(32), "kind4 salt must be zero")
    label_len = struct.unpack_from("<H", slot, 54)[0]
    need(label_len == len(label), "label_len mismatch")
    need(slot[56 : 56 + label_len] == label, "label bytes mismatch")
    payload_offset = 58 + label_len
    payload_len = struct.unpack_from("<H", slot, 56 + label_len)[0]
    need(payload_offset == obj["payload_offset"], "payload offset mismatch")
    need(payload_len == 1168 == obj["payload_len"], "payload length field")
    need(slot_len == payload_offset + payload_len, "slot_len equation")
    payload = slot[payload_offset:]
    need(payload.hex() == obj["payload_hex"], "payload hex mismatch")
    wrapped = payload[1120:]
    need(wrapped.hex() == obj["wrapped_dek_tag_hex"], "wrapped DEK/tag mismatch")
    aad = LABEL_KEYSLOT + slot[:payload_offset]
    need(aad.hex() == obj["slot_aad_hex"], "slot AAD mismatch")

    # Independent deterministic wrap recomputation.
    eph_pk = x25519_public(eph_sk)
    need(payload[:32] == eph_pk, "ephemeral X25519 public key mismatch")
    ek = MLKEM.construct(param_set=MLKEM.ML_KEM_768, ek=identity.ek)
    ss_mlk, ct_expected = ek._encaps(coins=encaps_random)
    need(payload[32:1120] == ct_expected, "ML-KEM ciphertext mismatch")
    x_ss = x25519_shared(eph_sk, recipient_pk[:32])
    need(x_ss != ZERO32, "ephemeral X25519 shared secret must contribute")
    kek = hkdf_salted_32(
        ZERO32, x_ss + ss_mlk, LABEL_RECIPIENT_KEK + eph_pk + ct_expected
    )
    need(xchacha_seal(kek, aad, dek) == wrapped, "wrapped DEK/tag mismatch")
    need(xchacha_open(kek, aad, wrapped) == dek, "wrapped DEK decrypt mismatch")
    need(open_recipient_slot(slot, payload_offset, x_sk, identity.expanded_dk) == dek, "slot unwrap mismatch")

    # Wrong identity must fail authentication (E_UNLOCK_FAILED in Rust).
    wrong_identity = mlkem_from_seed(wrong_seed)
    wrong_pk = recipient_public_key(wrong_x, wrong_identity.ek)
    need(wrong_pk != recipient_pk, "wrong identity fixture must differ")
    try:
        open_recipient_slot(slot, payload_offset, wrong_x, wrong_identity.expanded_dk)
    except ValueError:
        pass
    else:
        raise AssertionError("wrong identity unexpectedly unlocked slot")

    # Tampered slot cases must all fail authentication.
    for case in obj["tamper_cases"]:
        mutated = bytearray(slot)
        mutated[case["offset"]] ^= case["xor"]
        try:
            open_recipient_slot(bytes(mutated), payload_offset, x_sk, identity.expanded_dk)
        except ValueError:
            pass
        else:
            raise AssertionError(f"tampered slot accepted: {case['label']}")

    # Low-order X25519 recipient key must be rejected (E_ARG in Rust).
    low_order = bytes.fromhex(obj["low_order_recipient_public_key_hex"])
    need(len(low_order) == PUBLIC_KEY_LEN, "low-order fixture length")
    need(low_order[:32] == ZERO32, "low-order fixture must have zero X25519 half")
    need(low_order[32:] == identity.ek, "low-order fixture must keep valid ML-KEM half")
    try:
        x_shared = x25519_shared(eph_sk, low_order[:32])
    except ValueError:
        pass
    else:
        need(x_shared == ZERO32, "low-order fixture not rejected by X25519")
        raise AssertionError("low-order X25519 public key did not raise")
    return len(slot)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", nargs="?", default="vectors/v4")
    args = parser.parse_args()
    directory = Path(args.directory)
    if not directory.is_dir():
        print(f"error: missing vector directory {directory}", file=sys.stderr)
        return 1
    try:
        verify_manifest(directory)
        paths = sorted(directory.glob("*.json"))
        need(len(paths) == 2, "expected 2 v4 vectors")
        for path in paths:
            obj = json.loads(path.read_text("utf-8"))
            need(obj.get("vector_set") == "v4", f"{path.name}: vector_set != v4")
            if obj.get("id") == "V4.00":
                size = verify_v400(obj)
            elif obj.get("id") == "V4.01":
                size = verify_v401(obj)
            else:
                raise AssertionError(f"{path.name}: unexpected vector id {obj.get('id')}")
            print(f"OK  {path.name} ({obj['id']}, {size} key bytes checked)")
    except AssertionError as exc:
        print(f"FAIL  {exc}", file=sys.stderr)
        return 1
    print("ALL 2 V4 VECTORS OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())

