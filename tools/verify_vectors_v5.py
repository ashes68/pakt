#!/usr/bin/env python3
"""Independent Python verifier for Pakt (PAKT-1) M2-S3 vectors/v5.

This script intentionally does NOT call any Pakt Rust code. It re-implements
the five mandatory filters (NONE/DELTA/SHUFFLE/BCJ-X86/BCJ-ARM64), chain
application/inversion, and the M2 frame header parser from
docs/Pakt-M2-勘误-v0.2.md (E-M2-03) using only the Python standard library.

Run from the repository root:
    python tools/verify_vectors_v5.py [vectors/v5]
Success prints: ALL 3 V5 VECTORS OK
"""

import argparse
import hashlib
import json
import sys
from pathlib import Path

MAX_FRAME_RAW = 16 * 1024 * 1024
SUPPORTED_CODECS = {0x00, 0x01, 0x02, 0x10, 0x11}
ERROR_CODES = {
    "E_CODEC": 0x0E,
    "E_FRAME": 0x0F,
    "E_RAW_LEN": 0x10,
    "E_TRUNCATED": 0x02,
    "E_CANON": 0x06,
}


class VectorError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def need(condition: bool, message: str):
    if not condition:
        raise AssertionError(message)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---- Five mandatory filters (E-M2-03.1) ----


def validate_filter_pair(fid: int, param: int):
    if fid == 0x00:
        if param != 0:
            raise VectorError("E_FRAME", f"NONE param must be 0, got {param}")
    elif fid == 0x01:
        if not (0 <= param <= 3):
            raise VectorError("E_FRAME", f"DELTA param must be 0..3, got {param}")
    elif fid == 0x02:
        if not (1 <= param <= 4):
            raise VectorError("E_FRAME", f"SHUFFLE param must be 1..4, got {param}")
    elif fid in (0x10, 0x11):
        if param != 0:
            raise VectorError("E_FRAME", f"BCJ param must be 0, got {param}")
    else:
        raise VectorError("E_FRAME", f"unsupported filter id {fid:#x}")


def filter_none(data: bytes, _param: int, _inverse: bool) -> bytes:
    return data


def filter_delta(data: bytes, param: int, inverse: bool) -> bytes:
    stride = 1 << param
    buf = bytearray(data)
    if inverse:
        for i in range(stride, len(buf)):
            buf[i] = (buf[i] + buf[i - stride]) & 0xFF
    else:
        for i in range(len(buf) - 1, stride - 1, -1):
            buf[i] = (buf[i] - buf[i - stride]) & 0xFF
    return bytes(buf)


def filter_shuffle(data: bytes, param: int, inverse: bool) -> bytes:
    width = 1 << param
    n = len(data)
    q = n // width
    if q <= 1:
        return data
    full = q * width
    out = bytearray(data)
    for i in range(q):
        for lane in range(width):
            if inverse:
                out[i * width + lane] = data[lane * q + i]
            else:
                out[lane * q + i] = data[i * width + lane]
    need(out[full:] == data[full:], "SHUFFLE tail must stay unchanged")
    return bytes(out)


def filter_bcj_x86(data: bytes, _param: int, inverse: bool) -> bytes:
    buf = bytearray(data)
    i = 0
    n = len(buf)
    while i + 5 <= n:
        if buf[i] in (0xE8, 0xE9):
            rel = int.from_bytes(buf[i + 1 : i + 5], "little")
            offset = (i + 5) & 0xFFFFFFFF
            rel = (rel - offset if inverse else rel + offset) & 0xFFFFFFFF
            buf[i + 1 : i + 5] = rel.to_bytes(4, "little")
            i += 5
        else:
            i += 1
    return bytes(buf)


def filter_bcj_arm64(data: bytes, _param: int, inverse: bool) -> bytes:
    buf = bytearray(data)
    n = len(buf)
    full = n - (n % 4)
    for i in range(0, full, 4):
        word = int.from_bytes(buf[i : i + 4], "little")
        op = word & 0xFC000000
        if op in (0x94000000, 0x14000000):
            imm = word & 0x03FFFFFF
            idx = (i // 4) & 0xFFFFFFFF
            imm = (imm - idx if inverse else imm + idx) & 0x03FFFFFF
            buf[i : i + 4] = (op | imm).to_bytes(4, "little")
    return bytes(buf)


def apply_filter(data: bytes, fid: int, param: int, inverse: bool) -> bytes:
    validate_filter_pair(fid, param)
    if fid == 0x00:
        return filter_none(data, param, inverse)
    if fid == 0x01:
        return filter_delta(data, param, inverse)
    if fid == 0x02:
        return filter_shuffle(data, param, inverse)
    if fid == 0x10:
        return filter_bcj_x86(data, param, inverse)
    if fid == 0x11:
        return filter_bcj_arm64(data, param, inverse)
    raise VectorError("E_FRAME", "unreachable filter id")


def apply_chain(data: bytes, filters) -> bytes:
    out = data
    for pair in filters:
        out = apply_filter(out, pair[0], pair[1], False)
    return out


def invert_chain(data: bytes, filters) -> bytes:
    out = data
    for pair in reversed(filters):
        out = apply_filter(out, pair[0], pair[1], True)
    return out


# ---- Canonical varint and frame header parser ----


def decode_varint(data: bytes, pos: int):
    value = 0
    for index in range(10):
        if pos >= len(data):
            raise VectorError("E_TRUNCATED", "varint truncated")
        byte = data[pos]
        pos += 1
        if index == 9:
            if byte != 0x01:
                raise VectorError("E_CANON", "varint 10th byte must be 0x01")
            return value | (1 << 63), pos
        value |= (byte & 0x7F) << (7 * index)
        if (byte & 0x80) == 0:
            if index > 0 and byte == 0:
                raise VectorError("E_CANON", "overlong varint")
            return value, pos
    raise VectorError("E_CANON", "varint exceeds 10 bytes")


def encode_varint(value: int) -> bytes:
    need(0 <= value < (1 << 64), "varint value out of range")
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def encode_header(codec_id: int, filters, raw_len: int, body_len: int) -> bytes:
    out = bytearray([codec_id, 0x00, len(filters)])
    for fid, param in filters:
        out.extend([fid, param])
    out.append(0x00)  # codec param_count = 0
    out.extend(encode_varint(raw_len))
    out.extend(encode_varint(body_len))
    return bytes(out)


def parse_header(data: bytes, max_frame_raw: int):
    if len(data) < 4:
        raise VectorError("E_TRUNCATED", "frame header truncated")
    codec_id = data[0]
    if codec_id not in SUPPORTED_CODECS:
        raise VectorError("E_CODEC", "unsupported codec")
    if data[1] != 0:
        raise VectorError("E_FRAME", "frame_flags must be zero")
    filter_count = data[2]
    if filter_count > 8:
        raise VectorError("E_FRAME", "filter chain exceeds 8 entries")
    filters_end = 3 + 2 * filter_count
    if len(data) < filters_end:
        raise VectorError("E_TRUNCATED", "frame filter chain truncated")
    filters = []
    for i in range(filter_count):
        fid = data[3 + 2 * i]
        param = data[4 + 2 * i]
        try:
            validate_filter_pair(fid, param)
        except VectorError as exc:
            raise VectorError("E_FRAME", str(exc)) from exc
        filters.append((fid, param))
    pos = filters_end
    param_count, pos = decode_varint(data, pos)
    if codec_id in (0x00, 0x11):
        if param_count != 0:
            raise VectorError("E_FRAME", "codec_params must be empty for this codec")
    elif codec_id in (0x10, 0x01, 0x02):
        if param_count > 1:
            raise VectorError("E_FRAME", "codec_params accepts at most one param")
        if param_count == 1:
            param, pos = decode_varint(data, pos)
            if param != 0:
                raise VectorError("E_CODEC", "codec_params[0] must be zero")
    raw_len, pos = decode_varint(data, pos)
    body_len, pos = decode_varint(data, pos)
    limit = min(max_frame_raw, MAX_FRAME_RAW)
    if raw_len == 0 or raw_len > limit:
        raise VectorError("E_FRAME", "raw_len out of range")
    if codec_id == 0x00:
        if body_len != raw_len:
            raise VectorError("E_FRAME", "STORE body_len must equal raw_len")
    elif body_len == 0:
        raise VectorError("E_FRAME", "compressed body_len must be positive")
    return {
        "codec_id": codec_id,
        "filters": filters,
        "raw_len": raw_len,
        "body_len": body_len,
        "header_len": pos,
        "header_hex": data[:pos].hex(),
    }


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
            sha256_hex(path.read_bytes()) == digest,
            f"manifest sha256 mismatch: {name}",
        )
    need(
        seen == {path.name for path in json_files},
        "MANIFEST does not cover all JSON files",
    )


def verify_v500(obj: dict) -> int:
    cases = obj["algorithm_cases"]
    need(len(cases) == obj["case_count"], "V5.00 case_count mismatch")
    names = set()
    for case in cases:
        name = case["name"]
        need(name not in names, f"duplicate V5.00 case {name}")
        names.add(name)
        fid = case["filter_id"]
        param = case["filter_param"]
        validate_filter_pair(fid, param)
        incoming = bytes.fromhex(case["input_hex"])
        expected = bytes.fromhex(case["output_hex"])
        need(len(incoming) == case["input_len"], f"{name}: input_len")
        need(len(expected) == case["output_len"], f"{name}: output_len")
        need(sha256_hex(incoming) == case["input_sha256"], f"{name}: input sha256")
        need(sha256_hex(expected) == case["output_sha256"], f"{name}: output sha256")
        forward = apply_filter(incoming, fid, param, False)
        need(forward == expected, f"{name}: forward output mismatch")
        recovered = apply_filter(expected, fid, param, True)
        need(recovered == incoming, f"{name}: inverse output mismatch")
    return len(cases)


def verify_v501(obj: dict) -> int:
    frames = obj["frames"]
    need(len(frames) == obj["frame_count"], "V5.01 frame_count mismatch")
    names = set()
    for case in frames:
        name = case["name"]
        need(name not in names, f"duplicate V5.01 frame {name}")
        names.add(name)
        filters = [(item["id"], item["param"]) for item in case["filters"]]
        need(len(filters) == case["filter_count"], f"{name}: filter_count")
        for fid, param in filters:
            validate_filter_pair(fid, param)
        raw = bytes.fromhex(case["raw_hex"])
        body = bytes.fromhex(case["body_hex"])
        header = bytes.fromhex(case["header_hex"])
        frame = bytes.fromhex(case["frame_hex"])
        need(len(raw) == case["raw_len"], f"{name}: raw_len")
        need(len(body) == case["body_len"], f"{name}: body_len")
        need(len(header) == case["header_len"], f"{name}: header_len")
        need(len(frame) == case["frame_len"], f"{name}: frame_len")
        need(sha256_hex(raw) == case["raw_sha256"], f"{name}: raw sha256")
        need(sha256_hex(body) == case["body_sha256"], f"{name}: body sha256")
        need(sha256_hex(frame) == case["frame_sha256"], f"{name}: frame sha256")

        parsed = parse_header(frame, MAX_FRAME_RAW)
        need(parsed["filters"] == filters, f"{name}: parsed filter chain mismatch")
        need(parsed["raw_len"] == len(raw), f"{name}: parsed raw_len mismatch")
        need(parsed["body_len"] == len(body), f"{name}: parsed body_len mismatch")
        need(parsed["header_hex"] == case["header_hex"], f"{name}: header bytes mismatch")
        need(
            encode_header(0x00, filters, len(raw), len(body)) == header,
            f"{name}: canonical header encode mismatch",
        )
        need(frame[: len(header)] == header, f"{name}: frame header prefix mismatch")
        need(frame[len(header) :] == body, f"{name}: frame body suffix mismatch")

        need(apply_chain(raw, filters) == body, f"{name}: forward chain mismatch")
        need(invert_chain(body, filters) == raw, f"{name}: inverse chain mismatch")
    return len(frames)


def verify_v502(obj: dict) -> int:
    cases = obj["negative_cases"]
    need(len(cases) == obj["case_count"], "V5.02 case_count mismatch")
    names = set()
    for case in cases:
        name = case["name"]
        need(name not in names, f"duplicate V5.02 case {name}")
        names.add(name)
        raw = bytes.fromhex(case["header_hex"])
        need(len(raw) == case["header_len"], f"{name}: header_len")
        expected = case["error"]
        need(expected in ERROR_CODES, f"{name}: unknown error name")
        need(case["error_code"] == ERROR_CODES[expected], f"{name}: error_code")
        try:
            parse_header(raw, 8)
        except VectorError as exc:
            need(
                exc.code == expected,
                f"{name}: expected {expected}, got {exc.code} ({exc})",
            )
        else:
            raise AssertionError(f"{name}: invalid header unexpectedly accepted")
    return len(cases)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", nargs="?", default="vectors/v5")
    args = parser.parse_args()
    directory = Path(args.directory)
    if not directory.is_dir():
        print(f"error: missing vector directory {directory}", file=sys.stderr)
        return 1
    try:
        verify_manifest(directory)
        paths = sorted(directory.glob("*.json"))
        need(len(paths) == 3, "expected 3 v5 vectors")
        for path in paths:
            obj = json.loads(path.read_text("utf-8"))
            need(obj.get("vector_set") == "v5", f"{path.name}: vector_set != v5")
            if obj.get("id") == "V5.00":
                count = verify_v500(obj)
                label = "algorithm cases"
            elif obj.get("id") == "V5.01":
                count = verify_v501(obj)
                label = "frame chains"
            elif obj.get("id") == "V5.02":
                count = verify_v502(obj)
                label = "negative headers"
            else:
                raise AssertionError(f"{path.name}: unexpected vector id {obj.get('id')}")
            print(f"OK  {path.name} ({obj['id']}, {count} {label})")
    except AssertionError as exc:
        print(f"FAIL  {exc}", file=sys.stderr)
        return 1
    print("ALL 3 V5 VECTORS OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())