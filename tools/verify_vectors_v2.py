#!/usr/bin/env python3
"""Independent Python verifier for Pakt (PAKT-1) M2-S1 vectors/v2 (PaktLZ).

This script does NOT call any Pakt Rust code and does not import any other
Pakt helper. It re-parses the frozen PZL1 bitstream from
docs/Pakt-M2-勘误-v0.2.md (E-M2-02): header, blocks, frequency tables, 4-lane
rANS streams, length/distance slots, LSB-first extra bits, order-1 literal
contexts, rep cache, and the multi-block history/window checks.

Run from the repository root:
    python tools/verify_vectors_v2.py [vectors/v2]
Success prints: ALL 3 V2 VECTORS OK
"""

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

MAGIC = b"PZL1"
RANS_L = 1 << 23
RANS_MAX_STATE = RANS_L << 8
ORDER0_TOTAL = 1 << 12
ORDER1_TOTAL = 1 << 10
MAX_FRAME_RAW = 16 * 1024 * 1024


class DecodeError(Exception):
    pass


def need(condition, message):
    if not condition:
        raise DecodeError(message)


class Reader:
    def __init__(self, data):
        self.data = data
        self.pos = 0
        self.size = len(data)

    def take(self, count):
        need(count >= 0 and count <= self.size - self.pos, "body truncated")
        out = self.data[self.pos : self.pos + count]
        self.pos += count
        return out

    def u8(self):
        return self.take(1)[0]

    def u16(self):
        return struct.unpack("<H", self.take(2))[0]

    def u32(self):
        return struct.unpack("<I", self.take(4))[0]

    def varint(self):
        value = 0
        for index in range(10):
            need(self.pos < self.size, "varint truncated")
            byte = self.data[self.pos]
            self.pos += 1
            if index == 9:
                need(byte == 0x01, "varint 10th byte must be 0x01")
                return value | (1 << 63)
            value |= (byte & 0x7F) << (7 * index)
            if (byte & 0x80) == 0:
                need(not (index > 0 and byte == 0), "overlong varint")
                return value
        raise DecodeError("varint exceeds 10 bytes")


class FreqTable:
    def __init__(self, freqs, scale_bits):
        self.scale = scale_bits
        self.total = 1 << scale_bits
        need(sum(freqs) == self.total, "frequency table sum mismatch")
        self.freq = freqs
        self.start = [0] * 256
        self.decode = [0] * self.total
        cursor = 0
        for symbol, freq in enumerate(freqs):
            self.start[symbol] = cursor
            for slot in range(cursor, cursor + freq):
                self.decode[slot] = symbol
            cursor += freq
        need(cursor == self.total, "frequency table cursor mismatch")


def read_order0_table(rd):
    freqs = [rd.u16() for _ in range(256)]
    return FreqTable(freqs, 12)


def read_order1_table(rd):
    ctx_count = rd.varint()
    need(ctx_count <= 256, "order1 ctx_count > 256")
    rows = [None] * 256
    previous_ctx = -1
    for _ in range(ctx_count):
        ctx = rd.u8()
        need(ctx > previous_ctx, "order1 context rows must ascend")
        previous_ctx = ctx
        entry_count = rd.varint()
        need(1 <= entry_count <= 256, "order1 entry_count out of range")
        freqs = [0] * 256
        previous_symbol = -1
        for _ in range(entry_count):
            symbol = rd.u8()
            need(symbol > previous_symbol, "order1 symbols must ascend")
            previous_symbol = symbol
            freq = rd.u16()
            need(freq > 0, "order1 zero frequency")
            freqs[symbol] = freq
        rows[ctx] = FreqTable(freqs, 10)
    return rows


class RansStream:
    def __init__(self, rd, symbol_count):
        self.states = [rd.u32() for _ in range(4)]
        for state in self.states:
            need(RANS_L <= state < RANS_MAX_STATE, "rANS initial state out of range")
        lengths = [rd.varint() for _ in range(4)]
        need(sum(lengths) <= rd.size - rd.pos, "rANS payloads truncated")
        self.payloads = [rd.take(length) for length in lengths]
        self.cursors = [0, 0, 0, 0]
        self.next_lane = 0
        self.remaining = symbol_count
        if symbol_count == 0:
            need(
                all(state == RANS_L for state in self.states)
                and all(length == 0 for length in lengths),
                "empty rANS stream must have L states and zero lanes",
            )

    def symbol(self, table):
        need(self.remaining > 0, "rANS symbol count exhausted")
        lane = self.next_lane
        self.next_lane = (self.next_lane + 1) & 3
        state = self.states[lane]
        slot = state & (table.total - 1)
        symbol = table.decode[slot]
        freq = table.freq[symbol]
        start = table.start[symbol]
        need(freq > 0, "zero frequency symbol")
        new_state = freq * (state >> table.scale) + slot - start
        need(new_state < RANS_MAX_STATE, "rANS state overflow")
        state = new_state
        payload = self.payloads[lane]
        cursor = self.cursors[lane]
        while state < RANS_L:
            need(cursor < len(payload), "rANS renorm truncated")
            state = (state << 8) | payload[cursor]
            cursor += 1
            need(state < RANS_MAX_STATE, "rANS state overflow after renorm")
        self.states[lane] = state
        self.cursors[lane] = cursor
        self.remaining -= 1
        return symbol

    def finish(self):
        need(self.remaining == 0, "rANS symbols remaining")
        for lane in range(4):
            need(
                self.states[lane] == RANS_L
                and self.cursors[lane] == len(self.payloads[lane]),
                "rANS stream end mismatch",
            )


class ExtraBits:
    def __init__(self, data):
        self.data = data
        self.bit_pos = 0

    def read(self, count):
        need(count <= 32, "extra bit count > 32")
        need(self.bit_pos + count <= len(self.data) * 8, "extra bits truncated")
        value = 0
        for index in range(count):
            bit = (self.data[self.bit_pos >> 3] >> (self.bit_pos & 7)) & 1
            value |= bit << index
            self.bit_pos += 1
        return value

    def finish(self):
        need((self.bit_pos + 7) // 8 == len(self.data), "extra bytes length mismatch")
        for bit_pos in range(self.bit_pos, len(self.data) * 8):
            bit = (self.data[bit_pos >> 3] >> (bit_pos & 7)) & 1
            need(bit == 0, "extra padding bits must be zero")


def decode_length(symbol, extra):
    if symbol < 64:
        return symbol
    need(symbol <= 88, "length symbol out of range")
    bits = symbol - 64
    return 63 + (1 << bits) + extra.read(bits)


def decode_paktlz(body, raw_len, dictionary=b""):
    need(0 < raw_len <= MAX_FRAME_RAW, "raw_len out of range")
    rd = Reader(body)
    need(rd.take(4) == MAGIC, "magic mismatch")
    need(rd.u8() == 0, "flags must be zero")
    window_log = rd.u8()
    need(12 <= window_log <= 25, "window_log out of range")
    window_size = 1 << window_log
    block_count = rd.varint()
    need(block_count >= 1, "block_count must be positive")
    need(block_count <= raw_len and block_count <= len(body), "block_count out of range")

    out = bytearray()
    rep = [0, 0, 0, 0]
    for _ in range(block_count):
        seq_count = rd.varint()
        literal_count = rd.varint()
        literal_model = rd.u8()
        extra_len = rd.varint()
        need(seq_count >= 1, "seq_count must be positive")
        need(literal_count <= raw_len, "literal_count exceeds raw_len")
        match_count = seq_count - 1
        min_output = literal_count + 3 * match_count
        need(min_output >= 1, "block produces no output")
        need(min_output <= raw_len - len(out), "block minimum output exceeds raw_len")
        extra = ExtraBits(rd.take(extra_len))

        if literal_model == 0:
            literal_rows = None
            literal_table = read_order0_table(rd)
        elif literal_model == 1:
            literal_rows = read_order1_table(rd)
            literal_table = None
        else:
            raise DecodeError("literal_model must be 0 or 1")
        lit_stream = RansStream(rd, literal_count)
        litlen_table = read_order0_table(rd)
        litlen_stream = RansStream(rd, seq_count)

        if match_count > 0:
            matchlen_table = read_order0_table(rd)
            matchlen_stream = RansStream(rd, match_count)
            distance_table = read_order0_table(rd)
            distance_stream = RansStream(rd, match_count)
        else:
            matchlen_table = matchlen_stream = None
            distance_table = distance_stream = None

        block_start = len(out)
        literal_decoded = 0
        literal_ctx = 0
        for sequence in range(seq_count):
            lit_len = decode_length(litlen_stream.symbol(litlen_table), extra)
            need(len(out) + lit_len <= raw_len, "literal run exceeds raw_len")
            need(literal_decoded + lit_len <= literal_count, "literal count mismatch")
            for _ in range(lit_len):
                if literal_model == 0:
                    byte = lit_stream.symbol(literal_table)
                else:
                    row = literal_rows[literal_ctx]
                    need(row is not None, "missing order1 context row")
                    byte = lit_stream.symbol(row)
                    literal_ctx = byte
                out.append(byte)
            literal_decoded += lit_len

            if sequence < match_count:
                match_len = decode_length(matchlen_stream.symbol(matchlen_table), extra) + 3
                need(len(out) + match_len <= raw_len, "match exceeds raw_len")
                dist_symbol = distance_stream.symbol(distance_table)
                rep_index = None
                if dist_symbol < 4:
                    rep_index = dist_symbol
                    distance = rep[rep_index]
                    need(distance != 0, "rep distance is uninitialized")
                elif dist_symbol <= 29:
                    slot = dist_symbol - 4
                    extra_value = extra.read(slot) if slot > 0 else 0
                    distance = (1 << slot) + extra_value
                else:
                    raise DecodeError("distance symbol out of range")
                history_len = len(dictionary) + len(out)
                need(
                    0 < distance <= window_size and distance <= history_len,
                    "distance exceeds window or history",
                )
                if rep_index is not None:
                    if rep_index > 0:
                        for index in range(rep_index, 0, -1):
                            rep[index] = rep[index - 1]
                        rep[0] = distance
                else:
                    rep = [distance, rep[0], rep[1], rep[2]]
                source = len(dictionary) + len(out) - distance
                dict_len = len(dictionary)
                for offset in range(match_len):
                    position = source + offset
                    if position < dict_len:
                        out.append(dictionary[position])
                    else:
                        out.append(out[position - dict_len])

        need(literal_decoded == literal_count, "literal stream count mismatch")
        extra.finish()
        lit_stream.finish()
        litlen_stream.finish()
        if match_count > 0:
            matchlen_stream.finish()
            distance_stream.finish()
        need(len(out) > block_start, "block produced no output")

    need(rd.pos == rd.size, "trailing bytes after stream")
    need(len(out) == raw_len, "decoded length does not match raw_len")
    return bytes(out)


def verify_manifest(directory):
    json_files = sorted(directory.glob("*.json"))
    manifest_path = directory / "MANIFEST.txt"
    lines = [line for line in manifest_path.read_text("utf-8").splitlines() if line.strip()]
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


def verify_vector(path):
    obj = json.loads(path.read_text("utf-8"))
    need(obj.get("vector_set") == "v2", f"{path.name}: vector_set != v2")
    need(obj.get("codec_id") in (0x01, 0x02), f"{path.name}: unexpected codec_id")
    need(12 <= obj.get("window_log", -1) <= 25, f"{path.name}: window_log out of range")
    body = bytes.fromhex(obj["body_hex"])
    raw = bytes.fromhex(obj["raw_hex"])
    need(len(body) == obj["body_len"], f"{path.name}: body_len mismatch")
    need(len(raw) == obj["raw_len"], f"{path.name}: raw_len mismatch")
    need(
        hashlib.sha256(body).hexdigest() == obj["body_sha256"],
        f"{path.name}: body_sha256 mismatch",
    )
    need(
        hashlib.sha256(raw).hexdigest() == obj["raw_sha256"],
        f"{path.name}: raw_sha256 mismatch",
    )
    decoded = decode_paktlz(body, obj["raw_len"])
    need(decoded == raw, f"{path.name}: decoded bytes mismatch")
    return body, raw, obj


def expect_reject(label, body, raw_len):
    try:
        decode_paktlz(body, raw_len)
    except DecodeError:
        return
    raise AssertionError(f"negative check unexpectedly accepted: {label}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", nargs="?", default="vectors/v2")
    args = parser.parse_args()
    directory = Path(args.directory)
    if not directory.is_dir():
        print(f"error: missing vector directory {directory}", file=sys.stderr)
        return 1

    verify_manifest(directory)
    paths = sorted(directory.glob("*.json"))
    need(len(paths) > 0, "no v2 vectors found")
    parsed = []
    for path in paths:
        try:
            body, raw, obj = verify_vector(path)
        except Exception as exc:  # noqa: BLE001 - report any verification failure
            print(f"FAIL  {path.name}: {exc}", file=sys.stderr)
            return 1
        print(f"OK  {path.name} ({obj['id']}, {len(body)} body bytes -> {len(raw)} raw bytes)")
        parsed.append((path, body, raw, obj))

    # Independent negative smoke checks on the first vector: header, truncation,
    # trailing byte, and raw_len mismatch must all be rejected.
    _, body, raw, _ = parsed[0]
    raw_len = len(raw)
    bad = bytearray(body)
    bad[0] ^= 0x01
    expect_reject("magic", bytes(bad), raw_len)
    bad = bytearray(body)
    bad[4] = 1
    expect_reject("flags", bytes(bad), raw_len)
    bad = bytearray(body)
    bad[5] = 11
    expect_reject("window_log", bytes(bad), raw_len)
    expect_reject("trailing byte", body + b"\x00", raw_len)
    expect_reject("truncated body", body[:-1], raw_len)
    expect_reject("raw_len+1", body, raw_len + 1)

    print(f"OK  MANIFEST.txt (independent negative smoke checks passed)")
    print(f"ALL {len(parsed)} V2 VECTORS OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())