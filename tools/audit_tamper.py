#!/usr/bin/env python3
"""Independent Python tamper audit for Pakt M0 V0.11 and V0.12.

Invokes the built `pakt verify` binary (never links Pakt code) against
mutated copies of vectors/v0/v010a (plaintext) and v010b (password).
Run from the repository root:

    python tools/audit_tamper.py --pakt target/debug/pakt.exe

On success prints `ALL TAMPER AUDITS OK` and the observed error distribution.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ERROR_RE = re.compile(r"\bE_[A-Z0-9_]+\b")


class AuditFailure(Exception):
    pass


def check(cond: bool, msg: str):
    if not cond:
        raise AuditFailure(msg)


class PaktRunner:
    def __init__(self, pakt_bin: Path, temp_dir: Path, jobs: int = 8):
        self.pakt_bin = str(pakt_bin)
        self.temp_dir = temp_dir
        self.jobs = max(1, jobs)
        self.tmp_archive = temp_dir / "case.pakt"
        self.calls = 0
        self._local = threading.local()

    def _run(self, archive_path: Path, mode: str, password: str):
        args = [self.pakt_bin, "verify", str(archive_path)]
        if mode == "plaintext":
            args.append("--plaintext")
        else:
            args.extend(["-p", password])
        proc = subprocess.run(args, capture_output=True, text=True, timeout=60)
        combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
        match = ERROR_RE.search(combined)
        token = match.group(0) if match else None
        return proc.returncode, token, proc.stdout or "", proc.stderr or ""

    def verify(self, archive_bytes: bytes, mode: str, password: str = "pakt-test-password"):
        self.tmp_archive.write_bytes(archive_bytes)
        result = self._run(self.tmp_archive, mode, password)
        self.calls += 1
        return result

    def verify_many(self, base_bytes: bytes, mutations, mode: str = "plaintext",
                    password: str = "pakt-test-password"):
        """Run independent CLI verifications concurrently for each offsets tuple."""
        mutations = list(mutations)

        def run_one(offsets):
            path = getattr(self._local, "path", None)
            if path is None:
                path = self.temp_dir / f"case-{threading.get_ident()}.pakt"
                self._local.path = path
            b = bytearray(base_bytes)
            for off in offsets:
                b[off] ^= 0x01
            path.write_bytes(b)
            return self._run(path, mode, password)

        with ThreadPoolExecutor(max_workers=self.jobs) as pool:
            results = list(pool.map(run_one, mutations))
        self.calls += len(results)
        return results


def flipped(data: bytes, offset: int) -> bytes:
    b = bytearray(data)
    b[offset] ^= 0x01
    return bytes(b)


def flipped_two(data: bytes, offsets) -> bytes:
    b = bytearray(data)
    for off in offsets:
        b[off] ^= 0x01
    return bytes(b)


def run_v011(runner: PaktRunner, plain: bytes, plain_json, pw_json, temp_dir: Path):
    o = plain_json["offsets"]
    sb = o["superblock"]
    mirror = o["mirror"]
    key_slots = o["key_slots"]
    brick0 = o["brick_0"]
    brick1 = o["brick_1"]
    stored0 = plain_json["bricks"][0]["stored_len"]
    cases = []

    def add_case(name, data, mode, expected, check_used_mirror=None):
        cases.append((name, data, mode, expected, check_used_mirror))

    # Brick ciphertext byte flip -> E_BRICK_AUTH.
    add_case("brick_ciphertext_flip", flipped(plain, brick0 + 16 + 100), "plaintext", {"E_BRICK_AUTH"})
    # Brick header index flip -> E_BRICK_HEADER or E_BRICK_AUTH.
    add_case("brick_header_index_flip", flipped(plain, brick0), "plaintext", {"E_BRICK_HEADER", "E_BRICK_AUTH"})
    # Directory byte flip -> E_HASH_MISMATCH.
    add_case("brick_directory_flip", flipped(plain, o["brick_dir"] + 3), "plaintext", {"E_HASH_MISMATCH"})
    # Both superblock copies, same relative byte.
    add_case("both_sb_crc_region", flipped_two(plain, [sb + 10, mirror + 10]), "plaintext", {"E_FORMAT"})
    add_case("both_sb_crc_field", flipped_two(plain, [sb + 140, mirror + 140]), "plaintext", {"E_FORMAT"})
    add_case("both_sb_mac_region", flipped_two(plain, [sb + 200, mirror + 200]), "plaintext", {"E_SB_MAC", "E_MERKLE"})
    add_case("both_sb_sb_mac_field", flipped_two(plain, [sb + 250, mirror + 250]), "plaintext", {"E_SB_MAC"})
    add_case("both_sb_reserved_region", flipped_two(plain, [sb + 300, mirror + 300]), "plaintext", {"E_FLAG_UNKNOWN"})
    add_case("both_sb_trailer", flipped_two(plain, [sb + 506, mirror + 506]), "plaintext", {"E_MAGIC"})
    # Only one superblock copy, self-healing regions.
    add_case("main_only_crc_data", flipped(plain, sb + 10), "plaintext", {"OK"}, True)
    add_case("main_only_crc_field", flipped(plain, sb + 141), "plaintext", {"OK"}, True)
    add_case("main_only_trailer", flipped(plain, sb + 506), "plaintext", {"OK"}, True)
    add_case("mirror_only_crc_data", flipped(plain, mirror + 10), "plaintext", {"OK"}, False)
    add_case("mirror_only_crc_field", flipped(plain, mirror + 141), "plaintext", {"OK"}, False)
    add_case("mirror_only_trailer", flipped(plain, mirror + 506), "plaintext", {"OK"}, False)
    # Only one superblock copy, divergent [144,504) -> E_FORMAT.
    add_case("main_only_divergent", flipped(plain, sb + 200), "plaintext", {"E_FORMAT"})
    add_case("mirror_only_divergent", flipped(plain, mirror + 200), "plaintext", {"E_FORMAT"})
    # Password keyslot payload flip -> E_UNLOCK_FAILED (V0.10b).
    pw_bytes = bytes.fromhex(pw_json["archive_hex"])
    pw_slot_len = pw_json["key_slot_len"]
    slot_payload_off = key_slots + pw_slot_len - 8
    add_case("password_slot_payload_flip", flipped(pw_bytes, slot_payload_off), "password", {"E_UNLOCK_FAILED"})
    # Truncations.
    add_case("truncate_last_byte", plain[:-1], "plaintext", {"E_MAGIC"})
    add_case("truncate_last_512", plain[:-512], "plaintext", {"E_TRUNCATED", "E_FORMAT", "E_MAGIC"})
    # Swap the two bricks (both 4128 B in V0.10a).
    brick0_block = plain[brick0:brick0 + stored0 + 16]
    brick1_block = plain[brick1:brick1 + stored0 + 16]
    check(len(brick0_block) == len(brick1_block) == 4128, "unexpected V0.10a brick size")
    swapped = brick1_block + brick0_block + plain[brick1 + 4128:]
    add_case("swap_bricks", swapped, "plaintext", {"E_BRICK_HEADER", "E_BRICK_AUTH", "E_FORMAT"})

    observed = []
    for name, data, mode, expected, used_mirror_expected in cases:
        code, token, stdout, stderr = runner.verify(data, mode)
        if mode == "plaintext":
            ok_expected = expected == {"OK"}
            if ok_expected:
                check(code == 0, f"V0.11 {name}: expected success, got exit {code} [{token}] {stderr.strip()}")
                if used_mirror_expected is not None:
                    want = "used_mirror: true" if used_mirror_expected else "used_mirror: false"
                    check(want in stdout, f"V0.11 {name}: expected {want} in stdout: {stdout!r}")
            else:
                check(code != 0, f"V0.11 {name}: expected failure {expected}, got success")
                check(token in expected, f"V0.11 {name}: expected {expected}, got {token} (exit {code})")
        else:
            check(code != 0, f"V0.11 {name}: expected failure {expected}, got success")
            check(token in expected, f"V0.11 {name}: expected {expected}, got {token} (exit {code})")
        observed.append((name, code, token))
    print(f"V0.11: {len(cases)}/{len(cases)} cases OK")
    return observed


def run_v012(runner: PaktRunner, plain: bytes, plain_json):
    o = plain_json["offsets"]
    sb = o["superblock"]
    mirror = o["mirror"]
    file_len = len(plain)
    check(sb == file_len - 1024 and mirror == file_len - 512, "V0.12 superblock offsets mismatch")

    # 1) Every byte outside the two superblock copies must fail verification.
    outside_errors = Counter()
    outside_count = 0
    results = runner.verify_many(plain, [(off,) for off in range(sb)], "plaintext")
    for off, (code, token, _, stderr) in enumerate(results):
        check(code != 0, f"V0.12 outside flip at {off} unexpectedly succeeded")
        check(token is not None and token != "E_ARG",
              f"V0.12 outside flip at {off}: missing Pakt error token (exit {code}) {stderr.strip()}")
        outside_errors[token] += 1
        outside_count += 1
    check(outside_count == sb, "V0.12 outside flip count mismatch")
    print(f"V0.12: outside_superblock_flips={outside_count} done", flush=True)

    # 2) Single-copy flips (main first 512, mirror next 512).
    single_success = 0
    single_main_success = 0
    single_mirror_success = 0
    single_fail = 0
    single_mutations = [(sb + rel,) for rel in range(512)] + [(mirror + rel,) for rel in range(512)]
    results = runner.verify_many(plain, single_mutations, "plaintext")
    for idx, (code, token, stdout, stderr) in enumerate(results):
        base_name = "main" if idx < 512 else "mirror"
        rel = idx % 512
        if rel < 144 or rel >= 504:
            check(code == 0, f"V0.12 single {base_name}[{rel}]: expected self-heal success, got {token} (exit {code})")
            want_mirror = base_name == "main"
            want = "used_mirror: true" if want_mirror else "used_mirror: false"
            check(want in stdout,
                  f"V0.12 single {base_name}[{rel}]: expected {want}, stdout={stdout!r}")
            single_success += 1
            if base_name == "main":
                single_main_success += 1
            else:
                single_mirror_success += 1
        else:
            check(code != 0 and token == "E_FORMAT",
                  f"V0.12 single {base_name}[{rel}]: expected E_FORMAT, got {token} (exit {code})")
            single_fail += 1
    check(single_success == 304 and single_main_success == 152 and single_mirror_success == 152,
          f"V0.12 single-copy self-heal count mismatch: {single_success}/{single_main_success}/{single_mirror_success}")
    check(single_fail == 720, f"V0.12 single-copy divergent count mismatch: {single_fail}")
    print(f"V0.12: single_copy_self_heal={single_success} (main={single_main_success}, mirror={single_mirror_success})", flush=True)

    # 3) Both copies flipped at the same relative offset.
    both_errors = Counter()
    results = runner.verify_many(
        plain, [(sb + rel, mirror + rel) for rel in range(512)], "plaintext"
    )
    for rel, (code, token, _, stderr) in enumerate(results):
        check(code != 0, f"V0.12 both-copy flip at {rel} unexpectedly succeeded")
        if rel < 144:
            expected = "E_FORMAT"
        elif rel < 272:
            expected = "E_SB_MAC"
        elif rel < 504:
            expected = "E_FLAG_UNKNOWN"
        else:
            expected = "E_MAGIC"
        check(token == expected,
              f"V0.12 both-copy flip at {rel}: expected {expected}, got {token} (exit {code}) {stderr.strip()}")
        both_errors[token] += 1
    check(dict(both_errors) == {"E_FORMAT": 144, "E_SB_MAC": 128, "E_FLAG_UNKNOWN": 232, "E_MAGIC": 8},
          f"V0.12 both-copy error distribution mismatch: {dict(both_errors)}")
    print(f"V0.12: single_copy_divergent_E_FORMAT={single_fail}")
    print(f"V0.12: both_copy_flips=512 distribution={dict(both_errors)}", flush=True)
    return outside_count, single_success, single_fail, both_errors


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description="Pakt M0 V0.11/V0.12 tamper audit via pakt verify")
    default_pakt = repo_root / "target" / "debug" / ("pakt.exe" if os.name == "nt" else "pakt")
    parser.add_argument("--pakt", default=os.environ.get("PAKT_BIN", str(default_pakt)))
    parser.add_argument("--vectors", default=str(repo_root / "vectors" / "v0"))
    parser.add_argument("--jobs", type=int, default=8, help="parallel pakt verify subprocesses for V0.12")
    args = parser.parse_args()
    pakt_bin = Path(args.pakt)
    if not pakt_bin.is_file():
        print(f"error: pakt binary not found: {pakt_bin}", file=sys.stderr)
        return 2
    vdir = Path(args.vectors)
    plain_json = json.loads((vdir / "v010a_archive_plaintext.json").read_text(encoding="utf-8"))
    pw_json = json.loads((vdir / "v010b_archive_password.json").read_text(encoding="utf-8"))
    plain = bytes.fromhex(plain_json["archive_hex"])
    pw_bytes = bytes.fromhex(pw_json["archive_hex"])
    with tempfile.TemporaryDirectory(prefix="pakt-audit-") as tmp:
        runner = PaktRunner(pakt_bin, Path(tmp), jobs=args.jobs)
        # Sanity: the unmodified vectors must verify successfully first.
        for label, data, mode in (("v010a", plain, "plaintext"), ("v010b", pw_bytes, "password")):
            code, token, stdout, stderr = runner.verify(data, mode)
            check(code == 0, f"baseline {label} verify failed: exit {code} [{token}] {stderr.strip()}")
        run_v011(runner, plain, plain_json, pw_json, Path(tmp))
        run_v012(runner, plain, plain_json)
        print(f"pakt verify invocations: {runner.calls}")
    print("ALL TAMPER AUDITS OK")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except AuditFailure as exc:
        print(f"TAMPER AUDIT FAILED: {exc}", file=sys.stderr)
        sys.exit(1)