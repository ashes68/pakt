#!/usr/bin/env python3
"""Generate deterministic M0/M1 fuzz seed corpus from frozen golden vectors."""
import json
from pathlib import Path


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    vec = root / "vectors" / "v0"
    vec_v1 = root / "vectors" / "v1"
    out = root / "crates" / "pakt-fuzz" / "seeds"
    out.mkdir(parents=True, exist_ok=True)

    v007 = json.loads((vec / "v007_frame.json").read_text(encoding="utf-8"))
    v008 = json.loads((vec / "v008_brick.json").read_text(encoding="utf-8"))
    v010a = json.loads((vec / "v010a_archive_plaintext.json").read_text(encoding="utf-8"))
    v010b = json.loads((vec / "v010b_archive_password.json").read_text(encoding="utf-8"))
    v013 = json.loads((vec / "v013_name_policy.json").read_text(encoding="utf-8"))
    v100 = json.loads((vec_v1 / "v100_manifest_multibrick.json").read_text(encoding="utf-8"))

    arch_a = bytes.fromhex(v010a["archive_hex"])
    arch_b = bytes.fromhex(v010b["archive_hex"])
    manifest_min = bytes.fromhex(v007["minimal_manifest_hex"])
    manifest_loose = bytes.fromhex(v013["loose_manifest_hex"])

    seeds = {
        "superblock_plain_tail.bin": arch_a[-1024:],
        "superblock_password_tail.bin": arch_b[-1024:],
        "keyslot_plain.bin": bytes.fromhex(v010a["key_slot_hex"]),
        "keyslot_password.bin": bytes.fromhex(v010b["key_slot_hex"]),
        "brick_v008_0.bin": bytes.fromhex(v008["bricks"][0]["header_hex"])
        + bytes.fromhex(v008["bricks"][0]["payload_hex"]),
        "brick_v008_1.bin": bytes.fromhex(v008["bricks"][1]["header_hex"])
        + bytes.fromhex(v008["bricks"][1]["payload_hex"]),
        "brick_plain_0.bin": arch_a[v010a["offsets"]["brick_0"] : v010a["offsets"]["brick_1"]],
        "brick_plain_1.bin": arch_a[v010a["offsets"]["brick_1"] : v010a["offsets"]["brick_dir"]],
        "manifest_min.bin": manifest_min,
        "manifest_loose.bin": manifest_loose,
        "directory_two.bin": bytes.fromhex(v010a["brick_dir_hex"]),
        "frame_hello.bin": bytes.fromhex("00000000000505") + b"hello",
        "frame_manifest.bin": bytes([0, 0, 0, 0, 84, 84]) + manifest_min,
        "archive_v100.bin": bytes.fromhex(v100["archive"]["hex"]),
    }
    for name, data in sorted(seeds.items()):
        (out / name).write_bytes(data)
        print(f"{name}: {len(data)} bytes")


if __name__ == "__main__":
    main()