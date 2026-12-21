//! Deterministic property-style tests for PAKT-1 spec primitives.
//!
//! These avoid a `proptest` dependency in M0: a fixed-seed SplitMix64 generator
//! drives many pseudo-random cases per property, so failures are reproducible.

use pakt_spec::consts::{SlotKind, PAD_UNITS};
use pakt_spec::error::ErrorCode;
use pakt_spec::keyslot::KeySlot;
use pakt_spec::superblock::{select_from_tail, Superblock};
use pakt_spec::varint;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn bytes32(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for chunk in out.chunks_exact_mut(8) {
            chunk.copy_from_slice(&self.next().to_le_bytes());
        }
        out
    }
}

fn base_superblock(seed: u64) -> Superblock {
    let mut rng = Rng(seed);
    let total_bricks = (rng.next() % 10_000) + 1;
    Superblock {
        format_version: 1,
        suite_id: 1,
        flags: 0,
        total_bricks,
        manifest_brick: rng.next() % total_bricks,
        manifest_brick_count: 1,
        pad_unit: PAD_UNITS[(rng.next() as usize) % PAD_UNITS.len()],
        prev_superblock: 0,
        generation: 1,
        merkle_root: rng.bytes32(),
        brick_dir_offset: rng.next() & 0xFFFF_FFFF,
        key_slots_offset: rng.next() & 0xFFFF_FFFF,
        key_slot_count: (rng.next() % 16) as u16 + 1,
        max_decoder_mem_kib: (rng.next() % 262_144) as u32 + 1,
        max_frame_raw: (rng.next() % 16_777_216) as u32 + 1,
        fec_table_offset: 0,
        fec_table_len: 0,
        signature_offset: 0,
        signature_len: 0,
        sb_crc32c: 0,
        brick_dir_hash: rng.bytes32(),
        fec_table_hash: [0u8; 32],
        key_slots_hash: rng.bytes32(),
        sb_mac: rng.bytes32(),
    }
}

#[test]
fn property_varint_roundtrip_any_u64() {
    let mut rng = Rng(0x5041_4B54_0001);
    let mut cases = vec![
        0,
        1,
        127,
        128,
        300,
        16_383,
        16_384,
        u32::MAX as u64,
        1 << 63,
        u64::MAX,
    ];
    cases.extend((0..20_000).map(|_| rng.next()));
    for value in cases {
        let mut buf = [0u8; varint::MAX_VARINT_LEN];
        let len = varint::encode(value, &mut buf).unwrap();
        assert_eq!(len, varint::encoded_len(value), "value={value}");
        let (decoded, used) = varint::decode(&buf[..len]).unwrap();
        assert_eq!((decoded, used), (value, len), "value={value}");
    }
}

#[test]
fn property_superblock_roundtrip() {
    for seed in 1..=1_000u64 {
        let sb = base_superblock(seed);
        let bytes = sb.to_bytes().expect("valid generated superblock");
        let decoded = Superblock::from_bytes(&bytes).expect("decode generated superblock");
        assert_eq!(decoded.to_bytes().unwrap(), bytes, "seed={seed}");
        assert_eq!(decoded.total_bricks, sb.total_bricks);
        assert_eq!(decoded.generation, sb.generation);
        assert_eq!(decoded.merkle_root, sb.merkle_root);
        let stored_crc = u32::from_le_bytes([bytes[140], bytes[141], bytes[142], bytes[143]]);
        assert_eq!(decoded.sb_crc32c, stored_crc, "seed={seed}");
    }
}

#[test]
fn property_dual_superblock_selection() {
    for seed in 1..=200u64 {
        let a = base_superblock(seed).to_bytes().unwrap();
        let b = base_superblock(seed + 10_000).to_bytes().unwrap();
        assert_ne!(a, b);

        let mut tail = [0u8; 1024];
        // Both copies identical: primary selected.
        tail[..512].copy_from_slice(&a);
        tail[512..].copy_from_slice(&a);
        let selected = select_from_tail(&tail).unwrap();
        assert!(!selected.used_mirror, "seed={seed}");
        assert_eq!(
            selected.superblock.merkle_root,
            base_superblock(seed).merkle_root
        );

        // Primary corrupted in magic / CRC / trailer: valid mirror is used.
        for offset in [0usize, 140, 504] {
            let mut t = tail;
            t[offset] ^= 0x01;
            let selected = select_from_tail(&t).unwrap();
            assert!(selected.used_mirror, "seed={seed} off={offset}");
            assert_eq!(
                selected.superblock.merkle_root,
                base_superblock(seed).merkle_root
            );
        }

        // Mirror corrupted in CRC or trailer: valid primary is used.
        for offset in [140usize, 504] {
            let mut t = tail;
            t[512 + offset] ^= 0x01;
            let selected = select_from_tail(&t).unwrap();
            assert!(!selected.used_mirror, "seed={seed} off={offset}");
        }

        // Both structurally valid but different: E_FORMAT.
        let mut t = [0u8; 1024];
        t[..512].copy_from_slice(&a);
        t[512..].copy_from_slice(&b);
        assert_eq!(select_from_tail(&t).unwrap_err().code, ErrorCode::Format);

        // Same offset flipped in both copies: CRC or magic rejects both.
        let mut t = tail;
        t[140] ^= 0x01;
        t[512 + 140] ^= 0x01;
        assert_eq!(select_from_tail(&t).unwrap_err().code, ErrorCode::Format);
    }
}

#[test]
fn property_keyslot_label_length_formula() {
    let salt = [0u8; 32];
    let mut buf = [0u8; 2048];
    for label_len in 0..=64usize {
        let label = "a".repeat(label_len);
        let slot = KeySlot {
            slot_kind: SlotKind::Plain,
            kdf_id: 0,
            wrap_id: 0,
            kdf_flags: 0,
            argon2_m_kib: 0,
            argon2_t: 0,
            argon2_p: 0,
            salt,
            label: &label,
            payload: &[],
        };
        assert_eq!(slot.slot_len(), 58 + label_len);
        let encoded_len = slot.encode(&mut buf).unwrap();
        assert_eq!(encoded_len, 58 + label_len);
        assert_eq!(
            u16::from_le_bytes([buf[0], buf[1]]) as usize,
            58 + label_len
        );
        let (decoded, used) = KeySlot::decode(&buf[..encoded_len]).unwrap();
        assert_eq!(used, encoded_len);
        assert_eq!(decoded.label, label);
        assert_eq!(decoded.slot_len(), 58 + label_len);
    }
}
