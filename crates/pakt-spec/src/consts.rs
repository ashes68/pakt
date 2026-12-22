//! Frozen PAKT-1 constants (M0 v0.4 §2.1).

pub const FILE_MAGIC: [u8; 8] = *b"PAKTARCH";
pub const SUPERBLOCK_TRAILER_MAGIC: [u8; 8] = *b"PAKTSB01";

pub const FORMAT_VERSION: u16 = 1;

pub const SUITE_ID_XCHACHA20_POLY1305: u16 = 1;
pub const SUITE_ID_AES_256_GCM: u16 = 2;

pub const SUPERBLOCK_LEN: usize = 512;
pub const SB_MIRROR_LEN: usize = 512;
pub const SUPERBLOCK_TAIL_LEN: usize = SUPERBLOCK_LEN + SB_MIRROR_LEN;

pub const SUPERBLOCK_CRC_COVERED_LEN: usize = 140;
pub const SUPERBLOCK_CRC_OFFSET: usize = 140;
pub const SUPERBLOCK_MAC_COVERED_LEN: usize = 240;
pub const SUPERBLOCK_MAC_OFFSET: usize = 240;
pub const SUPERBLOCK_SIGNED_LEN: usize = 272;
pub const SUPERBLOCK_RESERVED_OFFSET: usize = 272;
pub const SUPERBLOCK_TRAILER_OFFSET: usize = 504;

pub const BRICK_HEADER_LEN: usize = 16;
pub const BRICK_DIR_ENTRY_LEN: usize = 16;
pub const AEAD_TAG_LEN: usize = 16;

pub const KEYSLOT_FIXED_LEN: usize = 58;
pub const MAX_SLOT_LEN: usize = 2048;
pub const KEY_SLOT_REGION_MAX: usize = 65536;

pub const MAX_FRAME_RAW: u32 = 16_777_216;
pub const MAX_BRICK_STORED: u32 = 20_971_520;
pub const DEFAULT_PAD_UNIT: u32 = 4096;
pub const PAD_UNITS: [u32; 7] = [1024, 2048, 4096, 8192, 16384, 32768, 65536];

pub const LABEL_BRICK: &[u8] = b"pakt/brick/v1";
pub const LABEL_KEYSLOT: &[u8] = b"pakt/keyslot/v1";
pub const LABEL_KEK: &[u8] = b"pakt/kek/v1";
pub const LABEL_KEYFILE: &[u8] = b"pakt/keyfile/v1";
pub const LABEL_RECIPIENT_KEK: &[u8] = b"pakt/recipient-kek/v1";
pub const LABEL_CHUNK_ID: &[u8] = b"pakt/chunk-id/v1";
pub const LABEL_FILE_HASH: &[u8] = b"pakt/file-hash/v1";
pub const LABEL_SB_MAC: &[u8] = b"pakt/sb-mac/v1";
pub const LABEL_FEC: &[u8] = b"pakt/fec/v1";

pub const CODEC_ID_STORE: u8 = 0x00;
pub const CODEC_ID_PAKTLZ: u8 = 0x01;
pub const CODEC_ID_PAKTLZ_HC: u8 = 0x02;
pub const CODEC_ID_ZSTD_PASSTHRU: u8 = 0x10;
pub const CODEC_ID_XZ_PASSTHRU: u8 = 0x11;
pub const CODEC_ID_PAKTCM: u8 = 0x20;

/// M2 filter IDs (D-M2-03).
pub const FILTER_ID_NONE: u8 = 0x00;
pub const FILTER_ID_DELTA: u8 = 0x01;
pub const FILTER_ID_SHUFFLE: u8 = 0x02;
pub const FILTER_ID_BCJ_X86: u8 = 0x10;
pub const FILTER_ID_BCJ_ARM64: u8 = 0x11;
/// Reserved optional filter ID; M2 does not implement it (`E_FRAME`).
pub const FILTER_ID_BCJ_RISCV: u8 = 0x12;
pub const MAX_FILTER_CHAIN: usize = 8;

pub const ARGON2_M_KIB_MIN: u32 = 65_536;
pub const ARGON2_M_KIB_MAX: u32 = 4_194_304;
pub const ARGON2_T_MIN: u32 = 2;
pub const ARGON2_T_MAX: u32 = 16;
pub const ARGON2_P_MIN: u8 = 1;
pub const ARGON2_P_MAX: u8 = 16;
pub const ARGON2_VERSION: u32 = 0x13;
pub const ARGON2_OUTPUT_LEN: usize = 32;

/// KeySlot kind values (M0 v0.4 §2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SlotKind {
    Plain = 0,
    Password = 1,
    PasswordKeyfile = 2,
    Keyfile = 3,
    Recipient = 4,
}

/// Compression tier identifiers (M0 v0.4 §2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TierId {
    Store = 0,
    Fast = 1,
    Balanced = 2,
    Max = 3,
}

/// Manifest section identifiers (M0 v0.4 §2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SectionId {
    Meta = 0x01,
    Files = 0x02,
    Extents = 0x03,
    Solid = 0x04,
    Chunks = 0x05,
    Dicts = 0x06,
    Xattr = 0x07,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_label_lengths_match_spec() {
        assert_eq!(LABEL_BRICK.len(), 13);
        assert_eq!(LABEL_KEYSLOT.len(), 15);
        assert_eq!(LABEL_KEK.len(), 11);
        assert_eq!(LABEL_KEYFILE.len(), 15);
        assert_eq!(LABEL_RECIPIENT_KEK.len(), 21);
        assert_eq!(LABEL_CHUNK_ID.len(), 16);
        assert_eq!(LABEL_FILE_HASH.len(), 17);
        assert_eq!(LABEL_SB_MAC.len(), 14);
        assert_eq!(LABEL_FEC.len(), 11);
    }

    #[test]
    fn v003_domain_label_bytes_match_spec() {
        assert_eq!(LABEL_BRICK, b"pakt/brick/v1");
        assert_eq!(LABEL_KEYSLOT, b"pakt/keyslot/v1");
        assert_eq!(LABEL_KEK, b"pakt/kek/v1");
        assert_eq!(LABEL_KEYFILE, b"pakt/keyfile/v1");
        assert_eq!(LABEL_RECIPIENT_KEK, b"pakt/recipient-kek/v1");
        assert_eq!(LABEL_CHUNK_ID, b"pakt/chunk-id/v1");
        assert_eq!(LABEL_FILE_HASH, b"pakt/file-hash/v1");
        assert_eq!(LABEL_SB_MAC, b"pakt/sb-mac/v1");
        assert_eq!(LABEL_FEC, b"pakt/fec/v1");
        assert_eq!(FILE_MAGIC, *b"PAKTARCH");
        assert_eq!(SUPERBLOCK_TRAILER_MAGIC, *b"PAKTSB01");
    }

    #[test]
    fn v003_frozen_enums_and_ranges() {
        assert_eq!(SUITE_ID_XCHACHA20_POLY1305, 1);
        assert_eq!(SUITE_ID_AES_256_GCM, 2);
        assert_eq!(SlotKind::Plain as u8, 0);
        assert_eq!(SlotKind::Password as u8, 1);
        assert_eq!(SlotKind::PasswordKeyfile as u8, 2);
        assert_eq!(SlotKind::Keyfile as u8, 3);
        assert_eq!(SlotKind::Recipient as u8, 4);
        assert_eq!(TierId::Store as u8, 0);
        assert_eq!(TierId::Fast as u8, 1);
        assert_eq!(TierId::Balanced as u8, 2);
        assert_eq!(TierId::Max as u8, 3);
        assert_eq!(SectionId::Meta as u8, 0x01);
        assert_eq!(SectionId::Files as u8, 0x02);
        assert_eq!(SectionId::Extents as u8, 0x03);
        assert_eq!(SectionId::Solid as u8, 0x04);
        assert_eq!(SectionId::Chunks as u8, 0x05);
        assert_eq!(SectionId::Dicts as u8, 0x06);
        assert_eq!(SectionId::Xattr as u8, 0x07);
        assert_eq!((ARGON2_M_KIB_MIN, ARGON2_M_KIB_MAX), (65_536, 4_194_304));
        assert_eq!((ARGON2_T_MIN, ARGON2_T_MAX), (2, 16));
        assert_eq!((ARGON2_P_MIN, ARGON2_P_MAX), (1, 16));
        assert_eq!(ARGON2_VERSION, 0x13);
        assert_eq!(ARGON2_OUTPUT_LEN, 32);
    }

    #[test]
    fn superblock_layout_constants_are_self_consistent() {
        assert_eq!(SUPERBLOCK_CRC_OFFSET, SUPERBLOCK_CRC_COVERED_LEN);
        assert_eq!(SUPERBLOCK_MAC_OFFSET, SUPERBLOCK_MAC_COVERED_LEN);
        assert_eq!(
            SUPERBLOCK_TRAILER_OFFSET + SUPERBLOCK_TRAILER_MAGIC.len(),
            SUPERBLOCK_LEN
        );
        assert_eq!(SUPERBLOCK_LEN + SB_MIRROR_LEN, SUPERBLOCK_TAIL_LEN);
    }
}
