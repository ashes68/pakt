//! Minimal M0 archive generator (M0 v0.4 §2.7 + errata v0.4.1).
//!
//! Layout: brick0 (header+payload) || brick1 || brick_directory ||
//! key_slot_region || superblock || superblock_mirror.
//! The two bricks are STORE frames for `"hello"` and the 84 B minimal manifest.

use pakt_crypto::brick::{seal_brick, SealedBrick};
use pakt_crypto::hash::{blake3_hash, sb_mac};
use pakt_crypto::keyslot::{wrap_password_slot, wrap_plain_slot, Argon2Params};
use pakt_crypto::merkle::{leaf_hash, merkle_root};
use pakt_spec::brick::BrickHeader;
use pakt_spec::consts::{
    BRICK_DIR_ENTRY_LEN, BRICK_HEADER_LEN, FORMAT_VERSION, PAD_UNITS, SUITE_ID_XCHACHA20_POLY1305,
    SUPERBLOCK_LEN, SUPERBLOCK_TAIL_LEN,
};
use pakt_spec::directory::DirectoryEntry;
use pakt_spec::error::{ErrorCode, PaktError};
use pakt_spec::frame::FrameHeader;
use pakt_spec::manifest::{encode_manifest_min, Extent, FileEntry, Meta};
use pakt_spec::superblock::{Superblock, SB_FLAG_PLAINTEXT};

pub const UUID_VEC: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];
pub const TS_NS: i64 = 1_700_000_000_000_000_000;
pub const GENERATOR: &str = "pakt-m0";
pub const FILE_PATH: &str = "a.txt";
pub const FILE_CONTENT: &[u8] = b"hello";
pub const PASSWORD: &str = "pakt-test-password";
pub const KEYFILE_VEC: &[u8] = b"pakt-test-keyfile";
pub const PAD_UNIT: u32 = 4096;
pub const M0_MAX_FRAME_RAW: u32 = 8_388_608;
pub const M0_MAX_DECODER_MEM_KIB: u32 = 24_576;
pub const M0_MANIFEST_LEN: usize = 84;

pub const DEK_PW: [u8; 32] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
];
pub const DEK_PLAIN: [u8; 32] = [0u8; 32];
pub const SALT_VEC: [u8; 32] = [
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
    0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveMode {
    Plaintext,
    Password,
}

impl ArchiveMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Plaintext => "plaintext",
            Self::Password => "password",
        }
    }

    pub const fn dek(self) -> [u8; 32] {
        match self {
            Self::Plaintext => DEK_PLAIN,
            Self::Password => DEK_PW,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveOffsets {
    pub brick_offsets: [u64; 2],
    pub brick_dir_offset: u64,
    pub key_slots_offset: u64,
    pub superblock_offset: u64,
    pub mirror_offset: u64,
    pub file_len: u64,
}

#[derive(Debug, Clone)]
pub struct MinimalArchive {
    pub mode: ArchiveMode,
    pub bytes: Vec<u8>,
    pub manifest: Vec<u8>,
    pub bricks: [SealedBrick; 2],
    pub leaf_hashes: [[u8; 32]; 2],
    pub merkle_root: [u8; 32],
    pub brick_dir: [u8; 32],
    pub brick_dir_hash: [u8; 32],
    pub key_slot: Vec<u8>,
    pub key_slots_hash: [u8; 32],
    pub sb_mac: [u8; 32],
    pub superblock: [u8; SUPERBLOCK_LEN],
    pub offsets: ArchiveOffsets,
}

fn format_err(msg: &'static str) -> PaktError {
    PaktError::new(ErrorCode::Format, msg)
}

fn checked_add(a: u64, b: u64) -> Result<u64, PaktError> {
    a.checked_add(b)
        .ok_or_else(|| format_err("archive offset overflow"))
}

/// Encode the fixed 84 B minimal manifest (`pakt-m0`, `pakt-test-password` seed layout).
pub fn build_manifest() -> Result<Vec<u8>, PaktError> {
    let meta = Meta {
        archive_uuid: UUID_VEC,
        created_ns: TS_NS,
        generator: GENERATOR,
        tier_id: 0,
        pad_unit: PAD_UNIT,
        max_decoder_mem_kib: M0_MAX_DECODER_MEM_KIB,
        cover_ratio_bp: 0,
        dedupe_id: 0,
        name_policy: 1,
    };
    let files = [FileEntry {
        kind: 1,
        path: FILE_PATH,
        mode: 0o644,
        mtime_ns: TS_NS,
        size: FILE_CONTENT.len() as u64,
        flags: 0,
        content_hash: None,
    }];
    let extents = [Extent {
        entry_index: 0,
        brick_index: 0,
        raw_offset: 0,
        length: FILE_CONTENT.len() as u64,
    }];
    let mut out = vec![0u8; 128];
    let written = encode_manifest_min(&meta, &files, &extents, &mut out)?;
    out.truncate(written);
    if out.len() != M0_MANIFEST_LEN {
        return Err(format_err("minimal manifest must be 84 bytes"));
    }
    Ok(out)
}

/// Build one brick plaintext: `FrameHeader(STORE) || raw || zero padding to pad_unit`.
pub fn build_frame_plaintext(raw: &[u8]) -> Result<Vec<u8>, PaktError> {
    let header = FrameHeader::store(raw.len() as u64);
    let mut hdr = [0u8; 16];
    let hdr_len = header.encode(&mut hdr)?;
    let total = hdr_len
        .checked_add(raw.len())
        .ok_or_else(|| format_err("frame size overflow"))?;
    let pad = PAD_UNIT as usize;
    let padded = total
        .div_ceil(pad)
        .checked_mul(pad)
        .ok_or_else(|| format_err("padded frame size overflow"))?;
    let mut out = vec![0u8; padded];
    out[..hdr_len].copy_from_slice(&hdr[..hdr_len]);
    out[hdr_len..total].copy_from_slice(raw);
    Ok(out)
}

fn header_bytes(header: &BrickHeader) -> Result<[u8; BRICK_HEADER_LEN], PaktError> {
    let mut out = [0u8; BRICK_HEADER_LEN];
    let written = header.encode(&mut out)?;
    if written != BRICK_HEADER_LEN {
        return Err(format_err("brick header length mismatch"));
    }
    Ok(out)
}

/// Build the complete deterministic M0 minimal archive for `mode`.
pub fn build_minimal_archive(mode: ArchiveMode) -> Result<MinimalArchive, PaktError> {
    let manifest = build_manifest()?;
    let plaintext0 = build_frame_plaintext(FILE_CONTENT)?;
    let plaintext1 = build_frame_plaintext(&manifest)?;
    let dek = mode.dek();
    let sealed0 = seal_brick(&dek, 0, 0, &plaintext0)?;
    let sealed1 = seal_brick(&dek, 1, 0, &plaintext1)?;

    let hdr0 = header_bytes(&sealed0.header)?;
    let hdr1 = header_bytes(&sealed1.header)?;
    let brick0_len = checked_add(BRICK_HEADER_LEN as u64, sealed0.payload.len() as u64)?;
    let brick1_len = checked_add(BRICK_HEADER_LEN as u64, sealed1.payload.len() as u64)?;
    let brick_offsets = [0u64, brick0_len];

    let entry0 = DirectoryEntry {
        brick_offset: brick_offsets[0],
        stored_len: sealed0.header.stored_len,
        flags: sealed0.header.flags,
        reserved: sealed0.header.reserved,
    };
    let entry1 = DirectoryEntry {
        brick_offset: brick_offsets[1],
        stored_len: sealed1.header.stored_len,
        flags: sealed1.header.flags,
        reserved: sealed1.header.reserved,
    };
    let mut brick_dir = [0u8; 2 * BRICK_DIR_ENTRY_LEN];
    let (dir0, dir1) = brick_dir.split_at_mut(BRICK_DIR_ENTRY_LEN);
    if entry0.encode(dir0)? != BRICK_DIR_ENTRY_LEN || entry1.encode(dir1)? != BRICK_DIR_ENTRY_LEN {
        return Err(format_err("directory entry length mismatch"));
    }

    let key_slot = match mode {
        ArchiveMode::Plaintext => wrap_plain_slot("plain")?,
        ArchiveMode::Password => wrap_password_slot(
            &dek,
            PASSWORD,
            "password",
            SALT_VEC,
            Argon2Params {
                m_kib: 65_536,
                t: 2,
                p: 1,
            },
        )?,
    };
    if key_slot.len() > u16::MAX as usize {
        return Err(format_err("key slot too large"));
    }

    let brick_dir_offset = checked_add(brick_offsets[1], brick1_len)?;
    let key_slots_offset = checked_add(brick_dir_offset, brick_dir.len() as u64)?;
    let superblock_offset = checked_add(key_slots_offset, key_slot.len() as u64)?;
    let mirror_offset = checked_add(superblock_offset, SUPERBLOCK_LEN as u64)?;
    let file_len = checked_add(mirror_offset, SUPERBLOCK_LEN as u64)?;

    let brick_dir_hash = blake3_hash(&brick_dir);
    let key_slots_hash = blake3_hash(&key_slot);
    let leaf0 = leaf_hash(&sealed0.header, &sealed0.payload)?;
    let leaf1 = leaf_hash(&sealed1.header, &sealed1.payload)?;
    let leaf_hashes = [leaf0, leaf1];
    let root = merkle_root(&leaf_hashes)?;

    let flags = match mode {
        ArchiveMode::Plaintext => SB_FLAG_PLAINTEXT,
        ArchiveMode::Password => 0,
    };
    let sb_base = Superblock {
        format_version: FORMAT_VERSION,
        suite_id: SUITE_ID_XCHACHA20_POLY1305,
        flags,
        total_bricks: 2,
        manifest_brick: 1,
        manifest_brick_count: 1,
        pad_unit: PAD_UNIT,
        prev_superblock: 0,
        generation: 1,
        merkle_root: root,
        brick_dir_offset,
        key_slots_offset,
        key_slot_count: 1,
        max_decoder_mem_kib: M0_MAX_DECODER_MEM_KIB,
        max_frame_raw: M0_MAX_FRAME_RAW,
        fec_table_offset: 0,
        fec_table_len: 0,
        signature_offset: 0,
        signature_len: 0,
        sb_crc32c: 0,
        brick_dir_hash,
        fec_table_hash: [0u8; 32],
        key_slots_hash,
        sb_mac: [0u8; 32],
    };
    let base_bytes = sb_base.to_bytes()?;
    let mac = sb_mac(&dek, &base_bytes[..240])?;
    let mut sb = sb_base;
    sb.sb_mac = mac;
    let sb_bytes = sb.to_bytes()?;
    if base_bytes[..240] != sb_bytes[..240] {
        return Err(format_err("sb_mac changed covered superblock prefix"));
    }
    sb.validate_offsets(file_len, key_slot.len() as u64)?;
    if PAD_UNITS.iter().all(|&u| u != PAD_UNIT) {
        return Err(format_err("fixed M0 pad_unit not allowed"));
    }

    let total_len = usize::try_from(file_len).map_err(|_| format_err("archive too large"))?;
    let mut bytes = Vec::with_capacity(total_len);
    bytes.extend_from_slice(&hdr0);
    bytes.extend_from_slice(&sealed0.payload);
    bytes.extend_from_slice(&hdr1);
    bytes.extend_from_slice(&sealed1.payload);
    bytes.extend_from_slice(&brick_dir);
    bytes.extend_from_slice(&key_slot);
    bytes.extend_from_slice(&sb_bytes);
    bytes.extend_from_slice(&sb_bytes);
    if bytes.len() != total_len {
        return Err(format_err("minimal archive length mismatch"));
    }
    if SUPERBLOCK_TAIL_LEN != 2 * SUPERBLOCK_LEN {
        return Err(format_err("superblock tail constant mismatch"));
    }

    Ok(MinimalArchive {
        mode,
        bytes,
        manifest,
        bricks: [sealed0, sealed1],
        leaf_hashes,
        merkle_root: root,
        brick_dir,
        brick_dir_hash,
        key_slot,
        key_slots_hash,
        sb_mac: mac,
        superblock: sb_bytes,
        offsets: ArchiveOffsets {
            brick_offsets,
            brick_dir_offset,
            key_slots_offset,
            superblock_offset,
            mirror_offset,
            file_len,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pakt_crypto::brick::open_brick;
    use pakt_crypto::keyslot::{unwrap_slot, SlotSecret};
    use pakt_spec::keyslot::{KeySlot, KEYSLOT_LABEL_MAX};
    use pakt_spec::manifest::decode_manifest_min;
    use pakt_spec::superblock::select_from_tail;
    use sha2::{Digest, Sha256};

    fn hx(bytes: &[u8]) -> String {
        crate::hexutil::encode(bytes)
    }

    fn extract_store_frame(plaintext: &[u8]) -> Result<(FrameHeader, &[u8]), PaktError> {
        let (header, used) = FrameHeader::decode(plaintext)?;
        let raw_len = usize::try_from(header.raw_len)
            .map_err(|_| PaktError::new(ErrorCode::Frame, "raw_len overflow"))?;
        let end = used
            .checked_add(raw_len)
            .ok_or_else(|| PaktError::new(ErrorCode::Frame, "frame end overflow"))?;
        if end > plaintext.len() {
            return Err(PaktError::new(ErrorCode::RawLen, "frame body truncated"));
        }
        if plaintext[end..].iter().any(|&b| b != 0) {
            return Err(PaktError::new(ErrorCode::RawLen, "frame padding not zero"));
        }
        Ok((header, &plaintext[used..end]))
    }

    #[test]
    fn minimal_manifest_is_84_bytes_matching_frozen_hex() {
        let manifest = build_manifest().unwrap();
        assert_eq!(manifest.len(), 84);
        assert_eq!(
            hx(&manifest),
            "012e00112233445566778899aabbccddeeff00002a36fe9c97170770616b742d6d300000001000000060000000000001021b010105612e747874a40100002a36fe9c971705000000000000000003050100000005"
        );
        let view = decode_manifest_min(&manifest).unwrap();
        assert_eq!(view.meta.generator, GENERATOR);
        assert_eq!(view.files.count, 1);
        assert_eq!(view.extents.count, 1);
    }

    #[test]
    fn frame_plaintexts_are_4096_bytes_with_expected_headers() {
        let hello = build_frame_plaintext(FILE_CONTENT).unwrap();
        assert_eq!(hello.len(), 4096);
        assert_eq!(&hello[..11], b"\x00\x00\x00\x00\x05\x05hello");
        assert!(hello[11..].iter().all(|&b| b == 0));

        let manifest = build_manifest().unwrap();
        let frame = build_frame_plaintext(&manifest).unwrap();
        assert_eq!(frame.len(), 4096);
        assert_eq!(&frame[..6], &[0x00, 0x00, 0x00, 0x00, 0x54, 0x54]);
        assert!(frame[90..].iter().all(|&b| b == 0));
    }

    #[test]
    fn plaintext_minimal_archive_matches_independent_python() {
        let archive = build_minimal_archive(ArchiveMode::Plaintext).unwrap();
        assert_eq!(archive.bytes.len(), 9375);
        assert_eq!(
            archive.offsets,
            ArchiveOffsets {
                brick_offsets: [0, 4128],
                brick_dir_offset: 8256,
                key_slots_offset: 8288,
                superblock_offset: 8351,
                mirror_offset: 8863,
                file_len: 9375,
            }
        );
        assert_eq!(archive.key_slot.len(), 63);
        assert_eq!(
            hx(&archive.brick_dir_hash),
            "aafbb01f2ba6fa364af584f38e94c6eef7cb97f69973e0ede5212203e228a402"
        );
        assert_eq!(
            hx(&archive.key_slots_hash),
            "225fa882d10c393d546cb5eaca30468848d3ac9bb517d1797bac20536203f55a"
        );
        assert_eq!(
            hx(&archive.leaf_hashes[0]),
            "9e18b83bf2890456e735c8832ad2a07f2f1f376d06f0d62b7fc39ec9304d4760"
        );
        assert_eq!(
            hx(&archive.leaf_hashes[1]),
            "10cc8a71b7ee39a162a41a09308959433f6e10eafc0e7996df6d4785921a1c1f"
        );
        assert_eq!(
            hx(&archive.merkle_root),
            "93ce6edf6973e90347920541eca8f1f72355f380d6bba6ff03e39ca513ed7c4d"
        );
        assert_eq!(
            hx(&archive.sb_mac),
            "78da70d5d33796c3df3dac28adfc6c47aa4c95192f6a56cc9b7d3791595a7e99"
        );
        assert_eq!(
            hx(&Sha256::digest(&archive.bytes)),
            "6a78f658ec8049c64ee34b3d546d18cdcc8e8f8589341d87579916bb4d7230d6"
        );
        assert_eq!(&archive.bytes[8351..8863], &archive.bytes[8863..9375]);

        let selected = select_from_tail(&archive.bytes[8351..9375]).unwrap();
        assert!(!selected.used_mirror);
        assert_eq!(selected.superblock.merkle_root, archive.merkle_root);
        assert_eq!(selected.superblock.flags, SB_FLAG_PLAINTEXT);

        let (slot, used) = KeySlot::decode(&archive.key_slot).unwrap();
        assert_eq!(used, 63);
        assert_eq!(unwrap_slot(&slot, SlotSecret::Plain).unwrap(), [0u8; 32]);

        let opened0 = open_brick(
            &DEK_PLAIN,
            &archive.bricks[0].header,
            &archive.bricks[0].payload,
        )
        .unwrap();
        let (_, raw0) = extract_store_frame(&opened0).unwrap();
        assert_eq!(raw0, FILE_CONTENT);
        let opened1 = open_brick(
            &DEK_PLAIN,
            &archive.bricks[1].header,
            &archive.bricks[1].payload,
        )
        .unwrap();
        let (_, raw1) = extract_store_frame(&opened1).unwrap();
        assert_eq!(raw1, archive.manifest);
    }

    #[test]
    fn password_minimal_archive_matches_independent_python() {
        let archive = build_minimal_archive(ArchiveMode::Password).unwrap();
        assert_eq!(archive.bytes.len(), 9426);
        assert_eq!(
            archive.offsets,
            ArchiveOffsets {
                brick_offsets: [0, 4128],
                brick_dir_offset: 8256,
                key_slots_offset: 8288,
                superblock_offset: 8402,
                mirror_offset: 8914,
                file_len: 9426,
            }
        );
        assert_eq!(archive.key_slot.len(), 114);
        assert_eq!(
            hx(&archive.brick_dir_hash),
            "aafbb01f2ba6fa364af584f38e94c6eef7cb97f69973e0ede5212203e228a402"
        );
        assert_eq!(
            hx(&archive.key_slots_hash),
            "797d7c46406742a825ed99d6efd2e1995b42a83a389ec27fccd35b1b0382ecff"
        );
        assert_eq!(
            hx(&archive.merkle_root),
            "a6da6c5f6a3c1bc0dbd829eef291fa2fbd73874c6a1e384abca20424ce07e213"
        );
        assert_eq!(
            hx(&archive.sb_mac),
            "df74ac6cc6ca2d7422645e603648d401f89f3800f64d25e3629346f56e70d763"
        );
        assert_eq!(
            hx(&Sha256::digest(&archive.bytes)),
            "d79dd2cb93bc483a2d74010443c52393936d57de82e79ba5876c98a58b638ee5"
        );
        assert_eq!(&archive.bytes[8402..8914], &archive.bytes[8914..9426]);

        let selected = select_from_tail(&archive.bytes[8402..9426]).unwrap();
        assert_eq!(selected.superblock.flags, 0);
        assert_eq!(selected.superblock.merkle_root, archive.merkle_root);

        let (slot, used) = KeySlot::decode(&archive.key_slot).unwrap();
        assert_eq!(used, 114);
        assert_eq!(
            unwrap_slot(&slot, SlotSecret::Password(PASSWORD)).unwrap(),
            DEK_PW
        );
        assert_eq!(
            unwrap_slot(&slot, SlotSecret::Password("wrong"))
                .unwrap_err()
                .code,
            ErrorCode::UnlockFailed
        );

        let opened0 = open_brick(
            &DEK_PW,
            &archive.bricks[0].header,
            &archive.bricks[0].payload,
        )
        .unwrap();
        let (_, raw0) = extract_store_frame(&opened0).unwrap();
        assert_eq!(raw0, FILE_CONTENT);
        let opened1 = open_brick(
            &DEK_PW,
            &archive.bricks[1].header,
            &archive.bricks[1].payload,
        )
        .unwrap();
        let (_, raw1) = extract_store_frame(&opened1).unwrap();
        assert_eq!(raw1, archive.manifest);
    }

    #[test]
    fn m0_constants_are_self_consistent() {
        assert_eq!(KEYSLOT_LABEL_MAX, 64);
        assert_eq!(BRICK_HEADER_LEN, 16);
        assert_eq!(SUPERBLOCK_LEN, 512);
        assert_eq!(SUPERBLOCK_TAIL_LEN, 1024);
        assert_eq!(
            build_minimal_archive(ArchiveMode::Plaintext)
                .unwrap()
                .manifest
                .len(),
            M0_MANIFEST_LEN
        );
    }
}
