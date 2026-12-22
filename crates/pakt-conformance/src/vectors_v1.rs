//! Deterministic golden-vector files for `vector_set = v1` (M1).
//!
//! V1.00 is the first M1 fixture: a plaintext generation-1 archive whose
//! 281-byte manifest spans two bricks (`max_frame_raw = 256`, M1-E01).

use crate::hexutil;
use crate::vectors::{manifest_text, sha256_hex, VectorFile};
use pakt_crypto::brick::{seal_brick, SealedBrick};
use pakt_crypto::hash::{blake3_hash, sb_mac};
use pakt_crypto::keyslot::wrap_plain_slot;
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

pub const M1_UUID: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];
pub const M1_TS_NS: i64 = 1_700_000_000_000_000_000;
pub const M1_GENERATOR: &str = "pakt-m1";
pub const M1_PAD_UNIT: u32 = 4096;
pub const M1_MAX_FRAME_RAW: u32 = 256;
pub const M1_MAX_DECODER_MEM_KIB: u32 = 24_576;
pub const M1_FILE_CONTENT: &[u8] = b"hello";
pub const M1_DEK_PLAIN: [u8; 32] = [0u8; 32];
pub const M1_MANIFEST_LEN: usize = 281;

fn format_err(msg: &'static str) -> PaktError {
    PaktError::new(ErrorCode::Format, msg)
}

/// 200-byte basename that pushes the minimal manifest past 256 bytes.
pub fn m1_file_path() -> String {
    let mut path = "f".repeat(196);
    path.push_str(".txt");
    path
}

#[derive(Debug, Clone)]
pub struct M1ManifestArchive {
    pub bytes: Vec<u8>,
    pub manifest: Vec<u8>,
    pub manifest_slices: [Vec<u8>; 2],
    pub bricks: [SealedBrick; 3],
    pub merkle_root: [u8; 32],
    pub brick_dir: Vec<u8>,
    pub brick_dir_hash: [u8; 32],
    pub key_slots_hash: [u8; 32],
    pub sb_mac: [u8; 32],
    pub superblock: [u8; SUPERBLOCK_LEN],
    pub brick_offsets: [u64; 3],
    pub brick_dir_offset: u64,
    pub key_slots_offset: u64,
    pub superblock_offset: u64,
    pub file_len: u64,
    pub file_path: String,
}

fn frame_plaintext(raw: &[u8]) -> Result<Vec<u8>, PaktError> {
    if raw.is_empty() {
        return Err(format_err("M1 vector frame raw must not be empty"));
    }
    let header = FrameHeader::store(raw.len() as u64);
    let mut hdr = [0u8; 16];
    let hdr_len = header.encode(&mut hdr)?;
    let total = hdr_len
        .checked_add(raw.len())
        .ok_or_else(|| format_err("frame size overflow"))?;
    let pad = M1_PAD_UNIT as usize;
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

pub fn build_m1_manifest(path: &str) -> Result<Vec<u8>, PaktError> {
    let meta = Meta {
        archive_uuid: M1_UUID,
        created_ns: M1_TS_NS,
        generator: M1_GENERATOR,
        tier_id: 0,
        pad_unit: M1_PAD_UNIT,
        max_decoder_mem_kib: M1_MAX_DECODER_MEM_KIB,
        cover_ratio_bp: 0,
        dedupe_id: 0,
        name_policy: 1,
    };
    let files = [FileEntry {
        kind: 1,
        path,
        mode: 0o644,
        mtime_ns: M1_TS_NS,
        size: M1_FILE_CONTENT.len() as u64,
        flags: 0,
        content_hash: None,
    }];
    let extents = [Extent {
        entry_index: 0,
        brick_index: 0,
        raw_offset: 0,
        length: M1_FILE_CONTENT.len() as u64,
    }];
    let mut out = vec![0u8; path.len().saturating_add(512)];
    let written = encode_manifest_min(&meta, &files, &extents, &mut out)?;
    out.truncate(written);
    if out.len() != M1_MANIFEST_LEN {
        return Err(format_err("M1 vector manifest must be 281 bytes"));
    }
    Ok(out)
}

/// Build the deterministic V1.00 generation-1, plaintext, 3-brick archive.
pub fn build_m1_vector_archive() -> Result<M1ManifestArchive, PaktError> {
    let file_path = m1_file_path();
    let manifest = build_m1_manifest(&file_path)?;
    let max_raw = M1_MAX_FRAME_RAW as usize;
    let split = max_raw.min(manifest.len());
    let slice0 = manifest[..split].to_vec();
    let slice1 = manifest[split..].to_vec();
    let plain_data = frame_plaintext(M1_FILE_CONTENT)?;
    let plain_m0 = frame_plaintext(&slice0)?;
    let plain_m1 = frame_plaintext(&slice1)?;

    let dek = M1_DEK_PLAIN;
    let sealed0 = seal_brick(&dek, 0, 0, &plain_data)?;
    let sealed1 = seal_brick(&dek, 1, 0, &plain_m0)?;
    let sealed2 = seal_brick(&dek, 2, 0, &plain_m1)?;
    let out_hdrs = [
        header_bytes(&sealed0.header)?,
        header_bytes(&sealed1.header)?,
        header_bytes(&sealed2.header)?,
    ];
    let mut brick_offsets = [0u64; 3];
    let mut next = 0u64;
    for (i, brick) in [&sealed0, &sealed1, &sealed2].iter().enumerate() {
        brick_offsets[i] = next;
        let len = (BRICK_HEADER_LEN as u64)
            .checked_add(brick.payload.len() as u64)
            .ok_or_else(|| format_err("brick length overflow"))?;
        next = next
            .checked_add(len)
            .ok_or_else(|| format_err("brick offset overflow"))?;
    }
    let brick_dir_offset = next;
    let mut brick_dir = vec![0u8; 3 * BRICK_DIR_ENTRY_LEN];
    for (i, brick) in [&sealed0, &sealed1, &sealed2].iter().enumerate() {
        let entry = DirectoryEntry {
            brick_offset: brick_offsets[i],
            stored_len: brick.header.stored_len,
            flags: brick.header.flags,
            reserved: brick.header.reserved,
        };
        let start = i * BRICK_DIR_ENTRY_LEN;
        let chunk = brick_dir
            .get_mut(start..start + BRICK_DIR_ENTRY_LEN)
            .ok_or_else(|| format_err("directory buffer too small"))?;
        if entry.encode(chunk)? != BRICK_DIR_ENTRY_LEN {
            return Err(format_err("directory entry length mismatch"));
        }
    }
    let key_slot = wrap_plain_slot("plain")?;
    let key_slots_offset = brick_dir_offset
        .checked_add(brick_dir.len() as u64)
        .ok_or_else(|| format_err("key slots offset overflow"))?;
    let superblock_offset = key_slots_offset
        .checked_add(key_slot.len() as u64)
        .ok_or_else(|| format_err("superblock offset overflow"))?;
    let file_len = superblock_offset
        .checked_add(SUPERBLOCK_LEN as u64 * 2)
        .ok_or_else(|| format_err("archive length overflow"))?;

    let leaves = [
        leaf_hash(&sealed0.header, &sealed0.payload)?,
        leaf_hash(&sealed1.header, &sealed1.payload)?,
        leaf_hash(&sealed2.header, &sealed2.payload)?,
    ];
    let merkle = merkle_root(&leaves)?;
    let brick_dir_hash = blake3_hash(&brick_dir);
    let key_slots_hash = blake3_hash(&key_slot);

    let sb_base = Superblock {
        format_version: FORMAT_VERSION,
        suite_id: SUITE_ID_XCHACHA20_POLY1305,
        flags: SB_FLAG_PLAINTEXT,
        total_bricks: 3,
        manifest_brick: 1,
        manifest_brick_count: 2,
        pad_unit: M1_PAD_UNIT,
        prev_superblock: 0,
        generation: 1,
        merkle_root: merkle,
        brick_dir_offset,
        key_slots_offset,
        key_slot_count: 1,
        max_decoder_mem_kib: M1_MAX_DECODER_MEM_KIB,
        max_frame_raw: M1_MAX_FRAME_RAW,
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
    if PAD_UNITS.iter().all(|&u| u != M1_PAD_UNIT) {
        return Err(format_err("fixed M1 pad_unit not allowed"));
    }

    let mut bytes =
        Vec::with_capacity(usize::try_from(file_len).map_err(|_| format_err("archive too large"))?);
    for (i, brick) in [&sealed0, &sealed1, &sealed2].iter().enumerate() {
        let expected = usize::try_from(brick_offsets[i])
            .map_err(|_| format_err("brick offset does not fit usize"))?;
        if bytes.len() != expected {
            return Err(format_err("brick offset is not contiguous"));
        }
        bytes.extend_from_slice(&out_hdrs[i]);
        bytes.extend_from_slice(&brick.payload);
    }
    bytes.extend_from_slice(&brick_dir);
    bytes.extend_from_slice(&key_slot);
    bytes.extend_from_slice(&sb_bytes);
    bytes.extend_from_slice(&sb_bytes);
    if bytes.len() as u64 != file_len {
        return Err(format_err("archive length mismatch"));
    }
    if SUPERBLOCK_TAIL_LEN != 2 * SUPERBLOCK_LEN {
        return Err(format_err("superblock tail constant mismatch"));
    }

    Ok(M1ManifestArchive {
        bytes,
        manifest,
        manifest_slices: [slice0, slice1],
        bricks: [sealed0, sealed1, sealed2],
        merkle_root: merkle,
        brick_dir,
        brick_dir_hash,
        key_slots_hash,
        sb_mac: mac,
        superblock: sb_bytes,
        brick_offsets,
        brick_dir_offset,
        key_slots_offset,
        superblock_offset,
        file_len,
        file_path,
    })
}

pub fn build_v1_vector_files() -> Result<Vec<VectorFile>, PaktError> {
    let fixture = build_m1_vector_archive()?;
    let path = fixture.file_path.replace('\\', "\\\\").replace('"', "\\\"");
    let manifest_hex = hexutil::encode(&fixture.manifest);
    let archive_hex = hexutil::encode(&fixture.bytes);
    let contents = format!(
        "{{\n  \"vector_set\": \"v1\",\n  \"id\": \"V1.00\",\n  \"description\": \"M1 multi-brick manifest archive (STORE, plaintext, M=2, max_frame_raw=256)\",\n  \"manifest\": {{\n    \"len\": {},\n    \"max_frame_raw\": {},\n    \"manifest_brick\": 1,\n    \"manifest_brick_count\": 2,\n    \"slice_raw_lens\": [{}, {}],\n    \"hex\": \"{}\"\n  }},\n  \"archive\": {{\n    \"format_version\": {},\n    \"flags\": {},\n    \"total_bricks\": 3,\n    \"brick_dir_offset\": {},\n    \"key_slots_offset\": {},\n    \"superblock_offset\": {},\n    \"file_len\": {},\n    \"merkle_root\": \"{}\",\n    \"brick_dir_hash\": \"{}\",\n    \"key_slots_hash\": \"{}\",\n    \"sb_mac\": \"{}\",\n    \"sha256\": \"{}\",\n    \"hex\": \"{}\"\n  }},\n  \"file\": {{\n    \"path\": \"{}\",\n    \"size\": {},\n    \"data_hex\": \"{}\"\n  }}\n}}\n",
        fixture.manifest.len(),
        M1_MAX_FRAME_RAW,
        fixture.manifest_slices[0].len(),
        fixture.manifest_slices[1].len(),
        manifest_hex,
        FORMAT_VERSION,
        SB_FLAG_PLAINTEXT,
        fixture.brick_dir_offset,
        fixture.key_slots_offset,
        fixture.superblock_offset,
        fixture.file_len,
        hexutil::encode(&fixture.merkle_root),
        hexutil::encode(&fixture.brick_dir_hash),
        hexutil::encode(&fixture.key_slots_hash),
        hexutil::encode(&fixture.sb_mac),
        sha256_hex(&fixture.bytes),
        archive_hex,
        path,
        M1_FILE_CONTENT.len(),
        hexutil::encode(M1_FILE_CONTENT),
    );
    Ok(vec![VectorFile {
        name: "v100_manifest_multibrick.json",
        contents,
    }])
}

/// `sha256sum -c` compatible manifest for the v1 vector set.
pub fn manifest_text_v1(files: &[VectorFile]) -> String {
    manifest_text(files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pakt_spec::manifest::decode_manifest;

    #[test]
    fn v1_fixture_has_two_manifest_bricks_and_281_byte_manifest() {
        let fixture = build_m1_vector_archive().expect("build V1.00 fixture");
        assert_eq!(fixture.manifest.len(), M1_MANIFEST_LEN);
        assert_eq!(fixture.manifest_slices[0].len(), 256);
        assert_eq!(fixture.manifest_slices[1].len(), 25);
        assert_eq!(fixture.bytes.len() as u64, fixture.file_len);
        assert_eq!(fixture.file_len, 13_519);
        assert_eq!(fixture.brick_offsets, [0, 4128, 8256]);
        assert_eq!(fixture.brick_dir_offset, 12_384);
        assert_eq!(fixture.key_slots_offset, 12_432);
        assert_eq!(fixture.superblock_offset, 12_495);
        let view = decode_manifest(&fixture.manifest).expect("M1 manifest decodes");
        assert_eq!(view.meta.generator, "pakt-m1");
        assert_eq!(view.files.count, 1);
        assert_eq!(view.extents.count, 1);
        let files = build_v1_vector_files().expect("build V1.00 vectors");
        let second = build_v1_vector_files().expect("build V1.00 vectors again");
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].name, "v100_manifest_multibrick.json");
        assert_eq!(files[0].contents, second[0].contents);
        assert!(files[0].contents.contains("\"len\": 281"));
        assert!(files[0].contents.contains("\"slice_raw_lens\": [256, 25]"));
        assert_eq!(manifest_text_v1(&files).lines().count(), 1);
    }
}
