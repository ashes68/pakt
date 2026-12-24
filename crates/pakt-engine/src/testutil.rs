//! Test-only archive builders shared by M1-S1 unit tests.

use pakt_crypto::brick::{seal_brick, SealedBrick};
use pakt_crypto::hash::{blake3_hash, sb_mac};
use pakt_crypto::keyslot::wrap_plain_slot;
use pakt_crypto::merkle::{leaf_hash, merkle_root};
use pakt_spec::brick::BrickHeader;
use pakt_spec::consts::{
    BRICK_DIR_ENTRY_LEN, BRICK_HEADER_LEN, FORMAT_VERSION, SUITE_ID_XCHACHA20_POLY1305,
    SUPERBLOCK_LEN,
};
use pakt_spec::directory::DirectoryEntry;
use pakt_spec::error::{ErrorCode, PaktError};
use pakt_spec::frame::FrameHeader;
use pakt_spec::manifest::{encode_manifest_min, Extent, FileEntry, Meta};
use pakt_spec::superblock::{Superblock, SB_FLAG_PLAINTEXT};

pub const TEST_UUID: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];
pub const TEST_TS: i64 = 1_700_000_000_000_000_000;
pub const TEST_PAD_UNIT: u32 = 4096;
pub const TEST_MAX_FRAME_RAW: u32 = 256;
pub const TEST_MAX_MEM_KIB: u32 = 24_576;
pub const TEST_FILE_CONTENT: &[u8] = b"hello";

pub struct M1Fixture {
    pub bytes: Vec<u8>,
    pub manifest: Vec<u8>,
    pub manifest_slices: Vec<Vec<u8>>,
    pub superblock: Superblock,
    pub file_path: String,
    pub brick_offsets: Vec<u64>,
    pub brick_dir_offset: u64,
    pub key_slots_offset: u64,
    pub superblock_offset: u64,
    pub file_len: u64,
    pub merkle_root: [u8; 32],
    pub bricks: Vec<SealedBrick>,
}

fn format_err(msg: &'static str) -> PaktError {
    PaktError::new(ErrorCode::Format, msg)
}

pub fn long_file_path() -> String {
    let mut path = "f".repeat(196);
    path.push_str(".txt");
    path
}

pub fn frame_plaintext(raw: &[u8]) -> Result<Vec<u8>, PaktError> {
    if raw.is_empty() {
        return Err(format_err("test frame raw must not be empty"));
    }
    let header = FrameHeader::store(raw.len() as u64);
    let mut hdr = [0u8; 16];
    let hdr_len = header.encode(&mut hdr)?;
    let total = hdr_len
        .checked_add(raw.len())
        .ok_or_else(|| format_err("frame size overflow"))?;
    let pad = TEST_PAD_UNIT as usize;
    let padded = total
        .div_ceil(pad)
        .checked_mul(pad)
        .ok_or_else(|| format_err("padded frame size overflow"))?;
    let mut out = vec![0u8; padded];
    out[..hdr_len].copy_from_slice(&hdr[..hdr_len]);
    out[hdr_len..total].copy_from_slice(raw);
    Ok(out)
}

fn encode_manifest(path: &str, data_brick_index: u64) -> Result<Vec<u8>, PaktError> {
    let meta = Meta {
        archive_uuid: TEST_UUID,
        created_ns: TEST_TS,
        generator: "pakt-m1",
        tier_id: 0,
        pad_unit: TEST_PAD_UNIT,
        max_decoder_mem_kib: TEST_MAX_MEM_KIB,
        cover_ratio_bp: 0,
        dedupe_id: 0,
        name_policy: 1,
    };
    let files = [FileEntry {
        kind: 1,
        path,
        mode: 0o644,
        mtime_ns: TEST_TS,
        size: TEST_FILE_CONTENT.len() as u64,
        flags: 0,
        content_hash: None,
    }];
    let extents = [Extent {
        entry_index: 0,
        brick_index: data_brick_index,
        raw_offset: 0,
        length: TEST_FILE_CONTENT.len() as u64,
    }];
    let mut out = vec![0u8; path.len().saturating_add(512)];
    let written = encode_manifest_min(&meta, &files, &extents, &mut out)?;
    out.truncate(written);
    if out.len() != 281 {
        return Err(format_err("test manifest must be 281 bytes"));
    }
    Ok(out)
}

fn header_bytes(header: &BrickHeader) -> Result<[u8; BRICK_HEADER_LEN], PaktError> {
    let mut out = [0u8; BRICK_HEADER_LEN];
    if header.encode(&mut out)? != BRICK_HEADER_LEN {
        return Err(format_err("brick header length mismatch"));
    }
    Ok(out)
}

/// Build the M1-S1 3-brick plaintext archive. With `manifest_first = false`
/// the layout is [data, manifest0, manifest1]; with `true` it is
/// [manifest0, manifest1, data], proving decoders locate manifest via the
/// superblock instead of assuming it is last/brick 1.
pub fn build_m1_fixture(manifest_first: bool) -> Result<M1Fixture, PaktError> {
    let file_path = long_file_path();
    let (manifest_brick, manifest_brick_count, data_brick_index) = if manifest_first {
        (0u64, 2u32, 2u64)
    } else {
        (1u64, 2u32, 0u64)
    };
    let manifest = encode_manifest(&file_path, data_brick_index)?;
    let max_raw = TEST_MAX_FRAME_RAW as usize;
    let split = max_raw.min(manifest.len());
    let slice0 = manifest[..split].to_vec();
    let slice1 = manifest[split..].to_vec();
    let mut raws: Vec<Vec<u8>> = Vec::with_capacity(3);
    if manifest_first {
        raws.push(slice0.clone());
        raws.push(slice1.clone());
        raws.push(TEST_FILE_CONTENT.to_vec());
    } else {
        raws.push(TEST_FILE_CONTENT.to_vec());
        raws.push(slice0.clone());
        raws.push(slice1.clone());
    }

    let dek = [0u8; 32];
    let mut bricks = Vec::with_capacity(3);
    for (i, raw) in raws.iter().enumerate() {
        let plain = frame_plaintext(raw)?;
        bricks.push(seal_brick(&dek, i as u64, 0, &plain)?);
    }
    let hdrs: Vec<[u8; BRICK_HEADER_LEN]> = bricks
        .iter()
        .map(|b| header_bytes(&b.header))
        .collect::<Result<_, _>>()?;
    let mut brick_offsets = Vec::with_capacity(3);
    let mut next = 0u64;
    for brick in &bricks {
        brick_offsets.push(next);
        let len = (BRICK_HEADER_LEN as u64)
            .checked_add(brick.payload.len() as u64)
            .ok_or_else(|| format_err("brick length overflow"))?;
        next = next
            .checked_add(len)
            .ok_or_else(|| format_err("brick offset overflow"))?;
    }
    let brick_dir_offset = next;
    let mut brick_dir = vec![0u8; 3 * BRICK_DIR_ENTRY_LEN];
    for (i, brick) in bricks.iter().enumerate() {
        let entry = DirectoryEntry {
            brick_offset: brick_offsets[i],
            stored_len: brick.header.stored_len,
            flags: brick.header.flags,
            reserved: brick.header.reserved,
        };
        let start = i * BRICK_DIR_ENTRY_LEN;
        if entry.encode(&mut brick_dir[start..start + BRICK_DIR_ENTRY_LEN])? != BRICK_DIR_ENTRY_LEN
        {
            return Err(format_err("directory entry length mismatch"));
        }
    }
    let key_slot = wrap_plain_slot("plain")?;
    let key_slots_offset = brick_dir_offset + brick_dir.len() as u64;
    let superblock_offset = key_slots_offset + key_slot.len() as u64;
    let file_len = superblock_offset + 2 * SUPERBLOCK_LEN as u64;

    let leaves: Vec<[u8; 32]> = bricks
        .iter()
        .map(|b| leaf_hash(&b.header, &b.payload))
        .collect::<Result<_, _>>()?;
    let merkle = merkle_root(&leaves)?;
    let brick_dir_hash = blake3_hash(&brick_dir);
    let key_slots_hash = blake3_hash(&key_slot);

    let sb_base = Superblock {
        format_version: FORMAT_VERSION,
        suite_id: SUITE_ID_XCHACHA20_POLY1305,
        flags: SB_FLAG_PLAINTEXT,
        total_bricks: 3,
        manifest_brick,
        manifest_brick_count,
        pad_unit: TEST_PAD_UNIT,
        prev_superblock: 0,
        generation: 1,
        merkle_root: merkle,
        brick_dir_offset,
        key_slots_offset,
        key_slot_count: 1,
        max_decoder_mem_kib: TEST_MAX_MEM_KIB,
        max_frame_raw: TEST_MAX_FRAME_RAW,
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
    sb.validate_offsets(file_len, key_slot.len() as u64)?;

    let mut bytes =
        Vec::with_capacity(usize::try_from(file_len).map_err(|_| format_err("archive too large"))?);
    for (i, brick) in bricks.iter().enumerate() {
        if bytes.len() as u64 != brick_offsets[i] {
            return Err(format_err("brick offset is not contiguous"));
        }
        bytes.extend_from_slice(&hdrs[i]);
        bytes.extend_from_slice(&brick.payload);
    }
    bytes.extend_from_slice(&brick_dir);
    bytes.extend_from_slice(&key_slot);
    bytes.extend_from_slice(&sb_bytes);
    bytes.extend_from_slice(&sb_bytes);
    if bytes.len() as u64 != file_len {
        return Err(format_err("archive length mismatch"));
    }
    Ok(M1Fixture {
        bytes,
        manifest,
        manifest_slices: vec![slice0, slice1],
        superblock: sb,
        file_path,
        brick_offsets,
        brick_dir_offset,
        key_slots_offset,
        superblock_offset,
        file_len,
        merkle_root: merkle,
        bricks,
    })
}

/// Build a valid generation-2 empty-file archive with `prev_superblock = 512`,
/// a non-contiguous brick at 2048, and the supplied 512-byte prev superblock.
/// Returns `(archive, prev_offset, brick_offset)`.
pub fn build_generation2_empty_archive(
    prev_512: &[u8; SUPERBLOCK_LEN],
) -> Result<(Vec<u8>, u64, u64), PaktError> {
    let meta = Meta {
        archive_uuid: TEST_UUID,
        created_ns: TEST_TS,
        generator: "pakt-m0",
        tier_id: 0,
        pad_unit: TEST_PAD_UNIT,
        max_decoder_mem_kib: TEST_MAX_MEM_KIB,
        cover_ratio_bp: 0,
        dedupe_id: 0,
        name_policy: 1,
    };
    let files = [FileEntry {
        kind: 1,
        path: "empty.bin",
        mode: 0o644,
        mtime_ns: TEST_TS,
        size: 0,
        flags: 0,
        content_hash: None,
    }];
    let mut manifest = vec![0u8; 256];
    let written = encode_manifest_min(&meta, &files, &[], &mut manifest)?;
    manifest.truncate(written);
    let plain = frame_plaintext(&manifest)?;
    let dek = [0u8; 32];
    let brick = seal_brick(&dek, 0, 0, &plain)?;
    let hdr = header_bytes(&brick.header)?;
    let prev_offset = 512u64;
    let brick_offset = 2048u64;
    let mut prefix = vec![0u8; brick_offset as usize];
    prefix[prev_offset as usize..prev_offset as usize + SUPERBLOCK_LEN].copy_from_slice(prev_512);
    let mut bytes = prefix;
    bytes.extend_from_slice(&hdr);
    bytes.extend_from_slice(&brick.payload);
    let brick_dir_offset = brick_offset + BRICK_HEADER_LEN as u64 + brick.payload.len() as u64;
    let entry = DirectoryEntry {
        brick_offset,
        stored_len: brick.header.stored_len,
        flags: brick.header.flags,
        reserved: brick.header.reserved,
    };
    let mut brick_dir = [0u8; BRICK_DIR_ENTRY_LEN];
    entry.encode(&mut brick_dir)?;
    let key_slot = wrap_plain_slot("plain")?;
    let key_slots_offset = brick_dir_offset + BRICK_DIR_ENTRY_LEN as u64;
    let superblock_offset = key_slots_offset + key_slot.len() as u64;
    let file_len = superblock_offset + 2 * SUPERBLOCK_LEN as u64;

    let leaves = [leaf_hash(&brick.header, &brick.payload)?];
    let merkle = merkle_root(&leaves)?;
    let brick_dir_hash = blake3_hash(&brick_dir);
    let key_slots_hash = blake3_hash(&key_slot);
    let sb_base = Superblock {
        format_version: FORMAT_VERSION,
        suite_id: SUITE_ID_XCHACHA20_POLY1305,
        flags: SB_FLAG_PLAINTEXT,
        total_bricks: 1,
        manifest_brick: 0,
        manifest_brick_count: 1,
        pad_unit: TEST_PAD_UNIT,
        prev_superblock: prev_offset,
        generation: 2,
        merkle_root: merkle,
        brick_dir_offset,
        key_slots_offset,
        key_slot_count: 1,
        max_decoder_mem_kib: TEST_MAX_MEM_KIB,
        max_frame_raw: 8 * 1024 * 1024,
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
    sb.validate_offsets(file_len, key_slot.len() as u64)?;
    bytes.extend_from_slice(&brick_dir);
    bytes.extend_from_slice(&key_slot);
    bytes.extend_from_slice(&sb_bytes);
    bytes.extend_from_slice(&sb_bytes);
    if bytes.len() as u64 != file_len {
        return Err(format_err("generation-2 archive length mismatch"));
    }
    Ok((bytes, prev_offset, brick_offset))
}

/// Build a custom M1 archive from arbitrary manifest tables and per-brick
/// frame raw payloads. Used by negative tests to exercise semantic checks
/// that the strict builder refuses to produce.
pub fn build_custom_m1_archive(
    meta: &Meta,
    files: &[FileEntry<'_>],
    extents: &[Extent],
    data_bricks: &[Vec<Vec<u8>>],
    max_frame_raw: u32,
    pad_unit: u32,
) -> Result<Vec<u8>, PaktError> {
    if max_frame_raw == 0 || !pakt_spec::consts::PAD_UNITS.contains(&pad_unit) {
        return Err(format_err("invalid test frame options"));
    }
    let max_raw = max_frame_raw as usize;
    let pad = pad_unit as usize;
    let mut manifest = vec![0u8; 65_536];
    let written = encode_manifest_min(meta, files, extents, &mut manifest)?;
    manifest.truncate(written);
    let manifest_chunks: Vec<&[u8]> = manifest.chunks(max_raw).collect();
    if manifest_chunks.is_empty() {
        return Err(format_err("test manifest is empty"));
    }

    let mut frame_groups: Vec<Vec<Vec<u8>>> =
        Vec::with_capacity(data_bricks.len() + manifest_chunks.len());
    for frames in data_bricks {
        if frames.is_empty() {
            return Err(format_err("test data brick must have a frame"));
        }
        frame_groups.push(frames.clone());
    }
    for chunk in &manifest_chunks {
        frame_groups.push(vec![(*chunk).to_vec()]);
    }

    let mut plaintexts = Vec::with_capacity(frame_groups.len());
    for frames in &frame_groups {
        let mut plain = Vec::new();
        for raw in frames {
            if raw.is_empty() || raw.len() > max_raw {
                return Err(format_err("test frame raw length out of range"));
            }
            let header = FrameHeader::store(raw.len() as u64);
            let mut hdr = [0u8; 16];
            let hdr_len = header.encode(&mut hdr)?;
            plain.extend_from_slice(&hdr[..hdr_len]);
            plain.extend_from_slice(raw);
        }
        let padded = plain
            .len()
            .checked_next_multiple_of(pad)
            .ok_or_else(|| format_err("test brick padding overflow"))?;
        plain.resize(padded, 0);
        if padded + 16 > pakt_spec::consts::MAX_BRICK_STORED as usize {
            return Err(format_err("test brick exceeds stored cap"));
        }
        plaintexts.push(plain);
    }

    let dek = [0u8; 32];
    let mut bricks = Vec::with_capacity(plaintexts.len());
    for (i, plain) in plaintexts.iter().enumerate() {
        bricks.push(seal_brick(&dek, i as u64, 0, plain)?);
    }
    let hdrs: Vec<[u8; BRICK_HEADER_LEN]> = bricks
        .iter()
        .map(|b| header_bytes(&b.header))
        .collect::<Result<_, _>>()?;
    let total = bricks.len();
    let mut brick_offsets = Vec::with_capacity(total);
    let mut next = 0u64;
    for brick in &bricks {
        brick_offsets.push(next);
        let len = (BRICK_HEADER_LEN as u64)
            .checked_add(brick.payload.len() as u64)
            .ok_or_else(|| format_err("brick length overflow"))?;
        next = next
            .checked_add(len)
            .ok_or_else(|| format_err("brick offset overflow"))?;
    }
    let brick_dir_offset = next;
    let mut brick_dir = vec![0u8; total * BRICK_DIR_ENTRY_LEN];
    for (i, brick) in bricks.iter().enumerate() {
        let entry = DirectoryEntry {
            brick_offset: brick_offsets[i],
            stored_len: brick.header.stored_len,
            flags: brick.header.flags,
            reserved: brick.header.reserved,
        };
        let start = i * BRICK_DIR_ENTRY_LEN;
        if entry.encode(&mut brick_dir[start..start + BRICK_DIR_ENTRY_LEN])? != BRICK_DIR_ENTRY_LEN
        {
            return Err(format_err("directory entry length mismatch"));
        }
    }
    let key_slot = wrap_plain_slot("plain")?;
    let key_slots_offset = brick_dir_offset + brick_dir.len() as u64;
    let superblock_offset = key_slots_offset + key_slot.len() as u64;
    let file_len = superblock_offset + 2 * SUPERBLOCK_LEN as u64;

    let leaves: Vec<[u8; 32]> = bricks
        .iter()
        .map(|b| leaf_hash(&b.header, &b.payload))
        .collect::<Result<_, _>>()?;
    let merkle = merkle_root(&leaves)?;
    let brick_dir_hash = blake3_hash(&brick_dir);
    let key_slots_hash = blake3_hash(&key_slot);
    let manifest_brick = data_bricks.len() as u64;
    let manifest_brick_count = manifest_chunks.len() as u32;
    let sb_base = Superblock {
        format_version: FORMAT_VERSION,
        suite_id: SUITE_ID_XCHACHA20_POLY1305,
        flags: SB_FLAG_PLAINTEXT,
        total_bricks: total as u64,
        manifest_brick,
        manifest_brick_count,
        pad_unit,
        prev_superblock: 0,
        generation: 1,
        merkle_root: merkle,
        brick_dir_offset,
        key_slots_offset,
        key_slot_count: 1,
        max_decoder_mem_kib: meta.max_decoder_mem_kib,
        max_frame_raw,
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
    sb.validate_offsets(file_len, key_slot.len() as u64)?;

    let mut bytes =
        Vec::with_capacity(usize::try_from(file_len).map_err(|_| format_err("archive too large"))?);
    for (i, brick) in bricks.iter().enumerate() {
        if bytes.len() as u64 != brick_offsets[i] {
            return Err(format_err("brick offset is not contiguous"));
        }
        bytes.extend_from_slice(&hdrs[i]);
        bytes.extend_from_slice(&brick.payload);
    }
    bytes.extend_from_slice(&brick_dir);
    bytes.extend_from_slice(&key_slot);
    bytes.extend_from_slice(&sb_bytes);
    bytes.extend_from_slice(&sb_bytes);
    if bytes.len() as u64 != file_len {
        return Err(format_err("archive length mismatch"));
    }
    Ok(bytes)
}

pub fn v1_vector_json() -> &'static str {
    include_str!("../../../vectors/v1/v100_manifest_multibrick.json")
}

fn json_object<'a>(contents: &'a str, name: &str) -> &'a str {
    let needle = format!("\"{name}\": {{");
    let start = contents
        .find(&needle)
        .unwrap_or_else(|| panic!("missing JSON object {name}"));
    let rest = &contents[start + needle.len()..];
    let mut depth = 1usize;
    let mut in_string = false;
    for (i, ch) in rest.char_indices() {
        match ch {
            '"' => in_string = !in_string,
            '{' if !in_string => depth += 1,
            '}' if !in_string => {
                depth -= 1;
                if depth == 0 {
                    return &rest[..i];
                }
            }
            _ => {}
        }
    }
    panic!("unterminated JSON object {name}");
}

fn json_string_field<'a>(contents: &'a str, name: &str) -> &'a str {
    let needle = format!("\"{name}\": \"");
    let start = contents
        .find(&needle)
        .unwrap_or_else(|| panic!("missing JSON string field {name}"));
    let rest = &contents[start + needle.len()..];
    let end = rest.find('"').expect("unterminated JSON string field");
    &rest[..end]
}

pub fn decode_hex(input: &str) -> Vec<u8> {
    let bytes = input.as_bytes();
    assert!(bytes.len().is_multiple_of(2), "odd hex length");
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = (pair[0] as char).to_digit(16).expect("hex high nibble") as u8;
        let lo = (pair[1] as char).to_digit(16).expect("hex low nibble") as u8;
        out.push((hi << 4) | lo);
    }
    out
}

pub fn v1_archive_bytes() -> Vec<u8> {
    decode_hex(json_string_field(
        json_object(v1_vector_json(), "archive"),
        "hex",
    ))
}

pub fn v1_manifest_bytes() -> Vec<u8> {
    decode_hex(json_string_field(
        json_object(v1_vector_json(), "manifest"),
        "hex",
    ))
}

pub fn v1_merkle_root_hex() -> String {
    json_string_field(json_object(v1_vector_json(), "archive"), "merkle_root").to_string()
}

pub fn v1_sha256_hex() -> String {
    json_string_field(json_object(v1_vector_json(), "archive"), "sha256").to_string()
}
