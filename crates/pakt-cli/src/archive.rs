//! M0 single-file archive builder, verifier and inspector.
//!
//! Non-empty files use the M0 v0.4 §2.7 two-brick layout: brick 0 data,
//! brick 1 manifest, then directory, key slot, superblock + mirror.
//! Empty files use the documented 1-brick layout (manifest brick only), see
//! `docs/Pakt-M0-勘误-v0.4.2.md`.

use crate::layout::{
    assemble_manifest_slices, decode_single_frame_span, read_brick, validate_generation_chain,
    validate_static_directory,
};
use crate::source::{BrickSource, MemorySource};
use pakt_crypto::brick::{open_brick, seal_brick};
use pakt_crypto::derive;
use pakt_crypto::hash::{blake3_hash, keyed_hash, sb_mac};
use pakt_crypto::keyslot::{
    unwrap_slot, wrap_password_slot, wrap_plain_slot, Argon2Params, SlotSecret,
};
use pakt_crypto::merkle::{leaf_hash, merkle_root};
use pakt_spec::consts::SlotKind;
use pakt_spec::consts::{
    BRICK_DIR_ENTRY_LEN, BRICK_HEADER_LEN, FORMAT_VERSION, KEYSLOT_FIXED_LEN,
    SUITE_ID_XCHACHA20_POLY1305, SUPERBLOCK_LEN, SUPERBLOCK_TAIL_LEN,
};
use pakt_spec::directory::DirectoryEntry;
use pakt_spec::error::{ErrorCode, PaktError};
use pakt_spec::frame::FrameHeader;
use pakt_spec::keyslot::KeySlot;
use pakt_spec::manifest::{decode_manifest, encode_manifest_min, Extent, FileEntry, Meta};
use pakt_spec::superblock::{
    select_from_tail, Superblock, SB_FLAG_FEC, SB_FLAG_PLAINTEXT, SB_FLAG_SIGNED,
};
use std::convert::TryFrom;
use zeroize::Zeroizing;

pub const M0_MAX_FILE_LEN: usize = 8 * 1024 * 1024;
pub const M0_PAD_UNIT: u32 = 4096;
pub const M0_MAX_FRAME_RAW: u32 = 8 * 1024 * 1024;
pub const M0_MAX_DECODER_MEM_KIB: u32 = 24_576;
pub const M0_GENERATOR: &str = "pakt-m0";
const M0_PATH_MAX: usize = 4096;
const FILE_MODE_DEFAULT: u16 = 0o644;
const ARGON2_M_KIB: u32 = 65_536;
const ARGON2_T: u32 = 2;
const ARGON2_P: u8 = 1;

#[derive(Debug, Clone, Copy)]
pub enum Secret<'a> {
    Plaintext,
    Password(&'a str),
}

pub struct PackInput<'a> {
    pub path: &'a str,
    pub data: &'a [u8],
    pub mtime_ns: i64,
    pub created_ns: i64,
    pub uuid: [u8; 16],
    pub salt: [u8; 32],
    pub dek: &'a [u8; 32],
    pub secret: Secret<'a>,
}

#[derive(Debug, Clone)]
pub struct VerifiedArchive {
    pub file_name: String,
    pub file_size: u64,
    pub file_mode: u16,
    pub file_mtime_ns: i64,
    pub merkle_root: [u8; 32],
    pub used_mirror: bool,
    pub superblock: Superblock,
    data_buf: Vec<u8>,
    data_start: usize,
    data_len: usize,
}

impl VerifiedArchive {
    pub fn file_bytes(&self) -> &[u8] {
        match self
            .data_buf
            .get(self.data_start..self.data_start + self.data_len)
        {
            Some(slice) => slice,
            None => &[],
        }
    }
}

struct OpenedBrick {
    plaintext: Vec<u8>,
    raw_start: usize,
    raw_len: usize,
}

#[derive(Debug, Clone)]
pub struct InspectInfo {
    pub file_len: usize,
    pub superblock_offset: usize,
    pub mirror_offset: usize,
    pub used_mirror: bool,
    pub superblock: Superblock,
}

fn err(code: ErrorCode, context: &'static str) -> PaktError {
    PaktError::new(code, context)
}

fn format_err(context: &'static str) -> PaktError {
    err(ErrorCode::Format, context)
}

fn path_err(context: &'static str) -> PaktError {
    err(ErrorCode::Path, context)
}

/// M0 basic basename policy: non-empty UTF-8, ≤ 4096 B, no `/`, `\`, NUL, `..`.
pub fn validate_basename(path: &str) -> Result<(), PaktError> {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.len() > M0_PATH_MAX {
        return Err(path_err("file name length out of range"));
    }
    if path == "." || path.contains("..") {
        return Err(path_err("file name must not contain '..'"));
    }
    if bytes.iter().any(|&b| b == b'/' || b == b'\\' || b == 0) {
        return Err(path_err("file name must be a single safe basename"));
    }
    Ok(())
}

fn build_frame_plaintext(raw: &[u8]) -> Result<Vec<u8>, PaktError> {
    if raw.is_empty() {
        return Err(err(
            ErrorCode::Frame,
            "STORE frame raw_len must be non-zero",
        ));
    }
    let header = FrameHeader::store(
        u64::try_from(raw.len()).map_err(|_| err(ErrorCode::Frame, "frame raw_len overflow"))?,
    );
    let mut hdr = [0u8; 16];
    let hdr_len = header.encode(&mut hdr)?;
    let total = hdr_len
        .checked_add(raw.len())
        .ok_or_else(|| err(ErrorCode::Frame, "frame size overflow"))?;
    let pad = M0_PAD_UNIT as usize;
    let padded = total
        .checked_next_multiple_of(pad)
        .ok_or_else(|| err(ErrorCode::Frame, "frame padding overflow"))?;
    let mut out = vec![0u8; padded];
    let head = out
        .get_mut(..hdr_len)
        .ok_or_else(|| err(ErrorCode::Frame, "frame buffer too small"))?;
    head.copy_from_slice(&hdr[..hdr_len]);
    let body = out
        .get_mut(hdr_len..total)
        .ok_or_else(|| err(ErrorCode::Frame, "frame body out of range"))?;
    body.copy_from_slice(raw);
    Ok(out)
}

fn build_manifest(input: &PackInput<'_>, manifest_size: usize) -> Result<Vec<u8>, PaktError> {
    let meta = Meta {
        archive_uuid: input.uuid,
        created_ns: input.created_ns,
        generator: M0_GENERATOR,
        tier_id: 0,
        pad_unit: M0_PAD_UNIT,
        max_decoder_mem_kib: M0_MAX_DECODER_MEM_KIB,
        cover_ratio_bp: 0,
        dedupe_id: 0,
        name_policy: 1,
    };
    let files = [FileEntry {
        kind: 1,
        path: input.path,
        mode: FILE_MODE_DEFAULT,
        mtime_ns: input.mtime_ns,
        size: manifest_size as u64,
        flags: 0,
        content_hash: None,
    }];
    let one_extent;
    let extents: &[Extent] = if manifest_size == 0 {
        &[]
    } else {
        one_extent = [Extent {
            entry_index: 0,
            brick_index: 0,
            raw_offset: 0,
            length: manifest_size as u64,
        }];
        &one_extent
    };
    let mut out = vec![0u8; input.path.len().saturating_add(256)];
    let written = encode_manifest_min(&meta, &files, extents, &mut out)?;
    out.truncate(written);
    Ok(out)
}

/// Build a complete M0 single-file archive. Deterministic for a given `PackInput`.
pub fn build_archive(input: &PackInput<'_>) -> Result<Vec<u8>, PaktError> {
    validate_basename(input.path)?;
    if input.data.len() > M0_MAX_FILE_LEN {
        return Err(err(ErrorCode::Quota, "input exceeds M0 8 MiB file limit"));
    }
    if let Secret::Password(pw) = input.secret {
        if pw.is_empty() {
            return Err(err(ErrorCode::Arg, "password must not be empty"));
        }
    }

    let manifest = build_manifest(input, input.data.len())?;
    let manifest_frame = build_frame_plaintext(&manifest)?;
    let frames: Vec<Vec<u8>> = if input.data.is_empty() {
        vec![manifest_frame]
    } else {
        vec![build_frame_plaintext(input.data)?, manifest_frame]
    };
    build_archive_with_frames(input, &frames)
}

fn build_archive_with_frames(
    input: &PackInput<'_>,
    frames: &[Vec<u8>],
) -> Result<Vec<u8>, PaktError> {
    if frames.is_empty() {
        return Err(format_err("archive must contain at least one frame"));
    }
    let total_bricks = frames.len();
    let manifest_brick = (total_bricks - 1) as u64;

    let zero_dek = Zeroizing::new([0u8; 32]);
    let (dek_ref, sb_flags, slot): (&[u8; 32], u32, Vec<u8>) = match input.secret {
        Secret::Plaintext => (&zero_dek, SB_FLAG_PLAINTEXT, wrap_plain_slot("plain")?),
        Secret::Password(pw) => {
            let slot = wrap_password_slot(
                input.dek,
                pw,
                "password",
                input.salt,
                Argon2Params {
                    m_kib: ARGON2_M_KIB,
                    t: ARGON2_T,
                    p: ARGON2_P,
                },
            )?;
            (input.dek, 0, slot)
        }
    };

    let mut sealed = Vec::with_capacity(frames.len());
    for (idx, frame) in frames.iter().enumerate() {
        let index = u64::try_from(idx).map_err(|_| format_err("brick index overflow"))?;
        sealed.push(seal_brick(dek_ref, index, 0, frame)?);
    }

    let mut brick_offsets = Vec::with_capacity(sealed.len());
    let mut next_offset = 0u64;
    for brick in &sealed {
        brick_offsets.push(next_offset);
        let block_len = (BRICK_HEADER_LEN as u64)
            .checked_add(brick.payload.len() as u64)
            .ok_or_else(|| format_err("brick length overflow"))?;
        next_offset = next_offset
            .checked_add(block_len)
            .ok_or_else(|| format_err("brick offset overflow"))?;
    }
    let brick_dir_offset = next_offset;
    let mut brick_dir = vec![0u8; sealed.len() * BRICK_DIR_ENTRY_LEN];
    for (i, brick) in sealed.iter().enumerate() {
        let entry = DirectoryEntry {
            brick_offset: brick_offsets[i],
            stored_len: brick.header.stored_len,
            flags: brick.header.flags,
            reserved: brick.header.reserved,
        };
        let chunk = brick_dir
            .get_mut(i * BRICK_DIR_ENTRY_LEN..(i + 1) * BRICK_DIR_ENTRY_LEN)
            .ok_or_else(|| format_err("directory buffer too small"))?;
        if entry.encode(chunk)? != BRICK_DIR_ENTRY_LEN {
            return Err(format_err("directory entry length mismatch"));
        }
    }
    let key_slots_offset = brick_dir_offset
        .checked_add(brick_dir.len() as u64)
        .ok_or_else(|| format_err("key slots offset overflow"))?;
    let superblock_offset = key_slots_offset
        .checked_add(slot.len() as u64)
        .ok_or_else(|| format_err("superblock offset overflow"))?;
    let mirror_offset = superblock_offset
        .checked_add(SUPERBLOCK_LEN as u64)
        .ok_or_else(|| format_err("mirror offset overflow"))?;
    let file_len = mirror_offset
        .checked_add(SUPERBLOCK_LEN as u64)
        .ok_or_else(|| format_err("archive length overflow"))?;

    let mut leaves = Vec::with_capacity(sealed.len());
    for brick in &sealed {
        leaves.push(leaf_hash(&brick.header, &brick.payload)?);
    }
    let merkle = merkle_root(&leaves)?;
    let brick_dir_hash = blake3_hash(&brick_dir);
    let key_slots_hash = blake3_hash(&slot);

    let sb_base = Superblock {
        format_version: FORMAT_VERSION,
        suite_id: SUITE_ID_XCHACHA20_POLY1305,
        flags: sb_flags,
        total_bricks: total_bricks as u64,
        manifest_brick,
        manifest_brick_count: 1,
        pad_unit: M0_PAD_UNIT,
        prev_superblock: 0,
        generation: 1,
        merkle_root: merkle,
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
    let mac = sb_mac(dek_ref, &base_bytes[..240])?;
    let mut sb = sb_base;
    sb.sb_mac = mac;
    let sb_bytes = sb.to_bytes()?;
    if base_bytes[..240] != sb_bytes[..240] {
        return Err(format_err("sb_mac changed covered superblock prefix"));
    }
    sb.validate_offsets(file_len, slot.len() as u64)?;

    let total_len = usize::try_from(file_len).map_err(|_| format_err("archive too large"))?;
    let mut archive = Vec::with_capacity(total_len);
    for (i, brick) in sealed.iter().enumerate() {
        let offset = usize::try_from(brick_offsets[i])
            .map_err(|_| format_err("brick offset does not fit usize"))?;
        if archive.len() != offset {
            return Err(format_err("brick offset is not contiguous"));
        }
        let mut hdr = [0u8; BRICK_HEADER_LEN];
        if brick.header.encode(&mut hdr)? != BRICK_HEADER_LEN {
            return Err(format_err("brick header length mismatch"));
        }
        archive.extend_from_slice(&hdr);
        archive.extend_from_slice(&brick.payload);
    }
    if archive.len() as u64 != brick_dir_offset {
        return Err(format_err("brick region length mismatch"));
    }
    archive.extend_from_slice(&brick_dir);
    archive.extend_from_slice(&slot);
    archive.extend_from_slice(&sb_bytes);
    archive.extend_from_slice(&sb_bytes);
    if archive.len() != total_len {
        return Err(format_err("archive length mismatch"));
    }
    Ok(archive)
}

fn slice_range<'a>(
    bytes: &'a [u8],
    start: usize,
    len: usize,
    context: &'static str,
) -> Result<&'a [u8], PaktError> {
    let end = start.checked_add(len).ok_or_else(|| format_err(context))?;
    bytes.get(start..end).ok_or_else(|| format_err(context))
}

fn to_usize(value: u64, context: &'static str) -> Result<usize, PaktError> {
    usize::try_from(value).map_err(|_| format_err(context))
}

/// Verify an M0/M1 single-file archive completely, returning metadata and a
/// verified plaintext view. With `expect_root`, the Merkle root is checked last.
pub fn verify_and_open(
    bytes: &[u8],
    secret: Secret<'_>,
    expect_root: Option<[u8; 32]>,
) -> Result<VerifiedArchive, PaktError> {
    let source = MemorySource::new(bytes);
    verify_and_open_source(&source, bytes.len() as u64, secret, expect_root)
}

/// Verify a single-file archive through a positional `BrickSource`
/// (M1-E02/E07: no sequential brick scan for location, generation chain read).
pub fn verify_and_open_source<S: BrickSource + ?Sized>(
    source: &S,
    file_len: u64,
    secret: Secret<'_>,
    expect_root: Option<[u8; 32]>,
) -> Result<VerifiedArchive, PaktError> {
    if file_len < SUPERBLOCK_TAIL_LEN as u64 {
        return Err(err(
            ErrorCode::Truncated,
            "archive shorter than trailing superblock pair",
        ));
    }
    let mut tail = [0u8; SUPERBLOCK_TAIL_LEN];
    source.read_at(file_len - SUPERBLOCK_TAIL_LEN as u64, &mut tail)?;
    let selected = select_from_tail(&tail)?;
    let sb = selected.superblock;
    let used_mirror = selected.used_mirror;
    // Spec v0.7 §6.5: the unauthenticated max_decoder_mem_kib hint may be
    // rejected by the local budget before any KDF or allocation work.
    if sb.max_decoder_mem_kib > M0_MAX_DECODER_MEM_KIB {
        return Err(err(
            ErrorCode::LocalBudget,
            "archive max_decoder_mem_kib exceeds local budget",
        ));
    }
    let sb_bytes = if used_mirror {
        &tail[SUPERBLOCK_LEN..SUPERBLOCK_TAIL_LEN]
    } else {
        &tail[..SUPERBLOCK_LEN]
    };

    if sb.flags & (SB_FLAG_SIGNED | SB_FLAG_FEC) != 0 {
        return Err(err(
            ErrorCode::SuiteUnsupported,
            "signed/FEC archives are not supported by the M1 CLI",
        ));
    }
    validate_generation_chain(source, &sb)?;

    let superblock_offset = file_len - SUPERBLOCK_TAIL_LEN as u64;
    if sb.key_slots_offset > superblock_offset {
        return Err(format_err("key slots offset points past superblock"));
    }
    let slot_region_len_u64 = superblock_offset - sb.key_slots_offset;
    sb.validate_offsets(file_len, slot_region_len_u64)?;
    if sb.key_slot_count != 1 {
        return Err(format_err("CLI requires exactly one key slot"));
    }
    let slot_region_len = to_usize(slot_region_len_u64, "key slot region overflow")?;
    let mut slot_region = vec![0u8; slot_region_len];
    source.read_at(sb.key_slots_offset, &mut slot_region)?;
    if slot_region.len() < KEYSLOT_FIXED_LEN {
        return Err(err(ErrorCode::Truncated, "key slot region truncated"));
    }
    let (slot, slot_used) = KeySlot::decode(&slot_region)?;
    if slot_used != slot_region.len() {
        return Err(format_err("key slot region has trailing bytes"));
    }

    let dek: Zeroizing<[u8; 32]> = match (secret, slot.slot_kind) {
        (Secret::Plaintext, SlotKind::Plain) => {
            Zeroizing::new(unwrap_slot(&slot, SlotSecret::Plain)?)
        }
        (Secret::Password(pw), SlotKind::Password) => {
            if pw.is_empty() {
                return Err(err(ErrorCode::Arg, "password must not be empty"));
            }
            Zeroizing::new(unwrap_slot(&slot, SlotSecret::Password(pw))?)
        }
        _ => {
            return Err(err(
                ErrorCode::UnlockFailed,
                "key slot kind does not match supplied secret",
            ));
        }
    };

    let computed_mac = sb_mac(&dek, &sb_bytes[..240])?;
    if computed_mac != sb.sb_mac {
        return Err(err(ErrorCode::SbMac, "superblock sb_mac mismatch"));
    }

    let dir_len_u64 = sb
        .total_bricks
        .checked_mul(BRICK_DIR_ENTRY_LEN as u64)
        .ok_or_else(|| format_err("directory length overflow"))?;
    let dir_end_u64 = sb
        .brick_dir_offset
        .checked_add(dir_len_u64)
        .ok_or_else(|| format_err("directory end overflow"))?;
    if dir_end_u64 != sb.key_slots_offset {
        return Err(format_err("brick directory does not abut key slot region"));
    }
    let dir_len = to_usize(dir_len_u64, "directory length overflow")?;
    let mut brick_dir = vec![0u8; dir_len];
    source.read_at(sb.brick_dir_offset, &mut brick_dir)?;
    if blake3_hash(&brick_dir) != sb.brick_dir_hash {
        return Err(err(
            ErrorCode::HashMismatch,
            "brick directory hash mismatch",
        ));
    }
    if sb.fec_table_hash != [0u8; 32] {
        return Err(err(
            ErrorCode::HashMismatch,
            "fec table hash must be zero in M1",
        ));
    }
    if blake3_hash(&slot_region) != sb.key_slots_hash {
        return Err(err(
            ErrorCode::HashMismatch,
            "key slot region hash mismatch",
        ));
    }

    let plain_flag = sb.flags & SB_FLAG_PLAINTEXT != 0;
    if plain_flag != (slot.slot_kind == SlotKind::Plain) {
        return Err(format_err("plaintext flag and key slot kind disagree"));
    }

    let _validated_entries = validate_static_directory(&sb, file_len, &brick_dir)?;

    let brick_count = to_usize(sb.total_bricks, "total_bricks overflow")?;
    let pad_unit = to_usize(u64::from(sb.pad_unit), "pad_unit overflow")?;
    let mut bricks: Vec<OpenedBrick> = Vec::with_capacity(brick_count);
    let mut leaves = Vec::with_capacity(brick_count);
    for i in 0..sb.total_bricks {
        let (handle, payload) = read_brick(source, &sb, i)?;
        leaves.push(leaf_hash(&handle.header, &payload)?);
        let opened = open_brick(&dek, &handle.header, &payload)?;
        let expected_len = handle
            .header
            .stored_len
            .checked_sub(16)
            .ok_or_else(|| format_err("brick stored_len underflow"))?;
        if opened.len() != to_usize(u64::from(expected_len), "brick plaintext overflow")?
            || opened.len() % pad_unit != 0
        {
            return Err(err(ErrorCode::RawLen, "brick plaintext length mismatch"));
        }
        let (raw_start, raw_len) = decode_single_frame_span(&opened, &sb)?;
        bricks.push(OpenedBrick {
            plaintext: opened,
            raw_start,
            raw_len,
        });
    }
    let root = merkle_root(&leaves)?;
    if root != sb.merkle_root {
        return Err(err(ErrorCode::Merkle, "Merkle root mismatch"));
    }

    let manifest_count = to_usize(
        u64::from(sb.manifest_brick_count),
        "manifest_brick_count overflow",
    )?;
    let mut manifest_slices: Vec<&[u8]> = Vec::with_capacity(manifest_count);
    for k in 0..manifest_count {
        let index = sb
            .manifest_brick
            .checked_add(k as u64)
            .ok_or_else(|| format_err("manifest brick index overflow"))?;
        let index = to_usize(index, "manifest brick index overflow")?;
        let brick = bricks
            .get(index)
            .ok_or_else(|| format_err("manifest brick missing"))?;
        let end = brick
            .raw_start
            .checked_add(brick.raw_len)
            .ok_or_else(|| format_err("manifest frame body out of range"))?;
        let raw = brick
            .plaintext
            .get(brick.raw_start..end)
            .ok_or_else(|| format_err("manifest frame body out of range"))?;
        manifest_slices.push(raw);
    }
    let manifest_raw = assemble_manifest_slices(&manifest_slices, &sb)?;
    let view = decode_manifest(&manifest_raw)?;
    if view.meta.pad_unit != sb.pad_unit || view.meta.max_decoder_mem_kib != sb.max_decoder_mem_kib
    {
        return Err(format_err("manifest META fields disagree with superblock"));
    }
    if view.meta.name_policy != 1 {
        return Err(format_err("CLI requires name_policy=1"));
    }
    if view.files.count != 1 {
        return Err(format_err("CLI requires exactly one file entry"));
    }
    let mut files_iter = view.files.iter();
    let file = match files_iter.next() {
        Some(Ok(entry)) => entry,
        Some(Err(e)) => return Err(e),
        None => return Err(format_err("manifest file entry missing")),
    };
    if files_iter.next().is_some() {
        return Err(format_err("manifest has an extra file entry"));
    }
    if file.kind != 1 {
        return Err(format_err("CLI supports only regular file entries"));
    }
    validate_basename(file.path)?;
    let file_name = file.path.to_owned();
    let file_size = file.size;
    let file_mode = file.mode;
    let file_mtime_ns = file.mtime_ns;
    let content_hash = file.content_hash.copied();

    let empty = file_size == 0;
    let mut data_index: Option<usize> = None;
    if empty {
        if view.extents.count != 0 {
            return Err(format_err("empty file must have zero extents"));
        }
        if sb.manifest_brick != 0 || sb.total_bricks != u64::from(sb.manifest_brick_count) {
            return Err(format_err(
                "empty-file archive must contain only manifest bricks",
            ));
        }
    } else {
        if view.extents.count != 1 {
            return Err(format_err("non-empty file requires exactly one extent"));
        }
        let mut ext_iter = view.extents.iter();
        let extent = match ext_iter.next() {
            Some(Ok(ext)) => ext,
            Some(Err(e)) => return Err(e),
            None => return Err(format_err("manifest extent missing")),
        };
        if ext_iter.next().is_some() {
            return Err(format_err("manifest has an extra extent"));
        }
        if extent.entry_index != 0 || extent.raw_offset != 0 || extent.length != file_size {
            return Err(format_err("extent must cover the whole data brick"));
        }
        let manifest_end = sb
            .manifest_brick
            .checked_add(u64::from(sb.manifest_brick_count))
            .ok_or_else(|| format_err("manifest brick range overflow"))?;
        if extent.brick_index >= sb.total_bricks
            || (extent.brick_index >= sb.manifest_brick && extent.brick_index < manifest_end)
        {
            return Err(format_err(
                "extent must not reference a manifest or out-of-range brick",
            ));
        }
        let index = to_usize(extent.brick_index, "extent brick index overflow")?;
        let data_brick = bricks
            .get(index)
            .ok_or_else(|| format_err("data brick missing"))?;
        if data_brick.raw_len as u64 != file_size {
            return Err(err(
                ErrorCode::RawLen,
                "data frame raw_len does not match file size",
            ));
        }
        data_index = Some(index);
    }
    let data_slice: &[u8] = match data_index {
        Some(index) => {
            let brick = bricks
                .get(index)
                .ok_or_else(|| format_err("data brick missing"))?;
            let end = brick
                .raw_start
                .checked_add(brick.raw_len)
                .ok_or_else(|| format_err("data frame body out of range"))?;
            brick
                .plaintext
                .get(brick.raw_start..end)
                .ok_or_else(|| format_err("data frame body out of range"))?
        }
        None => &[],
    };

    if let Some(expected_hash) = content_hash {
        let mut fh_key = derive::file_hash_key(&dek)?;
        let calculated = keyed_hash(&fh_key, data_slice);
        zeroize::Zeroize::zeroize(&mut fh_key);
        if calculated != expected_hash {
            return Err(err(ErrorCode::HashMismatch, "file content hash mismatch"));
        }
    }

    if let Some(expected) = expect_root {
        if expected != root {
            return Err(err(
                ErrorCode::Merkle,
                "Merkle root does not match --expect-root",
            ));
        }
    }

    let (data_buf, data_start, data_len) = match data_index {
        Some(index) => {
            let brick = bricks
                .into_iter()
                .nth(index)
                .ok_or_else(|| format_err("data brick missing"))?;
            (brick.plaintext, brick.raw_start, brick.raw_len)
        }
        None => (Vec::new(), 0, 0),
    };

    Ok(VerifiedArchive {
        file_name,
        file_size,
        file_mode,
        file_mtime_ns,
        merkle_root: root,
        used_mirror,
        superblock: sb,
        data_buf,
        data_start,
        data_len,
    })
}

/// Inspect trailing superblocks without a key. Fields are unauthenticated hints.
pub fn inspect_archive(bytes: &[u8]) -> Result<InspectInfo, PaktError> {
    let file_len = bytes.len();
    if file_len < SUPERBLOCK_TAIL_LEN {
        return Err(err(
            ErrorCode::Truncated,
            "archive shorter than trailing superblock pair",
        ));
    }
    let tail = slice_range(
        bytes,
        file_len - SUPERBLOCK_TAIL_LEN,
        SUPERBLOCK_TAIL_LEN,
        "trailing superblock pair out of range",
    )?;
    let selected = select_from_tail(tail)?;
    Ok(InspectInfo {
        file_len,
        superblock_offset: file_len - SUPERBLOCK_TAIL_LEN,
        mirror_offset: file_len - SUPERBLOCK_LEN,
        used_mirror: selected.used_mirror,
        superblock: selected.superblock,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hexutil;
    use crate::source::BrickSource;
    use crate::testutil::{
        build_generation2_empty_archive, build_m1_fixture, v1_archive_bytes, v1_manifest_bytes,
        v1_merkle_root_hex, v1_sha256_hex,
    };
    use pakt_spec::crc32c::crc32c;
    use sha2::{Digest, Sha256};
    use std::sync::Mutex;

    const UUID_VEC: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ];
    const SALT_VEC: [u8; 32] = [
        0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae,
        0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd,
        0xbe, 0xbf,
    ];
    const DEK_PW: [u8; 32] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ];
    const DEK_ZERO: [u8; 32] = [0u8; 32];
    const TS: i64 = 1_700_000_000_000_000_000;

    fn fixed_input<'a>(path: &'a str, data: &'a [u8], secret: Secret<'a>) -> PackInput<'a> {
        PackInput {
            path,
            data,
            mtime_ns: TS,
            created_ns: TS,
            uuid: UUID_VEC,
            salt: SALT_VEC,
            dek: if matches!(secret, Secret::Password(_)) {
                &DEK_PW
            } else {
                &DEK_ZERO
            },
            secret,
        }
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        hexutil::encode(&Sha256::digest(bytes))
    }

    #[test]
    fn plaintext_archive_matches_v010a_golden_vector() {
        let input = fixed_input("a.txt", b"hello", Secret::Plaintext);
        let bytes = build_archive(&input).unwrap();
        assert_eq!(bytes.len(), 9375);
        assert_eq!(
            sha256_hex(&bytes),
            "6a78f658ec8049c64ee34b3d546d18cdcc8e8f8589341d87579916bb4d7230d6"
        );
        let root =
            hexutil::decode_32("93ce6edf6973e90347920541eca8f1f72355f380d6bba6ff03e39ca513ed7c4d")
                .unwrap();
        let verified = verify_and_open(&bytes, Secret::Plaintext, Some(root)).unwrap();
        assert_eq!(verified.file_name, "a.txt");
        assert_eq!(verified.file_size, 5);
        assert_eq!(verified.file_bytes(), b"hello");
        assert!(!verified.used_mirror);
        assert_eq!(verified.superblock.flags, SB_FLAG_PLAINTEXT);
        assert_eq!(verified.superblock.total_bricks, 2);
    }

    #[test]
    fn password_archive_matches_v010b_golden_vector() {
        let input = fixed_input("a.txt", b"hello", Secret::Password("pakt-test-password"));
        let bytes = build_archive(&input).unwrap();
        assert_eq!(bytes.len(), 9426);
        assert_eq!(
            sha256_hex(&bytes),
            "d79dd2cb93bc483a2d74010443c52393936d57de82e79ba5876c98a58b638ee5"
        );
        let root =
            hexutil::decode_32("a6da6c5f6a3c1bc0dbd829eef291fa2fbd73874c6a1e384abca20424ce07e213")
                .unwrap();
        let err = verify_and_open(&bytes, Secret::Password("wrong"), None).unwrap_err();
        assert_eq!(err.code, ErrorCode::UnlockFailed);
        let verified =
            verify_and_open(&bytes, Secret::Password("pakt-test-password"), Some(root)).unwrap();
        assert_eq!(verified.file_name, "a.txt");
        assert_eq!(verified.file_bytes(), b"hello");
        assert!(!verified.used_mirror);
        assert_eq!(verified.superblock.flags, 0);
    }

    #[test]
    fn empty_file_uses_one_brick_manifest_only_archive() {
        for secret in [Secret::Plaintext, Secret::Password("pakt-test-password")] {
            let input = fixed_input("empty.bin", b"", secret);
            let bytes = build_archive(&input).unwrap();
            let verified = verify_and_open(&bytes, secret, None).unwrap();
            assert_eq!(verified.file_name, "empty.bin");
            assert_eq!(verified.file_size, 0);
            assert_eq!(verified.file_bytes(), b"");
            assert_eq!(verified.superblock.total_bricks, 1);
            assert_eq!(verified.superblock.manifest_brick, 0);
            let info = inspect_archive(&bytes).unwrap();
            assert_eq!(info.superblock.total_bricks, 1);
            assert_eq!(info.superblock.manifest_brick, 0);
        }
    }

    #[test]
    fn roundtrip_size_matrix_plaintext_and_password() {
        let plain_sizes = [0usize, 1, 5, 4095, 4096, 4097, 65_536];
        for size in plain_sizes {
            let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let input = fixed_input("data.bin", &data, Secret::Plaintext);
            let archive = build_archive(&input).unwrap();
            let verified = verify_and_open(&archive, Secret::Plaintext, None).unwrap();
            assert_eq!(verified.file_bytes(), data.as_slice());
        }
        for size in [0usize, 1, 4096, 65_536] {
            let data: Vec<u8> = (0..size).map(|i| (i % 241) as u8).collect();
            let input = fixed_input("secret.bin", &data, Secret::Password("pw-matrix"));
            let archive = build_archive(&input).unwrap();
            let verified = verify_and_open(&archive, Secret::Password("pw-matrix"), None).unwrap();
            assert_eq!(verified.file_bytes(), data.as_slice());
        }
    }

    #[test]
    fn eight_mib_file_roundtrips_in_plaintext_mode() {
        let data = vec![0xA5u8; M0_MAX_FILE_LEN];
        let input = fixed_input("big.bin", &data, Secret::Plaintext);
        let archive = build_archive(&input).unwrap();
        assert!(archive.len() > data.len());
        let verified = verify_and_open(&archive, Secret::Plaintext, None).unwrap();
        assert_eq!(verified.file_size, M0_MAX_FILE_LEN as u64);
        assert_eq!(verified.file_bytes(), data.as_slice());
    }

    #[test]
    fn tampering_maps_to_expected_error_codes() {
        let plain = build_archive(&fixed_input("a.txt", b"hello", Secret::Plaintext)).unwrap();
        let pw = build_archive(&fixed_input(
            "a.txt",
            b"hello",
            Secret::Password("pakt-test-password"),
        ))
        .unwrap();

        // Brick ciphertext byte -> AEAD failure (checked before Merkle per S7 errata).
        let mut t = plain.clone();
        t[16 + 100] ^= 0x01;
        assert_eq!(
            verify_and_open(&t, Secret::Plaintext, None)
                .unwrap_err()
                .code,
            ErrorCode::BrickAuth
        );

        // Brick header index -> directory/header mismatch.
        let mut t = plain.clone();
        t[0] ^= 0x01;
        assert_eq!(
            verify_and_open(&t, Secret::Plaintext, None)
                .unwrap_err()
                .code,
            ErrorCode::BrickHeader
        );

        // Directory byte -> directory hash mismatch (checked before directory decode).
        let mut t = plain.clone();
        t[8256 + 8] ^= 0x01;
        assert_eq!(
            verify_and_open(&t, Secret::Plaintext, None)
                .unwrap_err()
                .code,
            ErrorCode::HashMismatch
        );

        // Password-slot wrapped DEK byte -> unlock failure before slot hash check.
        let mut t = pw.clone();
        t[8288 + 66] ^= 0x01;
        assert_eq!(
            verify_and_open(&t, Secret::Password("pakt-test-password"), None)
                .unwrap_err()
                .code,
            ErrorCode::UnlockFailed
        );

        // Both superblock copies, MAC field (outside CRC cover) -> sb_mac mismatch.
        let mut t = plain.clone();
        t[8351 + 240] ^= 0x01;
        t[8863 + 240] ^= 0x01;
        assert_eq!(
            verify_and_open(&t, Secret::Plaintext, None)
                .unwrap_err()
                .code,
            ErrorCode::SbMac
        );

        // Both copies, reserved byte -> E_FLAG_UNKNOWN.
        let mut t = plain.clone();
        t[8351 + 300] ^= 0x01;
        t[8863 + 300] ^= 0x01;
        assert_eq!(
            verify_and_open(&t, Secret::Plaintext, None)
                .unwrap_err()
                .code,
            ErrorCode::FlagUnknown
        );

        // Both copies, trailer -> E_MAGIC.
        let mut t = plain.clone();
        t[8351 + 504] ^= 0x01;
        t[8863 + 504] ^= 0x01;
        assert_eq!(
            verify_and_open(&t, Secret::Plaintext, None)
                .unwrap_err()
                .code,
            ErrorCode::Magic
        );

        // Single-copy CRC-covered flip self-heals via mirror.
        let mut t = plain.clone();
        t[8351 + 10] ^= 0x01;
        let healed = verify_and_open(&t, Secret::Plaintext, None).unwrap();
        assert!(healed.used_mirror);

        // Single-copy flip in [144,504) leaves both copies valid but different -> E_FORMAT.
        let mut t = plain.clone();
        t[8351 + 240] ^= 0x01;
        assert_eq!(
            verify_and_open(&t, Secret::Plaintext, None)
                .unwrap_err()
                .code,
            ErrorCode::Format
        );

        // Truncate last byte -> trailer magic failure.
        assert_eq!(
            verify_and_open(&plain[..plain.len() - 1], Secret::Plaintext, None)
                .unwrap_err()
                .code,
            ErrorCode::Magic
        );

        // Secret kind mismatch -> E_UNLOCK_FAILED.
        assert_eq!(
            verify_and_open(&plain, Secret::Password("whatever"), None)
                .unwrap_err()
                .code,
            ErrorCode::UnlockFailed
        );
        assert_eq!(
            verify_and_open(&pw, Secret::Plaintext, None)
                .unwrap_err()
                .code,
            ErrorCode::UnlockFailed
        );
    }

    #[test]
    fn expect_root_is_checked_last() {
        let plain = build_archive(&fixed_input("a.txt", b"hello", Secret::Plaintext)).unwrap();
        let verified = verify_and_open(&plain, Secret::Plaintext, None).unwrap();
        let root = verified.merkle_root;
        assert_eq!(
            verify_and_open(&plain, Secret::Plaintext, Some([0u8; 32]))
                .unwrap_err()
                .code,
            ErrorCode::Merkle
        );
        let mut t = plain.clone();
        t[16 + 100] ^= 0x01;
        assert_eq!(
            verify_and_open(&t, Secret::Plaintext, Some(root))
                .unwrap_err()
                .code,
            ErrorCode::BrickAuth
        );
    }

    #[test]
    fn path_and_size_limits_are_enforced() {
        let data = b"x";
        for bad in ["", ".", "..", "a/b", "a\\b", "a\0b"] {
            let input = fixed_input(bad, data, Secret::Plaintext);
            assert_eq!(build_archive(&input).unwrap_err().code, ErrorCode::Path);
        }
        let long = "a".repeat(4097);
        let input = fixed_input(&long, data, Secret::Plaintext);
        assert_eq!(build_archive(&input).unwrap_err().code, ErrorCode::Path);
        let big = vec![0u8; M0_MAX_FILE_LEN + 1];
        let input = fixed_input("big.bin", &big, Secret::Plaintext);
        assert_eq!(build_archive(&input).unwrap_err().code, ErrorCode::Quota);
        let input = fixed_input("a.txt", data, Secret::Password(""));
        assert_eq!(build_archive(&input).unwrap_err().code, ErrorCode::Arg);
    }

    fn plaintext_two_brick_archive_with_data_frame(data_frame: Vec<u8>) -> Vec<u8> {
        let input = fixed_input("a.txt", b"hello", Secret::Plaintext);
        let manifest = build_manifest(&input, input.data.len()).unwrap();
        let manifest_frame = build_frame_plaintext(&manifest).unwrap();
        assert_eq!(data_frame.len(), M0_PAD_UNIT as usize);
        build_archive_with_frames(&input, &[data_frame, manifest_frame]).unwrap()
    }

    #[test]
    fn negative_frame_errors_map_to_expected_codes() {
        // Unknown codec in a validly sealed data frame -> E_CODEC.
        let mut bad_codec = build_frame_plaintext(b"hello").unwrap();
        bad_codec[0] = 0x01;
        let archive = plaintext_two_brick_archive_with_data_frame(bad_codec);
        assert_eq!(
            verify_and_open(&archive, Secret::Plaintext, None)
                .unwrap_err()
                .code,
            ErrorCode::Codec
        );

        // Non-zero padding after a valid STORE frame -> E_RAW_LEN.
        let mut bad_padding = build_frame_plaintext(b"hello").unwrap();
        bad_padding[6 + 5] = 0x01;
        let archive = plaintext_two_brick_archive_with_data_frame(bad_padding);
        assert_eq!(
            verify_and_open(&archive, Secret::Plaintext, None)
                .unwrap_err()
                .code,
            ErrorCode::RawLen
        );
    }

    #[test]
    fn local_decoder_memory_budget_is_enforced_before_unlock() {
        let mut archive =
            build_archive(&fixed_input("a.txt", b"hello", Secret::Plaintext)).unwrap();
        let over = M0_MAX_DECODER_MEM_KIB + 1;
        for base in [8351usize, 8863usize] {
            archive[base + 108..base + 112].copy_from_slice(&over.to_le_bytes());
            let crc = crc32c(&archive[base..base + 140]);
            archive[base + 140..base + 144].copy_from_slice(&crc.to_le_bytes());
        }
        assert_eq!(
            verify_and_open(&archive, Secret::Plaintext, None)
                .unwrap_err()
                .code,
            ErrorCode::LocalBudget
        );
    }

    #[test]
    fn inspect_reports_fields_and_used_mirror() {
        let plain = build_archive(&fixed_input("a.txt", b"hello", Secret::Plaintext)).unwrap();
        let info = inspect_archive(&plain).unwrap();
        assert_eq!(info.file_len, 9375);
        assert_eq!(info.superblock_offset, 8351);
        assert_eq!(info.mirror_offset, 8863);
        assert!(!info.used_mirror);
        assert_eq!(info.superblock.brick_dir_offset, 8256);
        assert_eq!(info.superblock.key_slots_offset, 8288);

        let mut t = plain.clone();
        t[8351 + 10] ^= 0x01;
        let info = inspect_archive(&t).unwrap();
        assert!(info.used_mirror);
    }

    #[test]
    fn v012_byte_flip_audit_on_v010a_archive() {
        let archive = build_archive(&fixed_input("a.txt", b"hello", Secret::Plaintext)).unwrap();
        assert_eq!(archive.len(), 9375);
        let sb0 = 8351usize;
        let sb1 = 8863usize;

        // Every byte outside the two superblock copies must be rejected.
        for offset in 0..archive.len() {
            if (sb0..sb0 + 512).contains(&offset) || (sb1..sb1 + 512).contains(&offset) {
                continue;
            }
            let mut t = archive.clone();
            t[offset] ^= 0x01;
            assert!(
                verify_and_open(&t, Secret::Plaintext, None).is_err(),
                "non-superblock byte flip at {offset} was accepted"
            );
        }

        // Single-copy flips: 304 self-heal successes, 720 E_FORMAT failures.
        let mut healed = 0usize;
        let mut format_failures = 0usize;
        for copy_start in [sb0, sb1] {
            for rel in 0..512 {
                let mut t = archive.clone();
                t[copy_start + rel] ^= 0x01;
                let result = verify_and_open(&t, Secret::Plaintext, None);
                if !(144..504).contains(&rel) {
                    let verified = result.unwrap_or_else(|e| {
                        panic!("copy {copy_start} rel {rel} should self-heal, got {e}")
                    });
                    assert_eq!(verified.used_mirror, copy_start == sb0);
                    healed += 1;
                } else {
                    let err = result.expect_err("out-of-CRC single-copy flip must fail");
                    assert_eq!(err.code, ErrorCode::Format, "copy {copy_start} rel {rel}");
                    format_failures += 1;
                }
            }
        }
        assert_eq!(healed, 304);
        assert_eq!(format_failures, 720);

        // Both-copy flips at the same relative offset: all 512 fail with the
        // expected error-code distribution.
        let mut format_codes = 0usize;
        let mut mac_codes = 0usize;
        let mut flag_codes = 0usize;
        let mut magic_codes = 0usize;
        for rel in 0..512 {
            let mut t = archive.clone();
            t[sb0 + rel] ^= 0x01;
            t[sb1 + rel] ^= 0x01;
            let err =
                verify_and_open(&t, Secret::Plaintext, None).expect_err("both-copy flip must fail");
            if rel < 144 {
                assert_eq!(err.code, ErrorCode::Format, "rel {rel}");
                format_codes += 1;
            } else if rel < 272 {
                assert_eq!(err.code, ErrorCode::SbMac, "rel {rel}");
                mac_codes += 1;
            } else if rel < 504 {
                assert_eq!(err.code, ErrorCode::FlagUnknown, "rel {rel}");
                flag_codes += 1;
            } else {
                assert_eq!(err.code, ErrorCode::Magic, "rel {rel}");
                magic_codes += 1;
            }
        }
        assert_eq!(format_codes, 144);
        assert_eq!(mac_codes, 128);
        assert_eq!(flag_codes, 232);
        assert_eq!(magic_codes, 8);

        // Swapping the two bricks fails.
        let mut swapped = archive.clone();
        let brick0 = archive[0..4128].to_vec();
        let brick1 = archive[4128..8256].to_vec();
        swapped[0..4128].copy_from_slice(&brick1);
        swapped[4128..8256].copy_from_slice(&brick0);
        assert_eq!(
            verify_and_open(&swapped, Secret::Plaintext, None)
                .unwrap_err()
                .code,
            ErrorCode::BrickHeader
        );
    }

    fn rewrite_superblock(archive: &mut [u8], mutate: impl FnOnce(&mut Superblock)) {
        let sb_offset = archive.len() - SUPERBLOCK_TAIL_LEN;
        let mut sb = Superblock::from_bytes(&archive[sb_offset..sb_offset + SUPERBLOCK_LEN])
            .expect("parse superblock");
        mutate(&mut sb);
        let base = sb.to_bytes().expect("encode base superblock");
        sb.sb_mac = sb_mac(&[0u8; 32], &base[..240]).expect("sb_mac");
        let bytes = sb.to_bytes().expect("encode superblock");
        archive[sb_offset..sb_offset + SUPERBLOCK_LEN].copy_from_slice(&bytes);
        archive[sb_offset + SUPERBLOCK_LEN..sb_offset + SUPERBLOCK_TAIL_LEN]
            .copy_from_slice(&bytes);
    }

    #[test]
    fn m1_multibrick_manifest_verifies_regardless_of_brick_order() {
        for manifest_first in [false, true] {
            let fixture = build_m1_fixture(manifest_first).expect("fixture");
            let expected_manifest_brick = if manifest_first { 0 } else { 1 };
            let verified =
                verify_and_open(&fixture.bytes, Secret::Plaintext, Some(fixture.merkle_root))
                    .expect("verify multi-brick manifest archive");
            assert_eq!(verified.file_name, fixture.file_path);
            assert_eq!(verified.file_size, 5);
            assert_eq!(verified.file_bytes(), b"hello");
            assert_eq!(verified.superblock.total_bricks, 3);
            assert_eq!(verified.superblock.manifest_brick, expected_manifest_brick);
            assert_eq!(verified.superblock.manifest_brick_count, 2);
            assert_eq!(verified.superblock.brick_dir_offset, 12_384);
            assert_eq!(verified.superblock.key_slots_offset, 12_432);
            assert_eq!(verified.merkle_root, fixture.merkle_root);
            assert!(!verified.used_mirror);

            let info = inspect_archive(&fixture.bytes).expect("inspect");
            assert_eq!(info.file_len as u64, fixture.file_len);
            assert_eq!(info.superblock.manifest_brick, expected_manifest_brick);
            assert_eq!(info.superblock.manifest_brick_count, 2);
        }
    }

    #[test]
    fn m1_v1_golden_vector_matches_fixture_and_verifies() {
        let fixture = build_m1_fixture(false).expect("fixture");
        let vector_bytes = v1_archive_bytes();
        assert_eq!(fixture.bytes, vector_bytes);
        assert_eq!(fixture.manifest, v1_manifest_bytes());
        assert_eq!(fixture.bytes.len(), 13_519);
        assert_eq!(sha256_hex(&fixture.bytes), v1_sha256_hex());
        let root = hexutil::decode_32(&v1_merkle_root_hex()).expect("root hex");
        assert_eq!(root, fixture.merkle_root);

        let verified = verify_and_open(&vector_bytes, Secret::Plaintext, Some(root))
            .expect("verify V1.00 vector");
        assert_eq!(verified.file_name, fixture.file_path);
        assert_eq!(verified.file_name.len(), 200);
        assert_eq!(verified.file_size, 5);
        assert_eq!(verified.file_bytes(), b"hello");
        assert_eq!(verified.superblock.manifest_brick, 1);
        assert_eq!(verified.superblock.manifest_brick_count, 2);
        assert_eq!(verified.merkle_root, root);
    }

    #[test]
    fn m1_generation2_archive_verifies_and_reads_prev_superblock() {
        let prev_archive = build_archive(&fixed_input("prev.txt", b"x", Secret::Plaintext))
            .expect("M0 prev archive");
        let prev_start = prev_archive.len() - SUPERBLOCK_TAIL_LEN;
        let mut prev = [0u8; SUPERBLOCK_LEN];
        prev.copy_from_slice(&prev_archive[prev_start..prev_start + SUPERBLOCK_LEN]);
        let (archive, prev_offset, brick_offset) =
            build_generation2_empty_archive(&prev).expect("generation-2 archive");
        assert_eq!(prev_offset, 512);
        assert_eq!(brick_offset, 2048);

        let verified = verify_and_open(&archive, Secret::Plaintext, None).expect("verify gen2");
        assert_eq!(verified.file_name, "empty.bin");
        assert_eq!(verified.file_size, 0);
        assert!(verified.file_bytes().is_empty());
        assert_eq!(verified.superblock.generation, 2);
        assert_eq!(verified.superblock.prev_superblock, 512);
        assert_eq!(verified.superblock.total_bricks, 1);
        assert_eq!(verified.superblock.manifest_brick, 0);
        assert_eq!(verified.superblock.brick_dir_offset, 6176);

        // inspect never reads the previous superblock; verify/extract do.
        let mut bad = archive.clone();
        bad[prev_offset as usize + 504] ^= 0x01;
        inspect_archive(&bad).expect("inspect must not validate prev superblock");
        assert_eq!(
            verify_and_open(&bad, Secret::Plaintext, None)
                .unwrap_err()
                .code,
            ErrorCode::Magic
        );
        let mut bad = archive.clone();
        bad[prev_offset as usize + 8] ^= 0x01;
        assert_eq!(
            verify_and_open(&bad, Secret::Plaintext, None)
                .unwrap_err()
                .code,
            ErrorCode::Version
        );
        let mut bad = archive.clone();
        bad[prev_offset as usize + 48] ^= 0x01;
        assert_eq!(
            verify_and_open(&bad, Secret::Plaintext, None)
                .unwrap_err()
                .code,
            ErrorCode::Format
        );

        // Header/directory cross-check still applies in generation 2.
        let mut bad = archive.clone();
        bad[brick_offset as usize] ^= 0x01;
        assert_eq!(
            verify_and_open(&bad, Secret::Plaintext, None)
                .unwrap_err()
                .code,
            ErrorCode::BrickHeader
        );
    }

    struct ReadLog<'a> {
        bytes: &'a [u8],
        reads: Mutex<Vec<(u64, usize)>>,
    }

    impl BrickSource for ReadLog<'_> {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), PaktError> {
            self.reads
                .lock()
                .expect("read log lock")
                .push((offset, buf.len()));
            let source = MemorySource::new(self.bytes);
            source.read_at(offset, buf)
        }
    }

    #[test]
    fn m1_static_directory_rejects_before_any_brick_payload_read() {
        let fixture = build_m1_fixture(false).expect("fixture");
        let mut archive = fixture.bytes;
        let dir_off = fixture.brick_dir_offset as usize;
        // Make entries 1 and 2 overlap; recompute directory hash + sb_mac so
        // only the static M1-E02 check can reject this archive.
        archive[dir_off + 32..dir_off + 40].copy_from_slice(&4128u64.to_le_bytes());
        let dir_hash = blake3_hash(&archive[dir_off..dir_off + 48]);
        rewrite_superblock(&mut archive, |sb| sb.brick_dir_hash = dir_hash);

        let log = ReadLog {
            bytes: &archive,
            reads: Mutex::new(Vec::new()),
        };
        let err = verify_and_open_source(&log, archive.len() as u64, Secret::Plaintext, None)
            .expect_err("overlap must be rejected");
        assert_eq!(err.code, ErrorCode::Format);
        let reads = log.reads.lock().expect("read log").clone();
        assert_eq!(reads.len(), 3);
        assert_eq!(reads[0].1, SUPERBLOCK_TAIL_LEN);
        assert_eq!(reads[1], (fixture.key_slots_offset, 63));
        assert_eq!(reads[2], (fixture.brick_dir_offset, 48));
        assert!(reads.iter().all(|&(offset, len)| {
            offset != 0 && offset != 4128 && offset != 8256 && len != 4112
        }));
    }
}
