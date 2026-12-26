//! M0 single-file archive builder, verifier and inspector.
//!
//! Non-empty files use the M0 v0.4 §2.7 two-brick layout: brick 0 data,
//! brick 1 manifest, then directory, key slot, superblock + mirror.
//! Empty files use the documented 1-brick layout (manifest brick only), see
//! `docs/Pakt-M0-勘误-v0.4.2.md`.

use crate::codec::{
    effective_mem_limit, encode_frame_body_with_dict, encode_frame_body_with_dict_profile, M1Codec,
    XzProfile,
};
use crate::layout::{
    assemble_manifest_slices, brick_mem_need_kib_for_encoded_frames, decode_single_frame_raw,
    parse_brick_frames, read_brick_budgeted, read_manifest_bytes, validate_generation_chain,
    validate_static_directory, FrameSpan,
};
use crate::source::{BrickSource, MemorySource};
use pakt_crypto::brick::{open_brick, seal_brick, SealedBrick};
use pakt_crypto::derive;
use pakt_crypto::hash::{blake3_hash, keyed_hash, sb_mac};
use pakt_crypto::identity::PUBLIC_KEY_LEN;
use pakt_crypto::keyslot::{
    unwrap_recipient_slot, unwrap_slot, wrap_password_slot, wrap_plain_slot, wrap_recipient_slot,
    Argon2Params, SlotSecret, RECIPIENT_SLOT_LABEL,
};
use pakt_crypto::merkle::{leaf_hash, merkle_root};
use pakt_spec::consts::SlotKind;
use pakt_spec::consts::{
    BRICK_DIR_ENTRY_LEN, BRICK_HEADER_LEN, FORMAT_VERSION, KEYSLOT_FIXED_LEN, MAX_BRICK_STORED,
    MAX_FRAME_RAW, PAD_UNITS, SUITE_ID_XCHACHA20_POLY1305, SUPERBLOCK_LEN, SUPERBLOCK_TAIL_LEN,
};
use pakt_spec::directory::DirectoryEntry;
use pakt_spec::error::{ErrorCode, PaktError};
use pakt_spec::frame::{FilterChain, FrameHeader};
use pakt_spec::keyslot::KeySlot;
use pakt_spec::manifest::{decode_manifest, encode_manifest_min, Extent, FileEntry, Meta};
use pakt_spec::name_policy::{validate_tree_paths, NAME_POLICY_PORTABLE};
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
// M0 legacy builder keeps the original KDF so v0.10b golden bytes stay frozen.
const LEGACY_M0_ARGON2: Argon2Params = Argon2Params {
    m_kib: 65_536,
    t: 2,
    p: 1,
};
// D-M2-12 retune (M2-S6): current password archives default to the desktop
// target profile (256 MiB / t4 / p2). Slots stay self-describing, so archives
// created with the earlier 64 MiB/t2/p1 default still unlock.
// Internal shared default for new password slots (rekey uses the same
// profile). Not part of the public API surface.
pub(crate) const DEFAULT_ARGON2: Argon2Params = Argon2Params {
    m_kib: 262_144,
    t: 4,
    p: 2,
};

#[derive(Debug, Clone, Copy)]
pub enum Secret<'a> {
    Plaintext,
    Password(&'a str),
    RecipientPublicKeys(&'a [[u8; PUBLIC_KEY_LEN]]),
    Identity(&'a pakt_crypto::identity::Identity),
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
pub struct VerifiedEntry {
    pub path: String,
    /// 1 = regular file, 2 = directory.
    pub kind: u8,
    pub size: u64,
    pub mode: u16,
    pub mtime_ns: i64,
    /// File bytes (always empty for directory entries).
    pub data: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct VerifiedArchive {
    /// Complete FILES table in canonical path order.
    pub entries: Vec<VerifiedEntry>,
    /// Legacy single-file view: first regular file entry (if any).
    pub file_name: String,
    pub file_size: u64,
    pub file_mode: u16,
    pub file_mtime_ns: i64,
    pub name_policy: u8,
    pub merkle_root: [u8; 32],
    pub used_mirror: bool,
    pub superblock: Superblock,
}

impl VerifiedArchive {
    /// Legacy single-file view: bytes of the first regular file entry.
    pub fn file_bytes(&self) -> &[u8] {
        self.entries
            .iter()
            .find(|entry| entry.kind == 1)
            .map(|entry| entry.data.as_slice())
            .unwrap_or(&[])
    }
}

struct OpenedBrick {
    logical: Vec<u8>,
    frames: Vec<FrameSpan>,
}

#[derive(Debug, Clone)]
struct ManifestFile {
    kind: u8,
    path: String,
    mode: u16,
    mtime_ns: i64,
    size: u64,
    content_hash: Option<[u8; 32]>,
}

fn validate_manifest_paths(files: &[ManifestFile], name_policy: u8) -> Result<(), PaktError> {
    let paths: Vec<&[u8]> = files.iter().map(|entry| entry.path.as_bytes()).collect();
    let kinds: Vec<u8> = files.iter().map(|entry| entry.kind).collect();
    validate_tree_paths(&paths, &kinds, name_policy)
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
    if let Secret::Password(pw) = &input.secret {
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

// Internal key-slot material used by archive writing and rekey.
pub(crate) struct SecretMaterial<'a> {
    pub(crate) dek: &'a [u8; 32],
    pub(crate) sb_flags: u32,
    pub(crate) slots: Vec<u8>,
    pub(crate) key_slot_count: u16,
}

// Internal helper shared by archive writing and rekey.
pub(crate) fn secret_material<'a>(
    secret: &Secret<'_>,
    dek: &'a [u8; 32],
    salt: &[u8; 32],
    zero_dek: &'a [u8; 32],
    argon: Argon2Params,
) -> Result<SecretMaterial<'a>, PaktError> {
    match secret {
        Secret::Plaintext => Ok(SecretMaterial {
            dek: zero_dek,
            sb_flags: SB_FLAG_PLAINTEXT,
            slots: wrap_plain_slot("plain")?,
            key_slot_count: 1,
        }),
        Secret::Password(pw) => {
            if pw.is_empty() {
                return Err(err(ErrorCode::Arg, "password must not be empty"));
            }
            let slot = wrap_password_slot(dek, pw, "password", *salt, argon)?;
            Ok(SecretMaterial {
                dek,
                sb_flags: 0,
                slots: slot,
                key_slot_count: 1,
            })
        }
        Secret::RecipientPublicKeys(recipients) => {
            if recipients.is_empty() {
                return Err(err(ErrorCode::Arg, "at least one recipient is required"));
            }
            let count = u16::try_from(recipients.len())
                .map_err(|_| err(ErrorCode::Arg, "too many recipients (max 65535)"))?;
            let mut slots = Vec::new();
            for recipient in *recipients {
                let slot = wrap_recipient_slot(dek, recipient, RECIPIENT_SLOT_LABEL)?;
                slots.extend_from_slice(&slot);
            }
            Ok(SecretMaterial {
                dek,
                sb_flags: 0,
                slots,
                key_slot_count: count,
            })
        }
        Secret::Identity(_) => Err(err(
            ErrorCode::Arg,
            "recipient identity can only unlock an existing archive",
        )),
    }
}

/// Parse a complete key slot region and unlock the DEK with the supplied
/// secret. Multiple recipient slots are tried in order; failure to match any
/// usable slot maps to `E_UNLOCK_FAILED` without distinguishing slot kinds.
/// Returns `(dek, plain_only_slot)` for the superblock plaintext flag check.
///
/// Internal helper shared by read/write paths, repair and rekey.
pub(crate) fn unlock_slots(
    slot_region: &[u8],
    key_slot_count: u16,
    secret: &Secret<'_>,
) -> Result<(Zeroizing<[u8; 32]>, bool), PaktError> {
    if key_slot_count == 0 {
        return Err(format_err("key_slot_count must be at least 1"));
    }
    let count = usize::from(key_slot_count);
    let mut ranges = Vec::with_capacity(count);
    let mut offset = 0usize;
    let mut plain_count = 0usize;
    for _ in 0..count {
        if offset >= slot_region.len() {
            return Err(err(ErrorCode::Truncated, "key slot region truncated"));
        }
        let (slot, used) = KeySlot::decode(&slot_region[offset..])?;
        if used == 0 {
            return Err(format_err("empty key slot record"));
        }
        if slot.slot_kind == SlotKind::Plain {
            plain_count += 1;
            if key_slot_count != 1 {
                return Err(format_err("plaintext key slot must be the sole key slot"));
            }
        }
        ranges.push((offset, used));
        offset += used;
    }
    if offset != slot_region.len() {
        return Err(format_err("key slot region has trailing bytes"));
    }
    let plain_only = key_slot_count == 1 && plain_count == 1;
    let unlock_failed = || err(ErrorCode::UnlockFailed, "keyslot unlock failed");

    let mut dek: Option<Zeroizing<[u8; 32]>> = None;
    match secret {
        Secret::Plaintext => {
            if plain_only {
                let (slot, _) = KeySlot::decode(slot_region)?;
                dek = Some(Zeroizing::new(unwrap_slot(&slot, SlotSecret::Plain)?));
            }
        }
        Secret::Password(pw) => {
            if pw.is_empty() {
                return Err(err(ErrorCode::Arg, "password must not be empty"));
            }
            for &(start, len) in &ranges {
                let (slot, _) = KeySlot::decode(&slot_region[start..start + len])?;
                if slot.slot_kind != SlotKind::Password {
                    continue;
                }
                match unwrap_slot(&slot, SlotSecret::Password(pw)) {
                    Ok(found) => {
                        dek = Some(Zeroizing::new(found));
                        break;
                    }
                    Err(e) if e.code == ErrorCode::UnlockFailed => continue,
                    Err(e) => return Err(e),
                }
            }
        }
        Secret::Identity(identity) => {
            for &(start, len) in &ranges {
                let (slot, _) = KeySlot::decode(&slot_region[start..start + len])?;
                if slot.slot_kind != SlotKind::Recipient {
                    continue;
                }
                match unwrap_recipient_slot(&slot, identity) {
                    Ok(found) => {
                        dek = Some(Zeroizing::new(found));
                        break;
                    }
                    Err(e) if e.code == ErrorCode::UnlockFailed => continue,
                    Err(e) => return Err(e),
                }
            }
        }
        Secret::RecipientPublicKeys(_) => {}
    }
    let dek = dek.ok_or_else(unlock_failed)?;
    if plain_only != matches!(secret, Secret::Plaintext) {
        return Err(unlock_failed());
    }
    Ok((dek, plain_only))
}

fn build_archive_with_frames(
    input: &PackInput<'_>,
    frames: &[Vec<u8>],
) -> Result<Vec<u8>, PaktError> {
    if frames.is_empty() {
        return Err(format_err("archive must contain at least one frame"));
    }
    let manifest_brick = (frames.len() - 1) as u64;
    let zero_dek = Zeroizing::new([0u8; 32]);
    let SecretMaterial {
        dek: dek_ref,
        sb_flags,
        slots,
        key_slot_count,
    } = secret_material(
        &input.secret,
        input.dek,
        &input.salt,
        &zero_dek,
        LEGACY_M0_ARGON2,
    )?;

    let mut sealed = Vec::with_capacity(frames.len());
    for (idx, frame) in frames.iter().enumerate() {
        let index = u64::try_from(idx).map_err(|_| format_err("brick index overflow"))?;
        sealed.push(seal_brick(dek_ref, index, 0, frame)?);
    }
    finalize_archive(
        &sealed,
        manifest_brick,
        1,
        M0_PAD_UNIT,
        M0_MAX_DECODER_MEM_KIB,
        M0_MAX_FRAME_RAW,
        sb_flags,
        &slots,
        key_slot_count,
        dek_ref,
    )
}

#[allow(clippy::too_many_arguments)]
fn finalize_archive(
    sealed: &[SealedBrick],
    manifest_brick: u64,
    manifest_brick_count: u32,
    pad_unit: u32,
    max_decoder_mem_kib: u32,
    max_frame_raw: u32,
    sb_flags: u32,
    slots: &[u8],
    key_slot_count: u16,
    dek_ref: &[u8; 32],
) -> Result<Vec<u8>, PaktError> {
    if sealed.is_empty() {
        return Err(format_err("archive must contain at least one brick"));
    }
    let total_bricks = sealed.len();

    let mut brick_offsets = Vec::with_capacity(total_bricks);
    let mut next_offset = 0u64;
    for brick in sealed {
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
        .checked_add(slots.len() as u64)
        .ok_or_else(|| format_err("superblock offset overflow"))?;
    let mirror_offset = superblock_offset
        .checked_add(SUPERBLOCK_LEN as u64)
        .ok_or_else(|| format_err("mirror offset overflow"))?;
    let file_len = mirror_offset
        .checked_add(SUPERBLOCK_LEN as u64)
        .ok_or_else(|| format_err("archive length overflow"))?;

    let mut leaves = Vec::with_capacity(sealed.len());
    for brick in sealed {
        leaves.push(leaf_hash(&brick.header, &brick.payload)?);
    }
    let merkle = merkle_root(&leaves)?;
    let brick_dir_hash = blake3_hash(&brick_dir);
    let key_slots_hash = blake3_hash(slots);

    let sb_base = Superblock {
        format_version: FORMAT_VERSION,
        suite_id: SUITE_ID_XCHACHA20_POLY1305,
        flags: sb_flags,
        total_bricks: total_bricks as u64,
        manifest_brick,
        manifest_brick_count,
        pad_unit,
        prev_superblock: 0,
        generation: 1,
        merkle_root: merkle,
        brick_dir_offset,
        key_slots_offset,
        key_slot_count,
        max_decoder_mem_kib,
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
    let mac = sb_mac(dek_ref, &base_bytes[..240])?;
    let mut sb = sb_base;
    sb.sb_mac = mac;
    let sb_bytes = sb.to_bytes()?;
    if base_bytes[..240] != sb_bytes[..240] {
        return Err(format_err("sb_mac changed covered superblock prefix"));
    }
    sb.validate_offsets(file_len, slots.len() as u64)?;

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
    archive.extend_from_slice(slots);
    archive.extend_from_slice(&sb_bytes);
    archive.extend_from_slice(&sb_bytes);
    if archive.len() != total_len {
        return Err(format_err("archive length mismatch"));
    }
    Ok(archive)
}

// ---- M1 deterministic multi-file builder (M1-E03 §7) ----

pub const M1_GENERATOR: &str = "pakt-m1";
pub const M1_PAD_UNIT: u32 = 4096;
pub const M1_MAX_FRAME_RAW: u32 = 8 * 1024 * 1024;
/// PaktLZ FAST tier frame ceiling (E-M2-11): 4 MiB.
pub const M2_FAST_MAX_FRAME_RAW: u32 = 4 * 1024 * 1024;
pub const M1_MAX_DECODER_MEM_KIB: u32 = 24_576;
pub const M1_MAX_INPUT_TOTAL: usize = 32 * 1024 * 1024;
pub const M1_FILE_MODE: u16 = 0o644;
pub const M1_DIR_MODE: u16 = 0o755;

#[derive(Debug, Clone, Copy)]
pub struct M1PackEntry<'a> {
    pub path: &'a str,
    /// 1 = regular file, 2 = directory.
    pub kind: u8,
    pub data: &'a [u8],
    pub mode: u16,
    pub mtime_ns: i64,
}

#[derive(Debug, Clone, Copy)]
pub struct M1PackOptions {
    pub pad_unit: u32,
    pub max_frame_raw: u32,
    pub max_decoder_mem_kib: u32,
    pub name_policy: u8,
    pub codec: M1Codec,
    /// Pre-compression filter chain applied to data frames in header order.
    pub filters: FilterChain,
    /// Encoder speed/ratio profile for `0x11` frames (`Max` = legacy preset 6).
    pub xz_profile: XzProfile,
    /// Opt in to deterministic competition among supported frame encoders.
    pub compete: bool,
    /// Include per-file content hashes in the manifest (D-M2-09 default on).
    pub content_hash: bool,
}

impl Default for M1PackOptions {
    fn default() -> Self {
        Self {
            pad_unit: M1_PAD_UNIT,
            max_frame_raw: M1_MAX_FRAME_RAW,
            max_decoder_mem_kib: M1_MAX_DECODER_MEM_KIB,
            name_policy: NAME_POLICY_PORTABLE,
            codec: M1Codec::Store,
            filters: FilterChain::empty(),
            xz_profile: XzProfile::Max,
            compete: false,
            content_hash: true,
        }
    }
}

impl M1PackOptions {
    pub(crate) const fn tier_id(&self) -> u16 {
        if self.compete {
            2
        } else {
            self.codec.tier_id() as u16
        }
    }

    /// Apply the effective per-frame raw cap for modes whose frame limit is
    /// lower than the 8 MiB M1 default: experimental PaktLZ-HC frames cap at
    /// `PAKTLZ_HC_MAX_FRAME_RAW`, and competition frames cap at the 4 MiB
    /// PaktLZ FAST frame limit so PaktLZ remains eligible for every frame.
    pub(crate) fn with_effective_frame_cap(mut self) -> Self {
        if self.codec == M1Codec::PaktLzHc {
            self.max_frame_raw = self
                .max_frame_raw
                .min(crate::paktlz::PAKTLZ_HC_MAX_FRAME_RAW as u32);
        }
        if self.compete {
            self.max_frame_raw = self.max_frame_raw.min(M2_FAST_MAX_FRAME_RAW);
        }
        self
    }

    pub(crate) fn validate_competition(&self) -> Result<(), PaktError> {
        self.codec.validate_pack_mode(self.compete)?;
        if self.compete
            && (self.max_frame_raw > M1_MAX_FRAME_RAW
                || self.max_decoder_mem_kib != M1_MAX_DECODER_MEM_KIB)
        {
            return Err(format_err(
                "competition input requires max_frame_raw <= 8 MiB (effective compete frames are capped to 4 MiB) and the 24 MiB budget",
            ));
        }
        Ok(())
    }
}

pub struct M1PackInput<'a> {
    pub entries: &'a [M1PackEntry<'a>],
    pub created_ns: i64,
    pub uuid: [u8; 16],
    pub salt: [u8; 32],
    pub dek: &'a [u8; 32],
    pub secret: Secret<'a>,
}

pub(crate) fn encode_m1_frame(
    codec: M1Codec,
    raw: &[u8],
    max_frame_raw: u32,
    filters: FilterChain,
) -> Result<Vec<u8>, PaktError> {
    encode_m1_frame_with_dict(codec, raw, max_frame_raw, filters, None, 0)
}

pub(crate) fn encode_m1_frame_with_dict(
    codec: M1Codec,
    raw: &[u8],
    max_frame_raw: u32,
    filters: FilterChain,
    dict: Option<&[u8]>,
    dict_ref: u64,
) -> Result<Vec<u8>, PaktError> {
    encode_m1_frame_with_dict_profile(
        codec,
        raw,
        max_frame_raw,
        filters,
        dict,
        dict_ref,
        XzProfile::Max,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn encode_m1_frame_with_dict_profile(
    codec: M1Codec,
    raw: &[u8],
    max_frame_raw: u32,
    filters: FilterChain,
    dict: Option<&[u8]>,
    dict_ref: u64,
    xz_profile: XzProfile,
) -> Result<Vec<u8>, PaktError> {
    let mut filtered = if filters.is_empty() {
        None
    } else {
        Some(raw.to_vec())
    };
    if let Some(buffer) = filtered.as_mut() {
        pakt_filters::apply_chain(&filters, buffer)?;
    }
    let body_input = filtered.as_deref().unwrap_or(raw);
    let body =
        encode_frame_body_with_dict_profile(codec, body_input, max_frame_raw, dict, xz_profile)?;
    let raw_len = u64::try_from(raw.len()).map_err(|_| format_err("frame raw length overflow"))?;
    let body_len =
        u64::try_from(body.len()).map_err(|_| format_err("frame body length overflow"))?;
    let header = FrameHeader {
        codec_id: codec.codec_id(),
        filters,
        dict_ref,
        raw_len,
        body_len,
    };
    let mut hdr = [0u8; 32];
    let hdr_len = header.encode_m1(&mut hdr)?;
    let total = hdr_len
        .checked_add(body.len())
        .ok_or_else(|| format_err("encoded frame size overflow"))?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&hdr[..hdr_len]);
    out.extend_from_slice(&body);
    Ok(out)
}

pub(crate) fn padded_len(len: usize, pad: usize) -> Result<usize, PaktError> {
    len.checked_next_multiple_of(pad)
        .ok_or_else(|| format_err("brick plaintext padding overflow"))
}

#[derive(Clone, Copy)]
struct FrameCandidate {
    codec: M1Codec,
    filters: FilterChain,
}

impl FrameCandidate {
    fn cmp(self, size: usize, other: Self, other_size: usize) -> core::cmp::Ordering {
        size.cmp(&other_size)
            .then_with(|| self.codec.codec_id().cmp(&other.codec.codec_id()))
            .then_with(|| {
                self.filters
                    .as_slice()
                    .iter()
                    .map(|f| (f.id, f.param))
                    .cmp(other.filters.as_slice().iter().map(|f| (f.id, f.param)))
            })
    }
}

/// Prefix sample size for non-competing codec STORE pre-checks (64 KiB).
const NONCOMPETE_STORE_PROBE_U32: u32 = 64 * 1024;
const NONCOMPETE_STORE_PROBE_BYTES: usize = NONCOMPETE_STORE_PROBE_U32 as usize;

/// Non-competing PaktLZ prefix pre-check: frames no larger than 64 KiB always
/// go to full PaktLZ; larger frames are skipped straight to STORE only when
/// PaktLZ does not make the filtered 64 KiB prefix smaller than itself.
/// Probe errors are not treated as a skip so full encoding stays authoritative.
fn paktlz_probe_accepts(options: &M1PackOptions, raw: &[u8], dict: Option<&[u8]>) -> bool {
    if raw.len() <= NONCOMPETE_STORE_PROBE_BYTES {
        return true;
    }
    let mut sample = raw[..NONCOMPETE_STORE_PROBE_BYTES].to_vec();
    if pakt_filters::apply_chain(&options.filters, &mut sample).is_err() {
        return true;
    }
    match encode_frame_body_with_dict(M1Codec::PaktLz, &sample, NONCOMPETE_STORE_PROBE_U32, dict) {
        Ok(body) => body.len() < sample.len(),
        Err(_) => true,
    }
}

/// Non-competing XZ prefix pre-check with the same 64 KiB rule as PaktLZ:
/// frames no larger than 64 KiB always go to full XZ; larger frames are
/// skipped straight to STORE only when the filtered 64 KiB XZ body is not
/// strictly smaller than the sample itself. The sample uses a 64 KiB XZ
/// dictionary (via `max_frame_raw`) and the caller-selected `xz_profile`.
/// Probe errors are not treated as a skip so full encoding stays authoritative.
fn xz_probe_accepts(options: &M1PackOptions, raw: &[u8]) -> bool {
    if raw.len() <= NONCOMPETE_STORE_PROBE_BYTES {
        return true;
    }
    let mut sample = raw[..NONCOMPETE_STORE_PROBE_BYTES].to_vec();
    if pakt_filters::apply_chain(&options.filters, &mut sample).is_err() {
        return true;
    }
    match encode_frame_body_with_dict_profile(
        M1Codec::Xz,
        &sample,
        NONCOMPETE_STORE_PROBE_U32,
        None,
        options.xz_profile,
    ) {
        Ok(body) => body.len() < sample.len(),
        Err(_) => true,
    }
}

/// PaktLZ is kept only when its complete encoded frame is strictly smaller
/// than the STORE frame for the same input bytes; ties go to STORE.
fn prefer_paktlz_over_store(paktlz_frame_len: usize, store_frame_len: usize) -> bool {
    paktlz_frame_len < store_frame_len
}

/// XZ is kept only when its complete encoded frame is strictly smaller than
/// the unfiltered STORE frame for the same raw input bytes; ties go to STORE.
fn prefer_xz_over_store(xz_frame_len: usize, store_frame_len: usize) -> bool {
    xz_frame_len < store_frame_len
}

/// Exact encoded byte length of the STORE candidate frame without allocating
/// or copying `raw`. For STORE the body is the input bytes (`body_len == raw_len`,
/// enforced by `encode_m1`) and `FrameHeader::store` matches the STORE candidate
/// fields (empty filters, `dict_ref = 0`).
fn store_frame_encoded_len(raw_len: usize) -> Result<usize, PaktError> {
    let raw_len_u64 =
        u64::try_from(raw_len).map_err(|_| format_err("frame raw length overflow"))?;
    let header = FrameHeader::store(raw_len_u64);
    let mut hdr = [0u8; 32];
    let hdr_len = header.encode_m1(&mut hdr)?;
    hdr_len
        .checked_add(raw_len)
        .ok_or_else(|| format_err("encoded frame size overflow"))
}

pub(crate) fn encode_data_frame(
    options: &M1PackOptions,
    raw: &[u8],
    dict: Option<&[u8]>,
    dict_ref: u64,
    max_brick_plain: usize,
) -> Result<Vec<u8>, PaktError> {
    let encode = |candidate: FrameCandidate, bytes: &[u8]| {
        let (dict, dict_ref) = if candidate.codec == options.codec {
            (dict, dict_ref)
        } else {
            (None, 0)
        };
        encode_m1_frame_with_dict_profile(
            candidate.codec,
            bytes,
            options.max_frame_raw,
            candidate.filters,
            dict,
            dict_ref,
            options.xz_profile,
        )
    };
    let selected = FrameCandidate {
        codec: options.codec,
        filters: options.filters,
    };
    let store = FrameCandidate {
        codec: M1Codec::Store,
        filters: FilterChain::empty(),
    };
    if !options.compete {
        // Only data frames larger than 64 KiB opt into PaktLZ/XZ probe /
        // STORE fallback. Smaller frames (small files, tail fragments, tiny
        // solid groups) keep byte-identical legacy output.
        if selected.codec == M1Codec::PaktLz && raw.len() > NONCOMPETE_STORE_PROBE_BYTES {
            if !paktlz_probe_accepts(options, raw, dict) {
                return encode(store, raw);
            }
            let paktlz_frame = encode(selected, raw)?;
            let store_frame_len = store_frame_encoded_len(raw.len())?;
            return if prefer_paktlz_over_store(paktlz_frame.len(), store_frame_len) {
                Ok(paktlz_frame)
            } else {
                encode(store, raw)
            };
        }
        if selected.codec == M1Codec::Xz && raw.len() > NONCOMPETE_STORE_PROBE_BYTES {
            if !xz_probe_accepts(options, raw) {
                return encode(store, raw);
            }
            let xz_frame = encode(selected, raw)?;
            let store_frame_len = store_frame_encoded_len(raw.len())?;
            return if prefer_xz_over_store(xz_frame.len(), store_frame_len) {
                Ok(xz_frame)
            } else {
                encode(store, raw)
            };
        }
        return encode(selected, raw);
    }
    const SAMPLE: usize = 64 * 1024;
    let mut candidates = Vec::new();
    for codec in [M1Codec::Store, M1Codec::PaktLz, M1Codec::Zstd, M1Codec::Xz] {
        if codec == M1Codec::PaktLz && raw.len() > M2_FAST_MAX_FRAME_RAW as usize {
            continue;
        }
        candidates.push(FrameCandidate {
            codec,
            filters: FilterChain::empty(),
        });
        if !options.filters.as_slice().is_empty() {
            candidates.push(FrameCandidate {
                codec,
                filters: options.filters,
            });
        }
    }
    if raw.len() > SAMPLE {
        let mut ranked = Vec::new();
        for c in candidates.into_iter().filter(|c| c.codec != M1Codec::Store) {
            let size = if c.codec == M1Codec::Xz {
                // XZ ignores dictionaries here; cap its sample dictionary to
                // the 64 KiB sample length instead of allocating the full
                // frame dictionary for every probe.
                encode_m1_frame_with_dict_profile(
                    c.codec,
                    &raw[..SAMPLE],
                    SAMPLE as u32,
                    c.filters,
                    None,
                    0,
                    options.xz_profile,
                )?
                .len()
            } else {
                encode(c, &raw[..SAMPLE])?.len()
            };
            ranked.push((c, size));
        }
        // Fast exit for incompressible large frames: when no non-STORE
        // candidate even beats the STORE sample frame on the 64 KiB prefix,
        // skip every whole-frame candidate encode and use STORE directly.
        // Ties go to STORE, matching the full-frame ordering rule.
        let store_sample_len = store_frame_encoded_len(SAMPLE)?;
        if ranked.iter().all(|(_, size)| *size >= store_sample_len) {
            candidates = vec![store];
        } else {
            ranked.sort_by(|(a, a_size), (b, b_size)| a.cmp(*a_size, *b, *b_size));
            candidates = std::iter::once(store)
                .chain(ranked.into_iter().take(2).map(|(c, _)| c))
                .collect();
        }
    }
    let mut best: Option<(FrameCandidate, Vec<u8>)> = None;
    let dict_table_bytes = dict.map_or(0, <[u8]>::len);
    let limit_kib = u64::from(effective_mem_limit(options.max_decoder_mem_kib));
    for c in candidates {
        let frame = match encode(c, raw) {
            Ok(frame) => frame,
            Err(error) if error.code == ErrorCode::LocalBudget => continue,
            Err(error) => return Err(error),
        };
        if padded_len(frame.len(), options.pad_unit as usize)? > max_brick_plain {
            continue;
        }
        let need_kib = brick_mem_need_kib_for_encoded_frames(
            std::iter::once(frame.as_slice()),
            options.pad_unit,
            options.max_frame_raw,
            dict,
            dict_table_bytes,
        )?;
        if need_kib > limit_kib {
            continue;
        }
        if best
            .as_ref()
            .is_none_or(|(b, bytes)| c.cmp(frame.len(), *b, bytes.len()).is_lt())
        {
            // In competition an encoder can produce a smaller stream that the
            // current reader or its budget cannot accept (e.g. a dictionary
            // stream). Only select candidates that round-trip through it.
            let (header, head_len) =
                FrameHeader::decode_m1_with_dict(&frame, options.max_frame_raw.into())?;
            let decode_dict = if header.dict_ref != 0 { dict } else { None };
            let Ok(mut decoded) = crate::codec::decode_frame_body_with_dict(
                header.codec_id,
                header.raw_len,
                &frame[head_len..],
                decode_dict,
                options.max_decoder_mem_kib,
            ) else {
                continue;
            };
            pakt_filters::invert_chain(&c.filters, &mut decoded)?;
            if decoded != raw {
                continue;
            }
            best = Some((c, frame));
        }
    }
    best.map(|(_, bytes)| bytes)
        .ok_or_else(|| err(ErrorCode::Quota, "no competing frame fits a brick"))
}

pub(crate) fn build_m1_brick_plaintext(
    frames: &[Vec<u8>],
    pad: usize,
) -> Result<Vec<u8>, PaktError> {
    if frames.is_empty() {
        return Err(err(
            ErrorCode::Frame,
            "brick must contain at least one frame",
        ));
    }
    let mut total = 0usize;
    for frame in frames {
        if frame.is_empty() {
            return Err(err(ErrorCode::Frame, "encoded frame must not be empty"));
        }
        total = total
            .checked_add(frame.len())
            .ok_or_else(|| format_err("brick plaintext size overflow"))?;
    }
    let padded = padded_len(total, pad)?;
    let mut out = Vec::with_capacity(padded);
    for frame in frames {
        out.extend_from_slice(frame);
    }
    out.resize(padded, 0);
    Ok(out)
}

pub fn build_m1_archive(input: &M1PackInput<'_>) -> Result<Vec<u8>, PaktError> {
    build_m1_archive_with_options(input, &M1PackOptions::default())
}

pub fn build_m1_archive_with_options(
    input: &M1PackInput<'_>,
    options: &M1PackOptions,
) -> Result<Vec<u8>, PaktError> {
    options.validate_competition()?;
    if !PAD_UNITS.contains(&options.pad_unit) {
        return Err(format_err("pad_unit is not an allowed power of two"));
    }
    if options.max_frame_raw == 0 || options.max_frame_raw > MAX_FRAME_RAW {
        return Err(format_err("max_frame_raw out of range"));
    }
    let options = &options.with_effective_frame_cap();
    if options.max_decoder_mem_kib == 0 || options.max_decoder_mem_kib > M1_MAX_DECODER_MEM_KIB {
        return Err(format_err("max_decoder_mem_kib out of builder range"));
    }
    if options.name_policy > NAME_POLICY_PORTABLE {
        return Err(format_err("name_policy must be 0 or 1"));
    }
    let pad = usize::try_from(options.pad_unit).map_err(|_| format_err("pad_unit overflow"))?;
    let max_raw =
        usize::try_from(options.max_frame_raw).map_err(|_| format_err("max_frame_raw overflow"))?;
    let max_raw_u64 = u64::from(options.max_frame_raw);

    let mut ordered: Vec<&M1PackEntry<'_>> = input.entries.iter().collect();
    ordered.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    let paths: Vec<&[u8]> = ordered.iter().map(|entry| entry.path.as_bytes()).collect();
    let kinds: Vec<u8> = ordered.iter().map(|entry| entry.kind).collect();
    validate_tree_paths(&paths, &kinds, options.name_policy)?;

    let mut total_input = 0usize;
    for entry in &ordered {
        if entry.kind != 1 && entry.kind != 2 {
            return Err(format_err("unsupported archive entry kind"));
        }
        if entry.kind == 2 {
            if !entry.data.is_empty() {
                return Err(format_err("directory entry must not carry data"));
            }
        } else {
            total_input = total_input
                .checked_add(entry.data.len())
                .ok_or_else(|| err(ErrorCode::Quota, "input size overflow"))?;
        }
    }
    if total_input > M1_MAX_INPUT_TOTAL {
        return Err(err(
            ErrorCode::Quota,
            "input exceeds M1-S2 32 MiB total limit",
        ));
    }

    let zero_dek = Zeroizing::new([0u8; 32]);
    let SecretMaterial {
        dek: dek_ref,
        sb_flags,
        slots,
        key_slot_count,
    } = secret_material(
        &input.secret,
        input.dek,
        &input.salt,
        &zero_dek,
        DEFAULT_ARGON2,
    )?;
    let file_hash_key = if options.content_hash {
        Some(Zeroizing::new(derive::file_hash_key(dek_ref)?))
    } else {
        None
    };
    let hashes: Vec<_> = ordered
        .iter()
        .map(|entry| {
            if entry.kind == 1 {
                file_hash_key
                    .as_ref()
                    .map(|key| keyed_hash(key, entry.data))
            } else {
                None
            }
        })
        .collect();
    let mut file_entries: Vec<FileEntry<'_>> = Vec::with_capacity(ordered.len());
    for (entry, content_hash) in ordered.iter().zip(&hashes) {
        let size = if entry.kind == 1 {
            u64::try_from(entry.data.len()).map_err(|_| format_err("file size overflow"))?
        } else {
            0
        };
        file_entries.push(FileEntry {
            kind: entry.kind,
            path: entry.path,
            mode: entry.mode,
            mtime_ns: entry.mtime_ns,
            size,
            flags: u8::from(content_hash.is_some()),
            content_hash: content_hash.as_ref(),
        });
    }

    let mut data_bricks: Vec<Vec<Vec<u8>>> = Vec::new();
    let mut current_frames: Vec<Vec<u8>> = Vec::new();
    let mut current_raw = 0u64;
    let mut current_plain = 0usize;
    let mut extents: Vec<Extent> = Vec::new();
    let max_brick_plain = usize::try_from(MAX_BRICK_STORED - 16)
        .map_err(|_| format_err("brick size cap overflow"))?;

    for (entry_index, entry) in ordered.iter().enumerate() {
        if entry.kind != 1 {
            continue;
        }
        let entry_index_u64 =
            u64::try_from(entry_index).map_err(|_| format_err("entry index overflow"))?;
        for chunk in entry.data.chunks(max_raw) {
            let chunk_len =
                u64::try_from(chunk.len()).map_err(|_| format_err("chunk length overflow"))?;
            let encoded_frame = encode_data_frame(options, chunk, None, 0, max_brick_plain)?;
            let frame_plain = encoded_frame.len();

            let candidate_raw = current_raw
                .checked_add(chunk_len)
                .ok_or_else(|| format_err("brick raw length overflow"))?;
            let candidate_plain = current_plain
                .checked_add(frame_plain)
                .ok_or_else(|| format_err("brick plaintext size overflow"))?;
            let candidate_padded = padded_len(candidate_plain, pad)?;
            let mut candidate_need = brick_mem_need_kib_for_encoded_frames(
                current_frames
                    .iter()
                    .map(Vec::as_slice)
                    .chain(std::iter::once(encoded_frame.as_slice())),
                options.pad_unit,
                options.max_frame_raw,
                None,
                0,
            )?;
            let limit_kib = u64::from(effective_mem_limit(options.max_decoder_mem_kib));
            if (candidate_raw > max_raw_u64
                || candidate_padded > max_brick_plain
                || candidate_need > limit_kib)
                && !current_frames.is_empty()
            {
                data_bricks.push(std::mem::take(&mut current_frames));
                current_raw = 0;
                current_plain = 0;
                candidate_need = brick_mem_need_kib_for_encoded_frames(
                    std::iter::once(encoded_frame.as_slice()),
                    options.pad_unit,
                    options.max_frame_raw,
                    None,
                    0,
                )?;
            }

            let candidate_raw = current_raw
                .checked_add(chunk_len)
                .ok_or_else(|| format_err("brick raw length overflow"))?;
            let candidate_plain = current_plain
                .checked_add(frame_plain)
                .ok_or_else(|| format_err("brick plaintext size overflow"))?;
            if candidate_raw > max_raw_u64 {
                return Err(err(ErrorCode::Frame, "single frame exceeds max_frame_raw"));
            }
            let candidate_padded = padded_len(candidate_plain, pad)?;
            if candidate_padded > max_brick_plain {
                return Err(err(
                    ErrorCode::Quota,
                    "brick plaintext exceeds MAX_BRICK_STORED",
                ));
            }
            if candidate_need > limit_kib {
                return Err(err(
                    ErrorCode::LocalBudget,
                    "encoded brick exceeds declared decoder budget",
                ));
            }
            let brick_index =
                u64::try_from(data_bricks.len()).map_err(|_| format_err("brick index overflow"))?;
            extents.push(Extent {
                entry_index: entry_index_u64,
                brick_index,
                raw_offset: current_raw,
                length: chunk_len,
            });
            current_frames.push(encoded_frame);
            current_raw = candidate_raw;
            current_plain = candidate_plain;
        }
    }
    if !current_frames.is_empty() {
        data_bricks.push(current_frames);
    }

    let meta = Meta {
        archive_uuid: input.uuid,
        created_ns: input.created_ns,
        generator: M1_GENERATOR,
        tier_id: options.tier_id(),
        pad_unit: options.pad_unit,
        max_decoder_mem_kib: options.max_decoder_mem_kib,
        cover_ratio_bp: 0,
        dedupe_id: 0,
        name_policy: options.name_policy,
    };
    let path_total: usize = ordered
        .iter()
        .try_fold(0usize, |acc, entry| acc.checked_add(entry.path.len()))
        .ok_or_else(|| err(ErrorCode::Quota, "manifest path total overflow"))?;
    let cap = 2048usize
        .saturating_add(path_total)
        .saturating_add(ordered.len().saturating_mul(64))
        .saturating_add(extents.len().saturating_mul(48));
    let mut manifest = vec![0u8; cap];
    let written = encode_manifest_min(&meta, &file_entries, &extents, &mut manifest)?;
    manifest.truncate(written);

    let manifest_chunks: Vec<&[u8]> = manifest.chunks(max_raw).collect();
    if manifest_chunks.is_empty() {
        return Err(format_err("manifest must not be empty"));
    }
    let manifest_brick_count = u32::try_from(manifest_chunks.len())
        .map_err(|_| err(ErrorCode::Quota, "manifest brick count overflow"))?;
    let manifest_brick = u64::try_from(data_bricks.len())
        .map_err(|_| format_err("manifest brick index overflow"))?;

    let mut brick_plaintexts: Vec<Vec<u8>> =
        Vec::with_capacity(data_bricks.len() + manifest_chunks.len());
    for frames in &data_bricks {
        brick_plaintexts.push(build_m1_brick_plaintext(frames, pad)?);
    }
    let manifest_limit_kib = u64::from(effective_mem_limit(options.max_decoder_mem_kib));
    for chunk in &manifest_chunks {
        let frame = encode_m1_frame(
            M1Codec::Store,
            chunk,
            options.max_frame_raw,
            FilterChain::empty(),
        )?;
        let need_kib = brick_mem_need_kib_for_encoded_frames(
            std::iter::once(frame.as_slice()),
            options.pad_unit,
            options.max_frame_raw,
            None,
            0,
        )?;
        if need_kib > manifest_limit_kib {
            return Err(err(
                ErrorCode::LocalBudget,
                "manifest brick exceeds declared decoder budget",
            ));
        }
        brick_plaintexts.push(build_m1_brick_plaintext(&[frame], pad)?);
    }

    let mut sealed = Vec::with_capacity(brick_plaintexts.len());
    for (idx, plaintext) in brick_plaintexts.iter().enumerate() {
        let index = u64::try_from(idx).map_err(|_| format_err("brick index overflow"))?;
        sealed.push(seal_brick(dek_ref, index, 0, plaintext)?);
    }
    finalize_archive(
        &sealed,
        manifest_brick,
        manifest_brick_count,
        options.pad_unit,
        options.max_decoder_mem_kib,
        options.max_frame_raw,
        sb_flags,
        &slots,
        key_slot_count,
        dek_ref,
    )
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

fn verify_and_open_dict_source<S: BrickSource + ?Sized>(
    source: &S,
    file_len: u64,
    secret: Secret<'_>,
    expect_root: Option<[u8; 32]>,
) -> Result<VerifiedArchive, PaktError> {
    let summary = crate::stream::verify_archive_source_full(source, file_len, secret, expect_root)?;
    let reader = crate::stream::ArchiveReader::open(source, file_len, secret)?;
    let metas = reader.entries().to_vec();
    let mut entries = Vec::with_capacity(metas.len());
    for (idx, meta) in metas.iter().enumerate() {
        let data = if meta.kind == 1 {
            let mut bytes = Vec::new();
            reader.stream_file(idx, &mut bytes).map_err(|e| match e {
                crate::stream::StreamError::Pakt(err) => err,
                crate::stream::StreamError::Io(_) => {
                    err(ErrorCode::Format, "streaming extract I/O failed")
                }
            })?;
            bytes
        } else {
            Vec::new()
        };
        entries.push(VerifiedEntry {
            path: meta.path.clone(),
            kind: meta.kind,
            size: meta.size,
            mode: meta.mode,
            mtime_ns: meta.mtime_ns,
            data,
        });
    }
    let first_file = entries.iter().find(|entry| entry.kind == 1);
    Ok(VerifiedArchive {
        file_name: first_file.map(|e| e.path.clone()).unwrap_or_default(),
        file_size: first_file.map(|e| e.size).unwrap_or(0),
        file_mode: first_file.map(|e| e.mode).unwrap_or(0),
        file_mtime_ns: first_file.map(|e| e.mtime_ns).unwrap_or(0),
        entries,
        name_policy: reader.name_policy(),
        merkle_root: summary.merkle_root,
        used_mirror: summary.used_mirror,
        superblock: summary.superblock,
    })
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

    if sb.flags & SB_FLAG_FEC != 0 {
        // FEC archives (including full-stream Merkle/parity_mac checks and
        // PARITY brick streaming) go through the streaming verifier; the
        // legacy single-file path below stays byte-for-byte unchanged.
        return verify_and_open_dict_source(source, file_len, secret, expect_root);
    }
    validate_generation_chain(source, &sb)?;

    let superblock_offset = file_len - SUPERBLOCK_TAIL_LEN as u64;
    let signed = sb.flags & SB_FLAG_SIGNED != 0;
    let region_end = if signed {
        sb.signature_offset
    } else {
        superblock_offset
    };
    if sb.key_slots_offset > region_end || region_end > superblock_offset {
        return Err(format_err("key slots offset points past superblock"));
    }
    let slot_region_len_u64 = region_end - sb.key_slots_offset;
    sb.validate_offsets(file_len, slot_region_len_u64)?;
    let slot_region_len = to_usize(slot_region_len_u64, "key slot region overflow")?;
    let mut slot_region = vec![0u8; slot_region_len];
    source.read_at(sb.key_slots_offset, &mut slot_region)?;
    if slot_region.len() < KEYSLOT_FIXED_LEN {
        return Err(err(ErrorCode::Truncated, "key slot region truncated"));
    }
    let (dek, plain_only) = unlock_slots(&slot_region, sb.key_slot_count, &secret)?;

    let _signature_fingerprint =
        crate::signature::verify_signed_superblock(source, &sb, sb_bytes, superblock_offset)?;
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
    if plain_flag != plain_only {
        return Err(format_err("plaintext flag and key slot kind disagree"));
    }

    let _validated_entries = validate_static_directory(&sb, file_len, &brick_dir)?;

    let brick_count = to_usize(sb.total_bricks, "total_bricks overflow")?;
    let pad_unit = to_usize(u64::from(sb.pad_unit), "pad_unit overflow")?;
    let manifest_count = to_usize(
        u64::from(sb.manifest_brick_count),
        "manifest_brick_count overflow",
    )?;
    let manifest_end = sb
        .manifest_brick
        .checked_add(u64::from(sb.manifest_brick_count))
        .ok_or_else(|| format_err("manifest brick range overflow"))?;
    // M2-S5: archives with shared dictionaries or solid groups need their
    // dictionary table before data bricks can be decoded. Delegate those to
    // the streaming verifier (which loads DICTS first and checks SOLID
    // cross-table invariants), keeping M0/M1 no-dict paths unchanged.
    let probe_manifest_raw = read_manifest_bytes(source, &sb, &dek)?;
    let probe_manifest = decode_manifest(&probe_manifest_raw)?;
    if !probe_manifest.dicts.is_empty() || !probe_manifest.solid_groups.is_empty() {
        return verify_and_open_dict_source(source, file_len, secret, expect_root);
    }

    let mut bricks: Vec<OpenedBrick> = Vec::with_capacity(brick_count);
    let mut leaves = Vec::with_capacity(brick_count);
    for i in 0..sb.total_bricks {
        let (handle, payload) = read_brick_budgeted(source, &sb, i, 0)?;
        leaves.push(leaf_hash(&handle.header, &payload)?);
        let opened = open_brick(&dek, &handle.header, &payload)?;
        drop(payload);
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
        let is_manifest = i >= sb.manifest_brick && i < manifest_end;
        if is_manifest {
            let logical = decode_single_frame_raw(&opened, &sb)?;
            let raw_len_u64 = u64::try_from(logical.len())
                .map_err(|_| format_err("manifest frame length overflow"))?;
            bricks.push(OpenedBrick {
                logical,
                frames: vec![FrameSpan {
                    raw_start: 0,
                    raw_len: raw_len_u64,
                }],
            });
        } else {
            let parsed = parse_brick_frames(&opened, &sb)?;
            bricks.push(OpenedBrick {
                logical: parsed.logical,
                frames: parsed.frames,
            });
        }
    }
    let root = merkle_root(&leaves)?;
    if root != sb.merkle_root {
        return Err(err(ErrorCode::Merkle, "Merkle root mismatch"));
    }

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
        if brick.frames.len() != 1 {
            return Err(format_err("manifest brick must contain exactly one frame"));
        }
        manifest_slices.push(&brick.logical);
    }
    let manifest_raw = assemble_manifest_slices(&manifest_slices, &sb)?;
    let view = decode_manifest(&manifest_raw)?;
    if view.meta.pad_unit != sb.pad_unit || view.meta.max_decoder_mem_kib != sb.max_decoder_mem_kib
    {
        return Err(format_err("manifest META fields disagree with superblock"));
    }
    if view.meta.name_policy > NAME_POLICY_PORTABLE {
        return Err(format_err("name_policy must be 0 or 1"));
    }

    let mut files_meta: Vec<ManifestFile> = Vec::new();
    for item in view.files.iter() {
        let file = item?;
        if file.kind != 1 && file.kind != 2 {
            return Err(format_err("unsupported file entry kind"));
        }
        if file.kind == 2 && file.size != 0 {
            return Err(format_err("directory entry size must be zero"));
        }
        if file.kind == 2 && file.content_hash.is_some() {
            return Err(format_err("directory entry must not carry a content hash"));
        }
        files_meta.push(ManifestFile {
            kind: file.kind,
            path: file.path.to_owned(),
            mode: file.mode,
            mtime_ns: file.mtime_ns,
            size: file.size,
            content_hash: file.content_hash.copied(),
        });
    }
    validate_manifest_paths(&files_meta, view.meta.name_policy)?;

    let mut extents_by_file: Vec<Vec<Extent>> = vec![Vec::new(); files_meta.len()];
    let mut ranges: Vec<(u64, u64, u64)> = Vec::new();
    for item in view.extents.iter() {
        let extent = item?;
        if extent.length == 0 {
            return Err(format_err("extent length must be non-zero"));
        }
        let entry_index = to_usize(extent.entry_index, "extent entry_index overflow")?;
        if entry_index >= files_meta.len() {
            return Err(format_err("extent entry_index out of range"));
        }
        if extent.brick_index >= sb.total_bricks
            || (extent.brick_index >= sb.manifest_brick && extent.brick_index < manifest_end)
        {
            return Err(format_err(
                "extent must not reference a manifest or out-of-range brick",
            ));
        }
        let brick_index = to_usize(extent.brick_index, "extent brick index overflow")?;
        let brick = bricks
            .get(brick_index)
            .ok_or_else(|| format_err("extent defines a missing brick"))?;
        let end = extent
            .raw_offset
            .checked_add(extent.length)
            .ok_or_else(|| format_err("extent range overflow"))?;
        let logical_len = u64::try_from(brick.logical.len())
            .map_err(|_| format_err("brick logical length overflow"))?;
        if end > logical_len {
            return Err(format_err("extent exceeds brick logical byte stream"));
        }
        let inside_one_frame = brick.frames.iter().any(|frame| {
            let Some(frame_end) = frame.raw_start.checked_add(frame.raw_len) else {
                return false;
            };
            extent.raw_offset >= frame.raw_start
                && extent.raw_offset < frame_end
                && end <= frame_end
        });
        if !inside_one_frame {
            return Err(format_err("extent must lie entirely within one frame"));
        }
        extents_by_file[entry_index].push(extent);
        ranges.push((extent.brick_index, extent.raw_offset, end));
    }

    ranges.sort_unstable_by_key(|&(brick, start, _)| (brick, start));
    for pair in ranges.windows(2) {
        if pair[0].0 == pair[1].0 && pair[1].1 < pair[0].2 {
            return Err(format_err("extents overlap within a brick"));
        }
    }

    let any_hash = files_meta
        .iter()
        .any(|file| file.kind == 1 && file.content_hash.is_some());
    let mut fh_key = if any_hash {
        Some(derive::file_hash_key(&dek)?)
    } else {
        None
    };
    let mut entries = Vec::with_capacity(files_meta.len());
    for (entry_index, file) in files_meta.iter().enumerate() {
        let extents = &extents_by_file[entry_index];
        if file.kind == 2 {
            if !extents.is_empty() {
                return Err(format_err("directory entry must have zero extents"));
            }
            entries.push(VerifiedEntry {
                path: file.path.clone(),
                kind: file.kind,
                size: file.size,
                mode: file.mode,
                mtime_ns: file.mtime_ns,
                data: Vec::new(),
            });
            continue;
        }
        let mut sum = 0u64;
        for extent in extents {
            sum = sum
                .checked_add(extent.length)
                .ok_or_else(|| format_err("file extent length overflow"))?;
        }
        if sum != file.size {
            return Err(format_err("file extents length sum does not equal size"));
        }
        if file.size == 0 && !extents.is_empty() {
            return Err(format_err("zero-byte file must have zero extents"));
        }
        let capacity = to_usize(file.size, "file size overflow")?;
        let mut data = Vec::with_capacity(capacity);
        for extent in extents {
            let brick_index = to_usize(extent.brick_index, "extent brick index overflow")?;
            let brick = bricks
                .get(brick_index)
                .ok_or_else(|| format_err("extent defines a missing brick"))?;
            let start = to_usize(extent.raw_offset, "extent raw_offset overflow")?;
            let end = to_usize(extent.raw_offset + extent.length, "extent end overflow")?;
            let slice = brick
                .logical
                .get(start..end)
                .ok_or_else(|| format_err("extent slice out of range"))?;
            data.extend_from_slice(slice);
        }
        if data.len() as u64 != file.size {
            return Err(format_err("assembled file size mismatch"));
        }
        if let Some(expected_hash) = file.content_hash {
            let key = fh_key
                .as_ref()
                .ok_or_else(|| format_err("file hash key missing"))?;
            let calculated = keyed_hash(key, &data);
            if calculated != expected_hash {
                return Err(err(ErrorCode::HashMismatch, "file content hash mismatch"));
            }
        }
        entries.push(VerifiedEntry {
            path: file.path.clone(),
            kind: file.kind,
            size: file.size,
            mode: file.mode,
            mtime_ns: file.mtime_ns,
            data,
        });
    }
    if let Some(mut key) = fh_key.take() {
        zeroize::Zeroize::zeroize(&mut key);
    }
    drop(bricks);

    if let Some(expected) = expect_root {
        if expected != root {
            return Err(err(
                ErrorCode::Merkle,
                "Merkle root does not match --expect-root",
            ));
        }
    }

    let first_file = entries.iter().find(|entry| entry.kind == 1);
    let (file_name, file_size, file_mode, file_mtime_ns) = match first_file {
        Some(file) => (file.path.clone(), file.size, file.mode, file.mtime_ns),
        None => (String::new(), 0, 0, 0),
    };
    Ok(VerifiedArchive {
        entries,
        file_name,
        file_size,
        file_mode,
        file_mtime_ns,
        name_policy: view.meta.name_policy,
        merkle_root: root,
        used_mirror,
        superblock: sb,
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
        build_custom_m1_archive, build_generation2_empty_archive, build_m1_fixture,
        v1_archive_bytes, v1_manifest_bytes, v1_merkle_root_hex, v1_sha256_hex,
    };
    use pakt_spec::crc32c::crc32c;
    use pakt_spec::frame::FilterSpec;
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
    fn default_password_kdf_matches_desktop_target_profile() {
        let dek = [0u8; 32];
        let zero = [0u8; 32];
        let salt = [0x5au8; 32];
        let material = secret_material(
            &Secret::Password("default-kdf-check"),
            &dek,
            &salt,
            &zero,
            DEFAULT_ARGON2,
        )
        .unwrap();
        let (slot, used) = KeySlot::decode(&material.slots).unwrap();
        assert_eq!(used, material.slots.len());
        assert_eq!(
            (slot.argon2_m_kib, slot.argon2_t, slot.argon2_p),
            (262_144, 4, 2)
        );
    }

    #[test]
    fn empty_file_uses_one_brick_manifest_only_archive() {
        for password_mode in [false, true] {
            let input = fixed_input(
                "empty.bin",
                b"",
                if password_mode {
                    Secret::Password("pakt-test-password")
                } else {
                    Secret::Plaintext
                },
            );
            let bytes = build_archive(&input).unwrap();
            let verified = verify_and_open(
                &bytes,
                if password_mode {
                    Secret::Password("pakt-test-password")
                } else {
                    Secret::Plaintext
                },
                None,
            )
            .unwrap();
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

    fn m1_entry<'a>(path: &'a str, kind: u8, data: &'a [u8], mtime_ns: i64) -> M1PackEntry<'a> {
        M1PackEntry {
            path,
            kind,
            data,
            mode: if kind == 2 { M1_DIR_MODE } else { M1_FILE_MODE },
            mtime_ns,
        }
    }

    fn m1_options(max_frame_raw: u32) -> M1PackOptions {
        M1PackOptions {
            pad_unit: M1_PAD_UNIT,
            max_frame_raw,
            max_decoder_mem_kib: M1_MAX_DECODER_MEM_KIB,
            name_policy: NAME_POLICY_PORTABLE,
            codec: M1Codec::Store,
            filters: FilterChain::empty(),
            xz_profile: XzProfile::Max,
            compete: false,
            content_hash: false,
        }
    }

    fn m1_input<'a>(entries: &'a [M1PackEntry<'a>], secret: Secret<'a>) -> M1PackInput<'a> {
        M1PackInput {
            entries,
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

    fn custom_meta(pad_unit: u32) -> Meta<'static> {
        Meta {
            archive_uuid: UUID_VEC,
            created_ns: TS,
            generator: M1_GENERATOR,
            tier_id: 0,
            pad_unit,
            max_decoder_mem_kib: M1_MAX_DECODER_MEM_KIB,
            cover_ratio_bp: 0,
            dedupe_id: 0,
            name_policy: NAME_POLICY_PORTABLE,
        }
    }

    fn custom_file<'a>(path: &'a str, kind: u8, size: u64) -> FileEntry<'a> {
        FileEntry {
            kind,
            path,
            mode: if kind == 2 { M1_DIR_MODE } else { M1_FILE_MODE },
            mtime_ns: TS,
            size,
            flags: 0,
            content_hash: None,
        }
    }

    fn verify_custom_with_extents(
        files: &[FileEntry<'_>],
        extents: &[Extent],
        data_bricks: &[Vec<Vec<u8>>],
    ) -> Result<VerifiedArchive, PaktError> {
        let meta = custom_meta(M1_PAD_UNIT);
        let archive =
            build_custom_m1_archive(&meta, files, extents, data_bricks, 512, M1_PAD_UNIT)?;
        verify_and_open(&archive, Secret::Plaintext, None)
    }

    #[test]
    fn default_options_write_content_hash_and_opt_out_preserves_legacy_flags() {
        assert!(M1PackOptions::default().content_hash);
        let payload = b"hashed default";
        let empty: &[u8] = b"";
        let entries = [
            m1_entry("a.txt", 1, payload, TS),
            m1_entry("empty.bin", 1, empty, TS),
            m1_entry("sub", 2, empty, TS),
        ];
        let input = m1_input(&entries, Secret::Plaintext);
        for (content_hash, expect_hashes) in [(true, true), (false, false)] {
            let options = M1PackOptions {
                max_frame_raw: 256,
                content_hash,
                ..M1PackOptions::default()
            };
            let bytes = build_m1_archive_with_options(&input, &options).expect("build archive");
            verify_and_open(&bytes, Secret::Plaintext, None).expect("verify archive");
            let source = crate::source::MemorySource::new(&bytes);
            let reader =
                crate::stream::ArchiveReader::open(&source, bytes.len() as u64, Secret::Plaintext)
                    .expect("open archive reader");
            for entry in reader.entries() {
                assert_eq!(
                    entry.content_hash.is_some(),
                    expect_hashes && entry.kind == 1,
                    "path={} content_hash={content_hash}",
                    entry.path
                );
            }
        }
    }

    #[test]
    fn m1_file_content_hash_matches_and_mismatch_are_enforced() {
        let data = b"hello";
        let mut key = derive::file_hash_key(&DEK_ZERO).expect("derive file hash key");
        let correct_hash = keyed_hash(&key, data);
        key.fill(0);

        let meta = custom_meta(M1_PAD_UNIT);
        let extents = [Extent {
            entry_index: 0,
            brick_index: 0,
            raw_offset: 0,
            length: data.len() as u64,
        }];
        let data_bricks = vec![vec![data.to_vec()]];
        let build = |content_hash: &[u8; 32]| -> Vec<u8> {
            let files = [FileEntry {
                kind: 1,
                path: "a.txt",
                mode: M1_FILE_MODE,
                mtime_ns: TS,
                size: data.len() as u64,
                flags: 0x01,
                content_hash: Some(content_hash),
            }];
            build_custom_m1_archive(&meta, &files, &extents, &data_bricks, 512, M1_PAD_UNIT)
                .expect("build hashed M1 archive")
        };

        let archive = build(&correct_hash);
        let verified =
            verify_and_open(&archive, Secret::Plaintext, None).expect("verify correct hash");
        assert_eq!(verified.entries[0].data, data);
        let source = MemorySource::new(&archive);
        let summary = crate::stream::verify_archive_source_full(
            &source,
            archive.len() as u64,
            Secret::Plaintext,
            None,
        )
        .expect("stream verify correct hash");
        assert_eq!(summary.entries.len(), 1);
        assert_eq!(summary.entries[0].size, data.len() as u64);
        let reader = crate::stream::ArchiveReader::open(
            MemorySource::new(&archive),
            archive.len() as u64,
            Secret::Plaintext,
        )
        .expect("open reader for hashed archive");
        let mut streamed = Vec::new();
        reader
            .stream_file(0, &mut streamed)
            .expect("stream correct hash");
        assert_eq!(streamed, data);

        let mut bad_hash = correct_hash;
        bad_hash[0] ^= 0x01;
        let bad = build(&bad_hash);
        assert_eq!(
            verify_and_open(&bad, Secret::Plaintext, None)
                .unwrap_err()
                .code,
            ErrorCode::HashMismatch
        );
        let bad_source = MemorySource::new(&bad);
        assert_eq!(
            crate::stream::verify_archive_source_full(
                &bad_source,
                bad.len() as u64,
                Secret::Plaintext,
                None,
            )
            .unwrap_err()
            .code,
            ErrorCode::HashMismatch
        );
        let bad_reader = crate::stream::ArchiveReader::open(
            MemorySource::new(&bad),
            bad.len() as u64,
            Secret::Plaintext,
        )
        .expect("reader opens before content hash check");
        let mut rejected = Vec::new();
        match bad_reader
            .stream_file(0, &mut rejected)
            .expect_err("stream must reject bad content hash")
        {
            crate::stream::StreamError::Pakt(err) => {
                assert_eq!(err.code, ErrorCode::HashMismatch);
            }
            other => panic!("unexpected stream error: {other:?}"),
        }
    }

    #[test]
    fn m1_builder_roundtrips_multifile_multiframe_and_empty_entries() {
        let a: Vec<u8> = (0..100u8).map(|i| i.wrapping_mul(3)).collect();
        let b: Vec<u8> = (0..100u8).map(|i| i.wrapping_mul(7)).collect();
        let big: Vec<u8> = (0..1100usize).map(|i| (i % 251) as u8).collect();
        let top = b"top-level".to_vec();
        let entries = vec![
            m1_entry("top.txt", 1, &top, TS + 4),
            m1_entry("root/empty", 2, b"", TS + 3),
            m1_entry("root/big.bin", 1, &big, TS + 2),
            m1_entry("root/empty.txt", 1, b"", TS + 5),
            m1_entry("root/b.bin", 1, &b, TS + 1),
            m1_entry("root/a.bin", 1, &a, TS),
            m1_entry("root", 2, b"", TS),
        ];
        let options = m1_options(512);
        let archive =
            build_m1_archive_with_options(&m1_input(&entries, Secret::Plaintext), &options)
                .expect("build M1 archive");
        let verified = verify_and_open(&archive, Secret::Plaintext, None).expect("verify M1");
        let paths: Vec<&str> = verified.entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                "root",
                "root/a.bin",
                "root/b.bin",
                "root/big.bin",
                "root/empty",
                "root/empty.txt",
                "top.txt",
            ]
        );
        let by_path = |path: &str| -> &VerifiedEntry {
            verified
                .entries
                .iter()
                .find(|e| e.path == path)
                .expect("entry exists")
        };
        assert_eq!(by_path("root").kind, 2);
        assert_eq!(by_path("root").size, 0);
        assert_eq!(by_path("root").mtime_ns, TS);
        assert_eq!(by_path("root/empty").kind, 2);
        assert_eq!(by_path("root/empty").mode, M1_DIR_MODE);
        assert_eq!(by_path("root/a.bin").kind, 1);
        assert_eq!(by_path("root/a.bin").data, a);
        assert_eq!(by_path("root/a.bin").mtime_ns, TS);
        assert_eq!(by_path("root/b.bin").data, b);
        assert_eq!(by_path("root/big.bin").data, big);
        assert_eq!(by_path("root/big.bin").size, 1100);
        assert_eq!(by_path("root/empty.txt").kind, 1);
        assert_eq!(by_path("root/empty.txt").size, 0);
        assert!(by_path("root/empty.txt").data.is_empty());
        assert_eq!(by_path("root/empty.txt").mtime_ns, TS + 5);
        assert_eq!(by_path("top.txt").data, top);

        // root/a + root/b share data brick 0; root/big spans bricks 1..=3 and
        // top.txt shares brick 3; one manifest brick follows at index 4.
        assert_eq!(verified.superblock.total_bricks, 5);
        assert_eq!(verified.superblock.manifest_brick, 4);
        assert_eq!(verified.superblock.manifest_brick_count, 1);
        assert_eq!(verified.superblock.max_frame_raw, 512);
        assert_eq!(verified.superblock.pad_unit, M1_PAD_UNIT);

        // Deterministic: reversing input order produces identical bytes.
        let mut reversed = entries.clone();
        reversed.reverse();
        let archive_rev =
            build_m1_archive_with_options(&m1_input(&reversed, Secret::Plaintext), &options)
                .expect("build reversed");
        assert_eq!(archive, archive_rev);

        // Password mode also works through the M1 builder.
        let pw_entries = vec![
            m1_entry("root", 2, b"", TS),
            m1_entry("root/a.bin", 1, &a, TS),
        ];
        let pw_archive = build_m1_archive(&m1_input(&pw_entries, Secret::Password("m1-pw")))
            .expect("build password M1 archive");
        assert_eq!(
            verify_and_open(&pw_archive, Secret::Plaintext, None)
                .unwrap_err()
                .code,
            ErrorCode::UnlockFailed
        );
        let pw_verified =
            verify_and_open(&pw_archive, Secret::Password("m1-pw"), None).expect("verify pw");
        assert_eq!(pw_verified.entries.len(), 2);
        assert_eq!(pw_verified.entries[1].data, a);
    }

    #[test]
    fn competing_frames_rank_ties_and_only_reference_matching_dictionaries() {
        use pakt_spec::frame::FilterSpec;

        let empty = FilterChain::empty();
        let delta = FilterChain::new(&[FilterSpec {
            id: pakt_spec::consts::FILTER_ID_DELTA,
            param: 0,
        }])
        .unwrap();
        let a = FrameCandidate {
            codec: M1Codec::Store,
            filters: empty,
        };
        let b = FrameCandidate {
            codec: M1Codec::Zstd,
            filters: empty,
        };
        let c = FrameCandidate {
            codec: M1Codec::Store,
            filters: delta,
        };
        assert!(a.cmp(100, b, 100).is_lt());
        assert!(a.cmp(100, c, 100).is_lt());
        assert!(b.cmp(99, a, 100).is_lt());

        let options = M1PackOptions {
            compete: true,
            codec: M1Codec::PaktLz,
            filters: delta,
            ..M1PackOptions::default()
        };
        let tiny = [0x34];
        let out = encode_data_frame(
            &options,
            &tiny,
            Some(&[0x34; 256]),
            1,
            MAX_BRICK_STORED as usize - 16,
        )
        .unwrap();
        let (header, _) =
            FrameHeader::decode_m1_with_dict(&out, options.max_frame_raw.into()).unwrap();
        assert_eq!(header.codec_id, M1Codec::Store.codec_id());
        assert_eq!(header.dict_ref, 0);
        assert!(header.filters.as_slice().is_empty());

        let raw = vec![b'A'; 67 * 1024];
        let out =
            encode_data_frame(&options, &raw, None, 0, MAX_BRICK_STORED as usize - 16).unwrap();
        assert_eq!(
            out,
            encode_data_frame(&options, &raw, None, 0, MAX_BRICK_STORED as usize - 16).unwrap()
        );
        let (header, len) =
            FrameHeader::decode_m1_with_dict(&out, options.max_frame_raw.into()).unwrap();
        assert_ne!(header.codec_id, M1Codec::Store.codec_id());
        let mut decoded = crate::codec::decode_frame_body(
            header.codec_id,
            header.raw_len,
            &out[len..],
            options.max_decoder_mem_kib,
        )
        .unwrap();
        pakt_filters::invert_chain(&header.filters, &mut decoded).unwrap();
        assert_eq!(decoded, raw);
    }

    fn store_fallback_prng_bytes(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed | 1;
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let mut x = state;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            state = x;
            let word = x.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes();
            let take = (len - out.len()).min(8);
            out.extend_from_slice(&word[..take]);
        }
        out
    }

    fn store_fallback_data_headers(bytes: &[u8], dek: &[u8; 32]) -> Vec<FrameHeader> {
        let sb = select_from_tail(&bytes[bytes.len() - SUPERBLOCK_TAIL_LEN..])
            .expect("superblock")
            .superblock;
        let source = MemorySource::new(bytes);
        let pad = usize::try_from(sb.pad_unit).expect("pad_unit");
        let mut headers = Vec::new();
        for index in 0..sb.manifest_brick {
            let (handle, payload) = crate::layout::read_brick(&source, &sb, index).expect("brick");
            if handle.header.flags & pakt_spec::brick::BRICK_FLAG_PARITY != 0 {
                continue;
            }
            let opened = open_brick(dek, &handle.header, &payload).expect("open brick");
            let mut pos = 0usize;
            while pos < opened.len() {
                let remaining = &opened[pos..];
                if remaining.len() < pad && remaining.iter().all(|&b| b == 0) {
                    break;
                }
                let (header, header_len) =
                    FrameHeader::decode_m1_with_dict(remaining, u64::from(sb.max_frame_raw))
                        .expect("frame header");
                pos += header_len + usize::try_from(header.body_len).expect("body_len");
                headers.push(header);
            }
        }
        headers
    }

    fn assert_store_fallback_frame(options: &M1PackOptions, frame: &[u8], raw: &[u8]) {
        let (header, header_len) =
            FrameHeader::decode_m1_with_dict(frame, u64::from(options.max_frame_raw))
                .expect("store frame header");
        assert_eq!(header.codec_id, M1Codec::Store.codec_id());
        assert_eq!(header.dict_ref, 0);
        assert!(header.filters.as_slice().is_empty());
        assert_eq!(header.body_len, raw.len() as u64);
        assert_eq!(header.raw_len, raw.len() as u64);
        assert_eq!(&frame[header_len..], raw);
        let direct_store = encode_m1_frame_with_dict(
            M1Codec::Store,
            raw,
            options.max_frame_raw,
            FilterChain::empty(),
            None,
            0,
        )
        .unwrap();
        assert_eq!(frame, direct_store.as_slice());
    }

    fn assert_encoded_data_frame_roundtrip(
        options: &M1PackOptions,
        frame: &[u8],
        raw: &[u8],
        dict: Option<&[u8]>,
    ) {
        let (header, header_len) =
            FrameHeader::decode_m1_with_dict(frame, u64::from(options.max_frame_raw))
                .expect("frame header");
        let decode_dict = if header.dict_ref == 0 { None } else { dict };
        let mut decoded = crate::codec::decode_frame_body_with_dict(
            header.codec_id,
            header.raw_len,
            &frame[header_len..],
            decode_dict,
            options.max_decoder_mem_kib,
        )
        .expect("decode body");
        pakt_filters::invert_chain(&header.filters, &mut decoded).expect("invert filters");
        assert_eq!(decoded, raw);
    }

    #[test]
    fn paktlz_store_frame_length_matches_materialized_frame() {
        assert!(prefer_paktlz_over_store(9, 10));
        assert!(!prefer_paktlz_over_store(10, 10));
        assert!(!prefer_paktlz_over_store(11, 10));

        for raw_len in [
            1usize,
            127,
            128,
            16_383,
            16_384,
            65_535,
            65_536,
            65_537,
            1_048_576,
            4 * 1024 * 1024,
        ] {
            let raw = store_fallback_prng_bytes(raw_len, raw_len as u64 ^ 0x5A5A);
            let materialized = encode_m1_frame_with_dict(
                M1Codec::Store,
                &raw,
                4 * 1024 * 1024,
                FilterChain::empty(),
                None,
                0,
            )
            .expect("materialize store frame");
            assert_eq!(
                store_frame_encoded_len(raw.len()).expect("computed store frame len"),
                materialized.len(),
                "STORE frame length mismatch at raw_len={raw_len}"
            );
        }
    }

    #[test]
    fn paktlz_noncompete_store_probe_and_fallback_rules() {
        let mut options = m1_options(4 * 1024 * 1024);
        options.codec = M1Codec::PaktLz;
        let max_brick_plain = usize::try_from(MAX_BRICK_STORED - 16).unwrap();

        // Large incompressible frame: skipped by 64 KiB pre-check -> STORE.
        let random = store_fallback_prng_bytes(512 * 1024, 0xA11CE);
        let frame =
            encode_data_frame(&options, &random, None, 0, max_brick_plain).expect("random encode");
        assert_store_fallback_frame(&options, &frame, &random);

        // Compressible frame: full PaktLZ kept and byte-identical to the legacy encoder call.
        let text: Vec<u8> = (0..2000usize)
            .flat_map(|i| {
                format!(
                    "2026-12-26T01:02:03Z INFO worker={} status=ok bytes={}\n",
                    i % 16,
                    i * 37
                )
                .into_bytes()
            })
            .collect();
        assert!(text.len() > 64 * 1024);
        let frame =
            encode_data_frame(&options, &text, None, 0, max_brick_plain).expect("text encode");
        let direct_paktlz = encode_m1_frame_with_dict(
            M1Codec::PaktLz,
            &text,
            options.max_frame_raw,
            options.filters,
            None,
            0,
        )
        .unwrap();
        assert_eq!(frame, direct_paktlz);
        assert_encoded_data_frame_roundtrip(&options, &frame, &text, None);

        // Near-STORE decision equivalence: results must be byte-identical to the
        // legacy materialized comparison (strict `<`, tie -> STORE).
        let mut near_cases: Vec<Vec<u8>> = Vec::new();
        for pass in 0..4u64 {
            let mut v = store_fallback_prng_bytes(300 * 1024, 0xB0B0 + pass);
            if pass > 0 {
                // Make a controlled fraction of the tail compressible so full
                // PaktLZ lands close to STORE while the prefix may or may not pass.
                let start = v.len() - (v.len() / (pass as usize + 2));
                for b in &mut v[start..] {
                    *b &= 0x1F;
                }
            }
            near_cases.push(v);
        }
        near_cases.push((0..200_000u32).map(|i| (i % 200) as u8).collect());
        for case in &near_cases {
            let got = encode_data_frame(&options, case, None, 0, max_brick_plain).unwrap();
            let expected = if !paktlz_probe_accepts(&options, case, None) {
                encode_m1_frame_with_dict(
                    M1Codec::Store,
                    case,
                    options.max_frame_raw,
                    FilterChain::empty(),
                    None,
                    0,
                )
                .unwrap()
            } else {
                let pz = encode_m1_frame_with_dict(
                    M1Codec::PaktLz,
                    case,
                    options.max_frame_raw,
                    options.filters,
                    None,
                    0,
                )
                .unwrap();
                let st = encode_m1_frame_with_dict(
                    M1Codec::Store,
                    case,
                    options.max_frame_raw,
                    FilterChain::empty(),
                    None,
                    0,
                )
                .unwrap();
                assert_eq!(store_frame_encoded_len(case.len()).unwrap(), st.len());
                if prefer_paktlz_over_store(pz.len(), st.len()) {
                    pz
                } else {
                    st
                }
            };
            assert_eq!(got.len(), expected.len());
            assert!(
                got == expected,
                "frame choice must match legacy probe + materialized comparison"
            );
        }

        // Small frames (<=64 KiB) are completely unchanged from legacy PaktLZ,
        // even when PaktLZ is larger than STORE (protects tiny solid/dict groups
        // and frozen vectors such as V3.02).
        for small in [
            store_fallback_prng_bytes(180, 77),
            b"pakt small compressible line\n".repeat(160),
            vec![0u8; 1024],
        ] {
            let small_frame =
                encode_data_frame(&options, &small, None, 0, max_brick_plain).unwrap();
            let legacy_paktlz = encode_m1_frame_with_dict(
                M1Codec::PaktLz,
                &small,
                options.max_frame_raw,
                options.filters,
                None,
                0,
            )
            .unwrap();
            assert_eq!(small_frame, legacy_paktlz);
        }

        // Exact 64 KiB boundary stays byte-identical to legacy PaktLZ; 64 KiB + 1 enters policy.
        let exact_sample = store_fallback_prng_bytes(64 * 1024, 101);
        let exact_frame =
            encode_data_frame(&options, &exact_sample, None, 0, max_brick_plain).unwrap();
        let exact_legacy = encode_m1_frame_with_dict(
            M1Codec::PaktLz,
            &exact_sample,
            options.max_frame_raw,
            options.filters,
            None,
            0,
        )
        .unwrap();
        assert_eq!(exact_frame, exact_legacy);

        // Exact 64 KiB boundary and 64 KiB + 1 both round-trip.
        for raw in [
            store_fallback_prng_bytes(64 * 1024, 101),
            store_fallback_prng_bytes(64 * 1024 + 1, 102),
            text[..64 * 1024].to_vec(),
            text[..64 * 1024 + 1].to_vec(),
        ] {
            let frame = encode_data_frame(&options, &raw, None, 0, max_brick_plain).unwrap();
            assert_encoded_data_frame_roundtrip(&options, &frame, &raw, None);
            assert_eq!(
                frame,
                encode_data_frame(&options, &raw, None, 0, max_brick_plain).unwrap(),
                "deterministic data frame"
            );
        }

        // Prefix passes probe but tail is random: whichever side wins, bytes round-trip.
        let mut mixed = text[..64 * 1024].to_vec();
        mixed.extend_from_slice(&store_fallback_prng_bytes(256 * 1024, 0xBEEF));
        let mixed_frame =
            encode_data_frame(&options, &mixed, None, 0, max_brick_plain).expect("mixed encode");
        assert_encoded_data_frame_roundtrip(&options, &mixed_frame, &mixed, None);
    }

    #[test]
    fn xz_noncompete_store_probe_and_fallback_rules() {
        assert!(prefer_xz_over_store(9, 10));
        assert!(!prefer_xz_over_store(10, 10));
        assert!(!prefer_xz_over_store(11, 10));

        let mut options = m1_options(4 * 1024 * 1024);
        options.codec = M1Codec::Xz;
        let max_brick_plain = usize::try_from(MAX_BRICK_STORED - 16).unwrap();

        // Large incompressible frame: 64 KiB XZ sample loses to STORE -> STORE.
        let random = store_fallback_prng_bytes(256 * 1024, 0x5A17);
        let frame =
            encode_data_frame(&options, &random, None, 0, max_brick_plain).expect("random encode");
        assert_store_fallback_frame(&options, &frame, &random);

        // Filters do not prevent the incompressible fallback: STORE has no filters.
        let mut filtered = options;
        filtered.filters = FilterChain::new(&[FilterSpec {
            id: pakt_spec::consts::FILTER_ID_DELTA,
            param: 1,
        }])
        .unwrap();
        let frame = encode_data_frame(&filtered, &random, None, 0, max_brick_plain).unwrap();
        assert_store_fallback_frame(&filtered, &frame, &random);

        // Compressible frame: full XZ kept and byte-identical to direct encoder.
        let text: Vec<u8> = (0..2000usize)
            .flat_map(|i| {
                format!(
                    "2026-12-26T01:02:03Z INFO worker={} status=ok bytes={}\n",
                    i % 16,
                    i * 37
                )
                .into_bytes()
            })
            .collect();
        assert!(text.len() > 64 * 1024);
        let frame =
            encode_data_frame(&options, &text, None, 0, max_brick_plain).expect("text encode");
        let direct_xz = encode_m1_frame_with_dict_profile(
            M1Codec::Xz,
            &text,
            options.max_frame_raw,
            options.filters,
            None,
            0,
            options.xz_profile,
        )
        .unwrap();
        assert!(prefer_xz_over_store(
            direct_xz.len(),
            store_frame_encoded_len(text.len()).unwrap()
        ));
        assert_eq!(frame, direct_xz);
        assert_encoded_data_frame_roundtrip(&options, &frame, &text, None);

        // Explicit non-default profile reaches both the probe and full encoder.
        let mut fast = options;
        fast.xz_profile = XzProfile::Fast;
        let fast_frame = encode_data_frame(&fast, &text, None, 0, max_brick_plain).unwrap();
        let direct_fast = encode_m1_frame_with_dict_profile(
            M1Codec::Xz,
            &text,
            fast.max_frame_raw,
            fast.filters,
            None,
            0,
            XzProfile::Fast,
        )
        .unwrap();
        assert_eq!(fast_frame, direct_fast);
        assert_encoded_data_frame_roundtrip(&fast, &fast_frame, &text, None);

        // Exact 64 KiB boundary stays legacy XZ; 64 KiB + 1 enters the policy.
        let exact_sample = store_fallback_prng_bytes(64 * 1024, 0x64A0);
        let exact_frame =
            encode_data_frame(&options, &exact_sample, None, 0, max_brick_plain).unwrap();
        let exact_direct = encode_m1_frame_with_dict_profile(
            M1Codec::Xz,
            &exact_sample,
            options.max_frame_raw,
            options.filters,
            None,
            0,
            options.xz_profile,
        )
        .unwrap();
        assert_eq!(exact_frame, exact_direct);
        let over_sample = store_fallback_prng_bytes(64 * 1024 + 1, 0x64A1);
        let over_frame =
            encode_data_frame(&options, &over_sample, None, 0, max_brick_plain).unwrap();
        assert_store_fallback_frame(&options, &over_frame, &over_sample);

        // Prefix passes the probe but the tail is random: whichever side wins
        // the frame must decode back to the original bytes.
        let mut mixed = text[..64 * 1024].to_vec();
        mixed.extend_from_slice(&store_fallback_prng_bytes(128 * 1024, 0xBEEF));
        let mixed_frame =
            encode_data_frame(&options, &mixed, None, 0, max_brick_plain).expect("mixed encode");
        assert_encoded_data_frame_roundtrip(&options, &mixed_frame, &mixed, None);

        // Small frames (<=64 KiB) remain byte-identical to direct XZ even when
        // XZ output is larger than STORE (protects frozen small-frame vectors).
        let small = store_fallback_prng_bytes(180, 77);
        let small_frame = encode_data_frame(&options, &small, None, 0, max_brick_plain).unwrap();
        let small_direct = encode_m1_frame_with_dict_profile(
            M1Codec::Xz,
            &small,
            options.max_frame_raw,
            options.filters,
            None,
            0,
            options.xz_profile,
        )
        .unwrap();
        assert_eq!(small_frame, small_direct);
    }

    #[test]
    fn compete_sample_fast_exit_and_compressible_competition() {
        let max_brick_plain = usize::try_from(MAX_BRICK_STORED - 16).unwrap();
        let mut options = m1_options(4 * 1024 * 1024);
        options.codec = M1Codec::PaktLz;
        options.compete = true;

        // Large incompressible frame: all non-STORE candidates lose to STORE
        // on the 64 KiB sample, so the frame exits directly as an unfiltered
        // STORE frame.
        let random = store_fallback_prng_bytes(512 * 1024, 0xC0FFEE);
        let frame = encode_data_frame(&options, &random, None, 0, max_brick_plain).unwrap();
        assert_store_fallback_frame(&options, &frame, &random);

        // Same fast exit with a configured filter chain: STORE has no filters.
        let mut filtered = options;
        filtered.filters = FilterChain::new(&[FilterSpec {
            id: pakt_spec::consts::FILTER_ID_DELTA,
            param: 0,
        }])
        .unwrap();
        let frame = encode_data_frame(&filtered, &random, None, 0, max_brick_plain).unwrap();
        assert_store_fallback_frame(&filtered, &frame, &random);

        // Compressible large frame: sample passes, normal competition runs and
        // picks a compressed candidate that round-trips.
        let text = b"2026-12-26 pakt compete sample fast exit line\n".repeat(20_000);
        let frame = encode_data_frame(&options, &text, None, 0, max_brick_plain).unwrap();
        let (header, _) =
            FrameHeader::decode_m1_with_dict(&frame, u64::from(options.max_frame_raw)).unwrap();
        assert_ne!(header.codec_id, M1Codec::Store.codec_id());
        assert!(frame.len() < text.len());
        assert_encoded_data_frame_roundtrip(&options, &frame, &text, None);

        // Small (<=64 KiB) frames still try every candidate without the
        // sample fast exit and always round-trip.
        for raw in [
            store_fallback_prng_bytes(32 * 1024, 0x5A),
            b"pakt small compressible line\n".repeat(1_000),
        ] {
            let frame = encode_data_frame(&options, &raw, None, 0, max_brick_plain).unwrap();
            assert_encoded_data_frame_roundtrip(&options, &frame, &raw, None);
        }
    }

    #[test]
    fn paktlz_noncompete_store_fallback_mixed_archive_headers_and_tier() {
        let text: Vec<u8> = (0..16_000usize)
            .map(|i| b"2026-12-26 pakt lz text payload line\n"[i % 36])
            .collect();
        let random = store_fallback_prng_bytes(700 * 1024, 0x1234_5678);
        let entries = vec![
            m1_entry("a.log", 1, &text, TS + 1),
            m1_entry("b.mp4", 1, &random, TS + 2),
            m1_entry("empty.bin", 1, b"", TS + 3),
        ];
        let input = m1_input(&entries, Secret::Plaintext);
        let options = M1PackOptions {
            codec: M1Codec::PaktLz,
            max_frame_raw: 256 * 1024,
            content_hash: true,
            ..m1_options(256 * 1024)
        };
        let bytes1 = build_m1_archive_with_options(&input, &options).expect("archive 1");
        let bytes2 = build_m1_archive_with_options(&input, &options).expect("archive 2");
        assert_eq!(
            bytes1, bytes2,
            "fixed meta archive bytes must be reproducible"
        );

        let verified = verify_and_open(&bytes1, Secret::Plaintext, None).expect("verify mixed");
        assert_eq!(verified.entries.len(), 3);
        for (got, expected) in
            verified
                .entries
                .iter()
                .zip([text.as_slice(), random.as_slice(), &[][..]])
        {
            assert_eq!(got.data, expected);
        }

        let headers = store_fallback_data_headers(&bytes1, &DEK_ZERO);
        assert!(headers
            .iter()
            .any(|h| h.codec_id == M1Codec::PaktLz.codec_id()));
        assert!(headers
            .iter()
            .any(|h| h.codec_id == M1Codec::Store.codec_id()));
        for h in &headers {
            if h.codec_id == M1Codec::Store.codec_id() {
                assert_eq!(h.dict_ref, 0);
                assert!(h.filters.as_slice().is_empty());
            }
        }

        // Explicit filter chain: PaktLZ frames use it, STORE fallback strips it and still round-trips.
        let mut filtered_options = options;
        filtered_options.filters = FilterChain::new(&[FilterSpec::new(0x01, 1).unwrap()]).unwrap();
        let filtered_input = m1_input(&entries, Secret::Plaintext);
        let filtered_bytes =
            build_m1_archive_with_options(&filtered_input, &filtered_options).expect("filtered");
        let filtered_verified =
            verify_and_open(&filtered_bytes, Secret::Plaintext, None).expect("verify filtered");
        for got in &filtered_verified.entries {
            let expected = entries.iter().find(|e| e.path == got.path).unwrap().data;
            assert_eq!(got.data, expected);
        }
        for h in store_fallback_data_headers(&filtered_bytes, &DEK_ZERO) {
            if h.codec_id == M1Codec::Store.codec_id() {
                assert!(h.filters.as_slice().is_empty());
            }
        }
    }

    #[test]
    fn paktlz_noncompete_store_fallback_streaming_dict_solid_password_fec() {
        use crate::fec_writer::FecParams;
        use crate::stream::{M1ArchivePlan, M1StreamEntry, M1StreamingArchive};

        let dict =
            b"2026-12-22T00:00:00Z INFO worker=1 service=index status=done bytes=8192\n".to_vec();
        let payloads: Vec<Vec<u8>> = (0..4u8)
            .map(|suffix| {
                let mut v = format!("item{suffix}: 2026-12-22T00:00:00Z INFO worker=1 service=index status=done bytes=8192\n").into_bytes();
                v.extend(std::iter::repeat_n(b'x', 1024));
                v
            })
            .collect();
        // 3 MiB incompressible file at 512 KiB max_frame_raw yields 6 STORE data
        // bricks, which with 1 solid brick exceeds the k=4 FEC stripe minimum.
        let random_file = store_fallback_prng_bytes(3 * 1024 * 1024, 0x55AA);
        let mut all_data: Vec<&[u8]> = payloads.iter().map(Vec::as_slice).collect();
        all_data.push(&random_file);

        let mut entries: Vec<M1StreamEntry> = Vec::new();
        for (i, data) in all_data.iter().enumerate() {
            entries.push(M1StreamEntry {
                path: format!("file_{i}.bin"),
                kind: 1,
                size: data.len() as u64,
                mode: M1_FILE_MODE,
                mtime_ns: TS,
            });
        }
        let options = M1PackOptions {
            codec: M1Codec::PaktLz,
            max_frame_raw: 512 * 1024,
            content_hash: true,
            ..M1PackOptions::default()
        };
        let build_once = |secret: Secret<'_>| {
            let plan = M1ArchivePlan {
                dictionary: Some(dict.clone()),
                solid_members: vec![0, 1, 2, 3],
                fec: Some(FecParams::new(4, 1).unwrap()),
            };
            let meta = crate::stream::M1StreamMeta {
                created_ns: TS,
                uuid: UUID_VEC,
                salt: SALT_VEC,
                dek: &DEK_ZERO,
                secret,
                signing_key: None,
            };
            let mut writer =
                M1StreamingArchive::new_with_plan(Vec::new(), &entries, &options, meta, plan)
                    .expect("writer");
            for (i, data) in all_data.iter().enumerate() {
                writer.begin_file(i).expect("begin");
                for part in data.chunks(4096) {
                    writer.push_file_chunk(part).expect("push");
                }
                writer.end_file().expect("end");
            }
            writer.finish().expect("finish").0
        };
        let archive_a = build_once(Secret::Plaintext);
        let archive_b = build_once(Secret::Plaintext);
        assert_eq!(
            archive_a, archive_b,
            "streaming archive with fallback is deterministic"
        );

        let verified =
            verify_and_open(&archive_a, Secret::Plaintext, None).expect("verify fec dict");
        assert_eq!(verified.entries.len(), all_data.len());
        for (got, expected) in verified.entries.iter().zip(&all_data) {
            assert_eq!(got.data, *expected);
        }

        let headers = store_fallback_data_headers(&archive_a, &DEK_ZERO);
        assert!(headers
            .iter()
            .any(|h| h.codec_id == M1Codec::PaktLz.codec_id()));
        assert!(headers
            .iter()
            .any(|h| h.codec_id == M1Codec::Store.codec_id()));
        for h in &headers {
            if h.codec_id == M1Codec::Store.codec_id() {
                assert_eq!(h.dict_ref, 0);
                assert!(h.filters.as_slice().is_empty());
            }
        }

        let encrypted = build_once(Secret::Password("store-fallback-pw"));
        let verified_pw = verify_and_open(&encrypted, Secret::Password("store-fallback-pw"), None)
            .expect("verify password archive");
        for (got, expected) in verified_pw.entries.iter().zip(&all_data) {
            assert_eq!(got.data, *expected);
        }
    }

    #[test]
    fn builder_splits_data_bricks_to_honor_whole_brick_budget() {
        let a = vec![0x41u8; 4 * 1024 * 1024];
        let b = vec![0x42u8; 4 * 1024 * 1024];
        let entries = [m1_entry("a.bin", 1, &a, TS), m1_entry("b.bin", 1, &b, TS)];
        let mut options = m1_options(8 * 1024 * 1024);
        options.max_decoder_mem_kib = 12 * 1024;
        let input = m1_input(&entries, Secret::Plaintext);
        let bytes = build_m1_archive_with_options(&input, &options).expect("split archive");
        let verified = verify_and_open(&bytes, Secret::Plaintext, None).expect("verify split");
        assert_eq!(verified.entries.len(), 2);
        assert_eq!(verified.superblock.total_bricks, 3);
        assert_eq!(verified.superblock.manifest_brick_count, 1);

        // One 4 MiB STORE frame needs ~10 MiB with the fixed overhead; the
        // in-memory builder must reject it before emitting an unreadable brick.
        options.max_decoder_mem_kib = 8 * 1024;
        assert_eq!(
            build_m1_archive_with_options(&input, &options)
                .unwrap_err()
                .code,
            ErrorCode::LocalBudget
        );
    }

    #[test]
    fn m1_builder_codec_roundtrips_and_records_tier_id() {
        let payload: Vec<u8> = (0..3000usize)
            .map(|i| b"2026-12-22 pakt codec line\n"[i % 25])
            .collect();
        let empty: Vec<u8> = Vec::new();
        let entries = vec![
            m1_entry("data.log", 1, &payload, TS + 2),
            m1_entry("empty.bin", 1, &empty, TS + 1),
            m1_entry("dir", 2, b"", TS + 3),
        ];
        let input = m1_input(&entries, Secret::Plaintext);
        for (codec, tier_id) in [
            (M1Codec::Store, 0u16),
            (M1Codec::PaktLz, 1),
            (M1Codec::PaktLzHc, 2),
            (M1Codec::Zstd, 1),
            (M1Codec::Xz, 2),
        ] {
            let options = M1PackOptions {
                codec,
                max_frame_raw: 512,
                ..m1_options(512)
            };
            let bytes =
                build_m1_archive_with_options(&input, &options).expect("codec archive build");
            let verified = verify_and_open(&bytes, Secret::Plaintext, None).expect("verify");
            let data = verified
                .entries
                .iter()
                .find(|entry| entry.path == "data.log")
                .expect("data entry");
            assert_eq!(data.data, payload);
            let empty_entry = verified
                .entries
                .iter()
                .find(|entry| entry.path == "empty.bin")
                .expect("empty entry");
            assert!(empty_entry.data.is_empty());
            let sb = select_from_tail(&bytes[bytes.len() - SUPERBLOCK_TAIL_LEN..])
                .expect("select superblock")
                .superblock;
            let manifest =
                crate::layout::read_manifest_bytes(&MemorySource::new(&bytes), &sb, &[0u8; 32])
                    .expect("manifest");
            let view = decode_manifest(&manifest).expect("decode manifest");
            assert_eq!(view.meta.tier_id, tier_id);
        }
    }

    #[test]
    fn m1_builder_filter_chain_roundtrips_all_codecs_and_changes_frames() {
        let pattern = b"2026-12-22 pakt filter line\n";
        let payload: Vec<u8> = (0..3000usize)
            .map(|i| pattern[i % pattern.len()].wrapping_add((i / pattern.len()) as u8))
            .collect();
        let entries = vec![m1_entry("data.log", 1, &payload, TS + 2)];
        let input = m1_input(&entries, Secret::Plaintext);
        let chain = FilterChain::new(&[
            FilterSpec::new(0x01, 1).expect("delta"),
            FilterSpec::new(0x02, 2).expect("shuffle"),
            FilterSpec::new(0x10, 0).expect("x86"),
            FilterSpec::new(0x11, 0).expect("arm64"),
        ])
        .expect("chain");
        let unfiltered = build_m1_archive_with_options(&input, &m1_options(512))
            .expect("unfiltered store archive");
        for (codec, tier_id) in [
            (M1Codec::Store, 0u16),
            (M1Codec::PaktLz, 1),
            (M1Codec::PaktLzHc, 2),
            (M1Codec::Zstd, 1),
            (M1Codec::Xz, 2),
        ] {
            let options = M1PackOptions {
                codec,
                max_frame_raw: 512,
                filters: chain,
                ..m1_options(512)
            };
            let bytes =
                build_m1_archive_with_options(&input, &options).expect("filtered archive build");
            let verified = verify_and_open(&bytes, Secret::Plaintext, None).expect("verify");
            assert_eq!(verified.entries[0].data, payload, "codec={codec:?}");
            assert_eq!(verified.entries[0].size, payload.len() as u64);
            let sb = select_from_tail(&bytes[bytes.len() - SUPERBLOCK_TAIL_LEN..])
                .expect("select superblock")
                .superblock;
            let manifest =
                crate::layout::read_manifest_bytes(&MemorySource::new(&bytes), &sb, &[0u8; 32])
                    .expect("manifest");
            let view = decode_manifest(&manifest).expect("decode manifest");
            assert_eq!(view.meta.tier_id, tier_id);
            if codec == M1Codec::Store {
                assert_ne!(bytes, unfiltered, "filters must change stored frame bytes");
            }
        }
        // Tiny max_frame_raw splits payload into multiple filtered frames.
        let options = M1PackOptions {
            max_frame_raw: 256,
            filters: chain,
            ..m1_options(256)
        };
        let bytes = build_m1_archive_with_options(&input, &options).expect("multi filtered");
        let verified = verify_and_open(&bytes, Secret::Plaintext, None).expect("verify multi");
        assert_eq!(verified.entries[0].data, payload);
    }

    #[test]
    fn m1_builder_empty_directory_only_archive_has_zero_data_bricks() {
        let entries = vec![m1_entry("empty-dir", 2, b"", TS)];
        let archive = build_m1_archive(&m1_input(&entries, Secret::Plaintext)).expect("build");
        let verified = verify_and_open(&archive, Secret::Plaintext, None).expect("verify");
        assert_eq!(verified.superblock.total_bricks, 1);
        assert_eq!(verified.superblock.manifest_brick, 0);
        assert_eq!(verified.superblock.manifest_brick_count, 1);
        assert_eq!(verified.entries.len(), 1);
        assert_eq!(verified.entries[0].path, "empty-dir");
        assert_eq!(verified.entries[0].kind, 2);
        assert_eq!(verified.entries[0].size, 0);
    }

    #[test]
    fn m1_builder_rejects_invalid_inputs_and_options() {
        let x = b"x";
        let dup = [m1_entry("a.txt", 1, x, TS), m1_entry("a.txt", 1, x, TS)];
        assert_eq!(
            build_m1_archive(&m1_input(&dup, Secret::Plaintext))
                .unwrap_err()
                .code,
            ErrorCode::Path
        );
        let prefix = [m1_entry("a", 1, x, TS), m1_entry("a/b", 1, x, TS)];
        assert_eq!(
            build_m1_archive(&m1_input(&prefix, Secret::Plaintext))
                .unwrap_err()
                .code,
            ErrorCode::Path
        );
        let bad_path = [m1_entry("../x", 1, x, TS)];
        assert_eq!(
            build_m1_archive(&m1_input(&bad_path, Secret::Plaintext))
                .unwrap_err()
                .code,
            ErrorCode::Path
        );
        let dir_data = [m1_entry("d", 2, x, TS)];
        assert_eq!(
            build_m1_archive(&m1_input(&dir_data, Secret::Plaintext))
                .unwrap_err()
                .code,
            ErrorCode::Format
        );
        let bad_kind = [m1_entry("a", 3, x, TS)];
        assert_eq!(
            build_m1_archive(&m1_input(&bad_kind, Secret::Plaintext))
                .unwrap_err()
                .code,
            ErrorCode::Format
        );
        let ok = [m1_entry("a", 1, x, TS)];
        let mut opts = m1_options(512);
        opts.pad_unit = 1000;
        assert_eq!(
            build_m1_archive_with_options(&m1_input(&ok, Secret::Plaintext), &opts)
                .unwrap_err()
                .code,
            ErrorCode::Format
        );
        opts = m1_options(0);
        assert_eq!(
            build_m1_archive_with_options(&m1_input(&ok, Secret::Plaintext), &opts)
                .unwrap_err()
                .code,
            ErrorCode::Format
        );
        opts = m1_options(MAX_FRAME_RAW + 1);
        assert_eq!(
            build_m1_archive_with_options(&m1_input(&ok, Secret::Plaintext), &opts)
                .unwrap_err()
                .code,
            ErrorCode::Format
        );
        opts = m1_options(512);
        opts.max_decoder_mem_kib = M1_MAX_DECODER_MEM_KIB + 1;
        assert_eq!(
            build_m1_archive_with_options(&m1_input(&ok, Secret::Plaintext), &opts)
                .unwrap_err()
                .code,
            ErrorCode::Format
        );
        let empty_pw = [m1_entry("a", 1, x, TS)];
        assert_eq!(
            build_m1_archive(&m1_input(&empty_pw, Secret::Password("")))
                .unwrap_err()
                .code,
            ErrorCode::Arg
        );
        let huge = vec![0u8; M1_MAX_INPUT_TOTAL + 1];
        let over = [m1_entry("huge.bin", 1, &huge, TS)];
        assert_eq!(
            build_m1_archive(&m1_input(&over, Secret::Plaintext))
                .unwrap_err()
                .code,
            ErrorCode::Quota
        );
    }

    #[test]
    fn m1_extent_negative_table_maps_to_format() {
        // Cross-frame extent in a two-frame brick.
        let files = [custom_file("a.bin", 1, 8)];
        let extents = [Extent {
            entry_index: 0,
            brick_index: 0,
            raw_offset: 0,
            length: 8,
        }];
        let bricks = vec![vec![b"abcd".to_vec(), b"efgh".to_vec()]];
        assert_eq!(
            verify_custom_with_extents(&files, &extents, &bricks)
                .unwrap_err()
                .code,
            ErrorCode::Format
        );

        // Overlap between extents of different entries in one brick.
        let files = [custom_file("a.bin", 1, 6), custom_file("b.bin", 1, 4)];
        let extents = [
            Extent {
                entry_index: 0,
                brick_index: 0,
                raw_offset: 0,
                length: 6,
            },
            Extent {
                entry_index: 1,
                brick_index: 0,
                raw_offset: 2,
                length: 4,
            },
        ];
        let bricks = vec![vec![b"abcdefgh".to_vec()]];
        assert_eq!(
            verify_custom_with_extents(&files, &extents, &bricks)
                .unwrap_err()
                .code,
            ErrorCode::Format
        );

        // Overlap between two extents of the same file.
        let files = [custom_file("a.bin", 1, 8)];
        let extents = [
            Extent {
                entry_index: 0,
                brick_index: 0,
                raw_offset: 0,
                length: 6,
            },
            Extent {
                entry_index: 0,
                brick_index: 0,
                raw_offset: 4,
                length: 2,
            },
        ];
        assert_eq!(
            verify_custom_with_extents(&files, &extents, &bricks)
                .unwrap_err()
                .code,
            ErrorCode::Format
        );

        // Extent length sum disagrees with file size.
        let files = [custom_file("a.bin", 1, 10)];
        let extents = [Extent {
            entry_index: 0,
            brick_index: 0,
            raw_offset: 0,
            length: 5,
        }];
        let bricks = vec![vec![b"hello".to_vec()]];
        assert_eq!(
            verify_custom_with_extents(&files, &extents, &bricks)
                .unwrap_err()
                .code,
            ErrorCode::Format
        );

        // Extent reaches past the brick logical stream.
        let files = [custom_file("a.bin", 1, 9)];
        let extents = [Extent {
            entry_index: 0,
            brick_index: 0,
            raw_offset: 0,
            length: 9,
        }];
        assert_eq!(
            verify_custom_with_extents(&files, &extents, &bricks)
                .unwrap_err()
                .code,
            ErrorCode::Format
        );

        // Zero-length extent is rejected even when size arithmetic would pass.
        let files = [custom_file("a.bin", 1, 0)];
        let extents = [Extent {
            entry_index: 0,
            brick_index: 0,
            raw_offset: 0,
            length: 0,
        }];
        assert_eq!(
            verify_custom_with_extents(&files, &extents, &bricks)
                .unwrap_err()
                .code,
            ErrorCode::Format
        );

        // entry_index out of range.
        let files = [custom_file("a.bin", 1, 5)];
        let extents = [Extent {
            entry_index: 1,
            brick_index: 0,
            raw_offset: 0,
            length: 5,
        }];
        assert_eq!(
            verify_custom_with_extents(&files, &extents, &bricks)
                .unwrap_err()
                .code,
            ErrorCode::Format
        );

        // Extent pointing at the manifest brick.
        let files = [custom_file("a.bin", 1, 5)];
        let extents = [Extent {
            entry_index: 0,
            brick_index: 1,
            raw_offset: 0,
            length: 5,
        }];
        assert_eq!(
            verify_custom_with_extents(&files, &extents, &bricks)
                .unwrap_err()
                .code,
            ErrorCode::Format
        );

        // Directory entry carrying an extent.
        let files = [custom_file("d", 2, 0)];
        let extents = [Extent {
            entry_index: 0,
            brick_index: 0,
            raw_offset: 0,
            length: 5,
        }];
        assert_eq!(
            verify_custom_with_extents(&files, &extents, &bricks)
                .unwrap_err()
                .code,
            ErrorCode::Format
        );

        // Directory entry with non-zero size.
        let files = [custom_file("d", 2, 1)];
        assert_eq!(
            verify_custom_with_extents(&files, &[], &[])
                .unwrap_err()
                .code,
            ErrorCode::Format
        );

        // Non-zero size/extent on zero-byte file still rejected by sum check.
        let files = [custom_file("a.bin", 1, 0)];
        let extents = [Extent {
            entry_index: 0,
            brick_index: 0,
            raw_offset: 0,
            length: 5,
        }];
        assert_eq!(
            verify_custom_with_extents(&files, &extents, &bricks)
                .unwrap_err()
                .code,
            ErrorCode::Format
        );
    }

    #[test]
    fn m1_positive_custom_multi_frame_fixture_reads_concatenated_frames() {
        let files = [custom_file("a.bin", 1, 8)];
        let extents = [
            Extent {
                entry_index: 0,
                brick_index: 0,
                raw_offset: 0,
                length: 4,
            },
            Extent {
                entry_index: 0,
                brick_index: 0,
                raw_offset: 4,
                length: 4,
            },
        ];
        let bricks = vec![vec![b"abcd".to_vec(), b"efgh".to_vec()]];
        let verified = verify_custom_with_extents(&files, &extents, &bricks)
            .expect("valid extents across two frames in one brick");
        assert_eq!(verified.entries[0].data, b"abcdefgh");
    }

    #[test]
    fn m1_builder_loose_policy_and_portable_safety_checks() {
        let x = b"x";
        let collide = [m1_entry("A.txt", 1, x, TS), m1_entry("a.txt", 1, x, TS)];
        assert_eq!(
            build_m1_archive(&m1_input(&collide, Secret::Plaintext))
                .unwrap_err()
                .code,
            ErrorCode::Path
        );
        let mut opts = m1_options(M1_MAX_FRAME_RAW);
        opts.name_policy = pakt_spec::name_policy::NAME_POLICY_LOOSE;
        let archive = build_m1_archive_with_options(&m1_input(&collide, Secret::Plaintext), &opts)
            .expect("loose policy allows case collision");
        let verified = verify_and_open(&archive, Secret::Plaintext, None).expect("verify loose");
        assert_eq!(
            verified.name_policy,
            pakt_spec::name_policy::NAME_POLICY_LOOSE
        );
        assert_eq!(verified.entries.len(), 2);

        let nfd = [m1_entry("cafe\u{301}.txt", 1, x, TS)];
        assert_eq!(
            build_m1_archive(&m1_input(&nfd, Secret::Plaintext))
                .unwrap_err()
                .code,
            ErrorCode::Path
        );
        let archive = build_m1_archive_with_options(&m1_input(&nfd, Secret::Plaintext), &opts)
            .expect("loose policy keeps non-NFC name");
        let verified = verify_and_open(&archive, Secret::Plaintext, None).expect("verify nfd");
        assert_eq!(verified.entries[0].path, "cafe\u{301}.txt");

        opts.name_policy = 2;
        assert_eq!(
            build_m1_archive_with_options(&m1_input(&collide, Secret::Plaintext), &opts)
                .unwrap_err()
                .code,
            ErrorCode::Format
        );
    }

    #[test]
    fn m1_verify_rejects_forged_portable_paths_and_unsupported_kinds() {
        for bad in [
            "../x",
            "C:x",
            "a:b",
            "a\\b",
            "a.",
            "a ",
            "a\u{1}b",
            "CON.txt",
            "COM\u{b9}",
            "cafe\u{301}.txt",
            ".",
            "a//b",
        ] {
            let files = [custom_file(bad, 1, 0)];
            let mut meta = custom_meta(M1_PAD_UNIT);
            meta.name_policy = NAME_POLICY_PORTABLE;
            let result = build_custom_m1_archive(&meta, &files, &[], &[], 512, M1_PAD_UNIT)
                .and_then(|archive| verify_and_open(&archive, Secret::Plaintext, None));
            assert_eq!(
                result.unwrap_err().code,
                ErrorCode::Path,
                "bad path {bad:?}"
            );
        }

        for pair in [("A.txt", "a.txt"), ("A", "a/b"), ("STRASSE", "stra\u{df}e")] {
            let files = [custom_file(pair.0, 1, 0), custom_file(pair.1, 2, 0)];
            let mut meta = custom_meta(M1_PAD_UNIT);
            meta.name_policy = NAME_POLICY_PORTABLE;
            let result = build_custom_m1_archive(&meta, &files, &[], &[], 512, M1_PAD_UNIT)
                .and_then(|archive| verify_and_open(&archive, Secret::Plaintext, None));
            assert_eq!(
                result.unwrap_err().code,
                ErrorCode::Path,
                "collision pair {pair:?}"
            );
        }

        // The same case-collision archive is structurally valid under policy 0.
        let files = [custom_file("A.txt", 1, 0), custom_file("a.txt", 1, 0)];
        let mut meta = custom_meta(M1_PAD_UNIT);
        meta.name_policy = pakt_spec::name_policy::NAME_POLICY_LOOSE;
        let archive = build_custom_m1_archive(&meta, &files, &[], &[], 512, M1_PAD_UNIT)
            .expect("build loose custom archive");
        let verified = verify_and_open(&archive, Secret::Plaintext, None).expect("verify loose");
        assert_eq!(
            verified.name_policy,
            pakt_spec::name_policy::NAME_POLICY_LOOSE
        );

        let bad_kind = [custom_file("link", 3, 0)];
        let mut meta = custom_meta(M1_PAD_UNIT);
        meta.name_policy = NAME_POLICY_PORTABLE;
        let result = build_custom_m1_archive(&meta, &bad_kind, &[], &[], 512, M1_PAD_UNIT)
            .and_then(|archive| verify_and_open(&archive, Secret::Plaintext, None));
        assert_eq!(result.unwrap_err().code, ErrorCode::Format);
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
