//! Append-only credential rotation (E-M3-05).
//!
//! The source is fully verified before the first output write. Brick ciphertext
//! and the DEK are preserved; explicitly requested shredding only changes
//! historical slot bytes in the destination. The caller supplies a
//! stable source and an empty destination distinct from it; [`rekey_archive`]
//! owns the same-directory temporary output, `sync_all`, and create-if-absent
//! publication. The generic [`write_rekey_archive`] writes to a caller-supplied
//! writer and leaves temporary-file/atomic publication to the caller.

use crate::archive::{secret_material, unlock_slots, Secret, DEFAULT_ARGON2};
use crate::control::{OperationControl, ProgressPhase};
use crate::error::EngineError;
use crate::host;
use crate::pipeline::ReadOptions;
use crate::signature::seal_superblock;
use crate::source::{BrickSource, FileSource};
use crate::stream::{verify_archive_source_with_options_unlocked_control, StreamError};
use pakt_crypto::hash::blake3_hash;
use pakt_crypto::keyslot::RECIPIENT_SLOT_LABEL;
use pakt_crypto::signature::SigningKeyPair;
use pakt_spec::consts::{
    BRICK_DIR_ENTRY_LEN, KEYSLOT_FIXED_LEN, KEY_SLOT_REGION_MAX, SUPERBLOCK_TAIL_LEN,
};
use pakt_spec::error::{ErrorCode, PaktError};
use pakt_spec::keyslot::{KeySlot, KEYSLOT_RECIPIENT_PAYLOAD_LEN};
use pakt_spec::signature::SIGNATURE_BLOCK_LEN;
use pakt_spec::superblock::{Superblock, SB_FLAG_FEC, SB_FLAG_PLAINTEXT, SB_FLAG_SIGNED};
use std::io::Write;
use std::ops::Range;
use std::path::Path;
use zeroize::Zeroizing;

mod history;

const COPY_CHUNK_LEN: usize = 65_536;

/// Whether rekey zeroes historical key-slot bytes in the new generation.
///
/// Shredding only zeroes validated historical slots in OUT; it is not physical
/// erasure and does not prevent rollback to an unshredded copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShredOldSlots {
    /// Copy historical slot bytes unchanged.
    Keep,
    /// Zero validated historical key slots in OUT.
    Shred,
}

/// Options for rekeying an archive into a new generation.
#[derive(Debug, Clone, Copy)]
pub struct RekeyOptions<'a> {
    /// Secret protecting the new generation's key slot region.
    pub new_secret: Secret<'a>,
    /// Optional signing key; `None` requires `drop_signature` for a signed source.
    pub signing_key: Option<&'a SigningKeyPair>,
    /// Explicitly drop the source signature instead of re-signing.
    pub drop_signature: bool,
    /// Whether historical key slots in OUT are zeroed.
    pub shred_old_slots: ShredOldSlots,
}

/// Typed summary of a completed rekey.
#[derive(Debug, Clone, Copy)]
pub struct RekeySummary {
    /// Final (new generation) superblock written twice at the archive tail.
    pub superblock: Superblock,
    /// Total length in bytes of the rekeyed archive.
    pub archive_len: u64,
}

fn format_err(message: &'static str) -> PaktError {
    PaktError::new(ErrorCode::Format, message)
}

fn arg_err(message: &'static str) -> PaktError {
    PaktError::new(ErrorCode::Arg, message)
}

/// Rekey `archive` into a new generation at `out`.
///
/// `out` must be distinct from `archive` and must not already exist; an
/// existing directory entry (including a hard-link alias of the input) fails
/// with `E_ARG` and leaves both files untouched. The complete, synced output
/// is published with a single create-if-absent hard link; a filesystem without
/// hard-link support fails closed and any incomplete temporary file is removed.
/// On failure, `archive` and any pre-existing `out` remain byte-identical.
pub fn rekey_archive(
    archive: &Path,
    out: &Path,
    old_secret: Secret<'_>,
    options: RekeyOptions<'_>,
) -> Result<RekeySummary, EngineError> {
    rekey_archive_with_control(
        archive,
        out,
        old_secret,
        options,
        OperationControl::default(),
    )
}

/// Rekey with optional progress and cooperative cancellation.
///
/// Progress reports verification as `Verify` events and the 64 KiB copy as
/// `Rekey` events. Cancellation removes the unpublished temporary file and
/// leaves `archive` and any pre-existing `out` untouched.
pub fn rekey_archive_with_control(
    archive: &Path,
    out: &Path,
    old_secret: Secret<'_>,
    options: RekeyOptions<'_>,
    control: OperationControl<'_>,
) -> Result<RekeySummary, EngineError> {
    control.check()?;
    if archive == out {
        return Err(EngineError::arg("output must differ from input archive"));
    }
    match std::fs::symlink_metadata(out) {
        Ok(_) => return Err(EngineError::arg("rekey output already exists")),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(EngineError::io("stat rekey output", err)),
    }
    let meta =
        std::fs::metadata(archive).map_err(|e| EngineError::io("read archive metadata", e))?;
    if !meta.is_file() {
        return Err(EngineError::arg("archive path is not a regular file"));
    }
    let source = FileSource::open(archive)
        .map_err(|err| EngineError::io("open archive", std::io::Error::other(err.to_string())))?;
    let prepared = prepare_rekey(&source, source.len(), old_secret, options, control)
        .map_err(crate::control::engine_from_stream)?;
    host::write_new_no_replace_stream(out, |file| {
        prepared
            .write_to(file, control)
            .map_err(crate::control::engine_from_stream)
    })
}

/// Copy the archive and append a new metadata generation. Optional shredding
/// replaces validated historical KeySlot bytes with zeroes in the copy.
///
/// Input validation, credential generation, slot readback and offset checks
/// finish before writing. A writer/source failure during copying can leave a
/// partial destination, which the caller must discard.
pub fn write_rekey_archive<S: BrickSource + ?Sized, W: Write>(
    source: &S,
    file_len: u64,
    old_secret: Secret<'_>,
    options: RekeyOptions<'_>,
    writer: &mut W,
) -> Result<RekeySummary, EngineError> {
    write_rekey_archive_with_control(
        source,
        file_len,
        old_secret,
        options,
        writer,
        OperationControl::default(),
    )
}

/// Writer-based rekey with optional progress and cooperative cancellation.
/// The caller owns any temporary destination and must discard it on error.
pub fn write_rekey_archive_with_control<S: BrickSource + ?Sized, W: Write>(
    source: &S,
    file_len: u64,
    old_secret: Secret<'_>,
    options: RekeyOptions<'_>,
    writer: &mut W,
    control: OperationControl<'_>,
) -> Result<RekeySummary, EngineError> {
    control.check()?;
    let prepared = prepare_rekey(source, file_len, old_secret, options, control)
        .map_err(crate::control::engine_from_stream)?;
    prepared
        .write_to(writer, control)
        .map_err(crate::control::engine_from_stream)
}

pub(crate) struct PreparedRekey<'a, S: ?Sized> {
    source: &'a S,
    file_len: u64,
    old: Superblock,
    shredded_slots: Vec<Range<u64>>,
    slots: Vec<u8>,
    sb_bytes: [u8; pakt_spec::consts::SUPERBLOCK_LEN],
    signature: Option<Vec<u8>>,
    summary: RekeySummary,
}

pub(crate) fn prepare_rekey<'a, S: BrickSource + ?Sized>(
    source: &'a S,
    file_len: u64,
    old_secret: Secret<'_>,
    options: RekeyOptions<'_>,
    control: OperationControl<'_>,
) -> Result<PreparedRekey<'a, S>, StreamError> {
    control.check_pakt()?;
    let (summary, dek) = verify_archive_source_with_options_unlocked_control(
        source,
        file_len,
        old_secret,
        None,
        ReadOptions::sequential(),
        control,
    )?;
    let old = summary.superblock;
    let signed = options.signing_key.is_some();
    if options.drop_signature && (signed || old.flags & SB_FLAG_SIGNED == 0) {
        return Err(arg_err("drop_signature requires a signed source and no signing key").into());
    }
    if old.flags & SB_FLAG_SIGNED != 0 && !signed && !options.drop_signature {
        return Err(
            arg_err("signed source requires a signing key or explicit signature removal").into(),
        );
    }
    let new_plaintext = matches!(options.new_secret, Secret::Plaintext);
    if new_plaintext != (old.flags & SB_FLAG_PLAINTEXT != 0) {
        return Err(arg_err("changing plaintext protection mode requires repacking").into());
    }
    let shredded_slots = if matches!(options.shred_old_slots, ShredOldSlots::Shred) {
        control.check_pakt()?;
        let ranges = history::enumerate(source, file_len, old, &dek)?;
        control.check_pakt()?;
        ranges
    } else {
        Vec::new()
    };
    // Bound recipient work before invoking the existing public-key wrapper.
    if let Secret::RecipientPublicKeys(keys) = options.new_secret {
        let slot_len =
            KEYSLOT_FIXED_LEN + RECIPIENT_SLOT_LABEL.len() + KEYSLOT_RECIPIENT_PAYLOAD_LEN;
        let region_len = keys
            .len()
            .checked_mul(slot_len)
            .ok_or_else(|| format_err("new recipient slot region length overflow"))?;
        if region_len > KEY_SLOT_REGION_MAX {
            return Err(format_err("new key slot region exceeds 64 KiB").into());
        }
    }
    // Every password rotation uses fresh salt from the OS CSPRNG.
    let mut salt = [0u8; 32];
    if matches!(options.new_secret, Secret::Password(_)) {
        getrandom::getrandom(&mut salt)
            .map_err(|_| std::io::Error::other("OS CSPRNG unavailable for rekey salt"))?;
    }
    let zero_dek = Zeroizing::new([0u8; 32]);
    let material = secret_material(&options.new_secret, &dek, &salt, &zero_dek, DEFAULT_ARGON2)?;
    validate_new_slots(
        &material.slots,
        material.key_slot_count,
        options.new_secret,
        &dek,
    )?;
    let (mut sb, archive_len) = plan_generation(
        old,
        file_len,
        material.slots.len() as u64,
        material.key_slot_count,
        material.sb_flags,
        signed,
    )?;
    sb.key_slots_hash = blake3_hash(&material.slots);
    let (sb_bytes, signature) = seal_superblock(sb, &dek, options.signing_key)?;
    let final_sb = Superblock::from_bytes(&sb_bytes)?;

    Ok(PreparedRekey {
        source,
        file_len,
        old,
        shredded_slots,
        slots: material.slots,
        sb_bytes,
        signature,
        summary: RekeySummary {
            superblock: final_sb,
            archive_len,
        },
    })
}

impl<S: BrickSource + ?Sized> PreparedRekey<'_, S> {
    pub(crate) fn write_to<W: Write>(
        self,
        writer: &mut W,
        control: OperationControl<'_>,
    ) -> Result<RekeySummary, StreamError> {
        let mut buffer = [0u8; COPY_CHUNK_LEN];
        let mut cursor = 0;
        let final_len = self.summary.archive_len;
        let mut progress = CopyProgress {
            control,
            copied: 0,
            total_len: final_len,
        };
        for range in self.shredded_slots {
            control.check_pakt()?;
            copy_region(
                self.source,
                writer,
                cursor,
                range.start - cursor,
                &mut buffer,
                &mut progress,
            )?;
            // The planner checked the length against the 64 KiB slot cap.
            // Never copy these historical slot bytes into the temporary file.
            let zeroes = &mut buffer[..(range.end - range.start) as usize];
            zeroes.fill(0);
            writer.write_all(zeroes)?;
            progress.finish_chunk(range.end - range.start);
            cursor = range.end;
        }
        copy_region(
            self.source,
            writer,
            cursor,
            self.file_len - cursor,
            &mut buffer,
            &mut progress,
        )?;
        // Validated layout places the old directory and optional FEC table
        // immediately before the old slot region.
        control.check_pakt()?;
        copy_region(
            self.source,
            writer,
            self.old.brick_dir_offset,
            self.old.key_slots_offset - self.old.brick_dir_offset,
            &mut buffer,
            &mut progress,
        )?;
        control.check_pakt()?;
        writer.write_all(&self.slots)?;
        if let Some(signature) = self.signature {
            writer.write_all(&signature)?;
        }
        writer.write_all(&self.sb_bytes)?;
        writer.write_all(&self.sb_bytes)?;
        control.emit(ProgressPhase::Rekey, 0, None, final_len, Some(final_len));
        control.check_pakt()?;
        Ok(self.summary)
    }
}

fn validate_new_slots(
    slots: &[u8],
    count: u16,
    secret: Secret<'_>,
    dek: &[u8; 32],
) -> Result<(), PaktError> {
    if slots.len() > KEY_SLOT_REGION_MAX || count == 0 {
        return Err(format_err("invalid new key slot region length or count"));
    }
    if matches!(secret, Secret::RecipientPublicKeys(_)) {
        let mut remaining = slots;
        for _ in 0..count {
            let (slot, used) = KeySlot::decode(remaining)?;
            if slot.slot_kind != pakt_spec::consts::SlotKind::Recipient {
                return Err(format_err(
                    "new recipient region contains a different slot kind",
                ));
            }
            remaining = &remaining[used..];
        }
        if !remaining.is_empty() {
            return Err(format_err("new key slot region has trailing bytes"));
        }
    } else {
        let (readback, _) = unlock_slots(slots, count, &secret)
            .map_err(|_| format_err("new key slot readback failed"))?;
        if *readback != *dek {
            return Err(format_err("new key slot readback changed the DEK"));
        }
    }
    Ok(())
}

fn plan_generation(
    mut sb: Superblock,
    file_len: u64,
    slot_len: u64,
    count: u16,
    slot_flags: u32,
    signed: bool,
) -> Result<(Superblock, u64), PaktError> {
    sb.generation = sb
        .generation
        .checked_add(1)
        .ok_or_else(|| format_err("rekey generation overflow"))?;
    sb.prev_superblock = file_len
        .checked_sub(SUPERBLOCK_TAIL_LEN as u64)
        .ok_or_else(|| format_err("source superblock pair missing"))?;
    sb.brick_dir_offset = file_len;
    let dir_len = sb
        .total_bricks
        .checked_mul(BRICK_DIR_ENTRY_LEN as u64)
        .ok_or_else(|| format_err("directory length overflow"))?;
    let dir_end = file_len
        .checked_add(dir_len)
        .ok_or_else(|| format_err("rekey directory end overflow"))?;
    sb.fec_table_offset = if sb.flags & SB_FLAG_FEC != 0 {
        dir_end
    } else {
        0
    };
    sb.key_slots_offset = dir_end
        .checked_add(u64::from(sb.fec_table_len))
        .ok_or_else(|| format_err("rekey FEC table end overflow"))?;
    sb.key_slot_count = count;
    let slots_end = sb
        .key_slots_offset
        .checked_add(slot_len)
        .ok_or_else(|| format_err("rekey key slot end overflow"))?;
    sb.flags = (sb.flags & SB_FLAG_FEC) | slot_flags;
    sb.signature_offset = 0;
    sb.signature_len = 0;
    if signed {
        sb.flags |= SB_FLAG_SIGNED;
        sb.signature_offset = slots_end;
        sb.signature_len = SIGNATURE_BLOCK_LEN as u32;
    }
    let archive_len = slots_end
        .checked_add(u64::from(sb.signature_len))
        .and_then(|v| v.checked_add(SUPERBLOCK_TAIL_LEN as u64))
        .ok_or_else(|| format_err("rekey archive length overflow"))?;
    sb.validate_offsets(archive_len, slot_len)?;
    Ok((sb, archive_len))
}

struct CopyProgress<'a> {
    control: OperationControl<'a>,
    copied: u64,
    total_len: u64,
}

impl CopyProgress<'_> {
    fn finish_chunk(&mut self, len: u64) {
        self.copied = self.copied.saturating_add(len);
        self.control.emit(
            ProgressPhase::Rekey,
            0,
            None,
            self.copied,
            Some(self.total_len),
        );
    }
}

fn copy_region<S: BrickSource + ?Sized, W: Write>(
    source: &S,
    writer: &mut W,
    mut offset: u64,
    mut remaining: u64,
    buffer: &mut [u8],
    progress: &mut CopyProgress<'_>,
) -> Result<(), StreamError> {
    while remaining > 0 {
        progress.control.check_pakt()?;
        let len = remaining.min(buffer.len() as u64) as usize;
        source.read_at(offset, &mut buffer[..len])?;
        writer.write_all(&buffer[..len])?;
        offset = offset
            .checked_add(len as u64)
            .ok_or_else(|| format_err("rekey copy offset overflow"))?;
        remaining -= len as u64;
        progress.finish_chunk(len as u64);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
