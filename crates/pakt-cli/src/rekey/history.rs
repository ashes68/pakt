//! Plan the byte ranges for explicit, output-only historical slot shredding.

use super::format_err;
use crate::layout::{validate_generation_chain, validate_static_directory};
use crate::signature::verify_signed_superblock;
use crate::source::BrickSource;
use pakt_crypto::hash::{blake3_hash, sb_mac};
use pakt_spec::consts::{
    BRICK_DIR_ENTRY_LEN, BRICK_HEADER_LEN, SUPERBLOCK_LEN, SUPERBLOCK_MAC_COVERED_LEN,
    SUPERBLOCK_TAIL_LEN,
};
use pakt_spec::error::{ErrorCode, PaktError};
use pakt_spec::keyslot::KeySlot;
use pakt_spec::superblock::{select_from_tail, Superblock, SB_FLAG_SIGNED};
use std::ops::Range;

struct Generation {
    sb: Superblock,
    end: u64,
    slots: Range<u64>,
}

/// Walk newest to oldest. Each metadata envelope ends before its successor's
/// directory, and each directory's bricks must avoid every metadata envelope.
/// Only a fully validated, sorted set of ranges is handed to the writer.
pub(super) fn enumerate<S: BrickSource + ?Sized>(
    source: &S,
    file_len: u64,
    current: Superblock,
    dek: &[u8; 32],
) -> Result<Vec<Range<u64>>, PaktError> {
    let mut generations = Vec::new();
    let mut sb = current;
    let mut end = file_len;
    let mut tail = [0u8; SUPERBLOCK_TAIL_LEN];
    let mut selected_base = 0;
    loop {
        let primary = end
            .checked_sub(SUPERBLOCK_TAIL_LEN as u64)
            .ok_or_else(|| format_err("missing historical superblock pair"))?;
        let slots = slot_range(&sb, end, primary)?;
        if sb.generation != current.generation {
            let bytes = &tail[selected_base..selected_base + SUPERBLOCK_LEN];
            verify_signed_superblock(source, &sb, bytes, primary)?;
            if sb_mac(dek, &bytes[..SUPERBLOCK_MAC_COVERED_LEN])? != sb.sb_mac {
                return Err(PaktError::new(
                    ErrorCode::SbMac,
                    "historical superblock sb_mac mismatch",
                ));
            }
        }
        validate_slots(source, &sb, &slots, sb.generation != current.generation)?;
        generations
            .try_reserve(1)
            .map_err(|_| format_err("cannot enumerate historical slot regions"))?;
        generations.push(Generation { sb, end, slots });

        // Preserve the existing magic/version/generation checks and mirror
        // fallback, then require a complete, structurally valid parent pair.
        validate_generation_chain(source, &sb)?;
        if sb.generation == 1 {
            break;
        }
        end = sb
            .prev_superblock
            .checked_add(SUPERBLOCK_TAIL_LEN as u64)
            .ok_or_else(|| format_err("historical superblock end overflow"))?;
        if end > sb.brick_dir_offset || end > primary {
            return Err(format_err("historical metadata overlaps its successor"));
        }
        source.read_at(sb.prev_superblock, &mut tail)?;
        let parent = select_from_tail(&tail)?;
        if parent.superblock.generation != sb.generation - 1 {
            return Err(format_err(
                "historical generation sequence is discontinuous",
            ));
        }
        selected_base = if parent.used_mirror {
            SUPERBLOCK_LEN
        } else {
            0
        };
        sb = parent.superblock;
    }

    generations.reverse();
    for generation in &generations {
        validate_brick_ranges(source, generation, &generations)?;
    }
    Ok(generations
        .into_iter()
        .map(|generation| generation.slots)
        .collect())
}

fn slot_range(sb: &Superblock, end: u64, primary: u64) -> Result<Range<u64>, PaktError> {
    let slots_end = if sb.flags & SB_FLAG_SIGNED == 0 {
        primary
    } else {
        sb.signature_offset
    };
    let slots_len = slots_end
        .checked_sub(sb.key_slots_offset)
        .filter(|&len| len != 0 && slots_end <= primary)
        .ok_or_else(|| format_err("historical key slots have invalid bounds"))?;
    sb.validate_offsets(end, slots_len)?;
    if sb.key_slot_count == 0 {
        return Err(format_err("historical key slot count is zero"));
    }
    Ok(sb.key_slots_offset..slots_end)
}

fn validate_slots<S: BrickSource + ?Sized>(
    source: &S,
    sb: &Superblock,
    range: &Range<u64>,
    allow_previously_shredded: bool,
) -> Result<(), PaktError> {
    let mut bytes = vec![0; (range.end - range.start) as usize];
    source.read_at(range.start, &mut bytes)?;
    // The current generation must be intact. An authenticated, all-zero
    // older region is already in the required state after an earlier shred.
    if allow_previously_shredded && bytes.iter().all(|&byte| byte == 0) {
        return Ok(());
    }
    if blake3_hash(&bytes) != sb.key_slots_hash {
        return Err(PaktError::new(
            ErrorCode::HashMismatch,
            "historical key slot region hash mismatch",
        ));
    }
    let mut remaining = bytes.as_slice();
    for _ in 0..sb.key_slot_count {
        let (_, len) = KeySlot::decode(remaining)
            .map_err(|_| format_err("invalid historical key slot record"))?;
        remaining = &remaining[len..];
    }
    if !remaining.is_empty() {
        return Err(format_err("historical key slots do not consume the region"));
    }
    Ok(())
}

fn validate_brick_ranges<S: BrickSource + ?Sized>(
    source: &S,
    generation: &Generation,
    history: &[Generation],
) -> Result<(), PaktError> {
    let sb = &generation.sb;
    let len = sb
        .total_bricks
        .checked_mul(BRICK_DIR_ENTRY_LEN as u64)
        .and_then(|len| usize::try_from(len).ok())
        .ok_or_else(|| format_err("historical directory length overflow"))?;
    let mut directory = Vec::new();
    directory
        .try_reserve_exact(len)
        .map_err(|_| format_err("cannot read historical directory"))?;
    directory.resize(len, 0);
    source.read_at(sb.brick_dir_offset, &mut directory)?;
    if blake3_hash(&directory) != sb.brick_dir_hash {
        return Err(PaktError::new(
            ErrorCode::HashMismatch,
            "historical directory hash mismatch",
        ));
    }
    for entry in validate_static_directory(sb, generation.end, &directory)? {
        let end = entry
            .brick_offset
            .checked_add(BRICK_HEADER_LEN as u64 + u64::from(entry.stored_len))
            .ok_or_else(|| format_err("historical brick range overflow"))?;
        let next = history.partition_point(|item| item.end <= entry.brick_offset);
        if history
            .get(next)
            .is_some_and(|item| item.sb.brick_dir_offset < end)
        {
            return Err(format_err("a brick overlaps historical metadata"));
        }
    }
    Ok(())
}
