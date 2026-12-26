//! Archive unlock and keyed repair-prefix helpers shared by positional reads.

//! Reads only superblock/key slots/directory/manifest/FEC metadata; brick payloads are untouched.

use super::*;

pub(super) struct UnlockedArchive {
    pub(super) sb: Superblock,
    pub(super) used_mirror: bool,
    pub(super) dek: Zeroizing<[u8; 32]>,
    pub(super) directory: Vec<DirectoryEntry>,
    pub(super) fec_table: Option<FecTable>,
    pub(super) signature_fingerprint: Option<[u8; 32]>,
}

/// Internal keyed repair base: the existing unlock/verify prefix through
/// manifest/FEC cross-field checks, without touching any brick payloads.
pub(crate) struct RepairArchive {
    pub(crate) directory: Vec<DirectoryEntry>,
    pub(crate) fec_table: FecTable,
    pub(crate) dek: Zeroizing<[u8; 32]>,
}

pub(super) const FEC_STREAM_CHUNK: usize = 65_536;

pub(super) fn unlock_source<S: BrickSource + ?Sized>(
    source: &S,
    file_len: u64,
    secret: Secret<'_>,
) -> Result<UnlockedArchive, PaktError> {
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
    if sb.max_decoder_mem_kib > M1_MAX_DECODER_MEM_KIB {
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
    // E-M3-03.4: for signed archives verify the signature block before
    // sb_mac so T22 signed-owned tampering reports E_SIGNATURE.
    let signature_fingerprint =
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
    let has_fec = sb.flags & SB_FLAG_FEC != 0;
    let after_dir_u64 = if has_fec {
        sb.fec_table_offset
    } else {
        sb.key_slots_offset
    };
    if dir_end_u64 != after_dir_u64 {
        return Err(format_err(
            "brick directory must abut FEC table or key slot region",
        ));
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
    let fec_table_bytes = if has_fec {
        let fec_len = to_usize(u64::from(sb.fec_table_len), "fec table length overflow")?;
        let mut fec_bytes = vec![0u8; fec_len];
        source.read_at(sb.fec_table_offset, &mut fec_bytes)?;
        if blake3_hash(&fec_bytes) != sb.fec_table_hash {
            return Err(err(ErrorCode::HashMismatch, "fec table hash mismatch"));
        }
        Some(fec_bytes)
    } else {
        if sb.fec_table_hash != [0u8; 32] {
            return Err(err(
                ErrorCode::HashMismatch,
                "fec table hash must be zero without FEC",
            ));
        }
        None
    };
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
    let directory = validate_static_directory(&sb, file_len, &brick_dir)?;
    let fec_table = match fec_table_bytes {
        Some(bytes) => {
            let table = FecTable::decode(&bytes)?;
            table.validate_directory_layout(
                sb.total_bricks,
                sb.manifest_brick,
                sb.manifest_brick_count,
                &directory,
            )?;
            Some(table)
        }
        None => None,
    };
    Ok(UnlockedArchive {
        sb,
        used_mirror,
        dek,
        directory,
        fec_table,
        signature_fingerprint,
    })
}

/// Internal unlock + manifest/FEC validation for keyed repair.
pub(crate) fn unlock_for_repair<S: BrickSource + ?Sized>(
    source: &S,
    file_len: u64,
    secret: Secret<'_>,
) -> Result<RepairArchive, PaktError> {
    let UnlockedArchive {
        sb,
        dek,
        directory,
        fec_table,
        ..
    } = unlock_source(source, file_len, secret)?;
    let Some(fec_table) = fec_table else {
        return Err(err(ErrorCode::Arg, "repair requires a FEC archive"));
    };
    let manifest_raw = read_manifest_bytes_with_directory(source, &sb, &dek, &directory)?;
    let manifest = parse_owned_manifest(&manifest_raw, &sb)?;
    validate_manifest_fec_cross_fields(&directory, Some(&fec_table), &manifest)?;
    Ok(RepairArchive {
        directory,
        fec_table,
        dek,
    })
}
