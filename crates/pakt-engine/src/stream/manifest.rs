//! Owned manifest parsing, cross-field validation and dictionary table loading.

//! Specialized manifest validation stays separate from the streaming state machine.

use super::*;

#[derive(Debug, Clone)]
pub struct ManifestFileMeta {
    pub kind: u8,
    pub path: String,
    pub mode: u16,
    pub mtime_ns: i64,
    pub size: u64,
    pub content_hash: Option<[u8; 32]>,
}

#[derive(Debug, Clone)]
pub struct OwnedManifest {
    pub name_policy: u8,
    pub files: Vec<ManifestFileMeta>,
    pub extents: Vec<Extent>,
    pub extents_by_file: Vec<Vec<Extent>>,
    pub solid_groups: Vec<SolidGroup>,
    pub dicts: Vec<DictEntry>,
}

/// Validate M2-S5 DICTS/SOLID cross-table rules against superblock brick
/// ranges and FILES/EXTENTS. Exposed for golden-vector and conformance checks.
pub fn validate_manifest_against_superblock(
    manifest_raw: &[u8],
    sb: &Superblock,
) -> Result<(), PaktError> {
    parse_owned_manifest(manifest_raw, sb).map(|_| ())
}

pub(super) fn parse_owned_manifest(
    manifest_raw: &[u8],
    sb: &Superblock,
) -> Result<OwnedManifest, PaktError> {
    let view = decode_manifest(manifest_raw)?;
    if view.meta.pad_unit != sb.pad_unit || view.meta.max_decoder_mem_kib != sb.max_decoder_mem_kib
    {
        return Err(format_err("manifest META fields disagree with superblock"));
    }
    if view.meta.name_policy > NAME_POLICY_PORTABLE {
        return Err(format_err("name_policy must be 0 or 1"));
    }
    let mut files: Vec<ManifestFileMeta> = Vec::new();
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
        files.push(ManifestFileMeta {
            kind: file.kind,
            path: file.path.to_owned(),
            mode: file.mode,
            mtime_ns: file.mtime_ns,
            size: file.size,
            content_hash: file.content_hash.copied(),
        });
    }
    let paths: Vec<&[u8]> = files.iter().map(|entry| entry.path.as_bytes()).collect();
    let kinds: Vec<u8> = files.iter().map(|entry| entry.kind).collect();
    validate_tree_paths(&paths, &kinds, view.meta.name_policy)?;

    let manifest_end = sb
        .manifest_brick
        .checked_add(u64::from(sb.manifest_brick_count))
        .ok_or_else(|| format_err("manifest brick range overflow"))?;
    let mut extents_by_file: Vec<Vec<Extent>> = vec![Vec::new(); files.len()];
    let mut extents: Vec<Extent> = Vec::new();
    let mut ranges: Vec<(u64, u64, u64)> = Vec::new();
    for item in view.extents.iter() {
        let extent = item?;
        if extent.length == 0 {
            return Err(format_err("extent length must be non-zero"));
        }
        let entry_index = to_usize(extent.entry_index, "extent entry_index overflow")?;
        if entry_index >= files.len() {
            return Err(format_err("extent entry_index out of range"));
        }
        if extent.brick_index >= sb.total_bricks
            || (extent.brick_index >= sb.manifest_brick && extent.brick_index < manifest_end)
        {
            return Err(format_err(
                "extent must not reference a manifest or out-of-range brick",
            ));
        }
        let end = extent
            .raw_offset
            .checked_add(extent.length)
            .ok_or_else(|| format_err("extent range overflow"))?;
        extents_by_file[entry_index].push(extent);
        ranges.push((extent.brick_index, extent.raw_offset, end));
        extents.push(extent);
    }
    ranges.sort_unstable_by_key(|&(brick, start, _)| (brick, start));
    for pair in ranges.windows(2) {
        if pair[0].0 == pair[1].0 && pair[1].1 < pair[0].2 {
            return Err(format_err("extents overlap within a brick"));
        }
    }
    for (entry_index, file) in files.iter().enumerate() {
        let file_extents = &extents_by_file[entry_index];
        if file.kind == 2 {
            if !file_extents.is_empty() {
                return Err(format_err("directory entry must have zero extents"));
            }
            continue;
        }
        let mut sum = 0u64;
        for extent in file_extents {
            sum = sum
                .checked_add(extent.length)
                .ok_or_else(|| format_err("file extent length overflow"))?;
        }
        if sum != file.size {
            return Err(format_err("file extents length sum does not equal size"));
        }
        if file.size == 0 && !file_extents.is_empty() {
            return Err(format_err("zero-byte file must have zero extents"));
        }
    }
    // DICTS/SOLID cross-table validation (E-M2-12).
    let mut dict_bricks: Vec<u64> = Vec::new();
    for entry in &view.dicts {
        if entry.brick_index >= sb.total_bricks
            || (entry.brick_index >= sb.manifest_brick && entry.brick_index < manifest_end)
        {
            return Err(format_err(
                "DICTS brick_index must reference a non-manifest data brick",
            ));
        }
        if dict_bricks.contains(&entry.brick_index) {
            return Err(format_err("DICTS brick_index must be distinct"));
        }
        dict_bricks.push(entry.brick_index);
    }
    if !dict_bricks.is_empty() {
        for extent in &extents {
            if dict_bricks.contains(&extent.brick_index) {
                return Err(format_err("EXTENTS must not reference a DICTS brick"));
            }
        }
    }
    let mut file_group: Vec<Option<usize>> = vec![None; files.len()];
    let mut prev_group_end: Option<u64> = None;
    for (group_index, group) in view.solid_groups.iter().enumerate() {
        let group_end = group
            .first_brick
            .checked_add(group.brick_count)
            .ok_or_else(|| format_err("SOLID brick range overflow"))?;
        if group.brick_count == 0
            || group.first_brick >= sb.total_bricks
            || group_end > sb.total_bricks
        {
            return Err(format_err("SOLID brick range out of range"));
        }
        if group.first_brick < manifest_end && group_end > sb.manifest_brick {
            return Err(format_err(
                "SOLID brick range must not cover manifest bricks",
            ));
        }
        for &dict_brick in &dict_bricks {
            if dict_brick >= group.first_brick && dict_brick < group_end {
                return Err(format_err("SOLID brick range must not cover a DICTS brick"));
            }
        }
        if let Some(prev_end) = prev_group_end {
            if group.first_brick < prev_end {
                return Err(format_err("SOLID brick ranges overlap"));
            }
        }
        prev_group_end = Some(group_end);
        for &member in &group.members {
            let member_index = to_usize(member, "SOLID member index overflow")?;
            let Some(file) = files.get(member_index) else {
                return Err(format_err("SOLID member index out of range"));
            };
            if file.kind != 1 || file.size == 0 {
                return Err(format_err("SOLID members must be non-empty regular files"));
            }
            if file_group[member_index].replace(group_index).is_some() {
                return Err(format_err("file appears in more than one SOLID group"));
            }
            let member_extents = &extents_by_file[member_index];
            if member_extents.is_empty() {
                return Err(format_err("SOLID member must have at least one extent"));
            }
            let mut member_brick: Option<u64> = None;
            for extent in member_extents {
                if extent.brick_index < group.first_brick || extent.brick_index >= group_end {
                    return Err(format_err(
                        "SOLID member extent lies outside its group brick range",
                    ));
                }
                match member_brick {
                    None => member_brick = Some(extent.brick_index),
                    Some(brick) if brick != extent.brick_index => {
                        return Err(format_err(
                            "SOLID member extents must stay within one brick/frame",
                        ));
                    }
                    Some(_) => {}
                }
            }
        }
        // Non-member extents must not occupy the group's brick range.
        for (entry_index, file_extents) in extents_by_file.iter().enumerate() {
            if file_group[entry_index].is_some() {
                continue;
            }
            for extent in file_extents {
                if extent.brick_index >= group.first_brick && extent.brick_index < group_end {
                    return Err(format_err("SOLID brick range is used by a non-member file"));
                }
            }
        }
    }
    Ok(OwnedManifest {
        name_policy: view.meta.name_policy,
        files,
        extents,
        extents_by_file,
        solid_groups: view.solid_groups,
        dicts: view.dicts,
    })
}

pub(super) fn validate_manifest_fec_cross_fields(
    directory: &[DirectoryEntry],
    fec_table: Option<&FecTable>,
    manifest: &OwnedManifest,
) -> Result<(), PaktError> {
    let Some(table) = fec_table else {
        return Ok(());
    };
    let is_parity = |brick_index: u64| -> bool {
        usize::try_from(brick_index)
            .ok()
            .and_then(|index| directory.get(index))
            .is_some_and(|entry| entry.flags & BRICK_FLAG_PARITY != 0)
    };
    for extent in &manifest.extents {
        if is_parity(extent.brick_index) {
            return Err(format_err("EXTENTS must not reference a PARITY brick"));
        }
    }
    for dict in &manifest.dicts {
        if is_parity(dict.brick_index) {
            return Err(format_err("DICTS must not reference a PARITY brick"));
        }
    }
    for group in &manifest.solid_groups {
        let first = to_usize(group.first_brick, "SOLID first_brick overflow")?;
        let end_u64 = group
            .first_brick
            .checked_add(group.brick_count)
            .ok_or_else(|| format_err("SOLID brick range overflow"))?;
        let end = to_usize(end_u64, "SOLID brick range overflow")?;
        let range = directory
            .get(first..end)
            .ok_or_else(|| format_err("SOLID brick range out of directory"))?;
        if range
            .iter()
            .any(|entry| entry.flags & BRICK_FLAG_PARITY != 0)
        {
            return Err(format_err(
                "SOLID brick range must not reference PARITY bricks",
            ));
        }
    }
    for stripe in &table.entries {
        let data_end = stripe
            .data_start_brick
            .checked_add(u64::from(stripe.data_count))
            .ok_or_else(|| format_err("FEC data range overflow"))?;
        for group in &manifest.solid_groups {
            let group_end = group
                .first_brick
                .checked_add(group.brick_count)
                .ok_or_else(|| format_err("SOLID brick range overflow"))?;
            if stripe.data_start_brick < group_end
                && group.first_brick < data_end
                && (stripe.data_start_brick < group.first_brick || data_end > group_end)
            {
                return Err(format_err(
                    "FEC stripe data range must not partially cross a SOLID group",
                ));
            }
        }
    }
    Ok(())
}

pub(super) fn brick_opened_exact_len(
    handle_header_len: u32,
    opened: &[u8],
    pad_unit: usize,
) -> Result<(), PaktError> {
    let expected_len = handle_header_len
        .checked_sub(16)
        .ok_or_else(|| format_err("brick stored_len underflow"))?;
    if opened.len() != to_usize(u64::from(expected_len), "brick plaintext overflow")?
        || !opened.len().is_multiple_of(pad_unit)
    {
        return Err(err(ErrorCode::RawLen, "brick plaintext length mismatch"));
    }
    Ok(())
}

pub(super) fn load_dictionary_table<S: BrickSource + ?Sized>(
    source: &S,
    sb: &Superblock,
    dek: &[u8; 32],
    directory: &[DirectoryEntry],
    dicts: &[DictEntry],
) -> Result<Vec<(u8, Vec<u8>)>, PaktError> {
    let mut table = Vec::with_capacity(dicts.len());
    let pad_unit = to_usize(u64::from(sb.pad_unit), "pad_unit overflow")?;
    let limit_kib = u64::from(effective_mem_limit(sb.max_decoder_mem_kib));
    let mut table_bytes = 0u64;
    for entry in dicts {
        let directory_entry = *directory
            .get(to_usize(
                entry.brick_index,
                "dictionary brick index overflow",
            )?)
            .ok_or_else(|| format_err("dictionary brick missing from directory"))?;
        let (handle, payload) = read_brick_budgeted_with_directory_entry(
            source,
            sb,
            entry.brick_index,
            directory_entry,
            table_bytes,
        )?;
        if handle.header.flags & BRICK_FLAG_PARITY != 0 {
            return Err(format_err(
                "dictionary brick must be an ordinary data brick",
            ));
        }
        let opened = open_brick(dek, &handle.header, &payload)?;
        drop(payload);
        brick_opened_exact_len(handle.header.stored_len, &opened, pad_unit)?;
        let bytes = decode_dictionary_frame(&opened, sb)?;
        table_bytes = table_bytes
            .checked_add(
                u64::try_from(bytes.len()).map_err(|_| format_err("dictionary length overflow"))?,
            )
            .ok_or_else(|| format_err("dictionary table length overflow"))?;
        if table_bytes.div_ceil(1024) + u64::from(crate::codec::CODEC_WORKSPACE_OVERHEAD_KIB)
            > limit_kib
        {
            return Err(err(
                ErrorCode::LocalBudget,
                "resident dictionary table exceeds declared decoder budget",
            ));
        }
        table.push((entry.codec_id, bytes));
    }
    Ok(table)
}
