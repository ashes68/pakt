//! Full-archive verification core (per-brick verification, FEC parity and ordered commit).

//! Uses parent stream imports; no archive state is mutated here.

use super::read::{
    dicts_table_bytes, visit_extents, BrickReadContext, FusedExtractSink, SharedFileAssembler,
};
use super::unlock::FEC_STREAM_CHUNK;
use super::*;
use crate::control::OperationContext;
use crate::error::EngineError;
use crate::report::OwnedTaskGuard;

pub(super) struct BrickJobOutput {
    leaf: [u8; 32],
    shape: BrickShape,
    logical: Vec<u8>,
}

pub(super) struct VerifyScan<'a> {
    manifest: &'a OwnedManifest,
    content_key: Option<&'a Zeroizing<[u8; 32]>>,
    hash_single_pass: bool,
    hash_extents: std::iter::Peekable<std::vec::IntoIter<&'a Extent>>,
    active_hash: Option<(u64, KeyedHasher)>,
    hash_mismatch: bool,
    shapes: Vec<BrickShape>,
    leaves: Vec<[u8; 32]>,
}

impl<'a> VerifyScan<'a> {
    fn new(
        manifest: &'a OwnedManifest,
        hash_extents: Vec<&'a Extent>,
        hash_single_pass: bool,
        content_key: Option<&'a Zeroizing<[u8; 32]>>,
        brick_count: usize,
    ) -> Self {
        Self {
            manifest,
            content_key,
            hash_single_pass,
            hash_extents: hash_extents.into_iter().peekable(),
            active_hash: None,
            hash_mismatch: false,
            shapes: Vec::with_capacity(brick_count),
            leaves: Vec::with_capacity(brick_count),
        }
    }

    fn consume(&mut self, brick_index: u64, out: BrickJobOutput) {
        self.leaves.push(out.leaf);
        if let Some(key) = self.content_key.filter(|_| self.hash_single_pass) {
            while let Some(extent) = self
                .hash_extents
                .next_if(|extent| extent.brick_index == brick_index)
            {
                let (_, hasher) = self
                    .active_hash
                    .get_or_insert_with(|| (extent.entry_index, KeyedHasher::new(key)));
                // The structural pass below reports out-of-range extents
                // before any accumulated hash failure is returned.
                if let (Ok(start), Ok(end)) = (
                    usize::try_from(extent.raw_offset),
                    usize::try_from(extent.raw_offset + extent.length),
                ) {
                    if let Some(bytes) = out.logical.get(start..end) {
                        hasher.update(bytes);
                    }
                }
                if self
                    .hash_extents
                    .peek()
                    .is_none_or(|next| next.entry_index != extent.entry_index)
                {
                    if let Some((entry_index, hasher)) = self.active_hash.take() {
                        self.hash_mismatch |= self.manifest.files[entry_index as usize]
                            .content_hash
                            != Some(hasher.finalize());
                    }
                }
            }
        }
        self.shapes.push(out.shape);
    }

    fn finish(self) -> (Vec<BrickShape>, Vec<[u8; 32]>, bool) {
        (self.shapes, self.leaves, self.hash_mismatch)
    }
}

pub(super) struct BrickVerifyContext<'a, S: BrickSource + ?Sized> {
    source: &'a S,
    sb: &'a Superblock,
    dek: &'a [u8; 32],
    directory: &'a [DirectoryEntry],
    dicts: &'a [(u8, Vec<u8>)],
    dict_table_bytes: u64,
    manifest_end: u64,
}

/// Compute a PARITY brick's Merkle leaf while streaming its raw payload in
/// 64 KiB chunks. PARITY payloads are never AEAD-opened and do not consume
/// `max_decoder_mem_kib` whole-brick budget.
pub(super) fn read_parity_brick_leaf<S: BrickSource + ?Sized>(
    source: &S,
    sb: &Superblock,
    index: u64,
    entry: DirectoryEntry,
) -> Result<[u8; 32], PaktError> {
    if sb.flags & SB_FLAG_FEC == 0 {
        return Err(err(
            ErrorCode::BrickHeader,
            "PARITY brick is not allowed when FEC is absent",
        ));
    }
    let handle = read_brick_header_with_directory_entry(source, sb, index, entry)?;
    if handle.header.flags & BRICK_FLAG_PARITY == 0 {
        return Err(err(
            ErrorCode::BrickHeader,
            "PARITY brick header is missing the PARITY flag",
        ));
    }
    let mut leaf = LeafHasher::new(&handle.header)?;
    let mut offset = handle
        .entry
        .brick_offset
        .checked_add(BRICK_HEADER_LEN as u64)
        .ok_or_else(|| format_err("PARITY brick payload offset overflow"))?;
    let mut remaining = u64::from(handle.entry.stored_len);
    let mut buf = [0u8; FEC_STREAM_CHUNK];
    while remaining > 0 {
        let want = usize::try_from(remaining.min(FEC_STREAM_CHUNK as u64))
            .map_err(|_| format_err("PARITY chunk length overflow"))?;
        source.read_at(offset, &mut buf[..want])?;
        leaf.update(&buf[..want]);
        offset = offset
            .checked_add(want as u64)
            .ok_or_else(|| format_err("PARITY payload offset overflow"))?;
        remaining -= want as u64;
    }
    Ok(leaf.finalize())
}

pub(super) fn verify_fec_parity_macs<S: BrickSource + ?Sized>(
    source: &S,
    directory: &[DirectoryEntry],
    fec_table: Option<&FecTable>,
    dek: &[u8; 32],
) -> Result<(), PaktError> {
    let Some(table) = fec_table else {
        return Ok(());
    };
    for stripe in &table.entries {
        let mut hasher = ParityMacHasher::new(dek, stripe.stripe_id)?;
        for parity_pos in 0..stripe.parity_count {
            let brick_index = stripe
                .parity_start_brick
                .checked_add(u64::from(parity_pos))
                .ok_or_else(|| format_err("FEC parity brick index overflow"))?;
            let entry = directory
                .get(to_usize(brick_index, "FEC parity brick index overflow")?)
                .ok_or_else(|| format_err("FEC parity brick missing from directory"))?;
            if entry.flags & BRICK_FLAG_PARITY == 0 || entry.stored_len != stripe.block_len {
                return Err(format_err(
                    "PARITY brick disagrees with FEC table during parity_mac check",
                ));
            }
            let mut offset = entry
                .brick_offset
                .checked_add(BRICK_HEADER_LEN as u64)
                .ok_or_else(|| format_err("PARITY payload offset overflow"))?;
            let mut remaining = u64::from(stripe.block_len);
            let mut buf = [0u8; FEC_STREAM_CHUNK];
            while remaining > 0 {
                let want = usize::try_from(remaining.min(FEC_STREAM_CHUNK as u64))
                    .map_err(|_| format_err("PARITY chunk length overflow"))?;
                source.read_at(offset, &mut buf[..want])?;
                hasher.update(&buf[..want]);
                offset = offset
                    .checked_add(want as u64)
                    .ok_or_else(|| format_err("PARITY payload offset overflow"))?;
                remaining -= want as u64;
            }
        }
        hasher.verify(&stripe.parity_mac)?;
    }
    Ok(())
}

pub(super) fn decode_brick_verified<S: BrickSource + ?Sized>(
    context: &BrickVerifyContext<'_, S>,
    index: u64,
    observe: &mut impl FnMut(crate::layout::VerifyPhase),
    frame_workers: usize,
) -> Result<BrickJobOutput, PaktError> {
    use crate::layout::VerifyPhase;

    let source = context.source;
    let sb = context.sb;
    let dek = context.dek;
    let dicts = context.dicts;
    let directory_entry = *context
        .directory
        .get(to_usize(index, "brick index overflow")?)
        .ok_or_else(|| format_err("brick index out of range"))?;
    let is_parity = directory_entry.flags & BRICK_FLAG_PARITY != 0;
    if is_parity {
        observe(VerifyPhase::Read);
        let leaf = read_parity_brick_leaf(source, sb, index, directory_entry)?;
        observe(VerifyPhase::Other);
        return Ok(BrickJobOutput {
            leaf,
            shape: BrickShape {
                logical_len: 0,
                frames: Vec::new(),
            },
            logical: Vec::new(),
        });
    }
    observe(VerifyPhase::Read);
    let (handle, payload) = read_brick_budgeted_with_directory_entry(
        source,
        sb,
        index,
        directory_entry,
        context.dict_table_bytes,
    )?;
    let leaf = leaf_hash(&handle.header, &payload)?;
    observe(VerifyPhase::Open);
    let opened = open_brick(dek, &handle.header, &payload)?;
    drop(payload);
    let expected_len = handle
        .header
        .stored_len
        .checked_sub(16)
        .ok_or_else(|| format_err("brick stored_len underflow"))?;
    if opened.len() != to_usize(u64::from(expected_len), "brick plaintext overflow")?
        || !opened
            .len()
            .is_multiple_of(to_usize(u64::from(sb.pad_unit), "pad_unit overflow")?)
    {
        return Err(err(ErrorCode::RawLen, "brick plaintext length mismatch"));
    }
    let is_manifest = index >= sb.manifest_brick && index < context.manifest_end;
    observe(VerifyPhase::Other);
    if is_manifest {
        let raw = decode_single_frame_raw(&opened, sb)?;
        let len =
            u64::try_from(raw.len()).map_err(|_| format_err("manifest frame length overflow"))?;
        Ok(BrickJobOutput {
            leaf,
            shape: BrickShape {
                logical_len: len,
                frames: vec![FrameSpan {
                    raw_start: 0,
                    raw_len: len,
                }],
            },
            logical: Vec::new(),
        })
    } else {
        let parsed =
            parse_brick_frames_parallel_observed(&opened, sb, dicts, frame_workers, &mut *observe)?;
        observe(VerifyPhase::Other);
        let logical_len = parsed.logical.len() as u64;
        Ok(BrickJobOutput {
            leaf,
            shape: BrickShape {
                logical_len,
                frames: parsed.frames,
            },
            logical: parsed.logical,
        })
    }
}

struct ScanOutcome {
    shapes: Vec<BrickShape>,
    leaves: Vec<[u8; 32]>,
    hash_mismatch: bool,
    hash_single_pass: bool,
    content_key: Option<Zeroizing<[u8; 32]>>,
}

fn manifest_brick_end(sb: &Superblock) -> Result<u64, PaktError> {
    sb.manifest_brick
        .checked_add(u64::from(sb.manifest_brick_count))
        .ok_or_else(|| format_err("manifest brick range overflow"))
}

/// Decode and verify every brick in ascending index order while emitting
/// `Verify` progress. `on_brick` runs on the coordinating thread with each
/// verified brick before its frame spans are folded into the scan result.
///
/// With `hash_content` the scan also verifies each file's `content_hash` in a
/// single pass when extents are laid out consecutively (and reports the
/// residual mismatch flag for the caller's fallback pass); fused extraction
/// hashes files itself while delivering bytes and passes `false`.
#[allow(clippy::too_many_arguments)]
fn scan_archive_bricks<S, E, F>(
    source: &S,
    sb: &Superblock,
    dek: &[u8; 32],
    directory: &[DirectoryEntry],
    dicts: &[(u8, Vec<u8>)],
    dict_table_bytes: u64,
    manifest_end: u64,
    manifest: &OwnedManifest,
    file_len: u64,
    options: ReadOptions,
    control: OperationControl<'_>,
    recorder: Option<&ExecutionRecorder>,
    observe: &mut impl FnMut(crate::layout::VerifyPhase),
    hash_content: bool,
    mut on_brick: F,
) -> Result<ScanOutcome, E>
where
    S: BrickSource + ?Sized,
    E: From<PaktError>,
    F: FnMut(u64, &BrickJobOutput) -> Result<(), E>,
{
    use crate::layout::VerifyPhase;

    // Official writers lay out each file's extents consecutively in physical
    // order, including when multiple solid members share a frame. Hash that
    // common case during the verification scan, with only one active hasher.
    // Keep the existing file-order reader for valid interleaved layouts.
    let (hash_extents, hash_single_pass, content_key) = if hash_content {
        let mut hash_extents: Vec<_> = manifest
            .extents
            .iter()
            .filter(|extent| {
                manifest.files[extent.entry_index as usize]
                    .content_hash
                    .is_some()
            })
            .collect();
        hash_extents.sort_unstable_by_key(|extent| (extent.brick_index, extent.raw_offset));
        let hash_single_pass = hash_extents
            .chunk_by(|a, b| a.entry_index == b.entry_index)
            .all(|group| {
                group.len() == manifest.extents_by_file[group[0].entry_index as usize].len()
            });
        let content_key = if manifest
            .files
            .iter()
            .any(|file| file.content_hash.is_some())
        {
            Some(Zeroizing::new(derive::file_hash_key(dek)?))
        } else {
            None
        };
        (hash_extents, hash_single_pass, content_key)
    } else {
        (Vec::new(), false, None)
    };

    let brick_count = to_usize(sb.total_bricks, "total_bricks overflow")?;
    let reserve_kib = u64::from(effective_mem_limit(sb.max_decoder_mem_kib));
    let heavy_brick_count = directory
        .iter()
        .enumerate()
        .filter(|(index, entry)| {
            let index = *index as u64;
            entry.flags & BRICK_FLAG_PARITY == 0
                && !(index >= sb.manifest_brick && index < manifest_end)
        })
        .count();
    // Manifest and PARITY bricks do little CPU work; only data bricks count
    // toward useful brick-level parallelism. When fewer than two data bricks
    // exist (or the window fits one brick), use those threads inside a
    // multi-frame data brick instead of spawning idle brick workers.
    let read_schedule = plan_read(options, sb.total_bricks, reserve_kib, heavy_brick_count);
    if let Some(recorder) = recorder {
        recorder.begin_verify(read_schedule, options, reserve_kib);
    }
    let mut scan = VerifyScan::new(
        manifest,
        hash_extents,
        hash_single_pass,
        content_key.as_ref(),
        brick_count,
    );
    let verify_context = BrickVerifyContext {
        source,
        sb,
        dek,
        directory,
        dicts,
        dict_table_bytes,
        manifest_end,
    };
    let mut processed_bytes = 0u64;
    if !read_schedule.brick_parallel() {
        for i in 0..sb.total_bricks {
            control.check_pakt()?;
            let _guard = recorder.map(|recorder| recorder.begin_owned_task());
            let decoded =
                decode_brick_verified(&verify_context, i, observe, read_schedule.frame_workers)?;
            processed_bytes = processed_bytes.saturating_add(decoded.shape.logical_len);
            on_brick(i, &decoded)?;
            scan.consume(i, decoded);
            if let Some(recorder) = recorder {
                recorder.note_completed();
            }
            control.emit(
                ProgressPhase::Verify,
                i.saturating_add(1),
                Some(sb.total_bricks),
                processed_bytes,
                Some(file_len),
            );
        }
    } else {
        for_each_ordered::<(BrickJobOutput, Option<OwnedTaskGuard>), _, _, E>(
            brick_count,
            read_schedule.brick_slots,
            |job| {
                let guard = recorder.map(|recorder| recorder.begin_owned_task());
                let mut ignore = |_phase: VerifyPhase| {};
                let decoded = decode_brick_verified(&verify_context, job as u64, &mut ignore, 1)?;
                Ok((decoded, guard))
            },
            |job, (decoded, _guard)| {
                control.check_pakt()?;
                processed_bytes = processed_bytes.saturating_add(decoded.shape.logical_len);
                on_brick(job as u64, &decoded)?;
                scan.consume(job as u64, decoded);
                if let Some(recorder) = recorder {
                    recorder.note_completed();
                }
                control.emit(
                    ProgressPhase::Verify,
                    (job as u64).saturating_add(1),
                    Some(sb.total_bricks),
                    processed_bytes,
                    Some(file_len),
                );
                Ok(())
            },
        )?;
    }
    let (shapes, leaves, hash_mismatch) = scan.finish();
    Ok(ScanOutcome {
        shapes,
        leaves,
        hash_mismatch,
        hash_single_pass,
        content_key,
    })
}

/// Validate every manifest extent against decoded brick frame spans, SOLID
/// single-frame rules and intra-brick non-overlap.
fn validate_manifest_ranges(
    manifest: &OwnedManifest,
    shapes: &[BrickShape],
) -> Result<(), PaktError> {
    for extent in &manifest.extents {
        let brick_index = to_usize(extent.brick_index, "extent brick index overflow")?;
        let shape = shapes
            .get(brick_index)
            .ok_or_else(|| format_err("extent defines a missing brick"))?;
        let end = extent
            .raw_offset
            .checked_add(extent.length)
            .ok_or_else(|| format_err("extent range overflow"))?;
        if end > shape.logical_len {
            return Err(format_err("extent exceeds brick logical byte stream"));
        }
        let inside_one_frame = shape.frames.iter().any(|frame| {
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
    }
    // SOLID: each member's extents must lie within one frame of its single brick.
    for group in &manifest.solid_groups {
        for &member in &group.members {
            let member_index = to_usize(member, "SOLID member index overflow")?;
            let member_extents = &manifest.extents_by_file[member_index];
            let brick_index = to_usize(
                member_extents
                    .first()
                    .ok_or_else(|| format_err("SOLID member has no extents"))?
                    .brick_index,
                "extent brick index overflow",
            )?;
            let shape = shapes
                .get(brick_index)
                .ok_or_else(|| format_err("SOLID member brick missing"))?;
            let Some(first) = member_extents.first() else {
                return Err(format_err("SOLID member has no extents"));
            };
            let first_end = first
                .raw_offset
                .checked_add(first.length)
                .ok_or_else(|| format_err("extent range overflow"))?;
            let frame_index = shape
                .frames
                .iter()
                .position(|frame| {
                    let Some(frame_end) = frame.raw_start.checked_add(frame.raw_len) else {
                        return false;
                    };
                    first.raw_offset >= frame.raw_start
                        && first.raw_offset < frame_end
                        && first_end <= frame_end
                })
                .ok_or_else(|| format_err("SOLID member extent not in one frame"))?;
            for extent in member_extents {
                let end = extent
                    .raw_offset
                    .checked_add(extent.length)
                    .ok_or_else(|| format_err("extent range overflow"))?;
                let frame = &shape.frames[frame_index];
                let frame_end = frame
                    .raw_start
                    .checked_add(frame.raw_len)
                    .ok_or_else(|| format_err("frame range overflow"))?;
                if extent.brick_index != first.brick_index
                    || extent.raw_offset < frame.raw_start
                    || extent.raw_offset >= frame_end
                    || end > frame_end
                {
                    return Err(format_err("SOLID member must occupy at most one frame"));
                }
            }
        }
    }
    let mut ranges: Vec<(u64, u64, u64)> = manifest
        .extents
        .iter()
        .map(|extent| {
            (
                extent.brick_index,
                extent.raw_offset,
                extent.raw_offset + extent.length,
            )
        })
        .collect();
    ranges.sort_unstable_by_key(|&(brick, start, _)| (brick, start));
    for pair in ranges.windows(2) {
        if pair[0].0 == pair[1].0 && pair[1].1 < pair[0].2 {
            return Err(format_err("extents overlap within a brick"));
        }
    }
    Ok(())
}

pub(super) fn verify_archive_core<S: BrickSource + ?Sized>(
    source: &S,
    file_len: u64,
    secret: Secret<'_>,
    expect_root: Option<[u8; 32]>,
    options: ReadOptions,
    mut observe: impl FnMut(crate::layout::VerifyPhase),
    context: OperationContext<'_>,
) -> Result<(VerifiedSummary, PreparedArchive), PaktError> {
    use crate::layout::VerifyPhase;

    let control = context.control();
    let recorder = context.recorder();
    control.check_pakt()?;
    observe(VerifyPhase::Other);
    let unlocked = unlock_source(source, file_len, secret)?;
    let signature_fingerprint = unlocked.signature_fingerprint;
    let used_mirror = unlocked.used_mirror;
    let sb = unlocked.sb;
    let directory = unlocked.directory;
    let fec_table = unlocked.fec_table;
    let dek = unlocked.dek;
    let manifest_raw = read_manifest_bytes_with_directory(source, &sb, &dek, &directory)?;
    let manifest = parse_owned_manifest(&manifest_raw, &sb)?;
    validate_manifest_fec_cross_fields(&directory, fec_table.as_ref(), &manifest)?;
    let dicts = load_dictionary_table(source, &sb, &dek, &directory, &manifest.dicts)?;
    let dict_table_bytes = dicts_table_bytes(&dicts)?;
    let manifest_end = manifest_brick_end(&sb)?;

    let scan = scan_archive_bricks(
        source,
        &sb,
        &dek,
        &directory,
        &dicts,
        dict_table_bytes,
        manifest_end,
        &manifest,
        file_len,
        options,
        control,
        recorder,
        &mut observe,
        true,
        |_, _| Ok::<(), PaktError>(()),
    )?;
    let mut hash_mismatch = scan.hash_mismatch;
    verify_fec_parity_macs(source, &directory, fec_table.as_ref(), &dek)?;
    let root = merkle_root(&scan.leaves)?;
    if root != sb.merkle_root {
        return Err(err(ErrorCode::Merkle, "Merkle root mismatch"));
    }
    validate_manifest_ranges(&manifest, &scan.shapes)?;

    if let Some(key) = scan.content_key.as_ref() {
        let read_context = BrickReadContext {
            source,
            sb: &sb,
            dek: &dek,
            directory: &directory,
            dicts: &dicts,
            dict_table_bytes,
        };
        let mut cache = None;
        for (entry_index, file) in manifest.files.iter().enumerate() {
            let Some(expected_hash) = file.content_hash else {
                continue;
            };
            if scan.hash_single_pass && file.size != 0 {
                continue;
            }
            let mut hasher = KeyedHasher::new(key);
            visit_extents(
                &read_context,
                &manifest.extents_by_file[entry_index],
                &mut cache,
                |bytes| {
                    hasher.update(bytes);
                    Ok(())
                },
            )?;
            hash_mismatch |= hasher.finalize() != expected_hash;
        }
        if hash_mismatch {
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
    let entries = manifest
        .files
        .iter()
        .map(|file| VerifiedSummaryEntry {
            path: file.path.clone(),
            kind: file.kind,
            size: file.size,
            mode: file.mode,
            mtime_ns: file.mtime_ns,
        })
        .collect();
    let summary = VerifiedSummary {
        entries,
        name_policy: manifest.name_policy,
        merkle_root: root,
        used_mirror,
        superblock: sb,
        signature_fingerprint,
    };
    let prepared = PreparedArchive {
        sb,
        used_mirror,
        dek,
        directory,
        manifest,
        dicts,
    };
    Ok((summary, prepared))
}

fn fused_pakt(err: PaktError) -> EngineError {
    crate::control::engine_from_pakt(err)
}

/// Map the internal cancellation sentinel that travelled through a generic
/// `From<PaktError>` conversion back to [`EngineError::Cancelled`]; every other
/// error passes through unchanged.
fn normalize_fused_error(err: EngineError) -> EngineError {
    match err {
        EngineError::Pakt(ref pakt) if crate::control::is_cancelled_pakt(pakt) => {
            EngineError::Cancelled
        }
        other => other,
    }
}

/// Single-pass fused whole-archive verification and full extraction.
///
/// Unlocks and prepares the archive once, then scans every brick exactly once.
/// While the verification scan walks bricks in ascending index order, every
/// decoded data brick is also dispatched to the selected regular files so the
/// sink can write temporary files and check each file's `size` and
/// `content_hash` in the same pass. Nothing is published here: if any check
/// fails the caller discards the temporary files.
///
/// Returns `Ok(false)` without calling `sink.prepare` when a file's extents are
/// not ordered by non-decreasing brick index; the caller then falls back to the
/// legacy verification + per-member extraction path.
pub(super) fn verify_and_extract_full<S: BrickSource + ?Sized>(
    source: &S,
    file_len: u64,
    secret: Secret<'_>,
    options: ReadOptions,
    control: OperationControl<'_>,
    sink: &mut dyn FusedExtractSink,
) -> Result<bool, EngineError> {
    control.check()?;
    options.validate().map_err(fused_pakt)?;
    let unlocked = unlock_source(source, file_len, secret).map_err(fused_pakt)?;
    let sb = unlocked.sb;
    let directory = unlocked.directory;
    let fec_table = unlocked.fec_table;
    let dek = unlocked.dek;
    let manifest_raw =
        read_manifest_bytes_with_directory(source, &sb, &dek, &directory).map_err(fused_pakt)?;
    let manifest = parse_owned_manifest(&manifest_raw, &sb).map_err(fused_pakt)?;
    validate_manifest_fec_cross_fields(&directory, fec_table.as_ref(), &manifest)
        .map_err(fused_pakt)?;
    let dicts = load_dictionary_table(source, &sb, &dek, &directory, &manifest.dicts)
        .map_err(fused_pakt)?;
    let dict_table_bytes = dicts_table_bytes(&dicts).map_err(fused_pakt)?;
    let manifest_end = manifest_brick_end(&sb).map_err(fused_pakt)?;

    let file_indices: Vec<usize> = manifest
        .files
        .iter()
        .enumerate()
        .filter(|(_, file)| file.kind == 1)
        .map(|(index, _)| index)
        .collect();
    let Some(mut assembler) =
        SharedFileAssembler::new(&manifest, &dek, file_indices).map_err(fused_pakt)?
    else {
        return Ok(false);
    };
    sink.prepare(&manifest)?;
    assembler.emit_empty_files(&manifest, sink)?;

    let mut observe = |_phase: crate::layout::VerifyPhase| {};
    let scan = scan_archive_bricks::<S, EngineError, _>(
        source,
        &sb,
        &dek,
        &directory,
        &dicts,
        dict_table_bytes,
        manifest_end,
        &manifest,
        file_len,
        options,
        control,
        None,
        &mut observe,
        false,
        |index, output| {
            assembler.on_brick(
                &manifest,
                index,
                &output.shape.frames,
                &output.logical,
                sink,
            )
        },
    )
    .map_err(normalize_fused_error)?;
    verify_fec_parity_macs(source, &directory, fec_table.as_ref(), &dek).map_err(fused_pakt)?;
    let root = merkle_root(&scan.leaves).map_err(fused_pakt)?;
    if root != sb.merkle_root {
        return Err(fused_pakt(err(ErrorCode::Merkle, "Merkle root mismatch")));
    }
    validate_manifest_ranges(&manifest, &scan.shapes).map_err(fused_pakt)?;
    assembler.ensure_complete()?;
    Ok(true)
}
