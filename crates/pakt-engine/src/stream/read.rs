//! Positional random-access reader, unified archive inspect and path-open helpers.

//! Loads only superblock/key slots/directory/manifest up front and reads data bricks on demand.

use super::*;
use crate::error::EngineError;

pub struct ArchiveReader<S: BrickSource> {
    source: S,
    sb: Superblock,
    used_mirror: bool,
    dek: Zeroizing<[u8; 32]>,
    directory: Vec<DirectoryEntry>,
    pub(super) manifest: OwnedManifest,
    dicts: Vec<(u8, Vec<u8>)>,
}

/// Lifecycle events emitted in deterministic assembly order by the fused
/// full-extraction assembler.
pub(crate) enum SharedExtractEvent<'a> {
    /// Open a fresh atomic temporary destination for `entry_index`.
    Start(usize),
    /// Append a contiguous byte slice of `entry_index`.
    Bytes(usize, &'a [u8]),
    /// Size and `content_hash` already verified: seal the temporary destination
    /// and hold it for publication after whole-archive verification completes.
    Finish(usize),
}

/// Destination sink for a fused verification + full extraction.
///
/// The archive core invokes [`FusedExtractSink::prepare`] once after unlock,
/// manifest and dictionary preparation (before any brick is decoded), then
/// forwards assembly lifecycle events on the coordinating thread in ascending
/// brick order. Implementations own all filesystem side effects.
pub(crate) trait FusedExtractSink {
    /// Plan destination paths and validate occupancy for `manifest`.
    fn prepare(&mut self, manifest: &OwnedManifest) -> Result<(), EngineError>;
    /// Handle one lifecycle event from the shared-file assembler.
    fn event(&mut self, event: SharedExtractEvent<'_>) -> Result<(), EngineError>;
}

impl<S: BrickSource> ArchiveReader<S> {
    pub(crate) fn from_prepared(source: S, prepared: PreparedArchive) -> Self {
        Self {
            source,
            sb: prepared.sb,
            used_mirror: prepared.used_mirror,
            dek: prepared.dek,
            directory: prepared.directory,
            manifest: prepared.manifest,
            dicts: prepared.dicts,
        }
    }

    pub fn open(source: S, file_len: u64, secret: Secret<'_>) -> Result<Self, PaktError> {
        let unlocked = unlock_source(&source, file_len, secret)?;
        let manifest_raw = read_manifest_bytes_with_directory(
            &source,
            &unlocked.sb,
            &unlocked.dek,
            &unlocked.directory,
        )?;
        let manifest = parse_owned_manifest(&manifest_raw, &unlocked.sb)?;
        validate_manifest_fec_cross_fields(
            &unlocked.directory,
            unlocked.fec_table.as_ref(),
            &manifest,
        )?;
        let dicts = load_dictionary_table(
            &source,
            &unlocked.sb,
            &unlocked.dek,
            &unlocked.directory,
            &manifest.dicts,
        )?;
        Ok(Self {
            source,
            sb: unlocked.sb,
            used_mirror: unlocked.used_mirror,
            dek: unlocked.dek,
            directory: unlocked.directory,
            manifest,
            dicts,
        })
    }

    pub fn entries(&self) -> &[ManifestFileMeta] {
        &self.manifest.files
    }

    pub const fn name_policy(&self) -> u8 {
        self.manifest.name_policy
    }

    pub const fn superblock(&self) -> &Superblock {
        &self.sb
    }

    pub const fn used_mirror(&self) -> bool {
        self.used_mirror
    }

    pub fn find_file(&self, path: &str) -> Option<usize> {
        self.manifest
            .files
            .binary_search_by(|entry| entry.path.as_bytes().cmp(path.as_bytes()))
            .ok()
    }

    pub fn stream_file<W: Write + ?Sized>(
        &self,
        entry_index: usize,
        out: &mut W,
    ) -> Result<u64, StreamError> {
        self.stream_file_with_options(entry_index, out, ReadOptions::sequential())
    }

    /// Stream one member using a bounded ordered decode window over maximal
    /// consecutive same-brick extent runs. Output is still written strictly in
    /// manifest extent order on the calling thread.
    pub fn stream_file_with_options<W: Write + ?Sized>(
        &self,
        entry_index: usize,
        out: &mut W,
        options: ReadOptions,
    ) -> Result<u64, StreamError> {
        self.stream_file_core(entry_index, out, options, OperationControl::default())
    }

    /// Stream one member with optional per-brick progress and cooperative
    /// cancellation. Cancellation is checked before each brick run and returns
    /// [`crate::EngineError::Cancelled`]; bytes already written to `out` are
    /// not rolled back (directory extraction writes to a temporary file that
    /// is discarded on error).
    pub fn stream_file_with_control<W: Write + ?Sized>(
        &self,
        entry_index: usize,
        out: &mut W,
        options: ReadOptions,
        control: OperationControl<'_>,
    ) -> Result<u64, crate::EngineError> {
        options.validate()?;
        control.check()?;
        self.stream_file_core(entry_index, out, options, control)
            .map_err(crate::control::engine_from_stream)
    }

    fn stream_file_core<W: Write + ?Sized>(
        &self,
        entry_index: usize,
        out: &mut W,
        options: ReadOptions,
        control: OperationControl<'_>,
    ) -> Result<u64, StreamError> {
        options.validate()?;
        let file = self
            .manifest
            .files
            .get(entry_index)
            .ok_or_else(|| format_err("file entry index out of range"))?;
        if file.kind != 1 {
            return Err(format_err("selected member is not a regular file").into());
        }
        let _ = &self.directory;
        let mut hasher = match file.content_hash {
            Some(_) => {
                let mut key = derive::file_hash_key(&self.dek)?;
                let hasher = KeyedHasher::new(&key);
                zeroize::Zeroize::zeroize(&mut key);
                Some(hasher)
            }
            None => None,
        };
        let extents = &self.manifest.extents_by_file[entry_index];
        let mut runs: Vec<(u64, usize, usize)> = Vec::new();
        for (index, extent) in extents.iter().enumerate() {
            match runs.last_mut() {
                Some((brick_index, _, end)) if *brick_index == extent.brick_index => {
                    *end = index + 1;
                }
                _ => runs.push((extent.brick_index, index, index + 1)),
            }
        }
        let dict_table_bytes = dicts_table_bytes(&self.dicts)?;
        let reserve_kib = u64::from(effective_mem_limit(self.sb.max_decoder_mem_kib));
        // With a single effective brick run, spend the requested thread count
        // decoding that brick's frames concurrently. With multiple brick runs
        // active, avoid nested parallelism and parallelize at brick level.
        let read_schedule = plan_read(options, self.sb.total_bricks, reserve_kib, runs.len());
        let read_context = BrickReadContext {
            source: &self.source,
            sb: &self.sb,
            dek: &self.dek,
            directory: &self.directory,
            dicts: &self.dicts,
            dict_table_bytes,
        };
        let mut written = 0u64;
        let total_bricks = runs.len() as u64;
        for_each_ordered::<ParsedBrick, _, _, StreamError>(
            runs.len(),
            read_schedule.brick_slots,
            |job| {
                let (brick_index, _, _) = runs[job];
                let directory_entry =
                    read_context.directory[to_usize(brick_index, "brick index overflow")?];
                decode_reader_brick(
                    &read_context,
                    brick_index,
                    directory_entry,
                    read_schedule.frame_workers,
                )
            },
            |job, parsed| {
                control.check_pakt()?;
                let (_, start, end) = runs[job];
                for extent in &extents[start..end] {
                    visit_extent_slice(&parsed.frames, &parsed.logical, extent, &mut |bytes| {
                        if let Some(hasher) = hasher.as_mut() {
                            hasher.update(bytes);
                        }
                        out.write_all(bytes).map_err(StreamError::Io)?;
                        written = written
                            .checked_add(bytes.len() as u64)
                            .ok_or_else(|| format_err("streamed file size overflow"))?;
                        Ok::<(), StreamError>(())
                    })?;
                }
                control.emit(
                    ProgressPhase::StreamFile,
                    (job as u64).saturating_add(1),
                    Some(total_bricks),
                    written,
                    Some(file.size),
                );
                Ok(())
            },
        )?;
        if written != file.size {
            return Err(format_err("assembled file size mismatch").into());
        }
        if let Some(expected) = file.content_hash {
            let hasher = hasher.ok_or_else(|| format_err("file hash key missing"))?;
            if hasher.finalize() != expected {
                return Err(err(ErrorCode::HashMismatch, "file content hash mismatch").into());
            }
        }
        Ok(written)
    }
}

/// Single-pass assembly state for fused full extraction: dispatches decoded
/// brick bytes to every selected regular file in manifest extent order while
/// checking each file's `size` and `content_hash` in the same pass.
pub(super) struct SharedFileAssembler {
    file_indices: Vec<usize>,
    ordered: Vec<(u64, usize, usize)>,
    runs: Vec<(u64, usize, usize)>,
    next_run: usize,
    written: Vec<u64>,
    remaining_extents: Vec<usize>,
    started: Vec<bool>,
    finished: Vec<bool>,
    hashers: Vec<Option<KeyedHasher>>,
    content_key: Option<Zeroizing<[u8; 32]>>,
}

impl SharedFileAssembler {
    /// Build the assembly plan for `file_indices` (regular files, in manifest
    /// order). Returns `Ok(None)` when any file's extents are not ordered by
    /// non-decreasing brick index; the caller then falls back to the legacy
    /// verification + per-member extraction path.
    pub(super) fn new(
        manifest: &OwnedManifest,
        dek: &[u8; 32],
        file_indices: Vec<usize>,
    ) -> Result<Option<Self>, PaktError> {
        for &entry_index in &file_indices {
            let file = manifest
                .files
                .get(entry_index)
                .ok_or_else(|| format_err("file entry index out of range"))?;
            if file.kind != 1 {
                return Err(format_err("selected member is not a regular file"));
            }
            let extents = &manifest.extents_by_file[entry_index];
            if extents
                .windows(2)
                .any(|w| w[0].brick_index > w[1].brick_index)
            {
                return Ok(None);
            }
        }
        let mut ordered: Vec<(u64, usize, usize)> = Vec::new();
        let mut remaining_extents = Vec::with_capacity(file_indices.len());
        for (pos, &entry_index) in file_indices.iter().enumerate() {
            let extents = &manifest.extents_by_file[entry_index];
            remaining_extents.push(extents.len());
            for (extent_pos, extent) in extents.iter().enumerate() {
                ordered.push((extent.brick_index, pos, extent_pos));
            }
        }
        ordered.sort_unstable_by_key(|&(brick, pos, extent_pos)| (brick, pos, extent_pos));
        let mut runs: Vec<(u64, usize, usize)> = Vec::new();
        for (idx, &(brick, _, _)) in ordered.iter().enumerate() {
            match runs.last_mut() {
                Some((run_brick, _, end)) if *run_brick == brick => *end = idx + 1,
                _ => runs.push((brick, idx, idx + 1)),
            }
        }
        let content_key = if file_indices
            .iter()
            .any(|&idx| manifest.files[idx].content_hash.is_some())
        {
            Some(Zeroizing::new(derive::file_hash_key(dek)?))
        } else {
            None
        };
        let count = file_indices.len();
        Ok(Some(Self {
            file_indices,
            ordered,
            runs,
            next_run: 0,
            written: vec![0; count],
            remaining_extents,
            started: vec![false; count],
            finished: vec![false; count],
            hashers: (0..count).map(|_| None).collect(),
            content_key,
        }))
    }

    /// Emit `Start` + `Finish` for zero-extent (empty) files, checking their
    /// `content_hash` before any brick is decoded.
    pub(super) fn emit_empty_files(
        &mut self,
        manifest: &OwnedManifest,
        sink: &mut dyn FusedExtractSink,
    ) -> Result<(), EngineError> {
        for pos in 0..self.file_indices.len() {
            if self.remaining_extents[pos] == 0 {
                self.begin_file(pos, manifest, sink)?;
                self.finish_file(pos, manifest, sink)?;
            }
        }
        Ok(())
    }

    fn begin_file(
        &mut self,
        pos: usize,
        manifest: &OwnedManifest,
        sink: &mut dyn FusedExtractSink,
    ) -> Result<(), EngineError> {
        let entry_index = self.file_indices[pos];
        if manifest.files[entry_index].content_hash.is_some() {
            let key = self
                .content_key
                .as_ref()
                .ok_or_else(|| format_err("file hash key missing"))?;
            self.hashers[pos] = Some(KeyedHasher::new(key));
        }
        self.started[pos] = true;
        sink.event(SharedExtractEvent::Start(entry_index))
    }

    fn finish_file(
        &mut self,
        pos: usize,
        manifest: &OwnedManifest,
        sink: &mut dyn FusedExtractSink,
    ) -> Result<(), EngineError> {
        let entry_index = self.file_indices[pos];
        let entry = &manifest.files[entry_index];
        if self.written[pos] != entry.size {
            return Err(format_err("assembled file size mismatch").into());
        }
        if let Some(expected) = entry.content_hash {
            let hasher = self.hashers[pos]
                .take()
                .ok_or_else(|| format_err("file hash key missing"))?;
            if hasher.finalize() != expected {
                return Err(err(ErrorCode::HashMismatch, "file content hash mismatch").into());
            }
        }
        self.finished[pos] = true;
        sink.event(SharedExtractEvent::Finish(entry_index))
    }

    /// Deliver every extent assigned to `brick_index` from a verified data
    /// brick's frame spans and logical bytes.
    pub(super) fn on_brick(
        &mut self,
        manifest: &OwnedManifest,
        brick_index: u64,
        frames: &[FrameSpan],
        logical: &[u8],
        sink: &mut dyn FusedExtractSink,
    ) -> Result<(), EngineError> {
        while self.next_run < self.runs.len() {
            let (run_brick, start, end) = self.runs[self.next_run];
            if run_brick < brick_index {
                return Err(format_err("member assembly incomplete").into());
            }
            if run_brick > brick_index {
                break;
            }
            self.next_run += 1;
            let mut index = start;
            while index < end {
                let (_, pos, extent_pos) = self.ordered[index];
                index += 1;
                let entry_index = self.file_indices[pos];
                if !self.started[pos] {
                    self.begin_file(pos, manifest, sink)?;
                }
                let extent = &manifest.extents_by_file[entry_index][extent_pos];
                let hasher = &mut self.hashers[pos];
                let written = &mut self.written[pos];
                visit_extent_slice(frames, logical, extent, &mut |bytes| {
                    if let Some(hasher) = hasher.as_mut() {
                        hasher.update(bytes);
                    }
                    sink.event(SharedExtractEvent::Bytes(entry_index, bytes))?;
                    *written = written
                        .checked_add(bytes.len() as u64)
                        .ok_or_else(|| format_err("streamed file size overflow"))?;
                    Ok::<(), EngineError>(())
                })?;
                if self.remaining_extents[pos] == 0 {
                    return Err(format_err("unexpected extra extent for member").into());
                }
                self.remaining_extents[pos] -= 1;
                if self.remaining_extents[pos] == 0 {
                    self.finish_file(pos, manifest, sink)?;
                }
            }
        }
        Ok(())
    }

    /// Ensure every selected file was assembled and finished.
    pub(super) fn ensure_complete(&self) -> Result<(), EngineError> {
        if self.finished.iter().all(|&done| done) && self.next_run == self.runs.len() {
            Ok(())
        } else {
            Err(format_err("member assembly incomplete").into())
        }
    }
}

pub(super) fn dicts_table_bytes(dicts: &[(u8, Vec<u8>)]) -> Result<u64, PaktError> {
    dicts.iter().try_fold(0u64, |acc, (_, bytes)| {
        acc.checked_add(u64::try_from(bytes.len()).map_err(|_| format_err("dict table overflow"))?)
            .ok_or_else(|| format_err("dict table overflow"))
    })
}

fn decode_reader_brick<S: BrickSource + ?Sized>(
    context: &BrickReadContext<'_, S>,
    brick_index: u64,
    directory_entry: DirectoryEntry,
    frame_workers: usize,
) -> Result<ParsedBrick, PaktError> {
    let (handle, payload) = read_brick_budgeted_with_directory_entry(
        context.source,
        context.sb,
        brick_index,
        directory_entry,
        context.dict_table_bytes,
    )?;
    let opened = open_brick(context.dek, &handle.header, &payload)?;
    drop(payload);
    let expected_len = handle
        .header
        .stored_len
        .checked_sub(16)
        .ok_or_else(|| format_err("brick stored_len underflow"))?;
    let pad = to_usize(u64::from(context.sb.pad_unit), "pad_unit overflow")?;
    if opened.len() != to_usize(u64::from(expected_len), "brick plaintext overflow")?
        || opened.len() % pad != 0
    {
        return Err(err(ErrorCode::RawLen, "brick plaintext length mismatch"));
    }
    let mut observe = |_phase: crate::layout::VerifyPhase| {};
    parse_brick_frames_parallel_observed(
        &opened,
        context.sb,
        context.dicts,
        frame_workers,
        &mut observe,
    )
}

fn visit_extent_slice<F, E>(
    frames: &[FrameSpan],
    logical: &[u8],
    extent: &Extent,
    visit: &mut F,
) -> Result<(), E>
where
    E: From<PaktError>,
    F: FnMut(&[u8]) -> Result<(), E>,
{
    let end = extent
        .raw_offset
        .checked_add(extent.length)
        .ok_or_else(|| format_err("extent range overflow"))?;
    let logical_len = logical.len() as u64;
    if end > logical_len {
        return Err(format_err("extent exceeds brick logical byte stream").into());
    }
    let inside_one_frame = frames.iter().any(|frame| {
        let Some(frame_end) = frame.raw_start.checked_add(frame.raw_len) else {
            return false;
        };
        extent.raw_offset >= frame.raw_start && extent.raw_offset < frame_end && end <= frame_end
    });
    if !inside_one_frame {
        return Err(format_err("extent must lie entirely within one frame").into());
    }
    let start = to_usize(extent.raw_offset, "extent raw_offset overflow")?;
    let end = to_usize(end, "extent end overflow")?;
    let slice = logical
        .get(start..end)
        .ok_or_else(|| format_err("extent slice out of range"))?;
    visit(slice)?;
    Ok(())
}

pub(super) struct BrickReadContext<'a, S: BrickSource + ?Sized> {
    pub(super) source: &'a S,
    pub(super) sb: &'a Superblock,
    pub(super) dek: &'a [u8; 32],
    pub(super) directory: &'a [DirectoryEntry],
    pub(super) dicts: &'a [(u8, Vec<u8>)],
    pub(super) dict_table_bytes: u64,
}

pub(super) fn visit_extents<S: BrickSource + ?Sized, F, E>(
    context: &BrickReadContext<'_, S>,
    extents: &[Extent],
    cache: &mut Option<(u64, ParsedBrick)>,
    mut visit: F,
) -> Result<(), E>
where
    E: From<PaktError>,
    F: FnMut(&[u8]) -> Result<(), E>,
{
    for extent in extents {
        let need_load = match cache {
            Some((index, _)) => *index != extent.brick_index,
            None => true,
        };
        if need_load {
            // No extent uses the previous decoded brick after this transition.
            drop(cache.take());
            let directory_entry = *context
                .directory
                .get(to_usize(extent.brick_index, "extent brick index overflow")?)
                .ok_or_else(|| format_err("extent brick missing from directory"))?;
            let parsed = decode_reader_brick(context, extent.brick_index, directory_entry, 1)?;
            *cache = Some((extent.brick_index, parsed));
        }
        let (_, parsed) = cache
            .as_ref()
            .ok_or_else(|| format_err("brick cache missing"))?;
        visit_extent_slice(&parsed.frames, &parsed.logical, extent, &mut visit)?;
    }
    Ok(())
}

/// Positional inspect for arbitrarily large archives (reads only last 1024 B).
pub fn inspect_archive_source<S: BrickSource + ?Sized>(
    source: &S,
    file_len: u64,
) -> Result<InspectInfo, PaktError> {
    if file_len < SUPERBLOCK_TAIL_LEN as u64 {
        return Err(err(
            ErrorCode::Truncated,
            "archive shorter than trailing superblock pair",
        ));
    }
    let mut tail = [0u8; SUPERBLOCK_TAIL_LEN];
    source.read_at(file_len - SUPERBLOCK_TAIL_LEN as u64, &mut tail)?;
    let selected = select_from_tail(&tail)?;
    let file_len_usize = to_usize(file_len, "archive length overflow for inspect")?;
    Ok(InspectInfo {
        file_len: file_len_usize,
        superblock_offset: to_usize(
            file_len - SUPERBLOCK_TAIL_LEN as u64,
            "superblock offset overflow",
        )?,
        mirror_offset: to_usize(file_len - SUPERBLOCK_LEN as u64, "mirror offset overflow")?,
        used_mirror: selected.used_mirror,
        superblock: selected.superblock,
    })
}

/// Convenience: open a file path for random access.
pub fn open_archive_path(
    path: &Path,
    secret: Secret<'_>,
) -> Result<ArchiveReader<FileSource>, PaktError> {
    let source = FileSource::open(path)?;
    let len = source.len();
    ArchiveReader::open(source, len, secret)
}
