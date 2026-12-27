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

/// Lifecycle events emitted in deterministic assembly order by
/// `ArchiveReader::extract_files_shared`.
pub(crate) enum SharedExtractEvent<'a> {
    /// Open a fresh atomic temporary destination for `entry_index`.
    Start(usize),
    /// Append a contiguous byte slice of `entry_index`.
    Bytes(usize, &'a [u8]),
    /// Size and `content_hash` already verified: commit the destination.
    Finish(usize),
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

    /// Stream several regular files while decoding each referenced brick at
    /// most once, instead of decoding shared bricks once per member.
    ///
    /// Returns `Ok(false)` without emitting any event when an entry's extents
    /// are not ordered by non-decreasing `brick_index`; the caller then falls
    /// back to per-member streaming. Events for each individual file are
    /// always emitted in manifest extent order so assembly is exact. Once a
    /// file's last extent is delivered and its size/`content_hash` verified,
    /// `Finish` is emitted immediately so the caller can commit and close it
    /// (bounding concurrently open temporary files to active members).
    pub(crate) fn extract_files_shared(
        &self,
        file_indices: &[usize],
        options: ReadOptions,
        control: OperationControl<'_>,
        mut sink: impl FnMut(SharedExtractEvent<'_>) -> Result<(), EngineError>,
    ) -> Result<bool, EngineError> {
        options.validate()?;
        let mut all_monotonic = true;
        for &entry_index in file_indices {
            let file = self
                .manifest
                .files
                .get(entry_index)
                .ok_or_else(|| EngineError::arg("file entry index out of range"))?;
            if file.kind != 1 {
                return Err(EngineError::arg("selected member is not a regular file"));
            }
            let extents = &self.manifest.extents_by_file[entry_index];
            if extents
                .windows(2)
                .any(|w| w[0].brick_index > w[1].brick_index)
            {
                all_monotonic = false;
                break;
            }
        }
        if !all_monotonic {
            return Ok(false);
        }

        let need_hash = |pos: usize| {
            self.manifest.files[file_indices[pos]]
                .content_hash
                .is_some()
        };
        let mut hashers: Vec<Option<KeyedHasher>> = if file_indices
            .iter()
            .any(|&idx| self.manifest.files[idx].content_hash.is_some())
        {
            let mut key = derive::file_hash_key(&self.dek)?;
            let built: Vec<Option<KeyedHasher>> = (0..file_indices.len())
                .map(|pos| need_hash(pos).then(|| KeyedHasher::new(&key)))
                .collect();
            zeroize::Zeroize::zeroize(&mut key);
            built
        } else {
            file_indices.iter().map(|_| None).collect()
        };

        let total_files_bytes: u64 = file_indices
            .iter()
            .map(|&idx| self.manifest.files[idx].size)
            .fold(0u64, |acc, size| acc.saturating_add(size));
        let mut written = vec![0u64; file_indices.len()];
        let mut started = vec![false; file_indices.len()];
        let mut remaining_extents = Vec::with_capacity(file_indices.len());
        let mut ordered: Vec<(u64, usize, usize)> = Vec::new();
        for (pos, &entry_index) in file_indices.iter().enumerate() {
            let extents = &self.manifest.extents_by_file[entry_index];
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

        let mut ready = vec![false; file_indices.len()];
        for (pos, left) in remaining_extents.iter().enumerate() {
            if *left == 0 {
                ready[pos] = true;
            }
        }

        let mut committed_bytes = 0u64;
        let mut next_commit_pos = 0usize;
        if !runs.is_empty() {
            let dict_table_bytes = dicts_table_bytes(&self.dicts)?;
            let reserve_kib = u64::from(effective_mem_limit(self.sb.max_decoder_mem_kib));
            let read_schedule = plan_read(options, self.sb.total_bricks, reserve_kib, runs.len());
            let read_context = BrickReadContext {
                source: &self.source,
                sb: &self.sb,
                dek: &self.dek,
                directory: &self.directory,
                dicts: &self.dicts,
                dict_table_bytes,
            };
            let total_bricks = runs.len() as u64;
            let mut total_streamed = 0u64;
            for_each_ordered::<ParsedBrick, _, _, EngineError>(
                runs.len(),
                read_schedule.brick_slots,
                |job| {
                    let (brick_index, _, _) = runs[job];
                    let directory_entry = read_context
                        .directory
                        .get(to_usize(brick_index, "brick index overflow")?)
                        .copied()
                        .ok_or_else(|| format_err("brick index out of directory range"))?;
                    decode_reader_brick(
                        &read_context,
                        brick_index,
                        directory_entry,
                        read_schedule.frame_workers,
                    )
                },
                |job, parsed| {
                    control.check()?;
                    let (_, start, end) = runs[job];
                    for &(_, pos, extent_pos) in &ordered[start..end] {
                        let entry_index = file_indices[pos];
                        if !started[pos] {
                            sink(SharedExtractEvent::Start(entry_index))?;
                            started[pos] = true;
                        }
                        let extent = &self.manifest.extents_by_file[entry_index][extent_pos];
                        visit_extent_slice(&parsed, extent, &mut |bytes| {
                            if let Some(hasher) = hashers[pos].as_mut() {
                                hasher.update(bytes);
                            }
                            sink(SharedExtractEvent::Bytes(entry_index, bytes))?;
                            written[pos] = written[pos]
                                .checked_add(bytes.len() as u64)
                                .ok_or_else(|| format_err("streamed file size overflow"))?;
                            total_streamed = total_streamed.saturating_add(bytes.len() as u64);
                            Ok::<(), EngineError>(())
                        })?;
                        if remaining_extents[pos] == 0 {
                            return Err(format_err("unexpected extra extent for member").into());
                        }
                        remaining_extents[pos] -= 1;
                        if remaining_extents[pos] == 0 {
                            ready[pos] = true;
                        }
                    }
                    // Commit and announce in the original file order, checking
                    // cancellation around each Extract event so a cancel after
                    // file k never commits file k+1 (legacy contract).
                    while next_commit_pos < file_indices.len() && ready[next_commit_pos] {
                        control.check()?;
                        let pos = next_commit_pos;
                        next_commit_pos += 1;
                        let entry_index = file_indices[pos];
                        if !started[pos] {
                            sink(SharedExtractEvent::Start(entry_index))?;
                            started[pos] = true;
                        }
                        let entry = &self.manifest.files[entry_index];
                        finish_shared_file(
                            entry_index,
                            entry.size,
                            entry.content_hash,
                            written[pos],
                            &mut hashers[pos],
                            &mut sink,
                        )?;
                        committed_bytes = committed_bytes.saturating_add(entry.size);
                        control.emit(
                            ProgressPhase::Extract,
                            0,
                            None,
                            committed_bytes,
                            Some(total_files_bytes),
                        );
                        control.check()?;
                    }
                    control.emit(
                        ProgressPhase::StreamFile,
                        (job as u64).saturating_add(1),
                        Some(total_bricks),
                        total_streamed,
                        Some(total_files_bytes),
                    );
                    Ok(())
                },
            )?;
        }
        while next_commit_pos < file_indices.len() && ready[next_commit_pos] {
            control.check()?;
            let pos = next_commit_pos;
            next_commit_pos += 1;
            let entry_index = file_indices[pos];
            if !started[pos] {
                sink(SharedExtractEvent::Start(entry_index))?;
                started[pos] = true;
            }
            let entry = &self.manifest.files[entry_index];
            finish_shared_file(
                entry_index,
                entry.size,
                entry.content_hash,
                written[pos],
                &mut hashers[pos],
                &mut sink,
            )?;
            committed_bytes = committed_bytes.saturating_add(entry.size);
            control.emit(
                ProgressPhase::Extract,
                0,
                None,
                committed_bytes,
                Some(total_files_bytes),
            );
            control.check_pakt()?;
        }
        if remaining_extents.iter().any(|&left| left != 0) {
            return Err(format_err("member assembly incomplete").into());
        }
        Ok(true)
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
                    visit_extent_slice(&parsed, extent, &mut |bytes| {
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

fn finish_shared_file(
    entry_index: usize,
    size: u64,
    expected_hash: Option<[u8; 32]>,
    written: u64,
    hasher: &mut Option<KeyedHasher>,
    sink: &mut dyn FnMut(SharedExtractEvent<'_>) -> Result<(), EngineError>,
) -> Result<(), EngineError> {
    if written != size {
        return Err(format_err("assembled file size mismatch").into());
    }
    if let Some(expected) = expected_hash {
        let hasher = hasher
            .take()
            .ok_or_else(|| format_err("file hash key missing"))?;
        if hasher.finalize() != expected {
            return Err(err(ErrorCode::HashMismatch, "file content hash mismatch").into());
        }
    }
    sink(SharedExtractEvent::Finish(entry_index))
}

fn visit_extent_slice<F, E>(parsed: &ParsedBrick, extent: &Extent, visit: &mut F) -> Result<(), E>
where
    E: From<PaktError>,
    F: FnMut(&[u8]) -> Result<(), E>,
{
    let end = extent
        .raw_offset
        .checked_add(extent.length)
        .ok_or_else(|| format_err("extent range overflow"))?;
    let logical_len = parsed.logical.len() as u64;
    if end > logical_len {
        return Err(format_err("extent exceeds brick logical byte stream").into());
    }
    let inside_one_frame = parsed.frames.iter().any(|frame| {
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
    let slice = parsed
        .logical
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
        visit_extent_slice(parsed, extent, &mut visit)?;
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
