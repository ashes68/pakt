//! Public push-style streaming archive writer.
//!
//! Callers declare the manifest entries up front, then feed each regular file
//! from any [`std::io::Read`] or chunk iterator through
//! [`PushArchiveWriter::begin_file`] / [`PushArchiveWriter::push_chunk`] /
//! [`PushArchiveWriter::end_file`]. No input paths or re-readable sources are
//! required. Dictionary auto-training is a path-based two-pass feature and is
//! rejected here; every other [`PackOptions`] capability (codecs, filters,
//! FEC, content hashes, name policy, signing) is supported.

use crate::archive::{M1PackOptions, M1_DIR_MODE, M1_FILE_MODE, M2_FAST_MAX_FRAME_RAW};
use crate::codec_policy::FrameStrategy;
use crate::control::engine_from_stream;
use crate::error::EngineError;
use crate::host;
use crate::pack::{PackOptions, PackSummary};
use crate::pipeline::WriteOptions;
use crate::stream::{M1ArchivePlan, M1StreamEntry, M1StreamMeta, M1StreamingArchive};
use pakt_spec::frame::FilterChain;
use std::io::{Read, Write};
use zeroize::Zeroizing;

const PUSH_READ_BUF: usize = 65_536;

/// One manifest entry declared before push-streaming starts.
///
/// Entries must be supplied strictly sorted by `path` bytes (the same rule as
/// the PAKT-1 manifest). `kind` is `1` for a regular file and `2` for a
/// directory; directory entries must have `size == 0` and are never streamed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackEntry {
    /// Archive path using `/` separators.
    pub path: String,
    /// `1` = regular file, `2` = directory.
    pub kind: u8,
    /// Declared file length in bytes; push calls must supply exactly this many.
    pub size: u64,
    /// POSIX permission bits stored in the manifest.
    pub mode: u16,
    /// Modification time in nanoseconds since the Unix epoch.
    pub mtime_ns: i64,
}

impl PackEntry {
    /// Declare a regular-file entry.
    pub fn file(path: impl Into<String>, size: u64, mtime_ns: i64) -> Self {
        Self {
            path: path.into(),
            kind: 1,
            size,
            mode: M1_FILE_MODE,
            mtime_ns,
        }
    }

    /// Declare a directory entry.
    pub fn directory(path: impl Into<String>, mtime_ns: i64) -> Self {
        Self {
            path: path.into(),
            kind: 2,
            size: 0,
            mode: M1_DIR_MODE,
            mtime_ns,
        }
    }

    /// Override the manifest mode (for example `0o755`).
    pub fn with_mode(mut self, mode: u16) -> Self {
        self.mode = mode;
        self
    }

    fn stream_entry(&self) -> M1StreamEntry {
        M1StreamEntry {
            path: self.path.clone(),
            kind: self.kind,
            size: self.size,
            mode: self.mode,
            mtime_ns: self.mtime_ns,
        }
    }
}

/// Push-style streaming writer over any [`Write`] sink.
///
/// The archive bytes are emitted incrementally as files are fed. [`finish`]
/// writes the manifest bricks and trailing metadata and returns the inner
/// writer together with a [`PackSummary`]. Dropping the writer before
/// `finish` leaves a partial stream and performs no cleanup of the sink; when
/// writing to a path, use the caller's own temporary-file/atomic-publish flow
/// or [`crate::pack_paths`] / [`crate::pack_paths_with_control`].
///
/// [`finish`]: PushArchiveWriter::finish
pub struct PushArchiveWriter<W: Write> {
    inner: M1StreamingArchive<W>,
    entry_count: usize,
    input_bytes: u64,
    signed: bool,
}

impl<W: Write> PushArchiveWriter<W> {
    /// Create a streaming writer for `entries`.
    ///
    /// `options.dict_auto` is rejected with `E_ARG` because shared-dictionary
    /// training requires re-readable path inputs. `options.fec` is validated
    /// before any output is written. Entries must be sorted by path bytes and
    /// pass PAKT-1 tree/path validation; directory entries are recorded in the
    /// manifest without needing data.
    pub fn new(
        writer: W,
        entries: &[PackEntry],
        secret: crate::archive::Secret<'_>,
        options: &PackOptions,
    ) -> Result<Self, EngineError> {
        Self::new_with_write_options(writer, entries, secret, options, WriteOptions::sequential())
    }

    /// Create a streaming writer with explicit [`WriteOptions`] concurrency.
    pub fn new_with_write_options(
        writer: W,
        entries: &[PackEntry],
        secret: crate::archive::Secret<'_>,
        options: &PackOptions,
        write_options: WriteOptions,
    ) -> Result<Self, EngineError> {
        Self::new_with_context(
            writer,
            entries,
            secret,
            options,
            write_options,
            crate::control::OperationContext::new(),
        )
    }

    /// Create a streaming writer with explicit concurrency and an optional
    /// [`ExecutionRecorder`](crate::ExecutionRecorder) via
    /// [`OperationContext`](crate::OperationContext).
    ///
    /// Push streaming is caller-driven: `context.control()` is not used for
    /// this constructor (the caller stops pushing and drops the writer to
    /// cancel, as before); `context.recorder()` is attached when present.
    pub fn new_with_context(
        writer: W,
        entries: &[PackEntry],
        secret: crate::archive::Secret<'_>,
        options: &PackOptions,
        write_options: WriteOptions,
        context: crate::control::OperationContext<'_>,
    ) -> Result<Self, EngineError> {
        write_options.validate()?;
        if entries.is_empty() {
            return Err(EngineError::arg("at least one entry is required"));
        }
        if matches!(secret, crate::archive::Secret::Identity(_)) {
            return Err(EngineError::arg(
                "recipient identity can only unlock an existing archive",
            ));
        }
        if options.dict_auto {
            return Err(EngineError::arg(
                "dict_auto is not supported by the push streaming writer; use pack_paths",
            ));
        }
        if let Some(fec) = options.fec {
            fec.validate()?;
        }
        let stream_entries: Vec<M1StreamEntry> =
            entries.iter().map(PackEntry::stream_entry).collect();
        let mut pack_options = M1PackOptions {
            name_policy: options.name_policy,
            codec: options.codec,
            xz_profile: options.xz_profile,
            compete: options.compete,
            content_hash: options.content_hash,
            filters: FilterChain::new(&options.filters)
                .map_err(|_| EngineError::arg("invalid filter chain"))?,
            ..M1PackOptions::default()
        };
        if options.compete || matches!(options.codec, crate::Codec::PaktLz | crate::Codec::Zstd) {
            pack_options.max_frame_raw = M2_FAST_MAX_FRAME_RAW;
        }
        let created_ns = host::now_ns();
        let uuid = host::random_bytes::<16>()?;
        let salt = host::random_bytes::<32>()?;
        let dek = match secret {
            crate::archive::Secret::Plaintext => Zeroizing::new([0u8; 32]),
            crate::archive::Secret::Password(_)
            | crate::archive::Secret::RecipientPublicKeys(_) => {
                Zeroizing::new(host::random_bytes::<32>()?)
            }
            crate::archive::Secret::Identity(_) => {
                return Err(EngineError::arg(
                    "recipient identity can only unlock an existing archive",
                ));
            }
        };
        let plan = M1ArchivePlan {
            fec: options.fec,
            ..M1ArchivePlan::default()
        };
        let inner = M1StreamingArchive::new_with_plan_and_write_options_and_recorder(
            writer,
            &stream_entries,
            &pack_options,
            M1StreamMeta {
                created_ns,
                uuid,
                salt,
                dek: &dek,
                secret,
                signing_key: options.signing_key.as_ref(),
            },
            plan,
            write_options,
            context.recorder(),
        )
        .map_err(crate::control::engine_from_pakt)?;
        Ok(Self {
            inner,
            entry_count: entries.len(),
            input_bytes: 0,
            signed: options.signing_key.is_some(),
        })
    }

    /// Configure opt-in frame strategy (`coalesce`, `auto_filter`,
    /// `zstd_profile`) before the first [`Self::begin_file`] call. Invalid
    /// combinations return `E_ARG` without writing any file data.
    pub fn set_frame_strategy(&mut self, strategy: FrameStrategy) -> Result<(), EngineError> {
        self.inner
            .set_frame_strategy(strategy)
            .map_err(engine_from_stream)
    }

    /// Begin streaming the regular-file entry at `entry_index`.
    pub fn begin_file(&mut self, entry_index: usize) -> Result<(), EngineError> {
        self.inner
            .begin_file(entry_index)
            .map_err(engine_from_stream)
    }

    /// Feed the next chunk of the active file. The caller may split the file
    /// at arbitrary boundaries; total bytes must equal the declared size.
    pub fn push_chunk(&mut self, chunk: &[u8]) -> Result<(), EngineError> {
        self.inner
            .push_file_chunk(chunk)
            .map_err(engine_from_stream)?;
        self.input_bytes = self.input_bytes.saturating_add(chunk.len() as u64);
        Ok(())
    }

    /// Finish the active file after exactly its declared bytes were pushed.
    pub fn end_file(&mut self) -> Result<(), EngineError> {
        self.inner.end_file().map_err(engine_from_stream)
    }

    /// Convenience: stream one complete file from `reader` using
    /// begin/push/end. Returns the number of bytes pushed. A short or overlong
    /// reader fails with the same errors as the explicit method sequence.
    pub fn push_file<R: Read + ?Sized>(
        &mut self,
        entry_index: usize,
        reader: &mut R,
    ) -> Result<u64, EngineError> {
        self.begin_file(entry_index)?;
        let mut buf = vec![0u8; PUSH_READ_BUF];
        let mut total = 0u64;
        loop {
            let n = reader
                .read(&mut buf)
                .map_err(|err| EngineError::io("read push input stream", err))?;
            if n == 0 {
                break;
            }
            self.push_chunk(&buf[..n])?;
            total = total.saturating_add(n as u64);
        }
        self.end_file()?;
        Ok(total)
    }

    /// Bytes accepted by [`Self::push_chunk`] so far.
    pub const fn input_bytes(&self) -> u64 {
        self.input_bytes
    }

    /// Data bricks emitted so far (excluding the trailing manifest bricks).
    pub fn emitted_brick_count(&self) -> u64 {
        self.inner.emitted_brick_count()
    }

    /// Finish the archive and return the inner writer plus its summary.
    pub fn finish(self) -> Result<(W, PackSummary), EngineError> {
        let (writer, stream_summary) = self.inner.finish().map_err(engine_from_stream)?;
        Ok((
            writer,
            PackSummary {
                archive_len: stream_summary.archive_len,
                entry_count: self.entry_count,
                total_bricks: stream_summary.total_bricks,
                data_bricks: stream_summary.data_bricks,
                manifest_brick: stream_summary.manifest_brick,
                manifest_brick_count: stream_summary.manifest_brick_count,
                logical_input_bytes: stream_summary.logical_input_bytes,
                merkle_root: stream_summary.merkle_root,
                dictionary_bytes: 0,
                dict_auto_fallback: None,
                signed: self.signed,
            },
        ))
    }
}
