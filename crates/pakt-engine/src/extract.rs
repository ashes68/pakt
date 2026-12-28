//! Read-side extraction library entry point: safe path joining, Windows
//! loose-name collision checks, two-phase atomic files, and a structured
//! report of extracted entries and metadata warnings.

use crate::archive::Secret;
use crate::control::{OperationControl, ProgressPhase};
use crate::error::EngineError;
use crate::host;
use crate::pipeline::ReadOptions;
use crate::source::FileSource;
use crate::stream::{
    verify_archive_source_fused_extract_control,
    verify_archive_source_with_options_prepared_control, ArchiveReader, FusedExtractSink,
    ManifestFileMeta, OwnedManifest, SharedExtractEvent,
};
use pakt_spec::error::{ErrorCode, PaktError};
use pakt_spec::name_policy::{path_key, NAME_POLICY_LOOSE};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;

/// Runtime options for [`extract_archive`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtractOptions {
    /// Read concurrency for streaming selected entries.
    pub read: ReadOptions,
}

impl Default for ExtractOptions {
    fn default() -> Self {
        Self {
            read: ReadOptions::sequential(),
        }
    }
}

/// Kind of an extracted entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtractedKind {
    /// Regular file (manifest kind 1).
    File,
    /// Directory (manifest kind 2).
    Directory,
}

/// One successfully extracted entry, in manifest/selection order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedEntry {
    /// Archive path with `/` separators.
    pub path: String,
    pub kind: ExtractedKind,
    /// Bytes written for files; 0 for directories.
    pub bytes: u64,
}

/// Category of a best-effort metadata restoration warning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtractWarningKind {
    FileMtime,
    FileMode,
    DirectoryMtime,
    DirectoryMode,
}

/// Non-fatal warning collected during extraction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractWarning {
    /// Archive path of the affected entry.
    pub path: String,
    pub kind: ExtractWarningKind,
    /// Underlying I/O error rendered by the host layer.
    pub detail: String,
}

/// Result of a successful full or selected extraction.
///
/// On failure, the same report type is returned inside [`ExtractFailure`] and
/// contains the entries/warnings completed before the error.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExtractReport {
    pub extracted: Vec<ExtractedEntry>,
    pub warnings: Vec<ExtractWarning>,
}

/// Extraction failed after possibly publishing some entries.
///
/// The destination is never partially written for a single file: each file is
/// published by atomic rename after its content is streamed and synced.
/// Full extraction publishes files only after the whole archive passed
/// verification; a failure before publication removes the temporary files and
/// directories created by the call, so `report.extracted` is empty. A
/// cancellation while publishing keeps the entries already published and
/// lists them in `report`.
#[derive(Debug)]
pub struct ExtractFailure {
    pub error: EngineError,
    pub report: ExtractReport,
}

impl fmt::Display for ExtractFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.error, f)
    }
}

impl std::error::Error for ExtractFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        std::error::Error::source(&self.error)
    }
}

struct DirMetadata {
    dest: PathBuf,
    archive_path: String,
    mtime_ns: i64,
    depth: usize,
    mode: u16,
}

/// Extract all entries or selected regular files from `archive_path` into
/// `dest_dir`.
///
/// * `members` empty: verify the whole archive (including the Merkle root)
///   while extracting into temporary files inside `dest_dir`; final files are
///   published by rename in manifest order only after every verification check
///   passes. On failure or cancellation before publication, temporary files
///   and directories created by this call are removed (pre-existing entries
///   are never modified). Archives whose per-file extents are not ordered by
///   brick index fall back to verifying the whole archive before touching the
///   destination, then streaming every entry.
/// * `members` non-empty: validate directory/manifest and only stream the
///   selected regular files (duplicates, directories, and missing names are
///   `E_ARG` errors).
/// * Existing destination entries are never overwritten (`E_PATH`).
/// * Archive paths are validated component-by-component (`E_PATH` on empty,
///   `.`, `..`, or trailing space/dot components). `name_policy=0` archives
///   are rejected on Windows when case-fold/NFC collisions or file/directory
///   ancestor collisions are present.
/// * File mtime/mode and directory mtime/mode restoration is best-effort;
///   failures are returned as [`ExtractWarning`]s instead of failing.
pub fn extract_archive(
    archive_path: &Path,
    dest_dir: &Path,
    secret: Secret<'_>,
    members: &[String],
    options: &ExtractOptions,
) -> Result<ExtractReport, ExtractFailure> {
    extract_archive_with_control(
        archive_path,
        dest_dir,
        secret,
        members,
        options,
        OperationControl::default(),
    )
}

/// Extract all entries or selected members with optional progress and
/// cooperative cancellation.
///
/// Cancellation is checked at brick boundaries during the fused verification
/// scan and at every entry boundary while publishing. A file in progress is
/// written through an atomic temporary sibling, so cancellation discards that
/// partial file and every not-yet-published temporary file; entries already
/// published remain on disk and are listed in the returned
/// [`ExtractFailure::report`] together with [`EngineError::Cancelled`].
/// Cancellation cannot be resumed.
pub fn extract_archive_with_control(
    archive_path: &Path,
    dest_dir: &Path,
    secret: Secret<'_>,
    members: &[String],
    options: &ExtractOptions,
    control: OperationControl<'_>,
) -> Result<ExtractReport, ExtractFailure> {
    let mut report = ExtractReport::default();
    match extract_inner(
        archive_path,
        dest_dir,
        secret,
        members,
        options,
        control,
        &mut report,
    ) {
        Ok(()) => Ok(report),
        Err(error) => Err(ExtractFailure { error, report }),
    }
}

/// Tracks directories created by this extraction so a failed fused extraction
/// can remove them in reverse creation order without touching pre-existing
/// directories or published output.
struct CreatedDirs {
    dirs: Vec<PathBuf>,
    protected: HashSet<PathBuf>,
    created: HashSet<PathBuf>,
}

impl CreatedDirs {
    fn new() -> Self {
        Self {
            dirs: Vec::new(),
            protected: HashSet::new(),
            created: HashSet::new(),
        }
    }

    /// Create `dir` and any missing ancestors one component at a time,
    /// recording every directory this call creates.
    fn create_all(&mut self, dir: &Path, context: &'static str) -> Result<(), EngineError> {
        let mut missing: Vec<PathBuf> = Vec::new();
        let mut cur = Some(dir);
        while let Some(path) = cur {
            if path.as_os_str().is_empty() {
                break;
            }
            match fs::symlink_metadata(path) {
                Ok(meta) => {
                    if meta.is_dir() {
                        break;
                    }
                    // Occupied by a non-directory: let create_dir report the
                    // platform error below.
                    missing.push(path.to_path_buf());
                    break;
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    missing.push(path.to_path_buf());
                }
                Err(err) => return Err(EngineError::io(context, err)),
            }
            cur = path.parent();
        }
        for path in missing.iter().rev() {
            match fs::create_dir(path) {
                Ok(()) => self.record_created(path.clone()),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists && path.is_dir() => {}
                Err(err) => return Err(EngineError::io(context, err)),
            }
        }
        Ok(())
    }

    /// Keep a published directory even when rollback runs (an empty extracted
    /// directory that is already listed in the report must stay on disk).
    fn protect(&mut self, dir: &Path) {
        self.protected.insert(dir.to_path_buf());
    }

    /// Remove every directory created by this call that is still empty and was
    /// not published; failures (e.g. non-empty) are ignored.
    fn rollback(&mut self) {
        while let Some(path) = self.dirs.pop() {
            if self.protected.contains(&path) {
                continue;
            }
            let _ = fs::remove_dir(&path);
        }
    }

    /// Record a directory created outside [`Self::create_all`] (parallel
    /// pre-creation) so rollback removes it too.
    fn record_created(&mut self, dir: PathBuf) {
        self.created.insert(dir.clone());
        self.dirs.push(dir);
    }

    /// True when `dir` was created by this call (not pre-existing).
    fn was_created(&self, dir: &Path) -> bool {
        self.created.contains(dir)
    }

    fn disarm(&mut self) {
        self.dirs.clear();
        self.protected.clear();
        self.created.clear();
    }
}

/// A sealed temporary file waiting in `dest_dir` for publication after
/// whole-archive verification completes.
struct SealedTemp {
    atomic: host::AtomicFile,
    /// Best-effort mtime restoration error captured when the file was sealed;
    /// formatted into an [`ExtractWarning`] during publication once the entry
    /// path is known.
    mtime_error: Option<String>,
}

/// Upper bound on file-writer worker threads for fused full extraction.
///
/// Workers only perform filesystem operations on temporary files (create,
/// write, mtime, fsync, close). Verification, occupancy checks and ordered
/// publication stay on the coordinating thread. Workers mostly block on
/// filesystem calls rather than burn CPU, so the pool oversubscribes logical
/// CPUs a little to hide per-file latency.
const WRITER_MAX_WORKERS: usize = 16;
/// Lower clamp for the automatic writer worker count when files exist.
const WRITER_MIN_WORKERS: usize = 2;
/// Per-worker job queue depth (queued byte volume is bounded separately by
/// [`WRITER_BYTE_BUDGET`]).
const WRITER_QUEUE_DEPTH: usize = 8;
/// Global cap on decompressed bytes queued to or being written by writer
/// workers. Backpressure keeps queued writer memory bounded regardless of
/// worker count.
const WRITER_BYTE_BUDGET: usize = 32 * 1024 * 1024;
/// Environment variable overriding the fused full-extraction writer worker
/// count (process-wide; read once per full extraction in
/// [`FusedFullSink::prepare`]).
///
/// * unset, empty or `auto`: automatic policy (`logical CPUs × 2`, clamped to
///   [`WRITER_MIN_WORKERS`]..=[`WRITER_MAX_WORKERS`], capped by regular files);
/// * `off`, `0` or `1`: no writer pool and no helper threads; decoded bytes are
///   written inline on the coordinating thread;
/// * `2`..=[`WRITER_MAX_WORKERS`]: use that many writer workers (still capped
///   by the number of regular files; values above 16 are clamped to 16).
///
/// Unrecognized values fall back to `auto`. The knob only changes how decoded
/// bytes reach the destination; archive bytes, verification and published
/// results are identical.
const WRITER_THREADS_ENV: &str = "PAKT_EXTRACT_WRITE_THREADS";

/// Writer concurrency policy resolved from [`WRITER_THREADS_ENV`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WriterConcurrency {
    /// Automatic policy (`logical × 2`, clamped to 2..=16).
    Auto,
    /// Explicit worker count; `1` means write inline on the coordinating
    /// thread without spawning writer workers.
    Fixed(usize),
}

/// Parse a raw [`WRITER_THREADS_ENV`] value. Unrecognized inputs map to
/// [`WriterConcurrency::Auto`] so a typo never fails an extraction.
fn parse_writer_concurrency(raw: &str) -> WriterConcurrency {
    let value = raw.trim();
    if value.is_empty() || value.eq_ignore_ascii_case("auto") {
        return WriterConcurrency::Auto;
    }
    if value.eq_ignore_ascii_case("off") {
        return WriterConcurrency::Fixed(1);
    }
    match value.parse::<usize>() {
        Ok(0) | Ok(1) => WriterConcurrency::Fixed(1),
        Ok(count) => WriterConcurrency::Fixed(count.min(WRITER_MAX_WORKERS)),
        Err(_) => WriterConcurrency::Auto,
    }
}

/// Writer policy from [`WRITER_THREADS_ENV`]; unset (or non-Unicode) is auto.
fn writer_concurrency_from_env() -> WriterConcurrency {
    match std::env::var(WRITER_THREADS_ENV) {
        Ok(raw) => parse_writer_concurrency(&raw),
        Err(_) => WriterConcurrency::Auto,
    }
}

/// Writer worker count for `regular_files` members under `mode`.
///
/// A result of `1` means "write inline on the coordinating thread": no writer
/// workers are spawned when there is nothing to parallelize (zero or one
/// regular file, or an explicit `off`/`1` override). `0` means there are no
/// regular files at all.
fn writer_worker_count(mode: WriterConcurrency, regular_files: usize) -> usize {
    if regular_files == 0 {
        return 0;
    }
    let requested = match mode {
        WriterConcurrency::Auto => {
            let logical = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4);
            logical
                .saturating_mul(2)
                .clamp(WRITER_MIN_WORKERS, WRITER_MAX_WORKERS)
        }
        WriterConcurrency::Fixed(count) => count,
    };
    requested.min(regular_files)
}

/// Global in-flight byte budget for queued writer chunks.
struct ByteBudget {
    state: Mutex<usize>,
    available: Condvar,
    limit: usize,
    aborted: AtomicBool,
}

impl ByteBudget {
    fn new(limit: usize) -> Self {
        Self {
            state: Mutex::new(0),
            available: Condvar::new(),
            limit,
            aborted: AtomicBool::new(false),
        }
    }

    fn is_aborted(&self) -> bool {
        self.aborted.load(Ordering::Acquire)
    }

    /// Mark the pool aborted (worker failure or shutdown) and wake a producer
    /// blocked waiting for budget so it can fail instead of sleeping forever.
    fn request_abort(&self) {
        self.aborted.store(true, Ordering::Release);
        let _guard = self
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        self.available.notify_all();
    }
}

/// RAII reservation of `bytes` from a [`ByteBudget`]; dropping it (after the
/// chunk was written or discarded) releases the budget and wakes a producer.
struct BytePermit {
    budget: Arc<ByteBudget>,
    bytes: usize,
}

impl BytePermit {
    fn acquire(budget: &Arc<ByteBudget>, bytes: usize) -> Result<Self, EngineError> {
        let mut in_flight = budget
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        loop {
            if budget.is_aborted() {
                return Err(EngineError::io(
                    "extract writer aborted",
                    std::io::Error::new(std::io::ErrorKind::BrokenPipe, "writer aborted"),
                ));
            }
            // Admit a chunk when nothing else is queued even if it alone
            // exceeds the budget, so one oversized slice cannot deadlock.
            if *in_flight == 0 || in_flight.saturating_add(bytes) <= budget.limit {
                break;
            }
            in_flight = budget
                .available
                .wait(in_flight)
                .unwrap_or_else(|poison| poison.into_inner());
        }
        *in_flight = in_flight.saturating_add(bytes);
        Ok(Self {
            budget: Arc::clone(budget),
            bytes,
        })
    }
}

impl Drop for BytePermit {
    fn drop(&mut self) {
        let mut in_flight = self
            .budget
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        *in_flight = in_flight.saturating_sub(self.bytes);
        self.budget.available.notify_all();
    }
}

/// Run `work` over `items` with up to `workers` scoped threads and return the
/// results in input order. Used for independent per-entry filesystem work
/// whose first error must still follow manifest order.
fn parallel_map<T, R>(
    items: &[T],
    workers: usize,
    work: impl Fn(&T) -> R + Sync,
) -> Result<Vec<R>, EngineError>
where
    T: Sync,
    R: Send,
{
    if workers <= 1 || items.len() <= 1 {
        return Ok(items.iter().map(work).collect());
    }
    let per_thread = items.len().div_ceil(workers.min(items.len()));
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for chunk in items.chunks(per_thread) {
            let work = &work;
            handles.push(scope.spawn(move || chunk.iter().map(work).collect::<Vec<R>>()));
        }
        let mut out = Vec::with_capacity(items.len());
        for handle in handles {
            match handle.join() {
                Ok(chunk_out) => out.extend(chunk_out),
                Err(_) => {
                    return Err(EngineError::Pakt(PaktError::new(
                        ErrorCode::Format,
                        "extract helper worker panicked",
                    )));
                }
            }
        }
        Ok(out)
    })
}

/// Filesystem jobs sent to one writer worker. Jobs for the same entry always
/// map to the same worker and channel, so per-file order is preserved.
enum WriterJob {
    Open {
        entry_index: usize,
        dest: PathBuf,
    },
    Write {
        entry_index: usize,
        data: Vec<u8>,
        /// Released after the chunk was written or discarded; bounds queued
        /// writer bytes globally.
        permit: BytePermit,
    },
    Finish {
        entry_index: usize,
        mtime_ns: i64,
    },
}

/// Successful seal notification sent from a writer worker back to the
/// coordinating thread. The sealed temporary file (and its cleanup guard) is
/// moved back so publication keeps full ownership of the rename.
enum WriterReply {
    Sealed {
        entry_index: usize,
        temp: SealedTemp,
    },
}

/// Sharded writer pool for fused full extraction.
struct WriterPool {
    senders: Vec<SyncSender<WriterJob>>,
    handles: Vec<JoinHandle<()>>,
    replies: Receiver<WriterReply>,
    error: Arc<Mutex<Option<EngineError>>>,
    budget: Arc<ByteBudget>,
}

fn writer_record_failure(
    error: &Mutex<Option<EngineError>>,
    budget: &ByteBudget,
    err: EngineError,
) {
    let mut slot = error.lock().unwrap_or_else(|poison| poison.into_inner());
    if slot.is_none() {
        *slot = Some(err);
    }
    budget.request_abort();
}

fn writer_worker(
    jobs: Receiver<WriterJob>,
    replies: Sender<WriterReply>,
    error: Arc<Mutex<Option<EngineError>>>,
    budget: Arc<ByteBudget>,
) {
    let mut open: HashMap<usize, host::AtomicFile> = HashMap::new();
    while !budget.is_aborted() {
        let Ok(job) = jobs.recv() else {
            break;
        };
        if budget.is_aborted() {
            break;
        }
        match job {
            WriterJob::Open { entry_index, dest } => {
                match host::AtomicFile::create_pending(&dest) {
                    Ok(atomic) => {
                        if open.insert(entry_index, atomic).is_some() {
                            writer_record_failure(
                                &error,
                                &budget,
                                EngineError::Pakt(PaktError::new(
                                    ErrorCode::Format,
                                    "shared extract Start arrived twice",
                                )),
                            );
                            break;
                        }
                    }
                    Err(err) => {
                        writer_record_failure(&error, &budget, err);
                        break;
                    }
                }
            }
            WriterJob::Write {
                entry_index,
                data,
                permit,
            } => {
                let Some(atomic) = open.get_mut(&entry_index) else {
                    writer_record_failure(
                        &error,
                        &budget,
                        EngineError::Pakt(PaktError::new(
                            ErrorCode::Format,
                            "shared extract bytes arrived before Start",
                        )),
                    );
                    break;
                };
                let write_result = atomic
                    .file_mut()
                    .write_all(&data)
                    .map_err(|err| EngineError::io("write extracted file", err));
                // Release the queued-byte reservation once the chunk is on its
                // way to the file system (or failed).
                drop(permit);
                if let Err(err) = write_result {
                    writer_record_failure(&error, &budget, err);
                    break;
                }
            }
            WriterJob::Finish {
                entry_index,
                mtime_ns,
            } => {
                let Some(mut atomic) = open.remove(&entry_index) else {
                    writer_record_failure(
                        &error,
                        &budget,
                        EngineError::Pakt(PaktError::new(
                            ErrorCode::Format,
                            "shared extract Finish arrived without Start",
                        )),
                    );
                    break;
                };
                match atomic.seal(Some(mtime_ns)) {
                    Ok(mtime_error) => {
                        let temp = SealedTemp {
                            atomic,
                            mtime_error: mtime_error.map(|err| err.to_string()),
                        };
                        if replies
                            .send(WriterReply::Sealed { entry_index, temp })
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(err) => {
                        writer_record_failure(&error, &budget, err);
                        break;
                    }
                }
            }
        }
    }
    // Drop any unsealed temporary files still owned by this worker (abort or
    // error path); sealed files were moved into replies and are cleaned up by
    // the coordinating thread.
    open.clear();
}

impl WriterPool {
    fn spawn(workers: usize) -> Result<Self, EngineError> {
        let (reply_tx, replies) = mpsc::channel();
        let error = Arc::new(Mutex::new(None));
        let budget = Arc::new(ByteBudget::new(WRITER_BYTE_BUDGET));
        let mut senders = Vec::with_capacity(workers);
        let mut handles = Vec::with_capacity(workers);
        for index in 0..workers {
            let (job_tx, job_rx) = mpsc::sync_channel(WRITER_QUEUE_DEPTH);
            let reply = reply_tx.clone();
            let error = Arc::clone(&error);
            let budget = Arc::clone(&budget);
            match std::thread::Builder::new()
                .name(format!("pakt-extract-writer-{index}"))
                .spawn(move || writer_worker(job_rx, reply, error, budget))
            {
                Ok(handle) => {
                    senders.push(job_tx);
                    handles.push(handle);
                }
                Err(err) => {
                    // Close already-started workers before returning.
                    drop(job_tx);
                    drop(senders);
                    for handle in handles {
                        let _ = handle.join();
                    }
                    return Err(EngineError::io("spawn extract writer", err));
                }
            }
        }
        Ok(Self {
            senders,
            handles,
            replies,
            error,
            budget,
        })
    }

    fn reserve(&self, bytes: usize) -> Result<BytePermit, EngineError> {
        match BytePermit::acquire(&self.budget, bytes) {
            Ok(permit) => Ok(permit),
            Err(err) => Err(self.poll_error().unwrap_or(err)),
        }
    }

    fn poll_error(&self) -> Option<EngineError> {
        let mut slot = self
            .error
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let err = slot.take();
        if err.is_some() {
            self.budget.request_abort();
        }
        err
    }

    fn send(&self, entry_index: usize, job: WriterJob) -> Result<(), EngineError> {
        if let Some(err) = self.poll_error() {
            return Err(err);
        }
        if self.budget.is_aborted() {
            return Err(EngineError::io(
                "extract writer aborted",
                std::io::Error::new(std::io::ErrorKind::BrokenPipe, "writer aborted"),
            ));
        }
        let shard = entry_index % self.senders.len();
        match self.senders[shard].send(job) {
            Ok(()) => Ok(()),
            Err(_) => Err(self.poll_error().unwrap_or_else(|| {
                EngineError::io(
                    "extract writer worker stopped",
                    std::io::Error::new(std::io::ErrorKind::BrokenPipe, "writer stopped"),
                )
            })),
        }
    }
}

/// Fused full-extraction sink: validates and prepares destination paths,
/// writes decoded bytes into same-directory temporary files (worker pool) and
/// seals each file when its extents are complete, then publishes them in
/// manifest order only after verification passed.
struct FusedFullSink {
    dest_dir: PathBuf,
    created_dirs: CreatedDirs,
    entry_dests: Vec<PathBuf>,
    files: Vec<ManifestFileMeta>,
    dir_entries: Vec<DirMetadata>,
    total_bytes: u64,
    workers: usize,
    writers: HashMap<usize, host::AtomicFile>,
    sealed: HashMap<usize, SealedTemp>,
    pool: Option<WriterPool>,
}

impl FusedFullSink {
    fn new(dest_dir: &Path) -> Self {
        Self {
            dest_dir: dest_dir.to_path_buf(),
            created_dirs: CreatedDirs::new(),
            entry_dests: Vec::new(),
            files: Vec::new(),
            dir_entries: Vec::new(),
            total_bytes: 0,
            workers: 1,
            writers: HashMap::new(),
            sealed: HashMap::new(),
            pool: None,
        }
    }

    /// Close the writer pool, join its workers and collect every sealed
    /// temporary file before publication starts.
    fn finish_writers(&mut self) -> Result<(), EngineError> {
        let Some(mut pool) = self.pool.take() else {
            return Ok(());
        };
        // Dropping the senders makes each worker finish queued jobs and exit.
        pool.senders.clear();
        let mut panicked = false;
        for handle in pool.handles.drain(..) {
            if handle.join().is_err() {
                panicked = true;
            }
        }
        for reply in pool.replies.try_iter() {
            let WriterReply::Sealed { entry_index, temp } = reply;
            if self.sealed.insert(entry_index, temp).is_some() {
                return Err(EngineError::Pakt(PaktError::new(
                    ErrorCode::Format,
                    "shared extract Finish arrived twice",
                )));
            }
        }
        if let Some(err) = pool
            .error
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .take()
        {
            return Err(err);
        }
        if panicked {
            return Err(EngineError::Pakt(PaktError::new(
                ErrorCode::Format,
                "extract writer worker panicked",
            )));
        }
        Ok(())
    }

    /// Publish sealed temporary files and directory entries in manifest order,
    /// emitting one `Extract` progress event per published file.
    fn publish(
        &mut self,
        control: OperationControl<'_>,
        report: &mut ExtractReport,
    ) -> Result<(), EngineError> {
        self.finish_writers()?;
        let mut processed_bytes = 0u64;
        let total_bytes = self.total_bytes;
        for entry_index in 0..self.files.len() {
            control.check()?;
            let kind = self.files[entry_index].kind;
            match kind {
                2 => {
                    let dest = self.entry_dests[entry_index].clone();
                    let exists_as_dir = match fs::symlink_metadata(&dest) {
                        Ok(meta) if meta.is_dir() => true,
                        Ok(_) => {
                            return Err(EngineError::Pakt(PaktError::new(
                                ErrorCode::Path,
                                "destination directory path is occupied by a non-directory",
                            )));
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
                        Err(err) => {
                            return Err(EngineError::io("stat destination directory", err));
                        }
                    };
                    if !exists_as_dir {
                        self.created_dirs
                            .create_all(&dest, "create extracted directory")?;
                    }
                    self.created_dirs.protect(&dest);
                    let entry = &self.files[entry_index];
                    report.extracted.push(ExtractedEntry {
                        path: entry.path.clone(),
                        kind: ExtractedKind::Directory,
                        bytes: 0,
                    });
                }
                1 => {
                    let dest = self.entry_dests[entry_index].clone();
                    let mut warnings = Vec::new();
                    if let Some(sealed) = self.sealed.remove(&entry_index) {
                        if let Some(detail) = sealed.mtime_error {
                            warnings.push(ExtractWarning {
                                path: self.files[entry_index].path.clone(),
                                kind: ExtractWarningKind::FileMtime,
                                detail,
                            });
                        }
                        sealed.atomic.publish(&dest)?;
                    } else if self.files[entry_index].size == 0 {
                        // Zero-extent file: create, seal and publish directly.
                        let mut atomic = host::AtomicFile::create_pending(&dest)?;
                        if let Some(err) = atomic.seal(Some(self.files[entry_index].mtime_ns))? {
                            warnings.push(ExtractWarning {
                                path: self.files[entry_index].path.clone(),
                                kind: ExtractWarningKind::FileMtime,
                                detail: err.to_string(),
                            });
                        }
                        atomic.publish(&dest)?;
                    } else {
                        return Err(EngineError::Pakt(PaktError::new(
                            ErrorCode::Format,
                            "fused extraction missing sealed member",
                        )));
                    }
                    let entry = &self.files[entry_index];
                    if let Err(err) = host::apply_new_file_archive_mode(&dest, entry.mode) {
                        warnings.push(ExtractWarning {
                            path: entry.path.clone(),
                            kind: ExtractWarningKind::FileMode,
                            detail: err.to_string(),
                        });
                    }
                    report.warnings.extend(warnings);
                    report.extracted.push(ExtractedEntry {
                        path: entry.path.clone(),
                        kind: ExtractedKind::File,
                        bytes: entry.size,
                    });
                    processed_bytes = processed_bytes.saturating_add(entry.size);
                    control.emit(
                        ProgressPhase::Extract,
                        0,
                        None,
                        processed_bytes,
                        Some(total_bytes),
                    );
                    control.check()?;
                }
                _ => {
                    return Err(EngineError::Pakt(PaktError::new(
                        ErrorCode::Format,
                        "unexpected entry kind in archive",
                    )));
                }
            }
        }

        // Post-order metadata restoration: children first, parents last. Mtime
        // is applied before mode so a restrictive directory mode cannot block
        // it. One depth level is processed at a time so a parent never runs
        // concurrently with (or before) one of its children; directories on
        // the same level are independent and run in parallel, and warnings
        // keep the post-order sequence.
        let mut dirs = std::mem::take(&mut self.dir_entries);
        dirs.sort_by_key(|entry| std::cmp::Reverse(entry.depth));
        let created_dirs = &self.created_dirs;
        let workers = self.workers;
        let mut start = 0usize;
        while start < dirs.len() {
            let depth = dirs[start].depth;
            let mut end = start;
            while end < dirs.len() && dirs[end].depth == depth {
                end += 1;
            }
            let level = &dirs[start..end];
            let warnings = parallel_map(level, workers, |dir| {
                let mut warnings = Vec::new();
                if let Err(err) = set_directory_mtime(&dir.dest, dir.mtime_ns) {
                    warnings.push(ExtractWarning {
                        path: dir.archive_path.clone(),
                        kind: ExtractWarningKind::DirectoryMtime,
                        detail: err.to_string(),
                    });
                }
                // A directory created by this call is writable by construction
                // on Windows, so only the read-only mapping needs a metadata
                // round-trip (same fast path as freshly published files).
                let mode_result = if created_dirs.was_created(&dir.dest) {
                    host::apply_new_file_archive_mode(&dir.dest, dir.mode)
                } else {
                    host::apply_archive_mode(&dir.dest, dir.mode)
                };
                if let Err(err) = mode_result {
                    warnings.push(ExtractWarning {
                        path: dir.archive_path.clone(),
                        kind: ExtractWarningKind::DirectoryMode,
                        detail: err.to_string(),
                    });
                }
                warnings
            })?;
            for dir_warnings in warnings {
                report.warnings.extend(dir_warnings);
            }
            start = end;
        }
        self.created_dirs.disarm();
        Ok(())
    }

    /// Pre-create every directory needed by `files`: manifest directory
    /// entries plus every file parent path. One depth level is processed at a
    /// time (parents before children) with up to `workers` threads per level.
    /// Directories this call creates are recorded in `created_dirs`;
    /// pre-existing directories are accepted as-is.
    fn create_archive_dirs(
        &mut self,
        root: &Path,
        files: &[ManifestFileMeta],
        workers: usize,
    ) -> Result<(), EngineError> {
        let mut dirs: Vec<&str> = Vec::new();
        let mut seen: HashSet<&str> = HashSet::new();
        for entry in files {
            let path = entry.path.as_str();
            let mut search_from = 0usize;
            while let Some(offset) = path[search_from..].find('/') {
                let end = search_from + offset;
                let dir = &path[..end];
                if seen.insert(dir) {
                    dirs.push(dir);
                }
                search_from = end + 1;
            }
            if entry.kind == 2 && seen.insert(path) {
                dirs.push(path);
            }
        }
        if dirs.is_empty() {
            return Ok(());
        }
        dirs.sort_by_key(|dir| (dir.matches('/').count(), *dir));
        let mut created: Vec<PathBuf> = Vec::new();
        let mut first_error: Option<EngineError> = None;
        let mut start = 0usize;
        while start < dirs.len() {
            let depth = dirs[start].matches('/').count();
            let mut end = start;
            while end < dirs.len() && dirs[end].matches('/').count() == depth {
                end += 1;
            }
            let level = &dirs[start..end];
            let outcomes = parallel_map(
                level,
                workers,
                |dir| -> Result<Option<PathBuf>, EngineError> {
                    let dest = join_archive_path(root, dir)?;
                    Ok(if create_new_dir(&dest)? {
                        Some(dest)
                    } else {
                        None
                    })
                },
            )?;
            for outcome in outcomes {
                match outcome {
                    Ok(Some(dest)) => created.push(dest),
                    Ok(None) => {}
                    Err(err) => {
                        if first_error.is_none() {
                            first_error = Some(err);
                        }
                    }
                }
            }
            start = end;
        }
        for dir in created {
            self.created_dirs.record_created(dir);
        }
        if let Some(err) = first_error {
            return Err(err);
        }
        Ok(())
    }
}

/// Validate destination occupancy for one manifest entry and return its
/// destination path.
fn check_destination(root: &Path, entry: &ManifestFileMeta) -> Result<PathBuf, EngineError> {
    let dest = join_archive_path(root, &entry.path)?;
    match entry.kind {
        2 => {
            match fs::symlink_metadata(&dest) {
                Ok(meta) if meta.is_dir() => {}
                Ok(_) => {
                    return Err(EngineError::Pakt(PaktError::new(
                        ErrorCode::Path,
                        "destination directory path is occupied by a non-directory",
                    )));
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(EngineError::io("stat destination directory", err)),
            }
            Ok(dest)
        }
        1 => {
            match fs::symlink_metadata(&dest) {
                Ok(_) => {
                    return Err(EngineError::Pakt(PaktError::new(
                        ErrorCode::Path,
                        "destination already exists",
                    )));
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(EngineError::io("stat destination", err)),
            }
            Ok(dest)
        }
        _ => Err(EngineError::Pakt(PaktError::new(
            ErrorCode::Format,
            "unexpected entry kind in archive",
        ))),
    }
}

impl FusedExtractSink for FusedFullSink {
    fn prepare(&mut self, manifest: &OwnedManifest) -> Result<(), EngineError> {
        if manifest.name_policy == NAME_POLICY_LOOSE && cfg!(windows) {
            check_windows_loose_collisions(manifest.files.iter())?;
        }
        for entry in &manifest.files {
            validate_archive_path(&entry.path)?;
        }
        self.created_dirs
            .create_all(&self.dest_dir, "create output directory")?;
        if !self.dest_dir.is_dir() {
            return Err(EngineError::arg("output path is not a directory"));
        }
        let root = fs::canonicalize(&self.dest_dir)
            .map_err(|err| EngineError::io("resolve output directory", err))?;
        let regular_files = manifest
            .files
            .iter()
            .filter(|entry| entry.kind == 1)
            .count();
        let workers = writer_worker_count(writer_concurrency_from_env(), regular_files);
        self.workers = workers;
        // Occupancy checks are independent per entry; run them in parallel
        // and fold the results in manifest order so the reported error stays
        // deterministic.
        let checked = parallel_map(&manifest.files, workers, |entry| {
            check_destination(&root, entry)
        })?;
        let mut entry_dests = Vec::with_capacity(manifest.files.len());
        let mut dir_entries = Vec::new();
        let mut total_bytes = 0u64;
        for (entry, result) in manifest.files.iter().zip(checked) {
            let dest = result?;
            match entry.kind {
                2 => {
                    dir_entries.push(DirMetadata {
                        dest: dest.clone(),
                        archive_path: entry.path.clone(),
                        mtime_ns: entry.mtime_ns,
                        depth: entry.path.split('/').count(),
                        mode: entry.mode,
                    });
                }
                1 => {
                    total_bytes = total_bytes.saturating_add(entry.size);
                }
                _ => unreachable!("check_destination rejects unknown kinds"),
            }
            entry_dests.push(dest);
        }
        self.entry_dests = entry_dests;
        self.files = manifest.files.clone();
        self.dir_entries = dir_entries;
        self.total_bytes = total_bytes;
        // Pre-create every directory the archive needs (manifest directory
        // entries and file parent paths), shallowest first. Doing this in
        // parallel keeps per-directory syscall latency out of the serial
        // verification + publication path; created directories are recorded
        // for rollback and pre-existing ones are left untouched.
        self.create_archive_dirs(&root, &manifest.files, workers)?;
        // `workers == 1` means there is nothing to parallelize (a single
        // regular file, or an explicit `off`/`1` override): the coordinating
        // thread writes temporary files inline and no writer threads spawn.
        if workers > 1 {
            self.pool = Some(WriterPool::spawn(workers)?);
        }
        Ok(())
    }

    fn event(&mut self, event: SharedExtractEvent<'_>) -> Result<(), EngineError> {
        match event {
            SharedExtractEvent::Start(entry_index) => {
                let dest = self.entry_dests.get(entry_index).cloned().ok_or_else(|| {
                    EngineError::Pakt(PaktError::new(
                        ErrorCode::Format,
                        "shared extract referenced an unselected file",
                    ))
                })?;
                if let Some(pool) = &self.pool {
                    pool.send(entry_index, WriterJob::Open { entry_index, dest })?;
                } else {
                    if self.writers.contains_key(&entry_index) {
                        return Err(EngineError::Pakt(PaktError::new(
                            ErrorCode::Format,
                            "shared extract Start arrived twice",
                        )));
                    }
                    let atomic = host::AtomicFile::create_pending(&dest)?;
                    self.writers.insert(entry_index, atomic);
                }
            }
            SharedExtractEvent::Bytes(entry_index, bytes) => {
                if let Some(pool) = &self.pool {
                    let permit = pool.reserve(bytes.len())?;
                    pool.send(
                        entry_index,
                        WriterJob::Write {
                            entry_index,
                            data: bytes.to_vec(),
                            permit,
                        },
                    )?;
                } else {
                    let atomic = self.writers.get_mut(&entry_index).ok_or_else(|| {
                        EngineError::Pakt(PaktError::new(
                            ErrorCode::Format,
                            "shared extract bytes arrived before Start",
                        ))
                    })?;
                    atomic
                        .file_mut()
                        .write_all(bytes)
                        .map_err(|err| EngineError::io("write extracted file", err))?;
                }
            }
            SharedExtractEvent::Finish(entry_index) => {
                let mtime_ns = self
                    .files
                    .get(entry_index)
                    .map(|entry| entry.mtime_ns)
                    .ok_or_else(|| {
                        EngineError::Pakt(PaktError::new(
                            ErrorCode::Format,
                            "shared extract Finish for unknown entry",
                        ))
                    })?;
                if let Some(pool) = &self.pool {
                    pool.send(
                        entry_index,
                        WriterJob::Finish {
                            entry_index,
                            mtime_ns,
                        },
                    )?;
                } else {
                    let mut atomic = self.writers.remove(&entry_index).ok_or_else(|| {
                        EngineError::Pakt(PaktError::new(
                            ErrorCode::Format,
                            "shared extract Finish arrived without Start",
                        ))
                    })?;
                    let mtime_error = atomic.seal(Some(mtime_ns))?.map(|err| err.to_string());
                    if self
                        .sealed
                        .insert(
                            entry_index,
                            SealedTemp {
                                atomic,
                                mtime_error,
                            },
                        )
                        .is_some()
                    {
                        return Err(EngineError::Pakt(PaktError::new(
                            ErrorCode::Format,
                            "shared extract Finish arrived twice",
                        )));
                    }
                }
            }
        }
        Ok(())
    }
}

impl Drop for FusedFullSink {
    fn drop(&mut self) {
        // Drop temporary files before attempting directory rollback so
        // directories that only held temporary files become empty.
        self.writers.clear();
        self.sealed.clear();
        if let Some(mut pool) = self.pool.take() {
            // Stop workers promptly (cancellation/error path) before joining
            // them and discarding any sealed temporary files they returned.
            pool.budget.request_abort();
            pool.senders.clear();
            for handle in pool.handles.drain(..) {
                let _ = handle.join();
            }
            for reply in pool.replies.try_iter() {
                let WriterReply::Sealed { temp, .. } = reply;
                drop(temp);
            }
        }
        self.created_dirs.rollback();
    }
}

fn extract_inner(
    archive_path: &Path,
    dest_dir: &Path,
    secret: Secret<'_>,
    members: &[String],
    options: &ExtractOptions,
    control: OperationControl<'_>,
    report: &mut ExtractReport,
) -> Result<(), EngineError> {
    control.check()?;
    let source = open_source(archive_path)?;
    let file_len = source.len();

    if members.is_empty() {
        // Full extraction: verify and extract in one pass. Decoded bricks are
        // streamed into temporary files inside the destination; final files
        // are published by rename only after every verification check passed.
        let mut sink = FusedFullSink::new(dest_dir);
        match verify_archive_source_fused_extract_control(
            &source,
            file_len,
            secret,
            options.read,
            control,
            &mut sink,
        ) {
            Ok(true) => {
                sink.publish(control, report)?;
                return Ok(());
            }
            Ok(false) => {
                // Non-monotonic brick order per file: fall back to verifying
                // the whole archive before touching the destination, then
                // stream every entry individually below.
            }
            Err(error) => return Err(error),
        }
    }

    let reader = if members.is_empty() {
        // Legacy fallback: authenticate the whole archive (Merkle root
        // included) before touching the destination. The reader consumes the
        // exact directory/manifest/dictionary preparation produced by that
        // verification instead of reopening it.
        let (_summary, prepared) = verify_archive_source_with_options_prepared_control(
            &source,
            file_len,
            secret,
            None,
            options.read,
            control,
        )
        .map_err(crate::control::engine_from_pakt)?;
        ArchiveReader::from_prepared(source, prepared)
    } else {
        ArchiveReader::open(source, file_len, secret).map_err(EngineError::from_source_pakt)?
    };

    let selected: Vec<usize> = if members.is_empty() {
        (0..reader.entries().len()).collect()
    } else {
        let mut indices = Vec::with_capacity(members.len());
        for member in members {
            let Some(index) = reader.find_file(member) else {
                return Err(EngineError::arg(format!(
                    "member not found in archive: {member}"
                )));
            };
            let entry = &reader.entries()[index];
            if entry.kind != 1 {
                return Err(EngineError::arg(format!(
                    "member is not a regular file: {member}"
                )));
            }
            if indices.contains(&index) {
                return Err(EngineError::arg(format!("duplicate member: {member}")));
            }
            indices.push(index);
        }
        indices
    };

    if reader.name_policy() == NAME_POLICY_LOOSE && cfg!(windows) {
        check_windows_loose_collisions(selected.iter().map(|&idx| &reader.entries()[idx]))?;
    }

    fs::create_dir_all(dest_dir).map_err(|err| EngineError::io("create output directory", err))?;
    if !dest_dir.is_dir() {
        return Err(EngineError::arg("output path is not a directory"));
    }
    // Canonicalizing gives an absolute path; on Windows this is already a
    // `\\?\` verbatim path, so long archive paths (>260 chars) work without
    // any further `.`/`..` normalization (already rejected upstream).
    let root = fs::canonicalize(dest_dir)
        .map_err(|err| EngineError::io("resolve output directory", err))?;
    let mut dir_entries: Vec<DirMetadata> = Vec::new();
    // Parent directories already verified/created in this destination root;
    // avoids re-running `create_dir_all` (stat chain) for every single file.
    let mut known_parents: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();

    let total_bytes: u64 = selected
        .iter()
        .filter_map(|&idx| {
            let entry = &reader.entries()[idx];
            (entry.kind == 1).then_some(entry.size)
        })
        .fold(0u64, |acc, size| acc.saturating_add(size));
    let mut processed_bytes = 0u64;

    for &entry_index in &selected {
        control.check()?;
        let entry = &reader.entries()[entry_index];
        let dest = join_archive_path(&root, &entry.path)?;
        match entry.kind {
            2 => {
                match fs::symlink_metadata(&dest) {
                    Ok(meta) if meta.is_dir() => {}
                    Ok(_) => {
                        return Err(EngineError::Pakt(PaktError::new(
                            ErrorCode::Path,
                            "destination directory path is occupied by a non-directory",
                        )));
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => {
                        return Err(EngineError::io("stat destination directory", err));
                    }
                }
                fs::create_dir_all(&dest)
                    .map_err(|err| EngineError::io("create extracted directory", err))?;
                dir_entries.push(DirMetadata {
                    dest,
                    archive_path: entry.path.clone(),
                    mtime_ns: entry.mtime_ns,
                    depth: entry.path.split('/').count(),
                    mode: entry.mode,
                });
                report.extracted.push(ExtractedEntry {
                    path: entry.path.clone(),
                    kind: ExtractedKind::Directory,
                    bytes: 0,
                });
            }
            1 => {
                if let Some(parent) = dest.parent() {
                    if !known_parents.contains(parent) {
                        fs::create_dir_all(parent).map_err(|err| {
                            EngineError::io("create extracted parent directory", err)
                        })?;
                        known_parents.insert(parent.to_path_buf());
                    }
                }
                let mut atomic = host::AtomicFile::create(&dest)?;
                let written = reader.stream_file_with_control(
                    entry_index,
                    atomic.file_mut(),
                    options.read,
                    control,
                )?;
                let mtime_warning = atomic.commit(&dest, Some(entry.mtime_ns))?;
                if let Some(err) = mtime_warning {
                    report.warnings.push(ExtractWarning {
                        path: entry.path.clone(),
                        kind: ExtractWarningKind::FileMtime,
                        detail: err.to_string(),
                    });
                }
                if let Err(err) = host::apply_new_file_archive_mode(&dest, entry.mode) {
                    report.warnings.push(ExtractWarning {
                        path: entry.path.clone(),
                        kind: ExtractWarningKind::FileMode,
                        detail: err.to_string(),
                    });
                }
                report.extracted.push(ExtractedEntry {
                    path: entry.path.clone(),
                    kind: ExtractedKind::File,
                    bytes: written,
                });
                processed_bytes = processed_bytes.saturating_add(written);
            }
            _ => {
                return Err(EngineError::Pakt(PaktError::new(
                    ErrorCode::Format,
                    "unexpected entry kind in archive",
                )));
            }
        }
        control.emit(
            ProgressPhase::Extract,
            0,
            None,
            processed_bytes,
            Some(total_bytes),
        );
    }

    // Post-order metadata restoration: children first, parents last. Mtime is
    // applied before mode so a restrictive directory mode cannot block it.
    dir_entries.sort_by_key(|entry| std::cmp::Reverse(entry.depth));
    for dir in dir_entries {
        if let Err(err) = set_directory_mtime(&dir.dest, dir.mtime_ns) {
            report.warnings.push(ExtractWarning {
                path: dir.archive_path.clone(),
                kind: ExtractWarningKind::DirectoryMtime,
                detail: err.to_string(),
            });
        }
        if let Err(err) = host::apply_archive_mode(&dir.dest, dir.mode) {
            report.warnings.push(ExtractWarning {
                path: dir.archive_path,
                kind: ExtractWarningKind::DirectoryMode,
                detail: err.to_string(),
            });
        }
    }
    Ok(())
}

fn open_source(path: &Path) -> Result<FileSource, EngineError> {
    let meta = fs::metadata(path).map_err(|err| EngineError::io("read archive metadata", err))?;
    if !meta.is_file() {
        return Err(EngineError::arg("archive path is not a regular file"));
    }
    FileSource::open(path)
        .map_err(|err| EngineError::io("open archive", std::io::Error::other(err.to_string())))
}

fn check_windows_loose_collisions<'a, I>(entries: I) -> Result<(), EngineError>
where
    I: IntoIterator<Item = &'a ManifestFileMeta>,
{
    let entries: Vec<&ManifestFileMeta> = entries.into_iter().collect();
    let keys: Vec<String> = entries.iter().map(|entry| path_key(&entry.path)).collect();
    for i in 0..entries.len() {
        for j in (i + 1)..entries.len() {
            if keys[i] == keys[j] {
                return Err(EngineError::Pakt(PaktError::new(
                    ErrorCode::Path,
                    "name_policy=0 archive has a Windows case-fold/NFC path collision",
                )));
            }
            let (short, long) = if keys[i].len() < keys[j].len() {
                (i, j)
            } else {
                (j, i)
            };
            if entries[short].kind == 1 {
                let prefix = format!("{}/", keys[short]);
                if keys[long].starts_with(&prefix) {
                    return Err(EngineError::Pakt(PaktError::new(
                        ErrorCode::Path,
                        "name_policy=0 archive has a Windows path ancestor collision",
                    )));
                }
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn set_directory_mtime(path: &Path, mtime_ns: i64) -> std::io::Result<()> {
    let time = host::ns_to_system_time(mtime_ns).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "mtime out of range")
    })?;
    let file = fs::File::open(path)?;
    file.set_modified(time)
}

#[cfg(windows)]
fn set_directory_mtime(path: &Path, mtime_ns: i64) -> std::io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    let time = host::ns_to_system_time(mtime_ns).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "mtime out of range")
    })?;
    let file = fs::OpenOptions::new()
        .write(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    file.set_modified(time)
}

fn validate_archive_path(archive_path: &str) -> Result<(), EngineError> {
    for component in archive_path.split('/') {
        if component.is_empty()
            || component == "."
            || component == ".."
            || component.ends_with(' ')
            || component.ends_with('.')
        {
            return Err(EngineError::Pakt(PaktError::new(
                ErrorCode::Path,
                "invalid archive path component",
            )));
        }
    }
    Ok(())
}

/// Create one extracted directory; returns `Ok(true)` when this call created
/// it and `Ok(false)` when a directory already exists at `dest`.
fn create_new_dir(dest: &Path) -> Result<bool, EngineError> {
    match fs::create_dir(dest) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists && dest.is_dir() => Ok(false),
        Err(err) => Err(EngineError::io("create extracted directory", err)),
    }
}

fn join_archive_path(root: &Path, archive_path: &str) -> Result<PathBuf, EngineError> {
    validate_archive_path(archive_path)?;
    let mut dest = root.to_path_buf();
    for component in archive_path.split('/') {
        dest.push(component);
    }
    Ok(dest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn join_rejects_traversal_and_trailing_dot_or_space() {
        let root = Path::new("root");
        for bad in ["", ".", "..", "a//b", "a/./b", "a/../b", "a/b.", "a/b "] {
            let err = join_archive_path(root, bad).unwrap_err();
            assert_eq!(err.code(), Some(ErrorCode::Path), "input: {bad:?}");
        }
        let ok = join_archive_path(root, "tree/sub/file.txt").unwrap();
        assert!(ok.ends_with(Path::new("tree").join("sub").join("file.txt")));
    }

    #[test]
    fn default_extract_options_are_sequential() {
        let options = ExtractOptions::default();
        assert_eq!(options.read, ReadOptions::sequential());
    }

    fn entry(kind: u8, path: &str) -> ManifestFileMeta {
        ManifestFileMeta {
            kind,
            path: path.to_string(),
            mode: 0o644,
            mtime_ns: 0,
            size: 0,
            content_hash: None,
        }
    }

    #[test]
    fn windows_loose_collision_check_detects_case_fold_and_ancestor() {
        let case = [entry(1, "A.txt"), entry(1, "a.txt")];
        let err = check_windows_loose_collisions(case.iter()).unwrap_err();
        assert_eq!(err.code(), Some(ErrorCode::Path));
        assert!(err.to_string().contains("case-fold/NFC"));

        let ancestor = [entry(1, "Foo"), entry(1, "foo/bar.txt")];
        let err = check_windows_loose_collisions(ancestor.iter()).unwrap_err();
        assert_eq!(err.code(), Some(ErrorCode::Path));
        assert!(err.to_string().contains("ancestor collision"));

        let directory_ancestor = [entry(2, "Foo"), entry(1, "foo/bar.txt")];
        check_windows_loose_collisions(directory_ancestor.iter()).unwrap();
    }

    #[test]
    fn writer_concurrency_env_values_are_parsed_conservatively() {
        use WriterConcurrency::{Auto, Fixed};
        for raw in ["", "  ", "auto", "AUTO", " auto\n", "banana", "-4", "2.5"] {
            assert_eq!(parse_writer_concurrency(raw), Auto, "input: {raw:?}");
        }
        for raw in ["off", " OFF ", "0", "1", " 1 "] {
            assert_eq!(parse_writer_concurrency(raw), Fixed(1), "input: {raw:?}");
        }
        assert_eq!(parse_writer_concurrency("2"), Fixed(2));
        assert_eq!(parse_writer_concurrency("7"), Fixed(7));
        assert_eq!(
            parse_writer_concurrency(&WRITER_MAX_WORKERS.to_string()),
            Fixed(WRITER_MAX_WORKERS)
        );
        assert_eq!(parse_writer_concurrency("999"), Fixed(WRITER_MAX_WORKERS));
    }

    #[test]
    fn writer_worker_count_is_bounded_by_files_cap_and_mode() {
        use WriterConcurrency::{Auto, Fixed};
        assert_eq!(writer_worker_count(Auto, 0), 0);
        assert_eq!(writer_worker_count(Fixed(8), 0), 0);
        // Zero or one regular file never spawns writer workers.
        assert_eq!(writer_worker_count(Auto, 1), 1);
        for mode in [Fixed(1), Fixed(2), Fixed(8), Fixed(WRITER_MAX_WORKERS)] {
            assert_eq!(writer_worker_count(mode, 1), 1, "mode={mode:?}");
        }
        // Explicit off/1 stays inline regardless of file count.
        for files in [2usize, 3, 17, 1000] {
            assert_eq!(writer_worker_count(Fixed(1), files), 1, "files={files}");
            assert_eq!(
                writer_worker_count(Fixed(4), files),
                4.min(files),
                "files={files}"
            );
            assert_eq!(
                writer_worker_count(Fixed(WRITER_MAX_WORKERS), files),
                WRITER_MAX_WORKERS.min(files),
                "files={files}"
            );
        }
        let cap = writer_worker_count(Auto, 1000);
        assert!((WRITER_MIN_WORKERS..=WRITER_MAX_WORKERS).contains(&cap));
        for files in [2usize, 3, 7, 16, 31, 64, 1000] {
            let n = writer_worker_count(Auto, files);
            assert!((1..=WRITER_MAX_WORKERS).contains(&n), "files={files} n={n}");
            assert!(n <= files, "files={files} n={n}");
            assert_eq!(n, cap.min(files));
        }
    }

    #[test]
    fn byte_budget_admits_oversized_first_chunk_and_releases_on_drop() {
        let budget = Arc::new(ByteBudget::new(8));
        let oversized = BytePermit::acquire(&budget, 32).unwrap();
        assert_eq!(*budget.state.lock().unwrap(), 32);
        drop(oversized);
        assert_eq!(*budget.state.lock().unwrap(), 0);
        let first = BytePermit::acquire(&budget, 4).unwrap();
        let second = BytePermit::acquire(&budget, 4).unwrap();
        assert_eq!(*budget.state.lock().unwrap(), 8);
        drop(first);
        drop(second);
        assert_eq!(*budget.state.lock().unwrap(), 0);
    }

    #[test]
    fn byte_budget_blocked_reservation_wakes_on_abort() {
        let budget = Arc::new(ByteBudget::new(8));
        let held = BytePermit::acquire(&budget, 8).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let waiter_budget = Arc::clone(&budget);
        let handle = std::thread::spawn(move || {
            let result = BytePermit::acquire(&waiter_budget, 4);
            let _ = tx.send(result.is_err());
        });
        std::thread::sleep(std::time::Duration::from_millis(50));
        budget.request_abort();
        let woke = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("blocked reservation must wake on abort");
        assert!(woke, "aborted reservation must return an error");
        handle.join().unwrap();
        drop(held);
        assert!(BytePermit::acquire(&budget, 1).is_err());
    }
}
