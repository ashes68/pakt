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
}

impl CreatedDirs {
    fn new() -> Self {
        Self {
            dirs: Vec::new(),
            protected: HashSet::new(),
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
                Ok(()) => self.dirs.push(path.clone()),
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

    fn disarm(&mut self) {
        self.dirs.clear();
        self.protected.clear();
    }
}

/// A sealed temporary file waiting in `dest_dir` for publication after
/// whole-archive verification completes.
struct SealedTemp {
    atomic: host::AtomicFile,
    warnings: Vec<ExtractWarning>,
}

/// Fused full-extraction sink: validates and prepares destination paths,
/// writes decoded bytes into same-directory temporary files and seals each
/// file when its extents are complete, then publishes them in manifest order
/// only after verification passed.
struct FusedFullSink {
    dest_dir: PathBuf,
    created_dirs: CreatedDirs,
    known_parents: HashSet<PathBuf>,
    entry_dests: Vec<PathBuf>,
    files: Vec<ManifestFileMeta>,
    dir_entries: Vec<DirMetadata>,
    total_bytes: u64,
    writers: HashMap<usize, host::AtomicFile>,
    sealed: HashMap<usize, SealedTemp>,
}

impl FusedFullSink {
    fn new(dest_dir: &Path) -> Self {
        Self {
            dest_dir: dest_dir.to_path_buf(),
            created_dirs: CreatedDirs::new(),
            known_parents: HashSet::new(),
            entry_dests: Vec::new(),
            files: Vec::new(),
            dir_entries: Vec::new(),
            total_bytes: 0,
            writers: HashMap::new(),
            sealed: HashMap::new(),
        }
    }

    /// Publish sealed temporary files and directory entries in manifest order,
    /// emitting one `Extract` progress event per published file.
    fn publish(
        &mut self,
        control: OperationControl<'_>,
        report: &mut ExtractReport,
    ) -> Result<(), EngineError> {
        let mut processed_bytes = 0u64;
        let total_bytes = self.total_bytes;
        for entry_index in 0..self.files.len() {
            control.check()?;
            let kind = self.files[entry_index].kind;
            match kind {
                2 => {
                    let dest = self.entry_dests[entry_index].clone();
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
                    self.created_dirs
                        .create_all(&dest, "create extracted directory")?;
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
                        warnings.extend(sealed.warnings);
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
        // it.
        let mut dirs = std::mem::take(&mut self.dir_entries);
        dirs.sort_by_key(|entry| std::cmp::Reverse(entry.depth));
        for dir in dirs {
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
        self.created_dirs.disarm();
        Ok(())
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
        let mut entry_dests = Vec::with_capacity(manifest.files.len());
        let mut dir_entries = Vec::new();
        let mut total_bytes = 0u64;
        for entry in &manifest.files {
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
                    dir_entries.push(DirMetadata {
                        dest: dest.clone(),
                        archive_path: entry.path.clone(),
                        mtime_ns: entry.mtime_ns,
                        depth: entry.path.split('/').count(),
                        mode: entry.mode,
                    });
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
                        Err(err) => {
                            return Err(EngineError::io("stat destination", err));
                        }
                    }
                    total_bytes = total_bytes.saturating_add(entry.size);
                }
                _ => {
                    return Err(EngineError::Pakt(PaktError::new(
                        ErrorCode::Format,
                        "unexpected entry kind in archive",
                    )));
                }
            }
            entry_dests.push(dest);
        }
        self.entry_dests = entry_dests;
        self.files = manifest.files.clone();
        self.dir_entries = dir_entries;
        self.total_bytes = total_bytes;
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
                if self.writers.contains_key(&entry_index) {
                    return Err(EngineError::Pakt(PaktError::new(
                        ErrorCode::Format,
                        "shared extract Start arrived twice",
                    )));
                }
                if let Some(parent) = dest.parent() {
                    if !self.known_parents.contains(parent) {
                        self.created_dirs
                            .create_all(parent, "create extracted parent directory")?;
                        self.known_parents.insert(parent.to_path_buf());
                    }
                }
                let atomic = host::AtomicFile::create_pending(&dest)?;
                self.writers.insert(entry_index, atomic);
            }
            SharedExtractEvent::Bytes(entry_index, bytes) => {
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
            SharedExtractEvent::Finish(entry_index) => {
                let mut atomic = self.writers.remove(&entry_index).ok_or_else(|| {
                    EngineError::Pakt(PaktError::new(
                        ErrorCode::Format,
                        "shared extract Finish arrived without Start",
                    ))
                })?;
                let entry = self.files.get(entry_index).ok_or_else(|| {
                    EngineError::Pakt(PaktError::new(
                        ErrorCode::Format,
                        "shared extract Finish for unknown entry",
                    ))
                })?;
                let mut warnings = Vec::new();
                if let Some(err) = atomic.seal(Some(entry.mtime_ns))? {
                    warnings.push(ExtractWarning {
                        path: entry.path.clone(),
                        kind: ExtractWarningKind::FileMtime,
                        detail: err.to_string(),
                    });
                }
                if self
                    .sealed
                    .insert(entry_index, SealedTemp { atomic, warnings })
                    .is_some()
                {
                    return Err(EngineError::Pakt(PaktError::new(
                        ErrorCode::Format,
                        "shared extract Finish arrived twice",
                    )));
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
}
