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
    verify_archive_source_with_options_prepared_control, ArchiveReader, ManifestFileMeta,
    SharedExtractEvent,
};
use pakt_spec::error::{ErrorCode, PaktError};
use pakt_spec::name_policy::{path_key, NAME_POLICY_LOOSE};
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

/// Extraction failed after possibly extracting some entries.
///
/// The destination is never partially written for a single file: each file is
/// published by atomic rename after its content is streamed and synced.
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
/// * `members` empty: fully verify the archive (including the Merkle root)
///   before touching the destination, then extract every entry.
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
/// Cancellation is checked at entry boundaries and before each decoded brick
/// run. A file in progress is written through an atomic temporary sibling, so
/// cancellation discards that partial file; members already committed remain
/// on disk and are listed in the returned [`ExtractFailure::report`] together
/// with [`EngineError::Cancelled`]. Cancellation cannot be resumed.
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
    let reader = if members.is_empty() {
        // Full extraction keeps the M1-S2/S3 semantic: authenticate the whole
        // archive (Merkle root included) before touching the destination. The
        // reader consumes the exact directory/manifest/dictionary preparation
        // produced by that verification instead of reopening it.
        let (_summary, prepared) = verify_archive_source_with_options_prepared_control(
            &source,
            file_len,
            secret,
            None,
            options.read,
            control,
        )
        .map_err(EngineError::from_source_pakt)?;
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

    let total_bytes: u64 = selected
        .iter()
        .filter_map(|&idx| {
            let entry = &reader.entries()[idx];
            (entry.kind == 1).then_some(entry.size)
        })
        .fold(0u64, |acc, size| acc.saturating_add(size));
    let mut processed_bytes = 0u64;
    let mut ran_shared_full_extract = false;

    if members.is_empty() {
        // Full extraction: create directory entries up front, then decode each
        // referenced data brick once and fan out slices to all sharing files.
        for &entry_index in &selected {
            let entry = &reader.entries()[entry_index];
            if entry.kind != 2 {
                continue;
            }
            let dest = join_archive_path(&root, &entry.path)?;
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
        }

        let file_indices: Vec<usize> = selected
            .iter()
            .copied()
            .filter(|&idx| reader.entries()[idx].kind == 1)
            .collect();
        let file_dests: std::collections::HashMap<usize, PathBuf> = file_indices
            .iter()
            .map(|&idx| {
                join_archive_path(&root, &reader.entries()[idx].path).map(|dest| (idx, dest))
            })
            .collect::<Result<_, _>>()?;
        let mut writers: std::collections::HashMap<usize, (host::AtomicFile, PathBuf)> =
            std::collections::HashMap::new();
        let mut file_bytes: std::collections::HashMap<usize, u64> =
            std::collections::HashMap::new();
        let mut committed: Vec<(usize, u64, Vec<ExtractWarning>)> = Vec::new();

        let mut sink = |event: SharedExtractEvent<'_>| -> Result<(), EngineError> {
            match event {
                SharedExtractEvent::Start(entry_index) => {
                    let dest = file_dests.get(&entry_index).ok_or_else(|| {
                        EngineError::Pakt(PaktError::new(
                            ErrorCode::Format,
                            "shared extract referenced an unselected file",
                        ))
                    })?;
                    if let Some(parent) = dest.parent() {
                        fs::create_dir_all(parent).map_err(|err| {
                            EngineError::io("create extracted parent directory", err)
                        })?;
                    }
                    let atomic = host::AtomicFile::create(dest)?;
                    writers.insert(entry_index, (atomic, dest.clone()));
                    file_bytes.insert(entry_index, 0);
                }
                SharedExtractEvent::Bytes(entry_index, bytes) => {
                    let Some((atomic, _)) = writers.get_mut(&entry_index) else {
                        return Err(EngineError::Pakt(PaktError::new(
                            ErrorCode::Format,
                            "shared extract bytes arrived before Start",
                        )));
                    };
                    atomic
                        .file_mut()
                        .write_all(bytes)
                        .map_err(|err| EngineError::io("write extracted file", err))?;
                    let acc = file_bytes.entry(entry_index).or_insert(0);
                    *acc = acc.saturating_add(bytes.len() as u64);
                }
                SharedExtractEvent::Finish(entry_index) => {
                    let (atomic, dest) = writers.remove(&entry_index).ok_or_else(|| {
                        EngineError::Pakt(PaktError::new(
                            ErrorCode::Format,
                            "shared extract Finish arrived without Start",
                        ))
                    })?;
                    let written = file_bytes.remove(&entry_index).unwrap_or(0);
                    let entry = &reader.entries()[entry_index];
                    let mut warnings = Vec::new();
                    if let Some(err) = atomic.commit(&dest, Some(entry.mtime_ns))? {
                        warnings.push(ExtractWarning {
                            path: entry.path.clone(),
                            kind: ExtractWarningKind::FileMtime,
                            detail: err.to_string(),
                        });
                    }
                    if let Err(err) = host::apply_archive_mode(&dest, entry.mode) {
                        warnings.push(ExtractWarning {
                            path: entry.path.clone(),
                            kind: ExtractWarningKind::FileMode,
                            detail: err.to_string(),
                        });
                    }
                    committed.push((entry_index, written, warnings));
                }
            }
            Ok(())
        };

        match reader.extract_files_shared(&file_indices, options.read, control, &mut sink) {
            Ok(true) => {
                ran_shared_full_extract = true;
                let mut by_index: std::collections::HashMap<usize, (u64, Vec<ExtractWarning>)> =
                    committed
                        .into_iter()
                        .map(|(idx, bytes, warnings)| (idx, (bytes, warnings)))
                        .collect();
                for &entry_index in &selected {
                    let entry = &reader.entries()[entry_index];
                    match entry.kind {
                        2 => report.extracted.push(ExtractedEntry {
                            path: entry.path.clone(),
                            kind: ExtractedKind::Directory,
                            bytes: 0,
                        }),
                        1 => {
                            if let Some((written, warnings)) = by_index.remove(&entry_index) {
                                report.warnings.extend(warnings);
                                report.extracted.push(ExtractedEntry {
                                    path: entry.path.clone(),
                                    kind: ExtractedKind::File,
                                    bytes: written,
                                });
                            }
                        }
                        _ => {}
                    }
                }
                processed_bytes = total_bytes;
            }
            Ok(false) => {
                // Non-monotonic brick order: discard nothing committed yet
                // (none was committed before the pre-scan returns false) and
                // use the per-member fallback loop below.
                drop(writers);
                dir_entries.clear();
            }
            Err(error) => {
                let committed_indices: std::collections::HashSet<usize> =
                    committed.iter().map(|(idx, _, _)| *idx).collect();
                // First selected file (by position) not committed; directories
                // after that point had not been reached in legacy order.
                let cutoff = selected
                    .iter()
                    .position(|idx| {
                        reader.entries()[*idx].kind == 1 && !committed_indices.contains(idx)
                    })
                    .unwrap_or(selected.len());
                let mut by_index: std::collections::HashMap<usize, (u64, Vec<ExtractWarning>)> =
                    committed
                        .into_iter()
                        .map(|(idx, bytes, warnings)| (idx, (bytes, warnings)))
                        .collect();
                for (pos_in_selected, &entry_index) in selected.iter().enumerate() {
                    if pos_in_selected >= cutoff {
                        break;
                    }
                    let entry = &reader.entries()[entry_index];
                    if entry.kind == 2 {
                        report.extracted.push(ExtractedEntry {
                            path: entry.path.clone(),
                            kind: ExtractedKind::Directory,
                            bytes: 0,
                        });
                    } else if committed_indices.contains(&entry_index) {
                        if let Some((written, warnings)) = by_index.remove(&entry_index) {
                            report.warnings.extend(warnings);
                            report.extracted.push(ExtractedEntry {
                                path: entry.path.clone(),
                                kind: ExtractedKind::File,
                                bytes: written,
                            });
                        }
                    }
                }
                return Err(error);
            }
        }
    }

    if !ran_shared_full_extract {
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
                        fs::create_dir_all(parent).map_err(|err| {
                            EngineError::io("create extracted parent directory", err)
                        })?;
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
                    if let Err(err) = host::apply_archive_mode(&dest, entry.mode) {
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

fn join_archive_path(root: &Path, archive_path: &str) -> Result<PathBuf, EngineError> {
    let mut dest = root.to_path_buf();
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
