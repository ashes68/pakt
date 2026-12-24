//! `pakt extract ARCHIVE -C DIR [MEMBER]... (--plaintext | -p PASS | --password-file F) [--threads N]`
//!
//! Without MEMBER arguments the archive is fully verified (including the
//! Merkle root) before any output is written, then every entry is streamed to
//! disk. With MEMBER arguments only directory/static/manifest/target-brick
//! validation runs (M1-E10), and only the selected regular files are streamed.

use crate::cmd::{parse_read_options, resolve_secret, set_once};
use crate::error::CliError;
use crate::fsutil::{apply_archive_mode, ns_to_system_time, write_new_atomic_stream};
use crate::paths::open_archive_source;
use crate::stream::{verify_archive_source_with_options, ArchiveReader, ManifestFileMeta};
use pakt_spec::error::{ErrorCode, PaktError};
use pakt_spec::name_policy::{path_key, NAME_POLICY_LOOSE};
use std::fs;
use std::path::{Path, PathBuf};

const USAGE: &str =
    "usage: pakt extract ARCHIVE -C DIR [MEMBER]... (--plaintext | -p PASS | --password-file F | --identity KEYFILE) [--threads N]";

pub fn run(args: &[String]) -> Result<(), CliError> {
    let mut directory: Option<String> = None;
    let mut plaintext = false;
    let mut password: Option<String> = None;
    let mut password_file: Option<String> = None;
    let mut identity: Option<String> = None;
    let mut threads: Option<String> = None;
    let mut positionals: Vec<String> = Vec::new();
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        match arg.as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(());
            }
            "-C" | "--directory" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| CliError::arg("missing value for -C/--directory"))?;
                set_once(&mut directory, value.clone(), "--directory")?;
            }
            "--plaintext" => {
                if plaintext {
                    return Err(CliError::arg("duplicate option --plaintext"));
                }
                plaintext = true;
            }
            "-p" | "--password" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| CliError::arg("missing value for --password"))?;
                set_once(&mut password, value.clone(), "--password")?;
            }
            "--password-file" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| CliError::arg("missing value for --password-file"))?;
                set_once(&mut password_file, value.clone(), "--password-file")?;
            }
            "--identity" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| CliError::arg("missing value for --identity"))?;
                set_once(&mut identity, value.clone(), "--identity")?;
            }
            "--threads" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| CliError::arg("missing value for --threads"))?;
                set_once(&mut threads, value.clone(), "--threads")?;
            }
            other if other.starts_with('-') => {
                return Err(CliError::arg(format!("unknown option {other}")));
            }
            other => positionals.push(other.to_string()),
        }
        i += 1;
    }
    if positionals.is_empty() {
        return Err(CliError::arg(USAGE));
    }
    let read_options = parse_read_options(threads)?;
    let directory = directory.ok_or_else(|| CliError::arg("missing -C/--directory"))?;
    let secret = resolve_secret(plaintext, password, password_file, identity, &[])?;
    let archive_path = Path::new(&positionals[0]);
    let requested_members = &positionals[1..];

    let source = open_archive_source(archive_path)?;
    let file_len = source.len();
    if requested_members.is_empty() {
        // Full extraction keeps the M1-S2/S3 semantic: authenticate the whole
        // archive (Merkle root included) before touching the destination.
        verify_archive_source_with_options(
            &source,
            file_len,
            secret.as_secret(),
            None,
            read_options,
        )?;
    }
    let reader = ArchiveReader::open(source, file_len, secret.as_secret())?;

    let selected: Vec<usize> = if requested_members.is_empty() {
        (0..reader.entries().len()).collect()
    } else {
        let mut indices = Vec::with_capacity(requested_members.len());
        for member in requested_members {
            let Some(index) = reader.find_file(member) else {
                return Err(CliError::arg(format!(
                    "member not found in archive: {member}"
                )));
            };
            let entry = &reader.entries()[index];
            if entry.kind != 1 {
                return Err(CliError::arg(format!(
                    "member is not a regular file: {member}"
                )));
            }
            if indices.contains(&index) {
                return Err(CliError::arg(format!("duplicate member: {member}")));
            }
            indices.push(index);
        }
        indices
    };

    if reader.name_policy() == NAME_POLICY_LOOSE && cfg!(windows) {
        check_windows_loose_collisions(selected.iter().map(|&idx| &reader.entries()[idx]))?;
    }

    let dir_path = Path::new(&directory);
    fs::create_dir_all(dir_path).map_err(|e| CliError::io("create output directory", e))?;
    if !dir_path.is_dir() {
        return Err(CliError::arg("output path is not a directory"));
    }
    // Canonicalizing gives us an absolute path; on Windows this is already a
    // `\\?\` verbatim path, so long archive paths (>260 chars) work without
    // any further `.`/`..` normalization (already rejected upstream).
    let root =
        fs::canonicalize(dir_path).map_err(|e| CliError::io("resolve output directory", e))?;
    let mut dir_entries: Vec<(PathBuf, i64, usize, u16)> = Vec::new();

    for &entry_index in &selected {
        let entry = &reader.entries()[entry_index];
        let dest = join_archive_path(&root, &entry.path)?;
        match entry.kind {
            2 => {
                match fs::symlink_metadata(&dest) {
                    Ok(meta) if meta.is_dir() => {}
                    Ok(_) => {
                        return Err(CliError::pakt(PaktError::new(
                            ErrorCode::Path,
                            "destination directory path is occupied by a non-directory",
                        )));
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => return Err(CliError::io("stat destination directory", err)),
                }
                fs::create_dir_all(&dest)
                    .map_err(|e| CliError::io("create extracted directory", e))?;
                dir_entries.push((
                    dest,
                    entry.mtime_ns,
                    entry.path.split('/').count(),
                    entry.mode,
                ));
                println!("extracted {}/ (directory)", entry.path);
            }
            1 => {
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)
                        .map_err(|e| CliError::io("create extracted parent directory", e))?;
                }
                let written = write_new_atomic_stream(&dest, Some(entry.mtime_ns), |file| {
                    let written =
                        reader.stream_file_with_options(entry_index, file, read_options)?;
                    Ok(written)
                })?;
                if let Err(err) = apply_archive_mode(&dest, entry.mode) {
                    eprintln!(
                        "warning: failed to restore file mode for {}: {err}",
                        entry.path
                    );
                }
                println!("extracted {} ({} bytes)", entry.path, written);
            }
            _ => {
                return Err(CliError::message(
                    1,
                    format!("unexpected entry kind in archive: {}", entry.kind),
                ));
            }
        }
    }

    // Post-order metadata restoration: children first, parents last. Mtime is
    // applied before mode so a restrictive directory mode cannot block it.
    dir_entries.sort_by_key(|entry| std::cmp::Reverse(entry.2));
    for (path, mtime_ns, _, mode) in dir_entries {
        if let Err(err) = set_directory_mtime(&path, mtime_ns) {
            eprintln!(
                "warning: failed to restore directory mtime for {}: {err}",
                path.display()
            );
        }
        if let Err(err) = apply_archive_mode(&path, mode) {
            eprintln!(
                "warning: failed to restore directory mode for {}: {err}",
                path.display()
            );
        }
    }
    Ok(())
}

fn check_windows_loose_collisions<'a, I>(entries: I) -> Result<(), CliError>
where
    I: IntoIterator<Item = &'a ManifestFileMeta>,
{
    let entries: Vec<&ManifestFileMeta> = entries.into_iter().collect();
    let keys: Vec<String> = entries.iter().map(|entry| path_key(&entry.path)).collect();
    for i in 0..entries.len() {
        for j in (i + 1)..entries.len() {
            if keys[i] == keys[j] {
                return Err(CliError::pakt(PaktError::new(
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
                    return Err(CliError::pakt(PaktError::new(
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
    let time = ns_to_system_time(mtime_ns).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "mtime out of range")
    })?;
    let file = fs::File::open(path)?;
    file.set_modified(time)
}

#[cfg(windows)]
fn set_directory_mtime(path: &Path, mtime_ns: i64) -> std::io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    let time = ns_to_system_time(mtime_ns).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "mtime out of range")
    })?;
    let file = fs::OpenOptions::new()
        .write(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    file.set_modified(time)
}

fn join_archive_path(root: &Path, archive_path: &str) -> Result<PathBuf, CliError> {
    let mut dest = root.to_path_buf();
    for component in archive_path.split('/') {
        if component.is_empty()
            || component == "."
            || component == ".."
            || component.ends_with(' ')
            || component.ends_with('.')
        {
            return Err(CliError::pakt(PaktError::new(
                ErrorCode::Path,
                "invalid archive path component",
            )));
        }
        dest.push(component);
    }
    Ok(dest)
}
