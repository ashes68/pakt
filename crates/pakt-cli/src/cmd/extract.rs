//! `pakt extract ARCHIVE -C DIR (--plaintext | -p PASS | --password-file F)`

use crate::archive::{verify_and_open, VerifiedEntry};
use crate::cmd::{resolve_secret, set_once};
use crate::error::CliError;
use crate::fsutil::{ns_to_system_time, read_archive_file, write_new_atomic_with_mtime};
use pakt_spec::error::{ErrorCode, PaktError};
use pakt_spec::name_policy::{path_key, NAME_POLICY_LOOSE};
use std::fs;
use std::path::{Path, PathBuf};

const USAGE: &str =
    "usage: pakt extract ARCHIVE -C DIR (--plaintext | -p PASS | --password-file F)";

pub fn run(args: &[String]) -> Result<(), CliError> {
    let mut directory: Option<String> = None;
    let mut plaintext = false;
    let mut password: Option<String> = None;
    let mut password_file: Option<String> = None;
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
            other if other.starts_with('-') => {
                return Err(CliError::arg(format!("unknown option {other}")));
            }
            other => positionals.push(other.to_string()),
        }
        i += 1;
    }
    if positionals.len() != 1 {
        return Err(CliError::arg(USAGE));
    }
    let directory = directory.ok_or_else(|| CliError::arg("missing -C/--directory"))?;
    let secret = resolve_secret(plaintext, password, password_file)?;
    let archive_path = Path::new(&positionals[0]);
    let bytes = read_archive_file(archive_path)?;
    let verified = verify_and_open(&bytes, secret.as_secret(), None)?;

    if verified.name_policy == NAME_POLICY_LOOSE && cfg!(windows) {
        check_windows_loose_collisions(&verified.entries)?;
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
    let mut dir_mtimes: Vec<(PathBuf, i64, usize)> = Vec::new();

    for entry in &verified.entries {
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
                dir_mtimes.push((dest, entry.mtime_ns, entry.path.split('/').count()));
                println!("extracted {}/ (directory)", entry.path);
            }
            1 => {
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)
                        .map_err(|e| CliError::io("create extracted parent directory", e))?;
                }
                write_new_atomic_with_mtime(&dest, &entry.data, Some(entry.mtime_ns))?;
                println!("extracted {} ({} bytes)", entry.path, entry.size);
            }
            _ => {
                return Err(CliError::message(
                    1,
                    format!("unexpected entry kind in verified archive: {}", entry.kind),
                ));
            }
        }
    }

    // Post-order directory timestamp restoration: children first, parents last.
    dir_mtimes.sort_by_key(|entry| std::cmp::Reverse(entry.2));
    for (path, mtime_ns, _) in dir_mtimes {
        if let Err(err) = set_directory_mtime(&path, mtime_ns) {
            eprintln!(
                "warning: failed to restore directory mtime for {}: {err}",
                path.display()
            );
        }
    }
    Ok(())
}

fn check_windows_loose_collisions(entries: &[VerifiedEntry]) -> Result<(), CliError> {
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
