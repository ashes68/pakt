//! `pakt extract ARCHIVE -C DIR (--plaintext | -p PASS | --password-file F)`

use crate::archive::verify_and_open;
use crate::cmd::{resolve_secret, set_once};
use crate::error::CliError;
use crate::fsutil::{read_archive_file, write_new_atomic};
use pakt_spec::error::{ErrorCode, PaktError};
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
    let dir_path = Path::new(&directory);
    fs::create_dir_all(dir_path).map_err(|e| CliError::io("create output directory", e))?;
    if !dir_path.is_dir() {
        return Err(CliError::arg("output path is not a directory"));
    }
    for entry in &verified.entries {
        let dest = join_archive_path(dir_path, &entry.path)?;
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
                println!("extracted {}/ (directory)", entry.path);
            }
            1 => {
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)
                        .map_err(|e| CliError::io("create extracted parent directory", e))?;
                }
                write_new_atomic(&dest, &entry.data)?;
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
    Ok(())
}

fn join_archive_path(root: &Path, archive_path: &str) -> Result<PathBuf, CliError> {
    let mut dest = root.to_path_buf();
    for component in archive_path.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            return Err(CliError::pakt(PaktError::new(
                ErrorCode::Path,
                "invalid archive path component",
            )));
        }
        dest.push(component);
    }
    Ok(dest)
}
