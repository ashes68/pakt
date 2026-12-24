//! `pakt sign ARCHIVE -o OUT (--plaintext | -p PASS | --password-file F |
//! --identity KEYFILE) --sign-key FILE [--threads N]`
//!
//! M3-S1 (E-M3-03.3): fully verifies ARCHIVE with the supplied secret, then
//! writes a signed copy to OUT by preserving the brick/directory/slot prefix,
//! emitting a fresh 5405 B SignatureBlock (Ed25519 + ML-DSA-65) and final
//! superblock pair. Re-signing an already signed archive replaces the old
//! signature block and superblock pair without changing archive length.

use crate::cmd::{parse_read_options, resolve_secret, set_once};
use crate::error::CliError;
use crate::hexutil;
use crate::progress::{set_progress_mode, ProgressMode, ProgressReporter};
use pakt_engine::{read_signing_key, sign_archive_with_control, CancelToken, SignOptions};
use std::fs;
use std::path::Path;

const USAGE: &str = "usage: pakt sign ARCHIVE -o OUT (--plaintext | -p PASS | --password-file F | --identity KEYFILE) --sign-key FILE [--threads N] [--progress | --no-progress]";

pub fn run(args: &[String]) -> Result<(), CliError> {
    run_with_cancel(args, &CancelToken::new())
}

pub fn run_with_cancel(args: &[String], cancel: &CancelToken) -> Result<(), CliError> {
    let mut progress_mode = ProgressMode::Auto;
    let mut progress_seen = false;
    let mut archive: Option<String> = None;
    let mut output: Option<String> = None;
    let mut plaintext = false;
    let mut password: Option<String> = None;
    let mut password_file: Option<String> = None;
    let mut identity: Option<String> = None;
    let mut sign_key: Option<String> = None;
    let mut threads: Option<String> = None;
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        match arg.as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(());
            }
            "--plaintext" => {
                if plaintext {
                    return Err(CliError::arg("duplicate option --plaintext"));
                }
                plaintext = true;
            }
            "-o" | "--output" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| CliError::arg("missing value for --output"))?;
                set_once(&mut output, value.clone(), "--output")?;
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
            "--sign-key" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| CliError::arg("missing value for --sign-key"))?;
                set_once(&mut sign_key, value.clone(), "--sign-key")?;
            }
            "--threads" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| CliError::arg("missing value for --threads"))?;
                set_once(&mut threads, value.clone(), "--threads")?;
            }
            "--progress" => {
                set_progress_mode(&mut progress_mode, &mut progress_seen, ProgressMode::Always)?;
            }
            "--no-progress" => {
                set_progress_mode(&mut progress_mode, &mut progress_seen, ProgressMode::Never)?;
            }
            other if other.starts_with('-') => {
                return Err(CliError::arg(format!("unknown option {other}")));
            }
            other => {
                if archive.is_some() {
                    return Err(CliError::arg(format!(
                        "unexpected argument {other}\n{USAGE}"
                    )));
                }
                archive = Some(other.to_string());
            }
        }
        i += 1;
    }
    let archive = archive.ok_or_else(|| CliError::arg(USAGE))?;
    let output = output.ok_or_else(|| CliError::arg("missing -o/--output"))?;
    let sign_key = sign_key.ok_or_else(|| CliError::arg("missing --sign-key"))?;
    let archive_path = Path::new(&archive);
    let out_path = Path::new(&output);
    if archive_path == out_path || same_existing_file(archive_path, out_path) {
        return Err(CliError::arg("-o/--output must differ from input archive"));
    }
    let read_options = parse_read_options(threads)?;
    let secret = resolve_secret(plaintext, password, password_file, identity, &[])?;
    let signing_key = read_signing_key(Path::new(&sign_key))?;
    let progress = ProgressReporter::new(progress_mode);
    let result = sign_archive_with_control(
        archive_path,
        out_path,
        secret.as_secret(),
        &signing_key,
        &SignOptions { read: read_options },
        progress.control(cancel),
    );
    progress.finish(result.is_ok());
    let summary = result?;
    let fingerprint = hexutil::encode(&summary.key_fingerprint);
    println!(
        "signed {} ({} bytes, key_fingerprint: {fingerprint})",
        out_path.display(),
        summary.archive_len
    );
    Ok(())
}

fn same_existing_file(a: &Path, b: &Path) -> bool {
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}
