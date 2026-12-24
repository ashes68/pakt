//! `pakt verify ARCHIVE (--plaintext | -p PASS | --password-file F | --identity KEYFILE) [--expect-root HEX] [--trust HEX] [--threads N]`

use crate::cmd::{parse_read_options, resolve_secret, set_once};
use crate::error::CliError;
use crate::hexutil;
use crate::paths::open_archive_source;
use crate::progress::{set_progress_mode, ProgressMode, ProgressReporter};
use pakt_engine::{verify_archive_source_with_control, CancelToken};
use pakt_spec::error::{ErrorCode, PaktError};
use std::path::Path;

const USAGE: &str =
    "usage: pakt verify ARCHIVE (--plaintext | -p PASS | --password-file F | --identity KEYFILE) [--expect-root HEX] [--trust HEX] [--threads N] [--progress | --no-progress]";

pub fn run(args: &[String]) -> Result<(), CliError> {
    run_with_cancel(args, &CancelToken::new())
}

pub fn run_with_cancel(args: &[String], cancel: &CancelToken) -> Result<(), CliError> {
    let mut progress_mode = ProgressMode::Auto;
    let mut progress_seen = false;
    let mut plaintext = false;
    let mut password: Option<String> = None;
    let mut password_file: Option<String> = None;
    let mut identity: Option<String> = None;
    let mut expect_root: Option<String> = None;
    let mut trust: Option<String> = None;
    let mut threads: Option<String> = None;
    let mut positionals: Vec<String> = Vec::new();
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
            "--expect-root" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| CliError::arg("missing value for --expect-root"))?;
                set_once(&mut expect_root, value.clone(), "--expect-root")?;
            }
            "--trust" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| CliError::arg("missing value for --trust"))?;
                set_once(&mut trust, value.clone(), "--trust")?;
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
            other => positionals.push(other.to_string()),
        }
        i += 1;
    }
    if positionals.len() != 1 {
        return Err(CliError::arg(USAGE));
    }
    let read_options = parse_read_options(threads)?;
    let expected = match expect_root {
        Some(hex) => Some(
            hexutil::decode_32(&hex)
                .ok_or_else(|| CliError::arg("--expect-root must be 64 hex characters"))?,
        ),
        None => None,
    };
    let trusted = match trust {
        Some(hex) => Some(
            hexutil::decode_32(&hex)
                .ok_or_else(|| CliError::arg("--trust must be 64 hex characters"))?,
        ),
        None => None,
    };
    let secret = resolve_secret(plaintext, password, password_file, identity, &[])?;
    let source = open_archive_source(Path::new(&positionals[0]))?;
    let progress = ProgressReporter::new(progress_mode);
    let verified_result = verify_archive_source_with_control(
        &source,
        source.len(),
        secret.as_secret(),
        expected,
        read_options,
        progress.control(cancel),
    );
    progress.finish(verified_result.is_ok());
    let verified = verified_result?;
    let signature_trusted = match (verified.signature_fingerprint, trusted) {
        (Some(fingerprint), Some(expected)) if fingerprint == expected => true,
        (Some(_), Some(_)) => {
            return Err(CliError::pakt(PaktError::new(
                ErrorCode::Signature,
                "signature key fingerprint does not match --trust",
            )));
        }
        (None, Some(_)) => {
            return Err(CliError::pakt(PaktError::new(
                ErrorCode::Signature,
                "archive has no signature block to satisfy --trust",
            )));
        }
        (Some(_), None) => false,
        (None, None) => false,
    };
    println!("OK");
    println!("merkle_root: {}", hexutil::encode(&verified.merkle_root));
    println!("used_mirror: {}", verified.used_mirror);
    if let Some(fingerprint) = verified.signature_fingerprint {
        println!("key_fingerprint: {}", hexutil::encode(&fingerprint));
        println!("signature_trusted: {signature_trusted}");
    }
    for entry in &verified.entries {
        match entry.kind {
            1 => println!("file: {} ({} bytes)", entry.path, entry.size),
            2 => println!("dir: {}", entry.path),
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
