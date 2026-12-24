//! `pakt list ARCHIVE (--plaintext | -p PASS | --password-file F) [--threads N]`

use crate::cmd::{parse_read_options, resolve_secret, set_once};
use crate::error::CliError;
use crate::paths::open_archive_source;
use crate::progress::{set_progress_mode, ProgressMode, ProgressReporter};
use pakt_engine::{verify_archive_source_with_control, CancelToken};
use std::path::Path;

const USAGE: &str =
    "usage: pakt list ARCHIVE (--plaintext | -p PASS | --password-file F | --identity KEYFILE) [--threads N] [--progress | --no-progress]";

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
    let secret = resolve_secret(plaintext, password, password_file, identity, &[])?;
    let source = open_archive_source(Path::new(&positionals[0]))?;
    let progress = ProgressReporter::new(progress_mode);
    let verified_result = verify_archive_source_with_control(
        &source,
        source.len(),
        secret.as_secret(),
        None,
        read_options,
        progress.control(cancel),
    );
    progress.finish(verified_result.is_ok());
    let verified = verified_result?;
    for entry in &verified.entries {
        match entry.kind {
            1 => println!("f {} {}", entry.size, entry.path),
            2 => println!("d {}", entry.path),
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
