//! `pakt repair ARCHIVE (--missing IDX [--missing IDX ...] | (--plaintext | -p PASS | --password-file F | --identity KEYFILE))`

use crate::cmd::{resolve_explicit_secret, set_once};
use crate::error::CliError;
use crate::progress::{set_progress_mode, ProgressMode, ProgressReporter};
use pakt_engine::{repair_keyed_with_control, repair_no_key_with_control, CancelToken};
use std::path::Path;

const USAGE: &str = "usage: pakt repair ARCHIVE (--missing IDX [--missing IDX ...] | (--plaintext | -p PASS | --password-file F | --identity KEYFILE)) [--progress | --no-progress]";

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
    let mut missing_args: Vec<String> = Vec::new();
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
            "--missing" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| CliError::arg("missing value for --missing"))?;
                missing_args.push(value.clone());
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
    let keyed = plaintext || password.is_some() || password_file.is_some() || identity.is_some();
    if keyed {
        if !missing_args.is_empty() {
            return Err(CliError::arg(
                "--missing must not be combined with a keyed repair mode",
            ));
        }
        let secret = resolve_explicit_secret(plaintext, password, password_file, identity)?;
        let archive = &positionals[0];
        let progress = ProgressReporter::new(progress_mode);
        let result = repair_keyed_with_control(
            Path::new(archive),
            secret.as_secret(),
            progress.control(cancel),
        );
        progress.finish(result.is_ok());
        let outcome = result?;
        println!(
            "repaired {} brick(s) in {archive} (keyed; archive verified)",
            outcome.repaired
        );
        return Ok(());
    }
    if missing_args.is_empty() {
        return Err(CliError::arg(
            "no-key repair requires at least one --missing IDX",
        ));
    }
    let mut missing = Vec::with_capacity(missing_args.len());
    for text in missing_args {
        if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(CliError::arg(format!(
                "invalid --missing brick index: {text}"
            )));
        }
        let index: u64 = text
            .parse()
            .map_err(|_| CliError::arg(format!("invalid --missing brick index: {text}")))?;
        if missing.contains(&index) {
            return Err(CliError::arg(format!(
                "duplicate --missing brick index: {index}"
            )));
        }
        missing.push(index);
    }
    let archive = &positionals[0];
    let progress = ProgressReporter::new(progress_mode);
    let result = repair_no_key_with_control(Path::new(archive), &missing, progress.control(cancel));
    progress.finish(result.is_ok());
    let outcome = result?;
    println!(
        "repaired {} brick(s) in {archive} (no-key: structural repair only; authenticity not verified)",
        outcome.repaired
    );
    Ok(())
}
