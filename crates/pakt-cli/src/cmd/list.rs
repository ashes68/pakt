//! `pakt list ARCHIVE (--plaintext | -p PASS | --password-file F)`

use crate::cmd::{resolve_secret, set_once};
use crate::error::CliError;
use crate::stream::{open_archive_source, verify_archive_source_full};
use std::path::Path;

const USAGE: &str =
    "usage: pakt list ARCHIVE (--plaintext | -p PASS | --password-file F | --identity KEYFILE)";

pub fn run(args: &[String]) -> Result<(), CliError> {
    let mut plaintext = false;
    let mut password: Option<String> = None;
    let mut password_file: Option<String> = None;
    let mut identity: Option<String> = None;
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
    let secret = resolve_secret(plaintext, password, password_file, identity, &[])?;
    let source = open_archive_source(Path::new(&positionals[0]))?;
    let verified = verify_archive_source_full(&source, source.len(), secret.as_secret(), None)?;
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
