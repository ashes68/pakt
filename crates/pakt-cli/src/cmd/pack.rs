//! `pakt pack -o out.pakt (--plaintext | -p PASS | --password-file F) INPUTFILE`

use crate::archive::{build_archive, PackInput, Secret, M0_MAX_FILE_LEN};
use crate::cmd::{resolve_secret, set_once};
use crate::error::CliError;
use crate::fsutil::{now_ns, random_bytes, system_time_to_ns, write_new_atomic};
use pakt_spec::error::{ErrorCode, PaktError};
use std::fs;
use std::path::Path;
use zeroize::Zeroizing;

const USAGE: &str =
    "usage: pakt pack -o out.pakt (--plaintext | -p PASS | --password-file F) INPUTFILE";

pub fn run(args: &[String]) -> Result<(), CliError> {
    let mut output: Option<String> = None;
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
            "-o" | "--output" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| CliError::arg("missing value for --output"))?;
                set_once(&mut output, value.clone(), "--output")?;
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
    let output = output.ok_or_else(|| CliError::arg("missing -o/--output"))?;
    let secret = resolve_secret(plaintext, password, password_file)?;
    let input_path = Path::new(&positionals[0]);
    let meta = fs::metadata(input_path).map_err(|e| CliError::io("stat input", e))?;
    if !meta.is_file() {
        return Err(CliError::pakt(PaktError::new(
            ErrorCode::Path,
            "input path is not a regular file",
        )));
    }
    if meta.len() > M0_MAX_FILE_LEN as u64 {
        return Err(CliError::pakt(PaktError::new(
            ErrorCode::Quota,
            "input exceeds M0 8 MiB file limit",
        )));
    }
    let data = fs::read(input_path).map_err(|e| CliError::io("read input", e))?;
    if data.len() > M0_MAX_FILE_LEN {
        return Err(CliError::pakt(PaktError::new(
            ErrorCode::Quota,
            "input exceeds M0 8 MiB file limit",
        )));
    }
    let name = input_path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| {
            CliError::pakt(PaktError::new(
                ErrorCode::Path,
                "input file name is not valid UTF-8",
            ))
        })?;
    let mtime_ns = meta.modified().map(system_time_to_ns).unwrap_or(0);
    let created_ns = now_ns();
    let uuid = random_bytes::<16>()?;
    let salt = random_bytes::<32>()?;
    let dek = match secret.as_secret() {
        Secret::Plaintext => Zeroizing::new([0u8; 32]),
        Secret::Password(_) => Zeroizing::new(random_bytes::<32>()?),
    };
    let archive = build_archive(&PackInput {
        path: name,
        data: &data,
        mtime_ns,
        created_ns,
        uuid,
        salt,
        dek: &dek,
        secret: secret.as_secret(),
    })?;
    let out_path = Path::new(&output);
    write_new_atomic(out_path, &archive)?;
    println!("packed {} ({} bytes)", out_path.display(), archive.len());
    Ok(())
}
