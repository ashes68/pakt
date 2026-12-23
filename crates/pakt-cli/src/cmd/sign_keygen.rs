//! `pakt sign-keygen --secret-out FILE [--fingerprint-out FILE]`
//!
//! Generates an Ed25519 + ML-DSA-65 signing key pair, writes the frozen 80 B
//! `PAKSIGN1` private key file (POSIX 0600, never overwrites, rejects
//! symlinks) and optionally writes the 64-hex key fingerprint plus newline.
//! The fingerprint is also printed to stdout.

use crate::cmd::keygen::{ensure_absent, write_new_file};
use crate::cmd::set_once;
use crate::error::CliError;
use crate::hexutil;
use pakt_crypto::signature::SigningKeyPair;
use std::fs;
use std::path::Path;

const USAGE: &str = "usage: pakt sign-keygen --secret-out FILE [--fingerprint-out FILE]";

pub fn run(args: &[String]) -> Result<(), CliError> {
    let mut secret_out: Option<String> = None;
    let mut fingerprint_out: Option<String> = None;
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        match arg.as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(());
            }
            "--secret-out" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| CliError::arg("missing value for --secret-out"))?;
                set_once(&mut secret_out, value.clone(), "--secret-out")?;
            }
            "--fingerprint-out" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| CliError::arg("missing value for --fingerprint-out"))?;
                set_once(&mut fingerprint_out, value.clone(), "--fingerprint-out")?;
            }
            other if other.starts_with('-') => {
                return Err(CliError::arg(format!("unknown option {other}")));
            }
            other => {
                return Err(CliError::arg(format!(
                    "unexpected argument {other}\n{USAGE}"
                )));
            }
        }
        i += 1;
    }
    let secret_out = secret_out.ok_or_else(|| CliError::arg("missing --secret-out"))?;
    let secret_path = Path::new(&secret_out);
    let fingerprint_path = fingerprint_out.as_deref().map(Path::new);
    ensure_absent(secret_path, "secret output")?;
    if let Some(path) = fingerprint_path {
        if path == secret_path {
            return Err(CliError::arg(
                "--fingerprint-out must differ from --secret-out",
            ));
        }
        ensure_absent(path, "fingerprint output")?;
    }

    let signing_key = SigningKeyPair::generate()?;
    let file_bytes = signing_key.to_file_bytes();
    let fingerprint = hexutil::encode(&signing_key.fingerprint());
    if file_bytes.len() != pakt_crypto::signature::SIGN_KEY_FILE_LEN || fingerprint.len() != 64 {
        return Err(CliError::message(
            1,
            "internal error: generated signing key length mismatch",
        ));
    }

    write_new_file(secret_path, &file_bytes[..], 0o600, "secret output")?;
    if let Some(path) = fingerprint_path {
        let mut fingerprint_file = Vec::with_capacity(fingerprint.len() + 1);
        fingerprint_file.extend_from_slice(fingerprint.as_bytes());
        fingerprint_file.push(b'\n');
        if let Err(err) = write_new_file(path, &fingerprint_file, 0o644, "fingerprint output") {
            let _ = fs::remove_file(secret_path);
            return Err(err);
        }
    }
    println!("{fingerprint}");
    Ok(())
}
