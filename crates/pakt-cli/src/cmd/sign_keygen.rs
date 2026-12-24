//! `pakt sign-keygen --secret-out FILE [--fingerprint-out FILE]`
//!
//! CLI thin shell: argument parsing, terminal output and exit-code mapping
//! only. Signing-key generation and exclusive key-file publication live in
//! `pakt_engine::keygen_signing_key`.

use crate::cmd::set_once;
use crate::error::CliError;
use crate::hexutil;
use pakt_engine::keygen_signing_key;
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
    let summary = keygen_signing_key(secret_path, fingerprint_path)?;
    println!("{}", hexutil::encode(&summary.fingerprint));
    Ok(())
}
