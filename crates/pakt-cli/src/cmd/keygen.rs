//! `pakt keygen --secret-out FILE [--public-out FILE]`
//!
//! CLI thin shell: argument parsing, terminal output and exit-code mapping
//! only. Identity generation and exclusive key-file publication live in
//! `pakt_engine::keygen_identity`.

use crate::cmd::set_once;
use crate::error::CliError;
use pakt_engine::keygen_identity;
use std::path::Path;

const USAGE: &str = "usage: pakt keygen --secret-out FILE [--public-out FILE]";

pub fn run(args: &[String]) -> Result<(), CliError> {
    let mut secret_out: Option<String> = None;
    let mut public_out: Option<String> = None;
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
            "--public-out" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| CliError::arg("missing value for --public-out"))?;
                set_once(&mut public_out, value.clone(), "--public-out")?;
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
    let public_path = public_out.as_deref().map(Path::new);
    let summary = keygen_identity(secret_path, public_path)?;
    println!("{}", summary.public_key);
    Ok(())
}
