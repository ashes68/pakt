//! Top-level `pakt` command dispatch.

use crate::cmd;
use crate::error::CliError;

pub const USAGE: &str = "\
usage:
  pakt pack    -o out.pakt (--plaintext | -p PASS | --password-file F) INPUT...
  pakt extract ARCHIVE -C DIR (--plaintext | -p PASS | --password-file F)
  pakt inspect ARCHIVE [--all-fields]
  pakt verify  ARCHIVE (--plaintext | -p PASS | --password-file F) [--expect-root HEX]
  pakt list    ARCHIVE (--plaintext | -p PASS | --password-file F)
  pakt --help | --version

Password may also be supplied via PAKT_PASSWORD when no secret flag is given.";

pub fn run(args: &[String]) -> Result<(), CliError> {
    let Some(command) = args.first() else {
        return Err(CliError::arg(format!("missing command\n{USAGE}")));
    };
    let rest = &args[1..];
    match command.as_str() {
        "-h" | "--help" | "help" => {
            println!("{USAGE}");
            Ok(())
        }
        "-V" | "--version" => {
            println!("pakt 0.0.0-m0 (PAKT-1)");
            Ok(())
        }
        "pack" => cmd::pack::run(rest),
        "extract" => cmd::extract::run(rest),
        "inspect" => cmd::inspect::run(rest),
        "verify" => cmd::verify::run(rest),
        "list" => cmd::list::run(rest),
        other => Err(CliError::arg(format!("unknown command: {other}\n{USAGE}"))),
    }
}
