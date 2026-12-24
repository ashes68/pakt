//! Top-level `pakt` command dispatch.

use crate::cmd;
use crate::error::CliError;

pub const USAGE: &str = "\
usage:
  pakt pack    -o out.pakt (--plaintext | -p PASS | --password-file F | --recipient pakt1... [--recipient ...]) [--sign-key FILE] [--loose-names] [--codec <store|paktlz|zstd|xz>] [--compete] [--content-hash | --no-content-hash] [--filter <none|delta:0-3|shuffle:1-4|bcj-x86|bcj-arm64> ...] [--dict auto] [--isolate] [--dedupe] [--fec | --fec=K,R] INPUT...
  pakt sign    ARCHIVE -o OUT (--plaintext | -p PASS | --password-file F | --identity KEYFILE) --sign-key FILE [--threads N]
  pakt rekey   ARCHIVE -o OUT (--old-plaintext | --old-password-file FILE | --old-identity KEYFILE) (--new-plaintext | --new-password-file FILE | --new-recipient PAKT1... [--new-recipient PAKT1...]) [--sign-key FILE | --drop-signature] [--shred-old-slot --confirm-shred-old-slot]
  pakt extract ARCHIVE -C DIR [MEMBER]... (--plaintext | -p PASS | --password-file F | --identity KEYFILE) [--threads N]
  pakt inspect ARCHIVE [--all-fields]
  pakt verify  ARCHIVE (--plaintext | -p PASS | --password-file F | --identity KEYFILE) [--expect-root HEX] [--trust HEX] [--threads N]
  pakt repair  ARCHIVE (--missing IDX [--missing IDX ...] | (--plaintext | -p PASS | --password-file F | --identity KEYFILE))
  pakt list    ARCHIVE (--plaintext | -p PASS | --password-file F | --identity KEYFILE) [--threads N]
  pakt keygen  --secret-out FILE [--public-out FILE]
  pakt sign-keygen --secret-out FILE [--fingerprint-out FILE]
  pakt bench   kdf [--tier <min|android|desktop|paranoid>]... [--runs N] [--json]
  pakt bench   codec --input FILE --codec paktlz [--runs N] [--json]
  pakt --help | --version

Without --compete, pack defaults to --codec paktlz (FAST); use --codec store for no compression.
Password may also be supplied via PAKT_PASSWORD when no secret flag is given (not used by repair or rekey).";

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
            println!("pakt {} (PAKT-1)", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "pack" => cmd::pack::run(rest),
        "sign" => cmd::sign::run(rest),
        "extract" => cmd::extract::run(rest),
        "inspect" => cmd::inspect::run(rest),
        "verify" => cmd::verify::run(rest),
        "repair" => cmd::repair::run(rest),
        "rekey" => cmd::rekey::run(rest),
        "list" => cmd::list::run(rest),
        "keygen" => cmd::keygen::run(rest),
        "sign-keygen" => cmd::sign_keygen::run(rest),
        "bench" => match rest.first().map(String::as_str) {
            Some("kdf") => cmd::bench::run(&rest[1..]),
            Some("codec") => cmd::bench::run_codec(&rest[1..]),
            _ => Err(CliError::arg(format!(
                "bench requires a subcommand: kdf or codec\n{USAGE}"
            ))),
        },
        other => Err(CliError::arg(format!("unknown command: {other}\n{USAGE}"))),
    }
}
