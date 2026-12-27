//! Top-level `pakt` command dispatch.

use crate::cmd;
use crate::error::CliError;
use pakt_engine::CancelToken;

pub const USAGE: &str = "\
usage:
  pakt pack    -o out.pakt (--plaintext | -p PASS | --password-file F | --recipient pakt1... [--recipient ...]) [--sign-key FILE] [--loose-names] [--codec <store|paktlz|zstd|xz>] [--zstd-profile <fast|balanced|max>] [--coalesce] [--auto-filter] [--compete] [--content-hash | --no-content-hash] [--filter <none|delta:0-3|shuffle:1-4|bcj-x86|bcj-arm64> ...] [--dict auto] [--isolate] [--dedupe] [--fec | --fec=K,R | --fec-profile <light|balanced|strong>] [--progress | --no-progress] INPUT...
  pakt sign    ARCHIVE -o OUT (--plaintext | -p PASS | --password-file F | --identity KEYFILE) --sign-key FILE [--threads N] [--progress | --no-progress]
  pakt rekey   ARCHIVE -o OUT (--old-plaintext | --old-password-file FILE | --old-identity KEYFILE) (--new-plaintext | --new-password-file FILE | --new-recipient PAKT1... [--new-recipient PAKT1...]) [--sign-key FILE | --drop-signature] [--shred-old-slot --confirm-shred-old-slot] [--progress | --no-progress]
  pakt extract ARCHIVE -C DIR [MEMBER]... (--plaintext | -p PASS | --password-file F | --identity KEYFILE) [--threads N] [--progress | --no-progress]
  pakt inspect ARCHIVE [--all-fields]
  pakt verify  ARCHIVE (--plaintext | -p PASS | --password-file F | --identity KEYFILE) [--expect-root HEX] [--trust HEX] [--threads N] [--progress | --no-progress]
  pakt repair  ARCHIVE (--missing IDX [--missing IDX ...] | (--plaintext | -p PASS | --password-file F | --identity KEYFILE)) [--progress | --no-progress]
  pakt list    ARCHIVE (--plaintext | -p PASS | --password-file F | --identity KEYFILE) [--threads N] [--progress | --no-progress]
  pakt keygen  --secret-out FILE [--public-out FILE]
  pakt sign-keygen --secret-out FILE [--fingerprint-out FILE]
  pakt bench   kdf [--tier <min|android|desktop|paranoid>]... [--runs N] [--json]
  pakt bench   codec --input FILE --codec <paktlz> [--runs N] [--json]
  pakt --help | --version

Without --compete, pack defaults to --codec paktlz (FAST; data frames >64 KiB probe 64 KiB and fall back to STORE when PaktLZ is not smaller); use --codec store for no compression.
Opt-in ratio flags (all formats remain standard PAKT-1 readable by existing decoders):
  --coalesce     Pack non-solid file bytes continuously into shared frames via ordinary EXTENTS slices (better cross-file ratio; random single-file reads decode the containing frame; conflicts with --compete and --dict auto).
  --auto-filter  Choose per-frame BCJ/delta/shuffle filters from a 128 KiB stratified sample with 2% hysteresis (conflicts with --filter and --compete).
  --zstd-profile Select Zstd level 3/7/13 for --codec zstd (default fast = level 3, unchanged).
Password may also be supplied via PAKT_PASSWORD when no secret flag is given (not used by repair or rekey).
For pack/extract/verify/list/sign/rekey/repair, progress renders on a TTY stderr (or with --progress), never on stdout. Ctrl+C cancels cooperatively (exit 130; second Ctrl+C forces exit).";

pub fn run(args: &[String]) -> Result<(), CliError> {
    run_with_cancel(args, &CancelToken::new())
}

pub fn run_with_cancel(args: &[String], cancel: &CancelToken) -> Result<(), CliError> {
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
        "pack" => cmd::pack::run_with_cancel(rest, cancel),
        "sign" => cmd::sign::run_with_cancel(rest, cancel),
        "extract" => cmd::extract::run_with_cancel(rest, cancel),
        "inspect" => cmd::inspect::run(rest),
        "verify" => cmd::verify::run_with_cancel(rest, cancel),
        "repair" => cmd::repair::run_with_cancel(rest, cancel),
        "rekey" => cmd::rekey::run_with_cancel(rest, cancel),
        "list" => cmd::list::run_with_cancel(rest, cancel),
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
