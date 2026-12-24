//! Minimal external consumer of the `pakt-engine` public API.
//!
//! ```text
//! pakt-engine-smoke ARCHIVE (--plaintext | --password PW)
//!     [--member PATH] [--out FILE] [--expect FILE]
//! pakt-engine-smoke --roundtrip INPUT_DIR OUT_ARCHIVE OUT_DIR
//!     (--plaintext | --password PW)
//!     [--expect-member ARCHIVE_PATH --expect FILE]
//! ```
//!
//! Deliberately depends only on `pakt-engine` (and `std`): it is the proof
//! that the public surface is sufficient to inspect, fully verify, open,
//! list, stream, pack, verify and extract without `pakt-cli`. Exit status:
//! `0` on success, the `ErrorCode` numeric value for protocol failures (`2`
//! for argument errors, `1` for local I/O or usage problems).

use pakt_engine::{
    extract_archive, inspect_archive_source, pack_paths, verify_archive_source_with_options,
    ArchiveReader, EngineError, ExtractOptions, FileSource, PackOptions, PaktError, ReadOptions,
    Secret, StreamError,
};
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "usage: pakt-engine-smoke ARCHIVE (--plaintext | --password PW) [--member PATH] [--out FILE] [--expect FILE]\n       pakt-engine-smoke --roundtrip INPUT_DIR OUT_ARCHIVE OUT_DIR (--plaintext | --password PW) [--expect-member PATH --expect FILE]";

enum SmokeError {
    Pakt(PaktError),
    Stream(StreamError),
    Engine(EngineError),
    Local(String),
}

impl From<PaktError> for SmokeError {
    fn from(value: PaktError) -> Self {
        Self::Pakt(value)
    }
}

impl From<StreamError> for SmokeError {
    fn from(value: StreamError) -> Self {
        Self::Stream(value)
    }
}

impl From<EngineError> for SmokeError {
    fn from(value: EngineError) -> Self {
        Self::Engine(value)
    }
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(SmokeError::Pakt(err)) => {
            eprintln!("error: {err}");
            ExitCode::from(err.code.code())
        }
        Err(SmokeError::Stream(StreamError::Pakt(err))) => {
            eprintln!("error: {err}");
            ExitCode::from(err.code.code())
        }
        Err(SmokeError::Stream(StreamError::Io(err))) => {
            eprintln!("error: io: {err}");
            ExitCode::from(1)
        }
        Err(SmokeError::Engine(EngineError::Pakt(err))) => {
            eprintln!("error: {err}");
            ExitCode::from(err.code.code())
        }
        Err(SmokeError::Engine(EngineError::Arg(message))) => {
            eprintln!("error: E_ARG: {message}");
            ExitCode::from(2)
        }
        Err(SmokeError::Engine(EngineError::Io { context, source })) => {
            eprintln!("error: {context}: {source}");
            ExitCode::from(1)
        }
        Err(SmokeError::Local(message)) => {
            eprintln!("error: {message}");
            ExitCode::from(1)
        }
    }
}

fn parse_secret(plaintext: bool, password: Option<&str>) -> Result<Secret<'_>, SmokeError> {
    match (plaintext, password) {
        (true, None) => Ok(Secret::Plaintext),
        (false, Some(pw)) => Ok(Secret::Password(pw)),
        _ => Err(SmokeError::Local(format!(
            "pass exactly one of --plaintext / --password: {USAGE}"
        ))),
    }
}

fn run_roundtrip(args: &[String]) -> Result<(), SmokeError> {
    let mut plaintext = false;
    let mut password: Option<String> = None;
    let mut expect_member: Option<String> = None;
    let mut expect_path: Option<String> = None;
    let mut positionals: Vec<String> = Vec::new();
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        match arg.as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(());
            }
            "--plaintext" => plaintext = true,
            "--password" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| SmokeError::Local("--password needs a value".into()))?;
                password = Some(value.clone());
            }
            "--expect-member" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| SmokeError::Local("--expect-member needs a value".into()))?;
                expect_member = Some(value.clone());
            }
            "--expect" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| SmokeError::Local("--expect needs a value".into()))?;
                expect_path = Some(value.clone());
            }
            other if other.starts_with('-') => {
                return Err(SmokeError::Local(format!(
                    "unknown option {other}: {USAGE}"
                )));
            }
            other => positionals.push(other.to_string()),
        }
        i += 1;
    }
    if positionals.len() != 3 {
        return Err(SmokeError::Local(format!(
            "--roundtrip expects INPUT_DIR OUT_ARCHIVE OUT_DIR: {USAGE}"
        )));
    }
    if expect_member.is_some() != expect_path.is_some() {
        return Err(SmokeError::Local(
            "--expect-member and --expect must be passed together".into(),
        ));
    }
    let secret = parse_secret(plaintext, password.as_deref())?;
    let input_dir = PathBuf::from(&positionals[0]);
    let archive = PathBuf::from(&positionals[1]);
    let out_dir = PathBuf::from(&positionals[2]);

    let summary = pack_paths(&archive, &[input_dir], secret, &PackOptions::default())?;
    println!(
        "pack: ok entries={} archive_len={}",
        summary.entry_count, summary.archive_len
    );
    let source = FileSource::open(&archive)?;
    let len = source.len();
    let verified = verify_archive_source_with_options(
        &source,
        len,
        secret,
        Some(summary.merkle_root),
        ReadOptions::sequential(),
    )?;
    println!(
        "verify: ok entries={} signed={}",
        verified.entries.len(),
        verified.signature_fingerprint.is_some()
    );
    drop(source);
    let report = extract_archive(&archive, &out_dir, secret, &[], &ExtractOptions::default())
        .map_err(|failure| SmokeError::Engine(failure.error))?;
    println!(
        "extract: ok entries={} warnings={}",
        report.extracted.len(),
        report.warnings.len()
    );
    if let (Some(member), Some(expect)) = (expect_member, expect_path) {
        let mut extracted = out_dir;
        for component in member.split('/') {
            extracted.push(component);
        }
        let expected = std::fs::read(&expect)
            .map_err(|err| SmokeError::Local(format!("read {expect}: {err}")))?;
        let actual = std::fs::read(&extracted)
            .map_err(|err| SmokeError::Local(format!("read {}: {err}", extracted.display())))?;
        if actual != expected {
            return Err(SmokeError::Local(format!(
                "extracted bytes differ from {expect}"
            )));
        }
        println!("match: ok");
    }
    Ok(())
}

fn run() -> Result<(), SmokeError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--roundtrip") {
        return run_roundtrip(&args[1..]);
    }
    let mut archive: Option<String> = None;
    let mut plaintext = false;
    let mut password: Option<String> = None;
    let mut member: Option<String> = None;
    let mut out_path: Option<String> = None;
    let mut expect_path: Option<String> = None;

    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        match arg.as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(());
            }
            "--plaintext" => plaintext = true,
            "--password" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| SmokeError::Local("--password needs a value".into()))?;
                password = Some(value.clone());
            }
            "--member" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| SmokeError::Local("--member needs a value".into()))?;
                member = Some(value.clone());
            }
            "--out" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| SmokeError::Local("--out needs a value".into()))?;
                out_path = Some(value.clone());
            }
            "--expect" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| SmokeError::Local("--expect needs a value".into()))?;
                expect_path = Some(value.clone());
            }
            other if other.starts_with('-') => {
                return Err(SmokeError::Local(format!(
                    "unknown option {other}: {USAGE}"
                )));
            }
            other => {
                if archive.replace(other.to_string()).is_some() {
                    return Err(SmokeError::Local(format!(
                        "unexpected extra argument {other}: {USAGE}"
                    )));
                }
            }
        }
        i += 1;
    }

    let archive = archive.ok_or_else(|| SmokeError::Local(format!("missing ARCHIVE: {USAGE}")))?;
    let secret = parse_secret(plaintext, password.as_deref())?;

    // 1. Unauthenticated metadata.
    let source = FileSource::open(Path::new(&archive))?;
    let len = source.len();
    let info = inspect_archive_source(&source, len)?;
    println!(
        "inspect: ok file_len={} generation={} total_bricks={} used_mirror={}",
        info.file_len, info.superblock.generation, info.superblock.total_bricks, info.used_mirror
    );

    // 2. Full archive verification.
    let summary =
        verify_archive_source_with_options(&source, len, secret, None, ReadOptions::sequential())?;
    println!(
        "verify: ok entries={} merkle_root={} signed={}",
        summary.entries.len(),
        hex(&summary.merkle_root),
        summary.signature_fingerprint.is_some()
    );

    // 3. Random-access reader: list entries and stream one member.
    let reader = ArchiveReader::open(source, len, secret)?;
    let entries = reader.entries();
    println!(
        "open: ok entries={} name_policy={} used_mirror={}",
        entries.len(),
        reader.name_policy(),
        reader.used_mirror()
    );

    let entry_index = match member.as_deref() {
        Some(path) => reader
            .find_file(path)
            .ok_or_else(|| SmokeError::Local(format!("member not found: {path}")))?,
        None => entries
            .iter()
            .position(|entry| entry.kind == 1)
            .ok_or_else(|| SmokeError::Local("archive has no regular file".into()))?,
    };
    let entry = &entries[entry_index];
    if entry.kind != 1 {
        return Err(SmokeError::Local(format!(
            "member is not a regular file: {}",
            entry.path
        )));
    }

    let mut bytes = Vec::new();
    match out_path.as_deref() {
        Some(path) => {
            let mut file = File::create(path)
                .map_err(|err| SmokeError::Local(format!("create {path}: {err}")))?;
            let written = reader.stream_file_with_options(
                entry_index,
                &mut file,
                ReadOptions::sequential(),
            )?;
            file.flush()
                .map_err(|err| SmokeError::Local(format!("flush {path}: {err}")))?;
            assert_eq!(written, entry.size);
        }
        None => {
            let written = reader.stream_file_with_options(
                entry_index,
                &mut bytes,
                ReadOptions::sequential(),
            )?;
            assert_eq!(written, entry.size);
        }
    }
    println!("extract: ok member={} bytes={}", entry.path, entry.size);

    if let Some(path) = expect_path.as_deref() {
        let mut expected = Vec::new();
        File::open(path)
            .and_then(|mut file| file.read_to_end(&mut expected))
            .map_err(|err| SmokeError::Local(format!("read {path}: {err}")))?;
        let actual: Vec<u8> = match out_path.as_deref() {
            Some(out) => std::fs::read(out)
                .map_err(|err| SmokeError::Local(format!("read back {out}: {err}")))?,
            None => bytes.clone(),
        };
        if actual != expected {
            return Err(SmokeError::Local(format!(
                "extracted bytes differ from {path}"
            )));
        }
        println!("match: ok");
    }

    Ok(())
}
