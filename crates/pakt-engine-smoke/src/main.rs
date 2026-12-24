//! Minimal external consumer of the `pakt-engine` public API.
//!
//! ```text
//! pakt-engine-smoke ARCHIVE (--plaintext | --password PW)
//!     [--member PATH] [--out FILE] [--expect FILE]
//! pakt-engine-smoke --roundtrip INPUT_DIR OUT_ARCHIVE OUT_DIR
//!     (--plaintext | --password PW)
//!     [--expect-member ARCHIVE_PATH --expect FILE]
//! pakt-engine-smoke --s3-ops INPUT_DIR WORK_DIR (--plaintext | --password PW)
//! pakt-engine-smoke --key-ops INPUT_DIR WORK_DIR
//! pakt-engine-smoke --s4-ops INPUT_DIR WORK_DIR (--plaintext | --password PW)
//! ```
//!
//! Deliberately depends only on `pakt-engine` (and `std`): it is the proof
//! that the public surface is sufficient to inspect, fully verify, open,
//! list, stream, pack, sign, rekey, verify, extract, push-stream, observe
//! progress/cancel and manage key files without `pakt-cli`.
//! Exit status: `0` on success, the `ErrorCode` numeric value for protocol
//! failures (`2` for argument errors, `1` for local I/O or usage problems).

use pakt_engine::{
    extract_archive, inspect_archive_source, keygen_identity, keygen_signing_key, pack_paths,
    read_identity_key, read_signing_key, rekey_archive, sign_archive,
    verify_archive_source_with_control, verify_archive_source_with_options, ArchiveReader,
    CancelToken, EngineError, ExtractOptions, FileSource, OperationControl, PackEntry, PackOptions,
    PaktError, ProgressPhase, PushArchiveWriter, ReadOptions, RekeyOptions, Secret, ShredOldSlots,
    SignOptions, SigningKeyPair, StreamError,
};
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};

const USAGE: &str = "usage: pakt-engine-smoke ARCHIVE (--plaintext | --password PW) [--member PATH] [--out FILE] [--expect FILE]\n       pakt-engine-smoke --roundtrip INPUT_DIR OUT_ARCHIVE OUT_DIR (--plaintext | --password PW) [--expect-member PATH --expect FILE]\n       pakt-engine-smoke --s3-ops INPUT_DIR WORK_DIR (--plaintext | --password PW)\n       pakt-engine-smoke --key-ops INPUT_DIR WORK_DIR\n       pakt-engine-smoke --s4-ops INPUT_DIR WORK_DIR (--plaintext | --password PW)";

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
        Err(SmokeError::Engine(EngineError::Cancelled)) => {
            eprintln!("error: cancelled: operation cancelled");
            ExitCode::from(2)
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

fn run_s3_ops(args: &[String]) -> Result<(), SmokeError> {
    let mut plaintext = false;
    let mut password: Option<String> = None;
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
            other if other.starts_with('-') => {
                return Err(SmokeError::Local(format!(
                    "unknown option {other}: {USAGE}"
                )));
            }
            other => positionals.push(other.to_string()),
        }
        i += 1;
    }
    if positionals.len() != 2 {
        return Err(SmokeError::Local(format!(
            "--s3-ops expects INPUT_DIR WORK_DIR: {USAGE}"
        )));
    }
    let secret = parse_secret(plaintext, password.as_deref())?;
    let input_dir = PathBuf::from(&positionals[0]);
    let work_dir = PathBuf::from(&positionals[1]);
    std::fs::create_dir_all(&work_dir)
        .map_err(|err| SmokeError::Local(format!("create {}: {err}", work_dir.display())))?;
    let base = work_dir.join("base.pakt");
    let signed = work_dir.join("signed.pakt");
    let rekeyed = work_dir.join("rekeyed.pakt");
    let packed = pack_paths(
        &base,
        std::slice::from_ref(&input_dir),
        secret,
        &PackOptions::default(),
    )?;
    println!(
        "pack: ok entries={} archive_len={}",
        packed.entry_count, packed.archive_len
    );
    let signing_key = SigningKeyPair::generate()?;
    let signed_summary = sign_archive(
        &base,
        &signed,
        secret,
        &signing_key,
        &SignOptions::default(),
    )?;
    println!(
        "sign: ok archive_len={} key_fingerprint={}",
        signed_summary.archive_len,
        hex(&signed_summary.key_fingerprint)
    );
    let rekey_summary = rekey_archive(
        &signed,
        &rekeyed,
        secret,
        RekeyOptions {
            new_secret: secret,
            signing_key: Some(&signing_key),
            drop_signature: false,
            shred_old_slots: ShredOldSlots::Keep,
        },
    )?;
    println!(
        "rekey: ok generation={} archive_len={}",
        rekey_summary.superblock.generation, rekey_summary.archive_len
    );
    let source = FileSource::open(&rekeyed)?;
    let len = source.len();
    let verified =
        verify_archive_source_with_options(&source, len, secret, None, ReadOptions::sequential())?;
    if verified.signature_fingerprint != Some(signing_key.fingerprint()) {
        return Err(SmokeError::Local(
            "rekeyed archive signature fingerprint mismatch".into(),
        ));
    }
    if verified.superblock.generation != 2 {
        return Err(SmokeError::Local(
            "rekeyed archive generation mismatch".into(),
        ));
    }
    println!(
        "s3-verify: ok entries={} generation={} signed={}",
        verified.entries.len(),
        verified.superblock.generation,
        verified.signature_fingerprint.is_some()
    );
    Ok(())
}

fn run_key_ops(args: &[String]) -> Result<(), SmokeError> {
    let mut positionals: Vec<String> = Vec::new();
    for arg in args {
        match arg.as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(());
            }
            other if other.starts_with('-') => {
                return Err(SmokeError::Local(format!(
                    "unknown option {other}: {USAGE}"
                )));
            }
            other => positionals.push(other.to_string()),
        }
    }
    if positionals.len() != 2 {
        return Err(SmokeError::Local(format!(
            "--key-ops expects INPUT_DIR WORK_DIR: {USAGE}"
        )));
    }
    let input_dir = PathBuf::from(&positionals[0]);
    let work_dir = PathBuf::from(&positionals[1]);
    std::fs::create_dir_all(&work_dir)
        .map_err(|err| SmokeError::Local(format!("create {}: {err}", work_dir.display())))?;
    let identity_secret = work_dir.join("identity.key");
    let identity_public = work_dir.join("identity.pub");
    let signing_secret = work_dir.join("signing.key");
    let signing_fingerprint = work_dir.join("signing.fp");
    let archive = work_dir.join("key-base.pakt");
    let signed = work_dir.join("key-signed.pakt");

    let identity_summary = keygen_identity(&identity_secret, Some(&identity_public))?;
    let identity = read_identity_key(&identity_secret)?;
    if identity.public_key_bech32()? != identity_summary.public_key {
        return Err(SmokeError::Local(
            "identity public key differs from generated summary".into(),
        ));
    }
    let expected_public_file = format!("{}\n", identity_summary.public_key);
    let actual_public_file = std::fs::read_to_string(&identity_public)
        .map_err(|err| SmokeError::Local(format!("read {}: {err}", identity_public.display())))?;
    if actual_public_file != expected_public_file {
        return Err(SmokeError::Local(
            "identity public key file differs from generated summary".into(),
        ));
    }

    let signing_summary = keygen_signing_key(&signing_secret, Some(&signing_fingerprint))?;
    let signing_key = read_signing_key(&signing_secret)?;
    if signing_key.fingerprint() != signing_summary.fingerprint {
        return Err(SmokeError::Local(
            "signing key fingerprint differs from generated summary".into(),
        ));
    }
    let expected_fp_file = format!("{}\n", hex(&signing_summary.fingerprint));
    let actual_fp_file = std::fs::read_to_string(&signing_fingerprint).map_err(|err| {
        SmokeError::Local(format!("read {}: {err}", signing_fingerprint.display()))
    })?;
    if actual_fp_file != expected_fp_file {
        return Err(SmokeError::Local(
            "signing fingerprint file differs from generated summary".into(),
        ));
    }
    println!(
        "keygen: ok identity_public_len={} signing_fingerprint={}",
        identity_summary.public_key.len(),
        hex(&signing_summary.fingerprint)
    );

    let public_bytes = identity.public_key_bytes()?;
    let packed = pack_paths(
        &archive,
        std::slice::from_ref(&input_dir),
        Secret::RecipientPublicKeys(std::slice::from_ref(&public_bytes)),
        &PackOptions::default(),
    )?;
    println!(
        "pack: ok entries={} archive_len={}",
        packed.entry_count, packed.archive_len
    );

    let source = FileSource::open(&archive)?;
    let len = source.len();
    let verified_plain = verify_archive_source_with_options(
        &source,
        len,
        Secret::Identity(&identity),
        None,
        ReadOptions::sequential(),
    )?;
    println!("verify: ok entries={}", verified_plain.entries.len());

    let signed_summary = sign_archive(
        &archive,
        &signed,
        Secret::Identity(&identity),
        &signing_key,
        &SignOptions::default(),
    )?;
    println!(
        "sign: ok archive_len={} key_fingerprint={}",
        signed_summary.archive_len,
        hex(&signed_summary.key_fingerprint)
    );

    let source = FileSource::open(&signed)?;
    let len = source.len();
    let verified = verify_archive_source_with_options(
        &source,
        len,
        Secret::Identity(&identity),
        None,
        ReadOptions::sequential(),
    )?;
    if verified.signature_fingerprint != Some(signing_summary.fingerprint) {
        return Err(SmokeError::Local(
            "signed archive signature fingerprint mismatch".into(),
        ));
    }
    println!(
        "key-verify: ok entries={} signed={}",
        verified.entries.len(),
        verified.signature_fingerprint.is_some()
    );
    Ok(())
}

fn collect_smoke_files(
    dir: &Path,
    prefix: &str,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), SmokeError> {
    let entries = std::fs::read_dir(dir)
        .map_err(|err| SmokeError::Local(format!("read_dir {}: {err}", dir.display())))?;
    for entry in entries {
        let entry = entry.map_err(|err| SmokeError::Local(format!("read_dir entry: {err}")))?;
        let path = entry.path();
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| SmokeError::Local("non-UTF-8 input filename".into()))?;
        let rel = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        let meta = std::fs::metadata(&path)
            .map_err(|err| SmokeError::Local(format!("metadata {}: {err}", path.display())))?;
        if meta.is_dir() {
            collect_smoke_files(&path, &rel, out)?;
        } else if meta.is_file() {
            out.push((rel, path));
        }
    }
    Ok(())
}

fn run_s4_ops(args: &[String]) -> Result<(), SmokeError> {
    let mut plaintext = false;
    let mut password: Option<String> = None;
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
            other if other.starts_with('-') => {
                return Err(SmokeError::Local(format!(
                    "unknown option {other}: {USAGE}"
                )));
            }
            other => positionals.push(other.to_string()),
        }
        i += 1;
    }
    if positionals.len() != 2 {
        return Err(SmokeError::Local(format!(
            "--s4-ops expects INPUT_DIR WORK_DIR: {USAGE}"
        )));
    }
    let secret = parse_secret(plaintext, password.as_deref())?;
    let input_dir = PathBuf::from(&positionals[0]);
    let work_dir = PathBuf::from(&positionals[1]);
    std::fs::create_dir_all(&work_dir)
        .map_err(|err| SmokeError::Local(format!("create {}: {err}", work_dir.display())))?;

    let mut files = Vec::new();
    collect_smoke_files(&input_dir, "", &mut files)?;
    if files.is_empty() {
        return Err(SmokeError::Local(
            "--s4-ops needs at least one input file".into(),
        ));
    }
    files.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let mut entries = Vec::with_capacity(files.len());
    for (rel, path) in &files {
        let size = std::fs::metadata(path)
            .map_err(|err| SmokeError::Local(format!("metadata {}: {err}", path.display())))?
            .len();
        entries.push(PackEntry::file(rel.clone(), size, 0));
    }

    let archive = work_dir.join("push.pakt");
    let sink = File::create(&archive)
        .map_err(|err| SmokeError::Local(format!("create {}: {err}", archive.display())))?;
    let mut writer = PushArchiveWriter::new(sink, &entries, secret, &PackOptions::default())?;
    for (idx, (_, path)) in files.iter().enumerate() {
        let mut input = File::open(path)
            .map_err(|err| SmokeError::Local(format!("open {}: {err}", path.display())))?;
        writer.push_file(idx, &mut input)?;
    }
    let (mut sink, summary) = writer.finish()?;
    sink.flush()
        .map_err(|err| SmokeError::Local(format!("flush {}: {err}", archive.display())))?;
    drop(sink);
    println!(
        "push: ok entries={} archive_len={}",
        summary.entry_count, summary.archive_len
    );

    let source = FileSource::open(&archive)?;
    let len = source.len();
    let events = AtomicUsize::new(0);
    let out_of_order = AtomicUsize::new(0);
    let observer = |event: pakt_engine::ProgressEvent| {
        events.fetch_add(1, Ordering::Relaxed);
        if event.phase != ProgressPhase::Verify
            || event.completed_bricks == 0
            || event.completed_bricks > summary.total_bricks
            || event.total_bricks != Some(summary.total_bricks)
        {
            out_of_order.fetch_add(1, Ordering::Relaxed);
        }
    };
    let control = OperationControl {
        progress: Some(&observer),
        cancel: None,
    };
    let verified = verify_archive_source_with_control(
        &source,
        len,
        secret,
        Some(summary.merkle_root),
        ReadOptions::sequential(),
        control,
    )?;
    if events.load(Ordering::Relaxed) == 0 || out_of_order.load(Ordering::Relaxed) != 0 {
        return Err(SmokeError::Local(
            "progress observation missing or inconsistent".into(),
        ));
    }
    println!(
        "progress: ok events={} entries={}",
        events.load(Ordering::Relaxed),
        verified.entries.len()
    );

    let cancel = CancelToken::new();
    cancel.cancel();
    let cancelled = verify_archive_source_with_control(
        &source,
        len,
        secret,
        Some(summary.merkle_root),
        ReadOptions::sequential(),
        OperationControl {
            progress: None,
            cancel: Some(&cancel),
        },
    );
    match cancelled {
        Err(EngineError::Cancelled) => println!("cancel: ok"),
        Err(other) => {
            return Err(SmokeError::Local(format!(
                "pre-cancelled verify returned wrong error: {other}"
            )));
        }
        Ok(_) => {
            return Err(SmokeError::Local(
                "pre-cancelled verify unexpectedly succeeded".into(),
            ));
        }
    }
    Ok(())
}

fn run() -> Result<(), SmokeError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--roundtrip") {
        return run_roundtrip(&args[1..]);
    }
    if args.first().map(String::as_str) == Some("--s3-ops") {
        return run_s3_ops(&args[1..]);
    }
    if args.first().map(String::as_str) == Some("--key-ops") {
        return run_key_ops(&args[1..]);
    }
    if args.first().map(String::as_str) == Some("--s4-ops") {
        return run_s4_ops(&args[1..]);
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
