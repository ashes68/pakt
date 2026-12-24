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
//! pakt-engine-smoke --neg-ops INPUT_DIR WORK_DIR
//! ```
//!
//! Deliberately depends only on `pakt-engine` (and `std`): it is the proof
//! that the public surface is sufficient to inspect, fully verify, open,
//! list, stream, pack, sign, rekey, verify, extract, push-stream, observe
//! progress/cancel and manage key files without `pakt-cli`.
//! Exit status: `0` on success, the `ErrorCode` numeric value for protocol
//! failures (`2` for argument errors, `1` for local I/O or usage problems).

use pakt_engine::{
    extract_archive, extract_archive_with_control, inspect_archive_source, keygen_identity,
    keygen_signing_key, pack_paths, pack_paths_with_control, read_identity_key, read_signing_key,
    rekey_archive, rekey_archive_with_control, repair_no_key, sign_archive,
    sign_archive_with_control, verify_archive_source_with_control,
    verify_archive_source_with_options, ArchiveReader, CancelToken, EngineError, ErrorCode,
    ExtractOptions, FileSource, MemorySource, OperationControl, PackEntry, PackOptions, PaktError,
    ProgressPhase, PushArchiveWriter, ReadOptions, RekeyOptions, Secret, ShredOldSlots,
    SignOptions, SigningKeyPair, StreamError,
};
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};

const USAGE: &str = "usage: pakt-engine-smoke ARCHIVE (--plaintext | --password PW) [--member PATH] [--out FILE] [--expect FILE]\n       pakt-engine-smoke --roundtrip INPUT_DIR OUT_ARCHIVE OUT_DIR (--plaintext | --password PW) [--expect-member PATH --expect FILE]\n       pakt-engine-smoke --s3-ops INPUT_DIR WORK_DIR (--plaintext | --password PW)\n       pakt-engine-smoke --key-ops INPUT_DIR WORK_DIR\n       pakt-engine-smoke --s4-ops INPUT_DIR WORK_DIR (--plaintext | --password PW)\n       pakt-engine-smoke --neg-ops INPUT_DIR WORK_DIR";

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

fn expect_pakt_code<T>(
    result: Result<T, PaktError>,
    expected: ErrorCode,
    label: &str,
) -> Result<(), SmokeError> {
    match result {
        Err(err) if err.code == expected => Ok(()),
        Err(err) => Err(SmokeError::Local(format!(
            "{label}: expected {expected:?}, got {err}"
        ))),
        Ok(_) => Err(SmokeError::Local(format!(
            "{label}: expected {expected:?}, operation succeeded"
        ))),
    }
}

fn expect_engine_code<T>(
    result: Result<T, EngineError>,
    expected: ErrorCode,
    label: &str,
) -> Result<(), SmokeError> {
    match result {
        Err(err) if err.code() == Some(expected) => Ok(()),
        Err(err) => Err(SmokeError::Local(format!(
            "{label}: expected {expected:?}, got {err}"
        ))),
        Ok(_) => Err(SmokeError::Local(format!(
            "{label}: expected {expected:?}, operation succeeded"
        ))),
    }
}

fn expect_cancelled<T>(result: Result<T, EngineError>, label: &str) -> Result<(), SmokeError> {
    match result {
        Err(EngineError::Cancelled) => Ok(()),
        Err(err) => Err(SmokeError::Local(format!(
            "{label}: expected EngineError::Cancelled, got {err}"
        ))),
        Ok(_) => Err(SmokeError::Local(format!(
            "{label}: expected EngineError::Cancelled, operation succeeded"
        ))),
    }
}

fn read_local(path: &Path) -> Result<Vec<u8>, SmokeError> {
    std::fs::read(path).map_err(|err| SmokeError::Local(format!("read {}: {err}", path.display())))
}

fn write_local(path: &Path, bytes: &[u8]) -> Result<(), SmokeError> {
    std::fs::write(path, bytes)
        .map_err(|err| SmokeError::Local(format!("write {}: {err}", path.display())))
}

/// Negative fixtures consumed only through public `pakt-engine` API + `std`.
/// Covers E_HASH_MISMATCH, E_UNLOCK_FAILED, S3 write-side failures, S4
/// cooperative cancellation and public push-writer argument/size failures.
fn run_neg_ops(args: &[String]) -> Result<(), SmokeError> {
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
            "--neg-ops expects INPUT_DIR WORK_DIR: {USAGE}"
        )));
    }
    let input_dir = PathBuf::from(&positionals[0]);
    let work_dir = PathBuf::from(&positionals[1]);
    let root = work_dir.join("neg-cases");
    if root.exists() {
        std::fs::remove_dir_all(&root)
            .map_err(|err| SmokeError::Local(format!("clean {}: {err}", root.display())))?;
    }
    std::fs::create_dir_all(&root)
        .map_err(|err| SmokeError::Local(format!("create {}: {err}", root.display())))?;

    // Shared plaintext base archive and password-protected base archive.
    let base_archive = root.join("base.pakt");
    pack_paths(
        &base_archive,
        std::slice::from_ref(&input_dir),
        Secret::Plaintext,
        &PackOptions::default(),
    )?;
    let base_bytes = read_local(&base_archive)?;

    let pw_archive = root.join("pw.pakt");
    pack_paths(
        &pw_archive,
        std::slice::from_ref(&input_dir),
        Secret::Password("neg-right-pass"),
        &PackOptions::default(),
    )?;

    // 1. E_HASH_MISMATCH: brick directory tamper (hash checked before parsing
    // entries and independent of brick payload auth).
    let src = FileSource::open(&base_archive)?;
    let base_info = inspect_archive_source(&src, src.len())?;
    drop(src);
    let dir_start = usize::try_from(base_info.superblock.brick_dir_offset)
        .map_err(|_| SmokeError::Local("brick_dir_offset exceeds usize".into()))?;
    let dir_end = usize::try_from(base_info.superblock.key_slots_offset)
        .map_err(|_| SmokeError::Local("key_slots_offset exceeds usize".into()))?;
    if dir_start >= dir_end || dir_end > base_bytes.len() {
        return Err(SmokeError::Local(
            "unexpected brick directory bounds in base archive".into(),
        ));
    }
    for (label, offset) in [
        ("dir-first-byte", dir_start),
        ("dir-last-byte", dir_end - 1),
    ] {
        let mut tampered = base_bytes.clone();
        tampered[offset] ^= 0x5a;
        let len = tampered.len() as u64;
        let src = MemorySource::new(&tampered);
        expect_pakt_code(
            verify_archive_source_with_options(
                &src,
                len,
                Secret::Plaintext,
                None,
                ReadOptions::sequential(),
            ),
            ErrorCode::HashMismatch,
            &format!("hash-mismatch verify {label}"),
        )?;
        expect_engine_code(
            verify_archive_source_with_control(
                &src,
                len,
                Secret::Plaintext,
                None,
                ReadOptions::sequential(),
                OperationControl::default(),
            ),
            ErrorCode::HashMismatch,
            &format!("hash-mismatch verify_control {label}"),
        )?;
        expect_pakt_code(
            ArchiveReader::open(src, len, Secret::Plaintext),
            ErrorCode::HashMismatch,
            &format!("hash-mismatch open {label}"),
        )?;
    }
    println!("hash-mismatch: ok checks=6");

    // Correct password on a brick-directory-tampered password archive must also
    // surface E_HASH_MISMATCH rather than E_UNLOCK_FAILED.
    let pw_bytes = read_local(&pw_archive)?;
    let src = FileSource::open(&pw_archive)?;
    let pw_info = inspect_archive_source(&src, src.len())?;
    drop(src);
    let pw_dir_start = usize::try_from(pw_info.superblock.brick_dir_offset)
        .map_err(|_| SmokeError::Local("pw brick_dir_offset exceeds usize".into()))?;
    let mut pw_tampered = pw_bytes.clone();
    let first_byte = pw_tampered
        .get_mut(pw_dir_start)
        .ok_or_else(|| SmokeError::Local("pw brick_dir_offset out of bounds".into()))?;
    *first_byte ^= 0x5a;
    expect_pakt_code(
        verify_archive_source_with_options(
            &MemorySource::new(&pw_tampered),
            pw_tampered.len() as u64,
            Secret::Password("neg-right-pass"),
            None,
            ReadOptions::sequential(),
        ),
        ErrorCode::HashMismatch,
        "hash-mismatch password archive correct secret",
    )?;

    // 2. Wrong password -> E_UNLOCK_FAILED across read/write entry points, with
    // no destination file created.
    let wrong_pw = Secret::Password("neg-wrong-pass");
    expect_pakt_code(
        verify_archive_source_with_options(
            &MemorySource::new(&pw_bytes),
            pw_bytes.len() as u64,
            wrong_pw,
            None,
            ReadOptions::sequential(),
        ),
        ErrorCode::UnlockFailed,
        "wrong-password verify",
    )?;
    expect_pakt_code(
        ArchiveReader::open(
            MemorySource::new(&pw_bytes),
            pw_bytes.len() as u64,
            wrong_pw,
        ),
        ErrorCode::UnlockFailed,
        "wrong-password open",
    )?;
    let wrong_extract_dir = root.join("wrong-extract-out");
    match extract_archive(
        &pw_archive,
        &wrong_extract_dir,
        wrong_pw,
        &[],
        &ExtractOptions::default(),
    ) {
        Err(failure) if failure.error.code() == Some(ErrorCode::UnlockFailed) => {
            if !failure.report.extracted.is_empty() || wrong_extract_dir.exists() {
                return Err(SmokeError::Local(
                    "wrong-password extract touched destination".into(),
                ));
            }
        }
        Err(failure) => {
            return Err(SmokeError::Local(format!(
                "wrong-password extract: expected E_UNLOCK_FAILED, got {}",
                failure.error
            )));
        }
        Ok(_) => {
            return Err(SmokeError::Local(
                "wrong-password extract unexpectedly succeeded".into(),
            ));
        }
    }
    let sign_key = SigningKeyPair::generate()?;
    let sign_wrong_out = root.join("sign-wrong-pw.pakt");
    expect_engine_code(
        sign_archive(
            &pw_archive,
            &sign_wrong_out,
            wrong_pw,
            &sign_key,
            &SignOptions::default(),
        ),
        ErrorCode::UnlockFailed,
        "wrong-password sign",
    )?;
    if sign_wrong_out.exists() {
        return Err(SmokeError::Local(
            "wrong-password sign created destination file".into(),
        ));
    }
    let rekey_wrong_out = root.join("rekey-wrong-pw.pakt");
    expect_engine_code(
        rekey_archive(
            &pw_archive,
            &rekey_wrong_out,
            wrong_pw,
            RekeyOptions {
                new_secret: Secret::Plaintext,
                signing_key: None,
                drop_signature: false,
                shred_old_slots: ShredOldSlots::Keep,
            },
        ),
        ErrorCode::UnlockFailed,
        "wrong-password rekey",
    )?;
    if rekey_wrong_out.exists() {
        return Err(SmokeError::Local(
            "wrong-password rekey created destination file".into(),
        ));
    }
    println!("wrong-password: ok checks=5");

    // 3. S3 negatives: sign in-place, sign existing output, rekey existing
    // output, rekey in-place, rekey signed archive without signer, repair with
    // empty indices. Pre-existing / source bytes must stay untouched.
    expect_engine_code(
        sign_archive(
            &base_archive,
            &base_archive,
            Secret::Plaintext,
            &sign_key,
            &SignOptions::default(),
        ),
        ErrorCode::Arg,
        "sign in-place",
    )?;
    if read_local(&base_archive)? != base_bytes {
        return Err(SmokeError::Local("sign in-place modified source".into()));
    }

    let existing_signed = root.join("existing-signed.pakt");
    write_local(&existing_signed, b"sentinel-signed")?;
    expect_engine_code(
        sign_archive(
            &base_archive,
            &existing_signed,
            Secret::Plaintext,
            &sign_key,
            &SignOptions::default(),
        ),
        ErrorCode::Path,
        "sign existing destination",
    )?;
    if read_local(&existing_signed)? != b"sentinel-signed" {
        return Err(SmokeError::Local(
            "sign existing destination overwrote file".into(),
        ));
    }

    let rekey_opts = || RekeyOptions {
        new_secret: Secret::Plaintext,
        signing_key: None,
        drop_signature: false,
        shred_old_slots: ShredOldSlots::Keep,
    };
    let existing_rekey = root.join("existing-rekey.pakt");
    write_local(&existing_rekey, b"keep me")?;
    expect_engine_code(
        rekey_archive(
            &base_archive,
            &existing_rekey,
            Secret::Plaintext,
            rekey_opts(),
        ),
        ErrorCode::Arg,
        "rekey existing destination",
    )?;
    if read_local(&existing_rekey)? != b"keep me" {
        return Err(SmokeError::Local("rekey overwrote existing output".into()));
    }
    expect_engine_code(
        rekey_archive(
            &base_archive,
            &base_archive,
            Secret::Plaintext,
            rekey_opts(),
        ),
        ErrorCode::Arg,
        "rekey in-place",
    )?;
    if read_local(&base_archive)? != base_bytes {
        return Err(SmokeError::Local("rekey in-place modified source".into()));
    }

    let signed_archive = root.join("signed.pakt");
    sign_archive(
        &base_archive,
        &signed_archive,
        Secret::Plaintext,
        &sign_key,
        &SignOptions::default(),
    )?;
    let unsigned_out = root.join("rekey-drop-missing-key.pakt");
    expect_engine_code(
        rekey_archive(
            &signed_archive,
            &unsigned_out,
            Secret::Plaintext,
            rekey_opts(),
        ),
        ErrorCode::Arg,
        "rekey signed without signer and without drop_signature",
    )?;
    if unsigned_out.exists() {
        return Err(SmokeError::Local(
            "failed rekey created destination file".into(),
        ));
    }

    let repair_copy = root.join("repair-empty-indices.pakt");
    write_local(&repair_copy, &base_bytes)?;
    expect_engine_code(
        repair_no_key(&repair_copy, &[]),
        ErrorCode::Arg,
        "repair_no_key empty indices",
    )?;
    if read_local(&repair_copy)? != base_bytes {
        return Err(SmokeError::Local("failed repair modified archive".into()));
    }
    println!("s3-negative: ok checks=6");

    // 4. S4 negatives: cooperative cancellation across extract/stream/pack/
    // sign/rekey leaves uncommitted destinations absent (or empty writer).
    let pre_cancelled = CancelToken::new();
    pre_cancelled.cancel();
    let cancel_ctl = || OperationControl {
        progress: None,
        cancel: Some(&pre_cancelled),
    };

    let cancel_extract_dir = root.join("cancel-extract-out");
    match extract_archive_with_control(
        &base_archive,
        &cancel_extract_dir,
        Secret::Plaintext,
        &[],
        &ExtractOptions::default(),
        cancel_ctl(),
    ) {
        Err(failure) if failure.error.is_cancelled() => {
            if !failure.report.extracted.is_empty() || cancel_extract_dir.exists() {
                return Err(SmokeError::Local(
                    "pre-cancelled extract touched destination".into(),
                ));
            }
        }
        Err(failure) => {
            return Err(SmokeError::Local(format!(
                "pre-cancelled extract returned wrong error: {}",
                failure.error
            )));
        }
        Ok(_) => {
            return Err(SmokeError::Local(
                "pre-cancelled extract unexpectedly succeeded".into(),
            ));
        }
    }

    let base_reader = ArchiveReader::open(
        MemorySource::new(&base_bytes),
        base_bytes.len() as u64,
        Secret::Plaintext,
    )?;
    let file_index = base_reader
        .entries()
        .iter()
        .position(|entry| entry.kind == 1)
        .ok_or_else(|| {
            SmokeError::Local("--neg-ops INPUT_DIR needs at least one regular file".into())
        })?;
    let mut partial = Vec::new();
    expect_cancelled(
        base_reader.stream_file_with_control(
            file_index,
            &mut partial,
            ReadOptions::sequential(),
            cancel_ctl(),
        ),
        "pre-cancelled stream_file",
    )?;
    if !partial.is_empty() {
        return Err(SmokeError::Local(
            "pre-cancelled stream_file wrote bytes".into(),
        ));
    }

    let cancel_pack_out = root.join("cancel-pack.pakt");
    expect_cancelled(
        pack_paths_with_control(
            &cancel_pack_out,
            std::slice::from_ref(&input_dir),
            Secret::Plaintext,
            &PackOptions::default(),
            cancel_ctl(),
        ),
        "pre-cancelled pack",
    )?;
    if cancel_pack_out.exists() {
        return Err(SmokeError::Local(
            "pre-cancelled pack left output file".into(),
        ));
    }

    let cancel_sign_out = root.join("cancel-sign.pakt");
    expect_cancelled(
        sign_archive_with_control(
            &base_archive,
            &cancel_sign_out,
            Secret::Plaintext,
            &sign_key,
            &SignOptions::default(),
            cancel_ctl(),
        ),
        "pre-cancelled sign",
    )?;
    if cancel_sign_out.exists() {
        return Err(SmokeError::Local(
            "pre-cancelled sign left output file".into(),
        ));
    }

    let cancel_rekey_out = root.join("cancel-rekey.pakt");
    expect_cancelled(
        rekey_archive_with_control(
            &base_archive,
            &cancel_rekey_out,
            Secret::Plaintext,
            rekey_opts(),
            cancel_ctl(),
        ),
        "pre-cancelled rekey",
    )?;
    if cancel_rekey_out.exists() {
        return Err(SmokeError::Local(
            "pre-cancelled rekey left output file".into(),
        ));
    }
    println!("s4-negative: ok checks=5");

    // 5. Public push writer negatives (part of S4 public surface).
    let entries = vec![PackEntry::file("neg/a.bin", 64, 0)];
    expect_engine_code(
        PushArchiveWriter::new(Vec::new(), &[], Secret::Plaintext, &PackOptions::default()),
        ErrorCode::Arg,
        "push empty entries",
    )?;
    expect_engine_code(
        PushArchiveWriter::new(
            Vec::new(),
            &entries,
            Secret::Plaintext,
            &PackOptions {
                dict_auto: true,
                ..PackOptions::default()
            },
        ),
        ErrorCode::Arg,
        "push dict_auto unsupported",
    )?;
    let mut writer = PushArchiveWriter::new(
        Vec::new(),
        &entries,
        Secret::Plaintext,
        &PackOptions::default(),
    )?;
    expect_engine_code(
        writer.push_chunk(b"no-active-file"),
        ErrorCode::Format,
        "push chunk without begin_file",
    )?;
    writer.begin_file(0)?;
    expect_engine_code(
        writer.push_chunk(&[7u8; 65]),
        ErrorCode::Format,
        "push chunk exceeds declared size",
    )?;

    let mut short_writer = PushArchiveWriter::new(
        Vec::new(),
        &entries,
        Secret::Plaintext,
        &PackOptions::default(),
    )?;
    short_writer.begin_file(0)?;
    short_writer.push_chunk(b"short")?;
    match short_writer.end_file() {
        Err(err) if err.to_string().contains("declared size") => {}
        Err(err) => {
            return Err(SmokeError::Local(format!(
                "push short end_file returned unexpected error: {err}"
            )));
        }
        Ok(()) => {
            return Err(SmokeError::Local(
                "push short end_file unexpectedly succeeded".into(),
            ));
        }
    }
    println!("push-negative: ok checks=5");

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
    if args.first().map(String::as_str) == Some("--neg-ops") {
        return run_neg_ops(&args[1..]);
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
