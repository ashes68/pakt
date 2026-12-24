//! S3 public-API contract tests: only root exports of `pakt-engine`.
//!
//! Covers `sign_archive`/`SignOptions`/`SignSummary`, typed `RepairOutcome`
//! from `repair_no_key`/`repair_keyed`, and `rekey_archive` with
//! `RekeyOptions`/`RekeySummary`/`ShredOldSlots`.

use pakt_engine::{
    inspect_archive_source, pack_paths, rekey_archive, repair_keyed, repair_no_key, sign_archive,
    verify_archive_source_with_options, Codec, EngineError, ErrorCode, FecParams, FileSource,
    PackOptions, ReadOptions, RekeyOptions, RepairMode, Secret, ShredOldSlots, SignOptions,
    SigningKeyPair,
};
use pakt_spec::consts::BRICK_HEADER_LEN;
use pakt_spec::directory::DirectoryEntry;
use pakt_spec::superblock::Superblock;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

struct TestDir(PathBuf);

impl TestDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("pakt-s3-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn verify(
    path: &Path,
    secret: Secret<'_>,
) -> Result<pakt_engine::VerifiedSummary, pakt_engine::PaktError> {
    let source = FileSource::open(path).unwrap();
    let len = source.len();
    verify_archive_source_with_options(&source, len, secret, None, ReadOptions::sequential())
}

fn temp_names(dir: &Path) -> Vec<String> {
    fs::read_dir(dir)
        .unwrap()
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| name.starts_with(".pakt-tmp-"))
        .collect()
}

fn flip_first_data_brick_payload(path: &Path) {
    let mut bytes = fs::read(path).unwrap();
    let tail = bytes.len() - 1024;
    let sb = Superblock::from_bytes(&bytes[tail..tail + 512]).unwrap();
    let dir_off = usize::try_from(sb.brick_dir_offset).unwrap();
    let entry = DirectoryEntry::decode(&bytes[dir_off..dir_off + 16]).unwrap();
    let payload_end =
        usize::try_from(entry.brick_offset).unwrap() + BRICK_HEADER_LEN + entry.stored_len as usize;
    bytes[payload_end - 1] ^= 0x01;
    fs::write(path, &bytes).unwrap();
}

fn fec_fixture(dir: &Path) -> (Vec<PathBuf>, PathBuf) {
    let mut inputs = Vec::new();
    let zeros = vec![0u8; 4 * 1024 * 1024];
    for name in ["a.bin", "b.bin", "c.bin", "d.bin"] {
        let path = dir.join(name);
        fs::write(&path, &zeros).unwrap();
        inputs.push(path);
    }
    let archive = dir.join("fec.pakt");
    pack_paths(
        &archive,
        &inputs,
        Secret::Plaintext,
        &PackOptions {
            codec: Codec::PaktLz,
            fec: Some(FecParams::new(4, 2).unwrap()),
            ..PackOptions::default()
        },
    )
    .unwrap();
    (inputs, archive)
}

#[test]
fn sign_archive_summary_resign_and_errors() {
    let tmp = TestDir::new("sign");
    let input = tmp.path().join("input.txt");
    fs::write(&input, b"s3 sign fixture").unwrap();
    let archive = tmp.path().join("base.pakt");
    pack_paths(
        &archive,
        std::slice::from_ref(&input),
        Secret::Plaintext,
        &PackOptions::default(),
    )
    .unwrap();
    let key = SigningKeyPair::generate().unwrap();
    let signed = tmp.path().join("signed.pakt");
    let summary = sign_archive(
        &archive,
        &signed,
        Secret::Plaintext,
        &key,
        &SignOptions::default(),
    )
    .unwrap();
    assert_eq!(summary.key_fingerprint, key.fingerprint());
    assert_eq!(summary.archive_len, fs::metadata(&signed).unwrap().len());
    let verified = verify(&signed, Secret::Plaintext).unwrap();
    assert_eq!(verified.signature_fingerprint, Some(key.fingerprint()));
    assert!(summary.archive_len > 0);

    let resigned = tmp.path().join("resigned.pakt");
    let second = sign_archive(
        &signed,
        &resigned,
        Secret::Plaintext,
        &key,
        &SignOptions {
            read: ReadOptions::with_threads(2),
        },
    )
    .unwrap();
    assert_eq!(second.archive_len, summary.archive_len);
    assert_eq!(second.key_fingerprint, key.fingerprint());
    verify(&resigned, Secret::Plaintext).unwrap();

    let before = fs::read(&signed).unwrap();
    let err: EngineError = sign_archive(
        &signed,
        &signed,
        Secret::Plaintext,
        &key,
        &SignOptions::default(),
    )
    .unwrap_err();
    assert_eq!(err.code(), Some(ErrorCode::Arg));
    assert_eq!(fs::read(&signed).unwrap(), before);

    let err = sign_archive(
        &archive,
        &signed,
        Secret::Plaintext,
        &key,
        &SignOptions::default(),
    )
    .unwrap_err();
    assert_eq!(err.code(), Some(ErrorCode::Path));
    assert_eq!(fs::read(&signed).unwrap(), before);
    assert!(temp_names(tmp.path()).is_empty());

    let pw_archive = tmp.path().join("pw.pakt");
    pack_paths(
        &pw_archive,
        &[input],
        Secret::Password("right-pass"),
        &PackOptions::default(),
    )
    .unwrap();
    let wrong_out = tmp.path().join("wrong-out.pakt");
    let err = sign_archive(
        &pw_archive,
        &wrong_out,
        Secret::Password("wrong-pass"),
        &key,
        &SignOptions::default(),
    )
    .unwrap_err();
    assert_eq!(err.code(), Some(ErrorCode::UnlockFailed));
    assert!(!wrong_out.exists());
    assert!(temp_names(tmp.path()).is_empty());
}

#[test]
fn repair_outcomes_typed_keyed_and_no_key() {
    let tmp = TestDir::new("repair");
    let (_inputs, original) = fec_fixture(tmp.path());
    let source = FileSource::open(&original).unwrap();
    let len = source.len();
    let info = inspect_archive_source(&source, len).unwrap();
    assert!(info.superblock.total_bricks >= 5);

    let no_key_path = tmp.path().join("no-key.pakt");
    fs::copy(&original, &no_key_path).unwrap();
    let outcome = repair_no_key(&no_key_path, &[0]).unwrap();
    assert_eq!(outcome.repaired, 1);
    assert_eq!(outcome.mode, RepairMode::NoKeyStructuralOnly);
    verify(&no_key_path, Secret::Plaintext).unwrap();

    let keyed_path = tmp.path().join("keyed.pakt");
    fs::copy(&original, &keyed_path).unwrap();
    flip_first_data_brick_payload(&keyed_path);
    assert!(verify(&keyed_path, Secret::Plaintext).is_err());
    let outcome = repair_keyed(&keyed_path, Secret::Plaintext).unwrap();
    assert_eq!(outcome.repaired, 1);
    assert_eq!(outcome.mode, RepairMode::Keyed { verified: true });
    verify(&keyed_path, Secret::Plaintext).unwrap();

    let err = repair_no_key(&no_key_path, &[]).unwrap_err();
    assert_eq!(err.code(), Some(ErrorCode::Arg));
    assert!(temp_names(tmp.path()).is_empty());
}

#[test]
fn rekey_archive_typed_options_shred_and_no_overwrite() {
    let tmp = TestDir::new("rekey");
    let input = tmp.path().join("input.txt");
    fs::write(&input, b"s3 rekey fixture").unwrap();
    let archive = tmp.path().join("base.pakt");
    pack_paths(
        &archive,
        std::slice::from_ref(&input),
        Secret::Plaintext,
        &PackOptions::default(),
    )
    .unwrap();
    let original = fs::read(&archive).unwrap();

    let out1 = tmp.path().join("gen2.pakt");
    let summary = rekey_archive(
        &archive,
        &out1,
        Secret::Plaintext,
        RekeyOptions {
            new_secret: Secret::Plaintext,
            signing_key: None,
            drop_signature: false,
            shred_old_slots: ShredOldSlots::Keep,
        },
    )
    .unwrap();
    assert_eq!(summary.superblock.generation, 2);
    assert_eq!(summary.archive_len, fs::metadata(&out1).unwrap().len());
    verify(&out1, Secret::Plaintext).unwrap();
    assert_eq!(fs::read(&archive).unwrap(), original);

    let out2 = tmp.path().join("gen3.pakt");
    let summary = rekey_archive(
        &out1,
        &out2,
        Secret::Plaintext,
        RekeyOptions {
            new_secret: Secret::Plaintext,
            signing_key: None,
            drop_signature: false,
            shred_old_slots: ShredOldSlots::Shred,
        },
    )
    .unwrap();
    assert_eq!(summary.superblock.generation, 3);
    assert_eq!(summary.archive_len, fs::metadata(&out2).unwrap().len());
    verify(&out2, Secret::Plaintext).unwrap();

    fs::write(&out2, b"keep me").unwrap();
    let err = rekey_archive(
        &archive,
        &out2,
        Secret::Plaintext,
        RekeyOptions {
            new_secret: Secret::Plaintext,
            signing_key: None,
            drop_signature: false,
            shred_old_slots: ShredOldSlots::Keep,
        },
    )
    .unwrap_err();
    assert_eq!(err.code(), Some(ErrorCode::Arg));
    assert!(err.to_string().contains("already exists"));
    assert_eq!(fs::read(&out2).unwrap(), b"keep me");

    let err = rekey_archive(
        &archive,
        &archive,
        Secret::Plaintext,
        RekeyOptions {
            new_secret: Secret::Plaintext,
            signing_key: None,
            drop_signature: false,
            shred_old_slots: ShredOldSlots::Keep,
        },
    )
    .unwrap_err();
    assert_eq!(err.code(), Some(ErrorCode::Arg));
    assert_eq!(fs::read(&archive).unwrap(), original);

    let alias = tmp.path().join("alias.pakt");
    fs::hard_link(&archive, &alias).unwrap();
    let err = rekey_archive(
        &archive,
        &alias,
        Secret::Plaintext,
        RekeyOptions {
            new_secret: Secret::Plaintext,
            signing_key: None,
            drop_signature: false,
            shred_old_slots: ShredOldSlots::Keep,
        },
    )
    .unwrap_err();
    assert_eq!(err.code(), Some(ErrorCode::Arg));
    assert_eq!(fs::read(&alias).unwrap(), original);
    fs::remove_file(&alias).unwrap();

    let signer = SigningKeyPair::generate().unwrap();
    let signed = tmp.path().join("signed.pakt");
    pack_paths(
        &signed,
        &[input],
        Secret::Plaintext,
        &PackOptions {
            signing_key: Some(signer),
            ..PackOptions::default()
        },
    )
    .unwrap();
    let unsigned_out = tmp.path().join("unsigned.pakt");
    let err = rekey_archive(
        &signed,
        &unsigned_out,
        Secret::Plaintext,
        RekeyOptions {
            new_secret: Secret::Plaintext,
            signing_key: None,
            drop_signature: false,
            shred_old_slots: ShredOldSlots::Keep,
        },
    )
    .unwrap_err();
    assert_eq!(err.code(), Some(ErrorCode::Arg));
    assert!(!unsigned_out.exists());
    let summary = rekey_archive(
        &signed,
        &unsigned_out,
        Secret::Plaintext,
        RekeyOptions {
            new_secret: Secret::Plaintext,
            signing_key: None,
            drop_signature: true,
            shred_old_slots: ShredOldSlots::Keep,
        },
    )
    .unwrap();
    assert_eq!(summary.superblock.generation, 2);
    let verified = verify(&unsigned_out, Secret::Plaintext).unwrap();
    assert_eq!(verified.signature_fingerprint, None);
    assert!(temp_names(tmp.path()).is_empty());
}
