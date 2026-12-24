//! Public key-file API contract tests: only root exports of `pakt-engine`.
//!
//! Covers `keygen_identity` / `IdentityKeySummary` / `Identity`,
//! `keygen_signing_key` / `SigningKeySummary`, `read_identity_key` and
//! `read_signing_key`, including no-overwrite, cleanup, and symlink refusal.

use pakt_engine::{
    keygen_identity, keygen_signing_key, pack_paths, read_identity_key, read_signing_key,
    sign_archive, verify_archive_source_with_options, EngineError, ErrorCode, FileSource, Identity,
    PackOptions, ReadOptions, Secret, SignOptions,
};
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
            std::env::temp_dir().join(format!("pakt-keys-{tag}-{}-{nanos}", std::process::id()));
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

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

fn verify_identity(path: &Path, identity: &Identity) -> pakt_engine::VerifiedSummary {
    let source = FileSource::open(path).unwrap();
    let len = source.len();
    verify_archive_source_with_options(
        &source,
        len,
        Secret::Identity(identity),
        None,
        ReadOptions::sequential(),
    )
    .unwrap()
}

#[test]
fn keygen_identity_writes_frozen_files_and_public_key_unlocks_archive() {
    let tmp = TestDir::new("identity");
    let secret = tmp.path().join("recipient.key");
    let public = tmp.path().join("recipient.pub");
    let summary = keygen_identity(&secret, Some(&public)).unwrap();
    assert_eq!(summary.public_key.len(), 1957);
    assert!(summary.public_key.starts_with("pakt1"));

    let secret_bytes = fs::read(&secret).unwrap();
    assert_eq!(secret_bytes.len(), 2448);
    assert_eq!(&secret_bytes[..8], b"PAKTKEY1");
    assert_eq!(
        fs::read_to_string(&public).unwrap(),
        format!("{}\n", summary.public_key)
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&secret).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&public).unwrap().permissions().mode() & 0o777,
            0o644
        );
    }

    let identity = read_identity_key(&secret).unwrap();
    assert_eq!(identity.public_key_bech32().unwrap(), summary.public_key);
    let public_bytes = identity.public_key_bytes().unwrap();
    let input = tmp.path().join("input.txt");
    fs::write(&input, b"identity api fixture").unwrap();
    let archive = tmp.path().join("recipient.pakt");
    pack_paths(
        &archive,
        std::slice::from_ref(&input),
        Secret::RecipientPublicKeys(std::slice::from_ref(&public_bytes)),
        &PackOptions::default(),
    )
    .unwrap();
    let verified = verify_identity(&archive, &identity);
    assert_eq!(verified.entries.len(), 1);
    assert_eq!(verified.entries[0].path, "input.txt");

    let secret_only = tmp.path().join("recipient-only.key");
    let only = keygen_identity(&secret_only, None).unwrap();
    assert!(only.public_key.starts_with("pakt1"));
    assert!(secret_only.exists());
}

#[test]
fn keygen_identity_never_overwrites_or_leaves_partial_outputs() {
    let tmp = TestDir::new("identity-errors");
    let secret = tmp.path().join("recipient.key");
    let public = tmp.path().join("recipient.pub");
    let summary = keygen_identity(&secret, Some(&public)).unwrap();
    let original_secret = fs::read(&secret).unwrap();
    let original_public = fs::read(&public).unwrap();

    let err = keygen_identity(&secret, Some(&public)).unwrap_err();
    assert_eq!(err.code(), Some(ErrorCode::Arg));
    assert!(err.to_string().contains("secret output already exists"));
    assert_eq!(fs::read(&secret).unwrap(), original_secret);
    assert_eq!(fs::read(&public).unwrap(), original_public);

    let existing_public = tmp.path().join("existing.pub");
    fs::write(&existing_public, b"keep").unwrap();
    let fresh_secret = tmp.path().join("fresh.key");
    let err = keygen_identity(&fresh_secret, Some(&existing_public)).unwrap_err();
    assert_eq!(err.code(), Some(ErrorCode::Arg));
    assert!(err.to_string().contains("public output already exists"));
    assert!(!fresh_secret.exists());
    assert_eq!(fs::read(&existing_public).unwrap(), b"keep");

    let same = tmp.path().join("same.out");
    let err = keygen_identity(&same, Some(&same)).unwrap_err();
    assert_eq!(err.code(), Some(ErrorCode::Arg));
    assert!(err.to_string().contains("--public-out must differ"));
    assert!(!same.exists());

    let public_only = tmp.path().join("public-exists");
    fs::write(&public_only, b"keep2").unwrap();
    let fresh_secret2 = tmp.path().join("fresh2.key");
    let err = keygen_identity(&fresh_secret2, Some(&public_only)).unwrap_err();
    assert!(err.to_string().contains("public output already exists"));
    assert!(!fresh_secret2.exists());
    assert_eq!(summary.public_key.len(), 1957);
}

#[test]
fn keygen_signing_key_writes_frozen_files_and_signs_with_loaded_key() {
    let tmp = TestDir::new("signing");
    let secret = tmp.path().join("signing.key");
    let fingerprint_file = tmp.path().join("signing.fp");
    let summary = keygen_signing_key(&secret, Some(&fingerprint_file)).unwrap();

    let secret_bytes = fs::read(&secret).unwrap();
    assert_eq!(secret_bytes.len(), 80);
    assert_eq!(&secret_bytes[..8], b"PAKSIGN1");
    let fingerprint_hex = hex(&summary.fingerprint);
    assert_eq!(fingerprint_hex.len(), 64);
    assert_eq!(
        fs::read_to_string(&fingerprint_file).unwrap(),
        format!("{fingerprint_hex}\n")
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&secret).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&fingerprint_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
    }

    let key = read_signing_key(&secret).unwrap();
    assert_eq!(key.fingerprint(), summary.fingerprint);

    let input = tmp.path().join("input.txt");
    fs::write(&input, b"signing key api fixture").unwrap();
    let archive = tmp.path().join("base.pakt");
    pack_paths(
        &archive,
        std::slice::from_ref(&input),
        Secret::Plaintext,
        &PackOptions::default(),
    )
    .unwrap();
    let signed = tmp.path().join("signed.pakt");
    let sign_summary = sign_archive(
        &archive,
        &signed,
        Secret::Plaintext,
        &key,
        &SignOptions::default(),
    )
    .unwrap();
    assert_eq!(sign_summary.key_fingerprint, summary.fingerprint);
    let source = FileSource::open(&signed).unwrap();
    let verified = verify_archive_source_with_options(
        &source,
        source.len(),
        Secret::Plaintext,
        None,
        ReadOptions::sequential(),
    )
    .unwrap();
    assert_eq!(verified.signature_fingerprint, Some(summary.fingerprint));

    let secret_only = tmp.path().join("signing-only.key");
    let only = keygen_signing_key(&secret_only, None).unwrap();
    let loaded = read_signing_key(&secret_only).unwrap();
    assert_eq!(only.fingerprint, loaded.fingerprint());

    let original_secret = fs::read(&secret).unwrap();
    let err = keygen_signing_key(&secret, Some(&fingerprint_file)).unwrap_err();
    assert_eq!(err.code(), Some(ErrorCode::Arg));
    assert!(err.to_string().contains("secret output already exists"));
    assert_eq!(fs::read(&secret).unwrap(), original_secret);

    let existing_fp = tmp.path().join("existing.fp");
    fs::write(&existing_fp, b"keep").unwrap();
    let fresh_secret = tmp.path().join("fresh.key");
    let err = keygen_signing_key(&fresh_secret, Some(&existing_fp)).unwrap_err();
    assert_eq!(err.code(), Some(ErrorCode::Arg));
    assert!(err
        .to_string()
        .contains("fingerprint output already exists"));
    assert!(!fresh_secret.exists());
    assert_eq!(fs::read(&existing_fp).unwrap(), b"keep");

    let same = tmp.path().join("same.out");
    let err = keygen_signing_key(&same, Some(&same)).unwrap_err();
    assert_eq!(err.code(), Some(ErrorCode::Arg));
    assert!(err.to_string().contains("--fingerprint-out must differ"));
    assert!(!same.exists());
}

#[test]
fn read_key_files_reject_io_malformed_and_non_regular_paths() {
    let tmp = TestDir::new("read-errors");
    let missing = tmp.path().join("missing.key");
    let err = match read_identity_key(&missing) {
        Ok(_) => panic!("missing identity key must fail"),
        Err(err) => err,
    };
    assert!(err.is_io());
    let err = match read_signing_key(&missing) {
        Ok(_) => panic!("missing signing key must fail"),
        Err(err) => err,
    };
    assert!(err.is_io());

    let malformed = tmp.path().join("malformed.key");
    fs::write(&malformed, b"not a pakt key").unwrap();
    let err = match read_identity_key(&malformed) {
        Ok(_) => panic!("malformed identity key must fail"),
        Err(err) => err,
    };
    assert!(matches!(err, EngineError::Pakt(_)));
    let err = match read_signing_key(&malformed) {
        Ok(_) => panic!("malformed signing key must fail"),
        Err(err) => err,
    };
    assert!(matches!(err, EngineError::Pakt(_)));

    let dir = tmp.path().join("dir");
    fs::create_dir_all(&dir).unwrap();
    let err = match read_identity_key(&dir) {
        Ok(_) => panic!("directory identity path must fail"),
        Err(err) => err,
    };
    assert_eq!(err.code(), Some(ErrorCode::Arg));
    assert!(err.to_string().contains("not a regular file"));
    let err = match read_signing_key(&dir) {
        Ok(_) => panic!("directory signing path must fail"),
        Err(err) => err,
    };
    assert_eq!(err.code(), Some(ErrorCode::Arg));
    assert!(err.to_string().contains("not a regular file"));
}

#[cfg(unix)]
#[test]
fn keygen_and_read_key_files_reject_symlinks() {
    use std::os::unix::fs::symlink;

    let tmp = TestDir::new("symlinks");
    let target = tmp.path().join("target");
    fs::write(&target, b"x").unwrap();
    let link = tmp.path().join("link.key");
    symlink(&target, &link).unwrap();

    let err = keygen_identity(&link, None).unwrap_err();
    assert_eq!(err.code(), Some(ErrorCode::Arg));
    assert!(err.to_string().contains("symlink"));
    let err = keygen_signing_key(&link, None).unwrap_err();
    assert_eq!(err.code(), Some(ErrorCode::Arg));
    assert!(err.to_string().contains("symlink"));
    assert_eq!(fs::read(&target).unwrap(), b"x");

    let real_identity = tmp.path().join("real-identity.key");
    keygen_identity(&real_identity, None).unwrap();
    let identity_link = tmp.path().join("identity-link");
    symlink(&real_identity, &identity_link).unwrap();
    let err = match read_identity_key(&identity_link) {
        Ok(_) => panic!("symlink identity key must fail"),
        Err(err) => err,
    };
    assert_eq!(err.code(), Some(ErrorCode::Arg));
    assert!(err.to_string().contains("symlink"));

    let real_signing = tmp.path().join("real-signing.key");
    keygen_signing_key(&real_signing, None).unwrap();
    let signing_link = tmp.path().join("signing-link");
    symlink(&real_signing, &signing_link).unwrap();
    let err = match read_signing_key(&signing_link) {
        Ok(_) => panic!("symlink signing key must fail"),
        Err(err) => err,
    };
    assert_eq!(err.code(), Some(ErrorCode::Arg));
    assert!(err.to_string().contains("symlink"));
}
