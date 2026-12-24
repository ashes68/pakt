//! Key generation and key-file I/O for recipient identities and signing keys.
//!
//! [`keygen_identity`] generates an X25519 + ML-KEM-768 recipient identity
//! and writes the frozen 2448 B `PAKTKEY1` private key file (POSIX 0600,
//! create-new, rejects symlinks) plus an optional lowercase bech32 `pakt1...`
//! public key file. [`keygen_signing_key`] generates an Ed25519 + ML-DSA-65
//! signing key pair and writes the frozen 80 B `PAKSIGN1` private key file
//! plus an optional 64-hex fingerprint file. Both validate all output paths
//! before generating or writing anything; if writing the optional sidecar
//! fails, the secret file created by the same call is removed.
//!
//! [`read_identity_key`] and [`read_signing_key`] load the frozen key-file
//! formats after rejecting symlinks and non-regular paths. They never print
//! secrets and never read environment variables.

use crate::error::EngineError;
use crate::hexutil;
use crate::host::random_bytes;
use pakt_crypto::identity::{Identity, PUBLIC_KEY_BECH32_LEN, PUBLIC_KEY_LEN};
use pakt_crypto::signature::{SigningKeyPair, SIGN_KEY_FILE_LEN};
use pakt_spec::error::{ErrorCode, PaktError};
use std::fs;
use std::io::Write;
use std::path::Path;
use zeroize::Zeroizing;

/// Summary of a completed [`keygen_identity`] operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityKeySummary {
    /// Lowercase bech32 public key (`pakt1...`), also written to the optional
    /// public-key output file followed by a newline.
    pub public_key: String,
}

/// Summary of a completed [`keygen_signing_key`] operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SigningKeySummary {
    /// Fingerprint of the generated signing public key; the optional
    /// fingerprint output file stores its lowercase hex form plus a newline.
    pub fingerprint: [u8; 32],
}

fn ensure_absent(path: &Path, label: &str) -> Result<(), EngineError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(EngineError::arg(format!(
            "{label} must not be a symlink: {}",
            path.display()
        ))),
        Ok(_) => Err(EngineError::arg(format!(
            "{label} already exists: {}",
            path.display()
        ))),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(EngineError::io("stat output path", err)),
    }
}

#[cfg_attr(not(unix), allow(unused_variables))]
fn write_new_file(path: &Path, data: &[u8], mode: u32, label: &str) -> Result<(), EngineError> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    let mut file = match options.open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(EngineError::arg(format!(
                "{label} already exists: {}",
                path.display()
            )));
        }
        Err(err) => return Err(EngineError::io("create output file", err)),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = file.set_permissions(fs::Permissions::from_mode(mode)) {
            drop(file);
            let _ = fs::remove_file(path);
            return Err(EngineError::io("set output file permissions", err));
        }
    }
    let result = (|| -> std::io::Result<()> {
        file.write_all(data)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = result {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(EngineError::io("write output file", err));
    }
    Ok(())
}

/// Generate a recipient identity and write its frozen key files.
///
/// Both `secret_out` and `public_out` (when supplied) must not already exist
/// or be symlinks; this is checked before any key material is generated or
/// written. `secret_out` is created exclusively with POSIX mode `0600`
/// (`PAKTKEY1`, 2448 B). When `public_out` is supplied, the lowercase bech32
/// public key plus a trailing newline are written with mode `0644`; if that
/// write fails, `secret_out` is removed. The public key is also returned in
/// [`IdentityKeySummary`] for callers to display.
///
/// `public_out` must not be the same path as `secret_out` (`E_ARG`).
/// Existing paths and symlinks return `E_ARG`; filesystem failures return
/// [`EngineError::Io`].
pub fn keygen_identity(
    secret_out: &Path,
    public_out: Option<&Path>,
) -> Result<IdentityKeySummary, EngineError> {
    ensure_absent(secret_out, "secret output")?;
    if let Some(path) = public_out {
        if path == secret_out {
            return Err(EngineError::arg(
                "--public-out must differ from --secret-out",
            ));
        }
        ensure_absent(path, "public output")?;
    }

    let x25519_secret = Zeroizing::new(random_bytes::<32>()?);
    let mlkem_seed = Zeroizing::new(random_bytes::<64>()?);
    let identity = Identity::from_seeds(&x25519_secret, &mlkem_seed)?;
    drop(x25519_secret);
    drop(mlkem_seed);
    let secret_bytes = identity.to_file_bytes();
    let public_key = identity.public_key_bech32()?;
    if public_key.len() != PUBLIC_KEY_BECH32_LEN
        || identity.public_key_bytes()?.len() != PUBLIC_KEY_LEN
    {
        return Err(EngineError::Pakt(PaktError::new(
            ErrorCode::Format,
            "generated public key length mismatch",
        )));
    }

    write_new_file(secret_out, &secret_bytes[..], 0o600, "secret output")?;
    if let Some(path) = public_out {
        let mut public_file_bytes = Vec::with_capacity(public_key.len() + 1);
        public_file_bytes.extend_from_slice(public_key.as_bytes());
        public_file_bytes.push(b'\n');
        if let Err(err) = write_new_file(path, &public_file_bytes, 0o644, "public output") {
            let _ = fs::remove_file(secret_out);
            return Err(err);
        }
    }
    Ok(IdentityKeySummary { public_key })
}

/// Generate a signing key pair and write its frozen key files.
///
/// Both `secret_out` and `fingerprint_out` (when supplied) must not already
/// exist or be symlinks; this is checked before generating or writing
/// anything. `secret_out` is created exclusively with POSIX mode `0600`
/// (`PAKSIGN1`, 80 B). When `fingerprint_out` is supplied, the 64-character
/// lowercase hex fingerprint plus a trailing newline are written with mode
/// `0644`; if that write fails, `secret_out` is removed. The typed fingerprint
/// is also returned in [`SigningKeySummary`].
///
/// `fingerprint_out` must not be the same path as `secret_out` (`E_ARG`).
/// Existing paths and symlinks return `E_ARG`; filesystem failures return
/// [`EngineError::Io`].
pub fn keygen_signing_key(
    secret_out: &Path,
    fingerprint_out: Option<&Path>,
) -> Result<SigningKeySummary, EngineError> {
    ensure_absent(secret_out, "secret output")?;
    if let Some(path) = fingerprint_out {
        if path == secret_out {
            return Err(EngineError::arg(
                "--fingerprint-out must differ from --secret-out",
            ));
        }
        ensure_absent(path, "fingerprint output")?;
    }

    let signing_key = SigningKeyPair::generate()?;
    let file_bytes = signing_key.to_file_bytes();
    let fingerprint = signing_key.fingerprint();
    let fingerprint_hex = hexutil::encode(&fingerprint);
    if file_bytes.len() != SIGN_KEY_FILE_LEN || fingerprint_hex.len() != 64 {
        return Err(EngineError::Pakt(PaktError::new(
            ErrorCode::Format,
            "generated signing key length mismatch",
        )));
    }

    write_new_file(secret_out, &file_bytes[..], 0o600, "secret output")?;
    if let Some(path) = fingerprint_out {
        let mut fingerprint_file = Vec::with_capacity(fingerprint_hex.len() + 1);
        fingerprint_file.extend_from_slice(fingerprint_hex.as_bytes());
        fingerprint_file.push(b'\n');
        if let Err(err) = write_new_file(path, &fingerprint_file, 0o644, "fingerprint output") {
            let _ = fs::remove_file(secret_out);
            return Err(err);
        }
    }
    Ok(SigningKeySummary { fingerprint })
}

/// Read and validate a `PAKTKEY1` identity key file.
///
/// Symlinks and non-regular paths are rejected with `E_ARG` before reading.
/// I/O failures return [`EngineError::Io`]; malformed key files return the
/// underlying protocol error from `pakt-crypto`.
pub fn read_identity_key(path: &Path) -> Result<Identity, EngineError> {
    let meta = fs::symlink_metadata(path).map_err(|e| EngineError::io("stat identity file", e))?;
    if meta.file_type().is_symlink() {
        return Err(EngineError::arg("identity file must not be a symlink"));
    }
    if !meta.is_file() {
        return Err(EngineError::arg("identity path is not a regular file"));
    }
    let bytes = fs::read(path).map_err(|e| EngineError::io("read identity file", e))?;
    Ok(Identity::from_file_bytes(&bytes)?)
}

/// Read and validate a `PAKSIGN1` signing key file.
///
/// Symlinks and non-regular paths are rejected with `E_ARG` before reading.
/// I/O failures return [`EngineError::Io`]; malformed key files return the
/// underlying protocol error from `pakt-crypto`.
pub fn read_signing_key(path: &Path) -> Result<SigningKeyPair, EngineError> {
    let meta =
        fs::symlink_metadata(path).map_err(|e| EngineError::io("stat signing key file", e))?;
    if meta.file_type().is_symlink() {
        return Err(EngineError::arg("signing key file must not be a symlink"));
    }
    if !meta.is_file() {
        return Err(EngineError::arg("signing key path is not a regular file"));
    }
    let bytes = fs::read(path).map_err(|e| EngineError::io("read signing key file", e))?;
    Ok(SigningKeyPair::from_file_bytes(&bytes)?)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn write_new_file_is_exclusive_and_0600() {
        let dir = std::env::temp_dir().join(format!("pakt-keygen-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("key");
        write_new_file(&path, b"abc", 0o600, "secret output").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"abc");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let err = write_new_file(&path, b"def", 0o600, "secret output").unwrap_err();
        assert_eq!(err.code(), Some(ErrorCode::Arg));
        assert_eq!(fs::read(&path).unwrap(), b"abc");
        let _ = fs::remove_dir_all(&dir);
    }
}
