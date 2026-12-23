//! `pakt keygen --secret-out FILE [--public-out FILE]`
//!
//! Generates an X25519 + ML-KEM-768 recipient identity, writes the frozen
//! 2448 B `PAKTKEY1` private key file (POSIX 0600, never overwrites, rejects
//! symlinks) and optionally writes the lowercase bech32 `pakt1...` public key.
//! The public key is also printed to stdout.

use crate::cmd::set_once;
use crate::error::CliError;
use crate::fsutil::random_bytes;
use pakt_crypto::identity::{Identity, PUBLIC_KEY_BECH32_LEN, PUBLIC_KEY_LEN};
use std::fs;
use std::io::Write;
use std::path::Path;
use zeroize::Zeroizing;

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
    ensure_absent(secret_path, "secret output")?;
    if let Some(path) = public_path {
        if path == secret_path {
            return Err(CliError::arg("--public-out must differ from --secret-out"));
        }
        ensure_absent(path, "public output")?;
    }

    let x25519_secret = Zeroizing::new(random_bytes::<32>()?);
    let mlkem_seed = Zeroizing::new(random_bytes::<64>()?);
    let identity = Identity::from_seeds(&x25519_secret, &mlkem_seed)?;
    drop(x25519_secret);
    drop(mlkem_seed);
    let secret_bytes = identity.to_file_bytes();
    let public = identity.public_key_bech32()?;
    if public.len() != PUBLIC_KEY_BECH32_LEN || identity.public_key_bytes()?.len() != PUBLIC_KEY_LEN
    {
        return Err(CliError::message(
            1,
            "internal error: generated public key length mismatch",
        ));
    }

    write_new_file(secret_path, &secret_bytes[..], 0o600, "secret output")?;
    if let Some(path) = public_path {
        let mut public_file_bytes = Vec::with_capacity(public.len() + 1);
        public_file_bytes.extend_from_slice(public.as_bytes());
        public_file_bytes.push(b'\n');
        if let Err(err) = write_new_file(path, &public_file_bytes, 0o644, "public output") {
            let _ = fs::remove_file(secret_path);
            return Err(err);
        }
    }
    println!("{public}");
    Ok(())
}

pub(crate) fn ensure_absent(path: &Path, label: &str) -> Result<(), CliError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(CliError::arg(format!(
            "{label} must not be a symlink: {}",
            path.display()
        ))),
        Ok(_) => Err(CliError::arg(format!(
            "{label} already exists: {}",
            path.display()
        ))),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(CliError::io("stat output path", err)),
    }
}

#[cfg_attr(not(unix), allow(unused_variables))]
pub(crate) fn write_new_file(
    path: &Path,
    data: &[u8],
    mode: u32,
    label: &str,
) -> Result<(), CliError> {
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
            return Err(CliError::arg(format!(
                "{label} already exists: {}",
                path.display()
            )));
        }
        Err(err) => return Err(CliError::io("create output file", err)),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = file.set_permissions(fs::Permissions::from_mode(mode)) {
            drop(file);
            let _ = fs::remove_file(path);
            return Err(CliError::io("set output file permissions", err));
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
        return Err(CliError::io("write output file", err));
    }
    Ok(())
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
        assert_eq!(err.exit_code, 2);
        assert_eq!(fs::read(&path).unwrap(), b"abc");
        let _ = fs::remove_dir_all(&dir);
    }
}
