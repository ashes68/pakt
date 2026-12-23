//! Subcommand implementations and shared CLI secret resolution.

pub mod bench;
pub mod extract;
pub mod inspect;
pub mod keygen;
pub mod list;
pub mod pack;
pub mod rekey;
pub mod repair;
pub mod sign;
pub mod sign_keygen;
pub mod verify;

use crate::archive::Secret;
use crate::error::CliError;
use crate::pipeline::ReadOptions;
use pakt_crypto::identity::{decode_public_key_bech32, Identity, PUBLIC_KEY_LEN};
use pakt_crypto::signature::SigningKeyPair;
use std::env;
use std::fs;
use std::path::Path;
use zeroize::Zeroizing;

pub(crate) enum ParsedSecret {
    Plaintext,
    Password(Zeroizing<String>),
    Identity(Box<Identity>),
    RecipientPublicKeys(Vec<[u8; PUBLIC_KEY_LEN]>),
}

impl ParsedSecret {
    pub(crate) fn as_secret(&self) -> Secret<'_> {
        match self {
            Self::Plaintext => Secret::Plaintext,
            Self::Password(pw) => Secret::Password(pw.as_str()),
            Self::Identity(identity) => Secret::Identity(identity.as_ref()),
            Self::RecipientPublicKeys(recipients) => {
                Secret::RecipientPublicKeys(recipients.as_slice())
            }
        }
    }
}

/// Resolve exactly one secret source: `--plaintext`, `-p/--password`,
/// `--password-file`, `--identity FILE`, `--recipient BE CH32...`, or
/// `PAKT_PASSWORD` when no flag was supplied.
pub(crate) fn resolve_secret(
    plaintext: bool,
    password: Option<String>,
    password_file: Option<String>,
    identity_file: Option<String>,
    recipients: &[String],
) -> Result<ParsedSecret, CliError> {
    let count = u8::from(plaintext)
        + u8::from(password.is_some())
        + u8::from(password_file.is_some())
        + u8::from(identity_file.is_some())
        + u8::from(!recipients.is_empty());
    if count > 1 {
        return Err(CliError::arg(
            "choose exactly one of --plaintext, -p/--password, --password-file, --identity, --recipient",
        ));
    }
    if !recipients.is_empty() {
        let mut keys = Vec::with_capacity(recipients.len());
        for text in recipients {
            keys.push(decode_public_key_bech32(text)?);
        }
        return Ok(ParsedSecret::RecipientPublicKeys(keys));
    }
    if let Some(path) = identity_file {
        return Ok(ParsedSecret::Identity(Box::new(read_identity_file(
            Path::new(&path),
        )?)));
    }
    if count == 0 {
        match env::var("PAKT_PASSWORD") {
            Ok(value) => {
                if value.is_empty() {
                    return Err(CliError::arg("PAKT_PASSWORD must not be empty"));
                }
                return Ok(ParsedSecret::Password(Zeroizing::new(value)));
            }
            Err(env::VarError::NotPresent) => {
                return Err(CliError::arg(
                    "secret required: use --plaintext, -p PASS, --password-file F, --identity KEYFILE, --recipient pakt1..., or PAKT_PASSWORD",
                ));
            }
            Err(env::VarError::NotUnicode(_)) => {
                return Err(CliError::arg("PAKT_PASSWORD is not valid UTF-8"));
            }
        }
    }
    if plaintext {
        return Ok(ParsedSecret::Plaintext);
    }
    let password = if let Some(pw) = password {
        pw
    } else if let Some(path) = password_file {
        read_password_file(Path::new(&path))?
    } else {
        return Err(CliError::arg("password mode required"));
    };
    if password.is_empty() {
        return Err(CliError::arg("password must not be empty"));
    }
    Ok(ParsedSecret::Password(Zeroizing::new(password)))
}

/// Resolve an explicitly supplied secret for commands that must never fall
/// back to `PAKT_PASSWORD` (for example `pakt repair` mode detection).
pub(crate) fn resolve_explicit_secret(
    plaintext: bool,
    password: Option<String>,
    password_file: Option<String>,
    identity_file: Option<String>,
) -> Result<ParsedSecret, CliError> {
    let count = u8::from(plaintext)
        + u8::from(password.is_some())
        + u8::from(password_file.is_some())
        + u8::from(identity_file.is_some());
    if count != 1 {
        return Err(CliError::arg(
            "choose exactly one of --plaintext, -p/--password, --password-file, --identity",
        ));
    }
    if plaintext {
        return Ok(ParsedSecret::Plaintext);
    }
    if let Some(path) = identity_file {
        return Ok(ParsedSecret::Identity(Box::new(read_identity_file(
            Path::new(&path),
        )?)));
    }
    let password = if let Some(pw) = password {
        pw
    } else if let Some(path) = password_file {
        read_password_file(Path::new(&path))?
    } else {
        return Err(CliError::arg(
            "choose exactly one of --plaintext, -p/--password, --password-file, --identity",
        ));
    };
    if password.is_empty() {
        return Err(CliError::arg("password must not be empty"));
    }
    Ok(ParsedSecret::Password(Zeroizing::new(password)))
}

fn read_identity_file(path: &Path) -> Result<Identity, CliError> {
    let meta = fs::symlink_metadata(path).map_err(|e| CliError::io("stat identity file", e))?;
    if meta.file_type().is_symlink() {
        return Err(CliError::arg("identity file must not be a symlink"));
    }
    if !meta.is_file() {
        return Err(CliError::arg("identity path is not a regular file"));
    }
    let bytes = fs::read(path).map_err(|e| CliError::io("read identity file", e))?;
    Ok(Identity::from_file_bytes(&bytes)?)
}

fn read_password_file(path: &Path) -> Result<String, CliError> {
    let bytes = fs::read(path).map_err(|e| CliError::io("read password file", e))?;
    let mut text =
        String::from_utf8(bytes).map_err(|_| CliError::arg("password file must be valid UTF-8"))?;
    let trimmed = text.trim_end_matches(['\r', '\n']).len();
    text.truncate(trimmed);
    Ok(text)
}

pub(crate) fn set_once(
    slot: &mut Option<String>,
    value: String,
    flag: &'static str,
) -> Result<(), CliError> {
    if slot.is_some() {
        return Err(CliError::arg(format!("duplicate option {flag}")));
    }
    *slot = Some(value);
    Ok(())
}

/// Read and validate a `PAKSIGN1` signing key file; symlinks and non-regular
/// paths are rejected before reading.
pub(crate) fn read_signing_key(path: &str) -> Result<SigningKeyPair, CliError> {
    let path = Path::new(path);
    let meta = fs::symlink_metadata(path).map_err(|e| CliError::io("stat signing key file", e))?;
    if meta.file_type().is_symlink() {
        return Err(CliError::arg("signing key file must not be a symlink"));
    }
    if !meta.is_file() {
        return Err(CliError::arg("signing key path is not a regular file"));
    }
    let bytes = fs::read(path).map_err(|e| CliError::io("read signing key file", e))?;
    Ok(SigningKeyPair::from_file_bytes(&bytes)?)
}

/// Parse the optional `--threads N` value into read options. Absence keeps the
/// historical single-thread path; explicit requests use the desktop window
/// budget and must be a positive decimal integer.
pub(crate) fn parse_read_options(threads: Option<String>) -> Result<ReadOptions, CliError> {
    let Some(text) = threads else {
        return Ok(ReadOptions::sequential());
    };
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(CliError::arg("--threads must be a positive integer"));
    }
    let threads: usize = text
        .parse()
        .map_err(|_| CliError::arg("--threads must be a positive integer"))?;
    if threads == 0 {
        return Err(CliError::arg("--threads must be a positive integer"));
    }
    Ok(ReadOptions::with_threads(threads))
}
