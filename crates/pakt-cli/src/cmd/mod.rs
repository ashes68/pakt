//! Subcommand implementations and shared CLI secret resolution.

pub mod bench;
pub mod extract;
pub mod inspect;
pub mod list;
pub mod pack;
pub mod verify;

use crate::archive::Secret;
use crate::error::CliError;
use std::env;
use std::fs;
use std::path::Path;
use zeroize::Zeroizing;

pub(crate) enum ParsedSecret {
    Plaintext,
    Password(Zeroizing<String>),
}

impl ParsedSecret {
    pub(crate) fn as_secret(&self) -> Secret<'_> {
        match self {
            Self::Plaintext => Secret::Plaintext,
            Self::Password(pw) => Secret::Password(pw.as_str()),
        }
    }
}

/// Resolve exactly one secret source: `--plaintext`, `-p/--password`,
/// `--password-file`, or `PAKT_PASSWORD` when no flag was supplied.
pub(crate) fn resolve_secret(
    plaintext: bool,
    password: Option<String>,
    password_file: Option<String>,
) -> Result<ParsedSecret, CliError> {
    let count =
        u8::from(plaintext) + u8::from(password.is_some()) + u8::from(password_file.is_some());
    if count > 1 {
        return Err(CliError::arg(
            "choose exactly one of --plaintext, -p/--password, --password-file",
        ));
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
                    "password mode required: use --plaintext, -p PASS, --password-file F, or PAKT_PASSWORD",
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
