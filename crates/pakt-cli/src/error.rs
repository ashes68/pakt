//! CLI-facing errors and exit-code mapping.

use pakt_spec::error::{ErrorCode, PaktError};
use std::fmt;

#[derive(Debug)]
pub struct CliError {
    pub exit_code: i32,
    pub message: String,
}

impl CliError {
    /// M0 CLI convention: `E_ARG` exits 2; all other Pakt errors exit with their code.
    pub fn pakt(err: PaktError) -> Self {
        let exit_code = if err.code == ErrorCode::Arg {
            2
        } else {
            i32::from(err.code.code())
        };
        Self {
            exit_code,
            message: err.to_string(),
        }
    }

    pub fn arg(message: impl Into<String>) -> Self {
        Self {
            exit_code: 2,
            message: format!("{}: {}", ErrorCode::Arg.name(), message.into()),
        }
    }

    pub fn io(context: &str, err: std::io::Error) -> Self {
        Self {
            exit_code: 2,
            message: format!("{context}: {err}"),
        }
    }

    pub fn message(exit_code: i32, message: impl Into<String>) -> Self {
        Self {
            exit_code,
            message: message.into(),
        }
    }
}

impl From<PaktError> for CliError {
    fn from(value: PaktError) -> Self {
        Self::pakt(value)
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}
