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
    /// Source I/O stand-ins are converted to `EngineError::Io` by the engine
    /// (exit 2 without a protocol code), preserving historical CLI behavior.
    pub fn pakt(err: PaktError) -> Self {
        match pakt_engine::EngineError::from(err) {
            pakt_engine::EngineError::Pakt(err) => {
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
            pakt_engine::EngineError::Io { context, source } => Self::io(context, source),
            pakt_engine::EngineError::Arg(message) => Self::arg(message),
            pakt_engine::EngineError::Cancelled => Self::cancelled(),
        }
    }

    pub fn arg(message: impl Into<String>) -> Self {
        Self {
            exit_code: 2,
            message: format!("{}: {}", ErrorCode::Arg.name(), message.into()),
        }
    }

    /// Conventional SIGINT exit status (128 + 2); not an E_ARG failure.
    pub fn cancelled() -> Self {
        Self {
            exit_code: 130,
            message: "cancelled".to_string(),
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

impl From<pakt_engine::stream::StreamError> for CliError {
    fn from(value: pakt_engine::stream::StreamError) -> Self {
        match value {
            pakt_engine::stream::StreamError::Pakt(err) => CliError::from(err),
            pakt_engine::stream::StreamError::Io(err) => CliError::io("archive I/O failed", err),
        }
    }
}

impl From<pakt_engine::EngineError> for CliError {
    fn from(value: pakt_engine::EngineError) -> Self {
        match value {
            pakt_engine::EngineError::Pakt(err) => CliError::pakt(err),
            pakt_engine::EngineError::Io { context, source } => CliError::io(context, source),
            pakt_engine::EngineError::Arg(message) => CliError::arg(message),
            pakt_engine::EngineError::Cancelled => CliError::cancelled(),
        }
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn brick_source_io_errors_keep_io_exit_mapping() {
        let error = CliError::from(PaktError::new(
            ErrorCode::Truncated,
            "source positional read failed",
        ));
        assert_eq!(error.exit_code, 2);
        assert!(!error.message.contains("E_TRUNCATED"));
    }

    #[test]
    fn cancelled_maps_to_sigint_exit_without_e_arg() {
        let error = CliError::from(pakt_engine::EngineError::Cancelled);
        assert_eq!(error.exit_code, 130);
        assert_eq!(error.message, "cancelled");
    }
}
