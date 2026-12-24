//! Unified error type for engine operations that touch host I/O.
//!
//! The frozen protocol error type stays [`pakt_spec::error::PaktError`] and the
//! 22 `ErrorCode` values never change. [`EngineError`] wraps it and adds the
//! two non-protocol failure classes callers need to tell apart:
//!
//! * [`EngineError::Io`]: host/filesystem I/O failure with a diagnostic
//!   context (never a protocol code);
//! * [`EngineError::Arg`]: invalid caller arguments with a dynamic message
//!   (reported as `E_ARG`).

use crate::stream::StreamError;
use pakt_spec::error::{ErrorCode, PaktError};
use std::fmt;

/// Error returned by `pakt-engine` write/extract operations.
#[derive(Debug)]
pub enum EngineError {
    /// Protocol, authentication, format or static argument error (frozen code).
    Pakt(PaktError),
    /// Host I/O failure. `context` is diagnostic only.
    Io {
        context: &'static str,
        source: std::io::Error,
    },
    /// Invalid argument with a dynamic message; displayed as `E_ARG: ...`.
    Arg(String),
    /// The operation stopped because its [`crate::CancelToken`] was cancelled
    /// at a cooperative checkpoint. Uncommitted temporary output is removed.
    Cancelled,
}

impl EngineError {
    /// Build a dynamic argument error (`E_ARG`).
    pub fn arg(message: impl Into<String>) -> Self {
        Self::Arg(message.into())
    }

    /// Build an I/O error carrying a static diagnostic context.
    pub fn io(context: &'static str, source: impl Into<std::io::Error>) -> Self {
        Self::Io {
            context,
            source: source.into(),
        }
    }

    /// Frozen protocol code, when the error maps to one (`Arg` maps to
    /// [`ErrorCode::Arg`], `Io` has no protocol code).
    pub fn code(&self) -> Option<ErrorCode> {
        match self {
            Self::Pakt(err) => Some(err.code),
            Self::Arg(_) => Some(ErrorCode::Arg),
            Self::Io { .. } | Self::Cancelled => None,
        }
    }

    /// True when this is a host/filesystem I/O failure.
    pub const fn is_io(&self) -> bool {
        matches!(self, Self::Io { .. })
    }

    /// True when the operation was cooperatively cancelled.
    pub const fn is_cancelled(&self) -> bool {
        matches!(self, Self::Cancelled)
    }

    /// Convert an error produced while reading a positional source, mapping the
    /// historical `FileSource` I/O stand-ins (`E_TRUNCATED` + fixed context)
    /// into a real [`EngineError::Io`].
    pub(crate) fn from_source_pakt(err: PaktError) -> Self {
        if crate::source::is_source_io_error(&err) {
            Self::Io {
                context: "archive I/O failed",
                source: std::io::Error::other(err.context),
            }
        } else {
            Self::Pakt(err)
        }
    }

    /// Convert a streaming error from a reader/writer used by an operation.
    pub(crate) fn from_stream(err: StreamError) -> Self {
        match err {
            StreamError::Pakt(err) => Self::from_source_pakt(err),
            StreamError::Io(source) => Self::Io {
                context: "archive I/O failed",
                source,
            },
        }
    }
}

impl From<PaktError> for EngineError {
    fn from(value: PaktError) -> Self {
        Self::from_source_pakt(value)
    }
}

impl From<std::io::Error> for EngineError {
    fn from(value: std::io::Error) -> Self {
        Self::Io {
            context: "I/O error",
            source: value,
        }
    }
}

impl From<StreamError> for EngineError {
    fn from(value: StreamError) -> Self {
        Self::from_stream(value)
    }
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pakt(err) => write!(f, "{err}"),
            Self::Io { context, source } => write!(f, "{context}: {source}"),
            Self::Arg(message) => write!(f, "{}: {message}", ErrorCode::Arg.name()),
            Self::Cancelled => f.write_str("cancelled: operation cancelled"),
        }
    }
}

impl std::error::Error for EngineError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Pakt(_) | Self::Arg(_) | Self::Cancelled => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_and_code_mapping() {
        let pakt = EngineError::from(PaktError::new(ErrorCode::Path, "bad path"));
        assert_eq!(pakt.code(), Some(ErrorCode::Path));
        assert!(pakt.to_string().starts_with("E_PATH (0x13):"));

        let arg = EngineError::arg("missing member");
        assert_eq!(arg.code(), Some(ErrorCode::Arg));
        assert_eq!(arg.to_string(), "E_ARG: missing member");

        let io = EngineError::io("open archive", std::io::Error::other("denied"));
        assert_eq!(io.code(), None);
        assert!(io.is_io());
        assert_eq!(io.to_string(), "open archive: denied");
    }

    #[test]
    fn source_io_context_becomes_engine_io() {
        let mapped = EngineError::from_source_pakt(PaktError::new(
            ErrorCode::Truncated,
            "source positional read failed",
        ));
        assert!(mapped.is_io());
        assert_eq!(
            mapped.to_string(),
            "archive I/O failed: source positional read failed"
        );
        assert_eq!(mapped.code(), None);
    }

    #[test]
    fn from_pakt_uses_source_io_mapping_and_keeps_protocol_errors() {
        let io: EngineError =
            PaktError::new(ErrorCode::Truncated, "source positional read failed").into();
        assert!(io.is_io());
        assert_eq!(io.code(), None);

        let format: EngineError = PaktError::new(ErrorCode::Format, "bad layout").into();
        assert!(!format.is_io());
        assert_eq!(format.code(), Some(ErrorCode::Format));
        assert!(format.to_string().starts_with("E_FORMAT"));
    }
}
