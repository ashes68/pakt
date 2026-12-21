use core::fmt;

/// PAKT-1 error codes (M0 v0.4 §2.8, frozen).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ErrorCode {
    Format = 0x01,
    Truncated = 0x02,
    Magic = 0x03,
    Version = 0x04,
    FlagUnknown = 0x05,
    Canon = 0x06,
    SuiteUnsupported = 0x07,
    KdfRange = 0x08,
    UnlockFailed = 0x09,
    HashMismatch = 0x0A,
    SbMac = 0x0B,
    BrickHeader = 0x0C,
    BrickAuth = 0x0D,
    Codec = 0x0E,
    Frame = 0x0F,
    RawLen = 0x10,
    Quota = 0x11,
    Merkle = 0x12,
    Path = 0x13,
    Arg = 0x14,
    LocalBudget = 0x15,
    Signature = 0x16,
}

impl ErrorCode {
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Format => "E_FORMAT",
            Self::Truncated => "E_TRUNCATED",
            Self::Magic => "E_MAGIC",
            Self::Version => "E_VERSION",
            Self::FlagUnknown => "E_FLAG_UNKNOWN",
            Self::Canon => "E_CANON",
            Self::SuiteUnsupported => "E_SUITE_UNSUPPORTED",
            Self::KdfRange => "E_KDF_RANGE",
            Self::UnlockFailed => "E_UNLOCK_FAILED",
            Self::HashMismatch => "E_HASH_MISMATCH",
            Self::SbMac => "E_SB_MAC",
            Self::BrickHeader => "E_BRICK_HEADER",
            Self::BrickAuth => "E_BRICK_AUTH",
            Self::Codec => "E_CODEC",
            Self::Frame => "E_FRAME",
            Self::RawLen => "E_RAW_LEN",
            Self::Quota => "E_QUOTA",
            Self::Merkle => "E_MERKLE",
            Self::Path => "E_PATH",
            Self::Arg => "E_ARG",
            Self::LocalBudget => "E_LOCAL_BUDGET",
            Self::Signature => "E_SIGNATURE",
        }
    }
}

/// Library error: stable code plus a short static context string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaktError {
    pub code: ErrorCode,
    pub context: &'static str,
}

impl PaktError {
    pub const fn new(code: ErrorCode, context: &'static str) -> Self {
        Self { code, context }
    }
}

impl fmt::Display for PaktError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} (0x{:02x}): {}",
            self.code.name(),
            self.code.code(),
            self.context
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_codes_match_frozen_table() {
        let table = [
            (ErrorCode::Format, 0x01, "E_FORMAT"),
            (ErrorCode::Truncated, 0x02, "E_TRUNCATED"),
            (ErrorCode::Magic, 0x03, "E_MAGIC"),
            (ErrorCode::Version, 0x04, "E_VERSION"),
            (ErrorCode::FlagUnknown, 0x05, "E_FLAG_UNKNOWN"),
            (ErrorCode::Canon, 0x06, "E_CANON"),
            (ErrorCode::SuiteUnsupported, 0x07, "E_SUITE_UNSUPPORTED"),
            (ErrorCode::KdfRange, 0x08, "E_KDF_RANGE"),
            (ErrorCode::UnlockFailed, 0x09, "E_UNLOCK_FAILED"),
            (ErrorCode::HashMismatch, 0x0A, "E_HASH_MISMATCH"),
            (ErrorCode::SbMac, 0x0B, "E_SB_MAC"),
            (ErrorCode::BrickHeader, 0x0C, "E_BRICK_HEADER"),
            (ErrorCode::BrickAuth, 0x0D, "E_BRICK_AUTH"),
            (ErrorCode::Codec, 0x0E, "E_CODEC"),
            (ErrorCode::Frame, 0x0F, "E_FRAME"),
            (ErrorCode::RawLen, 0x10, "E_RAW_LEN"),
            (ErrorCode::Quota, 0x11, "E_QUOTA"),
            (ErrorCode::Merkle, 0x12, "E_MERKLE"),
            (ErrorCode::Path, 0x13, "E_PATH"),
            (ErrorCode::Arg, 0x14, "E_ARG"),
            (ErrorCode::LocalBudget, 0x15, "E_LOCAL_BUDGET"),
            (ErrorCode::Signature, 0x16, "E_SIGNATURE"),
        ];
        for (code, raw, name) in table {
            assert_eq!(code.code(), raw);
            assert_eq!(code.name(), name);
        }
    }
}
