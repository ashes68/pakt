//! Signed-copy creation for `pakt sign` (M3-S1, E-M3-03.3).
//!
//! Fully verifies the input archive with the supplied secret, then writes a
//! signed copy to a new destination by preserving the brick/directory/slot
//! prefix, emitting a fresh 5405 B SignatureBlock (Ed25519 + ML-DSA-65) and the
//! final superblock pair. Re-signing an already signed archive replaces the old
//! signature block and superblock pair without changing archive length.

use crate::archive::Secret;
use crate::control::{OperationControl, ProgressPhase};
use crate::error::EngineError;
use crate::host::write_new_atomic_stream;
use crate::pipeline::ReadOptions;
use crate::signature::seal_superblock;
use crate::stream::verify_archive_source_with_options_unlocked_control;
use pakt_crypto::signature::SigningKeyPair;
use pakt_spec::consts::SUPERBLOCK_TAIL_LEN;
use pakt_spec::error::{ErrorCode, PaktError};
use pakt_spec::signature::SIGNATURE_BLOCK_LEN;
use pakt_spec::superblock::{Superblock, SB_FLAG_SIGNED};
use std::fs;
use std::io::{Read, Write};
use std::path::Path;

const COPY_BUF: usize = 1024 * 1024;

/// Options for [`sign_archive`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignOptions {
    /// Read/verification parallelism used for the input archive before the
    /// signed copy is written. Defaults to sequential reads.
    pub read: ReadOptions,
}

impl Default for SignOptions {
    fn default() -> Self {
        Self {
            read: ReadOptions::sequential(),
        }
    }
}

/// Typed summary of a completed [`sign_archive`] operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignSummary {
    /// Total length in bytes of the signed output archive.
    pub archive_len: u64,
    /// Fingerprint of the signing public key embedded in the signature block.
    /// This is an identifier, not a trust verdict.
    pub key_fingerprint: [u8; 32],
}

fn same_existing_file(a: &Path, b: &Path) -> bool {
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Write a signed copy of `archive` to `out`.
///
/// `archive` is fully verified with `secret` before `out` is created. `out`
/// must not exist and must differ from the input (lexically or by resolving to
/// the same existing file); otherwise `E_ARG` is returned and the input is
/// untouched. The output is published via a same-directory temporary file,
/// `sync_all`, and atomic rename; on any failure no output is left behind.
/// Re-signing an already signed archive replaces the old signature block and
/// superblock pair without changing archive length.
pub fn sign_archive(
    archive: &Path,
    out: &Path,
    secret: Secret<'_>,
    signing_key: &SigningKeyPair,
    options: &SignOptions,
) -> Result<SignSummary, EngineError> {
    sign_archive_with_control(
        archive,
        out,
        secret,
        signing_key,
        options,
        OperationControl::default(),
    )
}

/// Signed-copy creation with optional progress and cooperative cancellation.
///
/// Progress reports verification as `Verify` events and the 64 KiB prefix copy
/// as `Sign` events. Cancellation removes the temporary output and leaves the
/// destination absent and the input untouched.
pub fn sign_archive_with_control(
    archive: &Path,
    out: &Path,
    secret: Secret<'_>,
    signing_key: &SigningKeyPair,
    options: &SignOptions,
    control: OperationControl<'_>,
) -> Result<SignSummary, EngineError> {
    use crate::control::engine_from_pakt;

    control.check()?;
    if archive == out || same_existing_file(archive, out) {
        return Err(EngineError::arg(
            "-o/--output must differ from input archive",
        ));
    }
    let meta = fs::metadata(archive).map_err(|e| EngineError::io("read archive metadata", e))?;
    if !meta.is_file() {
        return Err(EngineError::arg("archive path is not a regular file"));
    }
    let source = crate::source::FileSource::open(archive)
        .map_err(|err| EngineError::io("open archive", std::io::Error::other(err.to_string())))?;
    let file_len = source.len();
    let (summary, dek) = verify_archive_source_with_options_unlocked_control(
        &source,
        file_len,
        secret,
        None,
        options.read,
        control,
    )
    .map_err(engine_from_pakt)?;
    drop(source);
    if file_len < SUPERBLOCK_TAIL_LEN as u64 {
        return Err(EngineError::Pakt(PaktError::new(
            ErrorCode::Truncated,
            "archive shorter than trailing superblock pair",
        )));
    }
    let old_superblock_offset = file_len - SUPERBLOCK_TAIL_LEN as u64;
    let old_sb = summary.superblock;
    let prefix_end = if old_sb.flags & SB_FLAG_SIGNED != 0 {
        old_sb.signature_offset
    } else {
        old_superblock_offset
    };
    if prefix_end < old_sb.key_slots_offset || prefix_end > old_superblock_offset {
        return Err(EngineError::Pakt(PaktError::new(
            ErrorCode::Format,
            "signature prefix end is outside the key slot/superblock region",
        )));
    }
    let slot_len = prefix_end - old_sb.key_slots_offset;
    let new_file_len = prefix_end
        .checked_add(SIGNATURE_BLOCK_LEN as u64)
        .and_then(|v| v.checked_add(SUPERBLOCK_TAIL_LEN as u64))
        .ok_or_else(|| {
            EngineError::Pakt(PaktError::new(
                ErrorCode::Format,
                "signed archive length overflow",
            ))
        })?;
    let mut new_sb = old_sb;
    new_sb.flags |= SB_FLAG_SIGNED;
    new_sb.signature_offset = prefix_end;
    new_sb.signature_len = SIGNATURE_BLOCK_LEN as u32;
    let (sb_bytes, sig_opt) =
        seal_superblock(new_sb, &dek, Some(signing_key)).map_err(EngineError::from)?;
    let sig_bytes = sig_opt.ok_or_else(|| {
        EngineError::Pakt(PaktError::new(
            ErrorCode::Format,
            "signing produced no signature block",
        ))
    })?;
    if sig_bytes.len() != SIGNATURE_BLOCK_LEN {
        return Err(EngineError::Pakt(PaktError::new(
            ErrorCode::Format,
            "signature block length mismatch",
        )));
    }
    let final_sb = Superblock::from_bytes(&sb_bytes).map_err(EngineError::from)?;
    final_sb
        .validate_offsets(new_file_len, slot_len)
        .map_err(EngineError::from)?;

    control.check()?;
    write_new_atomic_stream(out, None, |out_file| {
        let mut input =
            fs::File::open(archive).map_err(|e| EngineError::io("open input archive", e))?;
        let mut remaining = prefix_end;
        let mut copied = 0u64;
        let mut buf = vec![0u8; COPY_BUF];
        while remaining > 0 {
            control.check()?;
            let want = usize::try_from(remaining.min(COPY_BUF as u64)).map_err(|_| {
                EngineError::Pakt(PaktError::new(
                    ErrorCode::Format,
                    "internal error: copy length overflow",
                ))
            })?;
            let n = input
                .read(&mut buf[..want])
                .map_err(|e| EngineError::io("read input archive", e))?;
            if n == 0 {
                return Err(EngineError::Pakt(PaktError::new(
                    ErrorCode::Format,
                    "input archive ended before signed prefix",
                )));
            }
            out_file
                .write_all(&buf[..n])
                .map_err(|e| EngineError::io("write signed output", e))?;
            remaining -= n as u64;
            copied = copied.saturating_add(n as u64);
            control.emit(ProgressPhase::Sign, 0, None, copied, Some(new_file_len));
        }
        control.check()?;
        out_file
            .write_all(&sig_bytes)
            .map_err(|e| EngineError::io("write signature block", e))?;
        out_file
            .write_all(&sb_bytes)
            .map_err(|e| EngineError::io("write superblock", e))?;
        out_file
            .write_all(&sb_bytes)
            .map_err(|e| EngineError::io("write superblock mirror", e))?;
        control.emit(
            ProgressPhase::Sign,
            0,
            None,
            new_file_len,
            Some(new_file_len),
        );
        control.check()?;
        Ok(())
    })?;
    Ok(SignSummary {
        archive_len: new_file_len,
        key_fingerprint: signing_key.fingerprint(),
    })
}
