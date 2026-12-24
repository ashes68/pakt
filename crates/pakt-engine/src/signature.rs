//! Shared superblock signing/verification glue for archive readers and writers
//! (M3-S1, E-M3-03).

use crate::source::BrickSource;
use pakt_crypto::hash::sb_mac;
use pakt_crypto::signature::{verify_signature_block, SigningKeyPair};
use pakt_spec::consts::SUPERBLOCK_LEN;
use pakt_spec::error::{ErrorCode, PaktError};
use pakt_spec::signature::KEY_FINGERPRINT_LEN;
use pakt_spec::signature::{SignatureBlock, SIGNATURE_BLOCK_LEN, SIGNATURE_MESSAGE_LEN};
use pakt_spec::superblock::{Superblock, SB_FLAG_SIGNED};

fn format_err(context: &'static str) -> PaktError {
    PaktError::new(ErrorCode::Format, context)
}

/// Verify the trailing SignatureBlock if the selected superblock declares
/// `flags.bit0=1`. Must be called after KeySlot unlock and before `sb_mac`
/// verification so T22 signed-owned failures surface as `E_FORMAT` or
/// `E_SIGNATURE` rather than `E_SB_MAC`. Returns the verified fingerprint.
///
/// Transitional seam for `pakt-cli`'s `rekey`/`repair` modules (not part of
/// the v0 public surface).
#[doc(hidden)]
pub fn verify_signed_superblock<S: BrickSource + ?Sized>(
    source: &S,
    sb: &Superblock,
    sb_bytes: &[u8],
    superblock_offset: u64,
) -> Result<Option<[u8; KEY_FINGERPRINT_LEN]>, PaktError> {
    if sb.flags & SB_FLAG_SIGNED == 0 {
        return Ok(None);
    }
    if sb.signature_len as usize != SIGNATURE_BLOCK_LEN {
        return Err(format_err("signed archive signature_len must be 5405"));
    }
    let signature_end = sb
        .signature_offset
        .checked_add(u64::from(sb.signature_len))
        .ok_or_else(|| format_err("signature block end overflow"))?;
    if signature_end != superblock_offset {
        return Err(format_err("signature block does not abut superblock pair"));
    }
    if sb_bytes.len() != SUPERBLOCK_LEN {
        return Err(format_err("selected superblock must be 512 bytes"));
    }
    let mut block_bytes = [0u8; SIGNATURE_BLOCK_LEN];
    source.read_at(sb.signature_offset, &mut block_bytes)?;
    let block = SignatureBlock::decode(&block_bytes)?;
    let message: &[u8; SIGNATURE_MESSAGE_LEN] = sb_bytes[..SIGNATURE_MESSAGE_LEN]
        .try_into()
        .map_err(|_| format_err("signature message prefix length mismatch"))?;
    let fingerprint = verify_signature_block(&block, message)?;
    Ok(Some(fingerprint))
}

/// Fill `sb_mac` (CRC is always recomputed by `to_bytes`), optionally emit a
/// 5405 B SignatureBlock over the final `SB[0..272)`, and return the final
/// superblock bytes. The caller must already have set `flags`/`signature_*`
/// consistently with `signer`.
///
/// Transitional seam for `pakt-cli`'s `rekey`/`sign` glue (not part of the v0
/// public surface).
#[doc(hidden)]
pub fn seal_superblock(
    mut sb: Superblock,
    dek: &[u8; 32],
    signer: Option<&SigningKeyPair>,
) -> Result<([u8; SUPERBLOCK_LEN], Option<Vec<u8>>), PaktError> {
    let signed = sb.flags & SB_FLAG_SIGNED != 0;
    if signed != signer.is_some() {
        return Err(format_err("signed flag and signing key presence disagree"));
    }
    if signed {
        if sb.signature_offset == 0 || sb.signature_len as usize != SIGNATURE_BLOCK_LEN {
            return Err(format_err(
                "signed superblock must carry signature_offset and signature_len=5405",
            ));
        }
    } else if sb.signature_offset != 0 || sb.signature_len != 0 {
        return Err(format_err(
            "unsigned superblock must not carry signature fields",
        ));
    }
    sb.sb_mac = [0u8; 32];
    let base_bytes = sb.to_bytes()?;
    let mac = sb_mac(dek, &base_bytes[..240])?;
    sb.sb_mac = mac;
    let sb_bytes = sb.to_bytes()?;
    if base_bytes[..240] != sb_bytes[..240] {
        return Err(format_err("sb_mac changed covered superblock prefix"));
    }
    let sig_bytes = match signer {
        Some(key) => {
            let message: &[u8; SIGNATURE_MESSAGE_LEN] = sb_bytes[..SIGNATURE_MESSAGE_LEN]
                .try_into()
                .map_err(|_| format_err("signature message prefix length mismatch"))?;
            let block = key.sign_superblock(message)?;
            Some(block.encode().to_vec())
        }
        None => None,
    };
    Ok((sb_bytes, sig_bytes))
}
