//! PAKT-1 SignatureBlock byte layout (M3-S1, E-M3-03.1).
//!
//! Fixed 5405 B: two fixed-size algorithm entries in strictly ascending
//! `alg_id` order (1 = Ed25519, 2 = ML-DSA-65) followed by the 32 B
//! `key_fingerprint = BLAKE3(pk_ed25519 || pk_mldsa65)`. Cryptographic
//! verification lives in `pakt-crypto`; this module enforces structure only.

use crate::error::{ErrorCode, PaktError};

pub const SIG_ALG_ED25519: u16 = 1;
pub const SIG_ALG_ML_DSA_65: u16 = 2;
pub const SIG_ALG_COUNT: u16 = 2;
pub const ED25519_PK_LEN: usize = 32;
pub const ED25519_SIG_LEN: usize = 64;
pub const ML_DSA_65_PK_LEN: usize = 1952;
pub const ML_DSA_65_SIG_LEN: usize = 3309;
pub const KEY_FINGERPRINT_LEN: usize = 32;
pub const SIGNATURE_MESSAGE_LEN: usize = 272;
pub const SIGNATURE_BLOCK_LEN: usize = 5405;

fn format_err(context: &'static str) -> PaktError {
    PaktError::new(ErrorCode::Format, context)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureBlock {
    pub ed25519_pk: [u8; ED25519_PK_LEN],
    pub ed25519_sig: [u8; ED25519_SIG_LEN],
    pub mldsa65_pk: [u8; ML_DSA_65_PK_LEN],
    pub mldsa65_sig: [u8; ML_DSA_65_SIG_LEN],
    pub key_fingerprint: [u8; KEY_FINGERPRINT_LEN],
}

impl SignatureBlock {
    /// Decode and strictly validate the frozen 5405 B layout.
    pub fn decode(bytes: &[u8]) -> Result<Self, PaktError> {
        if bytes.len() != SIGNATURE_BLOCK_LEN {
            return Err(format_err("SignatureBlock must be exactly 5405 bytes"));
        }
        let mut off = 0usize;
        let alg_count = rd_u16(bytes, off);
        off += 2;
        if alg_count != SIG_ALG_COUNT {
            return Err(format_err("SignatureBlock alg_count must be 2"));
        }
        let reserved = rd_u16(bytes, off);
        off += 2;
        if reserved != 0 {
            return Err(format_err("SignatureBlock reserved must be zero"));
        }

        let alg1 = rd_u16(bytes, off);
        if alg1 != SIG_ALG_ED25519 {
            return Err(format_err("SignatureBlock entry 1 alg_id must be 1"));
        }
        off += 2;
        let pk1_len = rd_u16(bytes, off);
        if usize::from(pk1_len) != ED25519_PK_LEN {
            return Err(format_err("SignatureBlock Ed25519 pk_len must be 32"));
        }
        off += 2;
        let mut ed25519_pk = [0u8; ED25519_PK_LEN];
        ed25519_pk.copy_from_slice(&bytes[off..off + ED25519_PK_LEN]);
        off += ED25519_PK_LEN;
        let sig1_len = rd_u16(bytes, off);
        if usize::from(sig1_len) != ED25519_SIG_LEN {
            return Err(format_err("SignatureBlock Ed25519 sig_len must be 64"));
        }
        off += 2;
        let mut ed25519_sig = [0u8; ED25519_SIG_LEN];
        ed25519_sig.copy_from_slice(&bytes[off..off + ED25519_SIG_LEN]);
        off += ED25519_SIG_LEN;

        let alg2 = rd_u16(bytes, off);
        if alg2 != SIG_ALG_ML_DSA_65 {
            return Err(format_err("SignatureBlock entry 2 alg_id must be 2"));
        }
        off += 2;
        let pk2_len = rd_u16(bytes, off);
        if usize::from(pk2_len) != ML_DSA_65_PK_LEN {
            return Err(format_err("SignatureBlock ML-DSA-65 pk_len must be 1952"));
        }
        off += 2;
        let mut mldsa65_pk = [0u8; ML_DSA_65_PK_LEN];
        mldsa65_pk.copy_from_slice(&bytes[off..off + ML_DSA_65_PK_LEN]);
        off += ML_DSA_65_PK_LEN;
        let sig2_len = rd_u16(bytes, off);
        if usize::from(sig2_len) != ML_DSA_65_SIG_LEN {
            return Err(format_err("SignatureBlock ML-DSA-65 sig_len must be 3309"));
        }
        off += 2;
        let mut mldsa65_sig = [0u8; ML_DSA_65_SIG_LEN];
        mldsa65_sig.copy_from_slice(&bytes[off..off + ML_DSA_65_SIG_LEN]);
        off += ML_DSA_65_SIG_LEN;

        if off + KEY_FINGERPRINT_LEN != SIGNATURE_BLOCK_LEN {
            return Err(format_err("SignatureBlock layout length mismatch"));
        }
        let mut key_fingerprint = [0u8; KEY_FINGERPRINT_LEN];
        key_fingerprint.copy_from_slice(&bytes[off..off + KEY_FINGERPRINT_LEN]);
        Ok(Self {
            ed25519_pk,
            ed25519_sig,
            mldsa65_pk,
            mldsa65_sig,
            key_fingerprint,
        })
    }

    /// Encode to the frozen 5405 B layout (structural fields only).
    pub fn encode(&self) -> [u8; SIGNATURE_BLOCK_LEN] {
        let mut out = [0u8; SIGNATURE_BLOCK_LEN];
        let mut off = 0usize;
        out[off..off + 2].copy_from_slice(&SIG_ALG_COUNT.to_le_bytes());
        off += 2;
        out[off..off + 2].copy_from_slice(&0u16.to_le_bytes());
        off += 2;
        out[off..off + 2].copy_from_slice(&SIG_ALG_ED25519.to_le_bytes());
        off += 2;
        out[off..off + 2].copy_from_slice(&(ED25519_PK_LEN as u16).to_le_bytes());
        off += 2;
        out[off..off + ED25519_PK_LEN].copy_from_slice(&self.ed25519_pk);
        off += ED25519_PK_LEN;
        out[off..off + 2].copy_from_slice(&(ED25519_SIG_LEN as u16).to_le_bytes());
        off += 2;
        out[off..off + ED25519_SIG_LEN].copy_from_slice(&self.ed25519_sig);
        off += ED25519_SIG_LEN;
        out[off..off + 2].copy_from_slice(&SIG_ALG_ML_DSA_65.to_le_bytes());
        off += 2;
        out[off..off + 2].copy_from_slice(&(ML_DSA_65_PK_LEN as u16).to_le_bytes());
        off += 2;
        out[off..off + ML_DSA_65_PK_LEN].copy_from_slice(&self.mldsa65_pk);
        off += ML_DSA_65_PK_LEN;
        out[off..off + 2].copy_from_slice(&(ML_DSA_65_SIG_LEN as u16).to_le_bytes());
        off += 2;
        out[off..off + ML_DSA_65_SIG_LEN].copy_from_slice(&self.mldsa65_sig);
        off += ML_DSA_65_SIG_LEN;
        out[off..off + KEY_FINGERPRINT_LEN].copy_from_slice(&self.key_fingerprint);
        debug_assert_eq!(off + KEY_FINGERPRINT_LEN, SIGNATURE_BLOCK_LEN);
        out
    }
}

fn rd_u16(bytes: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([bytes[off], bytes[off + 1]])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> SignatureBlock {
        let mut ed_pk = [0u8; 32];
        let mut ed_sig = [0u8; 64];
        let mut ml_pk = [0u8; 1952];
        let mut ml_sig = [0u8; 3309];
        let mut fp = [0u8; 32];
        for (i, b) in ed_pk.iter_mut().enumerate() {
            *b = i as u8;
        }
        for (i, b) in ed_sig.iter_mut().enumerate() {
            *b = (i * 3) as u8;
        }
        for (i, b) in ml_pk.iter_mut().enumerate() {
            *b = (i * 5) as u8;
        }
        for (i, b) in ml_sig.iter_mut().enumerate() {
            *b = (i * 7) as u8;
        }
        for (i, b) in fp.iter_mut().enumerate() {
            *b = (i * 11) as u8;
        }
        SignatureBlock {
            ed25519_pk: ed_pk,
            ed25519_sig: ed_sig,
            mldsa65_pk: ml_pk,
            mldsa65_sig: ml_sig,
            key_fingerprint: fp,
        }
    }

    #[test]
    fn encode_decode_round_trip_is_5405_bytes() {
        let block = sample();
        let bytes = block.encode();
        assert_eq!(bytes.len(), 5405);
        assert_eq!(&bytes[0..4], &[2, 0, 0, 0]);
        assert_eq!(&bytes[4..8], &[1, 0, 32, 0]);
        assert_eq!(&bytes[106..110], &[2, 0, 0xa0, 0x07]); // pk_len 1952
        let parsed = SignatureBlock::decode(&bytes).unwrap();
        assert_eq!(parsed, block);
    }

    #[test]
    fn structural_mutations_map_to_format() {
        let bytes = sample().encode();
        assert_eq!(
            SignatureBlock::decode(&bytes[..5404]).unwrap_err().code,
            ErrorCode::Format
        );
        let mut bad = bytes;
        bad[0] = 1; // alg_count
        assert_eq!(
            SignatureBlock::decode(&bad).unwrap_err().code,
            ErrorCode::Format
        );
        let mut bad = bytes;
        bad[2] = 1; // reserved
        assert_eq!(
            SignatureBlock::decode(&bad).unwrap_err().code,
            ErrorCode::Format
        );
        let mut bad = bytes;
        bad[4] = 2; // entry 1 alg_id
        assert_eq!(
            SignatureBlock::decode(&bad).unwrap_err().code,
            ErrorCode::Format
        );
        let mut bad = bytes;
        bad[6] = 33; // ed pk_len
        assert_eq!(
            SignatureBlock::decode(&bad).unwrap_err().code,
            ErrorCode::Format
        );
        let mut bad = bytes;
        bad[40] = 65; // ed sig_len
        assert_eq!(
            SignatureBlock::decode(&bad).unwrap_err().code,
            ErrorCode::Format
        );
        let mut bad = bytes;
        bad[106] = 1; // entry 2 alg_id
        assert_eq!(
            SignatureBlock::decode(&bad).unwrap_err().code,
            ErrorCode::Format
        );
        let mut bad = bytes;
        bad[108] = 0;
        bad[109] = 0; // ml pk_len
        assert_eq!(
            SignatureBlock::decode(&bad).unwrap_err().code,
            ErrorCode::Format
        );
        let mut bad = bytes;
        bad[2062] = 0;
        bad[2063] = 0; // ml sig_len (offset 106+2+2+1952 = 2062)
        assert_eq!(
            SignatureBlock::decode(&bad).unwrap_err().code,
            ErrorCode::Format
        );
    }
}
