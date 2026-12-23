//! M3-S1 dual-algorithm signing (Ed25519 + ML-DSA-65) and `PAKSIGN1`
//! signing-key file support (E-M3-03).
//!
//! Deterministic algorithms only: Ed25519 RFC 8032 and ML-DSA-65
//! `sign_deterministic` with empty context (`rnd = 0^32`). Verification never
//! needs a secret and returns `E_SIGNATURE` for any cryptographic or
//! fingerprint mismatch; structural `SignatureBlock` errors are rejected in
//! `pakt_spec::signature`.

use crate::hash::blake3_hash;
use ml_dsa::{
    KeyInit, MlDsa65, Seed, Signature as MlSignature, Signer as MlSigner,
    SigningKey as MlSigningKey, Verifier as MlVerifier, VerifyingKey as MlVerifyingKey,
};
use pakt_spec::error::{ErrorCode, PaktError};
use pakt_spec::signature::{
    SignatureBlock, ED25519_PK_LEN, KEY_FINGERPRINT_LEN, ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN,
    SIGNATURE_MESSAGE_LEN,
};
use zeroize::Zeroizing;

pub const SIGN_KEY_MAGIC: &[u8; 8] = b"PAKSIGN1";
pub const SIGN_KEY_VERSION: u16 = 1;
pub const SIGN_KEY_KIND_ED25519_ML_DSA_65: u16 = 1;
pub const SIGN_KEY_FILE_LEN: usize = 80;

fn signature_err(context: &'static str) -> PaktError {
    PaktError::new(ErrorCode::Signature, context)
}

fn format_err(context: &'static str) -> PaktError {
    PaktError::new(ErrorCode::Format, context)
}

/// Ed25519 + ML-DSA-65 signing key pair. Seeds are expanded on construction;
/// `PAKSIGN1` stores only the two 32-byte seeds.
#[derive(Clone)]
pub struct SigningKeyPair {
    ed25519: ed25519_dalek::SigningKey,
    mldsa65: MlSigningKey<MlDsa65>,
}

impl core::fmt::Debug for SigningKeyPair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SigningKeyPair { redacted }")
    }
}

impl SigningKeyPair {
    /// Generate fresh seeds from the OS CSPRNG.
    pub fn generate() -> Result<Self, PaktError> {
        let mut ed_seed = Zeroizing::new([0u8; 32]);
        let mut ml_seed = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(ed_seed.as_mut())
            .map_err(|_| PaktError::new(ErrorCode::Arg, "signing key RNG failed"))?;
        getrandom::getrandom(ml_seed.as_mut())
            .map_err(|_| PaktError::new(ErrorCode::Arg, "signing key RNG failed"))?;
        Ok(Self::from_seeds(&ed_seed, &ml_seed))
    }

    pub fn from_seeds(ed_seed: &[u8; 32], ml_seed: &[u8; 32]) -> Self {
        let ed25519 = ed25519_dalek::SigningKey::from_bytes(ed_seed);
        let ml_seed = Seed::from(*ml_seed);
        let mldsa65 = MlSigningKey::<MlDsa65>::from_seed(&ml_seed);
        Self { ed25519, mldsa65 }
    }

    /// Parse and structurally validate a frozen 80 B `PAKSIGN1` file.
    pub fn from_file_bytes(bytes: &[u8]) -> Result<Self, PaktError> {
        if bytes.len() != SIGN_KEY_FILE_LEN {
            return Err(format_err("PAKSIGN1 must be exactly 80 bytes"));
        }
        if &bytes[0..8] != SIGN_KEY_MAGIC {
            return Err(PaktError::new(ErrorCode::Magic, "PAKSIGN1 magic mismatch"));
        }
        let version = u16::from_le_bytes([bytes[8], bytes[9]]);
        if version != SIGN_KEY_VERSION {
            return Err(PaktError::new(
                ErrorCode::Version,
                "PAKSIGN1 version unsupported",
            ));
        }
        let kind = u16::from_le_bytes([bytes[10], bytes[11]]);
        if kind != SIGN_KEY_KIND_ED25519_ML_DSA_65 {
            return Err(format_err(
                "PAKSIGN1 kind must be 1 (Ed25519 + ML-DSA-65 seeds)",
            ));
        }
        if bytes[12..16] != [0u8; 4] {
            return Err(format_err("PAKSIGN1 reserved field must be zero"));
        }
        let mut ed_seed = Zeroizing::new([0u8; 32]);
        let mut ml_seed = Zeroizing::new([0u8; 32]);
        ed_seed.copy_from_slice(&bytes[16..48]);
        ml_seed.copy_from_slice(&bytes[48..80]);
        Ok(Self::from_seeds(&ed_seed, &ml_seed))
    }

    /// Serialize seeds to the frozen 80 B `PAKSIGN1` layout.
    pub fn to_file_bytes(&self) -> Zeroizing<[u8; SIGN_KEY_FILE_LEN]> {
        let mut out = Zeroizing::new([0u8; SIGN_KEY_FILE_LEN]);
        out[0..8].copy_from_slice(SIGN_KEY_MAGIC);
        out[8..10].copy_from_slice(&SIGN_KEY_VERSION.to_le_bytes());
        out[10..12].copy_from_slice(&SIGN_KEY_KIND_ED25519_ML_DSA_65.to_le_bytes());
        out[12..16].copy_from_slice(&[0u8; 4]);
        out[16..48].copy_from_slice(&self.ed25519.to_bytes());
        out[48..80].copy_from_slice(self.mldsa65.to_seed().as_slice());
        out
    }

    /// `(pk_ed25519, pk_mldsa65)` in wire encoding.
    pub fn public_keys(&self) -> ([u8; ED25519_PK_LEN], [u8; ML_DSA_65_PK_LEN]) {
        let ed_pk = self.ed25519.verifying_key().to_bytes();
        let ml_encoded = self.mldsa65.as_ref().encode();
        let mut ml_pk = [0u8; ML_DSA_65_PK_LEN];
        ml_pk.copy_from_slice(ml_encoded.as_slice());
        (ed_pk, ml_pk)
    }

    /// `BLAKE3(pk_ed25519 || pk_mldsa65)`.
    pub fn fingerprint(&self) -> [u8; KEY_FINGERPRINT_LEN] {
        let (ed_pk, ml_pk) = self.public_keys();
        key_fingerprint(&ed_pk, &ml_pk)
    }

    /// Deterministically double-sign the 272 B superblock prefix.
    pub fn sign_superblock(
        &self,
        message: &[u8; SIGNATURE_MESSAGE_LEN],
    ) -> Result<SignatureBlock, PaktError> {
        use ed25519_dalek::Signer as EdSigner;
        let (ed25519_pk, mldsa65_pk) = self.public_keys();
        let ed_sig = self.ed25519.sign(message).to_bytes();
        // `Signer for SigningKey` is the FIPS 204 deterministic variant with
        // empty context (rnd = 0^32).
        let ml_sig = MlSigner::try_sign(&self.mldsa65, message)
            .map_err(|_| signature_err("ML-DSA-65 signing failed"))?;
        let ml_encoded = ml_sig.encode();
        let mut mldsa65_sig = [0u8; ML_DSA_65_SIG_LEN];
        mldsa65_sig.copy_from_slice(ml_encoded.as_slice());
        Ok(SignatureBlock {
            ed25519_pk,
            ed25519_sig: ed_sig,
            mldsa65_pk,
            mldsa65_sig,
            key_fingerprint: key_fingerprint(&ed25519_pk, &mldsa65_pk),
        })
    }
}

pub fn key_fingerprint(
    ed25519_pk: &[u8; ED25519_PK_LEN],
    mldsa65_pk: &[u8; ML_DSA_65_PK_LEN],
) -> [u8; KEY_FINGERPRINT_LEN] {
    let mut material = Vec::with_capacity(ED25519_PK_LEN + ML_DSA_65_PK_LEN);
    material.extend_from_slice(ed25519_pk);
    material.extend_from_slice(mldsa65_pk);
    blake3_hash(&material)
}

/// Verify the fingerprint binding and both signatures over `message`.
/// Any cryptographic failure maps to `E_SIGNATURE`. Returns the verified
/// key fingerprint on success.
pub fn verify_signature_block(
    block: &SignatureBlock,
    message: &[u8; SIGNATURE_MESSAGE_LEN],
) -> Result<[u8; KEY_FINGERPRINT_LEN], PaktError> {
    let computed_fp = key_fingerprint(&block.ed25519_pk, &block.mldsa65_pk);
    if computed_fp != block.key_fingerprint {
        return Err(signature_err("signature key fingerprint mismatch"));
    }

    let ed_vk = ed25519_dalek::VerifyingKey::from_bytes(&block.ed25519_pk)
        .map_err(|_| signature_err("invalid Ed25519 public key"))?;
    let ed_sig = ed25519_dalek::Signature::from_bytes(&block.ed25519_sig);
    ed_vk
        .verify_strict(message, &ed_sig)
        .map_err(|_| signature_err("Ed25519 signature verification failed"))?;

    let ml_pk_enc = ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(&block.mldsa65_pk[..])
        .map_err(|_| signature_err("invalid ML-DSA-65 public key length"))?;
    let ml_vk = MlVerifyingKey::<MlDsa65>::new(&ml_pk_enc);
    let ml_sig = MlSignature::<MlDsa65>::try_from(&block.mldsa65_sig[..])
        .map_err(|_| signature_err("invalid ML-DSA-65 signature encoding"))?;
    MlVerifier::verify(&ml_vk, message, &ml_sig)
        .map_err(|_| signature_err("ML-DSA-65 signature verification failed"))?;

    Ok(computed_fp)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixed_key() -> SigningKeyPair {
        let mut ed = [0u8; 32];
        let mut ml = [0u8; 32];
        for (i, b) in ed.iter_mut().enumerate() {
            *b = i as u8;
        }
        for (i, b) in ml.iter_mut().enumerate() {
            *b = (0x80 + i) as u8;
        }
        SigningKeyPair::from_seeds(&ed, &ml)
    }

    #[test]
    fn key_file_round_trip_and_mutations() {
        let key = fixed_key();
        let bytes = key.to_file_bytes();
        assert_eq!(bytes.len(), 80);
        assert_eq!(&bytes[0..8], b"PAKSIGN1");
        let parsed = SigningKeyPair::from_file_bytes(&bytes[..]).unwrap();
        assert_eq!(parsed.public_keys(), key.public_keys());
        assert_eq!(parsed.fingerprint(), key.fingerprint());

        assert_eq!(
            SigningKeyPair::from_file_bytes(&bytes[..79])
                .unwrap_err()
                .code,
            ErrorCode::Format
        );
        let mut bad = bytes.to_vec();
        bad[0] = b'X';
        assert_eq!(
            SigningKeyPair::from_file_bytes(&bad).unwrap_err().code,
            ErrorCode::Magic
        );
        let mut bad = bytes.to_vec();
        bad[8] = 2;
        assert_eq!(
            SigningKeyPair::from_file_bytes(&bad).unwrap_err().code,
            ErrorCode::Version
        );
        let mut bad = bytes.to_vec();
        bad[10] = 2;
        assert_eq!(
            SigningKeyPair::from_file_bytes(&bad).unwrap_err().code,
            ErrorCode::Format
        );
        let mut bad = bytes.to_vec();
        bad[12] = 1;
        assert_eq!(
            SigningKeyPair::from_file_bytes(&bad).unwrap_err().code,
            ErrorCode::Format
        );
    }

    #[test]
    fn deterministic_double_signature_verifies_and_both_sigs_are_required() {
        let key = fixed_key();
        let mut msg = [0u8; SIGNATURE_MESSAGE_LEN];
        for (i, b) in msg.iter_mut().enumerate() {
            *b = (i * 13 + 7) as u8;
        }
        let block = key.sign_superblock(&msg).unwrap();
        assert_eq!(block.ed25519_pk.len(), 32);
        assert_eq!(block.ed25519_sig.len(), 64);
        assert_eq!(block.mldsa65_pk.len(), 1952);
        assert_eq!(block.mldsa65_sig.len(), 3309);
        let block2 = key.sign_superblock(&msg).unwrap();
        assert_eq!(block, block2);
        assert_eq!(
            verify_signature_block(&block, &msg).unwrap(),
            key.fingerprint()
        );

        let mut tampered_ed = block.clone();
        tampered_ed.ed25519_sig[0] ^= 1;
        assert_eq!(
            verify_signature_block(&tampered_ed, &msg).unwrap_err().code,
            ErrorCode::Signature
        );
        let mut tampered_ml = block.clone();
        tampered_ml.mldsa65_sig[10] ^= 1;
        assert_eq!(
            verify_signature_block(&tampered_ml, &msg).unwrap_err().code,
            ErrorCode::Signature
        );
        let mut wrong_fp = block.clone();
        wrong_fp.key_fingerprint[0] ^= 1;
        assert_eq!(
            verify_signature_block(&wrong_fp, &msg).unwrap_err().code,
            ErrorCode::Signature
        );
        let mut wrong_msg = msg;
        wrong_msg[271] ^= 1;
        assert_eq!(
            verify_signature_block(&block, &wrong_msg).unwrap_err().code,
            ErrorCode::Signature
        );
    }

    #[test]
    fn separate_keys_produce_distinct_fingerprints() {
        let a = fixed_key();
        let mut ed = [1u8; 32];
        let mut ml = [2u8; 32];
        ed[0] = 3;
        ml[31] = 4;
        let b = SigningKeyPair::from_seeds(&ed, &ml);
        assert_ne!(a.fingerprint(), b.fingerprint());
    }
}
