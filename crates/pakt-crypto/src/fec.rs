//! Stripe-level FEC authentication (`parity_mac`, E-M3-04).
//!
//! `parity_mac = BLAKE3.keyed(K_fec(stripe_id), parity_0 || ... || parity_{r-1})`
//! where each input is exactly `block_len` raw PARITY payload bytes (no 16-byte
//! brick header) in ascending parity-brick order.

use pakt_spec::error::{ErrorCode, PaktError};
use pakt_spec::fec::{
    FEC_BLOCK_LEN_MAX, FEC_BLOCK_LEN_MIN, FEC_MAC_LEN, FEC_PARITY_COUNT_MAX, FEC_PARITY_COUNT_MIN,
};

use crate::derive;

fn format_err(msg: &'static str) -> PaktError {
    PaktError::new(ErrorCode::Format, msg)
}

fn brick_auth_err() -> PaktError {
    PaktError::new(ErrorCode::BrickAuth, "parity_mac does not match")
}

fn constant_time_eq_32(a: &[u8; FEC_MAC_LEN], b: &[u8; FEC_MAC_LEN]) -> bool {
    let mut diff = 0u8;
    for i in 0..FEC_MAC_LEN {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Incremental keyed BLAKE3 over concatenated PARITY payloads for one stripe.
/// Callers stream each payload in byte order without allocating `r * block_len`.
pub struct ParityMacHasher {
    hasher: blake3::Hasher,
}

impl ParityMacHasher {
    /// Derive `K_fec(stripe_id) = HKDF-Expand(DEK, "pakt/fec/v1" || u32_le)`
    /// and initialize keyed BLAKE3. Plaintext archives use an all-zero DEK.
    pub fn new(dek: &[u8; 32], stripe_id: u32) -> Result<Self, PaktError> {
        let mut key = derive::fec_key(dek, stripe_id)?;
        let hasher = blake3::Hasher::new_keyed(&key);
        zeroize::Zeroize::zeroize(&mut key);
        Ok(Self { hasher })
    }

    /// Feed PARITY payload bytes (never brick headers or padding).
    pub fn update(&mut self, parity_payload_bytes: &[u8]) {
        self.hasher.update(parity_payload_bytes);
    }

    pub fn finalize(self) -> [u8; FEC_MAC_LEN] {
        *self.hasher.finalize().as_bytes()
    }

    /// Finalize and compare in constant time; mismatch maps to `E_BRICK_AUTH`.
    pub fn verify(self, expected: &[u8; FEC_MAC_LEN]) -> Result<(), PaktError> {
        let actual = self.finalize();
        if constant_time_eq_32(&actual, expected) {
            Ok(())
        } else {
            Err(brick_auth_err())
        }
    }
}

fn validate_parity_shape(parity_payloads: &[&[u8]]) -> Result<(), PaktError> {
    if !(FEC_PARITY_COUNT_MIN..=FEC_PARITY_COUNT_MAX).contains(&parity_payloads.len()) {
        return Err(format_err("parity_mac requires 1..=8 parity blocks"));
    }
    let block_len = parity_payloads[0].len();
    if block_len < FEC_BLOCK_LEN_MIN as usize || block_len > FEC_BLOCK_LEN_MAX as usize {
        return Err(format_err(
            "parity_mac block_len must be within [16, 20 MiB]",
        ));
    }
    if parity_payloads.iter().any(|p| p.len() != block_len) {
        return Err(format_err(
            "parity_mac blocks must all have block_len bytes",
        ));
    }
    Ok(())
}

/// Compute `parity_mac` for complete stripe payloads (each exactly `block_len`).
pub fn parity_mac(
    dek: &[u8; 32],
    stripe_id: u32,
    parity_payloads: &[&[u8]],
) -> Result<[u8; FEC_MAC_LEN], PaktError> {
    validate_parity_shape(parity_payloads)?;
    let mut hasher = ParityMacHasher::new(dek, stripe_id)?;
    for payload in parity_payloads {
        hasher.update(payload);
    }
    Ok(hasher.finalize())
}

/// Verify complete stripe payloads against `expected`; mismatch is
/// `E_BRICK_AUTH`, malformed shape is `E_FORMAT`.
pub fn verify_parity_mac(
    dek: &[u8; 32],
    stripe_id: u32,
    parity_payloads: &[&[u8]],
    expected: &[u8; FEC_MAC_LEN],
) -> Result<(), PaktError> {
    validate_parity_shape(parity_payloads)?;
    let mut hasher = ParityMacHasher::new(dek, stripe_id)?;
    for payload in parity_payloads {
        hasher.update(payload);
    }
    hasher.verify(expected)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dek_pw() -> [u8; 32] {
        let mut dek = [0u8; 32];
        for (i, b) in dek.iter_mut().enumerate() {
            *b = i as u8;
        }
        dek
    }

    fn h(s: &str) -> [u8; 32] {
        let v = hex::decode(s).expect("valid hex");
        let mut out = [0u8; 32];
        out.copy_from_slice(&v);
        out
    }

    #[test]
    fn parity_mac_matches_independent_python_vectors() {
        let dek = dek_pw();
        let mut p0 = [0u8; 16];
        let mut p1 = [0u8; 16];
        for (i, b) in p0.iter_mut().enumerate() {
            *b = i as u8;
        }
        for (i, b) in p1.iter_mut().enumerate() {
            *b = 16 + i as u8;
        }
        let payloads = [&p0[..], &p1[..]];
        assert_eq!(
            parity_mac(&dek, 0, &payloads).unwrap(),
            h("69344aaf54cb52f9ffce47b5cb16b8cca6f9103f8f9927499c88fc952ccac99a")
        );
        assert_eq!(
            parity_mac(&dek, 7, &payloads).unwrap(),
            h("81a06ae124809b684d99d3210cc2df05601c353cd13bda740a5a8c1a50957bad")
        );
    }

    #[test]
    fn plaintext_zero_dek_uses_same_formula() {
        let zero_dek = [0u8; 32];
        let payload = [0xABu8; 16];
        let expected = parity_mac(&zero_dek, 3, &[&payload]).unwrap();
        // Same formula when DEK is all zeros; changes with stripe_id and bytes.
        assert_eq!(expected, parity_mac(&zero_dek, 3, &[&payload]).unwrap());
        assert_ne!(expected, parity_mac(&zero_dek, 4, &[&payload]).unwrap());
        let mut other = payload;
        other[15] ^= 1;
        assert_ne!(expected, parity_mac(&zero_dek, 3, &[&other]).unwrap());
    }

    #[test]
    fn streaming_hasher_matches_one_shot_and_order_matters() {
        let dek = dek_pw();
        let mut p0 = [0u8; 64];
        let mut p1 = [0u8; 64];
        for (i, b) in p0.iter_mut().enumerate() {
            *b = (i * 3) as u8;
        }
        for (i, b) in p1.iter_mut().enumerate() {
            *b = (i * 7 + 11) as u8;
        }
        let one_shot = parity_mac(&dek, 2, &[&p0, &p1]).unwrap();
        let mut streamed = ParityMacHasher::new(&dek, 2).unwrap();
        for chunk in p0.chunks(7) {
            streamed.update(chunk);
        }
        for chunk in p1.chunks(11) {
            streamed.update(chunk);
        }
        assert_eq!(streamed.finalize(), one_shot);
        assert_ne!(one_shot, parity_mac(&dek, 2, &[&p1, &p0]).unwrap());
    }

    #[test]
    fn verify_parity_mac_accepts_match_and_rejects_tamper() {
        let dek = dek_pw();
        let payload = [0x5Au8; 32];
        let mac = parity_mac(&dek, 1, &[&payload]).unwrap();
        assert!(verify_parity_mac(&dek, 1, &[&payload], &mac).is_ok());

        let mut bad = mac;
        bad[0] ^= 1;
        assert_eq!(
            verify_parity_mac(&dek, 1, &[&payload], &bad)
                .unwrap_err()
                .code,
            ErrorCode::BrickAuth
        );
        assert_eq!(
            verify_parity_mac(&dek, 2, &[&payload], &mac)
                .unwrap_err()
                .code,
            ErrorCode::BrickAuth
        );
        let mut stream = ParityMacHasher::new(&dek, 1).unwrap();
        stream.update(&payload);
        assert_eq!(stream.verify(&bad).unwrap_err().code, ErrorCode::BrickAuth);
    }

    #[test]
    fn parity_mac_rejects_bad_shape_and_lengths() {
        let dek = [0u8; 32];
        let p16 = [0u8; 16];
        let p15 = [0u8; 15];
        let p32 = [0u8; 32];
        let p16_ref: &[u8] = &p16;
        let nine = [p16_ref; 9];
        assert_eq!(
            parity_mac(&dek, 0, &[]).unwrap_err().code,
            ErrorCode::Format
        );
        assert_eq!(
            parity_mac(&dek, 0, &nine).unwrap_err().code,
            ErrorCode::Format
        );
        assert_eq!(
            parity_mac(&dek, 0, &[&p15[..]]).unwrap_err().code,
            ErrorCode::Format
        );
        assert_eq!(
            parity_mac(&dek, 0, &[&p16[..], &p32[..]]).unwrap_err().code,
            ErrorCode::Format
        );
        let too_long = vec![0u8; FEC_BLOCK_LEN_MAX as usize + 1];
        assert_eq!(
            parity_mac(&dek, 0, &[&too_long]).unwrap_err().code,
            ErrorCode::Format
        );
    }
}
