//! XChaCha20-Poly1305 with the fixed PAKT-1 zero nonce.
//!
//! Each key is single-use (derived per brick or per KeySlot), so the nonce is
//! fixed to 24 zero bytes and never caller-controlled.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use pakt_spec::error::{ErrorCode, PaktError};

fn arg_err(msg: &'static str) -> PaktError {
    PaktError::new(ErrorCode::Arg, msg)
}

fn cipher(key: &[u8; 32]) -> Result<XChaCha20Poly1305, PaktError> {
    XChaCha20Poly1305::new_from_slice(key).map_err(|_| arg_err("invalid XChaCha20 key length"))
}

/// Seal with nonce = 24 zero bytes; returns ciphertext || 16 B tag.
pub fn xchacha_seal(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, PaktError> {
    let cipher = cipher(key)?;
    let nonce = XNonce::from([0u8; 24]);
    cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| PaktError::new(ErrorCode::Quota, "XChaCha20-Poly1305 seal failed"))
}

/// Open with nonce = 24 zero bytes; `Ok(None)` means authentication failure.
pub fn xchacha_open(
    key: &[u8; 32],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Option<Vec<u8>>, PaktError> {
    let cipher = cipher(key)?;
    let nonce = XNonce::from([0u8; 24]);
    match cipher.decrypt(
        &nonce,
        Payload {
            msg: ciphertext,
            aad,
        },
    ) {
        Ok(plaintext) => Ok(Some(plaintext)),
        Err(_) => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_is_deterministic_and_open_round_trips() {
        let key = [0x11u8; 32];
        let aad = b"pakt/brick/v1";
        let ct1 = xchacha_seal(&key, aad, b"hello").unwrap();
        let ct2 = xchacha_seal(&key, aad, b"hello").unwrap();
        assert_eq!(ct1, ct2);
        assert_eq!(ct1.len(), 5 + 16);
        assert_eq!(
            xchacha_open(&key, aad, &ct1).unwrap(),
            Some(b"hello".to_vec())
        );
    }

    #[test]
    fn open_rejects_tampering_wrong_key_and_short_ciphertext() {
        let key = [0x11u8; 32];
        let aad = b"pakt/brick/v1";
        let mut ct = xchacha_seal(&key, aad, b"hello").unwrap();

        let mut tampered = ct.clone();
        tampered[0] ^= 0x01;
        assert_eq!(xchacha_open(&key, aad, &tampered).unwrap(), None);

        assert_eq!(xchacha_open(&key, b"other-aad", &ct).unwrap(), None);
        assert_eq!(xchacha_open(&[0x22u8; 32], aad, &ct).unwrap(), None);
        assert_eq!(xchacha_open(&key, aad, &ct[..15]).unwrap(), None);

        ct[0] ^= 0x01;
        assert_eq!(xchacha_open(&key, aad, &ct).unwrap(), None);
    }
}
