//! Brick AEAD sealing/opening (M0 v0.4 §2.5).
//!
//! A non-PARITY brick payload is:
//! `XChaCha20-Poly1305(K_brick(i), nonce=0, AAD=L_BRICK||BrickHeader,
//!                    pt=FrameHeader||body||0x00 padding) || tag`.
//! Callers supply the already padded plaintext and verify padding/raw_len
//! after `open_brick` returns.

use crate::{aead, derive};
use pakt_spec::brick::{BrickHeader, BRICK_FLAG_PARITY};
use pakt_spec::consts::{AEAD_TAG_LEN, MAX_BRICK_STORED};
use pakt_spec::error::{ErrorCode, PaktError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedBrick {
    pub header: BrickHeader,
    pub payload: Vec<u8>,
}

fn arg_err(msg: &'static str) -> PaktError {
    PaktError::new(ErrorCode::Arg, msg)
}

/// Seal a non-PARITY brick with `flags` (must not set PARITY).
/// `plaintext_with_pad` must already be padded to `pad_unit`.
pub fn seal_brick(
    dek: &[u8; 32],
    brick_index: u64,
    flags: u16,
    plaintext_with_pad: &[u8],
) -> Result<SealedBrick, PaktError> {
    if flags & BRICK_FLAG_PARITY != 0 {
        return Err(arg_err("PARITY bricks are not AEAD-sealed"));
    }
    if plaintext_with_pad.is_empty() {
        return Err(arg_err("brick plaintext must not be empty"));
    }
    let stored_len_u64 = plaintext_with_pad
        .len()
        .checked_add(AEAD_TAG_LEN)
        .ok_or_else(|| arg_err("brick stored_len overflow"))?;
    let stored_len = u32::try_from(stored_len_u64).map_err(|_| arg_err("brick too large"))?;
    if stored_len > MAX_BRICK_STORED {
        return Err(PaktError::new(
            ErrorCode::Quota,
            "brick exceeds 20 MiB stored_len limit",
        ));
    }
    let header = BrickHeader {
        brick_index,
        stored_len,
        flags,
        reserved: 0,
    };
    let aad = header.brick_aad()?;
    let mut key = derive::brick_key(dek, brick_index)?;
    let payload = aead::xchacha_seal(&key, &aad, plaintext_with_pad)?;
    zeroize::Zeroize::zeroize(&mut key);
    if payload.len() != stored_len as usize {
        return Err(PaktError::new(
            ErrorCode::Format,
            "sealed brick length mismatch",
        ));
    }
    Ok(SealedBrick { header, payload })
}

/// Open a non-PARITY brick payload with the DEK and authenticated header.
/// Authentication failure maps to `E_BRICK_AUTH`; header/payload mismatch maps
/// to `E_BRICK_HEADER`.
pub fn open_brick(
    dek: &[u8; 32],
    header: &BrickHeader,
    payload: &[u8],
) -> Result<Vec<u8>, PaktError> {
    if header.flags & BRICK_FLAG_PARITY != 0 {
        return Err(PaktError::new(
            ErrorCode::BrickHeader,
            "PARITY brick has no AEAD payload",
        ));
    }
    let aad = header.brick_aad()?;
    if payload.len() != header.stored_len as usize {
        return Err(PaktError::new(
            ErrorCode::BrickHeader,
            "brick payload length does not match stored_len",
        ));
    }
    let mut key = derive::brick_key(dek, header.brick_index)?;
    let opened = aead::xchacha_open(&key, &aad, payload)?;
    zeroize::Zeroize::zeroize(&mut key);
    match opened {
        Some(plaintext) => Ok(plaintext),
        None => Err(PaktError::new(
            ErrorCode::BrickAuth,
            "brick AEAD authentication failed",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn dek_pw() -> [u8; 32] {
        let mut dek = [0u8; 32];
        for (i, b) in dek.iter_mut().enumerate() {
            *b = i as u8;
        }
        dek
    }

    #[test]
    fn v008_brick_vectors_match_independent_python() {
        // STORE("hello") frame header 00 00 00 00 05 05 + body + zero pad to 4096 B.
        let mut plain = vec![0u8; 4096];
        plain[..6].copy_from_slice(&[0, 0, 0, 0, 5, 5]);
        plain[6..11].copy_from_slice(b"hello");
        let dek = dek_pw();
        let vectors = [
            (
                0u64,
                "00000000000000001010000000000000",
                "70616b742f627269636b2f763100000000000000001010000000000000",
                "264672b7a2911c84140294fb6f007cd544e93a8885a3559fd41c4564eef5b76b",
                "50347ce1787420516f80c88cfcad77a44cd9caa19176cbc55242a794b2a7d865",
                "41fd71bbf85cc4f446e244e3af44be3a8bb0946be1f6824f3fd02af231d27384",
            ),
            (
                1u64,
                "01000000000000001010000000000000",
                "70616b742f627269636b2f763101000000000000001010000000000000",
                "141f921bddeb5488acc79457fb8a70730b8795dd25338107e40c9ff3e4576fcd",
                "2a6c00998cacc9809efe9967c7b08b77597d1b549b1ff8a3b87e4f20ec3f3312",
                "c10d50019647e6d4f52a0b5d6a75d35c10c830da99ba3adfe6009fe30a29df56",
            ),
        ];
        for (idx, hdr_hex, aad_hex, head_hex, tail_hex, sha_hex) in vectors {
            let sealed = seal_brick(&dek, idx, 0, &plain).expect("seal");
            assert_eq!(sealed.header.stored_len, 4112);
            let mut hdr = [0u8; 16];
            sealed.header.encode(&mut hdr).unwrap();
            assert_eq!(hex::encode(hdr), hdr_hex, "header idx={idx}");
            assert_eq!(
                hex::encode(sealed.header.brick_aad().unwrap()),
                aad_hex,
                "aad idx={idx}"
            );
            assert_eq!(sealed.payload.len(), 4112);
            assert_eq!(
                hex::encode(&sealed.payload[..32]),
                head_hex,
                "head idx={idx}"
            );
            assert_eq!(
                hex::encode(&sealed.payload[sealed.payload.len() - 32..]),
                tail_hex,
                "tail idx={idx}"
            );
            let digest = Sha256::digest(&sealed.payload);
            assert_eq!(hex::encode(digest), sha_hex, "sha256 idx={idx}");
            let opened = open_brick(&dek, &sealed.header, &sealed.payload).unwrap();
            assert_eq!(opened, plain);
        }
    }

    #[test]
    fn brick_seal_open_round_trip_with_padding() {
        let dek = dek_pw();
        let mut plain = vec![0u8; 4096];
        plain[..5].copy_from_slice(b"hello");
        let sealed = seal_brick(&dek, 0, 0, &plain).expect("seal brick");
        assert_eq!(sealed.header.brick_index, 0);
        assert_eq!(sealed.header.stored_len, 4112);
        assert_eq!(sealed.header.flags, 0);
        assert_eq!(sealed.payload.len(), 4112);

        let opened = open_brick(&dek, &sealed.header, &sealed.payload).expect("open brick");
        assert_eq!(opened, plain);
    }

    #[test]
    fn brick_open_rejects_tampering_wrong_key_and_header_mismatch() {
        let dek = dek_pw();
        let plain = vec![0x5au8; 4096];
        let sealed = seal_brick(&dek, 1, 0, &plain).unwrap();

        let mut bad_payload = sealed.payload.clone();
        bad_payload[100] ^= 0x01;
        assert_eq!(
            open_brick(&dek, &sealed.header, &bad_payload)
                .unwrap_err()
                .code,
            ErrorCode::BrickAuth
        );

        assert_eq!(
            open_brick(&[0x99u8; 32], &sealed.header, &sealed.payload)
                .unwrap_err()
                .code,
            ErrorCode::BrickAuth
        );

        let mut wrong_index = sealed.header;
        wrong_index.brick_index = 2;
        assert_eq!(
            open_brick(&dek, &wrong_index, &sealed.payload)
                .unwrap_err()
                .code,
            ErrorCode::BrickAuth
        );

        assert_eq!(
            open_brick(&dek, &sealed.header, &sealed.payload[..4111])
                .unwrap_err()
                .code,
            ErrorCode::BrickHeader
        );
    }

    #[test]
    fn parity_bricks_rejected_by_aead_brick_helpers() {
        let dek = dek_pw();
        assert_eq!(
            seal_brick(&dek, 0, BRICK_FLAG_PARITY, &[0u8; 4096])
                .unwrap_err()
                .code,
            ErrorCode::Arg
        );
        let header = BrickHeader {
            brick_index: 0,
            stored_len: 4096,
            flags: BRICK_FLAG_PARITY,
            reserved: 0,
        };
        assert_eq!(
            open_brick(&dek, &header, &[0u8; 4096]).unwrap_err().code,
            ErrorCode::BrickHeader
        );
    }
}
