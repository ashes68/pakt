//! BLAKE3 wrappers and superblock MAC helper.

use crate::derive;
use pakt_spec::consts::SUPERBLOCK_MAC_COVERED_LEN;
use pakt_spec::error::{ErrorCode, PaktError};

pub fn blake3_hash(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

pub fn keyed_hash(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    *blake3::keyed_hash(key, data).as_bytes()
}

/// Incremental keyed BLAKE3 used for streaming file content-hash checks.
pub struct KeyedHasher(blake3::Hasher);

impl KeyedHasher {
    pub fn new(key: &[u8; 32]) -> Self {
        Self(blake3::Hasher::new_keyed(key))
    }

    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    pub fn finalize(self) -> [u8; 32] {
        *self.0.finalize().as_bytes()
    }
}

/// BLAKE3 `derive_key(context, material)` with the context length guard
/// required by the BLAKE3 API (contexts must be 64 bytes or fewer).
pub fn derive_key(context: &str, material: &[u8]) -> Result<[u8; 32], PaktError> {
    if context.len() > 64 {
        return Err(PaktError::new(
            ErrorCode::Arg,
            "BLAKE3 derive_key context exceeds 64 bytes",
        ));
    }
    Ok(blake3::derive_key(context, material))
}

/// `sb_mac = BLAKE3.keyed(K_sb, SB[0..240])`.
pub fn sb_mac(dek: &[u8; 32], superblock_prefix: &[u8]) -> Result<[u8; 32], PaktError> {
    if superblock_prefix.len() != SUPERBLOCK_MAC_COVERED_LEN {
        return Err(PaktError::new(
            ErrorCode::Format,
            "sb_mac input must be exactly SB[0..240]",
        ));
    }
    let mut key = derive::sb_mac_key(dek)?;
    let mac = keyed_hash(&key, superblock_prefix);
    zeroize::Zeroize::zeroize(&mut key);
    Ok(mac)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blake3_empty_hash_matches_official_vector() {
        assert_eq!(
            blake3_hash(b""),
            [
                0xaf, 0x13, 0x49, 0xb9, 0xf5, 0xf9, 0xa1, 0xa6, 0xa0, 0x40, 0x4d, 0xea, 0x36, 0xdc,
                0xc9, 0x49, 0x9b, 0xcb, 0x25, 0xc9, 0xad, 0xc1, 0x12, 0xb7, 0xcc, 0x9a, 0x93, 0xca,
                0xe4, 0x1f, 0x32, 0x62
            ]
        );
    }

    #[test]
    fn keyed_and_derive_key_are_deterministic_and_context_bounded() {
        let key = [0x42u8; 32];
        assert_eq!(keyed_hash(&key, b"hello"), keyed_hash(&key, b"hello"));
        let mut incremental = KeyedHasher::new(&key);
        incremental.update(b"hel");
        incremental.update(b"lo");
        assert_eq!(incremental.finalize(), keyed_hash(&key, b"hello"));
        assert_ne!(
            keyed_hash(&key, b"hello"),
            keyed_hash(&[0x43; 32], b"hello")
        );

        let a = derive_key("pakt/file-hash/v1", b"hello").expect("derive");
        let b = derive_key("pakt/file-hash/v1", b"hello").expect("derive");
        assert_eq!(a, b);
        assert_ne!(a, derive_key("pakt/other/v1", b"hello").unwrap());

        let long_context = "x".repeat(65);
        assert_eq!(
            derive_key(&long_context, b"hello").unwrap_err().code,
            ErrorCode::Arg
        );
    }

    #[test]
    fn sb_mac_requires_exact_240_byte_prefix() {
        let dek = [0x11u8; 32];
        let mut prefix = [0u8; SUPERBLOCK_MAC_COVERED_LEN];
        prefix[0] = 1;
        let mac = sb_mac(&dek, &prefix).expect("sb_mac");
        assert_eq!(mac.len(), 32);
        assert_eq!(sb_mac(&dek, &prefix).unwrap(), mac);
        assert_eq!(
            sb_mac(&dek, &prefix[..239]).unwrap_err().code,
            ErrorCode::Format
        );
    }
}
