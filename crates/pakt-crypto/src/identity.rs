//! Recipient identity keys (`PAKTKEY1`) and bech32 public keys (M2-S2).
//!
//! Byte layouts are frozen in `docs/Pakt-M2-勘误-v0.2.md` E-M2-06 and spec
//! v0.7 §5.1. The private file carries the complete FIPS 203 expanded ML-KEM-768
//! decapsulation key (2400 B), not just the 64 B seed.

use bech32::Variant;
use ml_kem::ml_kem_768::{DecapsulationKey, EncapsulationKey};
#[allow(deprecated)]
use ml_kem::{
    Ciphertext, Decapsulate, ExpandedDecapsulationKey, ExpandedKeyEncoding, KeyExport, MlKem768,
    Seed, SharedKey, B32,
};
use pakt_spec::error::{ErrorCode, PaktError};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::Zeroizing;

pub const PAKTKEY1_MAGIC: [u8; 8] = *b"PAKTKEY1";
pub const PAKTKEY1_VERSION: u16 = 1;
pub const PAKTKEY1_KIND_X25519_MLKEM768: u16 = 1;
pub const X25519_KEY_LEN: usize = 32;
pub const MLKEM768_PUBLIC_KEY_LEN: usize = 1184;
pub const MLKEM768_SECRET_KEY_LEN: usize = 2400;
pub const MLKEM768_CIPHERTEXT_LEN: usize = 1088;
pub const PUBLIC_KEY_LEN: usize = X25519_KEY_LEN + MLKEM768_PUBLIC_KEY_LEN;
pub const PAKTKEY1_LEN: usize = 8 + 2 + 2 + 4 + X25519_KEY_LEN + MLKEM768_SECRET_KEY_LEN;
pub const RECIPIENT_HRP: &str = "pakt";
/// bech32 text length for a 1216 B public key: 4 (hrp) + 1 ('1') + 1946 (data) + 6 (checksum).
pub const PUBLIC_KEY_BECH32_LEN: usize = 1957;

fn format_err(msg: &'static str) -> PaktError {
    PaktError::new(ErrorCode::Format, msg)
}

fn arg_err(msg: &'static str) -> PaktError {
    PaktError::new(ErrorCode::Arg, msg)
}

fn mlkem_pk_bytes(public_key: &[u8; PUBLIC_KEY_LEN]) -> &[u8] {
    &public_key[X25519_KEY_LEN..]
}

fn mlkem_dk_array(bytes: &[u8]) -> Result<ExpandedDecapsulationKey<MlKem768>, PaktError> {
    ExpandedDecapsulationKey::<MlKem768>::try_from(bytes)
        .map_err(|_| format_err("invalid ML-KEM-768 expanded private key"))
}

/// Recipient identity holding both private halves in zeroizing buffers.
pub struct Identity {
    x25519_sk: Zeroizing<[u8; X25519_KEY_LEN]>,
    mlkem_dk: Zeroizing<[u8; MLKEM768_SECRET_KEY_LEN]>,
}

impl core::fmt::Debug for Identity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Identity")
            .field(
                "public_key",
                &hex_prefix(&self.public_key_bytes().unwrap_or([0u8; PUBLIC_KEY_LEN])),
            )
            .finish_non_exhaustive()
    }
}

fn hex_prefix(bytes: &[u8; PUBLIC_KEY_LEN]) -> String {
    let mut out = String::with_capacity(16);
    for byte in &bytes[..8] {
        use core::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[allow(deprecated)]
fn decapsulation_key(
    mlkem_dk: &[u8; MLKEM768_SECRET_KEY_LEN],
) -> Result<DecapsulationKey, PaktError> {
    let expanded = mlkem_dk_array(mlkem_dk)?;
    DecapsulationKey::from_expanded(&expanded)
        .map_err(|_| format_err("invalid ML-KEM-768 expanded private key"))
}

impl Identity {
    /// Deterministically expand the 32 B X25519 secret and 64 B ML-KEM seed
    /// (`d || z`) per FIPS 203. Intended for key generation, vectors and tests;
    /// production callers must draw both inputs from an OS CSPRNG.
    pub fn from_seeds(
        x25519_sk: &[u8; X25519_KEY_LEN],
        mlkem_seed: &[u8; 64],
    ) -> Result<Self, PaktError> {
        let dk = DecapsulationKey::from_seed(Seed::from(*mlkem_seed));
        #[allow(deprecated)]
        let expanded = dk.to_expanded_bytes();
        let mut mlkem_dk = Zeroizing::new([0u8; MLKEM768_SECRET_KEY_LEN]);
        mlkem_dk.copy_from_slice(expanded.as_slice());
        // Round-trip validation mirrors decode_file_bytes and catches any
        // accidental representation mismatch at construction time.
        let _ = decapsulation_key(&mlkem_dk)?;
        Ok(Self {
            x25519_sk: Zeroizing::new(*x25519_sk),
            mlkem_dk,
        })
    }

    /// Parse a `PAKTKEY1` 2448 B private key file.
    pub fn from_file_bytes(bytes: &[u8]) -> Result<Self, PaktError> {
        if bytes.len() != PAKTKEY1_LEN {
            return Err(format_err("PAKTKEY1 must be exactly 2448 bytes"));
        }
        if bytes[0..8] != PAKTKEY1_MAGIC {
            return Err(PaktError::new(ErrorCode::Magic, "PAKTKEY1 magic mismatch"));
        }
        let version = u16::from_le_bytes([bytes[8], bytes[9]]);
        if version != PAKTKEY1_VERSION {
            return Err(PaktError::new(
                ErrorCode::Version,
                "PAKTKEY1 version unsupported",
            ));
        }
        let kind = u16::from_le_bytes([bytes[10], bytes[11]]);
        if kind != PAKTKEY1_KIND_X25519_MLKEM768 {
            return Err(format_err("PAKTKEY1 kind must be 1 (X25519 + ML-KEM-768)"));
        }
        if bytes[12..16] != [0u8; 4] {
            return Err(format_err("PAKTKEY1 reserved field must be zero"));
        }
        let mut x25519_sk = [0u8; X25519_KEY_LEN];
        x25519_sk.copy_from_slice(&bytes[16..48]);
        let mut mlkem_dk = Zeroizing::new([0u8; MLKEM768_SECRET_KEY_LEN]);
        mlkem_dk.copy_from_slice(&bytes[48..PAKTKEY1_LEN]);
        // Validate the expanded key and its H(ek) consistency.
        let _ = decapsulation_key(&mlkem_dk)?;
        Ok(Self {
            x25519_sk: Zeroizing::new(x25519_sk),
            mlkem_dk,
        })
    }

    /// Serialize to the frozen 2448 B `PAKTKEY1` layout.
    pub fn to_file_bytes(&self) -> Zeroizing<[u8; PAKTKEY1_LEN]> {
        let mut out = Zeroizing::new([0u8; PAKTKEY1_LEN]);
        out[0..8].copy_from_slice(&PAKTKEY1_MAGIC);
        out[8..10].copy_from_slice(&PAKTKEY1_VERSION.to_le_bytes());
        out[10..12].copy_from_slice(&PAKTKEY1_KIND_X25519_MLKEM768.to_le_bytes());
        out[12..16].copy_from_slice(&[0u8; 4]);
        out[16..48].copy_from_slice(&self.x25519_sk[..]);
        out[48..PAKTKEY1_LEN].copy_from_slice(&self.mlkem_dk[..]);
        out
    }

    /// X25519 public key (32 B).
    pub fn x25519_public_key(&self) -> [u8; X25519_KEY_LEN] {
        let secret = StaticSecret::from(*self.x25519_sk);
        X25519PublicKey::from(&secret).to_bytes()
    }

    /// Mixed public key = X25519 pk (32 B) || ML-KEM-768 pk (1184 B).
    pub fn public_key_bytes(&self) -> Result<[u8; PUBLIC_KEY_LEN], PaktError> {
        let dk = decapsulation_key(&self.mlkem_dk)?;
        let ek = dk.encapsulation_key().to_bytes();
        let mut out = [0u8; PUBLIC_KEY_LEN];
        out[..X25519_KEY_LEN].copy_from_slice(&self.x25519_public_key());
        out[X25519_KEY_LEN..].copy_from_slice(ek.as_slice());
        Ok(out)
    }

    /// Lowercase standard bech32 (`pakt1...`) public key.
    pub fn public_key_bech32(&self) -> Result<String, PaktError> {
        encode_public_key_bech32(&self.public_key_bytes()?)
    }

    /// Validate/parse the stored expanded decapsulation key for decapsulation.
    #[allow(deprecated)]
    pub(crate) fn mlkem_decapsulation_key(&self) -> Result<DecapsulationKey, PaktError> {
        decapsulation_key(&self.mlkem_dk)
    }

    /// X25519 static secret for Diffie-Hellman decapsulation.
    pub(crate) fn x25519_secret(&self) -> StaticSecret {
        StaticSecret::from(*self.x25519_sk)
    }
}

/// Encode a 1216 B mixed public key as lowercase standard bech32 (HRP `pakt`).
pub fn encode_public_key_bech32(public_key: &[u8; PUBLIC_KEY_LEN]) -> Result<String, PaktError> {
    let bytes = bech32::convert_bits(public_key, 8, 5, true)
        .map_err(|_| arg_err("failed to convert public key to bech32"))?;
    let data = bytes
        .iter()
        .map(|&value| bech32::u5::try_from_u8(value))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| arg_err("failed to convert public key to bech32"))?;
    let encoded = bech32::encode(RECIPIENT_HRP, data, Variant::Bech32)
        .map_err(|_| arg_err("failed to encode recipient bech32"))?;
    if encoded.len() != PUBLIC_KEY_BECH32_LEN {
        return Err(arg_err("recipient bech32 has unexpected length"));
    }
    Ok(encoded)
}

/// Decode a lowercase standard bech32 `pakt1...` public key into 1216 B.
/// Uppercase/mixed-case input, wrong HRP, bech32m, bad checksum, wrong length
/// and non-canonical padding all map to `E_ARG`.
pub fn decode_public_key_bech32(text: &str) -> Result<[u8; PUBLIC_KEY_LEN], PaktError> {
    if text.is_empty() || text.len() != PUBLIC_KEY_BECH32_LEN {
        return Err(arg_err("recipient bech32 has unexpected length"));
    }
    if text != text.to_ascii_lowercase() {
        return Err(arg_err("recipient bech32 must be lowercase"));
    }
    let (hrp, data, variant) =
        bech32::decode(text).map_err(|_| arg_err("invalid recipient bech32"))?;
    if hrp != RECIPIENT_HRP || variant != Variant::Bech32 {
        return Err(arg_err(
            "recipient bech32 must use HRP pakt and standard bech32",
        ));
    }
    let bytes = bech32::convert_bits(&data, 5, 8, false)
        .map_err(|_| arg_err("invalid recipient bech32 padding"))?;
    if bytes.len() != PUBLIC_KEY_LEN {
        return Err(arg_err("recipient public key must decode to 1216 bytes"));
    }
    let mut out = [0u8; PUBLIC_KEY_LEN];
    out.copy_from_slice(&bytes);
    // Reject non-canonical padding by requiring byte-for-byte re-encode equality.
    if encode_public_key_bech32(&out)? != text {
        return Err(arg_err("recipient bech32 is not canonical"));
    }
    Ok(out)
}

/// Deterministic encapsulation fixture helper used by recipient slot vectors.
pub(crate) fn encapsulate_deterministic(
    public_key: &[u8; PUBLIC_KEY_LEN],
    randomness: &[u8; 32],
) -> Result<([u8; MLKEM768_CIPHERTEXT_LEN], SharedKey), PaktError> {
    let pk_array = ml_kem::array::Array::try_from(mlkem_pk_bytes(public_key))
        .map_err(|_| arg_err("invalid ML-KEM-768 public key"))?;
    let ek =
        EncapsulationKey::new(&pk_array).map_err(|_| arg_err("invalid ML-KEM-768 public key"))?;
    let (ct, shared) = ek.encapsulate_deterministic(&B32::from(*randomness));
    let mut ct_bytes = [0u8; MLKEM768_CIPHERTEXT_LEN];
    ct_bytes.copy_from_slice(ct.as_slice());
    Ok((ct_bytes, shared))
}

/// Decapsulate an ML-KEM-768 ciphertext using the identity's expanded key.
pub(crate) fn decapsulate_deterministic(
    identity: &Identity,
    ciphertext: &[u8],
) -> Result<SharedKey, PaktError> {
    let ct = Ciphertext::<MlKem768>::try_from(ciphertext)
        .map_err(|_| format_err("invalid ML-KEM-768 ciphertext"))?;
    let dk = identity.mlkem_decapsulation_key()?;
    Ok(dk.decapsulate(&ct))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed_a() -> ([u8; 32], [u8; 64]) {
        let mut x = [0u8; 32];
        let mut m = [0u8; 64];
        for (i, b) in x.iter_mut().enumerate() {
            *b = 0x10 + i as u8;
        }
        for (i, b) in m.iter_mut().enumerate() {
            *b = 0x80 + i as u8;
        }
        (x, m)
    }

    #[test]
    fn paktkey1_layout_roundtrip_and_public_key_bech32() {
        let (x, m) = seed_a();
        let id = Identity::from_seeds(&x, &m).unwrap();
        let file = id.to_file_bytes();
        assert_eq!(file.len(), PAKTKEY1_LEN);
        assert_eq!(&file[0..8], b"PAKTKEY1");
        assert_eq!(&file[8..10], &[1, 0]);
        assert_eq!(&file[10..12], &[1, 0]);
        assert_eq!(&file[12..16], &[0, 0, 0, 0]);
        assert_eq!(&file[16..48], &x);
        assert_ne!(&file[48..56], &[0u8; 8]);

        let parsed = Identity::from_file_bytes(&file[..]).unwrap();
        assert_eq!(
            parsed.public_key_bytes().unwrap(),
            id.public_key_bytes().unwrap()
        );
        let pk = id.public_key_bytes().unwrap();
        assert_eq!(pk.len(), PUBLIC_KEY_LEN);
        let text = encode_public_key_bech32(&pk).unwrap();
        assert_eq!(text.len(), PUBLIC_KEY_BECH32_LEN);
        assert!(text.starts_with("pakt1"));
        assert!(text
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()));
        assert_eq!(decode_public_key_bech32(&text).unwrap(), pk);
    }

    #[test]
    fn paktkey1_rejects_bad_magic_version_kind_reserved_length_and_dk() {
        let (x, m) = seed_a();
        let id = Identity::from_seeds(&x, &m).unwrap();
        let file = *id.to_file_bytes();

        assert_eq!(
            Identity::from_file_bytes(&file[..PAKTKEY1_LEN - 1])
                .unwrap_err()
                .code,
            ErrorCode::Format
        );
        let mut bad = file;
        bad[0] = b'X';
        assert_eq!(
            Identity::from_file_bytes(&bad).unwrap_err().code,
            ErrorCode::Magic
        );
        let mut bad = file;
        bad[8] = 2;
        assert_eq!(
            Identity::from_file_bytes(&bad).unwrap_err().code,
            ErrorCode::Version
        );
        let mut bad = file;
        bad[10] = 2;
        assert_eq!(
            Identity::from_file_bytes(&bad).unwrap_err().code,
            ErrorCode::Format
        );
        let mut bad = file;
        bad[12] = 1;
        assert_eq!(
            Identity::from_file_bytes(&bad).unwrap_err().code,
            ErrorCode::Format
        );
        // Flipping a byte in the stored H(ek) region must fail expanded-key validation.
        let mut bad = file;
        bad[48 + 1152 + 1184] ^= 0x01;
        assert_eq!(
            Identity::from_file_bytes(&bad).unwrap_err().code,
            ErrorCode::Format
        );
    }

    #[test]
    fn bech32_rejects_bad_checksum_case_hrp_length_and_variant() {
        let (x, m) = seed_a();
        let text = Identity::from_seeds(&x, &m)
            .unwrap()
            .public_key_bech32()
            .unwrap();
        let mut chars: Vec<char> = text.chars().collect();
        let last = chars.len() - 1;
        chars[last] = if chars[last] == 'q' { 'p' } else { 'q' };
        let bad_checksum: String = chars.into_iter().collect();
        assert_eq!(
            decode_public_key_bech32(&bad_checksum).unwrap_err().code,
            ErrorCode::Arg
        );
        let upper = text.to_ascii_uppercase();
        assert_eq!(
            decode_public_key_bech32(&upper).unwrap_err().code,
            ErrorCode::Arg
        );
        let mut mixed = text.chars().collect::<Vec<_>>();
        mixed[0] = 'P';
        let mixed: String = mixed.into_iter().collect();
        assert_eq!(
            decode_public_key_bech32(&mixed).unwrap_err().code,
            ErrorCode::Arg
        );
        assert_eq!(
            decode_public_key_bech32("other1qqqq").unwrap_err().code,
            ErrorCode::Arg
        );
        assert_eq!(
            decode_public_key_bech32(&text[..text.len() - 1])
                .unwrap_err()
                .code,
            ErrorCode::Arg
        );
        let truncated_data = &text[..text.rfind('1').unwrap() + 1];
        assert_eq!(
            decode_public_key_bech32(truncated_data).unwrap_err().code,
            ErrorCode::Arg
        );

        // Same payload/HRP with bech32m checksum must be rejected.
        let data = bech32::convert_bits(
            &Identity::from_seeds(&x, &m)
                .unwrap()
                .public_key_bytes()
                .unwrap(),
            8,
            5,
            true,
        )
        .unwrap()
        .iter()
        .map(|&value| bech32::u5::try_from_u8(value).unwrap())
        .collect::<Vec<_>>();
        let bech32m = bech32::encode(RECIPIENT_HRP, data, Variant::Bech32m).unwrap();
        assert_eq!(bech32m.len(), PUBLIC_KEY_BECH32_LEN);
        assert_eq!(
            decode_public_key_bech32(&bech32m).unwrap_err().code,
            ErrorCode::Arg
        );
    }

    #[test]
    fn deterministic_mlkem_encapsulation_roundtrips_for_fixture_seeds() {
        let (x, m) = seed_a();
        let id = Identity::from_seeds(&x, &m).unwrap();
        let pk = id.public_key_bytes().unwrap();
        let (ct1, ss1) = encapsulate_deterministic(&pk, &[7u8; 32]).unwrap();
        let (ct2, ss2) = encapsulate_deterministic(&pk, &[7u8; 32]).unwrap();
        assert_eq!(ct1, ct2);
        assert_eq!(ss1.as_slice(), ss2.as_slice());
        let got = decapsulate_deterministic(&id, &ct1).unwrap();
        assert_eq!(got.as_slice(), ss1.as_slice());
    }
}
