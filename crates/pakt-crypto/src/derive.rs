//! HKDF-SHA-256 key derivation (M0 v0.4 §2.3).
//!
//! Subkeys are derived with HKDF-Expand using the 32-byte DEK directly as PRK.
//! KeySlot KEKs use full HKDF-Extract+Expand with a per-slot salt.

use hkdf::Hkdf;
use pakt_spec::consts::{
    LABEL_BRICK, LABEL_CHUNK_ID, LABEL_FEC, LABEL_FILE_HASH, LABEL_KEK, LABEL_RECIPIENT_KEK,
    LABEL_SB_MAC,
};
use pakt_spec::error::{ErrorCode, PaktError};
use sha2::Sha256;

fn arg_err(msg: &'static str) -> PaktError {
    PaktError::new(ErrorCode::Arg, msg)
}

/// HKDF-Expand(PRK, info, 32) with PRK used directly as a 32-byte key.
pub fn hkdf_expand(prk: &[u8; 32], info: &[u8]) -> Result<[u8; 32], PaktError> {
    let hkdf = Hkdf::<Sha256>::from_prk(prk).map_err(|_| arg_err("invalid HKDF PRK"))?;
    let mut out = [0u8; 32];
    hkdf.expand(info, &mut out)
        .map_err(|_| arg_err("HKDF expand failed"))?;
    Ok(out)
}

/// Full HKDF-SHA-256 Extract+Expand with an explicit salt (used for KeySlot KEK).
pub fn hkdf_salted(salt: &[u8], ikm: &[u8], info: &[u8]) -> Result<[u8; 32], PaktError> {
    let hkdf = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut out = [0u8; 32];
    hkdf.expand(info, &mut out)
        .map_err(|_| arg_err("HKDF salted expand failed"))?;
    Ok(out)
}

/// K_brick(i) = HKDF-Expand(DEK, L_BRICK || u64_le(i), 32).
pub fn brick_key(dek: &[u8; 32], brick_index: u64) -> Result<[u8; 32], PaktError> {
    let mut info = [0u8; 21];
    info[..LABEL_BRICK.len()].copy_from_slice(LABEL_BRICK);
    info[LABEL_BRICK.len()..].copy_from_slice(&brick_index.to_le_bytes());
    hkdf_expand(dek, &info)
}

/// K_chunk = HKDF-Expand(DEK, L_CHUNK, 32).
pub fn chunk_key(dek: &[u8; 32]) -> Result<[u8; 32], PaktError> {
    hkdf_expand(dek, LABEL_CHUNK_ID)
}

/// K_fhash = HKDF-Expand(DEK, L_FHASH, 32).
pub fn file_hash_key(dek: &[u8; 32]) -> Result<[u8; 32], PaktError> {
    hkdf_expand(dek, LABEL_FILE_HASH)
}

/// K_sb = HKDF-Expand(DEK, L_SBMAC, 32).
pub fn sb_mac_key(dek: &[u8; 32]) -> Result<[u8; 32], PaktError> {
    hkdf_expand(dek, LABEL_SB_MAC)
}

/// K_fec(s) = HKDF-Expand(DEK, L_FEC || u32_le(stripe_id), 32).
pub fn fec_key(dek: &[u8; 32], stripe_id: u32) -> Result<[u8; 32], PaktError> {
    let mut info = [0u8; 15];
    info[..LABEL_FEC.len()].copy_from_slice(LABEL_FEC);
    info[LABEL_FEC.len()..].copy_from_slice(&stripe_id.to_le_bytes());
    hkdf_expand(dek, &info)
}

/// KeySlot KEK helper: HKDF-SHA-256(salt, ikm, info = L_KEK).
pub fn keyslot_kek(salt: &[u8; 32], ikm: &[u8]) -> Result<[u8; 32], PaktError> {
    hkdf_salted(salt, ikm, LABEL_KEK)
}

/// Recipient KeySlot KEK (spec v0.7 §5.1):
/// `HKDF-SHA-256(salt = 0^32, ikm = ss, info = L_RECIPIENT_KEK || eph_pk || mlkem_ct)`.
pub fn recipient_kek(
    shared_secret: &[u8],
    eph_pk: &[u8; 32],
    mlkem_ct: &[u8; 1088],
) -> Result<[u8; 32], PaktError> {
    if shared_secret.len() != 64 {
        return Err(arg_err("recipient shared secret must be 64 bytes"));
    }
    let mut info = Vec::with_capacity(LABEL_RECIPIENT_KEK.len() + 32 + 1088);
    info.extend_from_slice(LABEL_RECIPIENT_KEK);
    info.extend_from_slice(eph_pk);
    info.extend_from_slice(mlkem_ct);
    hkdf_salted(&[0u8; 32], shared_secret, &info)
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
    fn hkdf_expand_matches_rfc5869_test_case_1_prefix() {
        // RFC 5869 Test Case 1 PRK and info; first 32 bytes of the 42-byte OKM.
        let prk = h("077709362c2e32df0ddc3f0dc47bba63\
             90b6c73bb50f9c3122ec844ad7c2b3e5");
        let info = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
        let okm = hkdf_expand(&prk, &info).expect("hkdf");
        assert_eq!(
            okm,
            h("3cb25f25faacd57a90434f64d0362f2a\
                 2d2d0a90cf1a5a4c5db02d56ecc4c5bf")
        );
    }

    #[test]
    fn v005_keyslot_kek_matches_independent_python() {
        let mut salt = [0u8; 32];
        for (i, b) in salt.iter_mut().enumerate() {
            *b = 0xa0 + i as u8;
        }
        let argon = h("0a49b0e0d1ab047f9242e5ef71b17867b1722108aef6793295d14880612fe8cb");
        assert_eq!(
            keyslot_kek(&salt, &argon).unwrap(),
            h("83db3a9e7a58aea2d7e9f7a36f527900049ab4ac7439d55a532b65e8912b930d")
        );
    }

    #[test]
    fn v004_subkeys_match_independent_python_expected_values() {
        let dek = dek_pw();
        assert_eq!(
            brick_key(&dek, 0).unwrap(),
            h("82692e7fe8cb1e21e552d4d8ff10404ba032ec683985d3b4d4fc059aca7c49e8")
        );
        assert_eq!(
            brick_key(&dek, 1).unwrap(),
            h("730ca681cb356ef7a0d17c2b2ecf1c8aa55ce3397038e08fc716bf439f125751")
        );
        assert_eq!(
            brick_key(&dek, 5).unwrap(),
            h("70bc2607352be2c164d9e0cb513609056902c802b4568d31a4c75b4649eddc44")
        );
        assert_eq!(
            chunk_key(&dek).unwrap(),
            h("d67ed8425c8f1f7bae9099b30908ccbc648feb9076d4c0484cfaa0b03ab99a25")
        );
        assert_eq!(
            file_hash_key(&dek).unwrap(),
            h("87a529d35dcba0bdd6709772e17a79dd475e2604bc506ce71d6163e1edf45261")
        );
        assert_eq!(
            sb_mac_key(&dek).unwrap(),
            h("943b30d5eac6fbb0048eabb75905c1aaae43060f99195d330f257c217d67510f")
        );
        assert_eq!(
            fec_key(&dek, 0).unwrap(),
            h("f8f1a82f2c4c12a94ffce2299e1c339d1547b17895abd3db4e7c577c563af43d")
        );
    }
}
