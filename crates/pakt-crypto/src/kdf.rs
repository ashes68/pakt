//! Argon2id with PAKT-1 range validation (M0 v0.4 §2.1).
//!
//! Parameters must satisfy the frozen PAKT-1 bounds before entering the
//! `argon2` crate, so every bad range maps deterministically to `E_KDF_RANGE`.

use argon2::{Algorithm, Argon2, Params, Version};
use pakt_spec::consts::{
    ARGON2_M_KIB_MAX, ARGON2_M_KIB_MIN, ARGON2_OUTPUT_LEN, ARGON2_P_MAX, ARGON2_P_MIN,
    ARGON2_T_MAX, ARGON2_T_MIN, ARGON2_VERSION,
};
use pakt_spec::error::{ErrorCode, PaktError};

fn kdf_range_err(msg: &'static str) -> PaktError {
    PaktError::new(ErrorCode::KdfRange, msg)
}

pub fn validate_params(m_kib: u32, t: u32, p: u8) -> Result<(), PaktError> {
    if !(ARGON2_M_KIB_MIN..=ARGON2_M_KIB_MAX).contains(&m_kib) {
        return Err(kdf_range_err("argon2_m_kib out of range"));
    }
    if !(ARGON2_T_MIN..=ARGON2_T_MAX).contains(&t) {
        return Err(kdf_range_err("argon2_t out of range"));
    }
    if !(ARGON2_P_MIN..=ARGON2_P_MAX).contains(&p) {
        return Err(kdf_range_err("argon2_p out of range"));
    }
    Ok(())
}

/// Argon2id(password, 32 B salt, m_kib, t, p) -> 32 B output.
/// Version is fixed to 0x13 per PAKT-1.
pub fn argon2id(
    password: &[u8],
    salt: &[u8; 32],
    m_kib: u32,
    t: u32,
    p: u8,
) -> Result<[u8; ARGON2_OUTPUT_LEN], PaktError> {
    validate_params(m_kib, t, p)?;
    if ARGON2_VERSION != 0x13 {
        return Err(kdf_range_err("unexpected Argon2 version constant"));
    }
    let params = Params::new(m_kib, t, u32::from(p), Some(ARGON2_OUTPUT_LEN))
        .map_err(|_| kdf_range_err("invalid Argon2 params"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; ARGON2_OUTPUT_LEN];
    argon
        .hash_password_into(password, salt, &mut out)
        .map_err(|_| kdf_range_err("Argon2id hash failed"))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use argon2::{AssociatedData, ParamsBuilder};

    fn h(s: &str) -> [u8; 32] {
        let v = hex::decode(s).expect("valid hex");
        let mut out = [0u8; 32];
        out.copy_from_slice(&v);
        out
    }

    #[test]
    fn argon2id_matches_rfc9106_official_test_vector() {
        // RFC 9106 §5.3: Argon2id v0x13, p=4, T=32, m=32 KiB, t=3,
        // password=0x01*32, salt=0x02*16, secret=0x03*8, AD=0x04*12.
        let data = AssociatedData::new(&[0x04u8; 12]).expect("AD len ok");
        let params = ParamsBuilder::new()
            .m_cost(32)
            .t_cost(3)
            .p_cost(4)
            .output_len(32)
            .data(data)
            .build()
            .expect("valid RFC params");
        let argon =
            Argon2::new_with_secret(&[0x03u8; 8], Algorithm::Argon2id, Version::V0x13, params)
                .expect("secret len ok");
        let mut out = [0u8; 32];
        argon
            .hash_password_into(&[0x01u8; 32], &[0x02u8; 16], &mut out)
            .expect("argon2id hash");
        assert_eq!(
            out,
            h("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")
        );
    }

    #[test]
    fn argon2id_pakt_vector_matches_independent_python() {
        // V0.05(b): password="pakt-test-password", salt_vec=a0..bf, m=65536,t=2,p=1.
        let mut salt = [0u8; 32];
        for (i, b) in salt.iter_mut().enumerate() {
            *b = 0xa0 + i as u8;
        }
        let out = argon2id(b"pakt-test-password", &salt, 65_536, 2, 1).unwrap();
        assert_eq!(
            out,
            h("0a49b0e0d1ab047f9242e5ef71b17867b1722108aef6793295d14880612fe8cb")
        );
    }

    #[test]
    fn argon2_range_validation_rejects_out_of_range() {
        let salt = [0xa0u8; 32];
        for (m, t, p) in [
            (65_535, 2, 1),
            (4_194_305, 2, 1),
            (65_536, 1, 1),
            (65_536, 17, 1),
            (65_536, 2, 0),
            (65_536, 2, 17),
        ] {
            assert_eq!(
                argon2id(b"pw", &salt, m, t, p).unwrap_err().code,
                ErrorCode::KdfRange,
                "m={m} t={t} p={p}"
            );
        }
    }

    #[test]
    fn argon2id_minimum_params_are_deterministic_and_password_sensitive() {
        let salt = [0xa0u8; 32];
        let out1 = argon2id(b"pakt-test-password", &salt, 65_536, 2, 1).unwrap();
        let out2 = argon2id(b"pakt-test-password", &salt, 65_536, 2, 1).unwrap();
        let out3 = argon2id(b"wrong-password", &salt, 65_536, 2, 1).unwrap();
        assert_eq!(out1, out2);
        assert_ne!(out1, out3);
        assert_ne!(out1, [0u8; 32]);
    }
}
