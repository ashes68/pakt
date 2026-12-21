//! KeySlot wrapping/unwrapping (M0 v0.4 §2.4).
//!
//! Plain slots carry no payload and imply the all-zero DEK; password,
//! password+keyfile and keyfile slots wrap the 32 B DEK with
//! XChaCha20-Poly1305 (nonce zero, AAD = slot AAD, payload = 48 B).

use crate::{aead, derive, hash, kdf};
use pakt_spec::consts::{SlotKind, MAX_SLOT_LEN};
use pakt_spec::error::{ErrorCode, PaktError};
use pakt_spec::keyslot::{KeySlot, KEYSLOT_SALT_LEN};
use zeroize::Zeroize;

const KEYFILE_CONTEXT: &str = "pakt/keyfile/v1";
const WRAPPED_DEK_PAYLOAD_LEN: usize = 48;

#[derive(Clone, Copy)]
pub enum SlotSecret<'a> {
    Plain,
    Password(&'a str),
    PasswordKeyfile {
        password: &'a str,
        keyfile: &'a [u8],
    },
    Keyfile(&'a [u8]),
}

/// Argon2id parameters recorded in a password KeySlot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    pub m_kib: u32,
    pub t: u32,
    pub p: u8,
}

fn format_err(msg: &'static str) -> PaktError {
    PaktError::new(ErrorCode::Format, msg)
}

fn arg_err(msg: &'static str) -> PaktError {
    PaktError::new(ErrorCode::Arg, msg)
}

fn suite_err() -> PaktError {
    PaktError::new(
        ErrorCode::SuiteUnsupported,
        "only XChaCha20-Poly1305 keyslot wrapping is implemented in M0",
    )
}

fn encode_slot(slot: &KeySlot<'_>) -> Result<Vec<u8>, PaktError> {
    let len = slot.slot_len();
    if len > MAX_SLOT_LEN {
        return Err(format_err("keyslot exceeds 2048 bytes"));
    }
    let mut out = vec![0u8; len];
    let written = slot.encode(&mut out)?;
    out.truncate(written);
    Ok(out)
}

/// Build a kind-0 plaintext KeySlot record (no DEK payload).
pub fn wrap_plain_slot(label: &str) -> Result<Vec<u8>, PaktError> {
    let slot = KeySlot {
        slot_kind: SlotKind::Plain,
        kdf_id: 0,
        wrap_id: 0,
        kdf_flags: 0,
        argon2_m_kib: 0,
        argon2_t: 0,
        argon2_p: 0,
        salt: [0u8; KEYSLOT_SALT_LEN],
        label,
        payload: &[],
    };
    encode_slot(&slot)
}

fn wrap_encrypted_slot(
    kind: SlotKind,
    dek: &[u8; 32],
    label: &str,
    salt: [u8; KEYSLOT_SALT_LEN],
    params: Argon2Params,
    password: Option<&str>,
    keyfile: Option<&[u8]>,
) -> Result<Vec<u8>, PaktError> {
    let Argon2Params { m_kib, t, p } = params;
    let (kdf_id, slot_m, slot_t, slot_p) = match kind {
        SlotKind::Password | SlotKind::PasswordKeyfile => (1, m_kib, t, p),
        SlotKind::Keyfile => (0, 0, 0, 0),
        _ => return Err(arg_err("unsupported encrypted keyslot kind")),
    };

    let mut ikm = [0u8; 64];
    let ikm_len = match kind {
        SlotKind::Password => {
            let pw = password.ok_or_else(|| arg_err("password required"))?;
            let mut argon = kdf::argon2id(pw.as_bytes(), &salt, m_kib, t, p)?;
            ikm[..32].copy_from_slice(&argon);
            argon.zeroize();
            32
        }
        SlotKind::PasswordKeyfile => {
            let pw = password.ok_or_else(|| arg_err("password required"))?;
            let keyfile_bytes = keyfile.ok_or_else(|| arg_err("keyfile required"))?;
            let mut argon = kdf::argon2id(pw.as_bytes(), &salt, m_kib, t, p)?;
            let mut kf = hash::derive_key(KEYFILE_CONTEXT, keyfile_bytes)?;
            ikm[..32].copy_from_slice(&argon);
            ikm[32..64].copy_from_slice(&kf);
            argon.zeroize();
            kf.zeroize();
            64
        }
        SlotKind::Keyfile => {
            let keyfile_bytes = keyfile.ok_or_else(|| arg_err("keyfile required"))?;
            let mut kf = hash::derive_key(KEYFILE_CONTEXT, keyfile_bytes)?;
            ikm[..32].copy_from_slice(&kf);
            kf.zeroize();
            32
        }
        _ => return Err(arg_err("unsupported encrypted keyslot kind")),
    };

    let mut kek = derive::keyslot_kek(&salt, &ikm[..ikm_len])?;
    ikm.zeroize();

    let placeholder = [0u8; WRAPPED_DEK_PAYLOAD_LEN];
    let slot_for_aad = KeySlot {
        slot_kind: kind,
        kdf_id,
        wrap_id: 1,
        kdf_flags: 0,
        argon2_m_kib: slot_m,
        argon2_t: slot_t,
        argon2_p: slot_p,
        salt,
        label,
        payload: &placeholder,
    };
    let aad = slot_for_aad.slot_aad()?;
    let payload = aead::xchacha_seal(&kek, aad.as_bytes(), dek)?;
    kek.zeroize();
    if payload.len() != WRAPPED_DEK_PAYLOAD_LEN {
        return Err(format_err("wrapped DEK payload must be 48 bytes"));
    }

    let slot = KeySlot {
        slot_kind: kind,
        kdf_id,
        wrap_id: 1,
        kdf_flags: 0,
        argon2_m_kib: slot_m,
        argon2_t: slot_t,
        argon2_p: slot_p,
        salt,
        label,
        payload: &payload,
    };
    encode_slot(&slot)
}

pub fn wrap_password_slot(
    dek: &[u8; 32],
    password: &str,
    label: &str,
    salt: [u8; KEYSLOT_SALT_LEN],
    params: Argon2Params,
) -> Result<Vec<u8>, PaktError> {
    wrap_encrypted_slot(
        SlotKind::Password,
        dek,
        label,
        salt,
        params,
        Some(password),
        None,
    )
}

pub fn wrap_password_keyfile_slot(
    dek: &[u8; 32],
    password: &str,
    keyfile: &[u8],
    label: &str,
    salt: [u8; KEYSLOT_SALT_LEN],
    params: Argon2Params,
) -> Result<Vec<u8>, PaktError> {
    wrap_encrypted_slot(
        SlotKind::PasswordKeyfile,
        dek,
        label,
        salt,
        params,
        Some(password),
        Some(keyfile),
    )
}

pub fn wrap_keyfile_slot(
    dek: &[u8; 32],
    keyfile: &[u8],
    label: &str,
    salt: [u8; KEYSLOT_SALT_LEN],
) -> Result<Vec<u8>, PaktError> {
    wrap_encrypted_slot(
        SlotKind::Keyfile,
        dek,
        label,
        salt,
        Argon2Params {
            m_kib: 0,
            t: 0,
            p: 0,
        },
        None,
        Some(keyfile),
    )
}

fn derive_password_kek(slot: &KeySlot<'_>, password: &str) -> Result<[u8; 32], PaktError> {
    if slot.slot_kind != SlotKind::Password {
        return Err(format_err("password secret supplied for non-password slot"));
    }
    let mut argon = kdf::argon2id(
        password.as_bytes(),
        &slot.salt,
        slot.argon2_m_kib,
        slot.argon2_t,
        slot.argon2_p,
    )?;
    let kek = derive::keyslot_kek(&slot.salt, &argon);
    argon.zeroize();
    kek
}

fn derive_password_keyfile_kek(
    slot: &KeySlot<'_>,
    password: &str,
    keyfile: &[u8],
) -> Result<[u8; 32], PaktError> {
    if slot.slot_kind != SlotKind::PasswordKeyfile {
        return Err(format_err(
            "password+keyfile secret supplied for another slot kind",
        ));
    }
    let mut argon = kdf::argon2id(
        password.as_bytes(),
        &slot.salt,
        slot.argon2_m_kib,
        slot.argon2_t,
        slot.argon2_p,
    )?;
    let mut kf = hash::derive_key(KEYFILE_CONTEXT, keyfile)?;
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(&argon);
    ikm[32..64].copy_from_slice(&kf);
    argon.zeroize();
    kf.zeroize();
    let kek = derive::keyslot_kek(&slot.salt, &ikm);
    ikm.zeroize();
    kek
}

fn derive_keyfile_kek(slot: &KeySlot<'_>, keyfile: &[u8]) -> Result<[u8; 32], PaktError> {
    if slot.slot_kind != SlotKind::Keyfile {
        return Err(format_err("keyfile secret supplied for non-keyfile slot"));
    }
    let mut kf = hash::derive_key(KEYFILE_CONTEXT, keyfile)?;
    let kek = derive::keyslot_kek(&slot.salt, &kf);
    kf.zeroize();
    kek
}

fn finish_unlock(opened: Option<Vec<u8>>) -> Result<[u8; 32], PaktError> {
    match opened {
        Some(mut plaintext) if plaintext.len() == 32 => {
            let mut dek = [0u8; 32];
            dek.copy_from_slice(&plaintext);
            plaintext.zeroize();
            Ok(dek)
        }
        _ => Err(PaktError::new(
            ErrorCode::UnlockFailed,
            "keyslot unlock failed",
        )),
    }
}

/// Unwrap a KeySlot and return the 32-byte DEK.
/// Wrong password/keyfile and tampered slots all map to `E_UNLOCK_FAILED`.
pub fn unwrap_slot(slot: &KeySlot<'_>, secret: SlotSecret<'_>) -> Result<[u8; 32], PaktError> {
    let aad = slot.slot_aad()?;
    if slot.slot_kind == SlotKind::Plain {
        return match secret {
            SlotSecret::Plain => Ok([0u8; 32]),
            _ => Err(format_err("non-plain secret supplied for plain slot")),
        };
    }
    if slot.wrap_id != 1 {
        return Err(suite_err());
    }
    let mut kek = match (slot.slot_kind, secret) {
        (SlotKind::Password, SlotSecret::Password(pw)) => derive_password_kek(slot, pw)?,
        (SlotKind::PasswordKeyfile, SlotSecret::PasswordKeyfile { password, keyfile }) => {
            derive_password_keyfile_kek(slot, password, keyfile)?
        }
        (SlotKind::Keyfile, SlotSecret::Keyfile(keyfile)) => derive_keyfile_kek(slot, keyfile)?,
        (SlotKind::Recipient, _) => {
            return Err(suite_err());
        }
        _ => return Err(format_err("keyslot kind does not match supplied secret")),
    };
    let opened = aead::xchacha_open(&kek, aad.as_bytes(), slot.payload)?;
    kek.zeroize();
    finish_unlock(opened)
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

    fn salt_vec() -> [u8; 32] {
        let mut salt = [0u8; 32];
        for (i, b) in salt.iter_mut().enumerate() {
            *b = 0xa0 + i as u8;
        }
        salt
    }

    fn hx(s: &str) -> Vec<u8> {
        hex::decode(s).expect("valid hex")
    }

    fn test_params() -> Argon2Params {
        Argon2Params {
            m_kib: 65_536,
            t: 2,
            p: 1,
        }
    }

    #[test]
    fn v006_vectors_match_independent_python_expected_bytes() {
        let dek = dek_pw();
        let salt = salt_vec();
        let keyfile = b"pakt-test-keyfile";

        let plain = wrap_plain_slot("plain").unwrap();
        assert_eq!(
            hex::encode(&plain),
            "3f00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000500706c61696e0000"
        );
        let (plain_slot, _) = KeySlot::decode(&plain).unwrap();
        assert_eq!(
            hex::encode(plain_slot.slot_aad().unwrap().as_bytes()),
            "70616b742f6b6579736c6f742f76313f00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000500706c61696e0000"
        );
        assert_eq!(
            unwrap_slot(&plain_slot, SlotSecret::Plain).unwrap(),
            [0u8; 32]
        );

        let pw = wrap_password_slot(&dek, "pakt-test-password", "password", salt, test_params())
            .unwrap();
        assert_eq!(
            hex::encode(&pw),
            "72000101010000000100020000000100000000000000a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf080070617373776f72643000f9b8ecd6943be6e9b05600085c0c97dce62c9ec5a04fbc70aa2841deef4cc43ed81eb899660787523d5dfee4a63c1859"
        );
        let (pw_slot, _) = KeySlot::decode(&pw).unwrap();
        assert_eq!(
            hex::encode(pw_slot.slot_aad().unwrap().as_bytes()),
            "70616b742f6b6579736c6f742f763172000101010000000100020000000100000000000000a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf080070617373776f72643000"
        );
        assert_eq!(pw_slot.payload, hx("f9b8ecd6943be6e9b05600085c0c97dce62c9ec5a04fbc70aa2841deef4cc43ed81eb899660787523d5dfee4a63c1859"));
        assert_eq!(
            unwrap_slot(&pw_slot, SlotSecret::Password("pakt-test-password")).unwrap(),
            dek
        );

        let two = wrap_password_keyfile_slot(
            &dek,
            "pakt-test-password",
            keyfile,
            "pw+keyfile",
            salt,
            test_params(),
        )
        .unwrap();
        assert_eq!(
            hex::encode(&two),
            "74000201010000000100020000000100000000000000a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf0a0070772b6b657966696c653000fc260ee64564ff221d2813b669e5e1bdcc453a02faa2d39c2630c1406da28367260fda717ef5a7a75ade30e226b7c953"
        );
        let (two_slot, _) = KeySlot::decode(&two).unwrap();
        assert_eq!(
            hex::encode(two_slot.slot_aad().unwrap().as_bytes()),
            "70616b742f6b6579736c6f742f763174000201010000000100020000000100000000000000a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf0a0070772b6b657966696c653000"
        );
        assert_eq!(two_slot.payload, hx("fc260ee64564ff221d2813b669e5e1bdcc453a02faa2d39c2630c1406da28367260fda717ef5a7a75ade30e226b7c953"));
        assert_eq!(
            unwrap_slot(
                &two_slot,
                SlotSecret::PasswordKeyfile {
                    password: "pakt-test-password",
                    keyfile,
                }
            )
            .unwrap(),
            dek
        );

        // V0.06 fixes salt_vec for the kind-3 vector; production encoders draw a fresh salt.
        let kf = wrap_keyfile_slot(&dek, keyfile, "keyfile", salt).unwrap();
        assert_eq!(
            hex::encode(&kf),
            "71000300010000000000000000000000000000000000a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf07006b657966696c65300005be75769191bc78865a0d808b2905738859888faadf26fdfb82120c7cf908f926d91c929b75db9e8bf8c2a9420d31d1"
        );
        let (kf_slot, _) = KeySlot::decode(&kf).unwrap();
        assert_eq!(
            hex::encode(kf_slot.slot_aad().unwrap().as_bytes()),
            "70616b742f6b6579736c6f742f763171000300010000000000000000000000000000000000a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf07006b657966696c653000"
        );
        assert_eq!(kf_slot.payload, hx("05be75769191bc78865a0d808b2905738859888faadf26fdfb82120c7cf908f926d91c929b75db9e8bf8c2a9420d31d1"));
        assert_eq!(
            unwrap_slot(&kf_slot, SlotSecret::Keyfile(keyfile)).unwrap(),
            dek
        );
    }

    #[test]
    fn plain_slot_wraps_and_unwraps_to_zero_dek() {
        let bytes = wrap_plain_slot("plain").expect("wrap plain");
        assert_eq!(bytes.len(), 63);
        let (slot, used) = KeySlot::decode(&bytes).expect("decode plain");
        assert_eq!(used, 63);
        assert_eq!(unwrap_slot(&slot, SlotSecret::Plain).unwrap(), [0u8; 32]);
        assert_eq!(
            unwrap_slot(&slot, SlotSecret::Password("x"))
                .unwrap_err()
                .code,
            ErrorCode::Format
        );
    }

    #[test]
    fn password_slot_wraps_and_unwraps_round_trip() {
        let dek = dek_pw();
        let bytes = wrap_password_slot(
            &dek,
            "pakt-test-password",
            "password",
            salt_vec(),
            test_params(),
        )
        .expect("wrap password");
        assert_eq!(bytes.len(), 114);
        let (slot, used) = KeySlot::decode(&bytes).expect("decode password");
        assert_eq!(used, 114);
        assert_eq!(slot.slot_kind, SlotKind::Password);
        assert_eq!(slot.wrap_id, 1);

        let unlocked = unwrap_slot(&slot, SlotSecret::Password("pakt-test-password"))
            .expect("unwrap password");
        assert_eq!(unlocked, dek);
    }

    #[test]
    fn wrong_password_and_tampering_fail_unlock() {
        let dek = dek_pw();
        let bytes = wrap_password_slot(
            &dek,
            "pakt-test-password",
            "password",
            salt_vec(),
            test_params(),
        )
        .unwrap();

        let (slot, _) = KeySlot::decode(&bytes).unwrap();
        assert_eq!(
            unwrap_slot(&slot, SlotSecret::Password("wrong-password"))
                .unwrap_err()
                .code,
            ErrorCode::UnlockFailed
        );

        // Flip one payload byte: record remains structurally valid, AEAD fails.
        let mut tampered = bytes.clone();
        tampered[70] ^= 0x01;
        let (bad_slot, _) = KeySlot::decode(&tampered).expect("still valid layout");
        assert_eq!(
            unwrap_slot(&bad_slot, SlotSecret::Password("pakt-test-password"))
                .unwrap_err()
                .code,
            ErrorCode::UnlockFailed
        );

        // Flip label byte in AAD region: KEK derivation still runs, AEAD fails.
        let mut label_tampered = bytes;
        label_tampered[60] ^= 0x01;
        let (bad_label_slot, _) = KeySlot::decode(&label_tampered).expect("still valid layout");
        assert_eq!(
            unwrap_slot(&bad_label_slot, SlotSecret::Password("pakt-test-password"))
                .unwrap_err()
                .code,
            ErrorCode::UnlockFailed
        );
    }

    #[test]
    fn keyfile_and_password_keyfile_slots_round_trip() {
        let dek = dek_pw();
        let keyfile = b"pakt-test-keyfile";

        let kf_bytes = wrap_keyfile_slot(&dek, keyfile, "keyfile", salt_vec()).expect("wrap kf");
        assert_eq!(kf_bytes.len(), 58 + 7 + 48);
        let (kf_slot, _) = KeySlot::decode(&kf_bytes).unwrap();
        assert_eq!(
            unwrap_slot(&kf_slot, SlotSecret::Keyfile(keyfile)).unwrap(),
            dek
        );
        assert_eq!(
            unwrap_slot(&kf_slot, SlotSecret::Keyfile(b"wrong-keyfile"))
                .unwrap_err()
                .code,
            ErrorCode::UnlockFailed
        );

        let two_bytes = wrap_password_keyfile_slot(
            &dek,
            "pakt-test-password",
            keyfile,
            "pw+keyfile",
            salt_vec(),
            test_params(),
        )
        .expect("wrap pw+kf");
        assert_eq!(two_bytes.len(), 58 + 10 + 48);
        let (two_slot, _) = KeySlot::decode(&two_bytes).unwrap();
        assert_eq!(
            unwrap_slot(
                &two_slot,
                SlotSecret::PasswordKeyfile {
                    password: "pakt-test-password",
                    keyfile,
                }
            )
            .unwrap(),
            dek
        );
        assert_eq!(
            unwrap_slot(
                &two_slot,
                SlotSecret::PasswordKeyfile {
                    password: "pakt-test-password",
                    keyfile: b"wrong-keyfile",
                }
            )
            .unwrap_err()
            .code,
            ErrorCode::UnlockFailed
        );
    }

    #[test]
    fn aes_wrap_id_is_structural_but_unsupported_in_m0() {
        let slot = KeySlot {
            slot_kind: SlotKind::Password,
            kdf_id: 1,
            wrap_id: 2,
            kdf_flags: 0,
            argon2_m_kib: 65_536,
            argon2_t: 2,
            argon2_p: 1,
            salt: salt_vec(),
            label: "password",
            payload: &[0u8; 48],
        };
        assert_eq!(
            unwrap_slot(&slot, SlotSecret::Password("pakt-test-password"))
                .unwrap_err()
                .code,
            ErrorCode::SuiteUnsupported
        );
    }
}
