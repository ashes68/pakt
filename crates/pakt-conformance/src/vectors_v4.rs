//! Deterministic golden-vector files for `vector_set = v4` (M2-S2 T32).
//!
//! V4.00 freezes the `PAKTKEY1` 2448 B private key layout, mixed X25519 +
//! ML-KEM-768 public key and lowercase bech32 `pakt1...` encoding, plus
//! identity/bech32 negative cases. V4.01 freezes deterministic `slot_kind=4`
//! recipient wrapping and its unlock/error paths.

use crate::hexutil;
use crate::vectors::{manifest_text, sha256_hex, VectorFile};
use pakt_crypto::identity::{
    decode_public_key_bech32, encode_public_key_bech32, Identity, PAKTKEY1_LEN,
};
use pakt_crypto::keyslot::{
    unwrap_recipient_slot, wrap_recipient_slot_deterministic, RECIPIENT_SLOT_LABEL,
};
use pakt_spec::error::{ErrorCode, PaktError};
use pakt_spec::keyslot::KeySlot;

const V4_X_SK: [u8; 32] = [
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
];

const fn pattern<const N: usize>(start: u8) -> [u8; N] {
    let mut out = [0u8; N];
    let mut i = 0usize;
    while i < N {
        out[i] = start.wrapping_add(i as u8);
        i += 1;
    }
    out
}

const V4_MLKEM_SEED: [u8; 64] = pattern(0x80);
const V4_WRONG_X_SK: [u8; 32] = pattern(0xa0);
const V4_WRONG_MLKEM_SEED: [u8; 64] = pattern(0xc0);
const V4_DEK: [u8; 32] = pattern(0x00);
const V4_EPH_SK: [u8; 32] = pattern(0x40);
const V4_ENCAPS_RANDOM: [u8; 32] = pattern(0x60);

fn format_err(msg: &'static str) -> PaktError {
    PaktError::new(ErrorCode::Format, msg)
}

fn invalid_bech32_cases(valid: &str) -> Vec<(&'static str, String, &'static str)> {
    let mut bad_checksum = valid.to_string().into_bytes();
    let last = bad_checksum.len() - 1;
    bad_checksum[last] = if bad_checksum[last] == b'q' {
        b'p'
    } else {
        b'q'
    };
    let bad_checksum = String::from_utf8(bad_checksum).expect("ASCII");
    let mut mixed = valid.to_string();
    mixed.replace_range(0..1, "P");
    let wrong_hrp = valid.replacen("pakt", "pakx", 1);
    vec![
        ("bad_checksum", bad_checksum, "E_ARG"),
        ("uppercase", valid.to_ascii_uppercase(), "E_ARG"),
        ("mixed_case", mixed, "E_ARG"),
        ("truncated", valid[..valid.len() - 1].to_string(), "E_ARG"),
        ("wrong_hrp", wrong_hrp, "E_ARG"),
    ]
}

fn json_escape(text: &str) -> String {
    text.replace('\\', "\\\\").replace('"', "\\\"")
}

fn build_v400() -> Result<VectorFile, PaktError> {
    let identity = Identity::from_seeds(&V4_X_SK, &V4_MLKEM_SEED)?;
    let paktkey1 = identity.to_file_bytes();
    if paktkey1.len() != PAKTKEY1_LEN {
        return Err(format_err("v4 PAKTKEY1 length mismatch"));
    }
    let password_pk = identity.public_key_bytes()?;
    let bech32 = encode_public_key_bech32(&password_pk)?;
    if decode_public_key_bech32(&bech32)? != password_pk {
        return Err(format_err("v4 bech32 roundtrip mismatch"));
    }
    let x_pk = identity.x25519_public_key();
    let mlkem_pk = &password_pk[32..];

    let mut identity_mutations = String::new();
    for (i, (label, offset, xor, expected)) in [
        ("bad_magic", 0usize, 1u8, "E_MAGIC"),
        ("bad_version", 8, 1, "E_VERSION"),
        ("bad_kind", 10, 1, "E_FORMAT"),
        ("nonzero_reserved", 12, 1, "E_FORMAT"),
        ("corrupted_expanded_h", 48 + 1152 + 1184, 1, "E_FORMAT"),
    ]
    .iter()
    .enumerate()
    {
        if i > 0 {
            identity_mutations.push_str(",\n");
        }
        identity_mutations.push_str(&format!(
            "    {{\"label\": \"{label}\", \"offset\": {offset}, \"xor\": {xor}, \"expected_error\": \"{expected}\"}}"
        ));
    }

    let mut invalid_bech32 = String::new();
    for (i, (label, text, expected)) in invalid_bech32_cases(&bech32).iter().enumerate() {
        if i > 0 {
            invalid_bech32.push_str(",\n");
        }
        invalid_bech32.push_str(&format!(
            "    {{\"label\": \"{label}\", \"text\": \"{}\", \"expected_error\": \"{expected}\"}}",
            json_escape(text)
        ));
    }

    let contents = format!(
        "{{\n  \"vector_set\": \"v4\",\n  \"id\": \"V4.00\",\n  \"description\": \"PAKTKEY1 identity layout, X25519+ML-KEM-768 public key, lowercase bech32 and negative cases (T32)\",\n  \"x25519_sk_hex\": \"{}\",\n  \"mlkem_seed_hex\": \"{}\",\n  \"paktkey1_hex\": \"{}\",\n  \"paktkey1_sha256\": \"{}\",\n  \"paktkey1_len\": {},\n  \"public_key_hex\": \"{}\",\n  \"public_key_sha256\": \"{}\",\n  \"x25519_pk_hex\": \"{}\",\n  \"mlkem_pk_hex\": \"{}\",\n  \"bech32\": \"{}\",\n  \"bech32_len\": {},\n  \"identity_mutations\": [\n{}\n  ],\n  \"invalid_identities\": [\n    {{\"label\": \"truncated\", \"kind\": \"truncate_1\", \"expected_error\": \"E_FORMAT\"}},\n    {{\"label\": \"extended\", \"kind\": \"append_zero\", \"expected_error\": \"E_FORMAT\"}}\n  ],\n  \"invalid_bech32\": [\n{}\n  ]\n}}\n",
        hexutil::encode(&V4_X_SK),
        hexutil::encode(&V4_MLKEM_SEED),
        hexutil::encode(&paktkey1[..]),
        sha256_hex(&paktkey1[..]),
        paktkey1.len(),
        hexutil::encode(&password_pk),
        sha256_hex(&password_pk),
        hexutil::encode(&x_pk),
        hexutil::encode(mlkem_pk),
        bech32,
        bech32.len(),
        identity_mutations,
        invalid_bech32,
    );
    Ok(VectorFile {
        name: "v400_paktkey1_identity_bech32.json",
        contents,
    })
}

fn build_v401() -> Result<VectorFile, PaktError> {
    let identity = Identity::from_seeds(&V4_X_SK, &V4_MLKEM_SEED)?;
    let public_key = identity.public_key_bytes()?;
    let bech32 = encode_public_key_bech32(&public_key)?;
    let slot_bytes = wrap_recipient_slot_deterministic(
        &V4_DEK,
        &public_key,
        RECIPIENT_SLOT_LABEL,
        &V4_EPH_SK,
        &V4_ENCAPS_RANDOM,
    )?;
    let repeat = wrap_recipient_slot_deterministic(
        &V4_DEK,
        &public_key,
        RECIPIENT_SLOT_LABEL,
        &V4_EPH_SK,
        &V4_ENCAPS_RANDOM,
    )?;
    if repeat != slot_bytes {
        return Err(format_err("v4 recipient slot wrap is not deterministic"));
    }
    let (slot, used) = KeySlot::decode(&slot_bytes)?;
    if used != slot_bytes.len() {
        return Err(format_err("v4 recipient slot length mismatch"));
    }
    if unwrap_recipient_slot(&slot, &identity)? != V4_DEK {
        return Err(format_err("v4 recipient slot unwrap mismatch"));
    }
    let payload_offset = 58 + RECIPIENT_SLOT_LABEL.len();
    let payload = &slot_bytes[payload_offset..];
    let aad = slot.slot_aad()?;
    let wrapped = &payload[payload.len() - 48..];

    let wrong_identity = Identity::from_seeds(&V4_WRONG_X_SK, &V4_WRONG_MLKEM_SEED)?;
    match unwrap_recipient_slot(&slot, &wrong_identity) {
        Err(err) if err.code == ErrorCode::UnlockFailed => {}
        _ => {
            return Err(format_err(
                "v4 recipient slot did not reject wrong identity with E_UNLOCK_FAILED",
            ));
        }
    }
    let mut low_order_pk = [0u8; 1216];
    low_order_pk[32..].copy_from_slice(&public_key[32..]);
    let low_order = wrap_recipient_slot_deterministic(
        &V4_DEK,
        &low_order_pk,
        RECIPIENT_SLOT_LABEL,
        &V4_EPH_SK,
        &V4_ENCAPS_RANDOM,
    );
    if low_order.err().map(|e| e.code) != Some(ErrorCode::Arg) {
        return Err(format_err(
            "v4 low-order recipient key was not rejected with E_ARG",
        ));
    }

    let tamper_cases = [
        ("label_byte", 56usize, 0x20u8, "E_UNLOCK_FAILED"),
        ("payload_first_byte", payload_offset, 1, "E_UNLOCK_FAILED"),
        (
            "payload_last_byte",
            slot_bytes.len() - 1,
            1,
            "E_UNLOCK_FAILED",
        ),
    ];
    let mut tamper_json = String::new();
    for (i, (label, offset, xor, expected)) in tamper_cases.iter().enumerate() {
        let mut mutated = slot_bytes.clone();
        mutated[*offset] ^= *xor;
        let (bad_slot, _) = KeySlot::decode(&mutated)?;
        if unwrap_recipient_slot(&bad_slot, &identity).map_err(|e| e.code)
            != Err(ErrorCode::UnlockFailed)
        {
            return Err(format_err(
                "v4 tampered slot did not fail with E_UNLOCK_FAILED",
            ));
        }
        if i > 0 {
            tamper_json.push_str(",\n");
        }
        tamper_json.push_str(&format!(
            "      {{\"label\": \"{label}\", \"offset\": {offset}, \"xor\": {xor}, \"expected_error\": \"{expected}\"}}"
        ));
    }

    let contents = format!(
        "{{\n  \"vector_set\": \"v4\",\n  \"id\": \"V4.01\",\n  \"description\": \"Recipient KeySlot kind=4 deterministic X25519+ML-KEM-768 wrap and unwrap, tamper and wrong-identity errors (T32)\",\n  \"x25519_sk_hex\": \"{}\",\n  \"mlkem_seed_hex\": \"{}\",\n  \"wrong_x25519_sk_hex\": \"{}\",\n  \"wrong_mlkem_seed_hex\": \"{}\",\n  \"recipient_public_key_hex\": \"{}\",\n  \"recipient_bech32\": \"{}\",\n  \"label\": \"{}\",\n  \"dek_hex\": \"{}\",\n  \"eph_x25519_secret_hex\": \"{}\",\n  \"mlkem_encaps_random_hex\": \"{}\",\n  \"slot_len\": {},\n  \"payload_offset\": {},\n  \"payload_len\": {},\n  \"slot_record_hex\": \"{}\",\n  \"slot_record_sha256\": \"{}\",\n  \"slot_aad_hex\": \"{}\",\n  \"payload_hex\": \"{}\",\n  \"wrapped_dek_tag_hex\": \"{}\",\n  \"tamper_cases\": [\n{}\n  ],\n  \"wrong_identity_expected_error\": \"E_UNLOCK_FAILED\",\n  \"low_order_recipient_public_key_hex\": \"{}\",\n  \"low_order_expected_error\": \"E_ARG\"\n}}\n",
        hexutil::encode(&V4_X_SK),
        hexutil::encode(&V4_MLKEM_SEED),
        hexutil::encode(&V4_WRONG_X_SK),
        hexutil::encode(&V4_WRONG_MLKEM_SEED),
        hexutil::encode(&public_key),
        bech32,
        RECIPIENT_SLOT_LABEL,
        hexutil::encode(&V4_DEK),
        hexutil::encode(&V4_EPH_SK),
        hexutil::encode(&V4_ENCAPS_RANDOM),
        slot_bytes.len(),
        payload_offset,
        payload.len(),
        hexutil::encode(&slot_bytes),
        sha256_hex(&slot_bytes),
        hexutil::encode(aad.as_bytes()),
        hexutil::encode(payload),
        hexutil::encode(wrapped),
        tamper_json,
        hexutil::encode(&low_order_pk),
    );
    Ok(VectorFile {
        name: "v401_recipient_slot.json",
        contents,
    })
}

pub fn build_v4_vector_files() -> Result<Vec<VectorFile>, PaktError> {
    Ok(vec![build_v400()?, build_v401()?])
}

/// `sha256sum -c` compatible manifest for the v4 vector set.
pub fn manifest_text_v4(files: &[VectorFile]) -> String {
    manifest_text(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v4_vectors_are_deterministic_and_roundtrip() {
        let files = build_v4_vector_files().expect("build v4 vectors");
        let second = build_v4_vector_files().expect("build v4 vectors again");
        assert_eq!(files.len(), 2);
        assert_eq!(files[0].name, "v400_paktkey1_identity_bech32.json");
        assert_eq!(files[1].name, "v401_recipient_slot.json");
        for (left, right) in files.iter().zip(second.iter()) {
            assert_eq!(left.name, right.name);
            assert_eq!(left.contents, right.contents);
        }
        let identity = Identity::from_seeds(&V4_X_SK, &V4_MLKEM_SEED).unwrap();
        let parsed = Identity::from_file_bytes(&identity.to_file_bytes()[..]).unwrap();
        assert_eq!(
            parsed.public_key_bytes().unwrap(),
            identity.public_key_bytes().unwrap()
        );
        let pk = identity.public_key_bytes().unwrap();
        let text = encode_public_key_bech32(&pk).unwrap();
        assert_eq!(decode_public_key_bech32(&text).unwrap(), pk);

        let mut mutated = *identity.to_file_bytes();
        mutated[0] ^= 1;
        assert_eq!(
            Identity::from_file_bytes(&mutated).unwrap_err().code,
            ErrorCode::Magic
        );
        let mut mutated = *identity.to_file_bytes();
        mutated[8] ^= 1;
        assert_eq!(
            Identity::from_file_bytes(&mutated).unwrap_err().code,
            ErrorCode::Version
        );
        let mut mutated = *identity.to_file_bytes();
        mutated[12] ^= 1;
        assert_eq!(
            Identity::from_file_bytes(&mutated).unwrap_err().code,
            ErrorCode::Format
        );
        let mut mutated = *identity.to_file_bytes();
        mutated[2384] ^= 1;
        assert_eq!(
            Identity::from_file_bytes(&mutated).unwrap_err().code,
            ErrorCode::Format
        );
        for (_, bad, expected) in invalid_bech32_cases(&text) {
            assert_eq!(
                decode_public_key_bech32(&bad).unwrap_err().code,
                if expected == "E_ARG" {
                    ErrorCode::Arg
                } else {
                    ErrorCode::Format
                },
                "{bad}"
            );
        }

        let wrong = Identity::from_seeds(&V4_WRONG_X_SK, &V4_WRONG_MLKEM_SEED).unwrap();
        assert_ne!(wrong.public_key_bytes().unwrap(), pk);
        let slot_bytes = wrap_recipient_slot_deterministic(
            &V4_DEK,
            &pk,
            RECIPIENT_SLOT_LABEL,
            &V4_EPH_SK,
            &V4_ENCAPS_RANDOM,
        )
        .unwrap();
        let (slot, used) = KeySlot::decode(&slot_bytes).unwrap();
        assert_eq!(used, slot_bytes.len());
        assert_eq!(unwrap_recipient_slot(&slot, &identity).unwrap(), V4_DEK);
        assert_eq!(
            unwrap_recipient_slot(&slot, &wrong).unwrap_err().code,
            ErrorCode::UnlockFailed
        );
    }
}
