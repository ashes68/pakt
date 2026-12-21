//! Deterministic JSON golden-vector files for `vector_set = v0`
//! (V0.01–V0.14; V0.07–V0.10b bytes are frozen from M0-S6).

use crate::archive::{
    build_minimal_archive, ArchiveMode, MinimalArchive, DEK_PLAIN, DEK_PW, GENERATOR, KEYFILE_VEC,
    M0_MANIFEST_LEN, M0_MAX_DECODER_MEM_KIB, PAD_UNIT, PASSWORD, SALT_VEC, TS_NS, UUID_VEC,
};
use crate::hexutil;
use crate::rs;
use pakt_crypto::brick::SealedBrick;
use pakt_crypto::derive::{brick_key, chunk_key, fec_key, file_hash_key, keyslot_kek, sb_mac_key};
use pakt_crypto::hash::derive_key;
use pakt_crypto::kdf::argon2id;
use pakt_crypto::keyslot::{
    wrap_keyfile_slot, wrap_password_keyfile_slot, wrap_password_slot, wrap_plain_slot,
    Argon2Params,
};
use pakt_spec::consts::{
    ARGON2_M_KIB_MAX, ARGON2_M_KIB_MIN, ARGON2_OUTPUT_LEN, ARGON2_P_MAX, ARGON2_P_MIN,
    ARGON2_T_MAX, ARGON2_T_MIN, ARGON2_VERSION, BRICK_HEADER_LEN, CODEC_ID_PAKTCM, CODEC_ID_PAKTLZ,
    CODEC_ID_PAKTLZ_HC, CODEC_ID_STORE, CODEC_ID_XZ_PASSTHRU, CODEC_ID_ZSTD_PASSTHRU, FILE_MAGIC,
    FORMAT_VERSION, KEYSLOT_FIXED_LEN, LABEL_BRICK, LABEL_CHUNK_ID, LABEL_FEC, LABEL_FILE_HASH,
    LABEL_KEK, LABEL_KEYFILE, LABEL_KEYSLOT, LABEL_RECIPIENT_KEK, LABEL_SB_MAC, MAX_FRAME_RAW,
    MAX_SLOT_LEN, SB_MIRROR_LEN, SUITE_ID_AES_256_GCM, SUITE_ID_XCHACHA20_POLY1305,
    SUPERBLOCK_CRC_COVERED_LEN, SUPERBLOCK_LEN, SUPERBLOCK_MAC_COVERED_LEN, SUPERBLOCK_TAIL_LEN,
    SUPERBLOCK_TRAILER_MAGIC,
};
use pakt_spec::crc32c::crc32c;
use pakt_spec::error::{ErrorCode, PaktError};
use pakt_spec::frame::FrameHeader;
use pakt_spec::keyslot::KeySlot;
use pakt_spec::manifest::{encode_manifest_min, FileEntry, Meta};
use pakt_spec::name_policy::{validate_path_list, NAME_POLICY_LOOSE, NAME_POLICY_PORTABLE};
use sha2::{Digest, Sha256};

pub struct VectorFile {
    pub name: &'static str,
    pub contents: String,
}

fn format_err(msg: &'static str) -> PaktError {
    PaktError::new(ErrorCode::Format, msg)
}

fn header_hex(brick: &SealedBrick) -> Result<String, PaktError> {
    let mut bytes = [0u8; BRICK_HEADER_LEN];
    let n = brick.header.encode(&mut bytes)?;
    if n != BRICK_HEADER_LEN {
        return Err(format_err("brick header length mismatch"));
    }
    Ok(hexutil::encode(&bytes))
}

fn frame_header_hex(raw_len: u64) -> Result<String, PaktError> {
    let mut bytes = [0u8; 16];
    let n = FrameHeader::store(raw_len).encode(&mut bytes)?;
    Ok(hexutil::encode(&bytes[..n]))
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hexutil::encode(&Sha256::digest(bytes))
}

/// V0.01: canonical unsigned LEB128 varint vectors.
fn v001() -> String {
    "{\n  \"vector_set\": \"v0\",\n  \"id\": \"V0.01\",\n  \"description\": \"Canonical unsigned LEB128 varint vectors\",\n  \"valid\": [\n    {\"value\": \"0\", \"hex\": \"00\"},\n    {\"value\": \"127\", \"hex\": \"7f\"},\n    {\"value\": \"128\", \"hex\": \"8001\"},\n    {\"value\": \"300\", \"hex\": \"ac02\"},\n    {\"value\": \"16383\", \"hex\": \"ff7f\"},\n    {\"value\": \"16384\", \"hex\": \"808001\"},\n    {\"value\": \"4294967296\", \"hex\": \"8080808010\"},\n    {\"value\": \"18446744073709551615\", \"hex\": \"ffffffffffffffffff01\"}\n  ],\n  \"invalid\": [\n    {\"hex\": \"8000\", \"expected_error\": \"E_CANON\"},\n    {\"hex\": \"80\", \"expected_error\": \"E_TRUNCATED\"},\n    {\"hex\": \"ffffffffffffffffff02\", \"expected_error\": \"E_FORMAT\"},\n    {\"hex\": \"ffffffffffffffffff81\", \"expected_error\": \"E_FORMAT\"},\n    {\"hex\": \"ffffffffffffffffff00\", \"expected_error\": \"E_CANON\"}\n  ]\n}\n".to_string()
}

/// V0.02: CRC32C cases computed from the Castagnoli reference primitive.
fn v002() -> String {
    let inputs: [&[u8]; 3] = [b"", b"123456789", b"hello"];
    let mut cases = String::new();
    for (i, input) in inputs.iter().enumerate() {
        if i > 0 {
            cases.push_str(",\n");
        }
        let checksum = crc32c(input);
        let name = match i {
            0 => "empty",
            1 => "123456789",
            _ => "hello",
        };
        cases.push_str(&format!(
            "    {{\"name\": \"{name}\", \"input_hex\": \"{}\", \"crc32c_hex\": \"{:08x}\"}}",
            hexutil::encode(input),
            checksum
        ));
    }
    format!(
        "{{\n  \"vector_set\": \"v0\",\n  \"id\": \"V0.02\",\n  \"description\": \"CRC32C Castagnoli (reflected poly 0x82F63B78, init/xorout 0xFFFFFFFF)\",\n  \"cases\": [\n{cases}\n  ]\n}}\n"
    )
}

/// V0.03: frozen labels, magic values, limits and ranges.
fn v003() -> String {
    let labels: [(&str, &[u8]); 11] = [
        ("FILE_MAGIC", &FILE_MAGIC),
        ("SUPERBLOCK_TRAILER_MAGIC", &SUPERBLOCK_TRAILER_MAGIC),
        ("LABEL_BRICK", LABEL_BRICK),
        ("LABEL_KEYSLOT", LABEL_KEYSLOT),
        ("LABEL_KEK", LABEL_KEK),
        ("LABEL_KEYFILE", LABEL_KEYFILE),
        ("LABEL_RECIPIENT_KEK", LABEL_RECIPIENT_KEK),
        ("LABEL_CHUNK_ID", LABEL_CHUNK_ID),
        ("LABEL_FILE_HASH", LABEL_FILE_HASH),
        ("LABEL_SB_MAC", LABEL_SB_MAC),
        ("LABEL_FEC", LABEL_FEC),
    ];
    let mut strings = String::new();
    for (i, (name, bytes)) in labels.iter().enumerate() {
        if i > 0 {
            strings.push_str(",\n");
        }
        strings.push_str(&format!(
            "    \"{name}\": {{\"len\": {}, \"hex\": \"{}\", \"ascii\": \"{}\"}}",
            bytes.len(),
            hexutil::encode(bytes),
            core::str::from_utf8(bytes).unwrap_or("")
        ));
    }
    format!(
        "{{\n  \"vector_set\": \"v0\",\n  \"id\": \"V0.03\",\n  \"description\": \"Frozen PAKT-1 constants and domain-separation labels\",\n  \"strings\": {{\n{strings}\n  }},\n  \"constants\": {{\n    \"FORMAT_VERSION\": {FORMAT_VERSION},\n    \"SUITE_ID_XCHACHA20_POLY1305\": {SUITE_ID_XCHACHA20_POLY1305},\n    \"SUITE_ID_AES_256_GCM\": {SUITE_ID_AES_256_GCM},\n    \"SUPERBLOCK_LEN\": {SUPERBLOCK_LEN},\n    \"SB_MIRROR_LEN\": {SB_MIRROR_LEN},\n    \"SUPERBLOCK_TAIL_LEN\": {SUPERBLOCK_TAIL_LEN},\n    \"SUPERBLOCK_CRC_COVERED_LEN\": {SUPERBLOCK_CRC_COVERED_LEN},\n    \"SUPERBLOCK_MAC_COVERED_LEN\": {SUPERBLOCK_MAC_COVERED_LEN},\n    \"BRICK_HEADER_LEN\": {BRICK_HEADER_LEN},\n    \"KEYSLOT_FIXED_LEN\": {KEYSLOT_FIXED_LEN},\n    \"MAX_SLOT_LEN\": {MAX_SLOT_LEN},\n    \"MAX_FRAME_RAW\": {MAX_FRAME_RAW},\n    \"ARGON2_M_KIB_MIN\": {ARGON2_M_KIB_MIN},\n    \"ARGON2_M_KIB_MAX\": {ARGON2_M_KIB_MAX},\n    \"ARGON2_T_MIN\": {ARGON2_T_MIN},\n    \"ARGON2_T_MAX\": {ARGON2_T_MAX},\n    \"ARGON2_P_MIN\": {ARGON2_P_MIN},\n    \"ARGON2_P_MAX\": {ARGON2_P_MAX},\n    \"ARGON2_VERSION\": {ARGON2_VERSION},\n    \"ARGON2_OUTPUT_LEN\": {ARGON2_OUTPUT_LEN},\n    \"CODEC_ID_STORE\": {CODEC_ID_STORE},\n    \"CODEC_ID_PAKTLZ\": {CODEC_ID_PAKTLZ},\n    \"CODEC_ID_PAKTLZ_HC\": {CODEC_ID_PAKTLZ_HC},\n    \"CODEC_ID_ZSTD_PASSTHRU\": {CODEC_ID_ZSTD_PASSTHRU},\n    \"CODEC_ID_XZ_PASSTHRU\": {CODEC_ID_XZ_PASSTHRU},\n    \"CODEC_ID_PAKTCM\": {CODEC_ID_PAKTCM}\n  }}\n}}\n"
    )
}

fn hkdf_case(name: &str, info: &[u8], key: &[u8; 32]) -> String {
    format!(
        "    {{\"name\": \"{name}\", \"info_hex\": \"{}\", \"key_hex\": \"{}\"}}",
        hexutil::encode(info),
        hexutil::encode(key)
    )
}

/// V0.04: HKDF-SHA-256 Expand subkeys from DEK_pw.
fn v004() -> Result<String, PaktError> {
    let mut cases = Vec::new();
    let mut info0 = Vec::from(LABEL_BRICK);
    info0.extend_from_slice(&0u64.to_le_bytes());
    cases.push(hkdf_case("brick_key_0", &info0, &brick_key(&DEK_PW, 0)?));
    let mut info1 = Vec::from(LABEL_BRICK);
    info1.extend_from_slice(&1u64.to_le_bytes());
    cases.push(hkdf_case("brick_key_1", &info1, &brick_key(&DEK_PW, 1)?));
    let mut info5 = Vec::from(LABEL_BRICK);
    info5.extend_from_slice(&5u64.to_le_bytes());
    cases.push(hkdf_case("brick_key_5", &info5, &brick_key(&DEK_PW, 5)?));
    cases.push(hkdf_case("chunk_key", LABEL_CHUNK_ID, &chunk_key(&DEK_PW)?));
    cases.push(hkdf_case(
        "file_hash_key",
        LABEL_FILE_HASH,
        &file_hash_key(&DEK_PW)?,
    ));
    cases.push(hkdf_case("sb_mac_key", LABEL_SB_MAC, &sb_mac_key(&DEK_PW)?));
    let mut infof = Vec::from(LABEL_FEC);
    infof.extend_from_slice(&0u32.to_le_bytes());
    cases.push(hkdf_case("fec_key_0", &infof, &fec_key(&DEK_PW, 0)?));
    Ok(format!(
        "{{\n  \"vector_set\": \"v0\",\n  \"id\": \"V0.04\",\n  \"description\": \"HKDF-SHA-256 Expand(DEK_pw, info, 32) subkeys\",\n  \"prk_hex\": \"{}\",\n  \"cases\": [\n{}\n  ]\n}}\n",
        hexutil::encode(&DEK_PW),
        cases.join(",\n")
    ))
}

/// V0.05: RFC 9106 Argon2id vector, Pakt password vector, and KeySlot KEK.
fn v005() -> Result<String, PaktError> {
    let params = Argon2Params {
        m_kib: 65_536,
        t: 2,
        p: 1,
    };
    let pakt_out = argon2id(
        PASSWORD.as_bytes(),
        &SALT_VEC,
        params.m_kib,
        params.t,
        params.p,
    )?;
    let kek = keyslot_kek(&SALT_VEC, &pakt_out)?;
    let refs = hexutil::encode(&[0x01u8; 32]);
    let ref_salt = hexutil::encode(&[0x02u8; 16]);
    let ref_secret = hexutil::encode(&[0x03u8; 8]);
    let ref_ad = hexutil::encode(&[0x04u8; 12]);
    Ok(format!(
        "{{\n  \"vector_set\": \"v0\",\n  \"id\": \"V0.05\",\n  \"description\": \"Argon2id v0x13: RFC 9106 vector, Pakt password vector, KeySlot KEK\",\n  \"rfc9106\": {{\n    \"password_hex\": \"{refs}\",\n    \"salt_hex\": \"{ref_salt}\",\n    \"secret_hex\": \"{ref_secret}\",\n    \"ad_hex\": \"{ref_ad}\",\n    \"m_kib\": 32,\n    \"t\": 3,\n    \"p\": 4,\n    \"out_len\": 32,\n    \"version\": 19,\n    \"output_hex\": \"0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659\"\n  }},\n  \"pakt\": {{\n    \"password\": \"{PASSWORD}\",\n    \"salt_hex\": \"{}\",\n    \"m_kib\": {},\n    \"t\": {},\n    \"p\": {},\n    \"out_len\": 32,\n    \"output_hex\": \"{}\",\n    \"keyslot_kek_info_hex\": \"{}\",\n    \"keyslot_kek_hex\": \"{}\"\n  }}\n}}\n",
        hexutil::encode(&SALT_VEC),
        params.m_kib,
        params.t,
        params.p,
        hexutil::encode(&pakt_out),
        hexutil::encode(LABEL_KEK),
        hexutil::encode(&kek)
    ))
}

fn slot_fields(record: &[u8]) -> Result<(String, String, String), PaktError> {
    let (slot, used) = KeySlot::decode(record)?;
    if used != record.len() {
        return Err(format_err("keyslot length mismatch"));
    }
    let aad = slot.slot_aad()?;
    Ok((
        hexutil::encode(record),
        hexutil::encode(aad.as_bytes()),
        hexutil::encode(slot.payload),
    ))
}

/// V0.06: KeySlot kind 0/1/2/3 records + AAD/wrapped payload.
fn v006() -> Result<String, PaktError> {
    let params = Argon2Params {
        m_kib: 65_536,
        t: 2,
        p: 1,
    };
    let argon_out = argon2id(
        PASSWORD.as_bytes(),
        &SALT_VEC,
        params.m_kib,
        params.t,
        params.p,
    )?;
    let keyfile_key = derive_key("pakt/keyfile/v1", KEYFILE_VEC)?;

    let plain = wrap_plain_slot("plain")?;
    let (plain_slot_hex, plain_aad, plain_payload) = slot_fields(&plain)?;
    let pw = wrap_password_slot(&DEK_PW, PASSWORD, "password", SALT_VEC, params)?;
    let (pw_slot_hex, pw_aad, pw_payload) = slot_fields(&pw)?;
    let pw_kek = keyslot_kek(&SALT_VEC, &argon_out)?;

    let two = wrap_password_keyfile_slot(
        &DEK_PW,
        PASSWORD,
        KEYFILE_VEC,
        "pw+keyfile",
        SALT_VEC,
        params,
    )?;
    let (two_slot_hex, two_aad, two_payload) = slot_fields(&two)?;
    let mut two_ikm = Vec::with_capacity(64);
    two_ikm.extend_from_slice(&argon_out);
    two_ikm.extend_from_slice(&keyfile_key);
    let two_kek = keyslot_kek(&SALT_VEC, &two_ikm)?;

    let kf = wrap_keyfile_slot(&DEK_PW, KEYFILE_VEC, "keyfile", SALT_VEC)?;
    let (kf_slot_hex, kf_aad, kf_payload) = slot_fields(&kf)?;
    let kf_kek = keyslot_kek(&SALT_VEC, &keyfile_key)?;

    let dek_hex = hexutil::encode(&DEK_PW);
    let zero_dek_hex = hexutil::encode(&DEK_PLAIN);
    let salt_hex = hexutil::encode(&SALT_VEC);
    let keyfile_hex = hexutil::encode(KEYFILE_VEC);
    let argon_hex = hexutil::encode(&argon_out);
    let kf_key_hex = hexutil::encode(&keyfile_key);

    Ok(format!(
        "{{\n  \"vector_set\": \"v0\",\n  \"id\": \"V0.06\",\n  \"description\": \"KeySlot kinds 0-3 records, AAD and wrapped DEK payloads\",\n  \"cases\": [\n    {{\n      \"kind\": 0,\n      \"name\": \"plain\",\n      \"label\": \"plain\",\n      \"slot_hex\": \"{plain_slot_hex}\",\n      \"aad_hex\": \"{plain_aad}\",\n      \"payload_hex\": \"{plain_payload}\",\n      \"unwrapped_dek_hex\": \"{zero_dek_hex}\"\n    }},\n    {{\n      \"kind\": 1,\n      \"name\": \"password\",\n      \"label\": \"password\",\n      \"password\": \"{PASSWORD}\",\n      \"salt_hex\": \"{salt_hex}\",\n      \"m_kib\": {},\n      \"t\": {},\n      \"p\": {},\n      \"argon2_output_hex\": \"{argon_hex}\",\n      \"kek_hex\": \"{}\",\n      \"slot_hex\": \"{pw_slot_hex}\",\n      \"aad_hex\": \"{pw_aad}\",\n      \"payload_hex\": \"{pw_payload}\",\n      \"unwrapped_dek_hex\": \"{dek_hex}\"\n    }},\n    {{\n      \"kind\": 2,\n      \"name\": \"pw+keyfile\",\n      \"label\": \"pw+keyfile\",\n      \"password\": \"{PASSWORD}\",\n      \"keyfile_hex\": \"{keyfile_hex}\",\n      \"salt_hex\": \"{salt_hex}\",\n      \"m_kib\": {},\n      \"t\": {},\n      \"p\": {},\n      \"argon2_output_hex\": \"{argon_hex}\",\n      \"keyfile_key_hex\": \"{kf_key_hex}\",\n      \"kek_hex\": \"{}\",\n      \"slot_hex\": \"{two_slot_hex}\",\n      \"aad_hex\": \"{two_aad}\",\n      \"payload_hex\": \"{two_payload}\",\n      \"unwrapped_dek_hex\": \"{dek_hex}\"\n    }},\n    {{\n      \"kind\": 3,\n      \"name\": \"keyfile\",\n      \"label\": \"keyfile\",\n      \"keyfile_hex\": \"{keyfile_hex}\",\n      \"salt_hex\": \"{salt_hex}\",\n      \"keyfile_key_hex\": \"{kf_key_hex}\",\n      \"kek_hex\": \"{}\",\n      \"slot_hex\": \"{kf_slot_hex}\",\n      \"aad_hex\": \"{kf_aad}\",\n      \"payload_hex\": \"{kf_payload}\",\n      \"unwrapped_dek_hex\": \"{dek_hex}\"\n    }}\n  ],\n  \"invalid_cases\": [\n    {{\"name\": \"m_below_min\", \"slot_kind\": 1, \"m_kib\": 65535, \"t\": 2, \"p\": 1, \"wrap_id\": 1, \"expected_error\": \"E_KDF_RANGE\"}},\n    {{\"name\": \"t_below_min\", \"slot_kind\": 1, \"m_kib\": 65536, \"t\": 1, \"p\": 1, \"wrap_id\": 1, \"expected_error\": \"E_KDF_RANGE\"}},\n    {{\"name\": \"p_below_min\", \"slot_kind\": 1, \"m_kib\": 65536, \"t\": 2, \"p\": 0, \"wrap_id\": 1, \"expected_error\": \"E_KDF_RANGE\"}},\n    {{\"name\": \"kind0_with_wrap\", \"slot_kind\": 0, \"m_kib\": 0, \"t\": 0, \"p\": 0, \"wrap_id\": 1, \"expected_error\": \"E_FORMAT\"}}\n  ]\n}}\n",
        params.m_kib,
        params.t,
        params.p,
        hexutil::encode(&pw_kek),
        params.m_kib,
        params.t,
        params.p,
        hexutil::encode(&two_kek),
        hexutil::encode(&kf_kek)
    ))
}

fn v007(plain: &MinimalArchive) -> Result<String, PaktError> {
    let hello = frame_header_hex(5)?;
    let manifest = frame_header_hex(M0_MANIFEST_LEN as u64)?;
    Ok(format!(
        "{{\n  \"vector_set\": \"v0\",\n  \"id\": \"V0.07\",\n  \"description\": \"M0 STORE FrameHeader bytes\",\n  \"cases\": [\n    {{\"name\": \"store_hello\", \"raw_len\": 5, \"frame_header_hex\": \"{hello}\"}},\n    {{\"name\": \"store_manifest_84b\", \"raw_len\": {M0_MANIFEST_LEN}, \"frame_header_hex\": \"{manifest}\"}}\n  ],\n  \"minimal_manifest_len\": {M0_MANIFEST_LEN},\n  \"minimal_manifest_hex\": \"{}\"\n}}\n",
        hexutil::encode(&plain.manifest)
    ))
}

fn v008(pw: &MinimalArchive) -> Result<String, PaktError> {
    let mut bricks = String::new();
    for (i, brick) in pw.bricks.iter().enumerate() {
        if i > 0 {
            bricks.push_str(",\n");
        }
        let hdr = header_hex(brick)?;
        let aad = hexutil::encode(&brick.header.brick_aad()?);
        let payload = hexutil::encode(&brick.payload);
        let leaf = hexutil::encode(&pw.leaf_hashes[i]);
        bricks.push_str(&format!(
            "    {{\n      \"brick_index\": {},\n      \"stored_len\": {},\n      \"header_hex\": \"{hdr}\",\n      \"aad_hex\": \"{aad}\",\n      \"payload_hex\": \"{payload}\",\n      \"leaf_hash\": \"{leaf}\"\n    }}",
            brick.header.brick_index, brick.header.stored_len
        ));
    }
    Ok(format!(
        "{{\n  \"vector_set\": \"v0\",\n  \"id\": \"V0.08\",\n  \"description\": \"M0 bricks sealed with DEK_pw: brick0=STORE hello, brick1=STORE manifest84\",\n  \"pad_unit\": {PAD_UNIT},\n  \"bricks\": [\n{bricks}\n  ]\n}}\n"
    ))
}

fn v009(pw: &MinimalArchive) -> Result<String, PaktError> {
    Ok(format!(
        "{{\n  \"vector_set\": \"v0\",\n  \"id\": \"V0.09\",\n  \"description\": \"Merkle root over the two V0.08 bricks\",\n  \"leaf_0\": \"{}\",\n  \"leaf_1\": \"{}\",\n  \"root\": \"{}\"\n}}\n",
        hexutil::encode(&pw.leaf_hashes[0]),
        hexutil::encode(&pw.leaf_hashes[1]),
        hexutil::encode(&pw.merkle_root)
    ))
}

fn archive_json(id: &str, mode: &str, archive: &MinimalArchive) -> Result<String, PaktError> {
    let o = archive.offsets;
    let h0 = header_hex(&archive.bricks[0])?;
    let h1 = header_hex(&archive.bricks[1])?;
    let stored0 = archive.bricks[0].header.stored_len;
    let stored1 = archive.bricks[1].header.stored_len;
    Ok(format!(
        "{{\n  \"vector_set\": \"v0\",\n  \"id\": \"{id}\",\n  \"mode\": \"{mode}\",\n  \"file_len\": {},\n  \"pad_unit\": {PAD_UNIT},\n  \"offsets\": {{\n    \"brick_0\": {},\n    \"brick_1\": {},\n    \"brick_dir\": {},\n    \"key_slots\": {},\n    \"superblock\": {},\n    \"mirror\": {}\n  }},\n  \"manifest_len\": {M0_MANIFEST_LEN},\n  \"bricks\": [\n    {{\"offset\": {}, \"stored_len\": {stored0}, \"header_hex\": \"{h0}\"}},\n    {{\"offset\": {}, \"stored_len\": {stored1}, \"header_hex\": \"{h1}\"}}\n  ],\n  \"brick_dir_hex\": \"{}\",\n  \"brick_dir_hash\": \"{}\",\n  \"key_slot_len\": {},\n  \"key_slot_hex\": \"{}\",\n  \"key_slots_hash\": \"{}\",\n  \"merkle_root\": \"{}\",\n  \"sb_mac\": \"{}\",\n  \"archive_sha256\": \"{}\",\n  \"archive_hex\": \"{}\"\n}}\n",
        o.file_len,
        o.brick_offsets[0],
        o.brick_offsets[1],
        o.brick_dir_offset,
        o.key_slots_offset,
        o.superblock_offset,
        o.mirror_offset,
        o.brick_offsets[0],
        o.brick_offsets[1],
        hexutil::encode(&archive.brick_dir),
        hexutil::encode(&archive.brick_dir_hash),
        archive.key_slot.len(),
        hexutil::encode(&archive.key_slot),
        hexutil::encode(&archive.key_slots_hash),
        hexutil::encode(&archive.merkle_root),
        hexutil::encode(&archive.sb_mac),
        sha256_hex(&archive.bytes),
        hexutil::encode(&archive.bytes)
    ))
}

/// V0.13: name_policy cases + a minimal manifest whose META name_policy byte is 0.
fn v013() -> Result<String, PaktError> {
    let names = ["CON.txt", "COM¹", "A.txt", "a.txt"];
    let name_hex: Vec<String> = names
        .iter()
        .map(|s| hexutil::encode(s.as_bytes()))
        .collect();
    let case_paths = |paths: &[&str]| -> String {
        let mut parts = Vec::new();
        for p in paths {
            parts.push(format!("\"{}\"", hexutil::encode(p.as_bytes())));
        }
        format!("[{}]", parts.join(", "))
    };
    let portable_cases = [
        ("windows_reserved_extension", vec!["CON.txt"], "E_PATH"),
        ("windows_reserved_superscript", vec!["COM¹"], "E_PATH"),
        ("case_collision", vec!["A.txt", "a.txt"], "E_PATH"),
        ("non_utf8", vec!["\u{fffd}"], "E_PATH"),
        ("valid", vec!["a.txt"], ""),
    ];
    // Encode the non-UTF-8 case with an explicit byte array (not U+FFFD).
    let non_utf8_hex = hexutil::encode(&[0xff, b'.', b't', b'x', b't']);
    let mut portable_json = String::new();
    for (i, (name, paths, error)) in portable_cases.iter().enumerate() {
        if i > 0 {
            portable_json.push_str(",\n");
        }
        let paths_json = if *name == "non_utf8" {
            format!("[\"{non_utf8_hex}\"]")
        } else {
            case_paths(paths)
        };
        let err_json = if error.is_empty() {
            "null".to_string()
        } else {
            format!("\"{error}\"")
        };
        portable_json.push_str(&format!(
            "    {{\"name\": \"{name}\", \"paths_hex\": {paths_json}, \"expected_error\": {err_json}}}"
        ));
    }
    let loose_paths = case_paths(&["A.txt", "a.txt"]);
    let loose_meta = Meta {
        archive_uuid: UUID_VEC,
        created_ns: TS_NS,
        generator: GENERATOR,
        tier_id: 0,
        pad_unit: PAD_UNIT,
        max_decoder_mem_kib: M0_MAX_DECODER_MEM_KIB,
        cover_ratio_bp: 0,
        dedupe_id: 0,
        name_policy: NAME_POLICY_LOOSE,
    };
    let loose_files = [
        FileEntry {
            kind: 1,
            path: "A.txt",
            mode: 0o644,
            mtime_ns: TS_NS,
            size: 0,
            flags: 0,
            content_hash: None,
        },
        FileEntry {
            kind: 1,
            path: "a.txt",
            mode: 0o644,
            mtime_ns: TS_NS,
            size: 0,
            flags: 0,
            content_hash: None,
        },
    ];
    let mut loose_buf = vec![0u8; 256];
    let loose_len = encode_manifest_min(&loose_meta, &loose_files, &[], &mut loose_buf)?;
    loose_buf.truncate(loose_len);
    // Sanity-check the M0 pure function against the vector expectations.
    for paths in [
        vec![&b"CON.txt"[..]],
        vec![&b"COM\xc2\xb9"[..]],
        vec![&b"A.txt"[..], &b"a.txt"[..]],
        vec![&[0xff, b'.', b't', b'x', b't'][..]],
    ] {
        if validate_path_list(&paths, NAME_POLICY_PORTABLE).is_ok() {
            return Err(format_err("portable name_policy accepted a rejected case"));
        }
    }
    if validate_path_list(&[b"A.txt", b"a.txt"], NAME_POLICY_LOOSE).is_err() {
        return Err(format_err("loose name_policy rejected case collision"));
    }
    Ok(format!(
        "{{\n  \"vector_set\": \"v0\",\n  \"id\": \"V0.13\",\n  \"description\": \"name_policy=1 rejects CON.txt, COM¹, A.txt+a.txt, non-UTF-8; name_policy=0 permits case collision\",\n  \"names_hex\": {{\"CON.txt\": \"{}\", \"COM¹\": \"{}\", \"A.txt\": \"{}\", \"a.txt\": \"{}\"}},\n  \"policy_1_cases\": [\n{portable_json}\n  ],\n  \"policy_0_cases\": [\n    {{\"name\": \"case_collision_allowed\", \"paths_hex\": {loose_paths}, \"expected_error\": null, \"name_policy_byte\": 0}}\n  ],\n  \"loose_manifest_len\": {},\n  \"loose_name_policy_byte\": 0,\n  \"loose_manifest_hex\": \"{}\"\n}}\n",
        name_hex[0],
        name_hex[1],
        name_hex[2],
        name_hex[3],
        loose_buf.len(),
        hexutil::encode(&loose_buf)
    ))
}

/// V0.14: RS(GF(256), 0x11D, alpha=2) parity and erasure recovery vectors.
fn v014() -> Result<String, PaktError> {
    let cases: [(&str, [u8; 4]); 2] = [
        ("rs_k4r2_case1", [0x01, 0x02, 0x03, 0x04]),
        ("rs_k4r2_case2", [0xff, 0x00, 0xaa, 0x55]),
    ];
    let mut cases_json = String::new();
    let mut parity_map = Vec::new();
    for (i, (name, data)) in cases.iter().enumerate() {
        let parity = rs::parity_bytes(data, 2)?;
        parity_map.push(parity.clone());
        if i > 0 {
            cases_json.push_str(",\n");
        }
        cases_json.push_str(&format!(
            "    {{\"name\": \"{name}\", \"k\": 4, \"r\": 2, \"data_hex\": \"{}\", \"parity_hex\": \"{}\"}}",
            hexutil::encode(data),
            hexutil::encode(&parity)
        ));
    }
    let missing_sets: [[usize; 2]; 4] = [[0, 1], [1, 4], [2, 3], [0, 5]];
    let mut erasures_json = String::new();
    for (i, missing) in missing_sets.iter().enumerate() {
        let data = cases[0].1;
        let parity = &parity_map[0];
        let mut shards: Vec<Option<u8>> =
            data.iter().chain(parity.iter()).map(|b| Some(*b)).collect();
        shards[missing[0]] = None;
        shards[missing[1]] = None;
        let recovered = rs::recover_bytes(&shards, 4, 2)?;
        if recovered != data {
            return Err(format_err("RS recovery self-check failed"));
        }
        if i > 0 {
            erasures_json.push_str(",\n");
        }
        erasures_json.push_str(&format!(
            "    {{\"name\": \"erase_{}_{}\", \"data_hex\": \"{}\", \"parity_hex\": \"{}\", \"missing\": [{}, {}]}}",
            missing[0],
            missing[1],
            hexutil::encode(&data),
            hexutil::encode(parity),
            missing[0],
            missing[1]
        ));
    }
    Ok(format!(
        "{{\n  \"vector_set\": \"v0\",\n  \"id\": \"V0.14\",\n  \"description\": \"RS(GF(256)) parity vectors and erasure recovery (poly 0x11D, alpha=2)\",\n  \"primitive_poly\": 285,\n  \"alpha\": 2,\n  \"cases\": [\n{cases_json}\n  ],\n  \"erasure_cases\": [\n{erasures_json}\n  ]\n}}\n"
    ))
}

/// Build all M0 golden-vector files in deterministic order.
pub fn build_vector_files() -> Result<Vec<VectorFile>, PaktError> {
    let plain = build_minimal_archive(ArchiveMode::Plaintext)?;
    let pw = build_minimal_archive(ArchiveMode::Password)?;
    let files = vec![
        VectorFile {
            name: "v001_varint.json",
            contents: v001(),
        },
        VectorFile {
            name: "v002_crc32c.json",
            contents: v002(),
        },
        VectorFile {
            name: "v003_constants.json",
            contents: v003(),
        },
        VectorFile {
            name: "v004_hkdf.json",
            contents: v004()?,
        },
        VectorFile {
            name: "v005_argon2id.json",
            contents: v005()?,
        },
        VectorFile {
            name: "v006_keyslot.json",
            contents: v006()?,
        },
        VectorFile {
            name: "v007_frame.json",
            contents: v007(&plain)?,
        },
        VectorFile {
            name: "v008_brick.json",
            contents: v008(&pw)?,
        },
        VectorFile {
            name: "v009_merkle.json",
            contents: v009(&pw)?,
        },
        VectorFile {
            name: "v010a_archive_plaintext.json",
            contents: archive_json("V0.10a", "plaintext", &plain)?,
        },
        VectorFile {
            name: "v010b_archive_password.json",
            contents: archive_json("V0.10b", "password", &pw)?,
        },
        VectorFile {
            name: "v013_name_policy.json",
            contents: v013()?,
        },
        VectorFile {
            name: "v014_rs.json",
            contents: v014()?,
        },
    ];
    Ok(files)
}

/// `sha256sum -c` compatible manifest over the vector files (sorted by name).
pub fn manifest_text(files: &[VectorFile]) -> String {
    let mut entries: Vec<(&str, &str)> = files
        .iter()
        .map(|f| (f.name, f.contents.as_str()))
        .collect();
    entries.sort_by(|a, b| a.0.cmp(b.0));
    let mut out = String::new();
    for (name, contents) in entries {
        out.push_str(&sha256_hex(contents.as_bytes()));
        out.push_str("  ");
        out.push_str(name);
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vector_files_are_deterministic_and_have_expected_ids() {
        let a = build_vector_files().unwrap();
        let b = build_vector_files().unwrap();
        assert_eq!(a.len(), 13);
        for (x, y) in a.iter().zip(b.iter()) {
            assert_eq!(x.name, y.name);
            assert_eq!(x.contents, y.contents);
            assert!(x.contents.starts_with("{\n"));
            assert!(x.contents.ends_with("}\n"));
        }
        let find = |name: &str| -> &str {
            a.iter()
                .find(|f| f.name == name)
                .map(|f| f.contents.as_str())
                .expect("vector present")
        };
        assert!(find("v001_varint.json").contains("\"id\": \"V0.01\""));
        assert!(find("v002_crc32c.json").contains("e3069283"));
        assert!(find("v003_constants.json").contains("pakt/keyslot/v1"));
        assert!(find("v004_hkdf.json").contains("82692e7f"));
        assert!(find("v005_argon2id.json").contains("0d640df5"));
        assert!(find("v006_keyslot.json").contains("3f00000000000000"));
        assert!(find("v007_frame.json").contains("000000000505"));
        assert!(find("v007_frame.json").contains("000000005454"));
        assert!(find("v008_brick.json").contains("\"id\": \"V0.08\""));
        assert!(find("v009_merkle.json").contains("\"id\": \"V0.09\""));
        assert!(find("v010a_archive_plaintext.json").contains("\"file_len\": 9375"));
        assert!(find("v010b_archive_password.json").contains("\"file_len\": 9426"));
        assert!(find("v013_name_policy.json").contains("\"loose_name_policy_byte\": 0"));
        assert!(find("v014_rs.json").contains("d636"));
    }

    #[test]
    fn manifest_text_has_thirteen_sorted_sha256_lines() {
        let files = build_vector_files().unwrap();
        let manifest = manifest_text(&files);
        let lines: Vec<&str> = manifest.lines().collect();
        assert_eq!(lines.len(), 13);
        let expected = [
            "v001_varint.json",
            "v002_crc32c.json",
            "v003_constants.json",
            "v004_hkdf.json",
            "v005_argon2id.json",
            "v006_keyslot.json",
            "v007_frame.json",
            "v008_brick.json",
            "v009_merkle.json",
            "v010a_archive_plaintext.json",
            "v010b_archive_password.json",
            "v013_name_policy.json",
            "v014_rs.json",
        ];
        for (line, name) in lines.iter().zip(expected.iter()) {
            assert!(line.ends_with(&format!("  {name}")));
            let (hash, _) = line.split_once("  ").unwrap();
            assert_eq!(hash.len(), 64);
            assert!(hash
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        }
    }
}
