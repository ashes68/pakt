//! Deterministic golden-vector files for `vector_set = v7` (M3-S1 dual
//! signatures, E-M3-03).
//!
//! V7.00 freezes a valid signed plaintext STORE archive with the fixture
//! Ed25519 + ML-DSA-65 key. V7.01–V7.03 tamper one signature or the key
//! fingerprint and expect `E_SIGNATURE`; V7.04 freezes structural SignatureBlock
//! and PAKSIGN1 negative cases (`E_FORMAT`/`E_MAGIC`/`E_VERSION`); V7.05 flips
//! `sb_mac` in both superblocks with recomputed CRC32C and expects `E_SIGNATURE`
//! (T22 signed); V7.06 asserts deterministic re-signing is byte-identical.

use crate::hexutil;
use crate::vectors::{manifest_text, sha256_hex, VectorFile};
use pakt_crypto::signature::SigningKeyPair;
use pakt_engine::archive::Secret;
use pakt_engine::archive::{M1PackOptions, M1_DIR_MODE, M1_FILE_MODE, M1_MAX_DECODER_MEM_KIB};
use pakt_engine::codec::M1Codec;
use pakt_engine::stream::{
    ArchiveReader, M1ArchivePlan, M1StreamEntry, M1StreamMeta, M1StreamingArchive,
};
use pakt_spec::consts::{
    SUPERBLOCK_CRC_COVERED_LEN, SUPERBLOCK_CRC_OFFSET, SUPERBLOCK_LEN, SUPERBLOCK_TAIL_LEN,
};
use pakt_spec::crc32c::crc32c;
use pakt_spec::error::{ErrorCode, PaktError};
use pakt_spec::signature::{SignatureBlock, SIGNATURE_BLOCK_LEN, SIGNATURE_MESSAGE_LEN};
use pakt_spec::superblock::{select_from_tail, Superblock};

const V7_UUID: [u8; 16] = [
    0x77, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
];
const V7_TS_NS: i64 = 1_700_000_000_000_000_000;
const V7_SALT: [u8; 32] = [0x77; 32];
const V7_DEK: [u8; 32] = [0; 32];
const V7_PAD_UNIT: u32 = 4096;
const V7_MAX_FRAME_RAW: u32 = 256;

fn fixture_ed_seed() -> [u8; 32] {
    let mut seed = [0u8; 32];
    for (i, b) in seed.iter_mut().enumerate() {
        *b = i as u8;
    }
    seed
}

fn fixture_ml_seed() -> [u8; 32] {
    let mut seed = [0u8; 32];
    for (i, b) in seed.iter_mut().enumerate() {
        *b = (0x80 + i) as u8;
    }
    seed
}

struct V7File {
    path: &'static str,
    kind: u8,
    payload: Vec<u8>,
}

fn files() -> Vec<V7File> {
    let multi = (0..700u32)
        .map(|i| (i.wrapping_mul(37) % 251) as u8)
        .collect();
    vec![
        V7File {
            path: "a.txt",
            kind: 1,
            payload: b"hello signed".to_vec(),
        },
        V7File {
            path: "multi.bin",
            kind: 1,
            payload: multi,
        },
        V7File {
            path: "sub",
            kind: 2,
            payload: Vec::new(),
        },
    ]
}

fn format_err(msg: &'static str) -> PaktError {
    PaktError::new(ErrorCode::Format, msg)
}

fn stream_err(error: pakt_engine::stream::StreamError) -> PaktError {
    match error {
        pakt_engine::stream::StreamError::Pakt(error) => error,
        pakt_engine::stream::StreamError::Io(_) => {
            format_err("unexpected I/O in in-memory vector writer")
        }
    }
}

fn build_signed_archive(
    files: &[V7File],
    key: &SigningKeyPair,
) -> Result<(Vec<u8>, Superblock, SignatureBlock), PaktError> {
    let entries: Vec<M1StreamEntry> = files
        .iter()
        .map(|file| M1StreamEntry {
            path: file.path.to_string(),
            kind: file.kind,
            size: file.payload.len() as u64,
            mode: if file.kind == 2 {
                M1_DIR_MODE
            } else {
                M1_FILE_MODE
            },
            mtime_ns: V7_TS_NS,
        })
        .collect();
    let options = M1PackOptions {
        max_frame_raw: V7_MAX_FRAME_RAW,
        max_decoder_mem_kib: M1_MAX_DECODER_MEM_KIB,
        content_hash: true,
        ..M1PackOptions::default()
    };
    if options.codec != M1Codec::Store || options.pad_unit != V7_PAD_UNIT {
        return Err(format_err(
            "v7 vector requires default STORE/pad_unit options",
        ));
    }
    let mut writer = M1StreamingArchive::new_with_plan(
        Vec::new(),
        &entries,
        &options,
        M1StreamMeta {
            created_ns: V7_TS_NS,
            uuid: V7_UUID,
            salt: V7_SALT,
            dek: &V7_DEK,
            secret: Secret::Plaintext,
            signing_key: Some(key),
        },
        M1ArchivePlan::default(),
    )?;
    for (idx, file) in files.iter().enumerate() {
        if file.kind != 1 {
            continue;
        }
        writer.begin_file(idx).map_err(stream_err)?;
        for chunk in file.payload.chunks(200) {
            writer.push_file_chunk(chunk).map_err(stream_err)?;
        }
        writer.end_file().map_err(stream_err)?;
    }
    let (archive, _summary) = writer.finish().map_err(stream_err)?;
    let source = pakt_engine::source::MemorySource::new(&archive);
    let verified = pakt_engine::stream::verify_archive_source_with_options(
        &source,
        archive.len() as u64,
        Secret::Plaintext,
        None,
        pakt_engine::pipeline::ReadOptions::sequential(),
    )?;
    if verified.signature_fingerprint != Some(key.fingerprint()) {
        return Err(format_err("v7 vector signature fingerprint missing"));
    }
    let reader = ArchiveReader::open(&source, archive.len() as u64, Secret::Plaintext)?;
    for (idx, file) in files.iter().enumerate() {
        let mut out = Vec::new();
        if file.kind == 1 {
            reader.stream_file(idx, &mut out).map_err(stream_err)?;
            if out != file.payload {
                return Err(format_err("v7 vector extracted bytes mismatch"));
            }
        }
    }
    let sb = select_from_tail(&archive[archive.len() - SUPERBLOCK_TAIL_LEN..])?.superblock;
    let sig_start = sb.signature_offset as usize;
    let sig_end = sig_start + SIGNATURE_BLOCK_LEN;
    if sb.signature_len as usize != SIGNATURE_BLOCK_LEN || sig_end != archive.len() - 1024 {
        return Err(format_err("v7 vector signature layout mismatch"));
    }
    let block = SignatureBlock::decode(&archive[sig_start..sig_end])?;
    Ok((archive, sb, block))
}

fn sb_offsets(archive: &[u8]) -> (usize, usize) {
    let primary = archive.len() - SUPERBLOCK_TAIL_LEN;
    let mirror = primary + SUPERBLOCK_LEN;
    (primary, mirror)
}

fn archive_json_fields(archive: &[u8], sb: &Superblock, prefix: &str) -> String {
    let (sb_primary, sb_mirror) = sb_offsets(archive);
    format!(
        "{prefix}\"signature_offset\": {},\n  \"signature_len\": {},\n  \"superblock_offset\": {sb_primary},\n  \"superblock_mirror_offset\": {sb_mirror},\n  \"archive_len\": {},\n  \"archive_sha256\": \"{}\",\n  \"archive_hex\": \"{}\"",
        sb.signature_offset,
        sb.signature_len,
        archive.len(),
        sha256_hex(archive),
        hexutil::encode(archive),
    )
}

fn archive_vector(
    id: &str,
    name: &'static str,
    description: &'static str,
    archive: &[u8],
    sb: &Superblock,
    key: &SigningKeyPair,
    extra: &str,
) -> VectorFile {
    let (ed_pk, ml_pk) = key.public_keys();
    let key_file = key.to_file_bytes();
    let (sb_primary, _) = sb_offsets(archive);
    let sb_bytes = &archive[sb_primary..sb_primary + SUPERBLOCK_LEN];
    let contents = format!(
        "{{\n  \"vector_set\": \"v7\",\n  \"id\": \"{id}\",\n  \"description\": \"{description}\",\n  \"ed25519_seed_hex\": \"{}\",\n  \"ml_dsa_65_seed_hex\": \"{}\",\n  \"key_file_hex\": \"{}\",\n  \"ed25519_public_key_hex\": \"{}\",\n  \"ml_dsa_65_public_key_hex\": \"{}\",\n  \"key_fingerprint_hex\": \"{}\",\n  \"uuid_hex\": \"{}\",\n  \"created_ns\": {V7_TS_NS},\n  \"salt_hex\": \"{}\",\n  \"dek_hex\": \"{}\",\n  \"flags\": {},\n  \"signature_message_offset\": 0,\n  \"signature_message_len\": {SIGNATURE_MESSAGE_LEN},\n  \"signature_block_len\": {SIGNATURE_BLOCK_LEN},\n  \"signature_block_hex\": \"{}\",\n  \"superblock_prefix272_hex\": \"{}\",\n  {extra}{}\n}}\n",
        hexutil::encode(&fixture_ed_seed()),
        hexutil::encode(&fixture_ml_seed()),
        hexutil::encode(&key_file[..]),
        hexutil::encode(&ed_pk),
        hexutil::encode(&ml_pk),
        hexutil::encode(&key.fingerprint()),
        hexutil::encode(&V7_UUID),
        hexutil::encode(&V7_SALT),
        hexutil::encode(&V7_DEK),
        sb.flags,
        hexutil::encode(&archive[sb.signature_offset as usize..sb.signature_offset as usize + SIGNATURE_BLOCK_LEN]),
        hexutil::encode(&sb_bytes[..SIGNATURE_MESSAGE_LEN]),
        archive_json_fields(archive, sb, ""),
    );
    VectorFile { name, contents }
}

/// Build all v7 golden vector files deterministically.
pub fn build_v7_vector_files() -> Result<Vec<VectorFile>, PaktError> {
    let key = SigningKeyPair::from_seeds(&fixture_ed_seed(), &fixture_ml_seed());
    let files = files();
    let (base, sb, block) = build_signed_archive(&files, &key)?;
    let sig_offset = sb.signature_offset as usize;

    // V7.01: flip Ed25519 signature byte [42,106) relative to block start.
    let mut tampered_ed = base.clone();
    tampered_ed[sig_offset + 42] ^= 1;
    let v701 = archive_vector(
        "V7.01",
        "v701_tampered_ed25519_signature.json",
        "Ed25519 signature bit flip only; ML-DSA-65 signature and fingerprint remain intact; expected E_SIGNATURE",
        &tampered_ed,
        &sb,
        &key,
        "  \"expected_error\": \"E_SIGNATURE\",\n  \"expected_error_code\": 22,\n  \"tamper\": {\"block_offset\": 42, \"xor\": 1, \"field\": \"ed25519_sig\"},\n",
    );

    // V7.02: flip ML-DSA-65 signature byte [2064,5373) relative to block start.
    let mut tampered_ml = base.clone();
    tampered_ml[sig_offset + 2064] ^= 1;
    let v702 = archive_vector(
        "V7.02",
        "v702_tampered_ml_dsa_65_signature.json",
        "ML-DSA-65 signature bit flip only; Ed25519 signature and fingerprint remain intact; expected E_SIGNATURE",
        &tampered_ml,
        &sb,
        &key,
        "  \"expected_error\": \"E_SIGNATURE\",\n  \"expected_error_code\": 22,\n  \"tamper\": {\"block_offset\": 2064, \"xor\": 1, \"field\": \"mldsa65_sig\"},\n",
    );

    // V7.03: flip key fingerprint byte [5373,5405).
    let mut tampered_fp = base.clone();
    tampered_fp[sig_offset + 5373] ^= 1;
    let v703 = archive_vector(
        "V7.03",
        "v703_tampered_key_fingerprint.json",
        "Key fingerprint bit flip only; both signatures remain mathematically valid but BLAKE3(pk_ed25519||pk_mldsa65) mismatch; expected E_SIGNATURE",
        &tampered_fp,
        &sb,
        &key,
        "  \"expected_error\": \"E_SIGNATURE\",\n  \"expected_error_code\": 22,\n  \"tamper\": {\"block_offset\": 5373, \"xor\": 1, \"field\": \"key_fingerprint\"},\n",
    );

    // V7.04: structural negative cases (SignatureBlock and PAKSIGN1).
    let block_hex = hexutil::encode(&block.encode());
    let key_file = key.to_file_bytes();
    let key_hex = hexutil::encode(&key_file[..]);
    let structural = format!(
        "{{\n  \"vector_set\": \"v7\",\n  \"id\": \"V7.04\",\n  \"description\": \"Structural SignatureBlock and PAKSIGN1 negative cases; all map to E_FORMAT/E_MAGIC/E_VERSION before any cryptographic check\",\n  \"base_signature_block_hex\": \"{}\",\n  \"signature_block_negative\": [\n    {{\"name\": \"alg_count_1\", \"offset\": 0, \"patch_hex\": \"0100\", \"expected_error\": \"E_FORMAT\"}},\n    {{\"name\": \"reserved_nonzero\", \"offset\": 2, \"patch_hex\": \"0100\", \"expected_error\": \"E_FORMAT\"}},\n    {{\"name\": \"entry1_alg_id_2\", \"offset\": 4, \"patch_hex\": \"0200\", \"expected_error\": \"E_FORMAT\"}},\n    {{\"name\": \"entry1_pk_len_31\", \"offset\": 6, \"patch_hex\": \"1f00\", \"expected_error\": \"E_FORMAT\"}},\n    {{\"name\": \"entry1_sig_len_63\", \"offset\": 40, \"patch_hex\": \"3f00\", \"expected_error\": \"E_FORMAT\"}},\n    {{\"name\": \"entry2_alg_id_1\", \"offset\": 106, \"patch_hex\": \"0100\", \"expected_error\": \"E_FORMAT\"}},\n    {{\"name\": \"entry2_pk_len_1951\", \"offset\": 108, \"patch_hex\": \"9f07\", \"expected_error\": \"E_FORMAT\"}},\n    {{\"name\": \"entry2_sig_len_3308\", \"offset\": 2062, \"patch_hex\": \"ec0c\", \"expected_error\": \"E_FORMAT\"}},\n    {{\"name\": \"truncated_5404\", \"truncate_len\": 5404, \"expected_error\": \"E_FORMAT\"}},\n    {{\"name\": \"appended_5406\", \"append_hex\": \"00\", \"expected_error\": \"E_FORMAT\"}}\n  ],\n  \"base_key_file_hex\": \"{}\",\n  \"key_file_negative\": [\n    {{\"name\": \"magic\", \"offset\": 0, \"patch_hex\": \"58\", \"expected_error\": \"E_MAGIC\"}},\n    {{\"name\": \"version_2\", \"offset\": 8, \"patch_hex\": \"0200\", \"expected_error\": \"E_VERSION\"}},\n    {{\"name\": \"kind_2\", \"offset\": 10, \"patch_hex\": \"0200\", \"expected_error\": \"E_FORMAT\"}},\n    {{\"name\": \"reserved_nonzero\", \"offset\": 12, \"patch_hex\": \"01000000\", \"expected_error\": \"E_FORMAT\"}},\n    {{\"name\": \"short_79\", \"truncate_len\": 79, \"expected_error\": \"E_FORMAT\"}},\n    {{\"name\": \"long_81\", \"append_hex\": \"00\", \"expected_error\": \"E_FORMAT\"}}\n  ]\n}}\n",
        block_hex, key_hex
    );

    // V7.05: T22 signed — flip sb_mac[0] in both copies and recompute CRC32C.
    let mut t22 = base.clone();
    let (sb_primary, sb_mirror) = sb_offsets(&t22);
    for base_off in [sb_primary, sb_mirror] {
        let mut sb_copy = t22[base_off..base_off + SUPERBLOCK_LEN].to_vec();
        sb_copy[240] ^= 1;
        let crc = crc32c(&sb_copy[..SUPERBLOCK_CRC_COVERED_LEN]);
        sb_copy[SUPERBLOCK_CRC_OFFSET..SUPERBLOCK_CRC_OFFSET + 4]
            .copy_from_slice(&crc.to_le_bytes());
        t22[base_off..base_off + SUPERBLOCK_LEN].copy_from_slice(&sb_copy);
    }
    let mut sb_t22 = sb;
    sb_t22.sb_mac[0] ^= 1;
    let v705 = archive_vector(
        "V7.05",
        "v705_tampered_sb_mac.json",
        "Signed T22: sb_mac[0] flipped in both superblocks with recomputed sb_crc32c; signature message [0,272) includes sb_mac, so verification must fail with E_SIGNATURE before sb_mac check",
        &t22,
        &sb_t22,
        &key,
        "  \"expected_error\": \"E_SIGNATURE\",\n  \"expected_error_code\": 22,\n  \"tamper\": {\"superblock_offset\": 240, \"xor\": 1, \"field\": \"sb_mac_both_copies\", \"recomputed_crc32c\": true},\n",
    );

    // V7.06: deterministic re-sign assertion (same archive bytes and signatures).
    let existing_sb = &base[sb_primary..sb_primary + SUPERBLOCK_LEN];
    let expected_sig = &base[sig_offset..sig_offset + SIGNATURE_BLOCK_LEN];
    let mut prefix = [0u8; SIGNATURE_MESSAGE_LEN];
    prefix.copy_from_slice(&existing_sb[..SIGNATURE_MESSAGE_LEN]);
    let resigned_block = key.sign_superblock(&prefix)?;
    let resigned_identical = sb.to_bytes()?.as_slice() == existing_sb
        && resigned_block.encode().as_slice() == expected_sig;
    if !resigned_identical {
        return Err(format_err("v7 re-sign determinism assertion failed"));
    }
    let base_sha = sha256_hex(&base);
    let v706 = format!(
        "{{\n  \"vector_set\": \"v7\",\n  \"id\": \"V7.06\",\n  \"description\": \"Deterministic re-sign check: sealing the V7.00 superblock again with the same key reproduces the exact superblock and SignatureBlock bytes\",\n  \"source\": \"V7.00\",\n  \"source_archive_sha256\": \"{base_sha}\",\n  \"resigned_archive_sha256\": \"{base_sha}\",\n  \"byte_identical\": true,\n  \"ed25519_seed_hex\": \"{}\",\n  \"ml_dsa_65_seed_hex\": \"{}\",\n  \"key_fingerprint_hex\": \"{}\",\n  \"superblock_sha256\": \"{}\",\n  \"signature_block_sha256\": \"{}\"\n}}\n",
        hexutil::encode(&fixture_ed_seed()),
        hexutil::encode(&fixture_ml_seed()),
        hexutil::encode(&key.fingerprint()),
        sha256_hex(existing_sb),
        sha256_hex(expected_sig),
    );

    let extra = format!(
        "  \"expected_error\": \"none\",\n  \"expected_key_fingerprint_hex\": \"{}\",\n",
        hexutil::encode(&key.fingerprint())
    );
    let v700 = archive_vector(
        "V7.00",
        "v700_signed_archive.json",
        "Deterministic plaintext STORE archive signed with the fixture Ed25519 + ML-DSA-65 key via pack --sign-key; verifies with key_fingerprint",
        &base,
        &sb,
        &key,
        &extra,
    );

    Ok(vec![
        v700,
        v701,
        v702,
        v703,
        VectorFile {
            name: "v704_structural_negative_blocks.json",
            contents: structural,
        },
        v705,
        VectorFile {
            name: "v706_resign_determinism.json",
            contents: v706,
        },
    ])
}

/// `sha256sum -c` compatible manifest for the v7 vector set.
pub fn manifest_text_v7(files: &[VectorFile]) -> String {
    manifest_text(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v7_vectors_are_deterministic_and_cover_signed_positive_negative() {
        let files = build_v7_vector_files().expect("v7 vectors");
        let again = build_v7_vector_files().expect("v7 vectors repeat");
        assert_eq!(files.len(), 7);
        for (a, b) in files.iter().zip(again.iter()) {
            assert_eq!(a.contents, b.contents, "v7 vectors must be deterministic");
        }
        assert!(files[0].contents.contains("\"id\": \"V7.00\""));
        assert!(files[1].contents.contains("\"id\": \"V7.01\""));
        assert!(files[2].contents.contains("\"id\": \"V7.02\""));
        assert!(files[3].contents.contains("\"id\": \"V7.03\""));
        assert!(files[4].contents.contains("\"id\": \"V7.04\""));
        assert!(files[5].contents.contains("\"id\": \"V7.05\""));
        assert!(files[6].contents.contains("\"id\": \"V7.06\""));
        assert!(files[0].contents.contains("\"expected_error\": \"none\""));
        assert!(files[1]
            .contents
            .contains("\"expected_error\": \"E_SIGNATURE\""));
        assert!(files[5]
            .contents
            .contains("\"expected_error\": \"E_SIGNATURE\""));
        assert!(files[4].contents.contains("\"name\": \"alg_count_1\""));
        assert!(files[4].contents.contains("\"name\": \"magic\""));
        assert!(files[6].contents.contains("\"byte_identical\": true"));
    }
}
