//! Deterministic JSON golden-vector files for `vector_set = v0` (V0.07–V0.10).

use crate::archive::{
    build_minimal_archive, ArchiveMode, MinimalArchive, M0_MANIFEST_LEN, PAD_UNIT,
};
use crate::hexutil;
use pakt_crypto::brick::SealedBrick;
use pakt_spec::consts::BRICK_HEADER_LEN;
use pakt_spec::error::{ErrorCode, PaktError};
use pakt_spec::frame::FrameHeader;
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

/// Build all M0-S6 golden-vector files in deterministic order.
pub fn build_vector_files() -> Result<Vec<VectorFile>, PaktError> {
    let plain = build_minimal_archive(ArchiveMode::Plaintext)?;
    let pw = build_minimal_archive(ArchiveMode::Password)?;
    let files = vec![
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
        assert_eq!(a.len(), 5);
        for (x, y) in a.iter().zip(b.iter()) {
            assert_eq!(x.name, y.name);
            assert_eq!(x.contents, y.contents);
            assert!(x.contents.starts_with("{\n"));
            assert!(x.contents.ends_with("}\n"));
            assert!(!x.contents.contains("\"id\": \"V0.07\"") || x.name == "v007_frame.json");
        }
        assert!(a[0].contents.contains("\"id\": \"V0.07\""));
        assert!(a[0].contents.contains("000000000505"));
        assert!(a[0].contents.contains("000000005454"));
        assert!(a[1].contents.contains("\"id\": \"V0.08\""));
        assert!(a[2].contents.contains("\"id\": \"V0.09\""));
        assert!(a[3].contents.contains("\"id\": \"V0.10a\""));
        assert!(a[3].contents.contains("\"file_len\": 9375"));
        assert!(a[4].contents.contains("\"id\": \"V0.10b\""));
        assert!(a[4].contents.contains("\"file_len\": 9426"));
    }

    #[test]
    fn manifest_text_has_five_sorted_sha256_lines() {
        let files = build_vector_files().unwrap();
        let manifest = manifest_text(&files);
        let lines: Vec<&str> = manifest.lines().collect();
        assert_eq!(lines.len(), 5);
        assert!(lines[0].ends_with("  v007_frame.json"));
        assert!(lines[1].ends_with("  v008_brick.json"));
        assert!(lines[2].ends_with("  v009_merkle.json"));
        assert!(lines[3].ends_with("  v010a_archive_plaintext.json"));
        assert!(lines[4].ends_with("  v010b_archive_password.json"));
        for line in lines {
            let (hash, _) = line.split_once("  ").unwrap();
            assert_eq!(hash.len(), 64);
            assert!(hash
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        }
    }
}
