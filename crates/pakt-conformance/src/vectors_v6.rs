//! Deterministic golden-vector files for `vector_set = v6` (M2-S6).
//!
//! V6.00 freezes a plaintext STORE archive written through the default
//! `M1PackOptions` (content hashes enabled by D-M2-09), including an empty
//! file, a directory and a multi-frame/multi-extent file. V6.01 freezes the
//! same inputs with `content_hash = false` (CLI `--no-content-hash`).

use crate::hexutil;
use crate::vectors::{manifest_text, sha256_hex, VectorFile};
use pakt_engine::archive::Secret;
use pakt_engine::archive::{M1PackOptions, M1_DIR_MODE, M1_FILE_MODE, M1_MAX_DECODER_MEM_KIB};
use pakt_engine::codec::M1Codec;
use pakt_engine::stream::{
    ArchiveReader, M1ArchivePlan, M1StreamEntry, M1StreamMeta, M1StreamSummary, M1StreamingArchive,
};
use pakt_spec::consts::SUPERBLOCK_TAIL_LEN;
use pakt_spec::error::{ErrorCode, PaktError};
use pakt_spec::manifest::decode_manifest;
use pakt_spec::superblock::select_from_tail;

const V6_UUID: [u8; 16] = [
    0x66, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
];
const V6_TS_NS: i64 = 1_700_000_000_000_000_000;
const V6_SALT: [u8; 32] = [0x66; 32];
const V6_DEK: [u8; 32] = [0; 32];
const V6_PAD_UNIT: u32 = 4096;
const V6_MAX_FRAME_RAW: u32 = 256;

struct V6File {
    path: &'static str,
    kind: u8,
    payload: Vec<u8>,
}

fn files() -> Vec<V6File> {
    let multi = (0..700u32)
        .map(|i| (i.wrapping_mul(37) % 251) as u8)
        .collect();
    vec![
        V6File {
            path: "a.txt",
            kind: 1,
            payload: b"hello".to_vec(),
        },
        V6File {
            path: "empty.bin",
            kind: 1,
            payload: Vec::new(),
        },
        V6File {
            path: "multi.bin",
            kind: 1,
            payload: multi,
        },
        V6File {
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

fn build_archive(
    files: &[V6File],
    content_hash: bool,
) -> Result<(Vec<u8>, Vec<u8>, M1StreamSummary), PaktError> {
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
            mtime_ns: V6_TS_NS,
        })
        .collect();
    let options = M1PackOptions {
        max_frame_raw: V6_MAX_FRAME_RAW,
        max_decoder_mem_kib: M1_MAX_DECODER_MEM_KIB,
        content_hash,
        ..M1PackOptions::default()
    };
    if options.codec != M1Codec::Store || options.pad_unit != V6_PAD_UNIT {
        return Err(format_err(
            "v6 vector requires default STORE/pad_unit options",
        ));
    }
    let mut writer = M1StreamingArchive::new_with_plan(
        Vec::new(),
        &entries,
        &options,
        M1StreamMeta {
            created_ns: V6_TS_NS,
            uuid: V6_UUID,
            salt: V6_SALT,
            dek: &V6_DEK,
            secret: Secret::Plaintext,
            signing_key: None,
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
    let (archive, summary) = writer.finish().map_err(stream_err)?;
    let source = pakt_engine::source::MemorySource::new(&archive);
    pakt_engine::stream::verify_archive_source_full(
        &source,
        archive.len() as u64,
        Secret::Plaintext,
        None,
    )?;
    let reader = ArchiveReader::open(&source, archive.len() as u64, Secret::Plaintext)?;
    for (idx, file) in files.iter().enumerate() {
        let mut out = Vec::new();
        if file.kind == 1 {
            reader.stream_file(idx, &mut out).map_err(stream_err)?;
            if out != file.payload {
                return Err(format_err("v6 vector extracted bytes mismatch"));
            }
        }
        let entry = &reader.entries()[idx];
        if entry.content_hash.is_some() != (content_hash && file.kind == 1) {
            return Err(format_err("v6 vector content hash flag mismatch"));
        }
    }
    let sb = select_from_tail(&archive[archive.len() - SUPERBLOCK_TAIL_LEN..])?.superblock;
    let manifest = pakt_engine::layout::read_manifest_bytes(&source, &sb, &V6_DEK)?;
    Ok((archive, manifest, summary))
}

fn build_vector(content_hash: bool, id: &str, name: &'static str) -> Result<VectorFile, PaktError> {
    let files = files();
    let (archive, manifest, summary) = build_archive(&files, content_hash)?;
    let view = decode_manifest(&manifest)?;
    let manifest_files: Vec<_> = view.files.iter().collect::<Result<Vec<_>, _>>()?;
    if manifest_files.len() != files.len() {
        return Err(format_err("v6 manifest file count mismatch"));
    }
    let filenames = files
        .iter()
        .zip(manifest_files.iter())
        .map(|(file, entry)| {
            if entry.path != file.path || entry.kind != file.kind {
                return Err(format_err("v6 manifest file order mismatch"));
            }
            let expected_flags = u8::from(content_hash && file.kind == 1);
            if entry.flags != expected_flags
                || entry.content_hash.is_some() != (expected_flags == 1)
                || entry.size != file.payload.len() as u64
            {
                return Err(format_err("v6 manifest hash metadata mismatch"));
            }
            let hash = entry
                .content_hash
                .map(|value| format!("\"{}\"", hexutil::encode(value)))
                .unwrap_or_else(|| "null".to_string());
            Ok(format!(
                "    {{\"path\": \"{}\", \"kind\": {}, \"size\": {}, \"flags\": {}, \"content_hash\": {}, \"data_sha256\": \"{}\", \"data_hex\": \"{}\"}}",
                file.path,
                file.kind,
                file.payload.len(),
                entry.flags,
                hash,
                sha256_hex(&file.payload),
                hexutil::encode(&file.payload),
            ))
        })
        .collect::<Result<Vec<_>, PaktError>>()?;
    let hashed_files = manifest_files
        .iter()
        .filter(|entry| entry.content_hash.is_some())
        .count();
    let description = if content_hash {
        "Deterministic plaintext STORE archive from default options with content_hash on (D-M2-09); covers empty, directory and multi-extent entries"
    } else {
        "Deterministic plaintext STORE archive with content_hash explicitly disabled; all regular files keep flags=0"
    };
    let contents = format!(
        "{{\n  \"vector_set\": \"v6\",\n  \"id\": \"{id}\",\n  \"description\": \"{description}\",\n  \"uuid_hex\": \"{}\",\n  \"created_ns\": {V6_TS_NS},\n  \"salt_hex\": \"{}\",\n  \"dek_hex\": \"{}\",\n  \"secret\": \"plaintext\",\n  \"options\": {{\"codec\": \"store\", \"codec_id\": 0, \"max_frame_raw\": {V6_MAX_FRAME_RAW}, \"pad_unit\": {V6_PAD_UNIT}, \"max_decoder_mem_kib\": {M1_MAX_DECODER_MEM_KIB}, \"name_policy\": 1, \"content_hash\": {content_hash}}},\n  \"files\": [\n{}\n  ],\n  \"expected\": {{\"total_bricks\": {}, \"data_bricks\": {}, \"manifest_brick\": {}, \"manifest_brick_count\": {}, \"hashed_files\": {hashed_files}}},\n  \"manifest_len\": {},\n  \"manifest_sha256\": \"{}\",\n  \"archive_len\": {},\n  \"archive_sha256\": \"{}\",\n  \"archive_hex\": \"{}\"\n}}\n",
        hexutil::encode(&V6_UUID),
        hexutil::encode(&V6_SALT),
        hexutil::encode(&V6_DEK),
        filenames.join(",\n"),
        summary.total_bricks,
        summary.data_bricks,
        summary.manifest_brick,
        summary.manifest_brick_count,
        manifest.len(),
        sha256_hex(&manifest),
        archive.len(),
        sha256_hex(&archive),
        hexutil::encode(&archive),
    );
    Ok(VectorFile { name, contents })
}

/// Build all v6 golden vector files deterministically.
pub fn build_v6_vector_files() -> Result<Vec<VectorFile>, PaktError> {
    Ok(vec![
        build_vector(true, "V6.00", "v600_content_hash_default_archive.json")?,
        build_vector(false, "V6.01", "v601_content_hash_opt_out_archive.json")?,
    ])
}

/// `sha256sum -c` compatible manifest for the v6 vector set.
pub fn manifest_text_v6(files: &[VectorFile]) -> String {
    manifest_text(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v6_vectors_are_deterministic_and_cover_default_and_opt_out() {
        let files = build_v6_vector_files().expect("v6 vectors");
        let again = build_v6_vector_files().expect("v6 vectors repeat");
        assert_eq!(files.len(), 2);
        assert_eq!(files[0].name, "v600_content_hash_default_archive.json");
        assert_eq!(files[1].name, "v601_content_hash_opt_out_archive.json");
        for (a, b) in files.iter().zip(again.iter()) {
            assert_eq!(a.contents, b.contents, "v6 vectors must be deterministic");
        }
        assert!(files[0].contents.contains("\"id\": \"V6.00\""));
        assert!(files[1].contents.contains("\"id\": \"V6.01\""));
        assert!(files[0].contents.contains("\"content_hash\": true"));
        assert!(files[1].contents.contains("\"content_hash\": false"));
        assert!(files[0].contents.contains("\"hashed_files\": 3"));
        assert!(files[1].contents.contains("\"hashed_files\": 0"));
        assert!(files[0].contents.contains("\"path\": \"empty.bin\""));
        assert!(files[0].contents.contains("\"path\": \"multi.bin\""));
        assert!(files[0].contents.contains("\"path\": \"sub\""));
    }
}
