//! Integration test for the `pakt-engine` v0 public surface.
//!
//! All archive operations under test go through items re-exported at the
//! crate root. The fixture itself is built with the crate's own in-memory M1
//! builder (implementation detail, intentionally not part of the v0 promise).

use pakt_engine::archive::{
    build_m1_archive_with_options, M1PackEntry, M1PackInput, M1PackOptions,
};
use pakt_engine::{
    inspect_archive_source, verify_archive_source_full, verify_archive_source_with_options,
    ArchiveReader, FileSource, MemorySource, ReadOptions, Secret,
};

const UUID: [u8; 16] = [0x11; 16];
const SALT: [u8; 32] = [0x22; 32];
const DEK: [u8; 32] = [0x33; 32];
const TS: i64 = 1_700_000_000_000_000_000;

fn plaintext_archive() -> Vec<u8> {
    let entries = [
        M1PackEntry {
            path: "dir",
            kind: 2,
            data: b"",
            mode: 0o040755,
            mtime_ns: TS,
        },
        M1PackEntry {
            path: "dir/nested.bin",
            kind: 1,
            data: &[0u8, 1, 2, 3, 4, 250],
            mode: 0o100644,
            mtime_ns: TS,
        },
        M1PackEntry {
            path: "hello.txt",
            kind: 1,
            data: b"hello world",
            mode: 0o100644,
            mtime_ns: TS,
        },
    ];
    let input = M1PackInput {
        entries: &entries,
        created_ns: TS,
        uuid: UUID,
        salt: SALT,
        dek: &DEK,
        secret: Secret::Plaintext,
    };
    build_m1_archive_with_options(&input, &M1PackOptions::default()).expect("build fixture")
}

#[test]
fn v0_root_exports_cover_inspect_verify_open_list_and_stream() {
    let bytes = plaintext_archive();
    let len = bytes.len() as u64;
    let source = MemorySource::new(&bytes);

    let info = inspect_archive_source(&source, len).expect("inspect");
    assert_eq!(info.file_len, bytes.len());
    assert!(!info.used_mirror);

    let summary = verify_archive_source_with_options(
        &source,
        len,
        Secret::Plaintext,
        None,
        ReadOptions::sequential(),
    )
    .expect("verify");
    assert_eq!(summary.entries.len(), 3);
    assert_eq!(summary.merkle_root, info.superblock.merkle_root);
    assert!(summary.signature_fingerprint.is_none());
    let paths: Vec<&str> = summary.entries.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(paths, ["dir", "dir/nested.bin", "hello.txt"]);

    let full =
        verify_archive_source_full(&source, len, Secret::Plaintext, None).expect("verify full");
    assert_eq!(full.merkle_root, summary.merkle_root);
    assert_eq!(full.name_policy, summary.name_policy);

    let reader = ArchiveReader::open(&source, len, Secret::Plaintext).expect("open reader");
    assert_eq!(reader.entries().len(), 3);
    assert_eq!(reader.name_policy(), summary.name_policy);

    let nested = reader.find_file("dir/nested.bin").expect("find member");
    assert_eq!(reader.entries()[nested].size, 6);
    let mut out = Vec::new();
    let written = reader
        .stream_file_with_options(nested, &mut out, ReadOptions::sequential())
        .expect("stream member");
    assert_eq!(written, 6);
    assert_eq!(out, [0u8, 1, 2, 3, 4, 250]);

    let hello = reader.find_file("hello.txt").expect("find hello");
    let mut text = Vec::new();
    reader.stream_file(hello, &mut text).expect("stream simple");
    assert_eq!(text, b"hello world");
}

#[test]
fn file_source_reads_the_same_archive_from_disk() {
    let bytes = plaintext_archive();
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let path = std::env::temp_dir().join(format!(
        "pakt-engine-v0-{}-{stamp}.pakt",
        std::process::id()
    ));
    std::fs::write(&path, &bytes).expect("write fixture");

    let source = FileSource::open(&path).expect("open file source");
    assert_eq!(source.len(), bytes.len() as u64);
    let info = inspect_archive_source(&source, source.len()).expect("inspect");
    assert_eq!(info.superblock.merkle_root.len(), 32);

    let summary = verify_archive_source_with_options(
        &source,
        source.len(),
        Secret::Plaintext,
        Some(info.superblock.merkle_root),
        ReadOptions::sequential(),
    )
    .expect("verify with expected root");
    assert_eq!(summary.entries.len(), 3);

    let reader = ArchiveReader::open(source, bytes.len() as u64, Secret::Plaintext).expect("open");
    let idx = reader.find_file("hello.txt").expect("hello");
    let mut out = Vec::new();
    reader.stream_file(idx, &mut out).expect("stream");
    assert_eq!(out, b"hello world");

    let _ = std::fs::remove_file(&path);
}

#[test]
fn tampered_payload_fails_verification() {
    let mut bytes = plaintext_archive();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x01;

    let source = MemorySource::new(&bytes);
    let err = verify_archive_source_with_options(
        &source,
        bytes.len() as u64,
        Secret::Plaintext,
        None,
        ReadOptions::sequential(),
    )
    .expect_err("tampered archive must fail verification");
    assert_eq!(err.code.code(), pakt_engine::ErrorCode::BrickAuth.code());
}
