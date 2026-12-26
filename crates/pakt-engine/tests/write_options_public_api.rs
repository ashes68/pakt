use pakt_engine::{
    pack_paths_with_write_options, Codec, ErrorCode, PackEntry, PackOptions, PushArchiveWriter,
    Secret, WriteOptions, DEFAULT_WRITE_THREADS, DESKTOP_WRITE_WINDOW_BUDGET_KIB, MAX_WRITE_SLOTS,
};
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let path = std::env::temp_dir().join(format!(
        "pakt-write-options-{tag}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&path).unwrap();
    path
}

#[test]
fn write_options_public_surface_and_validation() {
    assert_eq!(DEFAULT_WRITE_THREADS, 1);
    assert_eq!(MAX_WRITE_SLOTS, 64);
    assert_eq!(DESKTOP_WRITE_WINDOW_BUDGET_KIB, 262_144);

    let sequential = WriteOptions::sequential();
    assert_eq!(sequential, WriteOptions::default());
    assert_eq!(sequential.threads(), 1);
    assert_eq!(
        sequential.max_inflight_mem_kib(),
        DESKTOP_WRITE_WINDOW_BUDGET_KIB
    );

    let explicit = WriteOptions::new(4, 65_536);
    assert_eq!(explicit.threads(), 4);
    assert_eq!(explicit.max_inflight_mem_kib(), 65_536);
    assert!(explicit.validate().is_ok());
    assert_eq!(explicit.effective_slots(16_384), 4);
    assert_eq!(explicit.effective_slots(65_536), 1);
    assert_eq!(
        WriteOptions::with_threads(100).effective_slots(1),
        MAX_WRITE_SLOTS
    );

    let invalid = WriteOptions::new(0, 1024);
    let error = invalid.validate().unwrap_err();
    assert_eq!(error.code, ErrorCode::Arg);
    assert_eq!(invalid.effective_slots(1), 0);
}

#[test]
fn pack_and_push_public_entry_points_accept_write_options() {
    let dir = temp_dir("entry");
    let input = dir.join("input.bin");
    let payload: Vec<u8> = (0..150_000usize).map(|i| (i % 23) as u8).collect();
    fs::write(&input, &payload).unwrap();
    let options = PackOptions {
        codec: Codec::PaktLz,
        ..PackOptions::default()
    };

    let bad_out = dir.join("bad.pakt");
    let error = pack_paths_with_write_options(
        &bad_out,
        &[&input],
        Secret::Plaintext,
        &options,
        WriteOptions::with_threads(0),
    )
    .unwrap_err();
    assert!(matches!(error, pakt_engine::EngineError::Pakt(ref e) if e.code == ErrorCode::Arg));
    assert!(!bad_out.exists());

    let out = dir.join("out.pakt");
    let summary = pack_paths_with_write_options(
        &out,
        &[&input],
        Secret::Plaintext,
        &options,
        WriteOptions::with_threads(2),
    )
    .unwrap();
    assert_eq!(summary.entry_count, 1);
    assert!(summary.archive_len > 0);

    let entries = [PackEntry {
        path: "input.bin".to_string(),
        kind: 1,
        size: payload.len() as u64,
        mode: 0o644,
        mtime_ns: 1_700_000_000_000_000_000,
    }];
    let error = match PushArchiveWriter::new_with_write_options(
        Vec::new(),
        &entries,
        Secret::Plaintext,
        &options,
        WriteOptions::with_threads(0),
    ) {
        Ok(_) => panic!("threads=0 must be rejected"),
        Err(error) => error,
    };
    assert!(matches!(error, pakt_engine::EngineError::Pakt(ref e) if e.code == ErrorCode::Arg));

    let mut writer = PushArchiveWriter::new_with_write_options(
        Vec::new(),
        &entries,
        Secret::Plaintext,
        &options,
        WriteOptions::with_threads(2),
    )
    .unwrap();
    writer.begin_file(0).unwrap();
    writer.push_chunk(&payload[..70_000]).unwrap();
    writer.push_chunk(&payload[70_000..]).unwrap();
    writer.end_file().unwrap();
    let (bytes, push_summary) = writer.finish().unwrap();
    assert_eq!(push_summary.entry_count, 1);
    assert!(!bytes.is_empty() && bytes.len() == push_summary.archive_len as usize);

    let _ = fs::remove_dir_all(dir);
}
