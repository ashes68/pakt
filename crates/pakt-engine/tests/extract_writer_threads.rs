//! `PAKT_EXTRACT_WRITE_THREADS` override for the fused full-extraction writer
//! pool. Kept in its own integration-test binary because the variable is
//! process-wide: a single test drives every value sequentially so no sibling
//! test observes a half-applied environment.

use pakt_engine::{
    extract_archive, ExtractOptions, PackEntry, PackOptions, PushArchiveWriter, Secret,
};
use std::env;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const TS: i64 = 1_700_000_000_000_000_000;
const ENV_VAR: &str = "PAKT_EXTRACT_WRITE_THREADS";

fn temp_dir(tag: &str) -> PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = env::temp_dir().join(format!(
        "pakt-writer-threads-{tag}-{}-{stamp}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn data_with(seed: u8, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut x = seed;
    while out.len() < len {
        x = x.wrapping_mul(37).wrapping_add(11);
        out.push(x);
    }
    out
}

/// Snapshot every entry under `root` as sorted `(relative path, kind, bytes)`.
fn snapshot(root: &Path) -> Vec<(String, &'static str, u64)> {
    fn walk(base: &Path, dir: &Path, out: &mut Vec<(String, &'static str, u64)>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let rel = path
                .strip_prefix(base)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let meta = fs::symlink_metadata(&path).unwrap();
            if meta.is_dir() {
                out.push((rel, "dir", 0));
                walk(base, &path, out);
            } else {
                out.push((rel, "file", meta.len()));
            }
        }
    }
    let mut out = Vec::new();
    if root.exists() {
        walk(root, root, &mut out);
    }
    out.sort();
    out
}

fn build_archive(dir: &Path) -> PathBuf {
    let big_len = 3 * 1024 * 1024;
    let small_len = 40_000;
    let mut entries = vec![
        PackEntry::file("big.bin", big_len as u64, TS),
        PackEntry::directory("dir", TS),
    ];
    let mut payloads = vec![data_with(11, big_len)];
    for i in 0..6u8 {
        entries.push(PackEntry::file(
            format!("dir/f{i}.bin"),
            small_len as u64,
            TS,
        ));
        payloads.push(data_with(17 + i * 13, small_len));
    }
    let mut writer = PushArchiveWriter::new(
        Vec::new(),
        &entries,
        Secret::Plaintext,
        &PackOptions::default(),
    )
    .unwrap();
    let mut cursor_index = 0usize;
    for (index, entry) in entries.iter().enumerate() {
        if entry.kind != 1 {
            continue;
        }
        let mut cursor = Cursor::new(payloads[cursor_index].as_slice());
        let written = writer.push_file(index, &mut cursor).unwrap();
        assert_eq!(written, payloads[cursor_index].len() as u64);
        cursor_index += 1;
    }
    let (bytes, _summary) = writer.finish().unwrap();
    let archive = dir.join("fixture.pakt");
    fs::write(&archive, &bytes).unwrap();
    archive
}

#[test]
fn writer_threads_env_switches_between_inline_and_pooled_full_extraction() {
    let dir = temp_dir("env");
    let archive = build_archive(&dir);

    // Default policy (unset) is the reference: worker pool, auto size.
    env::remove_var(ENV_VAR);
    let baseline_dir = dir.join("out-baseline");
    let baseline_report = extract_archive(
        &archive,
        &baseline_dir,
        Secret::Plaintext,
        &[],
        &ExtractOptions::default(),
    )
    .expect("auto full extraction must succeed");
    let baseline = snapshot(&baseline_dir);
    assert_eq!(
        baseline,
        vec![
            ("big.bin".to_string(), "file", 3 * 1024 * 1024),
            ("dir".to_string(), "dir", 0),
            ("dir/f0.bin".to_string(), "file", 40_000),
            ("dir/f1.bin".to_string(), "file", 40_000),
            ("dir/f2.bin".to_string(), "file", 40_000),
            ("dir/f3.bin".to_string(), "file", 40_000),
            ("dir/f4.bin".to_string(), "file", 40_000),
            ("dir/f5.bin".to_string(), "file", 40_000),
        ]
    );
    assert_eq!(baseline_report.extracted.len(), 8);
    assert!(baseline_report.warnings.is_empty());

    // `1`/`off`/`0` write inline on the coordinating thread; other numbers set
    // the worker count; unrecognized values fall back to auto. Every mode must
    // produce the exact same tree, report order and byte content.
    for (value, tag) in [
        ("1", "one"),
        ("off", "off"),
        ("0", "zero"),
        ("2", "two"),
        ("3", "three"),
        ("24", "clamped"),
        ("auto", "auto"),
        ("banana", "invalid"),
    ] {
        env::set_var(ENV_VAR, value);
        let out = dir.join(format!("out-{tag}"));
        let report = extract_archive(
            &archive,
            &out,
            Secret::Plaintext,
            &[],
            &ExtractOptions::default(),
        )
        .unwrap_or_else(|failure| panic!("value={value:?} failed: {}", failure.error));
        assert_eq!(snapshot(&out), baseline, "value={value:?}");
        let baseline_entries: Vec<_> = baseline_report
            .extracted
            .iter()
            .map(|entry| (entry.path.clone(), entry.kind, entry.bytes))
            .collect();
        let entries: Vec<_> = report
            .extracted
            .iter()
            .map(|entry| (entry.path.clone(), entry.kind, entry.bytes))
            .collect();
        assert_eq!(entries, baseline_entries, "value={value:?}");
        let mut stack = vec![out.clone()];
        while let Some(current) = stack.pop() {
            for entry in fs::read_dir(&current).unwrap() {
                let path = entry.unwrap().path();
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                assert!(
                    !name.starts_with(".pakt-tmp-"),
                    "value={value:?} left temporary {name}"
                );
                if path.is_dir() {
                    stack.push(path);
                }
            }
        }
    }
    env::remove_var(ENV_VAR);

    // Byte-level content check for the inline run against the source payload.
    let inline_big = fs::read(dir.join("out-one").join("big.bin")).unwrap();
    assert_eq!(inline_big, data_with(11, 3 * 1024 * 1024));
    let inline_small = fs::read(dir.join("out-one").join("dir").join("f5.bin")).unwrap();
    assert_eq!(inline_small, data_with(17 + 5 * 13, 40_000));

    let _ = fs::remove_dir_all(&dir);
}
