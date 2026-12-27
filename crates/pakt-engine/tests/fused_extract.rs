use pakt_engine::{
    extract_archive, extract_archive_with_control, inspect_archive_source, CancelToken, Codec,
    ErrorCode, ExtractOptions, ExtractedKind, MemorySource, OperationControl, PackEntry,
    PackOptions, ProgressEvent, ProgressObserver, ProgressPhase, PushArchiveWriter, Secret,
};
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const TS: i64 = 1_700_000_000_000_000_000;

fn temp_dir(tag: &str) -> PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("pakt-fused-{tag}-{}-{stamp}", std::process::id()));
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

fn push_archive(entries: &[PackEntry], payloads: &[Vec<u8>], options: &PackOptions) -> Vec<u8> {
    let mut writer =
        PushArchiveWriter::new(Vec::new(), entries, Secret::Plaintext, options).unwrap();
    let mut payload_iter = payloads.iter();
    for (index, entry) in entries.iter().enumerate() {
        if entry.kind != 1 {
            continue;
        }
        let payload = payload_iter.next().expect("payload per file entry");
        let mut cursor = Cursor::new(payload.as_slice());
        let written = writer.push_file(index, &mut cursor).unwrap();
        assert_eq!(written, payload.len() as u64);
    }
    let (bytes, _summary) = writer.finish().unwrap();
    bytes
}

fn dir_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn walk_temp_files(root: &Path) -> Vec<String> {
    fn walk(base: &Path, dir: &Path, out: &mut Vec<String>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(base, &path, out);
            } else {
                let rel = path
                    .strip_prefix(base)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push(rel);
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

#[test]
fn fused_full_extract_keeps_only_temp_files_until_verification_passes() {
    let dir = temp_dir("temp-until-verified");
    let len = 5 * 1024 * 1024;
    let entries = vec![
        PackEntry::file("a.bin", len as u64, TS),
        PackEntry::file("b.bin", len as u64, TS),
    ];
    let payloads = vec![data_with(31, len), data_with(67, len)];
    let bytes = push_archive(&entries, &payloads, &PackOptions::default());
    let info = inspect_archive_source(&MemorySource::new(&bytes), bytes.len() as u64).unwrap();
    assert!(
        info.superblock.total_bricks >= 3,
        "fixture must span at least two data bricks plus the manifest brick, got {}",
        info.superblock.total_bricks
    );
    let archive = dir.join("multi.pakt");
    fs::write(&archive, &bytes).unwrap();
    let dest = dir.join("out");
    fs::create_dir_all(&dest).unwrap();

    struct Observer {
        dest: PathBuf,
        saw_temp_during_verify: AtomicBool,
        extract_final_counts: Mutex<Vec<usize>>,
    }
    impl ProgressObserver for Observer {
        fn on_progress(&self, event: ProgressEvent) {
            if event.phase == ProgressPhase::Verify {
                let names = dir_names(&self.dest);
                for name in &names {
                    assert!(
                        name.starts_with(".pakt-tmp-"),
                        "entry {name} appeared before verification completed"
                    );
                }
                if !names.is_empty() {
                    self.saw_temp_during_verify.store(true, Ordering::SeqCst);
                }
            } else if event.phase == ProgressPhase::Extract {
                let published: Vec<String> = dir_names(&self.dest)
                    .into_iter()
                    .filter(|name| !name.starts_with(".pakt-tmp-"))
                    .collect();
                self.extract_final_counts
                    .lock()
                    .unwrap()
                    .push(published.len());
            }
        }
    }
    let observer = Observer {
        dest: dest.clone(),
        saw_temp_during_verify: AtomicBool::new(false),
        extract_final_counts: Mutex::new(Vec::new()),
    };
    let report = extract_archive_with_control(
        &archive,
        &dest,
        Secret::Plaintext,
        &[],
        &ExtractOptions::default(),
        OperationControl {
            progress: Some(&observer),
            cancel: None,
        },
    )
    .unwrap();
    assert!(
        observer.saw_temp_during_verify.load(Ordering::SeqCst),
        "fused extraction should write temporary files during verification"
    );
    assert_eq!(
        observer.extract_final_counts.lock().unwrap().as_slice(),
        &[1, 2],
        "files must be published one by one in manifest order"
    );
    assert_eq!(
        report
            .extracted
            .iter()
            .map(|entry| entry.path.as_str())
            .collect::<Vec<_>>(),
        vec!["a.bin", "b.bin"]
    );
    assert!(report.warnings.is_empty());
    assert_eq!(fs::read(dest.join("a.bin")).unwrap(), payloads[0]);
    assert_eq!(fs::read(dest.join("b.bin")).unwrap(), payloads[1]);
    assert_eq!(
        dir_names(&dest),
        vec!["a.bin".to_string(), "b.bin".to_string()]
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fused_full_extract_cleans_temp_files_and_new_directories_on_brick_tamper() {
    let dir = temp_dir("tamper-cleanup");
    let len = 5 * 1024 * 1024;
    let entries = vec![
        PackEntry::file("tree/a.bin", len as u64, TS),
        PackEntry::file("tree/b.bin", len as u64, TS),
    ];
    let payloads = vec![data_with(13, len), data_with(91, len)];
    let mut bytes = push_archive(&entries, &payloads, &PackOptions::default());
    let info = inspect_archive_source(&MemorySource::new(&bytes), bytes.len() as u64).unwrap();
    assert!(
        info.superblock.total_bricks >= 3 && info.superblock.manifest_brick >= 2,
        "fixture must have at least two data bricks before the manifest brick"
    );
    // Flip one byte inside the second data brick payload so the first brick
    // is delivered to a temporary file before the failure surfaces.
    let entry_len = pakt_spec::consts::BRICK_DIR_ENTRY_LEN;
    let dir_start = info.superblock.brick_dir_offset as usize;
    let second_entry = pakt_spec::directory::DirectoryEntry::decode(
        &bytes[dir_start + entry_len..dir_start + 2 * entry_len],
    )
    .unwrap();
    let tamper_at = second_entry.brick_offset as usize + pakt_spec::consts::BRICK_HEADER_LEN + 512;
    assert!(
        tamper_at + 1 < second_entry.brick_offset as usize + second_entry.stored_len as usize,
        "tamper offset must fall inside the second data brick payload"
    );
    bytes[tamper_at] ^= 0x01;
    let archive = dir.join("tampered.pakt");
    fs::write(&archive, &bytes).unwrap();

    // New destination: directories created during the failed scan are rolled
    // back so the destination does not exist afterwards.
    let fresh = dir.join("never-created");
    let failure = extract_archive(
        &archive,
        &fresh,
        Secret::Plaintext,
        &[],
        &ExtractOptions::default(),
    )
    .unwrap_err();
    assert!(failure.error.code().is_some(), "error: {}", failure.error);
    assert_ne!(failure.error.code(), Some(ErrorCode::Arg));
    assert!(failure.report.extracted.is_empty());
    assert!(failure.report.warnings.is_empty());
    assert!(!fresh.exists(), "created destination must be rolled back");

    // Pre-existing destination: its contents stay untouched, temporary files
    // are removed and directories created by this call are rolled back.
    let existing = dir.join("existing");
    fs::create_dir_all(existing.join("keep")).unwrap();
    fs::write(existing.join("keep/sentinel.txt"), b"keep").unwrap();
    let failure = extract_archive(
        &archive,
        &existing,
        Secret::Plaintext,
        &[],
        &ExtractOptions::default(),
    )
    .unwrap_err();
    assert!(failure.error.code().is_some(), "error: {}", failure.error);
    assert!(failure.report.extracted.is_empty());
    assert_eq!(
        fs::read(existing.join("keep/sentinel.txt")).unwrap(),
        b"keep"
    );
    assert!(
        !existing.join("tree").exists(),
        "directories created during the failed scan must be rolled back"
    );
    assert_eq!(
        walk_temp_files(&existing),
        vec!["keep/sentinel.txt".to_string()]
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fused_directory_only_archive_extracts_and_cancels_at_last_verify_boundary() {
    let dir = temp_dir("dir-only");
    let entries = vec![
        PackEntry::directory("empty/a", TS),
        PackEntry::directory("empty/b", TS),
    ];
    let bytes = push_archive(&entries, &[], &PackOptions::default());
    let archive = dir.join("dirs.pakt");
    fs::write(&archive, &bytes).unwrap();

    let out = dir.join("out");
    let report = extract_archive(
        &archive,
        &out,
        Secret::Plaintext,
        &[],
        &ExtractOptions::default(),
    )
    .unwrap();
    assert_eq!(report.extracted.len(), 2);
    assert!(report
        .extracted
        .iter()
        .all(|entry| entry.kind == ExtractedKind::Directory));
    assert!(out.join("empty/a").is_dir());
    assert!(out.join("empty/b").is_dir());
    assert_eq!(dir_names(&out), vec!["empty".to_string()]);

    struct LastVerifyCanceller {
        cancel: CancelToken,
        observed: AtomicBool,
    }
    impl ProgressObserver for LastVerifyCanceller {
        fn on_progress(&self, event: ProgressEvent) {
            if event.phase == ProgressPhase::Verify
                && event.completed_bricks == event.total_bricks.unwrap_or(u64::MAX)
            {
                self.observed.store(true, Ordering::SeqCst);
                self.cancel.cancel();
            }
        }
    }
    for preexisting in [false, true] {
        let dest = dir.join(if preexisting {
            "cancel-existing"
        } else {
            "cancel-fresh"
        });
        if preexisting {
            fs::create_dir(&dest).unwrap();
        }
        let cancel = CancelToken::new();
        let observer = LastVerifyCanceller {
            cancel: cancel.clone(),
            observed: AtomicBool::new(false),
        };
        let failure = extract_archive_with_control(
            &archive,
            &dest,
            Secret::Plaintext,
            &[],
            &ExtractOptions::default(),
            OperationControl {
                progress: Some(&observer),
                cancel: Some(&cancel),
            },
        )
        .unwrap_err();
        assert!(observer.observed.load(Ordering::SeqCst));
        assert!(failure.error.is_cancelled(), "error: {}", failure.error);
        assert!(failure.report.extracted.is_empty());
        assert!(failure.report.warnings.is_empty());
        if preexisting {
            assert!(dest.is_dir());
            assert!(dir_names(&dest).is_empty());
        } else {
            assert!(
                !dest.exists(),
                "cancelling at the last Verify event must roll back created directories"
            );
        }
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fused_cancel_during_publish_keeps_published_entries_including_empty_directory() {
    let dir = temp_dir("cancel-publish");
    let entries = vec![
        PackEntry::directory("a", TS),
        PackEntry::file("b.bin", 200_000, TS),
        PackEntry::file("c.bin", 200_000, TS),
    ];
    let payloads = vec![data_with(5, 200_000), data_with(9, 200_000)];
    let bytes = push_archive(&entries, &payloads, &PackOptions::default());
    let archive = dir.join("publish.pakt");
    fs::write(&archive, &bytes).unwrap();
    let dest = dir.join("out");

    let cancel = CancelToken::new();
    struct CancelOnFirstExtract {
        cancel: CancelToken,
        seen: AtomicBool,
    }
    impl ProgressObserver for CancelOnFirstExtract {
        fn on_progress(&self, event: ProgressEvent) {
            if event.phase == ProgressPhase::Extract && !self.seen.swap(true, Ordering::SeqCst) {
                self.cancel.cancel();
            }
        }
    }
    let observer = CancelOnFirstExtract {
        cancel: cancel.clone(),
        seen: AtomicBool::new(false),
    };
    let failure = extract_archive_with_control(
        &archive,
        &dest,
        Secret::Plaintext,
        &[],
        &ExtractOptions::default(),
        OperationControl {
            progress: Some(&observer),
            cancel: Some(&cancel),
        },
    )
    .unwrap_err();
    assert!(failure.error.is_cancelled(), "error: {}", failure.error);
    let published: Vec<(&str, ExtractedKind)> = failure
        .report
        .extracted
        .iter()
        .map(|entry| (entry.path.as_str(), entry.kind))
        .collect();
    assert_eq!(
        published,
        vec![
            ("a", ExtractedKind::Directory),
            ("b.bin", ExtractedKind::File)
        ]
    );
    assert!(
        dest.join("a").is_dir(),
        "an empty published directory must not be rolled back on cancel"
    );
    assert_eq!(fs::read(dest.join("b.bin")).unwrap(), payloads[0]);
    assert!(!dest.join("c.bin").exists());
    assert_eq!(dir_names(&dest), vec!["a".to_string(), "b.bin".to_string()]);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fused_publish_refuses_destination_created_during_verification() {
    let dir = temp_dir("overwrite-race");
    let entries = vec![PackEntry::file("a.bin", 300_000, TS)];
    let payloads = vec![data_with(21, 300_000)];
    let bytes = push_archive(&entries, &payloads, &PackOptions::default());
    let archive = dir.join("race.pakt");
    fs::write(&archive, &bytes).unwrap();
    let dest = dir.join("out");
    fs::create_dir(&dest).unwrap();

    struct Intruder {
        dest: PathBuf,
        done: AtomicBool,
    }
    impl ProgressObserver for Intruder {
        fn on_progress(&self, event: ProgressEvent) {
            if event.phase == ProgressPhase::Verify && !self.done.swap(true, Ordering::SeqCst) {
                fs::write(self.dest.join("a.bin"), b"intruder").unwrap();
            }
        }
    }
    let observer = Intruder {
        dest: dest.clone(),
        done: AtomicBool::new(false),
    };
    let failure = extract_archive_with_control(
        &archive,
        &dest,
        Secret::Plaintext,
        &[],
        &ExtractOptions::default(),
        OperationControl {
            progress: Some(&observer),
            cancel: None,
        },
    )
    .unwrap_err();
    assert_eq!(failure.error.code(), Some(ErrorCode::Path));
    assert_eq!(fs::read(dest.join("a.bin")).unwrap(), b"intruder");
    assert!(failure.report.extracted.is_empty());
    assert_eq!(dir_names(&dest), vec!["a.bin".to_string()]);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fused_parallel_writers_keep_order_and_content_for_many_files_across_bricks() {
    let dir = temp_dir("parallel-many");
    // 24 nested small files plus one 5 MiB member (8.9 MiB logical in total).
    // Bricks hold roughly 4 MiB of raw input, so the large member spans two
    // bricks and the archive has at least three data bricks plus the manifest;
    // the writer pool therefore sees many files across ordered bricks.
    let small_len = 150_000usize;
    let big_len = 5 * 1024 * 1024usize;
    let mut entries = vec![PackEntry::file("big.bin", big_len as u64, TS)];
    let mut payloads = vec![data_with(3, big_len)];
    for d in 0..6u8 {
        for f in 0..4u8 {
            entries.push(PackEntry::file(
                format!("d{d:02}/f{f}.bin"),
                small_len as u64,
                TS,
            ));
            payloads.push(data_with(
                d.wrapping_mul(31).wrapping_add(f).wrapping_add(17),
                small_len,
            ));
        }
    }
    let options = PackOptions {
        codec: Codec::PaktLz,
        ..PackOptions::default()
    };
    let bytes = push_archive(&entries, &payloads, &options);
    let info = inspect_archive_source(&MemorySource::new(&bytes), bytes.len() as u64).unwrap();
    assert!(
        info.superblock.total_bricks >= 4,
        "fixture must span at least three data bricks plus the manifest, got {}",
        info.superblock.total_bricks
    );
    let archive = dir.join("many.pakt");
    fs::write(&archive, &bytes).unwrap();
    let dest = dir.join("out");

    let report = extract_archive(
        &archive,
        &dest,
        Secret::Plaintext,
        &[],
        &ExtractOptions::default(),
    )
    .unwrap();
    let expected_paths: Vec<&str> = entries.iter().map(|entry| entry.path.as_str()).collect();
    let actual_paths: Vec<&str> = report
        .extracted
        .iter()
        .map(|entry| entry.path.as_str())
        .collect();
    assert_eq!(actual_paths, expected_paths);
    assert!(report.warnings.is_empty());
    for (entry, payload) in entries.iter().zip(payloads.iter()) {
        assert_eq!(
            fs::read(dest.join(&entry.path)).unwrap(),
            *payload,
            "content mismatch for {}",
            entry.path
        );
    }
    let mut extracted_files = walk_temp_files(&dest);
    extracted_files.sort();
    let mut expected_files: Vec<String> = entries.iter().map(|entry| entry.path.clone()).collect();
    expected_files.sort();
    assert_eq!(extracted_files, expected_files);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fused_parallel_writers_cancel_during_publish_keeps_manifest_prefix() {
    let dir = temp_dir("parallel-cancel");
    let count = 24usize;
    let len = 200_000usize;
    let entries: Vec<PackEntry> = (0..count)
        .map(|index| PackEntry::file(format!("f{index:02}.bin"), len as u64, TS))
        .collect();
    let payloads: Vec<Vec<u8>> = (0..count)
        .map(|index| data_with((index as u8).wrapping_mul(7).wrapping_add(13), len))
        .collect();
    let bytes = push_archive(&entries, &payloads, &PackOptions::default());
    let archive = dir.join("cancel.pakt");
    fs::write(&archive, &bytes).unwrap();
    let dest = dir.join("out");

    struct CancelOnNthExtract {
        cancel: CancelToken,
        seen: AtomicUsize,
        target: usize,
    }
    impl ProgressObserver for CancelOnNthExtract {
        fn on_progress(&self, event: ProgressEvent) {
            if event.phase == ProgressPhase::Extract {
                let n = self.seen.fetch_add(1, Ordering::SeqCst) + 1;
                if n == self.target {
                    self.cancel.cancel();
                }
            }
        }
    }
    let cancel = CancelToken::new();
    let observer = CancelOnNthExtract {
        cancel: cancel.clone(),
        seen: AtomicUsize::new(0),
        target: 5,
    };
    let failure = extract_archive_with_control(
        &archive,
        &dest,
        Secret::Plaintext,
        &[],
        &ExtractOptions::default(),
        OperationControl {
            progress: Some(&observer),
            cancel: Some(&cancel),
        },
    )
    .unwrap_err();
    assert!(failure.error.is_cancelled(), "error: {}", failure.error);
    let published: Vec<&str> = failure
        .report
        .extracted
        .iter()
        .map(|entry| entry.path.as_str())
        .collect();
    assert_eq!(
        published,
        vec!["f00.bin", "f01.bin", "f02.bin", "f03.bin", "f04.bin"]
    );
    assert_eq!(fs::read(dest.join("f04.bin")).unwrap(), payloads[4]);
    assert!(!dest.join("f05.bin").exists());
    assert_eq!(
        dir_names(&dest),
        vec![
            "f00.bin".to_string(),
            "f01.bin".to_string(),
            "f02.bin".to_string(),
            "f03.bin".to_string(),
            "f04.bin".to_string()
        ]
    );
    assert_eq!(failure.report.warnings.len(), 0);
    let _ = fs::remove_dir_all(&dir);
}
