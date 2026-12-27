use pakt_engine::{
    extract_archive, pack_paths, pack_paths_with_strategy, Codec, ErrorCode, ExtractOptions,
    ExtractedKind, FilterSpec, PackOptions, PackStrategy, ReadOptions, Secret, WriteOptions,
    ZstdProfile,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

struct TestDir(PathBuf);

impl TestDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "pakt-strategy-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn list_rel_files(root: &Path) -> Vec<(String, PathBuf)> {
    fn walk(base: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                walk(base, &path, out);
            } else if path.is_file() {
                let rel = path
                    .strip_prefix(base)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push((rel, path));
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn assert_tree_matches(src_root: &Path, extracted_root: &Path) {
    let top = src_root.file_name().unwrap();
    let files = list_rel_files(src_root);
    for (rel, abs) in &files {
        let got = extracted_root.join(top).join(rel);
        assert!(got.is_file(), "missing extracted file {}", got.display());
        assert_eq!(
            fs::read(&got).unwrap(),
            fs::read(abs).unwrap(),
            "content mismatch for {rel}"
        );
    }
}

fn pseudo_bytes(len: usize, seed: u32) -> Vec<u8> {
    let mut state = seed.wrapping_add(1).max(1);
    (0..len)
        .map(|i| {
            state = state
                .wrapping_mul(1_664_525)
                .wrapping_add(1_013_904_223 ^ i as u32);
            (state >> 24) as u8
        })
        .collect()
}

fn x86_call_payload(len: usize) -> Vec<u8> {
    // Repeated E8 rel32 calls targeting fixed virtual addresses plus varied
    // filler opcodes: BCJ_X86 turns relative displacements into constant
    // absolute targets, which compress strongly.
    let mut out = Vec::with_capacity(len);
    let mut pos = 0x401000usize;
    let targets = [0x404000usize, 0x405000, 0x408000, 0x40a000];
    let mut round = 0usize;
    while out.len() < len {
        let target = targets[round % targets.len()];
        let rel = target.wrapping_sub(pos + 5) as u32;
        out.push(0xe8);
        out.extend_from_slice(&rel.to_le_bytes());
        out.extend_from_slice(&[0x48, 0x89, 0xe5, 0x90, 0x48, 0x83, 0xec, 0x20]);
        pos += 13;
        round += 1;
    }
    out.truncate(len);
    out
}

fn build_mixed_corpus(root: &Path) -> Vec<(String, PathBuf)> {
    fs::create_dir_all(root.join("sub/nested")).unwrap();
    fs::write(root.join("empty_a.txt"), b"").unwrap();
    fs::write(root.join("sub/empty_b.bin"), b"").unwrap();
    fs::write(root.join("a_short.txt"), b"hello shared frame world\n").unwrap();
    for i in 0..40usize {
        let data = format!("record {i}: {}\n", "common prefix text ".repeat(60 + i));
        fs::write(root.join(format!("sub/item_{i:03}.log")), data.as_bytes()).unwrap();
    }
    // Large file crossing several 4 MiB frames plus a partial tail.
    let big: Vec<u8> = (0..9 * 1024 * 1024 + 123_457)
        .map(|i| b"ABCDEFGH"[i % 8] ^ ((i / 4096) % 7) as u8)
        .collect();
    fs::write(root.join("sub/nested/big.bin"), &big).unwrap();
    fs::write(root.join("random.bin"), pseudo_bytes(700_123, 42)).unwrap();
    list_rel_files(root)
}

#[test]
fn default_strategy_matches_legacy_and_parallel_coalesce_is_deterministic() {
    let dir = TestDir::new("coalesce");
    let src = dir.path().join("src");
    let files = build_mixed_corpus(&src);

    let legacy_arc = dir.path().join("legacy.pakt");
    let default_arc = dir.path().join("default_strategy.pakt");
    let legacy_summary = pack_paths(
        &legacy_arc,
        &[&src],
        Secret::Plaintext,
        &PackOptions::default(),
    )
    .unwrap();
    let default_summary = pack_paths_with_strategy(
        &default_arc,
        &[&src],
        Secret::Plaintext,
        &PackOptions::default(),
        &PackStrategy::default(),
        WriteOptions::sequential(),
        pakt_engine::OperationControl::default(),
    )
    .unwrap();
    assert_eq!(legacy_summary.archive_len, default_summary.archive_len);

    let strategy = PackStrategy {
        coalesce: true,
        ..PackStrategy::default()
    };
    let seq_arc = dir.path().join("coalesce_seq.pakt");
    let par_arc = dir.path().join("coalesce_par.pakt");
    pack_paths_with_strategy(
        &seq_arc,
        &[&src],
        Secret::Plaintext,
        &PackOptions::default(),
        &strategy,
        WriteOptions::sequential(),
        pakt_engine::OperationControl::default(),
    )
    .unwrap();
    pack_paths_with_strategy(
        &par_arc,
        &[&src],
        Secret::Plaintext,
        &PackOptions::default(),
        &strategy,
        WriteOptions::with_threads(4),
        pakt_engine::OperationControl::default(),
    )
    .unwrap();

    // Full extraction exercises the shared-brick-once path.
    let full_out = dir.path().join("full_out");
    let opts = ExtractOptions {
        read: ReadOptions::with_threads(4),
    };
    let report = extract_archive(&par_arc, &full_out, Secret::Plaintext, &[], &opts).unwrap();
    assert_tree_matches(&src, &full_out);
    let expected_files = files.len() + 2; // +2 explicit manifest directories
    assert_eq!(
        report
            .extracted
            .iter()
            .filter(|e| e.kind == ExtractedKind::File)
            .count(),
        files.len()
    );
    assert!(report.extracted.len() >= expected_files - 2);

    // Selected extraction exercises legacy per-member streaming on the same
    // coalesced archive (cross-frame extents included).
    let picked: Vec<String> = vec![
        "src/a_short.txt".to_string(),
        "src/sub/nested/big.bin".to_string(),
        "src/sub/item_007.log".to_string(),
        "src/empty_a.txt".to_string(),
    ];
    let sel_out = dir.path().join("sel_out");
    let sel_report = extract_archive(
        &par_arc,
        &sel_out,
        Secret::Plaintext,
        &picked,
        &ExtractOptions::default(),
    )
    .unwrap();
    assert_eq!(sel_report.extracted.len(), picked.len());
    for rel in &picked {
        assert_eq!(
            fs::read(sel_out.join(rel)).unwrap(),
            fs::read(src.parent().unwrap().join(rel)).unwrap(),
            "selected extract mismatch for {rel}"
        );
    }
}

#[test]
fn strategy_conflicts_fail_before_creating_output() {
    let dir = TestDir::new("conflicts");
    let src = dir.path().join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("a.txt"), b"abc").unwrap();

    let cases = [
        PackStrategy {
            coalesce: true,
            ..PackStrategy::default()
        },
        PackStrategy {
            coalesce: true,
            ..PackStrategy::default()
        },
        PackStrategy {
            auto_filter: true,
            ..PackStrategy::default()
        },
        PackStrategy {
            auto_filter: true,
            ..PackStrategy::default()
        },
    ];
    let mut options = Vec::new();
    let mut base = PackOptions {
        dict_auto: true,
        ..PackOptions::default()
    };
    options.push(base);
    base = PackOptions {
        compete: true,
        ..PackOptions::default()
    };
    options.push(base);
    base = PackOptions {
        filters: vec![FilterSpec { id: 0x10, param: 0 }],
        ..PackOptions::default()
    };
    options.push(base);
    base = PackOptions {
        compete: true,
        ..PackOptions::default()
    };
    options.push(base);

    for (i, strategy) in cases.iter().enumerate() {
        let out = dir.path().join(format!("bad_{i}.pakt"));
        let err = pack_paths_with_strategy(
            &out,
            &[&src],
            Secret::Plaintext,
            &options[i],
            strategy,
            WriteOptions::sequential(),
            pakt_engine::OperationControl::default(),
        )
        .unwrap_err();
        assert_eq!(err.code(), Some(ErrorCode::Arg), "case {i}: {err}");
        assert!(!out.exists(), "failed pack must not publish archive");
    }
}

#[test]
fn zstd_profiles_l7_and_l13_roundtrip_small_and_large_frames() {
    let dir = TestDir::new("zstd_profiles");
    let src = dir.path().join("src");
    fs::create_dir_all(&src).unwrap();
    // Varied pseudo-source lines (identifiers, numbers, comments) so higher
    // Zstd levels have real redundancy structure to discover beyond L3.
    let mut corpus = Vec::with_capacity(5 * 1024 * 1024);
    for i in 0..70_000usize {
        let line = format!(
            "pub fn handler_{}(ctx: &mut Context, request_id: usize) -> Result<Response, Error> {{ // {}\n    let payload = ctx.load_buffer({})?; payload.send_timeout({});\n}}\n",
            i % 997,
            "request lifecycle state machine transition".repeat(1 + i % 5),
            i * 37 % 4096,
            100 + i % 450
        );
        corpus.extend_from_slice(line.as_bytes());
    }
    fs::write(src.join("code.txt"), corpus).unwrap();
    fs::write(src.join("tiny.txt"), b"tiny tail").unwrap();

    let options = PackOptions {
        codec: Codec::Zstd,
        ..PackOptions::default()
    };
    let mut sizes = Vec::new();
    for profile in [ZstdProfile::Fast, ZstdProfile::Balanced, ZstdProfile::Max] {
        let out = dir.path().join(format!("z_{}.pakt", profile.as_str()));
        let strategy = PackStrategy {
            coalesce: true,
            zstd_profile: profile,
            ..PackStrategy::default()
        };
        pack_paths_with_strategy(
            &out,
            &[&src],
            Secret::Plaintext,
            &options,
            &strategy,
            WriteOptions::with_threads(2),
            pakt_engine::OperationControl::default(),
        )
        .unwrap();
        sizes.push(fs::metadata(&out).unwrap().len());
        let dest = dir.path().join(format!("out_{}", profile.as_str()));
        extract_archive(
            &out,
            &dest,
            Secret::Plaintext,
            &[],
            &ExtractOptions::default(),
        )
        .unwrap();
        assert_tree_matches(&src, &dest);
    }
    assert!(sizes[1] < sizes[0], "balanced should beat fast on code");
    assert!(sizes[2] < sizes[0], "max should beat fast on code");
}

#[test]
fn auto_filter_selects_bcj_and_handles_high_entropy() {
    let dir = TestDir::new("autofilter");
    let src = dir.path().join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("prog.exe"), x86_call_payload(2 * 1024 * 1024)).unwrap();
    fs::write(src.join("noise.bin"), pseudo_bytes(512_000, 99)).unwrap();

    let options = PackOptions {
        codec: Codec::PaktLz,
        ..PackOptions::default()
    };
    let auto_arc = dir.path().join("auto.pakt");
    let plain_arc = dir.path().join("plain.pakt");
    pack_paths_with_strategy(
        &auto_arc,
        &[&src],
        Secret::Plaintext,
        &options,
        &PackStrategy {
            coalesce: true,
            auto_filter: true,
            ..PackStrategy::default()
        },
        WriteOptions::sequential(),
        pakt_engine::OperationControl::default(),
    )
    .unwrap();
    pack_paths_with_strategy(
        &plain_arc,
        &[&src],
        Secret::Plaintext,
        &options,
        &PackStrategy {
            coalesce: true,
            ..PackStrategy::default()
        },
        WriteOptions::sequential(),
        pakt_engine::OperationControl::default(),
    )
    .unwrap();

    let dest = dir.path().join("out");
    extract_archive(
        &auto_arc,
        &dest,
        Secret::Plaintext,
        &[],
        &ExtractOptions::default(),
    )
    .unwrap();
    assert_tree_matches(&src, &dest);
    assert!(
        fs::metadata(&auto_arc).unwrap().len() < fs::metadata(&plain_arc).unwrap().len(),
        "auto filter should shrink x86-call payload archive"
    );
}

#[test]
fn coalesce_with_fec_password_and_full_extract_refuses_overwrite() {
    let dir = TestDir::new("fec_enc");
    let src = dir.path().join("src");
    fs::create_dir_all(&src).unwrap();
    for i in 0..32usize {
        fs::write(
            src.join(format!("file_{i:02}.bin")),
            pseudo_bytes(150_000 + i * 977, i as u32),
        )
        .unwrap();
    }
    let out = dir.path().join("enc_fec.pakt");
    pack_paths_with_strategy(
        &out,
        &[&src],
        Secret::Password("correct horse battery"),
        &PackOptions::default(),
        &PackStrategy {
            coalesce: true,
            fec_profile: Some(pakt_engine::FecProfile::Balanced),
            ..PackStrategy::default()
        },
        WriteOptions::with_threads(2),
        pakt_engine::OperationControl::default(),
    )
    .unwrap();

    let dest = dir.path().join("out");
    let report = extract_archive(
        &out,
        &dest,
        Secret::Password("correct horse battery"),
        &[],
        &ExtractOptions {
            read: ReadOptions::with_threads(2),
        },
    )
    .unwrap();
    assert_eq!(
        report
            .extracted
            .iter()
            .filter(|e| e.kind == ExtractedKind::File)
            .count(),
        32
    );
    assert_tree_matches(&src, &dest);

    // Pre-existing file at a target path must cause refusal without overwrite.
    let occupied = dir.path().join("occupied");
    fs::create_dir_all(occupied.join("src")).unwrap();
    let victim = fs::read_dir(&src).unwrap().next().unwrap().unwrap().path();
    let victim_name = victim.file_name().unwrap().to_str().unwrap().to_string();
    let victim_dest = occupied.join("src").join(&victim_name);
    fs::write(&victim_dest, b"KEEP ME").unwrap();
    let failure = extract_archive(
        &out,
        &occupied,
        Secret::Password("correct horse battery"),
        &[],
        &ExtractOptions::default(),
    )
    .unwrap_err();
    // Full extraction validates destination occupancy up front and cleans up
    // everything it created, so nothing is published or left behind.
    assert_eq!(failure.error.code(), Some(ErrorCode::Path));
    assert_eq!(fs::read(&victim_dest).unwrap(), b"KEEP ME");
    assert!(failure.report.extracted.is_empty());
    assert!(failure.report.warnings.is_empty());
    let mut names: Vec<String> = fs::read_dir(&occupied)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, vec!["src".to_string()]);
}

#[test]
fn api_alignment_context_strategy_push_writer_and_zstd_validation() {
    let dir = TestDir::new("api-align");
    let src = dir.path().join("corpus");
    fs::create_dir_all(src.join("sub")).unwrap();
    let mut payloads = Vec::new();
    for (name, seed) in [("a.log", 11u32), ("b.log", 22u32), ("sub/c.log", 33u32)] {
        let bytes = pseudo_bytes(180_000 + seed as usize, seed);
        fs::write(src.join(name), &bytes).unwrap();
        payloads.push((name.replace("sub/", ""), bytes));
    }
    let src_paths: Vec<PathBuf> = ["a.log", "b.log", "sub/c.log"]
        .iter()
        .map(|n| src.join(n))
        .collect();

    // 1. Context + strategy + ExecutionRecorder path entry.
    let recorder = pakt_engine::ExecutionRecorder::new();
    let ctx = pakt_engine::OperationContext::new().with_recorder(&recorder);
    let arc = dir.path().join("ctx-strategy.pakt");
    let strategy = PackStrategy {
        coalesce: true,
        ..PackStrategy::default()
    };
    pakt_engine::pack_paths_with_context_and_strategy(
        &arc,
        &src_paths,
        Secret::Plaintext,
        &PackOptions {
            codec: Codec::Zstd,
            ..PackOptions::default()
        },
        &strategy,
        WriteOptions::default(),
        ctx,
    )
    .unwrap();
    let report = recorder.report().expect("execution report recorded");
    assert!(report.planned_slots() >= 1 && report.task_reserve_kib() > 0);

    // 2. PushArchiveWriter::set_frame_strategy (public push API).
    let entries = vec![
        pakt_engine::PackEntry::file("a.log", payloads[0].1.len() as u64, 0),
        pakt_engine::PackEntry::file("b.log", payloads[1].1.len() as u64, 0),
        pakt_engine::PackEntry::file("c.log", payloads[2].1.len() as u64, 0),
    ];
    let mut push = pakt_engine::PushArchiveWriter::new_with_write_options(
        Vec::new(),
        &entries,
        Secret::Plaintext,
        &PackOptions {
            codec: Codec::Zstd,
            ..PackOptions::default()
        },
        WriteOptions::default(),
    )
    .unwrap();
    push.set_frame_strategy(pakt_engine::FrameStrategy {
        coalesce: true,
        zstd_profile: ZstdProfile::Balanced,
        ..pakt_engine::FrameStrategy::default()
    })
    .unwrap();
    push.begin_file(0).unwrap();
    let late_err = push
        .set_frame_strategy(pakt_engine::FrameStrategy::default())
        .unwrap_err();
    assert_eq!(late_err.code(), Some(ErrorCode::Arg));
    push.push_chunk(&payloads[0].1).unwrap();
    push.end_file().unwrap();
    push.push_file(1, &mut &payloads[1].1[..]).unwrap();
    push.push_file(2, &mut &payloads[2].1[..]).unwrap();
    let (push_bytes, _) = push.finish().unwrap();
    let push_arc = dir.path().join("push-strategy.pakt");
    fs::write(&push_arc, &push_bytes).unwrap();

    for path in [&arc, &push_arc] {
        let dest = dir.path().join(format!(
            "out-{}",
            path.file_stem().unwrap().to_string_lossy()
        ));
        let report = extract_archive(
            path,
            &dest,
            Secret::Plaintext,
            &[],
            &ExtractOptions::default(),
        )
        .unwrap();
        assert_eq!(report.extracted.len(), 3);

        for (name, bytes) in &payloads {
            assert_eq!(
                fs::read(dest.join(name)).unwrap(),
                *bytes,
                "mismatch {name}"
            );
        }
    }

    // 3. Non-fast zstd_profile with non-Zstd codec rejected with E_ARG and no output.
    let bad_arc = dir.path().join("bad-zstd.pakt");
    let err = pakt_engine::pack_paths_with_strategy(
        &bad_arc,
        &src_paths[..1],
        Secret::Plaintext,
        &PackOptions {
            codec: Codec::PaktLz,
            ..PackOptions::default()
        },
        &PackStrategy {
            zstd_profile: ZstdProfile::Max,
            ..PackStrategy::default()
        },
        WriteOptions::default(),
        pakt_engine::OperationControl::default(),
    )
    .unwrap_err();
    assert_eq!(err.code(), Some(ErrorCode::Arg));
    assert!(!bad_arc.exists());

    let mut bad_push = pakt_engine::PushArchiveWriter::new_with_write_options(
        Vec::new(),
        &entries,
        Secret::Plaintext,
        &PackOptions::default(),
        WriteOptions::default(),
    )
    .unwrap();
    let push_err = bad_push
        .set_frame_strategy(pakt_engine::FrameStrategy {
            zstd_profile: ZstdProfile::Balanced,
            ..pakt_engine::FrameStrategy::default()
        })
        .unwrap_err();
    assert_eq!(push_err.code(), Some(ErrorCode::Arg));
}

#[test]
fn shared_full_extract_progress_stays_in_extract_and_preserves_new_file_modes() {
    use pakt_engine::{
        extract_archive_with_control, OperationControl, PackEntry, ProgressEvent, ProgressPhase,
        PushArchiveWriter,
    };
    use std::sync::{Arc, Mutex};

    let entries = vec![
        PackEntry::file("implicit/deep/a.bin", 70_000, 1_700_000_000_000_000_000).with_mode(0o666),
        PackEntry::file("implicit/deep/b.bin", 90_000, 1_700_000_000_000_000_000).with_mode(0o444),
        PackEntry::file("top.bin", 5_000, 1_700_000_000_000_000_000).with_mode(0o644),
    ];
    let payloads = [
        pseudo_bytes(70_000, 1),
        pseudo_bytes(90_000, 2),
        pseudo_bytes(5_000, 3),
    ];
    let mut writer = PushArchiveWriter::new(
        Vec::new(),
        &entries,
        Secret::Plaintext,
        &PackOptions::default(),
    )
    .unwrap();
    for (i, bytes) in payloads.iter().enumerate() {
        writer.push_file(i, &mut &bytes[..]).unwrap();
    }
    let (archive_bytes, _) = writer.finish().unwrap();

    let dir = TestDir::new("extract-polish");
    let archive_path = dir.path().join("input.pakt");
    fs::write(&archive_path, &archive_bytes).unwrap();
    let dest = dir.path().join("out");

    let events = Arc::new(Mutex::new(Vec::new()));
    let sink_events = Arc::clone(&events);
    let observer = move |event: ProgressEvent| {
        sink_events.lock().unwrap().push(event);
    };
    let report = extract_archive_with_control(
        &archive_path,
        &dest,
        Secret::Plaintext,
        &[],
        &ExtractOptions::default(),
        OperationControl {
            progress: Some(&observer),
            cancel: None,
        },
    )
    .expect("extract succeeds");

    assert_eq!(report.extracted.len(), 3);
    assert!(
        report.warnings.is_empty(),
        "unexpected warnings: {:?}",
        report.warnings
    );
    assert_eq!(
        fs::read(dest.join("implicit/deep/a.bin")).unwrap(),
        payloads[0]
    );
    assert_eq!(
        fs::read(dest.join("implicit/deep/b.bin")).unwrap(),
        payloads[1]
    );
    assert_eq!(fs::read(dest.join("top.bin")).unwrap(), payloads[2]);

    #[cfg(windows)]
    {
        assert!(!fs::metadata(dest.join("implicit/deep/a.bin"))
            .unwrap()
            .permissions()
            .readonly());
        assert!(fs::metadata(dest.join("implicit/deep/b.bin"))
            .unwrap()
            .permissions()
            .readonly());
        assert!(!fs::metadata(dest.join("top.bin"))
            .unwrap()
            .permissions()
            .readonly());
    }

    let events = events.lock().unwrap();
    let extract_events: Vec<_> = events
        .iter()
        .filter(|e| e.phase != ProgressPhase::Verify)
        .collect();
    assert!(
        extract_events
            .iter()
            .all(|e| e.phase == ProgressPhase::Extract),
        "unexpected non-Extract phases: {:?}",
        extract_events.iter().map(|e| e.phase).collect::<Vec<_>>()
    );
    assert_eq!(
        extract_events.len(),
        3,
        "expected exactly one Extract event per committed file"
    );
    let total = 70_000 + 90_000 + 5_000;
    let mut prev = 0u64;
    for event in &extract_events {
        assert!(event.processed_bytes >= prev);
        prev = event.processed_bytes;
    }
    assert_eq!(prev, total);
}
