//! S2 public-API contract tests: only root exports of `pakt-engine`.
//!
//! Covers pack/extract round-trips, option defaults, EngineError mapping,
//! verification-before-output, selected extraction, atomic no-overwrite
//! behavior, dictionary fallback, password/FEC/signing, and threads.

use pakt_engine::{
    extract_archive, inspect_archive_source, pack_paths, verify_archive_source_with_options, Codec,
    EngineError, ErrorCode, ExtractFailure, ExtractOptions, ExtractReport, ExtractWarning,
    ExtractedEntry, ExtractedKind, FecParams, FileSource, PackOptions, PackSummary, ReadOptions,
    Secret, SigningKeyPair, XzProfile,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

struct TestDir(PathBuf);

impl TestDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("pakt-s2-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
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

fn verify(
    path: &Path,
    secret: Secret<'_>,
) -> Result<pakt_engine::VerifiedSummary, pakt_engine::PaktError> {
    let source = FileSource::open(path).unwrap();
    let len = source.len();
    verify_archive_source_with_options(&source, len, secret, None, ReadOptions::sequential())
}

fn temp_names(dir: &Path) -> Vec<String> {
    fs::read_dir(dir)
        .unwrap()
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| name.starts_with(".pakt-tmp-"))
        .collect()
}

#[test]
fn default_pack_uses_store_and_roundtrips_with_extract() {
    let tmp = TestDir::new("default");
    let input = tmp.path().join("input.bin");
    let payload = b"PAKT_S2_STORE_DEFAULT_".repeat(2048);
    fs::write(&input, payload.as_slice()).unwrap();

    let store_archive = tmp.path().join("store.pakt");
    let summary: PackSummary = pack_paths(
        &store_archive,
        std::slice::from_ref(&input),
        Secret::Plaintext,
        &PackOptions::default(),
    )
    .unwrap();
    assert_eq!(summary.entry_count, 1);
    assert_eq!(summary.logical_input_bytes, payload.len() as u64);
    assert_eq!(summary.dictionary_bytes, 0);
    assert!(summary.dict_auto_fallback.is_none());
    assert!(!summary.signed);
    assert!(
        summary.archive_len > payload.len() as u64,
        "default codec must be STORE (archive_len={}, payload={})",
        summary.archive_len,
        payload.len()
    );
    let verified = verify(&store_archive, Secret::Plaintext).unwrap();
    assert_eq!(verified.merkle_root, summary.merkle_root);

    let out = tmp.path().join("extracted");
    let report: ExtractReport = extract_archive(
        &store_archive,
        &out,
        Secret::Plaintext,
        &[],
        &ExtractOptions::default(),
    )
    .unwrap();
    let entries: &[ExtractedEntry] = &report.extracted;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].path, "input.bin");
    assert_eq!(entries[0].kind, ExtractedKind::File);
    assert_eq!(entries[0].bytes, payload.len() as u64);
    let warnings: &[ExtractWarning] = &report.warnings;
    assert!(warnings.is_empty());
    assert_eq!(fs::read(out.join("input.bin")).unwrap(), payload.as_slice());

    let compressed_archive = tmp.path().join("paktlz.pakt");
    let compressed = pack_paths(
        &compressed_archive,
        &[input],
        Secret::Plaintext,
        &PackOptions {
            codec: Codec::PaktLz,
            ..PackOptions::default()
        },
    )
    .unwrap();
    assert!(
        compressed.archive_len < summary.archive_len,
        "PaktLz should compress the repetitive payload smaller than STORE"
    );
    verify(&compressed_archive, Secret::Plaintext).unwrap();
}

#[test]
fn compete_pack_records_4_mib_frame_limit() {
    let tmp = TestDir::new("compete-frame-cap");
    let input = tmp.path().join("input.bin");
    let payload = b"PAKT_COMPETE_4MIB_FRAME_CAP_PAYLOAD_".repeat(4096);
    fs::write(&input, payload.as_slice()).unwrap();
    let archive = tmp.path().join("compete.pakt");
    let summary = pack_paths(
        &archive,
        std::slice::from_ref(&input),
        Secret::Plaintext,
        &PackOptions {
            codec: Codec::Store,
            compete: true,
            ..PackOptions::default()
        },
    )
    .unwrap();
    assert_eq!(summary.logical_input_bytes, payload.len() as u64);
    let source = FileSource::open(&archive).unwrap();
    let info = inspect_archive_source(&source, source.len()).unwrap();
    assert_eq!(info.superblock.max_frame_raw, 4 * 1024 * 1024);
    verify(&archive, Secret::Plaintext).unwrap();
}

#[test]
fn pack_refuses_existing_output_and_leaves_no_temp_file() {
    let tmp = TestDir::new("existing-output");
    let input = tmp.path().join("one.txt");
    fs::write(&input, b"payload").unwrap();
    let out_dir = tmp.path().join("out");
    fs::create_dir(&out_dir).unwrap();
    let archive = out_dir.join("existing.pakt");
    fs::write(&archive, b"keep me").unwrap();

    let err: EngineError = pack_paths(
        &archive,
        &[input],
        Secret::Plaintext,
        &PackOptions::default(),
    )
    .unwrap_err();
    assert_eq!(err.code(), Some(ErrorCode::Path));
    assert_eq!(fs::read(&archive).unwrap(), b"keep me");
    assert!(temp_names(&out_dir).is_empty());
}

#[test]
fn pack_dict_auto_triggers_and_isolate_falls_back() {
    dict_auto_triggers_and_isolate_falls_back(Codec::PaktLz);
}

#[test]
fn hc_pack_dict_auto_triggers_and_isolate_falls_back() {
    dict_auto_triggers_and_isolate_falls_back(Codec::PaktLzHc);
}

fn dict_auto_triggers_and_isolate_falls_back(codec: Codec) {
    let tmp = TestDir::new("dict-auto");
    let tree = tmp.path().join("tree");
    fs::create_dir(&tree).unwrap();
    let pattern = b"PAKT_DICT_TRAIN_LINE_0123456789_ABCDEF\n".repeat(512);
    for i in 0..64 {
        fs::write(tree.join(format!("f{i:02}.txt")), pattern.as_slice()).unwrap();
    }
    let archive = tmp.path().join("dict.pakt");
    let summary = pack_paths(
        &archive,
        std::slice::from_ref(&tree),
        Secret::Plaintext,
        &PackOptions {
            codec,
            dict_auto: true,
            ..PackOptions::default()
        },
    )
    .unwrap();
    assert!(summary.dictionary_bytes > 0);
    assert!(summary.dict_auto_fallback.is_none());
    verify(&archive, Secret::Plaintext).unwrap();

    let out = tmp.path().join("out");
    let report = extract_archive(
        &archive,
        &out,
        Secret::Plaintext,
        &[],
        &ExtractOptions::default(),
    )
    .unwrap();
    assert_eq!(report.extracted.len(), 65);
    assert_eq!(
        fs::read(out.join("tree").join("f63.txt")).unwrap(),
        pattern.as_slice()
    );

    let fallback_archive = tmp.path().join("fallback.pakt");
    let fallback = pack_paths(
        &fallback_archive,
        &[tree.join("f00.txt")],
        Secret::Plaintext,
        &PackOptions {
            codec,
            dict_auto: true,
            isolate: true,
            ..PackOptions::default()
        },
    )
    .unwrap();
    assert_eq!(fallback.dictionary_bytes, 0);
    let reason = fallback.dict_auto_fallback.expect("isolate must fall back");
    assert!(reason.contains("--isolate"), "reason: {reason}");
    verify(&fallback_archive, Secret::Plaintext).unwrap();
}

#[test]
fn pack_password_fec_signature_and_threaded_extract() {
    pack_password_fec_signature_and_threaded_extract_with_codec(Codec::PaktLz);
}

#[test]
fn hc_password_fec_signature_and_threaded_extract() {
    pack_password_fec_signature_and_threaded_extract_with_codec(Codec::PaktLzHc);
}

fn pack_password_fec_signature_and_threaded_extract_with_codec(codec: Codec) {
    let tmp = TestDir::new("password-fec-sign");
    let payload = vec![b'P'; 4 * 1024 * 1024];
    // Four 4 MiB files force four data bricks with either PaktLZ mode,
    // completing a 4+2 FEC stripe.
    let mut inputs = Vec::new();
    for name in ["a.txt", "b.txt", "c.txt", "d.txt"] {
        let path = tmp.path().join(name);
        fs::write(&path, payload.as_slice()).unwrap();
        inputs.push(path);
    }
    let sign_key = SigningKeyPair::generate().unwrap();
    let fingerprint = sign_key.fingerprint();
    let archive = tmp.path().join("secure.pakt");
    let summary = pack_paths(
        &archive,
        &inputs,
        Secret::Password("s2-pass"),
        &PackOptions {
            codec,
            fec: Some(FecParams::new(4, 2).unwrap()),
            signing_key: Some(sign_key),
            ..PackOptions::default()
        },
    )
    .unwrap();
    assert!(summary.signed);
    assert_eq!(summary.entry_count, 4);
    let verified = verify(&archive, Secret::Password("s2-pass")).unwrap();
    assert_eq!(verified.signature_fingerprint, Some(fingerprint));
    let wrong = verify(&archive, Secret::Password("wrong")).unwrap_err();
    assert_eq!(wrong.code, ErrorCode::UnlockFailed);

    let out = tmp.path().join("out");
    let report = extract_archive(
        &archive,
        &out,
        Secret::Password("s2-pass"),
        &[],
        &ExtractOptions {
            read: ReadOptions::with_threads(2),
        },
    )
    .unwrap();
    assert_eq!(report.extracted.len(), 4);
    assert_eq!(fs::read(out.join("a.txt")).unwrap(), payload.as_slice());
}

#[test]
fn extract_selected_member_and_rejects_invalid_members_before_output() {
    let tmp = TestDir::new("selected");
    let tree = tmp.path().join("tree");
    fs::create_dir(&tree).unwrap();
    fs::write(tree.join("one.txt"), b"one").unwrap();
    fs::create_dir(tree.join("sub")).unwrap();
    fs::write(tree.join("sub").join("two.txt"), b"two bytes").unwrap();
    let archive = tmp.path().join("tree.pakt");
    pack_paths(
        &archive,
        &[tree],
        Secret::Plaintext,
        &PackOptions::default(),
    )
    .unwrap();

    let out = tmp.path().join("selected-out");
    let report = extract_archive(
        &archive,
        &out,
        Secret::Plaintext,
        &["tree/sub/two.txt".to_string()],
        &ExtractOptions::default(),
    )
    .unwrap();
    assert_eq!(report.extracted.len(), 1);
    assert_eq!(report.extracted[0].path, "tree/sub/two.txt");
    assert_eq!(
        fs::read(out.join("tree").join("sub").join("two.txt")).unwrap(),
        b"two bytes"
    );
    assert!(!out.join("tree").join("one.txt").exists());

    let missing_out = tmp.path().join("missing-out");
    let failure: ExtractFailure = extract_archive(
        &archive,
        &missing_out,
        Secret::Plaintext,
        &["tree/nope.txt".to_string()],
        &ExtractOptions::default(),
    )
    .unwrap_err();
    assert_eq!(failure.error.code(), Some(ErrorCode::Arg));
    assert!(failure
        .error
        .to_string()
        .contains("member not found in archive"));
    assert!(!missing_out.exists());

    let dir_out = tmp.path().join("dir-out");
    let failure = extract_archive(
        &archive,
        &dir_out,
        Secret::Plaintext,
        &["tree/sub".to_string()],
        &ExtractOptions::default(),
    )
    .unwrap_err();
    assert_eq!(failure.error.code(), Some(ErrorCode::Arg));
    assert!(failure.error.to_string().contains("not a regular file"));
    assert!(!dir_out.exists());

    let dup_out = tmp.path().join("dup-out");
    let failure = extract_archive(
        &archive,
        &dup_out,
        Secret::Plaintext,
        &["tree/one.txt".to_string(), "tree/one.txt".to_string()],
        &ExtractOptions::default(),
    )
    .unwrap_err();
    assert_eq!(failure.error.code(), Some(ErrorCode::Arg));
    assert!(failure.error.to_string().contains("duplicate member"));
    assert!(!dup_out.exists());
}

#[test]
fn extract_refuses_overwrite_and_tampered_full_archive_never_touches_output() {
    let tmp = TestDir::new("no-overwrite");
    let input = tmp.path().join("one.txt");
    fs::write(&input, b"new data").unwrap();
    let archive = tmp.path().join("one.pakt");
    pack_paths(
        &archive,
        &[input],
        Secret::Plaintext,
        &PackOptions::default(),
    )
    .unwrap();

    let out = tmp.path().join("existing-out");
    fs::create_dir(&out).unwrap();
    fs::write(out.join("one.txt"), b"keep").unwrap();
    let failure = extract_archive(
        &archive,
        &out,
        Secret::Plaintext,
        &[],
        &ExtractOptions::default(),
    )
    .unwrap_err();
    assert_eq!(failure.error.code(), Some(ErrorCode::Path));
    assert_eq!(fs::read(out.join("one.txt")).unwrap(), b"keep");
    assert!(temp_names(&out).is_empty());

    let mut bytes = fs::read(&archive).unwrap();
    bytes.truncate(bytes.len() - 1);
    let tampered = tmp.path().join("tampered.pakt");
    fs::write(&tampered, &bytes).unwrap();
    let untouched = tmp.path().join("never-created");
    let failure = extract_archive(
        &tampered,
        &untouched,
        Secret::Plaintext,
        &[],
        &ExtractOptions::default(),
    )
    .unwrap_err();
    assert_ne!(failure.error.code(), Some(ErrorCode::Arg));
    assert!(failure.report.extracted.is_empty());
    assert!(failure.report.warnings.is_empty());
    assert!(!untouched.exists());

    // Selected extraction on a valid archive still validates and streams only
    // the selected member into a fresh directory.
    let empty_out = tmp.path().join("fresh-empty");
    let report = extract_archive(
        &archive,
        &empty_out,
        Secret::Plaintext,
        &["one.txt".to_string()],
        &ExtractOptions::default(),
    )
    .unwrap();
    assert_eq!(report.extracted.len(), 1);
    assert!(report.warnings.is_empty());
}

fn xorshift_incompressible(len: usize, mut state: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    state |= 1;
    while out.len() < len {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let word = state.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes();
        let take = (len - out.len()).min(8);
        out.extend_from_slice(&word[..take]);
    }
    out
}

#[test]
fn paktlz_pack_paths_auto_store_roundtrip_and_dict_auto_mix() {
    let tmp = TestDir::new("paktlz-auto-store");
    let src = tmp.path().join("src");
    fs::create_dir_all(&src).unwrap();

    let video = xorshift_incompressible(3 * 1024 * 1024, 0xC0FFEE);
    fs::write(src.join("movie.mp4"), &video).unwrap();
    for i in 0..80u32 {
        let body = format!(
            "2026-12-26T08:00:00Z INFO worker={} file={i} request_ok=true\n",
            i % 8
        );
        fs::write(src.join(format!("log_{i:03}.log")), body.repeat(400)).unwrap();
    }

    // Single incompressible video: PaktLZ must fall back to STORE frames and stay
    // within tiny framing distance of pure STORE.
    let only_video = tmp.path().join("video-only.pakt");
    pack_paths(
        &only_video,
        std::slice::from_ref(&src.join("movie.mp4")),
        Secret::Plaintext,
        &PackOptions {
            codec: Codec::PaktLz,
            ..PackOptions::default()
        },
    )
    .unwrap();
    let store_only = tmp.path().join("video-store.pakt");
    pack_paths(
        &store_only,
        std::slice::from_ref(&src.join("movie.mp4")),
        Secret::Plaintext,
        &PackOptions {
            codec: Codec::Store,
            ..PackOptions::default()
        },
    )
    .unwrap();
    let paktlz_len = fs::metadata(&only_video).unwrap().len();
    let store_len = fs::metadata(&store_only).unwrap().len();
    assert!(
        paktlz_len <= store_len + 16 * 1024,
        "video PaktLZ+STORE fallback ({paktlz_len}) should stay close to pure STORE ({store_len})"
    );

    // --dict auto with 80 small logs + one random video: logs compress, video falls back.
    for (tag, dict_auto) in [("plain", false), ("dict", true)] {
        let archive = tmp.path().join(format!("mixed-{tag}.pakt"));
        pack_paths(
            &archive,
            std::slice::from_ref(&src),
            Secret::Plaintext,
            &PackOptions {
                codec: Codec::PaktLz,
                dict_auto,
                ..PackOptions::default()
            },
        )
        .unwrap();
        assert!(verify(&archive, Secret::Plaintext).is_ok());
        let out_dir = tmp.path().join(format!("out-{tag}"));
        extract_archive(
            &archive,
            &out_dir,
            Secret::Plaintext,
            &[],
            &ExtractOptions::default(),
        )
        .unwrap();
        assert_eq!(
            fs::read(out_dir.join("src").join("movie.mp4")).unwrap(),
            video
        );
        for i in 0..80u32 {
            let name = format!("log_{i:03}.log");
            assert_eq!(
                fs::read(out_dir.join("src").join(&name)).unwrap(),
                fs::read(src.join(&name)).unwrap()
            );
        }
    }
}

#[test]
fn xz_incompressible_frames_fall_back_to_store_through_public_options() {
    let tmp = TestDir::new("xz-store-fallback");
    let random_path = tmp.path().join("random.bin");
    let mut state = 0x5eed_1234u32;
    let random: Vec<u8> = (0..256 * 1024)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        })
        .collect();
    fs::write(&random_path, &random).unwrap();

    let store_archive = tmp.path().join("random-store.pakt");
    let store_summary = pack_paths(
        &store_archive,
        std::slice::from_ref(&random_path),
        Secret::Plaintext,
        &PackOptions {
            codec: Codec::Store,
            ..PackOptions::default()
        },
    )
    .unwrap();
    let xz_archive = tmp.path().join("random-xz.pakt");
    let xz_summary = pack_paths(
        &xz_archive,
        std::slice::from_ref(&random_path),
        Secret::Plaintext,
        &PackOptions {
            codec: Codec::Xz,
            ..PackOptions::default()
        },
    )
    .unwrap();
    assert_eq!(xz_summary.archive_len, store_summary.archive_len);
    assert!(verify(&xz_archive, Secret::Plaintext).is_ok());
    let out = tmp.path().join("random-out");
    extract_archive(
        &xz_archive,
        &out,
        Secret::Plaintext,
        &[],
        &ExtractOptions::default(),
    )
    .unwrap();
    assert_eq!(fs::read(out.join("random.bin")).unwrap(), random);

    let text_path = tmp.path().join("text.log");
    let text = b"2026-12-26 pakt xz compressible line\n".repeat(3000);
    fs::write(&text_path, &text).unwrap();
    let text_store = tmp.path().join("text-store.pakt");
    let text_store_summary = pack_paths(
        &text_store,
        std::slice::from_ref(&text_path),
        Secret::Plaintext,
        &PackOptions {
            codec: Codec::Store,
            ..PackOptions::default()
        },
    )
    .unwrap();
    let text_xz = tmp.path().join("text-xz.pakt");
    let text_xz_summary = pack_paths(
        &text_xz,
        std::slice::from_ref(&text_path),
        Secret::Plaintext,
        &PackOptions {
            codec: Codec::Xz,
            ..PackOptions::default()
        },
    )
    .unwrap();
    assert!(text_xz_summary.archive_len < text_store_summary.archive_len);
    assert!(verify(&text_xz, Secret::Plaintext).is_ok());
}

#[test]
fn xz_profiles_pack_roundtrip_through_public_options() {
    let tmp = TestDir::new("xz-profiles");
    let input = tmp.path().join("notes.txt");
    let payload = b"2026-12-26 pakt xz profile roundtrip line\n".repeat(800);
    fs::write(&input, &payload).unwrap();
    for profile in [XzProfile::Max, XzProfile::Balanced, XzProfile::Fast] {
        let archive = tmp.path().join(format!("{}.pakt", profile.as_str()));
        pack_paths(
            &archive,
            std::slice::from_ref(&input),
            Secret::Plaintext,
            &PackOptions {
                codec: Codec::Xz,
                xz_profile: profile,
                ..PackOptions::default()
            },
        )
        .unwrap();
        assert!(verify(&archive, Secret::Plaintext).is_ok());
        let out = tmp.path().join(format!("out-{}", profile.as_str()));
        extract_archive(
            &archive,
            &out,
            Secret::Plaintext,
            &[],
            &ExtractOptions::default(),
        )
        .unwrap();
        assert_eq!(fs::read(out.join("notes.txt")).unwrap(), payload);
    }
}
