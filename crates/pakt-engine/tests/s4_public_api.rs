use pakt_engine::{
    extract_archive_with_control, inspect_archive_source, pack_paths_with_control,
    rekey_archive_with_control, repair_keyed_with_control, repair_no_key_with_control,
    sign_archive_with_control, verify_archive_source_with_control, ArchiveReader, CancelToken,
    Codec, EngineError, ErrorCode, ExtractOptions, FecParams, MemorySource, OperationControl,
    PackEntry, PackOptions, ProgressEvent, ProgressObserver, ProgressPhase, PushArchiveWriter,
    ReadOptions, RekeyOptions, Secret, ShredOldSlots, SignOptions, SigningKeyPair,
};
use std::fs;
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(tag: &str) -> PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("pakt-s4-{tag}-{}-{stamp}", std::process::id()));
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
    let (bytes, summary) = writer.finish().unwrap();
    assert_eq!(
        summary.logical_input_bytes,
        payloads.iter().map(|p| p.len() as u64).sum::<u64>()
    );
    bytes
}

struct Recorder {
    events: Mutex<Vec<ProgressEvent>>,
    cancel: Option<CancelToken>,
    cancel_phase: Option<ProgressPhase>,
    cancel_after: usize,
    seen: AtomicUsize,
}

impl Recorder {
    fn new() -> Self {
        Self {
            events: Mutex::new(Vec::new()),
            cancel: None,
            cancel_phase: None,
            cancel_after: 0,
            seen: AtomicUsize::new(0),
        }
    }

    fn cancelling(cancel: &CancelToken, phase: ProgressPhase, after: usize) -> Self {
        Self {
            events: Mutex::new(Vec::new()),
            cancel: Some(cancel.clone()),
            cancel_phase: Some(phase),
            cancel_after: after,
            seen: AtomicUsize::new(0),
        }
    }

    fn events(&self) -> Vec<ProgressEvent> {
        self.events.lock().unwrap().clone()
    }
}

impl ProgressObserver for Recorder {
    fn on_progress(&self, event: ProgressEvent) {
        let matching = self.cancel_phase.is_none_or(|phase| phase == event.phase);
        if matching {
            let count = self.seen.fetch_add(1, Ordering::SeqCst) + 1;
            if let Some(token) = &self.cancel {
                if count >= self.cancel_after {
                    token.cancel();
                }
            }
        }
        self.events.lock().unwrap().push(event);
    }
}

fn control<'a>(
    progress: Option<&'a Recorder>,
    cancel: Option<&'a CancelToken>,
) -> OperationControl<'a> {
    OperationControl {
        progress: progress.map(|p| p as &dyn ProgressObserver),
        cancel,
    }
}

#[test]
fn push_writer_roundtrips_read_streams_and_rejects_unsupported_options() {
    let entries = vec![
        PackEntry::directory("dir", 0),
        PackEntry::file("dir/data.bin", 70_000, 0),
        PackEntry::file("top.txt", 12, 0),
    ];
    let data = data_with(7, 70_000);
    let top = b"hello world!".to_vec();
    let bytes = push_archive(
        &entries,
        &[data.clone(), top.clone()],
        &PackOptions::default(),
    );
    let len = bytes.len() as u64;

    let source = MemorySource::new(&bytes);
    let summary = verify_archive_source_with_control(
        &source,
        len,
        Secret::Plaintext,
        None,
        ReadOptions::sequential(),
        OperationControl::default(),
    )
    .unwrap();
    assert_eq!(summary.entries.len(), 3);
    assert!(summary
        .entries
        .iter()
        .any(|entry| entry.path == "dir/data.bin"));

    let reader = ArchiveReader::open(MemorySource::new(&bytes), len, Secret::Plaintext).unwrap();
    let mut out = Vec::new();
    let index = reader.find_file("dir/data.bin").unwrap();
    let written = reader
        .stream_file_with_options(index, &mut out, ReadOptions::sequential())
        .unwrap();
    assert_eq!(written, data.len() as u64);
    assert_eq!(out, data);
    let mut top_out = Vec::new();
    let top_index = reader.find_file("top.txt").unwrap();
    reader
        .stream_file_with_options(top_index, &mut top_out, ReadOptions::sequential())
        .unwrap();
    assert_eq!(top_out, top);

    let unsupported = PackOptions {
        dict_auto: true,
        ..PackOptions::default()
    };
    let err = PushArchiveWriter::new(Vec::new(), &entries, Secret::Plaintext, &unsupported)
        .err()
        .unwrap();
    assert_eq!(err.code(), Some(ErrorCode::Arg));

    let mut writer = PushArchiveWriter::new(
        Vec::new(),
        &entries,
        Secret::Plaintext,
        &PackOptions::default(),
    )
    .unwrap();
    writer.begin_file(1).unwrap();
    writer.push_chunk(b"short").unwrap();
    let err = writer.end_file().unwrap_err();
    assert!(err.to_string().contains("declared size"));
}

#[test]
fn verify_reports_ordered_progress_and_cancels_at_brick_boundary() {
    // PaktLz uses 4 MiB frames, so 6 MiB produces multiple data bricks.
    let entries = vec![
        PackEntry::file("a.bin", 6 * 1024 * 1024, 0),
        PackEntry::file("b.bin", 1024, 0),
    ];
    let payloads = vec![data_with(3, 6 * 1024 * 1024), data_with(9, 1024)];
    let options = PackOptions {
        codec: Codec::PaktLz,
        ..PackOptions::default()
    };
    let bytes = push_archive(&entries, &payloads, &options);
    let len = bytes.len() as u64;
    let source = MemorySource::new(&bytes);
    let recorder = Recorder::new();
    let summary = verify_archive_source_with_control(
        &source,
        len,
        Secret::Plaintext,
        None,
        ReadOptions::with_threads(2),
        control(Some(&recorder), None),
    )
    .unwrap();
    let events = recorder.events();
    assert!(!events.is_empty());
    assert!(events
        .iter()
        .all(|event| event.phase == ProgressPhase::Verify));
    let total = summary.superblock.total_bricks;
    assert_eq!(events.last().unwrap().completed_bricks, total);
    assert_eq!(events.last().unwrap().total_bricks, Some(total));
    assert_eq!(events.last().unwrap().total_bytes, Some(len));
    for pair in events.windows(2) {
        assert!(pair[1].completed_bricks > pair[0].completed_bricks);
    }

    let cancel = CancelToken::new();
    let cancelling = Recorder::cancelling(&cancel, ProgressPhase::Verify, 1);
    let err = verify_archive_source_with_control(
        &source,
        len,
        Secret::Plaintext,
        None,
        ReadOptions::sequential(),
        control(Some(&cancelling), Some(&cancel)),
    )
    .unwrap_err();
    assert!(matches!(err, EngineError::Cancelled));
    assert_eq!(cancelling.events().len(), 1);
}

#[test]
fn stream_file_cancel_and_extract_keep_only_committed_members() {
    let entries = vec![
        PackEntry::file("a.bin", 6 * 1024 * 1024, 0),
        PackEntry::file("b.bin", 1024, 0),
    ];
    let payloads = vec![data_with(5, 6 * 1024 * 1024), data_with(11, 1024)];
    let options = PackOptions {
        codec: Codec::PaktLz,
        ..PackOptions::default()
    };
    let bytes = push_archive(&entries, &payloads, &options);
    let len = bytes.len() as u64;

    let reader = ArchiveReader::open(MemorySource::new(&bytes), len, Secret::Plaintext).unwrap();
    let a_index = reader.find_file("a.bin").unwrap();
    let cancel = CancelToken::new();
    let recorder = Recorder::cancelling(&cancel, ProgressPhase::StreamFile, 1);
    let mut partial = Vec::new();
    let err = reader
        .stream_file_with_control(
            a_index,
            &mut partial,
            ReadOptions::sequential(),
            control(Some(&recorder), Some(&cancel)),
        )
        .unwrap_err();
    assert!(matches!(err, EngineError::Cancelled));
    assert!(!partial.is_empty());
    assert!(partial.len() < payloads[0].len());

    let dir = temp_dir("extract");
    let archive_path = dir.join("input.pakt");
    fs::write(&archive_path, &bytes).unwrap();
    let dest = dir.join("out");
    let cancel = CancelToken::new();
    let recorder = Recorder::cancelling(&cancel, ProgressPhase::Extract, 1);
    let failure = extract_archive_with_control(
        &archive_path,
        &dest,
        Secret::Plaintext,
        &[],
        &ExtractOptions::default(),
        control(Some(&recorder), Some(&cancel)),
    )
    .unwrap_err();
    assert!(matches!(failure.error, EngineError::Cancelled));
    assert_eq!(failure.report.extracted.len(), 1);
    assert_eq!(failure.report.extracted[0].path, "a.bin");
    assert_eq!(fs::read(dest.join("a.bin")).unwrap(), payloads[0]);
    assert!(!dest.join("b.bin").exists());
    let names: Vec<_> = fs::read_dir(&dest)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["a.bin".to_string()]);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pack_progress_and_cancel_cleanup_temp_file() {
    let dir = temp_dir("pack");
    let input_dir = dir.join("inputs");
    fs::create_dir_all(&input_dir).unwrap();
    let payload = data_with(13, 2 * 1024 * 1024);
    fs::write(input_dir.join("data.bin"), &payload).unwrap();
    let out_dir = dir.join("outputs");
    fs::create_dir_all(&out_dir).unwrap();
    let out = out_dir.join("out.pakt");

    let cancel = CancelToken::new();
    let recorder = Recorder::cancelling(&cancel, ProgressPhase::Pack, 1);
    let err = pack_paths_with_control(
        &out,
        &[&input_dir],
        Secret::Plaintext,
        &PackOptions::default(),
        control(Some(&recorder), Some(&cancel)),
    )
    .unwrap_err();
    assert!(matches!(err, EngineError::Cancelled));
    assert!(!out.exists());
    assert_eq!(fs::read_dir(&out_dir).unwrap().count(), 0);

    let recorder = Recorder::new();
    pack_paths_with_control(
        &out,
        &[&input_dir],
        Secret::Plaintext,
        &PackOptions::default(),
        control(Some(&recorder), None),
    )
    .unwrap();
    let events = recorder.events();
    let last = events.last().unwrap();
    assert_eq!(last.phase, ProgressPhase::Pack);
    assert_eq!(last.processed_bytes, payload.len() as u64);
    assert_eq!(last.total_bytes, Some(payload.len() as u64));
    assert!(out.exists());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sign_and_rekey_cancel_leave_destination_absent() {
    let dir = temp_dir("sign-rekey");
    let input = dir.join("input.pakt");
    let payload = data_with(17, 128 * 1024);
    let entries = vec![PackEntry::file("data.bin", payload.len() as u64, 0)];
    let bytes = push_archive(&entries, &[payload], &PackOptions::default());
    fs::write(&input, &bytes).unwrap();
    let key = SigningKeyPair::generate().unwrap();

    let signed = dir.join("signed.pakt");
    let cancel = CancelToken::new();
    cancel.cancel();
    let err = sign_archive_with_control(
        &input,
        &signed,
        Secret::Plaintext,
        &key,
        &SignOptions::default(),
        control(None, Some(&cancel)),
    )
    .unwrap_err();
    assert!(matches!(err, EngineError::Cancelled));
    assert!(!signed.exists());

    let cancel = CancelToken::new();
    let recorder = Recorder::cancelling(&cancel, ProgressPhase::Sign, 1);
    let err = sign_archive_with_control(
        &input,
        &signed,
        Secret::Plaintext,
        &key,
        &SignOptions::default(),
        control(Some(&recorder), Some(&cancel)),
    )
    .unwrap_err();
    assert!(matches!(err, EngineError::Cancelled));
    assert!(!signed.exists());
    assert!(recorder
        .events()
        .iter()
        .any(|event| event.phase == ProgressPhase::Verify));
    assert_eq!(fs::read(&input).unwrap(), bytes);

    sign_archive_with_control(
        &input,
        &signed,
        Secret::Plaintext,
        &key,
        &SignOptions::default(),
        OperationControl::default(),
    )
    .unwrap();
    assert!(signed.exists());

    let rekeyed = dir.join("rekeyed.pakt");
    let cancel = CancelToken::new();
    let recorder = Recorder::cancelling(&cancel, ProgressPhase::Rekey, 1);
    let err = rekey_archive_with_control(
        &input,
        &rekeyed,
        Secret::Plaintext,
        RekeyOptions {
            new_secret: Secret::Plaintext,
            signing_key: None,
            drop_signature: false,
            shred_old_slots: ShredOldSlots::Keep,
        },
        control(Some(&recorder), Some(&cancel)),
    )
    .unwrap_err();
    assert!(matches!(err, EngineError::Cancelled));
    assert!(!rekeyed.exists());
    assert_eq!(fs::read(&input).unwrap(), bytes);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn repair_cancel_removes_temporary_copy_and_keeps_archive() {
    let dir = temp_dir("repair");
    let entries: Vec<_> = ["a.bin", "b.bin", "c.bin", "d.bin"]
        .iter()
        .map(|path| PackEntry::file(*path, 4 * 1024 * 1024, 0))
        .collect();
    let payloads: Vec<_> = (0..4)
        .map(|seed| data_with(seed, 4 * 1024 * 1024))
        .collect();
    let options = PackOptions {
        codec: Codec::PaktLz,
        fec: Some(FecParams::new(4, 1).unwrap()),
        ..PackOptions::default()
    };
    let bytes = push_archive(&entries, &payloads, &options);
    let archive = dir.join("fec.pakt");
    fs::write(&archive, &bytes).unwrap();

    let cancel = CancelToken::new();
    let recorder = Recorder::cancelling(&cancel, ProgressPhase::Repair, 1);
    let err = repair_no_key_with_control(&archive, &[0], control(Some(&recorder), Some(&cancel)))
        .unwrap_err();
    assert!(matches!(err, EngineError::Cancelled));
    assert_eq!(fs::read(&archive).unwrap(), bytes);

    let cancel = CancelToken::new();
    let recorder = Recorder::cancelling(&cancel, ProgressPhase::Repair, 1);
    let err = repair_keyed_with_control(
        &archive,
        Secret::Plaintext,
        control(Some(&recorder), Some(&cancel)),
    )
    .unwrap_err();
    assert!(matches!(err, EngineError::Cancelled));
    assert_eq!(fs::read(&archive).unwrap(), bytes);
    // Only the archive remains in the temporary directory (no repair sibling).
    let names: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["fec.pakt".to_string()]);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn push_compete_uses_4_mib_frame_limit() {
    let payload = b"PAKT_PUSH_COMPETE_4MIB_FRAME_LIMIT_".repeat(6000);
    let entries = [PackEntry::file("data.bin", payload.len() as u64, 0)];
    let options = PackOptions {
        codec: Codec::Store,
        compete: true,
        ..PackOptions::default()
    };
    let bytes = push_archive(&entries, std::slice::from_ref(&payload), &options);
    let source = MemorySource::new(&bytes);
    let info = inspect_archive_source(&source, bytes.len() as u64).unwrap();
    assert_eq!(info.superblock.max_frame_raw, 4 * 1024 * 1024);
    let reader = ArchiveReader::open(&source, bytes.len() as u64, Secret::Plaintext).unwrap();
    let mut output = Vec::new();
    reader.stream_file(0, &mut output).unwrap();
    assert_eq!(output, payload);
}

#[test]
fn push_paktlz_noncompete_auto_store_roundtrip() {
    use pakt_engine::extract_archive;
    let dir = temp_dir("push-paktlz-auto-store");
    let mut state = 0x9E37_79B9u64;
    let mut random_payload = Vec::with_capacity(2 * 1024 * 1024);
    while random_payload.len() < 2 * 1024 * 1024 {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let word = state.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes();
        let take = (2 * 1024 * 1024 - random_payload.len()).min(8);
        random_payload.extend_from_slice(&word[..take]);
    }
    let text_payload =
        b"2026-12-26T09:00:00Z INFO stream line for paktlz compression check\n".repeat(30_000);
    let entries = [
        PackEntry::file("stream.log", text_payload.len() as u64, 0),
        PackEntry::file("video.bin", random_payload.len() as u64, 0),
    ];
    let payloads = vec![text_payload.clone(), random_payload.clone()];
    let options = PackOptions {
        codec: Codec::PaktLz,
        ..PackOptions::default()
    };
    let bytes = push_archive(&entries, &payloads, &options);
    let archive = dir.join("push.pakt");
    fs::write(&archive, &bytes).unwrap();
    let out = dir.join("out");
    extract_archive(
        &archive,
        &out,
        Secret::Plaintext,
        &[],
        &ExtractOptions::default(),
    )
    .unwrap();
    assert_eq!(fs::read(out.join("stream.log")).unwrap(), text_payload);
    assert_eq!(fs::read(out.join("video.bin")).unwrap(), random_payload);
    assert!(
        bytes.len() < payloads.iter().map(Vec::len).sum::<usize>(),
        "mixed push archive should compress text while storing video"
    );
    let _ = fs::remove_dir_all(&dir);
}
