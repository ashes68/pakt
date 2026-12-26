use pakt_engine::tuning::{
    plan_execution, DeviceProfile, ExecutionPolicy, PlanReason, StorageClass, WorkloadHint,
    WorkloadOperation,
};
use pakt_engine::{
    inspect_archive_source, pack_paths, verify_archive_source_with_options, ArchiveReader,
    BrickSource, Codec, MemorySource, PackEntry, PackOptions, PaktError, PushArchiveWriter, Secret,
    WriteOptions,
};
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("pakt-storage-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct SlowSource<'a> {
    inner: MemorySource<'a>,
    delay: Duration,
    active: AtomicUsize,
    max_active: AtomicUsize,
}

impl<'a> SlowSource<'a> {
    fn new(bytes: &'a [u8], delay: Duration) -> Self {
        Self {
            inner: MemorySource::new(bytes),
            delay,
            active: AtomicUsize::new(0),
            max_active: AtomicUsize::new(0),
        }
    }

    fn record_start(&self) {
        let now = self.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_active.fetch_max(now, Ordering::SeqCst);
    }

    fn record_end(&self) {
        self.active.fetch_sub(1, Ordering::SeqCst);
    }
}

impl BrickSource for SlowSource<'_> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), PaktError> {
        self.record_start();
        std::thread::sleep(self.delay);
        let result = self.inner.read_at(offset, buf);
        self.record_end();
        result
    }
}

struct SlowSink<W: Write> {
    inner: W,
    delay: Duration,
    writes: AtomicUsize,
}

impl<W: Write> SlowSink<W> {
    fn new(inner: W, delay: Duration) -> Self {
        Self {
            inner,
            delay,
            writes: AtomicUsize::new(0),
        }
    }
}

impl<W: Write> Write for SlowSink<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.writes.fetch_add(1, Ordering::Relaxed);
        std::thread::sleep(self.delay);
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn compressed_payload(seed: u8, len: usize) -> Vec<u8> {
    let pattern =
        b"2026-12-26T12:00:00Z INFO storage-scenario key=value status=ok payload=abcdefghij\n";
    pattern
        .iter()
        .cycle()
        .take(len)
        .enumerate()
        .map(|(i, &byte)| byte.wrapping_add(seed.wrapping_add((i / 257) as u8)))
        .collect()
}

fn hint(codec: Codec, bricks: u64, input_bytes: u64) -> WorkloadHint {
    WorkloadHint::new(WorkloadOperation::Verify)
        .with_codec(codec)
        .with_estimated_bricks(bricks)
        .with_input_bytes(input_bytes)
}

#[test]
fn slow_source_storage_plans_preserve_verify_output_and_respect_caps() {
    let root = TempDir::new("slow-source");
    let file_size = 4 * 1024 * 1024usize;
    let mut inputs = Vec::new();
    for (index, seed) in [1u8, 2, 3, 4].into_iter().enumerate() {
        let path = root.path.join(format!("input-{index}.log"));
        fs::write(&path, compressed_payload(seed, file_size)).unwrap();
        inputs.push(path);
    }
    let archive = root.path.join("archive.pakt");
    let options = PackOptions {
        codec: Codec::PaktLz,
        ..PackOptions::default()
    };
    pack_paths(&archive, &inputs, Secret::Plaintext, &options).unwrap();
    let bytes = fs::read(&archive).unwrap();
    let len = bytes.len() as u64;
    let memory = MemorySource::new(&bytes);
    let info = inspect_archive_source(&memory, len).unwrap();
    let data_bricks = info
        .superblock
        .total_bricks
        .saturating_sub(u64::from(info.superblock.manifest_brick_count));
    assert_eq!(data_bricks, 4, "fixture must have four data bricks");
    let logical_bytes = (file_size * 4) as u64;
    let workload = hint(Codec::PaktLz, data_bricks, logical_bytes);
    let baseline = verify_archive_source_with_options(
        &memory,
        len,
        Secret::Plaintext,
        None,
        pakt_engine::ReadOptions::sequential(),
    )
    .unwrap();

    let cases = [
        (StorageClass::Hdd, false, Some(2)),
        (StorageClass::Hdd, true, None),
        (StorageClass::Removable, false, Some(2)),
        (StorageClass::Removable, true, None),
        (StorageClass::Network, false, Some(4)),
        (StorageClass::Network, true, Some(2)),
        (StorageClass::Unknown, false, Some(4)),
        (StorageClass::Unknown, true, Some(2)),
    ];
    for (storage, cold, expected_threads) in cases {
        let device = DeviceProfile::new(8)
            .with_available_memory(4 * 1024 * 1024 * 1024)
            .with_storage_class(storage)
            .with_cold_storage(cold);
        let plan = plan_execution(&device, &workload, &ExecutionPolicy::auto()).unwrap();
        let expected_max_active = match expected_threads {
            Some(threads) => {
                assert_eq!(
                    plan.reason(),
                    PlanReason::Enabled { threads },
                    "storage={storage:?} cold={cold}"
                );
                assert_eq!(plan.read().threads, threads);
                threads
            }
            None => {
                assert_eq!(
                    plan.reason(),
                    PlanReason::DisabledByStorage,
                    "storage={storage:?} cold={cold}"
                );
                assert_eq!(plan.read().threads, 1);
                1
            }
        };
        let slow = SlowSource::new(&bytes, Duration::from_millis(15));
        let verified =
            verify_archive_source_with_options(&slow, len, Secret::Plaintext, None, plan.read())
                .unwrap();
        assert_eq!(verified.merkle_root, baseline.merkle_root);
        assert_eq!(verified.entries.len(), baseline.entries.len());
        assert_eq!(
            slow.max_active.load(Ordering::SeqCst),
            expected_max_active,
            "storage={storage:?} cold={cold} in-flight source reads"
        );
    }
}

#[test]
fn slow_sink_parallel_push_writes_valid_identical_content() {
    let payloads: Vec<Vec<u8>> = [7u8, 8, 9, 10]
        .into_iter()
        .map(|seed| compressed_payload(seed, 1024 * 1024))
        .collect();
    let entries: Vec<PackEntry> = payloads
        .iter()
        .enumerate()
        .map(|(index, payload)| PackEntry {
            path: format!("file-{index}.log"),
            kind: 1,
            size: payload.len() as u64,
            mode: 0o644,
            mtime_ns: 1_700_000_000_000_000_000,
        })
        .collect();
    let options = PackOptions {
        codec: Codec::PaktLz,
        ..PackOptions::default()
    };
    let hint = WorkloadHint::for_pack(&options, Some((1024 * 1024 * 4) as u64));
    let device = DeviceProfile::new(8)
        .with_available_memory(4 * 1024 * 1024 * 1024)
        .with_storage_class(StorageClass::Network);
    let plan = plan_execution(&device, &hint, &ExecutionPolicy::fixed(4)).unwrap();
    assert_eq!(plan.reason(), PlanReason::Enabled { threads: 4 });

    let build = |write_options: WriteOptions| -> Vec<u8> {
        let sink = SlowSink::new(Vec::new(), Duration::from_millis(1));
        let mut writer = PushArchiveWriter::new_with_write_options(
            sink,
            &entries,
            Secret::Plaintext,
            &options,
            write_options,
        )
        .unwrap();
        for (index, payload) in payloads.iter().enumerate() {
            writer.begin_file(index).unwrap();
            writer.push_chunk(payload).unwrap();
            writer.end_file().unwrap();
        }
        let (sink, _summary) = writer.finish().unwrap();
        assert!(sink.writes.load(Ordering::Relaxed) > 0);
        sink.inner
    };

    let sequential = build(WriteOptions::sequential());
    let parallel = build(plan.write());
    for bytes in [&sequential, &parallel] {
        let source = MemorySource::new(bytes);
        let verified = verify_archive_source_with_options(
            &source,
            bytes.len() as u64,
            Secret::Plaintext,
            None,
            pakt_engine::ReadOptions::sequential(),
        )
        .unwrap();
        assert_eq!(verified.entries.len(), entries.len());
        let reader = ArchiveReader::open(&source, bytes.len() as u64, Secret::Plaintext).unwrap();
        for (index, payload) in payloads.iter().enumerate() {
            let mut out = Vec::new();
            reader.stream_file(index, &mut out).unwrap();
            assert_eq!(&out, payload);
        }
    }
}
