//! Run serially: `cargo run --release -p pakt-cli --example content_hash_probe`.
//! In-memory inputs and archive I/O with fixed plaintext fixtures (no disk,
//! randomness, credentials or dictionary training in the timed sections).
//! One unreported warm-up per mode, then five alternating-order A/B pairs.
//! `verify` includes open; `member` is one read after open, timed separately.
//! Read counts/bytes are logical BrickSource requests, not physical I/O.

use pakt_cli::archive::{M1PackOptions, Secret, M1_FILE_MODE};
use pakt_cli::codec::M1Codec;
use pakt_cli::source::{BrickSource, MemorySource};
use pakt_cli::stream::{
    verify_archive_source_full, ArchiveReader, M1ArchivePlan, M1StreamEntry, M1StreamMeta,
    M1StreamingArchive,
};
use pakt_spec::error::PaktError;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::Instant;

const RUNS: usize = 5;
const FILES: usize = 512;
const FILE_BYTES: usize = 4096;
const FRAME_BYTES: u32 = 256 * 1024;
const DICT_BYTES: usize = 16 * 1024;
const MEMBER: usize = 273;

struct Counted<'a> {
    source: MemorySource<'a>,
    calls: AtomicUsize,
    bytes: AtomicUsize,
}

impl Counted<'_> {
    fn take_counts(&self) -> (usize, usize) {
        (self.calls.swap(0, Relaxed), self.bytes.swap(0, Relaxed))
    }
}

impl BrickSource for Counted<'_> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), PaktError> {
        self.calls.fetch_add(1, Relaxed);
        self.bytes.fetch_add(buf.len(), Relaxed);
        self.source.read_at(offset, buf)
    }
}

struct Corpus {
    entries: Vec<M1StreamEntry>,
    files: Vec<Vec<u8>>,
    dictionary: Vec<u8>,
}

impl Corpus {
    fn fixed() -> Self {
        let mut state: u32 = 0x5eed_1234;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        };
        let dictionary: Vec<_> = (0..DICT_BYTES).map(|_| next()).collect();
        let files = (0..FILES)
            .map(|i| {
                let mut data = Vec::with_capacity(FILE_BYTES);
                let dict_part = 3 * FILE_BYTES / 4;
                let start = i * 257 % (DICT_BYTES - dict_part + 1);
                data.extend_from_slice(&dictionary[start..start + dict_part]);
                data.resize_with(FILE_BYTES, &mut next);
                data
            })
            .collect();
        let entries = (0..FILES)
            .map(|i| M1StreamEntry {
                path: format!("file-{i:04}.bin"),
                kind: 1,
                size: FILE_BYTES as u64,
                mode: M1_FILE_MODE,
                mtime_ns: 0,
            })
            .collect();
        Self {
            entries,
            files,
            dictionary,
        }
    }
}

fn sample(
    case: &str,
    codec: M1Codec,
    corpus: &Corpus,
    run: usize,
    hash: bool,
) -> Result<(), String> {
    let plan = if codec.supports_dictionary() {
        M1ArchivePlan {
            dictionary: Some(corpus.dictionary.clone()),
            solid_members: (0..FILES).collect(),
            fec: None,
        }
    } else {
        M1ArchivePlan::default()
    };
    let options = M1PackOptions {
        codec,
        max_frame_raw: FRAME_BYTES,
        content_hash: hash,
        ..M1PackOptions::default()
    };

    let start = Instant::now();
    let mut writer = M1StreamingArchive::new_with_plan(
        Vec::new(),
        &corpus.entries,
        &options,
        M1StreamMeta {
            created_ns: 0,
            uuid: [1; 16],
            salt: [2; 32],
            dek: &[0; 32],
            secret: Secret::Plaintext,
            signing_key: None,
        },
        plan,
    )
    .map_err(|e| e.to_string())?;
    for (i, bytes) in corpus.files.iter().enumerate() {
        writer.begin_file(i).map_err(|e| format!("{e:?}"))?;
        writer
            .push_file_chunk(bytes)
            .map_err(|e| format!("{e:?}"))?;
        writer.end_file().map_err(|e| format!("{e:?}"))?;
    }
    let (archive, packed) = writer.finish().map_err(|e| format!("{e:?}"))?;
    let pack_ns = start.elapsed().as_nanos();
    let len = archive.len() as u64;
    assert_eq!(len, packed.archive_len);
    assert_eq!(packed.logical_input_bytes, (FILES * FILE_BYTES) as u64);

    let source = Counted {
        source: MemorySource::new(&archive),
        calls: AtomicUsize::new(0),
        bytes: AtomicUsize::new(0),
    };
    let start = Instant::now();
    let verified = verify_archive_source_full(&source, len, Secret::Plaintext, None)
        .map_err(|e| format!("{case}: {e}"))?;
    let verify_ns = start.elapsed().as_nanos();
    let (verify_calls, verify_bytes) = source.take_counts();
    assert_eq!(verified.merkle_root, packed.merkle_root);
    assert_eq!(verified.entries.len(), FILES);

    let start = Instant::now();
    let reader = ArchiveReader::open(&source, len, Secret::Plaintext).map_err(|e| e.to_string())?;
    let open_ns = start.elapsed().as_nanos();
    let (open_calls, open_bytes) = source.take_counts();
    let mut out = Vec::with_capacity(FILE_BYTES);
    let start = Instant::now();
    let index = reader.find_file(&corpus.entries[MEMBER].path).unwrap();
    let written = reader
        .stream_file(index, &mut out)
        .map_err(|e| format!("{e:?}"))?;
    let member_ns = start.elapsed().as_nanos();
    let (member_calls, member_bytes) = source.take_counts();
    assert_eq!(index, MEMBER);
    assert_eq!(written, FILE_BYTES as u64);
    assert_eq!(out, corpus.files[MEMBER]);
    assert_eq!(reader.entries().len(), FILES);
    assert!(reader
        .entries()
        .iter()
        .all(|e| e.content_hash.is_some() == hash));

    if run == 0 {
        // Check every file, outside the measurements, on both modes.
        for (i, expected) in corpus.files.iter().enumerate() {
            out.clear();
            assert_eq!(reader.entries()[i].path, corpus.entries[i].path);
            reader
                .stream_file(i, &mut out)
                .map_err(|e| format!("{e:?}"))?;
            assert_eq!(&out, expected);
        }
    } else {
        let hash = if hash { "on" } else { "off" };
        let data_bricks = packed.data_bricks;
        let manifest_bricks = packed.manifest_brick_count;
        println!("{case},{run},{hash},{len},{data_bricks},{manifest_bricks},{pack_ns},{verify_ns},{open_ns},{member_ns},{verify_calls},{verify_bytes},{open_calls},{open_bytes},{member_calls},{member_bytes}");
    }
    Ok(())
}

fn main() -> Result<(), String> {
    let corpus = Corpus::fixed();
    println!("# files={FILES} file_bytes={FILE_BYTES} frame_bytes={FRAME_BYTES} solid_dict_bytes={DICT_BYTES} member={MEMBER}");
    println!("case,pair,hash,archive_bytes,data_bricks,manifest_bricks,pack_ns,verify_ns,open_ns,member_ns,verify_reads,verify_read_bytes,open_reads,open_read_bytes,member_reads,member_read_bytes");
    for (case, codec) in [
        ("store", M1Codec::Store),
        ("paktlz-solid", M1Codec::PaktLz),
        ("zstd-solid", M1Codec::Zstd),
    ] {
        for run in 0..=RUNS {
            let first = run != 0 && run % 2 == 0;
            for hash in [first, !first] {
                sample(case, codec, &corpus, run, hash)?;
            }
        }
    }
    println!("# all warm-up files and all sampled members matched the corpus bytes");
    Ok(())
}
