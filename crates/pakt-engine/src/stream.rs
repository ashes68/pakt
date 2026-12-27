//! M1-S5 streaming archive I/O: bounded-memory pack, full verify and
//! random-access single-file extraction.
//!
//! The byte format is unchanged. Streaming packing uses the same brick/frame
//! rules as `build_m1_archive_with_options`; full verification validates every
//! brick while retaining only per-brick frame spans; single-member extraction
//! uses positional reads for the directory, manifest and target bricks only
//! (M1-E10 in `docs/Pakt-M1-勘误-v0.1.md`).

use crate::archive::{
    build_m1_brick_plaintext, encode_m1_frame, padded_len, secret_material, unlock_slots,
    InspectInfo, M1PackOptions, Secret, SecretMaterial, DEFAULT_ARGON2, M1_GENERATOR,
    M1_MAX_DECODER_MEM_KIB,
};
use crate::codec::{effective_mem_limit, M1Codec, ZstdProfile};
use crate::codec_policy::{encode_data_frame, encode_frame_strategy, FrameStrategy};
use crate::control::{OperationControl, ProgressPhase};
use crate::fec_writer::{FecAutoConfig, FecParams, FecWriter, FecWriterError};
use crate::frame_window::{FrameEncoder, FrameWindow};
use crate::layout::{
    brick_mem_need_kib_for_encoded_frames, decode_dictionary_frame, decode_single_frame_raw,
    parse_brick_frames_parallel_observed, read_brick_budgeted_with_directory_entry,
    read_brick_header_with_directory_entry, read_manifest_bytes_with_directory,
    validate_generation_chain, validate_static_directory, FrameSpan, ParsedBrick,
};
use crate::pipeline::{ReadOptions, WriteOptions};
use crate::report::ExecutionRecorder;
use crate::schedule::{plan_read, plan_write, WriteRoute};
use crate::scheduler::for_each_ordered;
use crate::seal_window::SealWindow;
use crate::source::{BrickSource, FileSource};
use pakt_crypto::brick::{open_brick, seal_brick};
use pakt_crypto::derive;
use pakt_crypto::fec::ParityMacHasher;
use pakt_crypto::hash::{blake3_hash, sb_mac, KeyedHasher};
use pakt_crypto::merkle::{leaf_hash, merkle_root, LeafHasher};
use pakt_crypto::signature::SigningKeyPair;
use pakt_spec::brick::{BrickHeader, BRICK_FLAG_PARITY};
use pakt_spec::consts::{
    BRICK_DIR_ENTRY_LEN, BRICK_HEADER_LEN, FORMAT_VERSION, KEYSLOT_FIXED_LEN, MAX_BRICK_STORED,
    SUITE_ID_XCHACHA20_POLY1305, SUPERBLOCK_LEN, SUPERBLOCK_TAIL_LEN,
};
use pakt_spec::directory::DirectoryEntry;
use pakt_spec::error::{ErrorCode, PaktError};
use pakt_spec::fec::{parity_brick_header, FecTable};
use pakt_spec::frame::FilterChain;
use pakt_spec::manifest::{
    decode_manifest, encode_manifest_with_extensions, DictEntry, Extent, FileEntry, Meta,
    SolidGroup,
};
use pakt_spec::name_policy::{validate_tree_paths, NAME_POLICY_PORTABLE};
use pakt_spec::signature::SIGNATURE_BLOCK_LEN;
use pakt_spec::superblock::{
    select_from_tail, Superblock, SB_FLAG_FEC, SB_FLAG_PLAINTEXT, SB_FLAG_SIGNED,
};
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use zeroize::Zeroizing;

mod manifest;
mod read;
mod unlock;
mod verify;

use manifest::{load_dictionary_table, parse_owned_manifest, validate_manifest_fec_cross_fields};
pub use manifest::{validate_manifest_against_superblock, ManifestFileMeta, OwnedManifest};
pub use read::{inspect_archive_source, open_archive_path, ArchiveReader};
pub(crate) use read::{FusedExtractSink, SharedExtractEvent};
pub(crate) use unlock::unlock_for_repair;
use unlock::unlock_source;
use verify::verify_archive_core;

fn err(code: ErrorCode, context: &'static str) -> PaktError {
    PaktError::new(code, context)
}

fn format_err(context: &'static str) -> PaktError {
    err(ErrorCode::Format, context)
}

fn to_usize(value: u64, context: &'static str) -> Result<usize, PaktError> {
    usize::try_from(value).map_err(|_| format_err(context))
}

/// Error type for streaming I/O that distinguishes protocol errors from
/// underlying writer failures.
#[derive(Debug)]
pub enum StreamError {
    Pakt(PaktError),
    Io(std::io::Error),
}

impl From<PaktError> for StreamError {
    fn from(value: PaktError) -> Self {
        Self::Pakt(value)
    }
}

impl From<std::io::Error> for StreamError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl std::fmt::Display for StreamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pakt(err) => write!(f, "{err}"),
            Self::Io(err) => write!(f, "{err}"),
        }
    }
}

// ---- Streaming pack ----

/// Metadata-only entry for the streaming packer. Files are read in canonical
/// path order via `begin_file` / `push_file_chunk` / `end_file`.
#[derive(Debug, Clone)]
pub struct M1StreamEntry {
    pub path: String,
    /// 1 = regular file, 2 = directory.
    pub kind: u8,
    pub size: u64,
    pub mode: u16,
    pub mtime_ns: i64,
}

pub struct M1StreamMeta<'a> {
    pub created_ns: i64,
    pub uuid: [u8; 16],
    pub salt: [u8; 32],
    pub dek: &'a [u8; 32],
    pub secret: Secret<'a>,
    /// Optional M3-S1 dual-algorithm signing key; `Some` emits a signed
    /// archive (flags.bit0=1 + trailing 5405 B SignatureBlock).
    pub signing_key: Option<&'a SigningKeyPair>,
}

#[derive(Debug, Clone)]
pub struct M1StreamSummary {
    pub archive_len: u64,
    pub total_bricks: u64,
    pub data_bricks: u64,
    pub manifest_brick: u64,
    pub manifest_brick_count: u32,
    pub logical_input_bytes: u64,
    pub merkle_root: [u8; 32],
}

/// Optional DICTS/SOLID plan for the streaming writer (M2-S5). `dictionary`
/// becomes one STORE dictionary brick at brick 0 (`dict_ref = 1`) and is
/// referenced by all data frames; `solid_members` (strictly ascending regular
/// file entry indices, each non-empty and <= max_frame_raw) are packed into
/// one SOLID group with one frame per brick, in path order.
#[derive(Debug, Clone, Default)]
pub struct M1ArchivePlan {
    pub dictionary: Option<Vec<u8>>,
    pub solid_members: Vec<usize>,
    /// Optional M3 FEC parameters for `pack --fec` (E-M3-04).
    pub fec: Option<FecParams>,
}

pub const DICT_AUTO_MIN_FILES: usize = 64;
pub const DICT_AUTO_MAX_SMALL_FILE: u64 = 1024 * 1024;
pub const DICT_AUTO_MIN_TOTAL: u64 = 1024 * 1024;
pub const DICT_AUTO_MIN_RATIO_PERCENT: usize = 30;
pub const DICT_TRAIN_TARGET_BYTES: usize = 128 * 1024;
pub const DICT_TRAIN_CORPUS_CAP: usize = 8 * 1024 * 1024;

/// Result of the `--dict auto` threshold decision (pure, testable without I/O).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DictAutoDecision {
    Trigger(Vec<usize>),
    Fallback(&'static str),
}

/// Apply the frozen §6.4 / E-M2-12 threshold rule. Returns `None` when the
/// option is disabled; otherwise either the eligible sorted member indices or
/// a one-line fallback reason (no error, no dictionary/solid group).
pub fn decide_dict_auto(
    entries: &[M1StreamEntry],
    enabled: bool,
    seekable: bool,
    isolate: bool,
    codec: M1Codec,
) -> Option<DictAutoDecision> {
    if !enabled {
        return None;
    }
    if isolate {
        return Some(DictAutoDecision::Fallback(
            "--isolate disables shared dictionary and solid groups",
        ));
    }
    if !codec.supports_dictionary() {
        return Some(DictAutoDecision::Fallback(
            "--dict auto requires --codec paktlz or --codec zstd",
        ));
    }
    if !seekable {
        return Some(DictAutoDecision::Fallback(
            "input is not seekable (pipe/stream)",
        ));
    }
    let mut members = Vec::new();
    let mut total = 0u64;
    for (index, entry) in entries.iter().enumerate() {
        if entry.kind == 1 && entry.size >= 1 && entry.size <= DICT_AUTO_MAX_SMALL_FILE {
            members.push(index);
            total = total.saturating_add(entry.size);
        }
    }
    if members.len() < DICT_AUTO_MIN_FILES {
        return Some(DictAutoDecision::Fallback(
            "fewer than 64 eligible small files",
        ));
    }
    if total < DICT_AUTO_MIN_TOTAL {
        return Some(DictAutoDecision::Fallback(
            "eligible small-file total below 1 MiB",
        ));
    }
    if members.len() * 100 < entries.len() * DICT_AUTO_MIN_RATIO_PERCENT {
        return Some(DictAutoDecision::Fallback(
            "eligible small files below 30% of manifest entries",
        ));
    }
    Some(DictAutoDecision::Trigger(members))
}

/// Train a <=128 KiB raw-content dictionary using structured-zstd's
/// deterministic FastCOVER builder. Caller bounds `corpus` by
/// `DICT_TRAIN_CORPUS_CAP` in path order.
pub fn train_shared_dictionary(corpus: &[u8]) -> Result<Vec<u8>, PaktError> {
    if corpus.is_empty() {
        return Err(format_err("dictionary training corpus is empty"));
    }
    let mut dict = Vec::new();
    structured_zstd::dictionary::create_raw_dict_from_slice(
        corpus,
        &mut dict,
        DICT_TRAIN_TARGET_BYTES,
    )
    .map_err(|_| format_err("dictionary training failed"))?;
    if dict.is_empty() || dict.len() > DICT_TRAIN_TARGET_BYTES {
        return Err(format_err("trained dictionary size out of range"));
    }
    Ok(dict)
}

/// Sentinel `entry_index` tag inside the frame window for coalesced frames.
/// Coalesced frames never carry one file's extents from byte 0; their per-member
/// spans are queued in `coalesce_span_queue` in submission order.
const COALESCE_ENTRY_TAG: usize = usize::MAX;

fn push_coalesce_member(
    members: &mut Vec<(usize, u64, u64)>,
    entry_index: usize,
    offset: u64,
    length: u64,
) {
    if let Some(last) = members.last_mut() {
        if last.0 == entry_index && last.1 + last.2 == offset {
            last.2 += length;
            return;
        }
    }
    members.push((entry_index, offset, length));
}

struct PackFrameEncoder {
    options: M1PackOptions,
    dict: Option<Arc<[u8]>>,
    dict_ref: u64,
    max_brick_plain: usize,
    strategy: FrameStrategy,
}

impl FrameEncoder for PackFrameEncoder {
    fn encode(&self, raw: &[u8]) -> Result<Vec<u8>, PaktError> {
        encode_frame_strategy(
            &self.options,
            raw,
            self.dict.as_deref(),
            self.dict_ref,
            self.max_brick_plain,
            self.strategy,
        )
    }
}

/// Bounded-memory streaming archive writer. Only the current brick's encoded
/// frames, the current file's pending frame buffer, brick directory entries
/// and Merkle leaves are retained in memory.
pub struct M1StreamingArchive<W: Write> {
    writer: W,
    options: M1PackOptions,
    write_route: WriteRoute,
    frame_window: Option<FrameWindow>,
    seal_window: Option<SealWindow>,
    entries: Vec<M1StreamEntry>,
    created_ns: i64,
    archive_uuid: [u8; 16],
    dek: Zeroizing<[u8; 32]>,
    slots: Vec<u8>,
    key_slot_count: u16,
    sb_flags: u32,
    signing_key: Option<SigningKeyPair>,
    pad: usize,
    max_raw: usize,
    max_raw_u64: u64,
    max_brick_plain: usize,
    extents: Vec<Extent>,
    current_frames: Vec<Vec<u8>>,
    current_raw: u64,
    current_plain: usize,
    sealed_dir: Vec<DirectoryEntry>,
    leaves: Vec<[u8; 32]>,
    next_offset: u64,
    active: Option<(usize, u64)>,
    file_hash_key: Option<Zeroizing<[u8; 32]>>,
    active_hasher: Option<KeyedHasher>,
    file_hashes: Vec<Option<[u8; 32]>>,
    finished: Vec<bool>,
    pending: Vec<u8>,
    logical_input_bytes: u64,
    dict_bytes: Option<Vec<u8>>,
    dict_brick_index: Option<u64>,
    dict_ref: u64,
    solid_members: Vec<usize>,
    solid_frame_raw: Vec<u8>,
    solid_frame_members: Vec<(usize, u64, u64)>,
    solid_finished: usize,
    solid_first_brick: Option<u64>,
    solid_brick_count: u64,
    solid_groups: Vec<SolidGroup>,
    non_solid_started: bool,
    fec_writer: Option<FecWriter>,
    execution_recorder: Option<ExecutionRecorder>,
    frame_strategy: FrameStrategy,
    coalesce_buf: Vec<u8>,
    coalesce_members: Vec<(usize, u64, u64)>,
    coalesce_span_queue: std::collections::VecDeque<Vec<(usize, u64, u64)>>,
}

impl<W: Write> M1StreamingArchive<W> {
    pub fn new(
        writer: W,
        entries: &[M1StreamEntry],
        options: &M1PackOptions,
        meta: M1StreamMeta<'_>,
    ) -> Result<Self, PaktError> {
        Self::new_with_plan(writer, entries, options, meta, M1ArchivePlan::default())
    }

    pub fn new_with_plan(
        writer: W,
        entries: &[M1StreamEntry],
        options: &M1PackOptions,
        meta: M1StreamMeta<'_>,
        plan: M1ArchivePlan,
    ) -> Result<Self, PaktError> {
        Self::new_with_plan_and_write_options(
            writer,
            entries,
            options,
            meta,
            plan,
            WriteOptions::sequential(),
        )
    }

    pub(crate) fn new_with_plan_and_write_options(
        writer: W,
        entries: &[M1StreamEntry],
        options: &M1PackOptions,
        meta: M1StreamMeta<'_>,
        plan: M1ArchivePlan,
        write_options: WriteOptions,
    ) -> Result<Self, PaktError> {
        Self::new_with_plan_and_write_options_and_recorder(
            writer,
            entries,
            options,
            meta,
            plan,
            write_options,
            None,
        )
    }

    pub(crate) fn new_with_plan_and_write_options_and_recorder(
        writer: W,
        entries: &[M1StreamEntry],
        options: &M1PackOptions,
        meta: M1StreamMeta<'_>,
        plan: M1ArchivePlan,
        write_options: WriteOptions,
        recorder: Option<&ExecutionRecorder>,
    ) -> Result<Self, PaktError> {
        Self::new_with_plan_and_write_options_and_recorder_and_fec_auto(
            writer,
            entries,
            options,
            meta,
            plan,
            write_options,
            recorder,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_with_plan_and_write_options_and_recorder_and_fec_auto(
        writer: W,
        entries: &[M1StreamEntry],
        options: &M1PackOptions,
        meta: M1StreamMeta<'_>,
        plan: M1ArchivePlan,
        write_options: WriteOptions,
        recorder: Option<&ExecutionRecorder>,
        fec_auto: Option<FecAutoConfig>,
    ) -> Result<Self, PaktError> {
        if plan.fec.is_some() && fec_auto.is_some() {
            return Err(err(
                ErrorCode::Arg,
                "fixed FEC parameters and FEC profile cannot be combined",
            ));
        }
        write_options.validate()?;
        options.validate_competition()?;
        if !pakt_spec::consts::PAD_UNITS.contains(&options.pad_unit) {
            return Err(format_err("pad_unit is not an allowed power of two"));
        }
        if options.max_frame_raw == 0 || options.max_frame_raw > pakt_spec::consts::MAX_FRAME_RAW {
            return Err(format_err("max_frame_raw out of range"));
        }
        let options = &options.with_effective_frame_cap();
        if options.max_decoder_mem_kib == 0 || options.max_decoder_mem_kib > M1_MAX_DECODER_MEM_KIB
        {
            return Err(format_err("max_decoder_mem_kib out of builder range"));
        }
        if options.name_policy > NAME_POLICY_PORTABLE {
            return Err(format_err("name_policy must be 0 or 1"));
        }
        let paths: Vec<&[u8]> = entries.iter().map(|entry| entry.path.as_bytes()).collect();
        let kinds: Vec<u8> = entries.iter().map(|entry| entry.kind).collect();
        validate_tree_paths(&paths, &kinds, options.name_policy)?;
        for pair in entries.windows(2) {
            if pair[0].path.as_bytes() >= pair[1].path.as_bytes() {
                return Err(err(
                    ErrorCode::Path,
                    "streaming entries must be strictly sorted by path bytes",
                ));
            }
        }
        for entry in entries {
            if entry.kind != 1 && entry.kind != 2 {
                return Err(format_err("unsupported archive entry kind"));
            }
            if entry.kind == 2 && entry.size != 0 {
                return Err(format_err("directory entry size must be zero"));
            }
        }
        let pad = usize::try_from(options.pad_unit).map_err(|_| format_err("pad_unit overflow"))?;
        let max_raw = usize::try_from(options.max_frame_raw)
            .map_err(|_| format_err("max_frame_raw overflow"))?;
        let max_brick_plain = usize::try_from(MAX_BRICK_STORED - 16)
            .map_err(|_| format_err("brick size cap overflow"))?;
        let write_schedule = plan_write(options, write_options, max_brick_plain);
        let write_route = write_schedule.route;
        if let Some(dict) = &plan.dictionary {
            if dict.is_empty() || dict.len() > max_raw {
                return Err(format_err(
                    "dictionary must be non-empty and fit max_frame_raw",
                ));
            }
            if !options.codec.supports_dictionary() {
                return Err(format_err("codec does not accept a dictionary"));
            }
        }
        if !plan.solid_members.is_empty() && plan.dictionary.is_none() {
            return Err(format_err("solid group requires a shared dictionary"));
        }
        let mut prev_member: Option<usize> = None;
        for &member in &plan.solid_members {
            if let Some(prev) = prev_member {
                if prev >= member {
                    return Err(format_err("solid_members must be strictly ascending"));
                }
            }
            prev_member = Some(member);
            let entry = entries
                .get(member)
                .ok_or_else(|| format_err("solid member index out of range"))?;
            if entry.kind != 1 || entry.size == 0 || entry.size > u64::from(options.max_frame_raw) {
                return Err(format_err(
                    "solid member must be a non-empty regular file fitting one frame",
                ));
            }
        }
        let zero_dek = Zeroizing::new([0u8; 32]);
        let SecretMaterial {
            dek: dek_ref,
            sb_flags,
            slots,
            key_slot_count,
        } = secret_material(
            &meta.secret,
            meta.dek,
            &meta.salt,
            &zero_dek,
            DEFAULT_ARGON2,
        )?;
        let fec_writer = match (plan.fec, fec_auto) {
            (Some(params), None) => Some(FecWriter::new(params, dek_ref)?),
            (None, Some(auto)) => Some(FecWriter::new_auto(auto, dek_ref)?),
            (None, None) => None,
            (Some(_), Some(_)) => {
                return Err(err(
                    ErrorCode::Arg,
                    "fixed FEC parameters and FEC profile cannot be combined",
                ));
            }
        };
        let archive = Self {
            writer,
            options: *options,
            write_route,
            frame_window: None,
            seal_window: None,
            entries: entries.to_vec(),
            created_ns: meta.created_ns,
            archive_uuid: meta.uuid,
            dek: Zeroizing::new(*dek_ref),
            slots,
            key_slot_count,
            sb_flags,
            signing_key: meta.signing_key.cloned(),
            pad,
            max_raw,
            max_raw_u64: u64::from(options.max_frame_raw),
            max_brick_plain,
            extents: Vec::new(),
            current_frames: Vec::new(),
            current_raw: 0,
            current_plain: 0,
            sealed_dir: Vec::new(),
            leaves: Vec::new(),
            next_offset: 0,
            active: None,
            file_hash_key: if options.content_hash {
                Some(Zeroizing::new(derive::file_hash_key(dek_ref)?))
            } else {
                None
            },
            active_hasher: None,
            file_hashes: if options.content_hash {
                vec![None; entries.len()]
            } else {
                Vec::new()
            },
            finished: vec![false; entries.len()],
            pending: Vec::new(),
            logical_input_bytes: 0,
            dict_bytes: plan.dictionary.clone(),
            dict_brick_index: None,
            dict_ref: 0,
            solid_members: plan.solid_members,
            solid_frame_raw: Vec::new(),
            solid_frame_members: Vec::new(),
            solid_finished: 0,
            solid_first_brick: None,
            solid_brick_count: 0,
            solid_groups: Vec::new(),
            non_solid_started: false,
            fec_writer,
            execution_recorder: recorder.cloned(),
            frame_strategy: FrameStrategy::default(),
            coalesce_buf: Vec::new(),
            coalesce_members: Vec::new(),
            coalesce_span_queue: std::collections::VecDeque::new(),
        };
        if let Some(recorder) = recorder {
            recorder.begin_write(write_schedule, write_options);
        }
        Ok(archive)
    }

    fn note_in_flight(&self, slots: usize) {
        if let Some(recorder) = &self.execution_recorder {
            recorder.note_in_flight(slots);
        }
    }

    fn note_completed(&self) {
        if let Some(recorder) = &self.execution_recorder {
            recorder.note_completed();
        }
    }

    fn is_pure_store_write(&self) -> bool {
        self.options.codec == M1Codec::Store && !self.options.compete
    }

    fn decoder_dict_table_bytes(&self) -> usize {
        self.dict_bytes.as_ref().map_or(0, Vec::len)
    }

    fn decoder_limit_kib(&self) -> u64 {
        u64::from(effective_mem_limit(self.options.max_decoder_mem_kib))
    }

    fn ensure_frame_window(&mut self) -> Result<(), StreamError> {
        if self.frame_window.is_some() {
            return Ok(());
        }
        let WriteRoute::FrameParallel { slots } = self.write_route else {
            return Ok(());
        };
        let encoder: Arc<dyn FrameEncoder> = Arc::new(PackFrameEncoder {
            options: self.options,
            dict: self
                .dict_bytes
                .as_ref()
                .map(|bytes| Arc::<[u8]>::from(bytes.as_slice())),
            dict_ref: self.dict_ref,
            max_brick_plain: self.max_brick_plain,
            strategy: self.frame_strategy,
        });
        self.frame_window = Some(FrameWindow::new(slots, encoder)?);
        Ok(())
    }

    fn ensure_seal_window(&mut self) -> Result<(), StreamError> {
        if self.seal_window.is_some() {
            return Ok(());
        }
        let WriteRoute::StoreSealParallel { slots } = self.write_route else {
            return Ok(());
        };
        self.seal_window = Some(SealWindow::new(slots, &self.dek, self.pad)?);
        Ok(())
    }

    fn submit_or_finalize_frame(
        &mut self,
        entry_index: usize,
        raw: Vec<u8>,
    ) -> Result<(), StreamError> {
        if !self.write_route.is_frame_parallel() {
            return self.finalize_frame_sync(entry_index, &raw);
        }
        self.ensure_frame_window()?;
        let full = self
            .frame_window
            .as_ref()
            .is_some_and(|window| window.in_flight() >= window.capacity());
        if full {
            self.drain_front()?;
        }
        let window = self
            .frame_window
            .as_mut()
            .ok_or_else(|| format_err("frame window is not active"))?;
        window.submit(entry_index, raw.len() as u64, raw)?;
        let in_flight = window.in_flight();
        self.note_in_flight(in_flight);
        Ok(())
    }

    fn drain_front(&mut self) -> Result<(), StreamError> {
        let output = self
            .frame_window
            .as_mut()
            .ok_or_else(|| format_err("frame window is not active"))?
            .wait_next()?;
        match output.result {
            Ok(frame) => {
                self.accept_encoded_frame(output.entry_index, output.raw_len, frame)?;
                self.note_completed();
                Ok(())
            }
            Err(error) => Err(error.into()),
        }
    }

    fn drain_all_frames(&mut self) -> Result<(), StreamError> {
        loop {
            let Some(window) = self.frame_window.as_ref() else {
                return Ok(());
            };
            if window.in_flight() == 0 {
                break;
            }
            self.drain_front()?;
        }
        if let Some(mut window) = self.frame_window.take() {
            window.close();
        }
        Ok(())
    }

    fn ensure_dictionary_emitted(&mut self) -> Result<(), StreamError> {
        if self.dict_brick_index.is_some() {
            return Ok(());
        }
        let Some(dict) = self.dict_bytes.clone() else {
            return Ok(());
        };
        let frame = encode_m1_frame(
            M1Codec::Store,
            &dict,
            self.options.max_frame_raw,
            FilterChain::empty(),
        )?;
        let dict_index = self.emit_data_brick(vec![frame])?;
        self.dict_brick_index = Some(dict_index);
        self.dict_ref = 1;
        if !self.solid_members.is_empty() {
            self.fec_end_segment()?;
        }
        Ok(())
    }

    fn is_solid_member(&self, entry_index: usize) -> bool {
        self.solid_members.binary_search(&entry_index).is_ok()
    }

    /// Opt into frame-level ratio strategies before any file data is streamed.
    ///
    /// Coalescing appends non-solid file bytes continuously to shared frames
    /// (cut at `max_frame_raw`, including across file boundaries) and records
    /// each member slice with ordinary EXTENTS. It conflicts with `--compete`,
    /// shared dictionaries (`dict_auto`) and solid groups. `auto_filter` and
    /// `zstd_profile` may also be used without `coalesce`.
    pub fn set_frame_strategy(&mut self, strategy: FrameStrategy) -> Result<(), StreamError> {
        if self.active.is_some()
            || self.non_solid_started
            || self.solid_finished != 0
            || !self.current_frames.is_empty()
            || self.frame_window.is_some()
        {
            return Err(err(
                ErrorCode::Arg,
                "frame strategy must be set before streaming file data",
            )
            .into());
        }
        if strategy.coalesce && self.options.compete {
            return Err(err(
                ErrorCode::Arg,
                "coalesce cannot be combined with compete mode",
            )
            .into());
        }
        if strategy.coalesce && (self.dict_bytes.is_some() || !self.solid_members.is_empty()) {
            return Err(err(
                ErrorCode::Arg,
                "coalesce cannot be combined with a shared dictionary or solid groups",
            )
            .into());
        }
        if strategy.auto_filter && !self.options.filters.is_empty() {
            return Err(err(
                ErrorCode::Arg,
                "auto_filter cannot be combined with explicit filter chains",
            )
            .into());
        }
        if strategy.auto_filter && self.options.compete {
            return Err(err(
                ErrorCode::Arg,
                "auto_filter cannot be combined with compete mode",
            )
            .into());
        }
        if strategy.zstd_profile != ZstdProfile::Fast && self.options.codec != M1Codec::Zstd {
            return Err(err(ErrorCode::Arg, "non-fast zstd_profile requires Zstd codec").into());
        }
        self.frame_strategy = strategy;
        Ok(())
    }

    fn submit_coalesce_buffer(&mut self) -> Result<(), StreamError> {
        if self.coalesce_buf.is_empty() {
            self.coalesce_members.clear();
            return Ok(());
        }
        if self.solid_members.len() != self.solid_finished {
            return Err(format_err("coalesced frames must follow solid groups").into());
        }
        let raw = std::mem::take(&mut self.coalesce_buf);
        let members = std::mem::take(&mut self.coalesce_members);
        self.coalesce_span_queue.push_back(members);
        self.submit_or_finalize_frame(COALESCE_ENTRY_TAG, raw)
    }

    /// Number of data bricks emitted so far (excluding the final manifest
    /// bricks, which are written by [`Self::finish`]). Includes sealed bricks
    /// still queued in the STORE seal window.
    pub fn emitted_brick_count(&self) -> u64 {
        (self.sealed_dir.len() as u64).saturating_add(
            self.seal_window
                .as_ref()
                .map_or(0, |window| window.in_flight() as u64),
        )
    }

    fn next_data_brick_index(&self) -> Result<u64, StreamError> {
        let index = u64::try_from(self.sealed_dir.len())
            .map_err(|_| format_err("brick index overflow"))?
            .checked_add(
                self.seal_window
                    .as_ref()
                    .map_or(0, |window| window.in_flight() as u64),
            )
            .ok_or_else(|| format_err("brick index overflow"))?;
        Ok(index)
    }

    pub fn begin_file(&mut self, entry_index: usize) -> Result<(), StreamError> {
        if self.active.is_some() {
            return Err(format_err("previous file has not been ended").into());
        }
        self.ensure_dictionary_emitted()?;
        let entry = self
            .entries
            .get(entry_index)
            .ok_or_else(|| format_err("entry index out of range"))?;
        if entry.kind != 1 {
            return Err(format_err("cannot stream data for a directory entry").into());
        }
        if self.finished[entry_index] {
            return Err(format_err("file entry has already been streamed").into());
        }
        if self.is_solid_member(entry_index) {
            if self.non_solid_started {
                return Err(
                    format_err("solid members must be streamed before non-solid files").into(),
                );
            }
            if !self.solid_frame_raw.is_empty()
                && self.solid_frame_raw.len() + entry.size as usize > self.max_raw
            {
                self.seal_solid_frame()?;
            }
            let offset = self.solid_frame_raw.len() as u64;
            self.solid_frame_members.push((entry_index, offset, 0));
        } else {
            if self.solid_members.len() > self.solid_finished {
                return Err(format_err(
                    "all solid members must be streamed before non-solid files",
                )
                .into());
            }
            self.non_solid_started = true;
            self.pending.clear();
        }
        self.active = Some((entry_index, 0));
        self.active_hasher = self.file_hash_key.as_ref().map(|key| KeyedHasher::new(key));
        Ok(())
    }

    pub fn push_file_chunk(&mut self, chunk: &[u8]) -> Result<(), StreamError> {
        let (entry_index, mut received) = self
            .active
            .ok_or_else(|| format_err("no active file for chunk"))?;
        let entry = self
            .entries
            .get(entry_index)
            .ok_or_else(|| format_err("active entry index out of range"))?;
        let new_received = received
            .checked_add(chunk.len() as u64)
            .ok_or_else(|| format_err("file size overflow"))?;
        if new_received > entry.size {
            return Err(format_err("file data exceeds declared entry size").into());
        }
        if self.is_solid_member(entry_index) {
            if self.solid_frame_raw.len() + chunk.len() > self.max_raw {
                return Err(format_err("solid frame exceeds max_frame_raw").into());
            }
            self.solid_frame_raw.extend_from_slice(chunk);
            let Some(last) = self.solid_frame_members.last_mut() else {
                return Err(format_err("solid member frame is missing").into());
            };
            if last.0 != entry_index {
                return Err(format_err("solid member frame tracking mismatch").into());
            }
            last.2 = last
                .2
                .checked_add(chunk.len() as u64)
                .ok_or_else(|| format_err("solid member length overflow"))?;
        } else if self.frame_strategy.coalesce {
            let mut rest = chunk;
            while !rest.is_empty() {
                let space = self.max_raw - self.coalesce_buf.len();
                let take = space.min(rest.len());
                let off = self.coalesce_buf.len() as u64;
                self.coalesce_buf.extend_from_slice(&rest[..take]);
                push_coalesce_member(&mut self.coalesce_members, entry_index, off, take as u64);
                rest = &rest[take..];
                if self.coalesce_buf.len() == self.max_raw {
                    self.submit_coalesce_buffer()?;
                }
            }
        } else {
            let mut rest = chunk;
            while !rest.is_empty() {
                let space = self.max_raw - self.pending.len();
                let take = space.min(rest.len());
                let (head, tail) = rest.split_at(take);
                self.pending.extend_from_slice(head);
                rest = tail;
                if self.pending.len() == self.max_raw {
                    let frame_raw = std::mem::take(&mut self.pending);
                    self.submit_or_finalize_frame(entry_index, frame_raw)?;
                }
            }
        }
        received = new_received;
        let Some(active) = self.active.as_mut() else {
            return Err(format_err("active file disappeared").into());
        };
        *active = (entry_index, received);
        if let Some(hasher) = &mut self.active_hasher {
            hasher.update(chunk);
        }
        Ok(())
    }

    pub fn end_file(&mut self) -> Result<(), StreamError> {
        let (entry_index, received) = self
            .active
            .ok_or_else(|| format_err("no active file to end"))?;
        let declared_size = self
            .entries
            .get(entry_index)
            .ok_or_else(|| format_err("active entry index out of range"))?
            .size;
        if received != declared_size {
            return Err(format_err("streamed file length differs from declared size").into());
        }
        if self.is_solid_member(entry_index) {
            let Some(last) = self.solid_frame_members.last() else {
                return Err(format_err("solid member frame is missing").into());
            };
            if last.0 != entry_index || last.2 != received {
                return Err(format_err("solid member length tracking mismatch").into());
            }
            self.active = None;
            self.finished[entry_index] = true;
            self.solid_finished += 1;
            if self.solid_finished == self.solid_members.len() {
                self.seal_solid_frame()?;
                let first_brick = self
                    .solid_first_brick
                    .ok_or_else(|| format_err("solid group emitted no bricks"))?;
                self.solid_groups.push(SolidGroup {
                    members: self.solid_members.iter().map(|&m| m as u64).collect(),
                    first_brick,
                    brick_count: self.solid_brick_count,
                });
                self.fec_end_segment()?;
            }
        } else {
            if !self.frame_strategy.coalesce && !self.pending.is_empty() {
                let frame_raw = std::mem::take(&mut self.pending);
                self.submit_or_finalize_frame(entry_index, frame_raw)?;
            }
            self.active = None;
            self.finished[entry_index] = true;
        }
        self.logical_input_bytes = self
            .logical_input_bytes
            .checked_add(received)
            .ok_or_else(|| format_err("logical input size overflow"))?;
        if let Some(hasher) = self.active_hasher.take() {
            self.file_hashes[entry_index] = Some(hasher.finalize());
        }
        Ok(())
    }

    fn seal_solid_frame(&mut self) -> Result<(), StreamError> {
        if self.solid_frame_raw.is_empty() {
            return Ok(());
        }
        if !self.current_frames.is_empty() {
            return Err(format_err("solid frame cannot mix with normal brick frames").into());
        }
        let raw = std::mem::take(&mut self.solid_frame_raw);
        let members = std::mem::take(&mut self.solid_frame_members);
        let count_task = self.write_route.is_frame_parallel()
            || (self.write_route == WriteRoute::Sync && !self.is_pure_store_write());
        if count_task {
            self.note_in_flight(1);
        }
        let frame = encode_data_frame(
            &self.options,
            &raw,
            self.dict_bytes.as_deref(),
            self.dict_ref,
            self.max_brick_plain,
        )?;
        let need_kib = brick_mem_need_kib_for_encoded_frames(
            std::iter::once(frame.as_slice()),
            self.options.pad_unit,
            self.options.max_frame_raw,
            self.dict_bytes.as_deref(),
            self.decoder_dict_table_bytes(),
        )?;
        if need_kib > self.decoder_limit_kib() {
            return Err(err(
                ErrorCode::LocalBudget,
                "encoded solid brick exceeds declared decoder budget",
            )
            .into());
        }
        if self.solid_brick_count == 0 {
            self.fec_end_segment()?;
        }
        let brick_index = self.emit_data_brick(vec![frame])?;
        if count_task {
            self.note_completed();
        }
        if self.solid_first_brick.is_none() {
            self.solid_first_brick = Some(brick_index);
        }
        self.solid_brick_count = self
            .solid_brick_count
            .checked_add(1)
            .ok_or_else(|| format_err("solid brick count overflow"))?;
        for (entry_index, raw_offset, length) in members {
            self.extents.push(Extent {
                entry_index: u64::try_from(entry_index)
                    .map_err(|_| format_err("entry index overflow"))?,
                brick_index,
                raw_offset,
                length,
            });
        }
        Ok(())
    }

    fn finalize_frame_sync(&mut self, entry_index: usize, raw: &[u8]) -> Result<(), StreamError> {
        let chunk_len =
            u64::try_from(raw.len()).map_err(|_| format_err("chunk length overflow"))?;
        if chunk_len == 0 || chunk_len > self.max_raw_u64 {
            return Err(format_err("frame raw length out of range").into());
        }
        let count_task = self.write_route == WriteRoute::Sync && !self.is_pure_store_write();
        if count_task {
            self.note_in_flight(1);
        }
        let encoded_frame = encode_frame_strategy(
            &self.options,
            raw,
            self.dict_bytes.as_deref(),
            self.dict_ref,
            self.max_brick_plain,
            self.frame_strategy,
        )?;
        let result = self.accept_encoded_frame(entry_index, chunk_len, encoded_frame);
        if result.is_ok() && count_task {
            self.note_completed();
        }
        result
    }

    fn accept_encoded_frame(
        &mut self,
        entry_index: usize,
        chunk_len: u64,
        encoded_frame: Vec<u8>,
    ) -> Result<(), StreamError> {
        if chunk_len == 0 || chunk_len > self.max_raw_u64 {
            return Err(format_err("frame raw length out of range").into());
        }
        let frame_plain = encoded_frame.len();
        let candidate_raw = self
            .current_raw
            .checked_add(chunk_len)
            .ok_or_else(|| format_err("brick raw length overflow"))?;
        let candidate_plain = self
            .current_plain
            .checked_add(frame_plain)
            .ok_or_else(|| format_err("brick plaintext size overflow"))?;
        let candidate_padded = padded_len(candidate_plain, self.pad)?;
        let mut candidate_need = brick_mem_need_kib_for_encoded_frames(
            self.current_frames
                .iter()
                .map(Vec::as_slice)
                .chain(std::iter::once(encoded_frame.as_slice())),
            self.options.pad_unit,
            self.options.max_frame_raw,
            self.dict_bytes.as_deref(),
            self.decoder_dict_table_bytes(),
        )?;
        if (candidate_raw > self.max_raw_u64
            || candidate_padded > self.max_brick_plain
            || candidate_need > self.decoder_limit_kib())
            && !self.current_frames.is_empty()
        {
            self.flush_brick()?;
            candidate_need = brick_mem_need_kib_for_encoded_frames(
                std::iter::once(encoded_frame.as_slice()),
                self.options.pad_unit,
                self.options.max_frame_raw,
                self.dict_bytes.as_deref(),
                self.decoder_dict_table_bytes(),
            )?;
        }
        let candidate_raw = self
            .current_raw
            .checked_add(chunk_len)
            .ok_or_else(|| format_err("brick raw length overflow"))?;
        if candidate_raw > self.max_raw_u64 {
            return Err(err(ErrorCode::Frame, "single frame exceeds max_frame_raw").into());
        }
        let candidate_plain = self
            .current_plain
            .checked_add(frame_plain)
            .ok_or_else(|| format_err("brick plaintext size overflow"))?;
        let candidate_padded = padded_len(candidate_plain, self.pad)?;
        if candidate_padded > self.max_brick_plain {
            return Err(err(ErrorCode::Quota, "brick plaintext exceeds MAX_BRICK_STORED").into());
        }
        if candidate_need > self.decoder_limit_kib() {
            return Err(err(
                ErrorCode::LocalBudget,
                "encoded brick exceeds declared decoder budget",
            )
            .into());
        }
        let brick_index = self.next_data_brick_index()?;
        if entry_index == COALESCE_ENTRY_TAG {
            let members = self
                .coalesce_span_queue
                .pop_front()
                .ok_or_else(|| format_err("coalesce span queue underflow"))?;
            let mut total_member_len = 0u64;
            for (member_entry, off, len) in members {
                if len == 0 {
                    continue;
                }
                total_member_len = total_member_len
                    .checked_add(len)
                    .ok_or_else(|| format_err("coalesce extent length overflow"))?;
                let raw_offset = self
                    .current_raw
                    .checked_add(off)
                    .ok_or_else(|| format_err("coalesce extent offset overflow"))?;
                self.extents.push(Extent {
                    entry_index: u64::try_from(member_entry)
                        .map_err(|_| format_err("entry index overflow"))?,
                    brick_index,
                    raw_offset,
                    length: len,
                });
            }
            if total_member_len != chunk_len {
                return Err(
                    format_err("coalesce extent total differs from frame raw length").into(),
                );
            }
        } else {
            let entry_index_u64 =
                u64::try_from(entry_index).map_err(|_| format_err("entry index overflow"))?;
            self.extents.push(Extent {
                entry_index: entry_index_u64,
                brick_index,
                raw_offset: self.current_raw,
                length: chunk_len,
            });
        }
        self.current_frames.push(encoded_frame);
        self.current_raw = candidate_raw;
        self.current_plain = candidate_plain;
        Ok(())
    }

    fn append_brick(&mut self, header: BrickHeader, payload: &[u8]) -> Result<u64, StreamError> {
        let leaf = leaf_hash(&header, payload)?;
        self.append_brick_with_leaf(header, payload, leaf)
    }

    fn append_brick_with_leaf(
        &mut self,
        header: BrickHeader,
        payload: &[u8],
        leaf: [u8; 32],
    ) -> Result<u64, StreamError> {
        let index =
            u64::try_from(self.sealed_dir.len()).map_err(|_| format_err("brick index overflow"))?;
        if header.brick_index != index {
            return Err(format_err("brick index does not match writer position").into());
        }
        let mut header_bytes = [0u8; BRICK_HEADER_LEN];
        if header.encode(&mut header_bytes)? != BRICK_HEADER_LEN {
            return Err(format_err("brick header length mismatch").into());
        }
        let offset = self.next_offset;
        self.writer.write_all(&header_bytes)?;
        self.writer.write_all(payload)?;
        self.sealed_dir.push(DirectoryEntry {
            brick_offset: offset,
            stored_len: header.stored_len,
            flags: header.flags,
            reserved: header.reserved,
        });
        self.leaves.push(leaf);
        self.next_offset = offset
            .checked_add(BRICK_HEADER_LEN as u64)
            .and_then(|v| v.checked_add(payload.len() as u64))
            .ok_or_else(|| format_err("brick offset overflow"))?;
        Ok(index)
    }

    fn seal_and_append_brick(
        &mut self,
        frames: Vec<Vec<u8>>,
    ) -> Result<(u64, Vec<u8>), StreamError> {
        let plaintext = build_m1_brick_plaintext(&frames, self.pad)?;
        let index =
            u64::try_from(self.sealed_dir.len()).map_err(|_| format_err("brick index overflow"))?;
        let sealed = seal_brick(&self.dek, index, 0, &plaintext)?;
        let header = sealed.header;
        let index = self.append_brick(header, &sealed.payload)?;
        Ok((index, sealed.payload))
    }

    fn drain_sealed_front(&mut self) -> Result<(), StreamError> {
        let sealed = self
            .seal_window
            .as_mut()
            .ok_or_else(|| format_err("seal window is not active"))?
            .wait_next()?;
        let index = self.append_brick_with_leaf(sealed.header, &sealed.payload, sealed.leaf)?;
        if let Some(fec) = self.fec_writer.as_mut() {
            fec.observe_data_brick(index, &sealed.payload)
                .map_err(FecWriterError::into_stream)?;
        }
        self.note_completed();
        Ok(())
    }

    fn drain_all_sealed(&mut self) -> Result<(), StreamError> {
        while self
            .seal_window
            .as_ref()
            .is_some_and(|window| window.in_flight() > 0)
        {
            self.drain_sealed_front()?;
        }
        Ok(())
    }

    fn close_seal_window(&mut self) {
        if let Some(mut window) = self.seal_window.take() {
            window.close();
        }
    }

    fn emit_data_brick(&mut self, frames: Vec<Vec<u8>>) -> Result<u64, StreamError> {
        if self.write_route.is_store_seal_parallel() {
            self.ensure_seal_window()?;
            let full = self
                .seal_window
                .as_ref()
                .is_some_and(|window| window.in_flight() >= window.capacity());
            if full {
                self.drain_sealed_front()?;
            }
            let index = self.next_data_brick_index()?;
            let window = self
                .seal_window
                .as_mut()
                .ok_or_else(|| format_err("seal window is not active"))?;
            window.submit(index, frames)?;
            let in_flight = window.in_flight();
            self.note_in_flight(in_flight);
            return Ok(index);
        }
        let (index, payload) = self.seal_and_append_brick(frames)?;
        if self.write_route == WriteRoute::Sync && self.is_pure_store_write() {
            self.note_in_flight(1);
            self.note_completed();
        }
        if let Some(fec) = self.fec_writer.as_mut() {
            fec.observe_data_brick(index, &payload)
                .map_err(FecWriterError::into_stream)?;
        }
        Ok(index)
    }

    fn emit_manifest_brick(&mut self, frames: Vec<Vec<u8>>) -> Result<u64, StreamError> {
        let (index, _payload) = self.seal_and_append_brick(frames)?;
        Ok(index)
    }

    fn emit_parity_brick(&mut self, payload: &[u8]) -> Result<u64, StreamError> {
        let index =
            u64::try_from(self.sealed_dir.len()).map_err(|_| format_err("brick index overflow"))?;
        let block_len = u32::try_from(payload.len())
            .map_err(|_| format_err("FEC parity payload length overflow"))?;
        let header = parity_brick_header(index, block_len)?;
        self.append_brick(header, payload)
    }

    fn fec_end_segment(&mut self) -> Result<(), StreamError> {
        self.drain_all_sealed()?;
        if let Some(fec) = self.fec_writer.as_mut() {
            fec.end_segment();
        }
        Ok(())
    }

    fn flush_brick(&mut self) -> Result<(), StreamError> {
        if self.current_frames.is_empty() {
            return Ok(());
        }
        let frames = std::mem::take(&mut self.current_frames);
        self.current_raw = 0;
        self.current_plain = 0;
        self.emit_data_brick(frames)?;
        Ok(())
    }

    pub fn finish(mut self) -> Result<(W, M1StreamSummary), StreamError> {
        if let Some((entry_index, _)) = self.active {
            let _ = entry_index;
            return Err(format_err("active file has not been ended").into());
        }
        if self.solid_members.len() != self.solid_finished {
            return Err(format_err("not all planned solid members were streamed").into());
        }
        if self.frame_strategy.coalesce {
            self.submit_coalesce_buffer()?;
        }
        self.drain_all_frames()?;
        if !self.coalesce_span_queue.is_empty() {
            return Err(format_err("unconsumed coalesce span records at finish").into());
        }
        self.ensure_dictionary_emitted()?;
        self.flush_brick()?;
        self.drain_all_sealed()?;
        self.close_seal_window();
        self.extents
            .sort_unstable_by_key(|e| (e.entry_index, e.brick_index, e.raw_offset));
        let data_bricks = self.sealed_dir.len() as u64;
        let fec_table: Option<FecTable> = if self.fec_writer.is_some() {
            let table = {
                let fec = self.fec_writer.as_mut().expect("FEC writer checked above");
                fec.finish_data(data_bricks)
                    .map_err(FecWriterError::into_stream)?
            };
            for entry in &table.entries {
                let block_len = usize::try_from(entry.block_len)
                    .map_err(|_| format_err("FEC block_len overflow"))?;
                for _ in 0..entry.parity_count {
                    let payload = {
                        let fec = self.fec_writer.as_mut().expect("FEC writer checked above");
                        fec.read_next_parity(block_len)
                            .map_err(FecWriterError::into_stream)?
                    };
                    self.emit_parity_brick(&payload)?;
                }
            }
            Some(table)
        } else {
            None
        };

        let mut sums: Vec<u64> = vec![0u64; self.entries.len()];
        for extent in &self.extents {
            let idx = to_usize(extent.entry_index, "extent entry_index overflow")?;
            let slot = sums
                .get_mut(idx)
                .ok_or_else(|| format_err("extent entry_index out of range"))?;
            *slot = slot
                .checked_add(extent.length)
                .ok_or_else(|| format_err("file extent sum overflow"))?;
        }
        let mut file_entries: Vec<FileEntry<'_>> = Vec::with_capacity(self.entries.len());
        for (idx, entry) in self.entries.iter().enumerate() {
            if entry.kind == 1 {
                if sums[idx] != entry.size {
                    return Err(format_err("file extents length sum does not equal size").into());
                }
            } else if sums[idx] != 0 {
                return Err(format_err("directory entry must have zero extents").into());
            }
            let content_hash = self.file_hashes.get(idx).and_then(Option::as_ref);
            file_entries.push(FileEntry {
                kind: entry.kind,
                path: &entry.path,
                mode: entry.mode,
                mtime_ns: entry.mtime_ns,
                size: entry.size,
                flags: u8::from(content_hash.is_some()),
                content_hash,
            });
        }
        let meta = Meta {
            archive_uuid: self.archive_uuid,
            created_ns: self.created_ns,
            generator: M1_GENERATOR,
            tier_id: self.options.tier_id(),
            pad_unit: self.options.pad_unit,
            max_decoder_mem_kib: self.options.max_decoder_mem_kib,
            cover_ratio_bp: 0,
            dedupe_id: 0,
            name_policy: self.options.name_policy,
        };
        let path_total: usize = self
            .entries
            .iter()
            .try_fold(0usize, |acc, entry| acc.checked_add(entry.path.len()))
            .ok_or_else(|| err(ErrorCode::Quota, "manifest path total overflow"))?;
        let dicts: Vec<DictEntry> = self
            .dict_brick_index
            .map(|brick_index| DictEntry {
                codec_id: self.options.codec.codec_id(),
                brick_index,
            })
            .into_iter()
            .collect();
        let solid_member_count: usize = self.solid_groups.iter().map(|g| g.members.len()).sum();
        let cap = 2048usize
            .saturating_add(path_total)
            .saturating_add(self.entries.len().saturating_mul(64))
            .saturating_add(self.extents.len().saturating_mul(48))
            .saturating_add(solid_member_count.saturating_mul(12))
            .saturating_add(self.solid_groups.len().saturating_mul(24))
            .saturating_add(dicts.len().saturating_mul(12));
        let mut manifest = vec![0u8; cap];
        let written = encode_manifest_with_extensions(
            &meta,
            &file_entries,
            &self.extents,
            &self.solid_groups,
            &dicts,
            &mut manifest,
        )?;
        manifest.truncate(written);

        let manifest_brick = self.sealed_dir.len() as u64;
        let mut manifest_brick_count = 0u32;
        let manifest_limit_kib = self.decoder_limit_kib();
        for chunk in manifest.chunks(self.max_raw) {
            let frame = encode_m1_frame(
                M1Codec::Store,
                chunk,
                self.options.max_frame_raw,
                FilterChain::empty(),
            )?;
            let need_kib = brick_mem_need_kib_for_encoded_frames(
                std::iter::once(frame.as_slice()),
                self.options.pad_unit,
                self.options.max_frame_raw,
                None,
                0,
            )?;
            if need_kib > manifest_limit_kib {
                return Err(err(
                    ErrorCode::LocalBudget,
                    "manifest brick exceeds declared decoder budget",
                )
                .into());
            }
            self.emit_manifest_brick(vec![frame])?;
            manifest_brick_count = manifest_brick_count
                .checked_add(1)
                .ok_or_else(|| err(ErrorCode::Quota, "manifest brick count overflow"))?;
        }
        if manifest_brick_count == 0 {
            return Err(format_err("manifest must not be empty").into());
        }

        let total_bricks = self.sealed_dir.len() as u64;
        let brick_dir_offset = self.next_offset;
        let mut brick_dir = vec![0u8; self.sealed_dir.len() * BRICK_DIR_ENTRY_LEN];
        for (i, entry) in self.sealed_dir.iter().enumerate() {
            let chunk = brick_dir
                .get_mut(i * BRICK_DIR_ENTRY_LEN..(i + 1) * BRICK_DIR_ENTRY_LEN)
                .ok_or_else(|| format_err("directory buffer too small"))?;
            if entry.encode(chunk)? != BRICK_DIR_ENTRY_LEN {
                return Err(format_err("directory entry length mismatch").into());
            }
        }
        let brick_dir_len = brick_dir.len() as u64;
        let (fec_table_bytes, fec_table_offset, fec_table_len, fec_table_hash, key_slots_offset) =
            match &fec_table {
                Some(table) => {
                    let bytes = table.encode()?;
                    let len = u32::try_from(bytes.len())
                        .map_err(|_| err(ErrorCode::Quota, "FEC table length exceeds u32 field"))?;
                    let offset = brick_dir_offset
                        .checked_add(brick_dir_len)
                        .ok_or_else(|| format_err("FEC table offset overflow"))?;
                    let hash = blake3_hash(&bytes);
                    let key_offset = offset
                        .checked_add(u64::from(len))
                        .ok_or_else(|| format_err("key slots offset overflow"))?;
                    (Some(bytes), offset, len, hash, key_offset)
                }
                None => {
                    let key_offset = brick_dir_offset
                        .checked_add(brick_dir_len)
                        .ok_or_else(|| format_err("key slots offset overflow"))?;
                    (None, 0, 0, [0u8; 32], key_offset)
                }
            };
        let key_slots_end = key_slots_offset
            .checked_add(self.slots.len() as u64)
            .ok_or_else(|| format_err("superblock offset overflow"))?;
        let signed = self.signing_key.is_some();
        let signature_offset = if signed { key_slots_end } else { 0 };
        let superblock_offset = key_slots_end
            .checked_add(if signed {
                SIGNATURE_BLOCK_LEN as u64
            } else {
                0
            })
            .ok_or_else(|| format_err("superblock offset overflow"))?;
        let mirror_offset = superblock_offset
            .checked_add(SUPERBLOCK_LEN as u64)
            .ok_or_else(|| format_err("mirror offset overflow"))?;
        let file_len = mirror_offset
            .checked_add(SUPERBLOCK_LEN as u64)
            .ok_or_else(|| format_err("archive length overflow"))?;
        let merkle = merkle_root(&self.leaves)?;
        let brick_dir_hash = blake3_hash(&brick_dir);
        let key_slots_hash = blake3_hash(&self.slots);
        let sb_base = Superblock {
            format_version: FORMAT_VERSION,
            suite_id: SUITE_ID_XCHACHA20_POLY1305,
            flags: self.sb_flags
                | if signed { SB_FLAG_SIGNED } else { 0 }
                | if fec_table.is_some() { SB_FLAG_FEC } else { 0 },
            total_bricks,
            manifest_brick,
            manifest_brick_count,
            pad_unit: self.options.pad_unit,
            prev_superblock: 0,
            generation: 1,
            merkle_root: merkle,
            brick_dir_offset,
            key_slots_offset,
            key_slot_count: self.key_slot_count,
            max_decoder_mem_kib: self.options.max_decoder_mem_kib,
            max_frame_raw: self.options.max_frame_raw,
            fec_table_offset,
            fec_table_len,
            signature_offset,
            signature_len: if signed {
                SIGNATURE_BLOCK_LEN as u32
            } else {
                0
            },
            sb_crc32c: 0,
            brick_dir_hash,
            fec_table_hash,
            key_slots_hash,
            sb_mac: [0u8; 32],
        };
        let (sb_bytes, sig_bytes) =
            crate::signature::seal_superblock(sb_base, &self.dek, self.signing_key.as_ref())?;
        let final_sb = Superblock::from_bytes(&sb_bytes)?;
        final_sb.validate_offsets(file_len, self.slots.len() as u64)?;
        self.writer.write_all(&brick_dir).map_err(StreamError::Io)?;
        if let Some(bytes) = fec_table_bytes.as_deref() {
            self.writer.write_all(bytes).map_err(StreamError::Io)?;
        }
        self.writer
            .write_all(&self.slots)
            .map_err(StreamError::Io)?;
        if let Some(sig) = sig_bytes.as_deref() {
            if sig.len() != SIGNATURE_BLOCK_LEN {
                return Err(format_err("signature block length mismatch").into());
            }
            self.writer.write_all(sig).map_err(StreamError::Io)?;
        }
        self.writer.write_all(&sb_bytes).map_err(StreamError::Io)?;
        self.writer.write_all(&sb_bytes).map_err(StreamError::Io)?;
        self.writer.flush().map_err(StreamError::Io)?;
        Ok((
            self.writer,
            M1StreamSummary {
                archive_len: file_len,
                total_bricks,
                data_bricks,
                manifest_brick,
                manifest_brick_count,
                logical_input_bytes: self.logical_input_bytes,
                merkle_root: merkle,
            },
        ))
    }
}

// ---- Owned manifest view ----

// ---- Streaming full verification ----

#[derive(Debug, Clone)]
pub struct VerifiedSummaryEntry {
    pub path: String,
    pub kind: u8,
    pub size: u64,
    pub mode: u16,
    pub mtime_ns: i64,
}

#[derive(Debug, Clone)]
pub struct VerifiedSummary {
    pub entries: Vec<VerifiedSummaryEntry>,
    pub name_policy: u8,
    pub merkle_root: [u8; 32],
    pub used_mirror: bool,
    pub superblock: Superblock,
    /// Verified signature key fingerprint when the archive is signed.
    pub signature_fingerprint: Option<[u8; 32]>,
}

/// Internal state produced by a successful full verification and consumed by
/// the legacy full-extraction fallback reader (used only when a file's extents
/// are not ordered by non-decreasing brick index). It deliberately contains no
/// brick payloads: the fallback still authenticates and decodes data bricks
/// again when files stream, while the verified directory, manifest and
/// dictionaries are not reopened. The common monotonic layout uses the fused
/// single-pass verification + delivery path instead.
pub(crate) struct PreparedArchive {
    sb: Superblock,
    used_mirror: bool,
    dek: Zeroizing<[u8; 32]>,
    directory: Vec<DirectoryEntry>,
    manifest: OwnedManifest,
    dicts: Vec<(u8, Vec<u8>)>,
}

struct BrickShape {
    logical_len: u64,
    frames: Vec<FrameSpan>,
}

/// Verify all bricks, manifest, extents and the Merkle root through positional
/// reads without retaining extracted file data.
pub fn verify_archive_source_full<S: BrickSource + ?Sized>(
    source: &S,
    file_len: u64,
    secret: Secret<'_>,
    expect_root: Option<[u8; 32]>,
) -> Result<VerifiedSummary, PaktError> {
    verify_archive_source_observed(source, file_len, secret, expect_root, |_| {})
}

/// Verify with explicit read concurrency and in-flight window budget.
pub fn verify_archive_source_with_options<S: BrickSource + ?Sized>(
    source: &S,
    file_len: u64,
    secret: Secret<'_>,
    expect_root: Option<[u8; 32]>,
    options: ReadOptions,
) -> Result<VerifiedSummary, PaktError> {
    options.validate()?;
    let (summary, _) = verify_archive_core(
        source,
        file_len,
        secret,
        expect_root,
        options,
        |_| {},
        crate::control::OperationContext::default(),
    )?;
    Ok(summary)
}

/// Verify with an extensible [`OperationContext`](crate::OperationContext).
///
/// Progress, cancellation and the optional [`ExecutionRecorder`] use the same
/// semantics as [`verify_archive_source_with_control`]. With a recorder the
/// [`ExecutionReport`](crate::ExecutionReport) reports the runtime read route,
/// planned in-flight brick ceiling and observed peak decoded-brick slots.
pub fn verify_archive_source_with_context<S: BrickSource + ?Sized>(
    source: &S,
    file_len: u64,
    secret: Secret<'_>,
    expect_root: Option<[u8; 32]>,
    options: ReadOptions,
    context: crate::control::OperationContext<'_>,
) -> Result<VerifiedSummary, crate::EngineError> {
    options.validate()?;
    let control = context.control();
    control.check()?;
    let (summary, _) = verify_archive_core(
        source,
        file_len,
        secret,
        expect_root,
        options,
        |_| {},
        context,
    )
    .map_err(crate::control::engine_from_pakt)?;
    Ok(summary)
}

/// Verify with optional progress observation and cooperative cancellation.
///
/// Progress is reported after each brick is consumed, in brick-index order,
/// with `phase = Verify` and `total_bricks = Some(superblock.total_bricks)`.
/// Cancellation stops dispatch at the next brick boundary and returns
/// [`crate::EngineError::Cancelled`].
pub fn verify_archive_source_with_control<S: BrickSource + ?Sized>(
    source: &S,
    file_len: u64,
    secret: Secret<'_>,
    expect_root: Option<[u8; 32]>,
    options: ReadOptions,
    control: OperationControl<'_>,
) -> Result<VerifiedSummary, crate::EngineError> {
    verify_archive_source_with_context(
        source,
        file_len,
        secret,
        expect_root,
        options,
        crate::control::OperationContext::from_control(control),
    )
}

/// Verify and additionally return the unlocked DEK for engine signing and
/// repair (crate internal only; never exposed in CLI output).
#[cfg(test)]
pub(crate) fn verify_archive_source_with_options_unlocked<S: BrickSource + ?Sized>(
    source: &S,
    file_len: u64,
    secret: Secret<'_>,
    expect_root: Option<[u8; 32]>,
    options: ReadOptions,
) -> Result<(VerifiedSummary, Zeroizing<[u8; 32]>), PaktError> {
    options.validate()?;
    verify_archive_core(
        source,
        file_len,
        secret,
        expect_root,
        options,
        |_| {},
        crate::control::OperationContext::default(),
    )
    .map(|(summary, prepared)| (summary, prepared.dek))
}

/// Verify with control and retain the complete preparation state for the
/// full-extraction path. This remains crate-internal so the public API keeps
/// returning only the verified summary.
pub(crate) fn verify_archive_source_with_options_prepared_control<S: BrickSource + ?Sized>(
    source: &S,
    file_len: u64,
    secret: Secret<'_>,
    expect_root: Option<[u8; 32]>,
    options: ReadOptions,
    control: OperationControl<'_>,
) -> Result<(VerifiedSummary, PreparedArchive), PaktError> {
    options.validate()?;
    control.check_pakt()?;
    verify_archive_core(
        source,
        file_len,
        secret,
        expect_root,
        options,
        |_| {},
        crate::control::OperationContext::from_control(control),
    )
}

/// Verify the whole archive while delivering decoded data bricks to `sink` in
/// a single pass (crate internal, full extraction).
///
/// Returns `Ok(true)` when every verification check passed and every selected
/// file was delivered (`Start`/`Bytes`/`Finish`) to `sink`; the caller then
/// publishes the sealed temporary files. Returns `Ok(false)` without touching
/// `sink` when the manifest layout is not eligible for fused delivery; the
/// caller falls back to [`verify_archive_source_with_options_prepared_control`]
/// plus per-member streaming.
pub(crate) fn verify_archive_source_fused_extract_control<S: BrickSource + ?Sized>(
    source: &S,
    file_len: u64,
    secret: Secret<'_>,
    options: ReadOptions,
    control: OperationControl<'_>,
    sink: &mut dyn FusedExtractSink,
) -> Result<bool, crate::error::EngineError> {
    verify::verify_and_extract_full(source, file_len, secret, options, control, sink)
}

/// Controlled variant of [`verify_archive_source_with_options_unlocked`].
pub(crate) fn verify_archive_source_with_options_unlocked_control<S: BrickSource + ?Sized>(
    source: &S,
    file_len: u64,
    secret: Secret<'_>,
    expect_root: Option<[u8; 32]>,
    options: ReadOptions,
    control: OperationControl<'_>,
) -> Result<(VerifiedSummary, Zeroizing<[u8; 32]>), PaktError> {
    options.validate()?;
    control.check_pakt()?;
    verify_archive_core(
        source,
        file_len,
        secret,
        expect_root,
        options,
        |_| {},
        crate::control::OperationContext::from_control(control),
    )
    .map(|(summary, prepared)| (summary, prepared.dek))
}

#[doc(hidden)]
pub fn verify_archive_source_observed<S: BrickSource + ?Sized>(
    source: &S,
    file_len: u64,
    secret: Secret<'_>,
    expect_root: Option<[u8; 32]>,
    mut observe: impl FnMut(crate::layout::VerifyPhase),
) -> Result<VerifiedSummary, PaktError> {
    let (summary, _) = verify_archive_core(
        source,
        file_len,
        secret,
        expect_root,
        ReadOptions::sequential(),
        &mut observe,
        crate::control::OperationContext::default(),
    )?;
    Ok(summary)
}

// ---- Positional random-access reader ----

/// Random-access reader that loads only superblock, key slot, directory and
/// manifest bricks up front. `stream_file` reads only the data bricks covering
/// the selected file.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::{
        build_m1_archive_with_options, M1PackEntry, M1PackInput, M1_DIR_MODE, M1_FILE_MODE,
        M1_MAX_DECODER_MEM_KIB, M1_MAX_FRAME_RAW, M1_PAD_UNIT,
    };
    use crate::codec::XzProfile;
    use crate::source::MemorySource;
    use pakt_spec::frame::FilterSpec;
    use std::sync::Mutex;

    const TS: i64 = 1_700_000_000_000_000_000;
    const UUID: [u8; 16] = [0x11; 16];
    const SALT: [u8; 32] = [0x22; 32];
    const DEK: [u8; 32] = [0x33; 32];

    fn stream_build(
        entries: &[M1StreamEntry],
        payloads: &[&[u8]],
        options: &M1PackOptions,
        secret: Secret<'_>,
    ) -> Vec<u8> {
        let mut archive = M1StreamingArchive::new(
            Vec::new(),
            entries,
            options,
            M1StreamMeta {
                created_ns: TS,
                uuid: UUID,
                salt: SALT,
                dek: &DEK,
                secret,
                signing_key: None,
            },
        )
        .unwrap();
        for (idx, entry) in entries.iter().enumerate() {
            if entry.kind == 1 {
                archive.begin_file(idx).unwrap();
                if let Some(payload) = payloads.get(idx) {
                    archive.push_file_chunk(payload).unwrap();
                }
                archive.end_file().unwrap();
            }
        }
        let (bytes, _) = archive.finish().unwrap();
        bytes
    }

    fn stream_build_fec(
        entries: &[M1StreamEntry],
        payloads: &[&[u8]],
        options: &M1PackOptions,
        fec: FecParams,
    ) -> Vec<u8> {
        let mut archive = M1StreamingArchive::new_with_plan(
            Vec::new(),
            entries,
            options,
            M1StreamMeta {
                created_ns: TS,
                uuid: UUID,
                salt: SALT,
                dek: &DEK,
                secret: Secret::Plaintext,
                signing_key: None,
            },
            M1ArchivePlan {
                dictionary: Some(vec![0x41; 32]),
                solid_members: (0..entries.len())
                    .filter(|&idx| entries[idx].kind == 1)
                    .collect(),
                fec: Some(fec),
            },
        )
        .unwrap();
        for (idx, entry) in entries.iter().enumerate() {
            if entry.kind == 1 {
                archive.begin_file(idx).unwrap();
                if let Some(payload) = payloads.get(idx) {
                    archive.push_file_chunk(payload).unwrap();
                }
                archive.end_file().unwrap();
            }
        }
        let (bytes, _) = archive.finish().unwrap();
        bytes
    }

    #[test]
    fn streaming_builder_matches_in_memory_builder_byte_for_byte() {
        let data_a = vec![0x41u8; 5000];
        let data_b = vec![0x42u8; 9000];
        let entries = vec![
            M1StreamEntry {
                path: "a.bin".to_string(),
                kind: 1,
                size: data_a.len() as u64,
                mode: M1_FILE_MODE,
                mtime_ns: TS,
            },
            M1StreamEntry {
                path: "b.bin".to_string(),
                kind: 1,
                size: data_b.len() as u64,
                mode: M1_FILE_MODE,
                mtime_ns: TS,
            },
            M1StreamEntry {
                path: "empty".to_string(),
                kind: 2,
                size: 0,
                mode: M1_DIR_MODE,
                mtime_ns: TS,
            },
        ];
        let pack_entries = vec![
            M1PackEntry {
                path: "a.bin",
                kind: 1,
                data: &data_a,
                mode: M1_FILE_MODE,
                mtime_ns: TS,
            },
            M1PackEntry {
                path: "b.bin",
                kind: 1,
                data: &data_b,
                mode: M1_FILE_MODE,
                mtime_ns: TS,
            },
            M1PackEntry {
                path: "empty",
                kind: 2,
                data: &[],
                mode: M1_DIR_MODE,
                mtime_ns: TS,
            },
        ];
        let options = M1PackOptions {
            pad_unit: M1_PAD_UNIT,
            max_frame_raw: M1_MAX_FRAME_RAW,
            max_decoder_mem_kib: M1_MAX_DECODER_MEM_KIB,
            ..M1PackOptions::default()
        };
        let in_memory = build_m1_archive_with_options(
            &M1PackInput {
                entries: &pack_entries,
                created_ns: TS,
                uuid: UUID,
                salt: SALT,
                dek: &DEK,
                secret: Secret::Plaintext,
            },
            &options,
        )
        .unwrap();
        let streamed = stream_build(
            &entries,
            &[&data_a, &data_b, &[]],
            &options,
            Secret::Plaintext,
        );
        assert_eq!(streamed, in_memory);

        let filtered_options = M1PackOptions {
            filters: FilterChain::new(&[
                FilterSpec::new(0x01, 1).expect("delta"),
                FilterSpec::new(0x02, 2).expect("shuffle"),
            ])
            .expect("chain"),
            ..options
        };
        let filtered_in_memory = build_m1_archive_with_options(
            &M1PackInput {
                entries: &pack_entries,
                created_ns: TS,
                uuid: UUID,
                salt: SALT,
                dek: &DEK,
                secret: Secret::Plaintext,
            },
            &filtered_options,
        )
        .unwrap();
        let filtered_streamed = stream_build(
            &entries,
            &[&data_a, &data_b, &[]],
            &filtered_options,
            Secret::Plaintext,
        );
        assert_eq!(filtered_streamed, filtered_in_memory);
        assert_ne!(filtered_streamed, streamed);

        let paktlz_options = M1PackOptions {
            codec: M1Codec::PaktLz,
            max_frame_raw: crate::archive::M2_FAST_MAX_FRAME_RAW,
            ..options
        };
        let paktlz_in_memory = build_m1_archive_with_options(
            &M1PackInput {
                entries: &pack_entries,
                created_ns: TS,
                uuid: UUID,
                salt: SALT,
                dek: &DEK,
                secret: Secret::Plaintext,
            },
            &paktlz_options,
        )
        .unwrap();
        let paktlz_streamed = stream_build(
            &entries,
            &[&data_a, &data_b, &[]],
            &paktlz_options,
            Secret::Plaintext,
        );
        assert_eq!(paktlz_streamed, paktlz_in_memory);
        assert_ne!(paktlz_streamed, streamed);

        let s6_options = M1PackOptions {
            compete: true,
            content_hash: true,
            max_frame_raw: 4096,
            ..filtered_options
        };
        let s6_in_memory = build_m1_archive_with_options(
            &M1PackInput {
                entries: &pack_entries,
                created_ns: TS,
                uuid: UUID,
                salt: SALT,
                dek: &DEK,
                secret: Secret::Plaintext,
            },
            &s6_options,
        )
        .unwrap();
        let s6_streamed = stream_build(
            &entries,
            &[&data_a, &data_b, &[]],
            &s6_options,
            Secret::Plaintext,
        );
        assert_eq!(s6_in_memory, s6_streamed);
        let source = MemorySource::new(&s6_streamed);
        let reader =
            ArchiveReader::open(&source, s6_streamed.len() as u64, Secret::Plaintext).unwrap();
        assert!(reader.entries()[..2]
            .iter()
            .all(|file| file.content_hash.is_some()));
        assert!(reader.entries()[2].content_hash.is_none());
        verify_archive_source_full(&source, s6_streamed.len() as u64, Secret::Plaintext, None)
            .unwrap();
        let mut out = Vec::new();
        reader.stream_file(1, &mut out).unwrap();
        assert_eq!(out, data_b);
    }

    #[test]
    fn single_brick_multi_frame_verify_and_stream_use_parallel_decoder() {
        let make = |seed: u8| -> Vec<u8> {
            b"pakt-single-brick-frame-stream-test-0123456789"
                .iter()
                .cycle()
                .take(256 * 1024)
                .enumerate()
                .map(|(i, &byte)| byte.wrapping_add(seed.wrapping_add((i / 97) as u8)))
                .collect()
        };
        let a = make(0x11);
        let b = make(0x22);
        let c = make(0x33);
        let d = make(0x44);
        let payloads = [a.as_slice(), b.as_slice(), c.as_slice(), d.as_slice()];
        let entries: Vec<M1StreamEntry> = ["a.bin", "b.bin", "c.bin", "d.bin"]
            .iter()
            .zip(payloads.iter())
            .map(|(path, data)| M1StreamEntry {
                path: (*path).to_string(),
                kind: 1,
                size: data.len() as u64,
                mode: M1_FILE_MODE,
                mtime_ns: TS,
            })
            .collect();
        let options = M1PackOptions {
            codec: M1Codec::PaktLz,
            max_frame_raw: 1024 * 1024,
            ..M1PackOptions::default()
        };
        let bytes = stream_build(&entries, &payloads, &options, Secret::Plaintext);
        let source = MemorySource::new(&bytes);
        let len = bytes.len() as u64;
        let info = inspect_archive_source(&source, len).unwrap();
        assert_eq!(info.superblock.total_bricks, 2);
        assert_eq!(info.superblock.manifest_brick_count, 1);

        let before = crate::layout::parallel_frame_decodes();
        let sequential = verify_archive_source_with_options(
            &source,
            len,
            Secret::Plaintext,
            None,
            ReadOptions::sequential(),
        )
        .unwrap();
        assert_eq!(crate::layout::parallel_frame_decodes(), before);
        let parallel = verify_archive_source_with_options(
            &source,
            len,
            Secret::Plaintext,
            None,
            ReadOptions::new(4, 98_304),
        )
        .unwrap();
        assert_eq!(parallel.merkle_root, sequential.merkle_root);
        assert!(
            crate::layout::parallel_frame_decodes() > before,
            "single-data-brick verify must use the intra-brick frame path"
        );

        let reader = ArchiveReader::open(&source, len, Secret::Plaintext).unwrap();
        for (index, expected) in payloads.iter().enumerate() {
            let mut out = Vec::new();
            let before = crate::layout::parallel_frame_decodes();
            reader
                .stream_file_with_options(index, &mut out, ReadOptions::new(4, 98_304))
                .unwrap();
            assert_eq!(&out, expected);
            assert!(
                crate::layout::parallel_frame_decodes() > before,
                "single-brick member stream must use the intra-brick frame path"
            );
        }
    }

    #[test]
    fn streaming_builder_splits_bricks_for_whole_brick_budget() {
        let a = vec![0x41u8; 4 * 1024 * 1024];
        let b = vec![0x42u8; 4 * 1024 * 1024];
        let entries = [
            M1StreamEntry {
                path: "a.bin".into(),
                kind: 1,
                size: a.len() as u64,
                mode: M1_FILE_MODE,
                mtime_ns: TS,
            },
            M1StreamEntry {
                path: "b.bin".into(),
                kind: 1,
                size: b.len() as u64,
                mode: M1_FILE_MODE,
                mtime_ns: TS,
            },
        ];
        let options = M1PackOptions {
            codec: M1Codec::Store,
            max_frame_raw: 8 * 1024 * 1024,
            max_decoder_mem_kib: 12 * 1024,
            ..M1PackOptions::default()
        };
        let bytes = stream_build(&entries, &[&a, &b], &options, Secret::Plaintext);
        let source = MemorySource::new(&bytes);
        let info = inspect_archive_source(&source, bytes.len() as u64).unwrap();
        assert_eq!(info.superblock.total_bricks, 3);
        assert_eq!(info.superblock.manifest_brick_count, 1);
        let summary =
            verify_archive_source_full(&source, bytes.len() as u64, Secret::Plaintext, None)
                .unwrap();
        assert_eq!(summary.entries.len(), 2);

        let low_options = M1PackOptions {
            max_decoder_mem_kib: 8 * 1024,
            ..options
        };
        let mut archive = M1StreamingArchive::new(
            Vec::new(),
            &entries[..1],
            &low_options,
            M1StreamMeta {
                created_ns: TS,
                uuid: UUID,
                salt: SALT,
                dek: &DEK,
                secret: Secret::Plaintext,
                signing_key: None,
            },
        )
        .unwrap();
        archive.begin_file(0).unwrap();
        archive.push_file_chunk(&a).unwrap();
        match archive.end_file().unwrap_err() {
            StreamError::Pakt(error) => assert_eq!(error.code, ErrorCode::LocalBudget),
            StreamError::Io(_) => panic!("expected LocalBudget, got I/O error"),
        }
    }

    #[test]
    fn competition_reproduces_whole_archive_with_fixed_metadata() {
        let options = M1PackOptions {
            compete: true,
            max_frame_raw: 128 * 1024,
            ..M1PackOptions::default()
        };
        for size in [4 * 1024, 96 * 1024] {
            let data = vec![b'A'; size];
            let entries = [M1StreamEntry {
                path: "data.bin".into(),
                kind: 1,
                size: data.len() as u64,
                mode: M1_FILE_MODE,
                mtime_ns: TS,
            }];
            let first = stream_build(&entries, &[&data], &options, Secret::Plaintext);
            let second = stream_build(&entries, &[&data], &options, Secret::Plaintext);
            assert_eq!(first, second);

            let source = MemorySource::new(&first);
            let len = first.len() as u64;
            verify_archive_source_full(&source, len, Secret::Plaintext, None).unwrap();
            let unlocked = unlock_source(&source, len, Secret::Plaintext).unwrap();
            let manifest =
                crate::layout::read_manifest_bytes(&source, &unlocked.sb, &unlocked.dek).unwrap();
            assert_eq!(
                pakt_spec::manifest::decode_manifest(&manifest)
                    .unwrap()
                    .meta
                    .tier_id,
                2
            );
            let reader = ArchiveReader::open(&source, len, Secret::Plaintext).unwrap();
            let mut output = Vec::new();
            reader.stream_file(0, &mut output).unwrap();
            assert_eq!(output, data);
        }
    }

    #[test]
    fn content_hash_for_empty_file_needs_no_data_brick() {
        let entries = [M1StreamEntry {
            path: "empty.bin".into(),
            kind: 1,
            size: 0,
            mode: M1_FILE_MODE,
            mtime_ns: TS,
        }];
        let options = M1PackOptions {
            content_hash: true,
            ..M1PackOptions::default()
        };
        let bytes = stream_build(&entries, &[&[]], &options, Secret::Plaintext);
        let source = MemorySource::new(&bytes);
        let verified =
            verify_archive_source_full(&source, bytes.len() as u64, Secret::Plaintext, None)
                .unwrap();
        assert_eq!(verified.superblock.total_bricks, 1);
        let reader = ArchiveReader::open(&source, bytes.len() as u64, Secret::Plaintext).unwrap();
        assert!(reader.entries()[0].content_hash.is_some());
        assert_eq!(reader.stream_file(0, &mut Vec::new()).unwrap(), 0);
    }

    #[test]
    fn full_verify_preparation_is_consumed_without_reopening_metadata() {
        let data = vec![0x5au8; 4096];
        let entries = [M1StreamEntry {
            path: "payload.bin".to_string(),
            kind: 1,
            size: data.len() as u64,
            mode: M1_FILE_MODE,
            mtime_ns: TS,
        }];
        let archive = stream_build(
            &entries,
            &[data.as_slice()],
            &M1PackOptions::default(),
            Secret::Plaintext,
        );

        struct RecordingSource<'a> {
            bytes: &'a [u8],
            reads: std::sync::Arc<Mutex<Vec<(u64, usize)>>>,
        }
        impl BrickSource for RecordingSource<'_> {
            fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), PaktError> {
                let start = offset as usize;
                let end = start + buf.len();
                buf.copy_from_slice(&self.bytes[start..end]);
                self.reads.lock().unwrap().push((offset, buf.len()));
                Ok(())
            }
        }

        let reads = std::sync::Arc::new(Mutex::new(Vec::new()));
        let source = RecordingSource {
            bytes: &archive,
            reads: std::sync::Arc::clone(&reads),
        };
        let (_summary, prepared) = verify_archive_source_with_options_prepared_control(
            &source,
            archive.len() as u64,
            Secret::Plaintext,
            None,
            ReadOptions::sequential(),
            OperationControl::default(),
        )
        .unwrap();
        let directory_start = prepared.sb.brick_dir_offset;
        let directory_len = prepared.directory.len() * BRICK_DIR_ENTRY_LEN;
        let reads_after_verify = reads.lock().unwrap().len();

        let reader = ArchiveReader::from_prepared(source, prepared);
        assert_eq!(reads.lock().unwrap().len(), reads_after_verify);
        let mut output = Vec::new();
        reader.stream_file(0, &mut output).unwrap();
        assert_eq!(output, data);

        let directory_reads: Vec<_> = reads
            .lock()
            .unwrap()
            .iter()
            .copied()
            .filter(|&(offset, len)| {
                let end = offset + len as u64;
                offset < directory_start + directory_len as u64 && end > directory_start
            })
            .collect();
        assert_eq!(
            directory_reads,
            vec![(directory_start, directory_len)],
            "verified directory entries should be read once and then reused"
        );
    }

    #[test]
    fn random_reader_only_reads_target_bricks_not_other_data_bricks() {
        // Force one file per brick (4096-byte frame limit) plus one manifest brick.
        let options = M1PackOptions {
            max_frame_raw: 4096,
            ..M1PackOptions::default()
        };
        let data_a = vec![0x41u8; 4096];
        let data_b = vec![0x42u8; 4096];
        let entries = vec![
            M1StreamEntry {
                path: "a.bin".to_string(),
                kind: 1,
                size: 4096,
                mode: M1_FILE_MODE,
                mtime_ns: TS,
            },
            M1StreamEntry {
                path: "b.bin".to_string(),
                kind: 1,
                size: 4096,
                mode: M1_FILE_MODE,
                mtime_ns: TS,
            },
        ];
        let archive = stream_build(&entries, &[&data_a, &data_b], &options, Secret::Plaintext);
        // brick 0 = a.bin, brick 1 = b.bin, brick 2 = manifest.
        struct RecordingSource<'a> {
            bytes: &'a [u8],
            reads: std::sync::Arc<Mutex<Vec<(u64, usize)>>>,
        }
        impl BrickSource for RecordingSource<'_> {
            fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), PaktError> {
                let start = offset as usize;
                let end = start + buf.len();
                buf.copy_from_slice(&self.bytes[start..end]);
                self.reads.lock().unwrap().push((offset, buf.len()));
                Ok(())
            }
        }
        let reads = std::sync::Arc::new(Mutex::new(Vec::new()));
        let source = RecordingSource {
            bytes: &archive,
            reads: std::sync::Arc::clone(&reads),
        };
        let reader = ArchiveReader::open(source, archive.len() as u64, Secret::Plaintext).unwrap();
        let idx = reader.find_file("b.bin").unwrap();
        let mut out = Vec::new();
        reader.stream_file(idx, &mut out).unwrap();
        assert_eq!(out, data_b);
        let reads = reads.lock().unwrap().clone();
        // Opening reads tail/keyslot/directory/manifest; streaming reads brick 1
        // header/payload only. Brick 0's header/payload must never be touched.
        assert!(
            !reads
                .iter()
                .any(|&(off, len)| off < 16 + 16 + 4096 + 16 + 16
                    && len > 0
                    && off < 16 + 16 + 4096
                    && !(off == 0 && false)),
            "unexpected reads touching first data brick: {reads:?}"
        );
        // More precise: directory starts after all bricks; manifest is brick 2.
        // Check that the first brick's payload range is never read.
        let first_payload_start = 16u64;
        let first_payload_end = 16u64 + 16 + 4096; // stored_len 4112
        assert!(!reads.iter().any(|&(off, len)| {
            let end = off + len as u64;
            off < first_payload_end && end > first_payload_start
        }));
    }

    #[test]
    fn selected_member_extraction_ignores_unrelated_brick_tamper() {
        let options = M1PackOptions {
            max_frame_raw: 4096,
            ..M1PackOptions::default()
        };
        let data_a = vec![0x41u8; 4096];
        let data_b = vec![0x42u8; 4096];
        let entries = vec![
            M1StreamEntry {
                path: "a.bin".to_string(),
                kind: 1,
                size: 4096,
                mode: M1_FILE_MODE,
                mtime_ns: TS,
            },
            M1StreamEntry {
                path: "b.bin".to_string(),
                kind: 1,
                size: 4096,
                mode: M1_FILE_MODE,
                mtime_ns: TS,
            },
        ];
        let archive = stream_build(&entries, &[&data_a, &data_b], &options, Secret::Plaintext);
        let mut tampered = archive.clone();
        // Byte 20 lies inside brick 0 (a.bin) payload, not in the directory,
        // manifest brick or brick 1 (b.bin).
        tampered[20] ^= 0x01;
        let full = verify_archive_source_full(
            &MemorySource::new(&tampered),
            tampered.len() as u64,
            Secret::Plaintext,
            None,
        );
        assert!(full.is_err());
        let reader = ArchiveReader::open(
            MemorySource::new(&tampered),
            tampered.len() as u64,
            Secret::Plaintext,
        )
        .unwrap();
        let idx = reader.find_file("b.bin").unwrap();
        let mut out = Vec::new();
        reader.stream_file(idx, &mut out).unwrap();
        assert_eq!(out, data_b);
    }

    #[test]
    fn streaming_verify_detects_tamper_and_roundtrips() {
        let data = vec![0x5Au8; 10_000];
        let entries = vec![M1StreamEntry {
            path: "data.bin".to_string(),
            kind: 1,
            size: data.len() as u64,
            mode: M1_FILE_MODE,
            mtime_ns: TS,
        }];
        let archive = stream_build(
            &entries,
            &[&data],
            &M1PackOptions::default(),
            Secret::Plaintext,
        );
        let source = MemorySource::new(&archive);
        let summary =
            verify_archive_source_full(&source, archive.len() as u64, Secret::Plaintext, None)
                .unwrap();
        assert_eq!(summary.entries.len(), 1);
        assert_eq!(summary.entries[0].path, "data.bin");
        let reader = ArchiveReader::open(source, archive.len() as u64, Secret::Plaintext).unwrap();
        let mut out = Vec::new();
        reader.stream_file(0, &mut out).unwrap();
        assert_eq!(out, data);
        drop(reader);
        let mut tampered = archive.clone();
        tampered[20] ^= 0x01;
        let tampered_source = MemorySource::new(&tampered);
        let result = verify_archive_source_full(
            &tampered_source,
            tampered.len() as u64,
            Secret::Plaintext,
            None,
        );
        assert!(result.is_err());
    }

    #[test]
    fn streaming_dict_solid_plan_roundtrips_and_verifies_random_access() {
        dict_solid_roundtrip(M1Codec::PaktLz);
    }

    #[test]
    fn hc_dict_solid_plan_roundtrips_and_verifies_random_access() {
        dict_solid_roundtrip(M1Codec::PaktLzHc);
    }

    fn dict_solid_roundtrip(codec: M1Codec) {
        let shared =
            b"2026-12-22T00:00:00Z INFO worker=1 service=index status=done bytes=8192\n".to_vec();
        let payloads: Vec<Vec<u8>> = vec![
            b"s1: 2026-12-22T00:00:00Z INFO worker=1 service=index status=done bytes=8192\nAAA"
                .to_vec(),
            b"s2: 2026-12-22T00:00:00Z INFO worker=1 service=index status=done bytes=8192\nBBB"
                .to_vec(),
            b"s3: 2026-12-22T00:00:00Z INFO worker=1 service=index status=done bytes=8192\nCCC"
                .to_vec(),
            b"other: unique payload that is not a solid member".to_vec(),
        ];
        let paths = ["s1.log", "s2.log", "s3.log", "z-other.bin"];
        let entries: Vec<M1StreamEntry> = paths
            .iter()
            .zip(payloads.iter())
            .map(|(path, data)| M1StreamEntry {
                path: (*path).to_string(),
                kind: 1,
                size: data.len() as u64,
                mode: M1_FILE_MODE,
                mtime_ns: TS,
            })
            .collect();
        let options = M1PackOptions {
            codec,
            max_frame_raw: 180,
            ..M1PackOptions::default()
        };
        let plan = M1ArchivePlan {
            dictionary: Some(shared.clone()),
            solid_members: vec![0, 1, 2],
            fec: None,
        };
        let mut archive = M1StreamingArchive::new_with_plan(
            Vec::new(),
            &entries,
            &options,
            M1StreamMeta {
                created_ns: TS,
                uuid: UUID,
                salt: SALT,
                dek: &DEK,
                secret: Secret::Plaintext,
                signing_key: None,
            },
            plan,
        )
        .unwrap();
        // Solid members must be streamed first (CLI feeds them in this order).
        for idx in [0usize, 1, 2, 3] {
            archive.begin_file(idx).unwrap();
            archive.push_file_chunk(&payloads[idx]).unwrap();
            archive.end_file().unwrap();
        }
        let (bytes, summary) = archive.finish().unwrap();
        assert_eq!(
            summary.logical_input_bytes,
            payloads.iter().map(|p| p.len() as u64).sum::<u64>()
        );
        let source = MemorySource::new(&bytes);
        let verified =
            verify_archive_source_full(&source, bytes.len() as u64, Secret::Plaintext, None)
                .unwrap();
        assert_eq!(verified.entries.len(), 4);
        let reader = ArchiveReader::open(&source, bytes.len() as u64, Secret::Plaintext).unwrap();
        for (idx, payload) in payloads.iter().enumerate() {
            let mut out = Vec::new();
            reader.stream_file(idx, &mut out).unwrap();
            assert_eq!(&out, payload);
        }
        // Manifest carries one dictionary entry (brick 0) and one solid group.
        let unlocked = unlock_source(&source, bytes.len() as u64, Secret::Plaintext).unwrap();
        let manifest_raw =
            crate::layout::read_manifest_bytes(&source, &unlocked.sb, &unlocked.dek).unwrap();
        let view = pakt_spec::manifest::decode_manifest(&manifest_raw).unwrap();
        assert_eq!(view.dicts.len(), 1);
        assert_eq!(view.dicts[0].codec_id, codec.codec_id());
        assert_eq!(view.meta.tier_id, u16::from(codec.tier_id()));
        assert_eq!(view.dicts[0].brick_index, 0);
        assert_eq!(view.solid_groups.len(), 1);
        assert_eq!(view.solid_groups[0].members, vec![0, 1, 2]);
        assert_eq!(view.solid_groups[0].first_brick, 1);
        assert_eq!(view.solid_groups[0].brick_count, 2);
        // Single-file extraction in a solid group decodes one frame per member;
        // each member has exactly one extent and every solid member extent is
        // within the group brick range.
        let extents: Vec<_> = view.extents.iter().map(|e| e.unwrap()).collect();
        for member in 0..3u64 {
            let member_extents: Vec<_> =
                extents.iter().filter(|e| e.entry_index == member).collect();
            assert_eq!(member_extents.len(), 1, "member {member}");
            assert_eq!(
                member_extents[0].brick_index,
                if member < 2 { 1 } else { 2 }
            );
        }
        let full = crate::archive::verify_and_open(&bytes, Secret::Plaintext, None).unwrap();
        assert_eq!(full.entries.len(), 4);
        for idx in 0..4 {
            assert_eq!(full.entries[idx].data, payloads[idx]);
        }
    }

    #[test]
    fn fec_solid_group_is_one_segment_and_excludes_dictionary_brick() {
        let entries: Vec<M1StreamEntry> = (0..16)
            .map(|i| M1StreamEntry {
                path: format!("f{i:02}.bin"),
                kind: 1,
                size: 50,
                mode: M1_FILE_MODE,
                mtime_ns: TS,
            })
            .collect();
        let options = M1PackOptions {
            codec: M1Codec::PaktLz,
            max_frame_raw: 200,
            ..M1PackOptions::default()
        };
        let zero = [0u8; 32];
        let plan = M1ArchivePlan {
            dictionary: Some(vec![0x41; 32]),
            solid_members: (0..16).collect(),
            fec: Some(FecParams::new(4, 1).unwrap()),
        };
        let mut archive = M1StreamingArchive::new_with_plan(
            Vec::new(),
            &entries,
            &options,
            M1StreamMeta {
                created_ns: TS,
                uuid: UUID,
                salt: SALT,
                dek: &zero,
                secret: Secret::Plaintext,
                signing_key: None,
            },
            plan,
        )
        .unwrap();
        for idx in 0..16 {
            archive.begin_file(idx).unwrap();
            archive
                .push_file_chunk(&[b'a' + (idx as u8 % 26); 50])
                .unwrap();
            archive.end_file().unwrap();
        }
        let (bytes, summary) = archive.finish().unwrap();
        assert_eq!(summary.data_bricks, 5, "dictionary + four solid bricks");
        assert_eq!(summary.manifest_brick, 6);
        assert_eq!(
            summary.total_bricks,
            6 + u64::from(summary.manifest_brick_count)
        );
        let sb = Superblock::from_bytes(&bytes[bytes.len() - 1024..bytes.len() - 512]).unwrap();
        assert_ne!(sb.flags & SB_FLAG_FEC, 0);
        assert_eq!(sb.fec_table_len, 68);
        let fec_start = sb.fec_table_offset as usize;
        let table = pakt_spec::fec::FecTable::decode(&bytes[fec_start..fec_start + 68]).unwrap();
        assert_eq!(table.entries.len(), 1);
        let entry = &table.entries[0];
        assert_eq!((entry.data_count, entry.parity_count), (4, 1));
        assert_eq!(entry.data_start_brick, 1, "dictionary brick excluded");
        assert_eq!(entry.parity_start_brick, 5);
        let mut directory = Vec::new();
        for i in 0..sb.total_bricks as usize {
            let off = sb.brick_dir_offset as usize + i * 16;
            directory.push(DirectoryEntry::decode(&bytes[off..off + 16]).unwrap());
        }
        table
            .validate_directory_layout(
                sb.total_bricks,
                sb.manifest_brick,
                sb.manifest_brick_count,
                &directory,
            )
            .unwrap();
        assert_eq!(directory[0].flags, 0);
        assert_eq!(directory[1].flags, 0);
        assert_eq!(directory[5].flags, BRICK_FLAG_PARITY);
        assert_eq!(directory[6].flags, 0);
    }

    fn rewrite_plain_superblock(bytes: &mut [u8], mut sb: Superblock) {
        let first = sb.to_bytes().expect("encode superblock");
        sb.sb_mac = pakt_crypto::hash::sb_mac(&[0u8; 32], &first[..240]).unwrap();
        let encoded = sb.to_bytes().expect("encode signed superblock");
        let n = bytes.len();
        bytes[n - 1024..n - 512].copy_from_slice(&encoded);
        bytes[n - 512..n].copy_from_slice(&encoded);
    }

    fn decode_fec_parts(bytes: &[u8]) -> (Superblock, Vec<DirectoryEntry>, FecTable) {
        let n = bytes.len();
        let sb = Superblock::from_bytes(&bytes[n - 1024..n - 512]).unwrap();
        let mut directory = Vec::new();
        for i in 0..sb.total_bricks as usize {
            let off = sb.brick_dir_offset as usize + i * 16;
            directory.push(DirectoryEntry::decode(&bytes[off..off + 16]).unwrap());
        }
        let table_start = sb.fec_table_offset as usize;
        let table_end = table_start + sb.fec_table_len as usize;
        let table = FecTable::decode(&bytes[table_start..table_end]).unwrap();
        (sb, directory, table)
    }

    #[test]
    fn fec_verify_tiny_archive_positive_threads_and_tamper() {
        let payloads: Vec<Vec<u8>> = (0..4).map(|i| vec![b'A' + i as u8; 50]).collect();
        let entries: Vec<M1StreamEntry> = (0..4)
            .map(|i| M1StreamEntry {
                path: format!("f{i:02}.bin"),
                kind: 1,
                size: 50,
                mode: M1_FILE_MODE,
                mtime_ns: TS,
            })
            .collect();
        let options = M1PackOptions {
            codec: M1Codec::PaktLz,
            max_frame_raw: 60,
            ..M1PackOptions::default()
        };
        let refs: Vec<&[u8]> = payloads.iter().map(Vec::as_slice).collect();
        let bytes = stream_build_fec(&entries, &refs, &options, FecParams::new(4, 1).unwrap());
        let (sb, directory, table) = decode_fec_parts(&bytes);
        assert_ne!(sb.flags & SB_FLAG_FEC, 0);
        assert_eq!(table.entries.len(), 1);
        assert_eq!(
            directory[sb.manifest_brick as usize].flags & BRICK_FLAG_PARITY,
            0
        );

        let source = MemorySource::new(&bytes);
        let len = bytes.len() as u64;
        let seq = verify_archive_source_full(&source, len, Secret::Plaintext, None).unwrap();
        for threads in [2usize, 4] {
            let parallel = verify_archive_source_with_options(
                &source,
                len,
                Secret::Plaintext,
                Some(seq.merkle_root),
                ReadOptions::new(threads, 98_304),
            )
            .unwrap();
            assert_summary_eq(&seq, &parallel);
        }
        let reader =
            ArchiveReader::open(MemorySource::new(&bytes), len, Secret::Plaintext).unwrap();
        for (idx, payload) in payloads.iter().enumerate() {
            let mut out = Vec::new();
            reader.stream_file(idx, &mut out).unwrap();
            assert_eq!(&out, payload);
        }
        let legacy = crate::archive::verify_and_open(&bytes, Secret::Plaintext, None).unwrap();
        assert_eq!(legacy.entries.len(), 4);
        for (idx, payload) in payloads.iter().enumerate() {
            assert_eq!(&legacy.entries[idx].data, payload);
        }

        let parity_idx = directory
            .iter()
            .position(|entry| entry.flags & BRICK_FLAG_PARITY != 0)
            .unwrap();
        let parity_entry = directory[parity_idx];
        let parity_payload = parity_entry.brick_offset as usize + 16;
        let parity_tamper = {
            let mut bad = bytes.clone();
            bad[parity_payload + parity_entry.stored_len as usize - 1] ^= 0x80;
            bad
        };
        let bad_source = MemorySource::new(&parity_tamper);
        let bad_len = parity_tamper.len() as u64;
        assert_eq!(
            verify_archive_source_full(&bad_source, bad_len, Secret::Plaintext, None)
                .unwrap_err()
                .code,
            ErrorCode::BrickAuth
        );
        assert_eq!(
            verify_archive_source_with_options(
                &bad_source,
                bad_len,
                Secret::Plaintext,
                None,
                ReadOptions::new(2, 98_304),
            )
            .unwrap_err()
            .code,
            ErrorCode::BrickAuth
        );

        let header_tamper = {
            let mut bad = bytes.clone();
            bad[parity_entry.brick_offset as usize + 8] ^= 0x01;
            bad
        };
        assert_eq!(
            verify_archive_source_full(
                &MemorySource::new(&header_tamper),
                len,
                Secret::Plaintext,
                None,
            )
            .unwrap_err()
            .code,
            ErrorCode::BrickHeader
        );

        let table_tamper = {
            let mut bad = bytes.clone();
            let table_start = sb.fec_table_offset as usize;
            bad[table_start] ^= 0x01;
            bad
        };
        assert_eq!(
            verify_archive_source_full(
                &MemorySource::new(&table_tamper),
                len,
                Secret::Plaintext,
                None,
            )
            .unwrap_err()
            .code,
            ErrorCode::HashMismatch
        );
    }

    #[test]
    fn fec_verify_rejects_table_canon_and_manifest_cross_field_refs() {
        let payloads: Vec<Vec<u8>> = (0..8).map(|i| vec![b'a' + i as u8; 50]).collect();
        let entries: Vec<M1StreamEntry> = (0..8)
            .map(|i| M1StreamEntry {
                path: format!("f{i:02}.bin"),
                kind: 1,
                size: 50,
                mode: M1_FILE_MODE,
                mtime_ns: TS,
            })
            .collect();
        let options = M1PackOptions {
            codec: M1Codec::PaktLz,
            max_frame_raw: 60,
            ..M1PackOptions::default()
        };
        let refs: Vec<&[u8]> = payloads.iter().map(Vec::as_slice).collect();
        let bytes = stream_build_fec(&entries, &refs, &options, FecParams::new(4, 1).unwrap());
        let (sb, directory, table) = decode_fec_parts(&bytes);
        assert_eq!(table.entries.len(), 2, "8 data bricks -> 2 stripes");

        // Duplicate stripe_id in the second entry -> E_CANON after recomputing
        // the FEC table hash and sb_mac so the table decoder is reached.
        let mut canon = bytes.clone();
        let table_start = sb.fec_table_offset as usize;
        let second_entry = table_start + 4 + 64;
        canon[second_entry..second_entry + 4].copy_from_slice(&0u32.to_le_bytes());
        let mut canon_sb = sb;
        let table_len = sb.fec_table_len as usize;
        canon_sb.fec_table_hash = blake3_hash(&canon[table_start..table_start + table_len]);
        rewrite_plain_superblock(&mut canon, canon_sb);
        assert_eq!(
            verify_archive_source_full(
                &MemorySource::new(&canon),
                canon.len() as u64,
                Secret::Plaintext,
                None,
            )
            .unwrap_err()
            .code,
            ErrorCode::Canon
        );

        // block_len mismatch (valid value 4096 < data stored_len) -> E_FORMAT.
        let mut len_bad = bytes.clone();
        len_bad[table_start + 4 + 24..table_start + 4 + 28].copy_from_slice(&4096u32.to_le_bytes());
        let mut len_sb = sb;
        len_sb.fec_table_hash = blake3_hash(&len_bad[table_start..table_start + table_len]);
        rewrite_plain_superblock(&mut len_bad, len_sb);
        assert_eq!(
            verify_archive_source_full(
                &MemorySource::new(&len_bad),
                len_bad.len() as u64,
                Secret::Plaintext,
                None,
            )
            .unwrap_err()
            .code,
            ErrorCode::Format
        );

        let base_manifest = OwnedManifest {
            name_policy: 0,
            files: Vec::new(),
            extents: Vec::new(),
            extents_by_file: Vec::new(),
            solid_groups: Vec::new(),
            dicts: Vec::new(),
        };
        let parity_brick = directory
            .iter()
            .position(|entry| entry.flags & BRICK_FLAG_PARITY != 0)
            .unwrap() as u64;
        let mut extents_bad = base_manifest.clone();
        extents_bad.extents.push(Extent {
            entry_index: 0,
            brick_index: parity_brick,
            raw_offset: 0,
            length: 1,
        });
        assert_eq!(
            validate_manifest_fec_cross_fields(&directory, Some(&table), &extents_bad)
                .unwrap_err()
                .code,
            ErrorCode::Format
        );
        let mut dicts_bad = base_manifest.clone();
        dicts_bad.dicts.push(DictEntry {
            codec_id: 0x01,
            brick_index: parity_brick,
        });
        assert_eq!(
            validate_manifest_fec_cross_fields(&directory, Some(&table), &dicts_bad)
                .unwrap_err()
                .code,
            ErrorCode::Format
        );
        let mut solid_parity = base_manifest.clone();
        solid_parity.solid_groups.push(SolidGroup {
            members: vec![0],
            first_brick: parity_brick,
            brick_count: 1,
        });
        assert_eq!(
            validate_manifest_fec_cross_fields(&directory, Some(&table), &solid_parity)
                .unwrap_err()
                .code,
            ErrorCode::Format
        );
        let mut solid_cross = base_manifest.clone();
        solid_cross.solid_groups.push(SolidGroup {
            members: vec![0],
            first_brick: 1,
            brick_count: 1,
        });
        assert_eq!(
            validate_manifest_fec_cross_fields(&directory, Some(&table), &solid_cross)
                .unwrap_err()
                .code,
            ErrorCode::Format
        );
        let mut solid_ok = base_manifest;
        solid_ok.solid_groups.push(SolidGroup {
            members: vec![0],
            first_brick: 1,
            brick_count: 4,
        });
        validate_manifest_fec_cross_fields(&directory, Some(&table), &solid_ok)
            .expect("stripe fully contained in one SOLID group");
    }

    #[test]
    fn dict_auto_decisions_cover_thresholds_and_isolation() {
        let file_entry = |i: usize, size: u64| M1StreamEntry {
            path: format!("f{i:03}"),
            kind: 1,
            size,
            mode: M1_FILE_MODE,
            mtime_ns: TS,
        };
        let entries64: Vec<_> = (0..64).map(|i| file_entry(i, 16 * 1024)).collect();
        assert_eq!(
            decide_dict_auto(&entries64, false, true, false, M1Codec::PaktLz),
            None
        );
        assert_eq!(
            decide_dict_auto(&entries64, true, true, true, M1Codec::PaktLz),
            Some(DictAutoDecision::Fallback(
                "--isolate disables shared dictionary and solid groups"
            ))
        );
        assert_eq!(
            decide_dict_auto(&entries64, true, true, false, M1Codec::Store),
            Some(DictAutoDecision::Fallback(
                "--dict auto requires --codec paktlz or --codec zstd"
            ))
        );
        assert_eq!(
            decide_dict_auto(&entries64, true, false, false, M1Codec::PaktLz),
            Some(DictAutoDecision::Fallback(
                "input is not seekable (pipe/stream)"
            ))
        );
        assert_eq!(
            decide_dict_auto(&entries64[..63], true, true, false, M1Codec::PaktLz),
            Some(DictAutoDecision::Fallback(
                "fewer than 64 eligible small files"
            ))
        );
        let entries_tiny: Vec<_> = (0..64).map(|i| file_entry(i, 1024)).collect();
        assert_eq!(
            decide_dict_auto(&entries_tiny, true, true, false, M1Codec::Zstd),
            Some(DictAutoDecision::Fallback(
                "eligible small-file total below 1 MiB"
            ))
        );
        let mut mixed = entries64.clone();
        for i in 0..150 {
            mixed.push(M1StreamEntry {
                path: format!("d{i:03}"),
                kind: 2,
                size: 0,
                mode: M1_DIR_MODE,
                mtime_ns: TS,
            });
        }
        mixed.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
        assert_eq!(
            decide_dict_auto(&mixed, true, true, false, M1Codec::Zstd),
            Some(DictAutoDecision::Fallback(
                "eligible small files below 30% of manifest entries"
            ))
        );
        assert_eq!(
            decide_dict_auto(&entries64, true, true, false, M1Codec::Zstd),
            Some(DictAutoDecision::Trigger((0..64).collect()))
        );
    }

    fn build_multi_archive(
        file_count: usize,
        file_size: usize,
        options: &M1PackOptions,
    ) -> (Vec<Vec<u8>>, Vec<u8>) {
        let payloads: Vec<Vec<u8>> = (0..file_count)
            .map(|file| {
                (0..file_size)
                    .map(|i| ((i * 31 + file * 47 + i / 251) & 0xff) as u8)
                    .collect()
            })
            .collect();
        let entries: Vec<M1StreamEntry> = (0..file_count)
            .map(|file| M1StreamEntry {
                path: format!("f{file:02}.bin"),
                kind: 1,
                size: file_size as u64,
                mode: M1_FILE_MODE,
                mtime_ns: TS,
            })
            .collect();
        let refs: Vec<&[u8]> = payloads.iter().map(Vec::as_slice).collect();
        let bytes = stream_build(&entries, &refs, options, Secret::Plaintext);
        (payloads, bytes)
    }

    #[test]
    fn shuffle_transpose_uses_blocked_path_with_headroom_and_bounded_path_when_tight() {
        let filters = FilterChain::new(&[
            FilterSpec::new(0x01, 1).expect("delta"),
            FilterSpec::new(0x02, 2).expect("shuffle"),
        ])
        .expect("chain");

        // Roomy default budget: the frame-sized scratch fits the remaining
        // decoder headroom, so SHUFFLE inversion uses the blocked transpose.
        let roomy = M1PackOptions {
            codec: M1Codec::Store,
            filters,
            max_frame_raw: 64 * 1024,
            content_hash: true,
            ..M1PackOptions::default()
        };
        let (payloads, archive) = build_multi_archive(2, 64 * 1024, &roomy);
        let archive_len = archive.len() as u64;
        let before = crate::layout::fast_shuffle_transposes();
        let summary = verify_archive_source_full(
            &MemorySource::new(&archive),
            archive_len,
            Secret::Plaintext,
            None,
        )
        .expect("verify roomy archive");
        assert_eq!(summary.entries.len(), 2);
        assert!(
            crate::layout::fast_shuffle_transposes() > before,
            "roomy decoder budget must use the blocked SHUFFLE transpose"
        );
        let reader =
            ArchiveReader::open(MemorySource::new(&archive), archive_len, Secret::Plaintext)
                .expect("open roomy archive");
        for (index, payload) in payloads.iter().enumerate() {
            let mut out = Vec::new();
            reader.stream_file(index, &mut out).expect("stream roomy");
            assert_eq!(&out, payload);
        }

        // Tight budget: the legacy accounting (n/8 bitmap) still lets the
        // writer produce the brick, but one frame-sized scratch no longer fits
        // the declared decoder limit -> bounded in-place cycle transpose.
        let tight = M1PackOptions {
            codec: M1Codec::Store,
            filters,
            max_frame_raw: 64 * 1024,
            max_decoder_mem_kib: 2200,
            content_hash: true,
            ..M1PackOptions::default()
        };
        let (tight_payloads, tight_archive) = build_multi_archive(2, 64 * 1024, &tight);
        let tight_len = tight_archive.len() as u64;
        let before = crate::layout::fast_shuffle_transposes();
        let tight_summary = verify_archive_source_full(
            &MemorySource::new(&tight_archive),
            tight_len,
            Secret::Plaintext,
            None,
        )
        .expect("verify tight archive");
        assert_eq!(tight_summary.entries.len(), 2);
        assert_eq!(
            crate::layout::fast_shuffle_transposes(),
            before,
            "tight decoder budget must fall back to the bounded SHUFFLE transpose"
        );
        let tight_reader = ArchiveReader::open(
            MemorySource::new(&tight_archive),
            tight_len,
            Secret::Plaintext,
        )
        .expect("open tight archive");
        for (index, payload) in tight_payloads.iter().enumerate() {
            let mut out = Vec::new();
            tight_reader
                .stream_file(index, &mut out)
                .expect("stream tight");
            assert_eq!(&out, payload);
        }

        // Tight multi-frame brick: brick raw capacity equals `max_frame_raw`, so
        // keeping the default 8 MiB cap lets two 64 KiB file frames share one
        // brick (need 2380 KiB), while a 2400 KiB budget leaves only 20 KiB
        // headroom (no room for the 64 KiB scratch). The preallocated logical
        // buffer plus the decoded frame plus the scratch exceed the declared
        // budget, so the sequential multi-frame path must fall back to the
        // bounded transpose.
        let tight_multi = M1PackOptions {
            codec: M1Codec::Store,
            filters,
            max_decoder_mem_kib: 2400,
            content_hash: true,
            ..M1PackOptions::default()
        };
        let (multi_payloads, multi_archive) = build_multi_archive(2, 64 * 1024, &tight_multi);
        let multi_len = multi_archive.len() as u64;
        let before = crate::layout::fast_shuffle_transposes();
        let multi_summary = verify_archive_source_full(
            &MemorySource::new(&multi_archive),
            multi_len,
            Secret::Plaintext,
            None,
        )
        .expect("verify tight multi-frame archive");
        assert_eq!(
            multi_summary.superblock.total_bricks, 2,
            "one two-frame data brick plus one manifest brick"
        );
        assert_eq!(
            crate::layout::fast_shuffle_transposes(),
            before,
            "tight multi-frame brick must fall back to the bounded SHUFFLE transpose"
        );
        let multi_reader = ArchiveReader::open(
            MemorySource::new(&multi_archive),
            multi_len,
            Secret::Plaintext,
        )
        .expect("open tight multi-frame archive");
        for (index, payload) in multi_payloads.iter().enumerate() {
            let mut out = Vec::new();
            multi_reader
                .stream_file(index, &mut out)
                .expect("stream tight multi-frame");
            assert_eq!(&out, payload);
        }

        // Legacy default-budget STORE archive with an 8 MiB SHUFFLE frame:
        // accepted under the n/8 bitmap accounting, but a frame-sized scratch
        // no longer fits the 24 MiB declared budget -> bounded transpose.
        let legacy = M1PackOptions {
            codec: M1Codec::Store,
            filters,
            max_frame_raw: 8 * 1024 * 1024,
            content_hash: true,
            ..M1PackOptions::default()
        };
        let legacy_payload = vec![0x5au8; 8 * 1024 * 1024];
        let legacy_entries = vec![M1StreamEntry {
            path: "legacy.bin".to_string(),
            kind: 1,
            size: legacy_payload.len() as u64,
            mode: M1_FILE_MODE,
            mtime_ns: TS,
        }];
        let legacy_archive = stream_build(
            &legacy_entries,
            &[&legacy_payload],
            &legacy,
            Secret::Plaintext,
        );
        let legacy_len = legacy_archive.len() as u64;
        let before = crate::layout::fast_shuffle_transposes();
        verify_archive_source_full(
            &MemorySource::new(&legacy_archive),
            legacy_len,
            Secret::Plaintext,
            None,
        )
        .expect("verify legacy 8 MiB STORE shuffle archive");
        assert_eq!(
            crate::layout::fast_shuffle_transposes(),
            before,
            "legacy 8 MiB STORE SHUFFLE frame fits only the bounded transpose inside 24 MiB"
        );
        let legacy_reader = ArchiveReader::open(
            MemorySource::new(&legacy_archive),
            legacy_len,
            Secret::Plaintext,
        )
        .expect("open legacy archive");
        let mut legacy_out = Vec::new();
        legacy_reader
            .stream_file(0, &mut legacy_out)
            .expect("stream legacy archive");
        assert_eq!(legacy_out, legacy_payload);
    }

    fn assert_summary_eq(left: &VerifiedSummary, right: &VerifiedSummary) {
        assert_eq!(left.merkle_root, right.merkle_root);
        assert_eq!(left.name_policy, right.name_policy);
        assert_eq!(left.used_mirror, right.used_mirror);
        assert_eq!(
            format!("{:?}", left.entries),
            format!("{:?}", right.entries)
        );
        assert_eq!(
            format!("{:?}", left.superblock),
            format!("{:?}", right.superblock)
        );
    }

    #[test]
    fn parallel_verify_matches_sequential_across_codecs_filters_and_dict_solid() {
        let mut options = M1PackOptions {
            max_decoder_mem_kib: 4096,
            max_frame_raw: 128 * 1024,
            content_hash: true,
            ..M1PackOptions::default()
        };
        let (_, store_archive) = build_multi_archive(3, 768 * 1024, &options);
        let store_source = MemorySource::new(&store_archive);
        let store_len = store_archive.len() as u64;
        let info = inspect_archive_source(&store_source, store_len).unwrap();
        assert!(
            info.superblock.total_bricks >= 4,
            "expected multi-brick fixture, got {}",
            info.superblock.total_bricks
        );
        let sequential =
            verify_archive_source_full(&store_source, store_len, Secret::Plaintext, None).unwrap();
        for threads in [1usize, 2, 3, 4, 8, 64] {
            let parallel = verify_archive_source_with_options(
                &store_source,
                store_len,
                Secret::Plaintext,
                Some(sequential.merkle_root),
                ReadOptions::new(threads, 98_304),
            )
            .unwrap();
            assert_summary_eq(&sequential, &parallel);
        }
        let wrong_root = [0u8; 32];
        let seq_err = verify_archive_source_full(
            &store_source,
            store_len,
            Secret::Plaintext,
            Some(wrong_root),
        )
        .unwrap_err();
        let par_err = verify_archive_source_with_options(
            &store_source,
            store_len,
            Secret::Plaintext,
            Some(wrong_root),
            ReadOptions::new(4, 98_304),
        )
        .unwrap_err();
        assert_eq!(seq_err.code, ErrorCode::Merkle);
        assert_eq!(par_err.code, seq_err.code);
        assert_eq!(par_err.context, seq_err.context);

        let invalid = verify_archive_source_with_options(
            &store_source,
            store_len,
            Secret::Plaintext,
            None,
            ReadOptions::new(0, 98_304),
        )
        .unwrap_err();
        assert_eq!(invalid.code, ErrorCode::Arg);

        let filters = FilterChain::new(&[
            FilterSpec::new(0x01, 1).expect("delta"),
            FilterSpec::new(0x02, 2).expect("shuffle"),
        ])
        .expect("chain");
        options.codec = M1Codec::PaktLz;
        options.filters = filters;
        options.max_frame_raw = 4096;
        let (_, filtered_archive) = build_multi_archive(3, 96 * 1024, &options);
        let filtered_source = MemorySource::new(&filtered_archive);
        let filtered_len = filtered_archive.len() as u64;
        let filtered_seq =
            verify_archive_source_full(&filtered_source, filtered_len, Secret::Plaintext, None)
                .unwrap();
        for threads in [2usize, 4, 8] {
            let filtered_par = verify_archive_source_with_options(
                &filtered_source,
                filtered_len,
                Secret::Plaintext,
                None,
                ReadOptions::new(threads, 98_304),
            )
            .unwrap();
            assert_summary_eq(&filtered_seq, &filtered_par);
        }

        let shared =
            b"2026-12-22T00:00:00Z INFO worker=1 service=index status=done bytes=8192\n".to_vec();
        let payloads: Vec<Vec<u8>> = vec![
            b"s1: 2026-12-22T00:00:00Z INFO worker=1 service=index status=done bytes=8192\nAAA"
                .to_vec(),
            b"s2: 2026-12-22T00:00:00Z INFO worker=1 service=index status=done bytes=8192\nBBB"
                .to_vec(),
            b"s3: 2026-12-22T00:00:00Z INFO worker=1 service=index status=done bytes=8192\nCCC"
                .to_vec(),
        ];
        let paths = ["s1.log", "s2.log", "s3.log"];
        let entries: Vec<M1StreamEntry> = paths
            .iter()
            .zip(payloads.iter())
            .map(|(path, data)| M1StreamEntry {
                path: (*path).to_string(),
                kind: 1,
                size: data.len() as u64,
                mode: M1_FILE_MODE,
                mtime_ns: TS,
            })
            .collect();
        let solid_options = M1PackOptions {
            codec: M1Codec::PaktLz,
            max_frame_raw: 180,
            content_hash: true,
            ..M1PackOptions::default()
        };
        let mut archive = M1StreamingArchive::new_with_plan(
            Vec::new(),
            &entries,
            &solid_options,
            M1StreamMeta {
                created_ns: TS,
                uuid: UUID,
                salt: SALT,
                dek: &DEK,
                secret: Secret::Plaintext,
                signing_key: None,
            },
            M1ArchivePlan {
                dictionary: Some(shared),
                solid_members: vec![0, 1, 2],
                fec: None,
            },
        )
        .unwrap();
        for (idx, payload) in payloads.iter().enumerate() {
            archive.begin_file(idx).unwrap();
            archive.push_file_chunk(payload).unwrap();
            archive.end_file().unwrap();
        }
        let (solid_bytes, _) = archive.finish().unwrap();
        let solid_source = MemorySource::new(&solid_bytes);
        let solid_len = solid_bytes.len() as u64;
        let solid_seq =
            verify_archive_source_full(&solid_source, solid_len, Secret::Plaintext, None).unwrap();
        let solid_par = verify_archive_source_with_options(
            &solid_source,
            solid_len,
            Secret::Plaintext,
            None,
            ReadOptions::new(4, 98_304),
        )
        .unwrap();
        assert_summary_eq(&solid_seq, &solid_par);
        let reader = ArchiveReader::open(solid_source, solid_len, Secret::Plaintext).unwrap();
        for (idx, payload) in payloads.iter().enumerate() {
            for threads in [1usize, 2, 4] {
                let mut out = Vec::new();
                let written = reader
                    .stream_file_with_options(idx, &mut out, ReadOptions::new(threads, 98_304))
                    .unwrap();
                assert_eq!(written, payload.len() as u64);
                assert_eq!(&out, payload);
            }
        }
    }

    struct GatedFaultSource<'a> {
        inner: MemorySource<'a>,
        low: (u64, u64),
        high: (u64, u64),
        high_failed: Mutex<bool>,
        ready: std::sync::Condvar,
    }

    impl BrickSource for GatedFaultSource<'_> {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), PaktError> {
            if offset >= self.low.0 && offset < self.low.1 {
                let mut failed = self.high_failed.lock().unwrap();
                while !*failed {
                    failed = self.ready.wait(failed).unwrap();
                }
                return Err(err(ErrorCode::BrickHeader, "injected lower brick error"));
            }
            if offset >= self.high.0 && offset < self.high.1 {
                let mut failed = self.high_failed.lock().unwrap();
                *failed = true;
                self.ready.notify_all();
                return Err(err(ErrorCode::RawLen, "injected higher brick error"));
            }
            self.inner.read_at(offset, buf)
        }
    }

    #[test]
    fn parallel_verify_returns_lower_brick_error_when_higher_brick_fails_first() {
        let options = M1PackOptions {
            max_decoder_mem_kib: 4096,
            max_frame_raw: 128 * 1024,
            content_hash: true,
            ..M1PackOptions::default()
        };
        let (_, archive) = build_multi_archive(3, 768 * 1024, &options);
        let len = archive.len() as u64;
        let probe = MemorySource::new(&archive);
        let unlocked = unlock_source(&probe, len, Secret::Plaintext).unwrap();
        assert!(
            unlocked.sb.manifest_brick >= 2,
            "data bricks must precede manifest"
        );
        let low_entry = unlocked.directory[0];
        let high_entry = unlocked.directory[1];
        let low = (
            low_entry.brick_offset,
            low_entry.brick_offset + u64::from(low_entry.stored_len),
        );
        let high = (
            high_entry.brick_offset,
            high_entry.brick_offset + u64::from(high_entry.stored_len),
        );
        let gated = GatedFaultSource {
            inner: probe,
            low,
            high,
            high_failed: Mutex::new(false),
            ready: std::sync::Condvar::new(),
        };
        let result = verify_archive_source_with_options(
            &gated,
            len,
            Secret::Plaintext,
            None,
            ReadOptions::new(4, 98_304),
        );
        let error = result.expect_err("injected brick read failures");
        assert_eq!(error.code, ErrorCode::BrickHeader);
        assert_eq!(error.context, "injected lower brick error");
        assert!(*gated.high_failed.lock().unwrap());
    }

    struct CountingSource<'a> {
        inner: MemorySource<'a>,
        active: std::sync::atomic::AtomicUsize,
        max_active: std::sync::atomic::AtomicUsize,
    }

    impl BrickSource for CountingSource<'_> {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), PaktError> {
            use std::sync::atomic::Ordering::SeqCst;
            let now = self.active.fetch_add(1, SeqCst) + 1;
            self.max_active.fetch_max(now, SeqCst);
            if buf.len() > BRICK_HEADER_LEN {
                std::thread::sleep(std::time::Duration::from_millis(4));
            }
            let result = self.inner.read_at(offset, buf);
            self.active.fetch_sub(1, SeqCst);
            result
        }
    }

    #[test]
    fn parallel_verify_uses_multiple_readers_and_single_thread_stays_inline() {
        let options = M1PackOptions {
            max_decoder_mem_kib: 4096,
            max_frame_raw: 128 * 1024,
            content_hash: true,
            ..M1PackOptions::default()
        };
        let (_, archive) = build_multi_archive(3, 768 * 1024, &options);
        let len = archive.len() as u64;
        let seq_source = CountingSource {
            inner: MemorySource::new(&archive),
            active: std::sync::atomic::AtomicUsize::new(0),
            max_active: std::sync::atomic::AtomicUsize::new(0),
        };
        verify_archive_source_with_options(
            &seq_source,
            len,
            Secret::Plaintext,
            None,
            ReadOptions::sequential(),
        )
        .unwrap();
        assert_eq!(
            seq_source
                .max_active
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        let par_source = CountingSource {
            inner: MemorySource::new(&archive),
            active: std::sync::atomic::AtomicUsize::new(0),
            max_active: std::sync::atomic::AtomicUsize::new(0),
        };
        verify_archive_source_with_options(
            &par_source,
            len,
            Secret::Plaintext,
            None,
            ReadOptions::new(4, 98_304),
        )
        .unwrap();
        let peak = par_source
            .max_active
            .load(std::sync::atomic::Ordering::SeqCst);
        assert!(peak > 1, "expected concurrent reads, peak was {peak}");
        assert!(peak <= 4, "window exceeded 4 slots: {peak}");
    }

    struct FailingWriter {
        written: usize,
        fail_after: usize,
    }

    impl Write for FailingWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.written >= self.fail_after {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "injected write failure",
                ));
            }
            let take = buf.len().min(self.fail_after - self.written);
            self.written += take;
            Ok(take)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn reader_prefetch_matches_and_preserves_nonbrick_extent_order() {
        let options = M1PackOptions {
            max_decoder_mem_kib: 4096,
            max_frame_raw: 256 * 1024,
            content_hash: true,
            ..M1PackOptions::default()
        };
        let (payloads, archive) = build_multi_archive(1, 3 * 1024 * 1024, &options);
        let data = &payloads[0];
        let len = archive.len() as u64;
        let info = inspect_archive_source(&MemorySource::new(&archive), len).unwrap();
        assert!(info.superblock.total_bricks >= 4);
        let source = MemorySource::new(&archive);
        let reader = ArchiveReader::open(&source, len, Secret::Plaintext).unwrap();
        for (threads, budget) in [(1usize, 98_304u64), (2, 98_304), (4, 98_304), (8, 1)] {
            let mut out = Vec::new();
            let written = reader
                .stream_file_with_options(0, &mut out, ReadOptions::new(threads, budget))
                .unwrap();
            assert_eq!(written, data.len() as u64);
            assert_eq!(&out, data);
        }
        let mut failing = FailingWriter {
            written: 0,
            fail_after: 4096,
        };
        let error = reader
            .stream_file_with_options(0, &mut failing, ReadOptions::new(4, 98_304))
            .unwrap_err();
        assert!(matches!(error, StreamError::Io(_)));
        let invalid = reader
            .stream_file_with_options(0, &mut Vec::new(), ReadOptions::new(0, 98_304))
            .unwrap_err();
        match invalid {
            StreamError::Pakt(error) => assert_eq!(error.code, ErrorCode::Arg),
            StreamError::Io(_) => panic!("expected Pakt argument error"),
        }

        // Non-brick-order extents: reverse the file's extent list inside the
        // in-memory manifest and confirm output follows extent order, not
        // brick index order.
        let mut reader = ArchiveReader::open(&source, len, Secret::Plaintext).unwrap();
        let original_extents = reader.manifest.extents_by_file[0].clone();
        let distinct_bricks: Vec<u64> = original_extents
            .iter()
            .map(|extent| extent.brick_index)
            .collect();
        let mut unique = distinct_bricks.clone();
        unique.dedup();
        assert!(unique.len() >= 3, "fixture must span at least 3 bricks");
        let mut chunks = Vec::new();
        let mut cursor = 0usize;
        for extent in &original_extents {
            let end = cursor + extent.length as usize;
            chunks.push(data[cursor..end].to_vec());
            cursor = end;
        }
        assert_eq!(cursor, data.len());
        let mut reversed = original_extents.clone();
        reversed.reverse();
        reader.manifest.extents_by_file[0] = reversed.clone();
        reader.manifest.files[0].content_hash = None;
        let mut out = Vec::new();
        let written = reader
            .stream_file_with_options(0, &mut out, ReadOptions::new(4, 98_304))
            .unwrap();
        assert_eq!(written, data.len() as u64);
        let mut expected = Vec::new();
        for chunk in chunks.iter().rev() {
            expected.extend_from_slice(chunk);
        }
        assert_eq!(out, expected);

        // Corrupt the brick of the second ordered run. The first run must be
        // written before that error surfaces, proving prefetch does not reorder
        // consumption to brick-index order.
        let first_brick = reversed[0].brick_index;
        let second_brick = reversed
            .iter()
            .find(|extent| extent.brick_index != first_brick)
            .expect("second run")
            .brick_index;
        let unlocked = unlock_source(&MemorySource::new(&archive), len, Secret::Plaintext).unwrap();
        let entry = unlocked.directory[second_brick as usize];
        let corrupt_at = (entry.brick_offset as usize) + BRICK_HEADER_LEN + 8;
        let mut tampered = archive.clone();
        tampered[corrupt_at] ^= 0x01;
        let tampered_source = MemorySource::new(&tampered);
        let mut reader = ArchiveReader::open(&tampered_source, len, Secret::Plaintext).unwrap();
        reader.manifest.extents_by_file[0] = reversed.clone();
        reader.manifest.files[0].content_hash = None;
        let mut partial = Vec::new();
        let error = reader
            .stream_file_with_options(0, &mut partial, ReadOptions::new(4, 98_304))
            .unwrap_err();
        match error {
            StreamError::Pakt(error) => assert_eq!(error.code, ErrorCode::BrickAuth),
            StreamError::Io(_) => panic!("expected brick auth failure"),
        }
        let mut expected_prefix = Vec::new();
        for (offset, extent) in reversed.iter().enumerate() {
            if extent.brick_index != first_brick {
                break;
            }
            let original_pos = original_extents.len() - 1 - offset;
            expected_prefix.extend_from_slice(&chunks[original_pos]);
        }
        assert_eq!(partial, expected_prefix);
    }

    #[test]
    fn fused_full_extract_reads_each_data_brick_once_and_delivers_files() {
        use crate::error::EngineError;
        use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

        let options = M1PackOptions {
            max_frame_raw: 1024 * 1024,
            content_hash: true,
            ..M1PackOptions::default()
        };
        let payload_a = vec![0x5Au8; 1_500_000];
        let payload_b: Vec<u8> = (0..2_000_000usize).map(|i| (i % 251) as u8).collect();
        let entries = vec![
            M1StreamEntry {
                path: "a.bin".to_string(),
                kind: 1,
                size: payload_a.len() as u64,
                mode: M1_FILE_MODE,
                mtime_ns: TS,
            },
            M1StreamEntry {
                path: "b.bin".to_string(),
                kind: 1,
                size: payload_b.len() as u64,
                mode: M1_FILE_MODE,
                mtime_ns: TS,
            },
            M1StreamEntry {
                path: "empty.txt".to_string(),
                kind: 1,
                size: 0,
                mode: M1_FILE_MODE,
                mtime_ns: TS,
            },
        ];
        let archive = stream_build(
            &entries,
            &[payload_a.as_slice(), payload_b.as_slice(), &[]],
            &options,
            Secret::Plaintext,
        );
        let archive_len = archive.len() as u64;
        let info = inspect_archive_source(&MemorySource::new(&archive), archive_len).unwrap();
        assert!(
            info.superblock.total_bricks >= 5,
            "fixture must span several data bricks plus the manifest brick"
        );

        struct CountingSource<'a> {
            bytes: &'a [u8],
            calls: AtomicUsize,
            bytes_read: AtomicU64,
        }
        impl BrickSource for CountingSource<'_> {
            fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), PaktError> {
                let start = offset as usize;
                let end = start + buf.len();
                buf.copy_from_slice(&self.bytes[start..end]);
                self.calls.fetch_add(1, Ordering::SeqCst);
                self.bytes_read
                    .fetch_add(buf.len() as u64, Ordering::SeqCst);
                Ok(())
            }
        }

        // Reference: whole-archive verification reads every brick once.
        let verify_source = CountingSource {
            bytes: &archive,
            calls: AtomicUsize::new(0),
            bytes_read: AtomicU64::new(0),
        };
        let (_summary, _prepared) = verify_archive_source_with_options_prepared_control(
            &verify_source,
            archive_len,
            Secret::Plaintext,
            None,
            ReadOptions::sequential(),
            OperationControl::default(),
        )
        .unwrap();
        let verify_calls = verify_source.calls.load(Ordering::SeqCst);
        let verify_bytes = verify_source.bytes_read.load(Ordering::SeqCst);

        struct CollectingSink {
            buffers: std::collections::HashMap<usize, Vec<u8>>,
            started: Vec<usize>,
            finished: Vec<usize>,
        }
        impl FusedExtractSink for CollectingSink {
            fn prepare(&mut self, _manifest: &OwnedManifest) -> Result<(), EngineError> {
                Ok(())
            }
            fn event(&mut self, event: SharedExtractEvent<'_>) -> Result<(), EngineError> {
                match event {
                    SharedExtractEvent::Start(index) => {
                        assert!(self.buffers.insert(index, Vec::new()).is_none());
                        self.started.push(index);
                    }
                    SharedExtractEvent::Bytes(index, bytes) => self
                        .buffers
                        .get_mut(&index)
                        .expect("Start before Bytes")
                        .extend_from_slice(bytes),
                    SharedExtractEvent::Finish(index) => {
                        assert!(self.buffers.contains_key(&index));
                        self.finished.push(index);
                    }
                }
                Ok(())
            }
        }
        let mut sink = CollectingSink {
            buffers: std::collections::HashMap::new(),
            started: Vec::new(),
            finished: Vec::new(),
        };
        let fused_source = CountingSource {
            bytes: &archive,
            calls: AtomicUsize::new(0),
            bytes_read: AtomicU64::new(0),
        };
        let delivered = verify_archive_source_fused_extract_control(
            &fused_source,
            archive_len,
            Secret::Plaintext,
            ReadOptions::sequential(),
            OperationControl::default(),
            &mut sink,
        )
        .unwrap();
        assert!(delivered, "consecutive extents must use the fused path");
        assert_eq!(
            fused_source.bytes_read.load(Ordering::SeqCst),
            verify_bytes,
            "fused extraction must read the archive exactly once like verification"
        );
        assert_eq!(
            fused_source.calls.load(Ordering::SeqCst),
            verify_calls,
            "fused extraction must issue the same positional reads as verification"
        );

        sink.started.sort_unstable();
        sink.finished.sort_unstable();
        assert_eq!(sink.started, vec![0, 1, 2]);
        assert_eq!(sink.finished, vec![0, 1, 2]);
        assert_eq!(sink.buffers[&0], payload_a);
        assert_eq!(sink.buffers[&1], payload_b);
        assert!(sink.buffers[&2].is_empty());
    }

    #[test]
    fn shared_file_assembler_reports_non_monotonic_extent_order_for_fallback() {
        use crate::stream::read::SharedFileAssembler;

        let file = ManifestFileMeta {
            kind: 1,
            path: "a.bin".to_string(),
            mode: M1_FILE_MODE,
            mtime_ns: TS,
            size: 2,
            content_hash: None,
        };
        let monotonic = vec![
            Extent {
                entry_index: 0,
                brick_index: 1,
                raw_offset: 0,
                length: 1,
            },
            Extent {
                entry_index: 0,
                brick_index: 2,
                raw_offset: 0,
                length: 1,
            },
        ];
        let manifest = |extents: Vec<Extent>| OwnedManifest {
            name_policy: 1,
            files: vec![file.clone()],
            extents: extents.clone(),
            extents_by_file: vec![extents],
            solid_groups: Vec::new(),
            dicts: Vec::new(),
        };
        let fusible =
            SharedFileAssembler::new(&manifest(monotonic.clone()), &DEK, vec![0]).unwrap();
        assert!(fusible.is_some());
        let mut reversed = monotonic;
        reversed.reverse();
        let fallback = SharedFileAssembler::new(&manifest(reversed), &DEK, vec![0]).unwrap();
        assert!(
            fallback.is_none(),
            "non-monotonic extents must request the legacy verify+stream fallback"
        );
    }

    fn parallel_stream_bytes(
        entries: &[M1StreamEntry],
        payloads: &[&[u8]],
        options: &M1PackOptions,
        write_options: WriteOptions,
    ) -> Vec<u8> {
        parallel_stream_bytes_with_plan(
            entries,
            payloads,
            options,
            M1ArchivePlan::default(),
            write_options,
        )
    }

    fn parallel_stream_bytes_with_plan(
        entries: &[M1StreamEntry],
        payloads: &[&[u8]],
        options: &M1PackOptions,
        plan: M1ArchivePlan,
        write_options: WriteOptions,
    ) -> Vec<u8> {
        let mut archive = M1StreamingArchive::new_with_plan_and_write_options(
            Vec::new(),
            entries,
            options,
            M1StreamMeta {
                created_ns: TS,
                uuid: UUID,
                salt: SALT,
                dek: &DEK,
                secret: Secret::Plaintext,
                signing_key: None,
            },
            plan,
            write_options,
        )
        .unwrap();
        for (idx, entry) in entries.iter().enumerate() {
            if entry.kind == 1 {
                archive.begin_file(idx).unwrap();
                archive.push_file_chunk(payloads[idx]).unwrap();
                archive.end_file().unwrap();
            }
        }
        let (bytes, _) = archive.finish().unwrap();
        bytes
    }

    #[test]
    fn parallel_frame_window_output_is_byte_identical_across_codecs() {
        let data_a: Vec<u8> = (0..300_000usize)
            .map(|i| {
                if i % 7 == 0 {
                    b'A' + (i % 26) as u8
                } else {
                    (i * 31 % 251) as u8
                }
            })
            .collect();
        let data_b = vec![b'z'; 220_000];
        let data_c: Vec<u8> = (0..180_000usize).map(|i| (i % 13) as u8).collect();
        let entries = vec![
            M1StreamEntry {
                path: "a.bin".to_string(),
                kind: 1,
                size: data_a.len() as u64,
                mode: M1_FILE_MODE,
                mtime_ns: TS,
            },
            M1StreamEntry {
                path: "b.bin".to_string(),
                kind: 1,
                size: data_b.len() as u64,
                mode: M1_FILE_MODE,
                mtime_ns: TS,
            },
            M1StreamEntry {
                path: "c.bin".to_string(),
                kind: 1,
                size: data_c.len() as u64,
                mode: M1_FILE_MODE,
                mtime_ns: TS,
            },
        ];
        let payloads: Vec<&[u8]> = vec![&data_a, &data_b, &data_c];
        let cases = [
            (M1Codec::PaktLz, false, XzProfile::Max),
            (M1Codec::Zstd, false, XzProfile::Max),
            (M1Codec::Xz, false, XzProfile::Fast),
            (M1Codec::Store, true, XzProfile::Fast),
        ];
        for (codec, compete, xz_profile) in cases {
            let options = M1PackOptions {
                codec,
                compete,
                xz_profile,
                max_frame_raw: 64 * 1024,
                ..M1PackOptions::default()
            };
            let sequential =
                parallel_stream_bytes(&entries, &payloads, &options, WriteOptions::sequential());
            let parallel =
                parallel_stream_bytes(&entries, &payloads, &options, WriteOptions::with_threads(2));
            assert_eq!(
                parallel, sequential,
                "output mismatch for codec={codec:?} compete={compete}"
            );
        }
    }

    #[test]
    fn plan_off_auto_fixed_keep_archive_bytes_identical() {
        use crate::tuning::{
            plan_execution, DeviceProfile, ExecutionPolicy, WorkloadHint, WorkloadOperation,
        };
        let data: Vec<u8> = (0..300_000usize)
            .map(|i| {
                if i % 5 == 0 {
                    b'a' + (i % 26) as u8
                } else {
                    (i * 17 % 251) as u8
                }
            })
            .collect();
        let entries = vec![M1StreamEntry {
            path: "plan.bin".to_string(),
            kind: 1,
            size: data.len() as u64,
            mode: M1_FILE_MODE,
            mtime_ns: TS,
        }];
        let payloads: Vec<&[u8]> = vec![&data];
        let options = M1PackOptions {
            codec: M1Codec::PaktLz,
            max_frame_raw: 64 * 1024,
            ..M1PackOptions::default()
        };
        let device = DeviceProfile::new(8).with_available_memory(4 * 1024 * 1024 * 1024);
        let hint = WorkloadHint::new(WorkloadOperation::Pack)
            .with_codec(M1Codec::PaktLz)
            .with_input_bytes(64 * 1024 * 1024);
        let off = plan_execution(&device, &hint, &ExecutionPolicy::off()).unwrap();
        let auto = plan_execution(&device, &hint, &ExecutionPolicy::auto()).unwrap();
        let fixed = plan_execution(&device, &hint, &ExecutionPolicy::fixed(4)).unwrap();
        assert!(!off.multithreading());
        assert!(auto.multithreading());
        assert_eq!(fixed.write().threads(), 4);
        let off_bytes = parallel_stream_bytes(&entries, &payloads, &options, off.write());
        let auto_bytes = parallel_stream_bytes(&entries, &payloads, &options, auto.write());
        let fixed_bytes = parallel_stream_bytes(&entries, &payloads, &options, fixed.write());
        assert_eq!(auto_bytes, off_bytes);
        assert_eq!(fixed_bytes, off_bytes);
        assert_eq!(auto_bytes, fixed_bytes);
    }

    #[test]
    fn pure_store_uses_seal_window_but_not_frame_window_when_parallel() {
        let payload: Vec<u8> = (0..200_000usize).map(|i| (i % 17) as u8).collect();
        let entries = vec![M1StreamEntry {
            path: "data.bin".to_string(),
            kind: 1,
            size: payload.len() as u64,
            mode: M1_FILE_MODE,
            mtime_ns: TS,
        }];
        for (codec, compete, expect_frame_window, expect_seal_window) in [
            (M1Codec::Store, false, false, true),
            (M1Codec::PaktLz, false, true, false),
            (M1Codec::Store, true, true, false),
        ] {
            let options = M1PackOptions {
                codec,
                compete,
                max_frame_raw: 64 * 1024,
                ..M1PackOptions::default()
            };
            let mut archive = M1StreamingArchive::new_with_plan_and_write_options(
                Vec::new(),
                &entries,
                &options,
                M1StreamMeta {
                    created_ns: TS,
                    uuid: UUID,
                    salt: SALT,
                    dek: &DEK,
                    secret: Secret::Plaintext,
                    signing_key: None,
                },
                M1ArchivePlan::default(),
                WriteOptions::with_threads(2),
            )
            .unwrap();
            archive.begin_file(0).unwrap();
            archive.push_file_chunk(&payload).unwrap();
            archive.end_file().unwrap();
            archive.flush_brick().unwrap();
            assert_eq!(
                archive.frame_window.is_some(),
                expect_frame_window,
                "codec={codec:?} compete={compete}"
            );
            assert_eq!(
                archive.seal_window.is_some(),
                expect_seal_window,
                "codec={codec:?} compete={compete}"
            );
            let (_bytes, _) = archive.finish().unwrap();
        }
    }

    #[test]
    fn store_seal_window_output_is_byte_identical_for_multiple_bricks() {
        let payload: Vec<u8> = (0..21 * 1024 * 1024)
            .map(|i| ((i * 37 + (i >> 9)) & 0xff) as u8)
            .collect();
        let entries = vec![M1StreamEntry {
            path: "store-multi.bin".to_string(),
            kind: 1,
            size: payload.len() as u64,
            mode: M1_FILE_MODE,
            mtime_ns: TS,
        }];
        let payloads: Vec<&[u8]> = vec![&payload];
        let options = M1PackOptions {
            codec: M1Codec::Store,
            content_hash: false,
            ..M1PackOptions::default()
        };
        let sequential =
            parallel_stream_bytes(&entries, &payloads, &options, WriteOptions::sequential());
        let parallel =
            parallel_stream_bytes(&entries, &payloads, &options, WriteOptions::with_threads(4));
        assert_eq!(parallel, sequential);
        let source = MemorySource::new(&parallel);
        let len = parallel.len() as u64;
        let unlocked = unlock_source(&source, len, Secret::Plaintext).unwrap();
        assert!(
            unlocked.directory.len() >= 3,
            "expected >=2 data bricks + manifest"
        );
        verify_archive_source_full(&source, len, Secret::Plaintext, None).unwrap();

        // FEC parity must observe data bricks in submission order even when
        // sealing completes out of order. Four explicitly flushed small bricks
        // keep the spec's minimum FEC k=4 while staying fast in debug builds.
        let fec_entries: Vec<M1StreamEntry> = (0..4)
            .map(|idx| M1StreamEntry {
                path: format!("fec-{idx}.bin"),
                kind: 1,
                size: 4096,
                mode: M1_FILE_MODE,
                mtime_ns: TS,
            })
            .collect();
        let fec_payloads: Vec<Vec<u8>> = (0..4u8)
            .map(|slot| {
                (0..4096usize)
                    .map(|i| i.wrapping_add(slot as usize) as u8)
                    .collect()
            })
            .collect();
        let build_fec = |write_options: WriteOptions| -> Vec<u8> {
            let mut archive = M1StreamingArchive::new_with_plan_and_write_options(
                Vec::new(),
                &fec_entries,
                &M1PackOptions {
                    codec: M1Codec::Store,
                    ..M1PackOptions::default()
                },
                M1StreamMeta {
                    created_ns: TS,
                    uuid: UUID,
                    salt: SALT,
                    dek: &DEK,
                    secret: Secret::Plaintext,
                    signing_key: None,
                },
                M1ArchivePlan {
                    fec: Some(FecParams::new(4, 1).unwrap()),
                    ..M1ArchivePlan::default()
                },
                write_options,
            )
            .unwrap();
            for (idx, payload) in fec_payloads.iter().enumerate() {
                archive.begin_file(idx).unwrap();
                archive.push_file_chunk(payload).unwrap();
                archive.end_file().unwrap();
                archive.flush_brick().unwrap();
            }
            let (bytes, _) = archive.finish().unwrap();
            bytes
        };
        let fec_sequential = build_fec(WriteOptions::sequential());
        let fec_parallel = build_fec(WriteOptions::with_threads(4));
        assert_eq!(fec_parallel, fec_sequential);
        let fec_source = MemorySource::new(&fec_parallel);
        let fec_len = fec_parallel.len() as u64;
        verify_archive_source_full(&fec_source, fec_len, Secret::Plaintext, None).unwrap();
    }

    #[test]
    fn frame_strategy_coalesce_and_auto_filter_deterministic_and_exact_extents() {
        use crate::codec::ZstdProfile;
        let mut entries = Vec::new();
        let mut payloads = Vec::new();
        // Empty, tiny, exact-frame and multi-frame files.
        let sizes = [
            0usize,
            17,
            128 * 1024,
            512 * 1024 + 3,
            1_500_000,
            4_500_000,
            37,
            999_999,
        ];
        for (i, &size) in sizes.iter().enumerate() {
            entries.push(M1StreamEntry {
                path: format!("f{i:02}.bin"),
                kind: 1,
                size: size as u64,
                mtime_ns: TS,
                mode: 0o644,
            });
            let data: Vec<u8> = (0..size)
                .map(|j| {
                    if i % 2 == 0 {
                        b"repeat-pattern-xyz"[j % 18]
                    } else {
                        ((j * 131 + i * 17) >> 5) as u8
                    }
                })
                .collect();
            payloads.push(data);
        }
        let build = |options: &M1PackOptions,
                     strategy: FrameStrategy,
                     call_setter: bool,
                     write_options: WriteOptions|
         -> Vec<u8> {
            let mut archive = M1StreamingArchive::new_with_plan_and_write_options(
                Vec::new(),
                &entries,
                options,
                M1StreamMeta {
                    created_ns: TS,
                    uuid: UUID,
                    salt: SALT,
                    dek: &DEK,
                    secret: Secret::Plaintext,
                    signing_key: None,
                },
                M1ArchivePlan::default(),
                write_options,
            )
            .unwrap();
            if call_setter {
                archive.set_frame_strategy(strategy).unwrap();
            }
            for (idx, data) in payloads.iter().enumerate() {
                archive.begin_file(idx).unwrap();
                // Uneven input chunk boundaries, including sub-frames.
                let first = (data.len() / 3).min(data.len());
                archive.push_file_chunk(&data[..first]).unwrap();
                archive.push_file_chunk(&data[first..]).unwrap();
                archive.end_file().unwrap();
            }
            archive.finish().unwrap().0
        };

        let base_options = M1PackOptions {
            max_frame_raw: 128 * 1024,
            ..M1PackOptions::default()
        };
        let default_implicit = build(
            &base_options,
            FrameStrategy::default(),
            false,
            WriteOptions::sequential(),
        );
        let default_explicit = build(
            &base_options,
            FrameStrategy::default(),
            true,
            WriteOptions::sequential(),
        );
        assert_eq!(
            default_implicit, default_explicit,
            "explicit default FrameStrategy must not alter default bytes"
        );

        for codec in [M1Codec::PaktLz, M1Codec::Zstd] {
            let options = M1PackOptions {
                codec,
                max_frame_raw: 128 * 1024,
                ..M1PackOptions::default()
            };
            for auto_filter in [false, true] {
                let strategy = FrameStrategy {
                    coalesce: true,
                    auto_filter,
                    zstd_profile: ZstdProfile::Fast,
                };
                let seq = build(&options, strategy, true, WriteOptions::sequential());
                let par = build(&options, strategy, true, WriteOptions::with_threads(4));
                assert_eq!(par, seq, "coalesce bytes must be thread-count independent");

                let source = MemorySource::new(&seq);
                let len = seq.len() as u64;
                verify_archive_source_full(&source, len, Secret::Plaintext, None).unwrap();
                let reader = ArchiveReader::open(source, len, Secret::Plaintext).unwrap();
                for (idx, expected) in payloads.iter().enumerate() {
                    let mut out = Vec::new();
                    reader.stream_file(idx, &mut out).unwrap();
                    assert_eq!(&out, expected, "coalesce extent assembly mismatch {idx}");
                }
            }

            // auto_filter without coalesce (per-frame independent filter choice).
            let af_strategy = FrameStrategy {
                coalesce: false,
                auto_filter: true,
                zstd_profile: ZstdProfile::Fast,
            };
            let seq = build(&options, af_strategy, true, WriteOptions::sequential());
            let par = build(&options, af_strategy, true, WriteOptions::with_threads(4));
            assert_eq!(
                par, seq,
                "auto_filter parallel encode must be deterministic"
            );
            let source = MemorySource::new(&seq);
            let len = seq.len() as u64;
            let reader = ArchiveReader::open(source, len, Secret::Plaintext).unwrap();
            for (idx, expected) in payloads.iter().enumerate() {
                let mut out = Vec::new();
                reader.stream_file(idx, &mut out).unwrap();
                assert_eq!(&out, expected);
            }
        }
    }
}
