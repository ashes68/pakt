//! Write-side library entry point: collect input paths and produce a PAKT-1
//! archive through the streaming writer and two-phase atomic output.

use crate::archive::{M1PackOptions, Secret, M1_DIR_MODE, M1_FILE_MODE, M2_FAST_MAX_FRAME_RAW};
use crate::codec::{M1Codec, XzProfile, ZstdProfile};
use crate::codec_policy::FrameStrategy;
use crate::error::EngineError;
use crate::fec_writer::{FecAutoConfig, FecParams, FecProfile, FEC_DEFAULT_K, FEC_DEFAULT_R};
use crate::host;
use crate::pipeline::WriteOptions;
use crate::stream::{
    decide_dict_auto, train_shared_dictionary, DictAutoDecision, M1ArchivePlan, M1StreamEntry,
    M1StreamMeta, M1StreamingArchive, DICT_TRAIN_CORPUS_CAP,
};
use pakt_crypto::signature::SigningKeyPair;
use pakt_spec::error::{ErrorCode, PaktError};
use pakt_spec::frame::{FilterChain, FilterSpec};
use pakt_spec::name_policy::{normalize_component_nfc, NAME_POLICY_PORTABLE};
use std::fmt;
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const MAX_ARCHIVE_PATH_LEN: usize = 4096;
const MAX_WALK_DEPTH: usize = 256;
const STREAM_READ_BUF: usize = 1024 * 1024;

/// Candidate frame/brick raw targets for adaptive `light`/`balanced` FEC,
/// in KiB. The default cap is always considered separately. Smaller archives
/// may use the 256 KiB floor; large archives raise the floor in
/// [`adaptive_min_frame_raw`] to avoid brick/metadata blow-up.
const ADAPTIVE_FEC_CANDIDATE_KIB: &[u32] = &[
    8192, 7168, 6144, 5120, 4096, 3840, 3584, 3328, 3072, 2816, 2560, 2304, 2048, 1792, 1536, 1280,
    1024, 768, 512, 256,
];
/// Conservative per-brick metadata cost (brick header + directory record +
/// manifest/frame extent growth) used only to rank candidate targets.
const ADAPTIVE_FEC_BRICK_COST_BYTES: u64 = 128;
/// Per-stripe FEC table entry size.
const ADAPTIVE_FEC_STRIPE_COST_BYTES: u64 = 64;
/// Sample size per large file for the frame-splitting compression guard.
const ADAPTIVE_FEC_SAMPLE_BYTES: usize = 64 * 1024;
const ADAPTIVE_FEC_SAMPLE_FILES: usize = 4;

/// Options for [`pack_paths`].
///
/// The library default uses [`M1Codec::Store`] (the CLI applies its own
/// historical default of PaktLz FAST with 4 MiB frames when `--codec` is
/// omitted and `--compete` is not set).
pub struct PackOptions {
    /// Compression codec (`Store` by default).
    ///
    /// With `M1Codec::PaktLz` and `compete: false`, data frames larger than
    /// 64 KiB automatically fall back to `STORE` when the 64 KiB sample probe
    /// does not shrink the sample or the complete PaktLZ frame is not strictly
    /// smaller than `STORE` (see [`M1Codec::PaktLz`]).
    pub codec: M1Codec,
    /// Encoder profile for `0x11 XZ-PASSTHRU` frames (default [`XzProfile::Max`]).
    ///
    /// Applies when `codec == M1Codec::Xz` or when `compete` is enabled and
    /// the XZ candidate is encoded. With `codec == Xz` and `compete == false`,
    /// data frames larger than 64 KiB also use the same profile for their
    /// 64 KiB pre-check and may fall back to a `STORE` frame when XZ is not
    /// strictly smaller. Changing the profile changes only the standard `.xz`
    /// encoder search effort; the `0x11` frame header and all readers stay
    /// compatible. `Max` keeps the historical preset-6 bytes.
    pub xz_profile: XzProfile,
    /// Per-frame competition across codecs (archives compete in `--compete`).
    ///
    /// Competing archives use 4 MiB data frames (the PaktLZ FAST frame limit)
    /// so PaktLZ, ZSTD, XZ and STORE are all eligible for every full frame.
    /// Frames larger than 64 KiB first rank candidates on their 64 KiB prefix;
    /// when no non-STORE candidate beats the STORE sample frame, the frame is
    /// written as STORE without encoding any whole-frame candidate.
    pub compete: bool,
    /// Store per-entry BLAKE3 content hashes (default `true`).
    pub content_hash: bool,
    /// Ordered filter chain (up to 8 specs; empty by default).
    pub filters: Vec<FilterSpec>,
    /// Train a shared dictionary and solid group when the M2-S5 thresholds
    /// are met (paths are read twice: once for metadata, once for training,
    /// then once for data).
    pub dict_auto: bool,
    /// Disable dictionary training, solid groups, and dedupe.
    pub isolate: bool,
    /// Optional Reed-Solomon FEC parameters.
    pub fec: Option<FecParams>,
    /// `NAME_POLICY_PORTABLE` (default) or `NAME_POLICY_LOOSE`.
    pub name_policy: u8,
    /// Optional M3-S1 signing key. The key is not printed via `Debug`.
    pub signing_key: Option<SigningKeyPair>,
}

impl Default for PackOptions {
    fn default() -> Self {
        Self {
            codec: M1Codec::Store,
            xz_profile: XzProfile::Max,
            compete: false,
            content_hash: true,
            filters: Vec::new(),
            dict_auto: false,
            isolate: false,
            fec: None,
            name_policy: NAME_POLICY_PORTABLE,
            signing_key: None,
        }
    }
}

impl fmt::Debug for PackOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PackOptions")
            .field("codec", &self.codec)
            .field("xz_profile", &self.xz_profile)
            .field("compete", &self.compete)
            .field("content_hash", &self.content_hash)
            .field("filters", &self.filters)
            .field("dict_auto", &self.dict_auto)
            .field("isolate", &self.isolate)
            .field("fec", &self.fec)
            .field("name_policy", &self.name_policy)
            .field(
                "signing_key",
                &self
                    .signing_key
                    .as_ref()
                    .map(|key| crate::hexutil::encode(&key.fingerprint())),
            )
            .finish()
    }
}

/// Opt-in packing strategy that keeps [`PackOptions`] source-compatible.
///
/// Every field defaults to the historical behavior (`PackStrategy::default()`
/// produces byte-identical archives to the existing `pack_paths*` functions
/// for the same `PackOptions`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PackStrategy {
    /// Continuously coalesce non-solid file bytes into shared frames described
    /// by ordinary EXTENTS slices (no SOLID table, dictionary brick, or
    /// `dict_ref`). Conflicts with `dict_auto` and `compete`.
    pub coalesce: bool,
    /// Automatically choose per-frame pre-compression filters from a 128 KiB
    /// stratified sample with 2% hysteresis. Conflicts with explicit `filters`
    /// and with `compete`.
    pub auto_filter: bool,
    /// Zstd encoder profile for `0x10` frames (`Fast` = historical L3).
    pub zstd_profile: ZstdProfile,
    /// Optional automatic FEC profile (`Strong` maps to fixed 16,2). Conflicts
    /// with `PackOptions::fec`.
    pub fec_profile: Option<FecProfile>,
}

impl PackStrategy {
    pub(crate) const fn frame_strategy(self) -> FrameStrategy {
        FrameStrategy {
            coalesce: self.coalesce,
            auto_filter: self.auto_filter,
            zstd_profile: self.zstd_profile,
        }
    }
}

/// Summary of a completed [`pack_paths`] operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackSummary {
    /// Final archive length in bytes.
    pub archive_len: u64,
    /// Number of manifest entries (files + directories).
    pub entry_count: usize,
    pub total_bricks: u64,
    pub data_bricks: u64,
    pub manifest_brick: u64,
    pub manifest_brick_count: u32,
    pub logical_input_bytes: u64,
    pub merkle_root: [u8; 32],
    /// Trained dictionary size, when `dict_auto` triggered.
    pub dictionary_bytes: usize,
    /// Reason `dict_auto` fell back, for callers that want to relay it.
    pub dict_auto_fallback: Option<&'static str>,
    /// True when a SignatureBlock was emitted.
    pub signed: bool,
}

struct OwnedEntry {
    path: String,
    kind: u8,
    source_path: Option<PathBuf>,
    size: u64,
    mode: u16,
    mtime_ns: i64,
}

fn path_err(message: &'static str) -> EngineError {
    EngineError::Pakt(PaktError::new(ErrorCode::Path, message))
}

fn metadata_ns(meta: &fs::Metadata) -> i64 {
    meta.modified().map(host::system_time_to_ns).unwrap_or(0)
}

fn archive_component(name: &str, name_policy: u8) -> String {
    if name_policy == NAME_POLICY_PORTABLE {
        normalize_component_nfc(name)
    } else {
        name.to_string()
    }
}

/// Pack input files/directories into a new archive at `out_path`.
///
/// `out_path` must not exist (`E_PATH` otherwise). Output is written to a
/// same-directory temporary file and atomically renamed on success; failed
/// writes leave no temporary file and never touch an existing destination.
///
/// Path traversal rejects symlinks, non-UTF-8 names, empty names, and paths
/// deeper than 256 components or longer than 4096 bytes.
pub fn pack_paths(
    out_path: &Path,
    inputs: &[impl AsRef<Path>],
    secret: Secret<'_>,
    options: &PackOptions,
) -> Result<PackSummary, EngineError> {
    pack_paths_with_control_and_write_options(
        out_path,
        inputs,
        secret,
        options,
        WriteOptions::sequential(),
        crate::control::OperationControl::default(),
    )
}

/// Path-based packing with an explicit [`WriteOptions`] concurrency setting.
pub fn pack_paths_with_write_options(
    out_path: &Path,
    inputs: &[impl AsRef<Path>],
    secret: Secret<'_>,
    options: &PackOptions,
    write_options: WriteOptions,
) -> Result<PackSummary, EngineError> {
    pack_paths_with_control_and_write_options(
        out_path,
        inputs,
        secret,
        options,
        write_options,
        crate::control::OperationControl::default(),
    )
}

/// Path-based packing with optional progress observation and cooperative
/// cancellation (S4).
///
/// Progress uses `phase = Pack` at each streamed read chunk;
/// `processed_bytes` is the number of input bytes fed, `total_bytes` is the
/// sum of declared file sizes and `completed_bricks` is the emitted data-brick
/// count so far (`total_bricks` is `None` until completion). Cancellation is
/// checked before collecting, during dictionary training and at each stream
/// chunk; a cancelled run removes the temporary output and never creates or
/// replaces `out_path`.
pub fn pack_paths_with_control(
    out_path: &Path,
    inputs: &[impl AsRef<Path>],
    secret: Secret<'_>,
    options: &PackOptions,
    control: crate::control::OperationControl<'_>,
) -> Result<PackSummary, EngineError> {
    pack_paths_with_control_and_write_options(
        out_path,
        inputs,
        secret,
        options,
        WriteOptions::sequential(),
        control,
    )
}

/// Path-based packing with both explicit [`WriteOptions`] and S4 control.
pub fn pack_paths_with_control_and_write_options(
    out_path: &Path,
    inputs: &[impl AsRef<Path>],
    secret: Secret<'_>,
    options: &PackOptions,
    write_options: WriteOptions,
    control: crate::control::OperationControl<'_>,
) -> Result<PackSummary, EngineError> {
    pack_paths_with_context(
        out_path,
        inputs,
        secret,
        options,
        write_options,
        crate::control::OperationContext::from_control(control),
    )
}

/// Path-based packing with one extensible [`OperationContext`](crate::OperationContext).
///
/// The context carries optional progress/cancellation control plus an optional
/// [`ExecutionRecorder`](crate::ExecutionRecorder). When a recorder is
/// attached, its [`ExecutionReport`](crate::ExecutionReport) exposes the
/// planned route/reserve/budget and the observed peak in-flight work units
/// after the operation returns (including failed/cancelled runs once the
/// streaming writer has started).
pub fn pack_paths_with_context(
    out_path: &Path,
    inputs: &[impl AsRef<Path>],
    secret: Secret<'_>,
    options: &PackOptions,
    write_options: WriteOptions,
    context: crate::control::OperationContext<'_>,
) -> Result<PackSummary, EngineError> {
    pack_paths_impl(
        out_path,
        inputs,
        secret,
        options,
        write_options,
        context,
        PackStrategy::default(),
    )
}

/// Path-based packing with an explicit opt-in [`PackStrategy`].
///
/// Default `PackStrategy` output is byte-identical to
/// [`pack_paths_with_context`] for the same `PackOptions` and `WriteOptions`.
pub fn pack_paths_with_strategy(
    out_path: &Path,
    inputs: &[impl AsRef<Path>],
    secret: Secret<'_>,
    options: &PackOptions,
    strategy: &PackStrategy,
    write_options: WriteOptions,
    control: crate::control::OperationControl<'_>,
) -> Result<PackSummary, EngineError> {
    pack_paths_with_context_and_strategy(
        out_path,
        inputs,
        secret,
        options,
        strategy,
        write_options,
        crate::control::OperationContext::from_control(control),
    )
}

/// Full-context variant of [`pack_paths_with_strategy`]: combines an explicit
/// [`PackStrategy`] with `OperationContext` (`ExecutionRecorder`, progress and
/// cancellation). Default `PackStrategy` output is byte-identical to
/// [`pack_paths_with_context`].
pub fn pack_paths_with_context_and_strategy(
    out_path: &Path,
    inputs: &[impl AsRef<Path>],
    secret: Secret<'_>,
    options: &PackOptions,
    strategy: &PackStrategy,
    write_options: WriteOptions,
    context: crate::control::OperationContext<'_>,
) -> Result<PackSummary, EngineError> {
    pack_paths_impl(
        out_path,
        inputs,
        secret,
        options,
        write_options,
        context,
        *strategy,
    )
}

/// Path-based packing with an automatic FEC profile.
///
/// `Light` (r=1) and `Balanced` (r=2) divide each contiguous data-brick
/// segment into evenly sized stripes with `k <= 64` and cover the tail stripe
/// as well (segments with fewer than 4 bricks cannot form a PAKT-1 stripe).
/// They also search candidate frame/brick raw targets against a
/// parity-plus-metadata cost model (with an input-size floor and a small
/// compressible-sample guard; dictionary/solid plans keep the historical cap).
/// `Strong` maps to the legacy fixed 16,2 parameters and layout used by bare
/// `--fec` / `--fec=16,2` and does not use adaptive targeting.
///
/// Setting both `options.fec` and a profile is rejected with `E_ARG`.
pub fn pack_paths_with_fec_profile(
    out_path: &Path,
    inputs: &[impl AsRef<Path>],
    secret: Secret<'_>,
    options: &PackOptions,
    fec_profile: FecProfile,
) -> Result<PackSummary, EngineError> {
    pack_paths_impl(
        out_path,
        inputs,
        secret,
        options,
        WriteOptions::sequential(),
        crate::control::OperationContext::new(),
        PackStrategy {
            fec_profile: Some(fec_profile),
            ..PackStrategy::default()
        },
    )
}

/// Full-context variant of [`pack_paths_with_fec_profile`].
pub fn pack_paths_with_context_and_fec_profile(
    out_path: &Path,
    inputs: &[impl AsRef<Path>],
    secret: Secret<'_>,
    options: &PackOptions,
    write_options: WriteOptions,
    context: crate::control::OperationContext<'_>,
    fec_profile: FecProfile,
) -> Result<PackSummary, EngineError> {
    pack_paths_impl(
        out_path,
        inputs,
        secret,
        options,
        write_options,
        context,
        PackStrategy {
            fec_profile: Some(fec_profile),
            ..PackStrategy::default()
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn pack_paths_impl(
    out_path: &Path,
    inputs: &[impl AsRef<Path>],
    secret: Secret<'_>,
    options: &PackOptions,
    write_options: WriteOptions,
    context: crate::control::OperationContext<'_>,
    strategy: PackStrategy,
) -> Result<PackSummary, EngineError> {
    let fec_profile = strategy.fec_profile;
    let frame_strategy = strategy.frame_strategy();
    let control = context.control();
    let recorder = context.recorder();
    use crate::control::ProgressPhase;

    control.check()?;
    write_options.validate()?;
    if inputs.is_empty() {
        return Err(EngineError::arg("at least one input path is required"));
    }
    if matches!(secret, Secret::Identity(_)) {
        return Err(EngineError::arg(
            "recipient identity can only unlock an existing archive",
        ));
    }
    if options.fec.is_some() && fec_profile.is_some() {
        return Err(EngineError::arg(
            "fec profile conflicts with explicit FEC parameters",
        ));
    }
    if frame_strategy.coalesce && options.dict_auto {
        return Err(EngineError::arg("--coalesce conflicts with --dict auto"));
    }
    if frame_strategy.coalesce && options.compete {
        return Err(EngineError::arg("--coalesce conflicts with --compete"));
    }
    if frame_strategy.auto_filter && !options.filters.is_empty() {
        return Err(EngineError::arg(
            "--auto-filter conflicts with explicit --filter",
        ));
    }
    if frame_strategy.auto_filter && options.compete {
        return Err(EngineError::arg("--auto-filter conflicts with --compete"));
    }
    if frame_strategy.zstd_profile != ZstdProfile::Fast && options.codec != M1Codec::Zstd {
        return Err(EngineError::arg(
            "non-fast zstd_profile requires Codec::Zstd",
        ));
    }
    options.codec.validate_pack_mode(options.compete)?;
    if let Some(fec) = options.fec {
        fec.validate()?;
    }
    let mut owned: Vec<OwnedEntry> = Vec::new();
    for input in inputs {
        control.check()?;
        collect_input(input.as_ref(), &mut owned, options.name_policy)?;
    }
    owned.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    let entries: Vec<M1StreamEntry> = owned
        .iter()
        .map(|entry| M1StreamEntry {
            path: entry.path.clone(),
            kind: entry.kind,
            size: entry.size,
            mode: entry.mode,
            mtime_ns: entry.mtime_ns,
        })
        .collect();
    let total_input_bytes: u64 = owned
        .iter()
        .filter(|entry| entry.kind == 1)
        .fold(0u64, |acc, entry| acc.saturating_add(entry.size));
    let codec = options.codec;
    let (mut plan, dict_auto_fallback) =
        match decide_dict_auto(&entries, options.dict_auto, true, options.isolate, codec) {
            None => (M1ArchivePlan::default(), None),
            Some(DictAutoDecision::Fallback(reason)) => (M1ArchivePlan::default(), Some(reason)),
            Some(DictAutoDecision::Trigger(members)) => {
                let mut corpus = Vec::new();
                let mut remaining = DICT_TRAIN_CORPUS_CAP;
                for &idx in &members {
                    control.check()?;
                    if remaining == 0 {
                        break;
                    }
                    let source_path = owned[idx].source_path.as_ref().ok_or_else(|| {
                        EngineError::arg("internal error: eligible entry has no source")
                    })?;
                    let file = fs::File::open(source_path)
                        .map_err(|err| EngineError::io("open dictionary training input", err))?;
                    let mut chunk = Vec::new();
                    file.take(remaining as u64)
                        .read_to_end(&mut chunk)
                        .map_err(|err| EngineError::io("read dictionary training input", err))?;
                    remaining = remaining.saturating_sub(chunk.len());
                    corpus.extend_from_slice(&chunk);
                }
                let dictionary = train_shared_dictionary(&corpus)?;
                (
                    M1ArchivePlan {
                        dictionary: Some(dictionary),
                        solid_members: members,
                        fec: None,
                    },
                    None,
                )
            }
        };
    plan.fec = match (options.fec, fec_profile) {
        (Some(params), None) => Some(params),
        (None, Some(FecProfile::Strong)) => Some(
            FecParams::new(FEC_DEFAULT_K, FEC_DEFAULT_R)
                .map_err(|_| EngineError::arg("invalid default FEC parameters"))?,
        ),
        _ => None,
    };
    let auto_fec_profile = match fec_profile {
        Some(FecProfile::Light) => Some(FecProfile::Light),
        Some(FecProfile::Balanced) => Some(FecProfile::Balanced),
        Some(FecProfile::Strong) | None => None,
    };

    let created_ns = host::now_ns();
    let uuid = host::random_bytes::<16>()?;
    let salt = host::random_bytes::<32>()?;
    let dek = match secret {
        Secret::Plaintext => Zeroizing::new([0u8; 32]),
        Secret::Password(_) | Secret::RecipientPublicKeys(_) => {
            Zeroizing::new(host::random_bytes::<32>()?)
        }
        Secret::Identity(_) => unreachable!("identity secrets rejected above"),
    };
    let mut pack_options = M1PackOptions {
        name_policy: options.name_policy,
        codec,
        xz_profile: options.xz_profile,
        compete: options.compete,
        content_hash: options.content_hash,
        filters: FilterChain::new(&options.filters)
            .map_err(|_| EngineError::arg("invalid filter chain"))?,
        ..M1PackOptions::default()
    };
    if options.compete || matches!(codec, M1Codec::PaktLz | M1Codec::Zstd) {
        pack_options.max_frame_raw = M2_FAST_MAX_FRAME_RAW;
    }
    let dictionary_bytes = plan.dictionary.as_ref().map_or(0, Vec::len);
    let entry_count = entries.len();
    let mut feed_order: Vec<usize> = plan.solid_members.clone();
    feed_order.extend(
        (0..owned.len()).filter(|&idx| owned[idx].kind == 1 && !plan.solid_members.contains(&idx)),
    );
    let base_frame_cap = pack_options.with_effective_frame_cap().max_frame_raw;
    let fec_auto = match auto_fec_profile {
        Some(profile) => {
            let frame_cap = select_adaptive_fec_frame_cap(
                &owned,
                &entries,
                &feed_order,
                &plan,
                &pack_options,
                base_frame_cap,
                profile,
                total_input_bytes,
                frame_strategy.coalesce,
            );
            pack_options.max_frame_raw = frame_cap;
            Some(FecAutoConfig {
                profile,
                segment_bricks: auto_fec_segment_bricks(
                    &entries,
                    &feed_order,
                    &plan,
                    frame_cap,
                    frame_strategy.coalesce,
                ),
            })
        }
        None => None,
    };
    let signed = options.signing_key.is_some();
    let summary = host::write_new_atomic_stream(out_path, None, |file| {
        let mut streaming =
            M1StreamingArchive::new_with_plan_and_write_options_and_recorder_and_fec_auto(
                file,
                &entries,
                &pack_options,
                M1StreamMeta {
                    created_ns,
                    uuid,
                    salt,
                    dek: &dek,
                    secret,
                    signing_key: options.signing_key.as_ref(),
                },
                plan,
                write_options,
                recorder,
                fec_auto,
            )?;
        streaming.set_frame_strategy(frame_strategy)?;
        let mut buf = vec![0u8; STREAM_READ_BUF];
        let mut fed = 0u64;
        for idx in feed_order {
            control.check()?;
            let entry = &owned[idx];
            let source_path = entry
                .source_path
                .as_ref()
                .ok_or_else(|| EngineError::arg("internal error: file entry has no source path"))?;
            let mut input = fs::File::open(source_path)
                .map_err(|err| EngineError::io("open input file", err))?;
            streaming.begin_file(idx)?;
            loop {
                control.check()?;
                let n = input
                    .read(&mut buf)
                    .map_err(|err| EngineError::io("read input file", err))?;
                if n == 0 {
                    break;
                }
                streaming.push_file_chunk(&buf[..n])?;
                fed = fed.saturating_add(n as u64);
                control.emit(
                    ProgressPhase::Pack,
                    streaming.emitted_brick_count(),
                    None,
                    fed,
                    Some(total_input_bytes),
                );
            }
            streaming.end_file()?;
        }
        control.check()?;
        let (_file, stream_summary) = streaming.finish()?;
        Ok(PackSummary {
            archive_len: stream_summary.archive_len,
            entry_count,
            total_bricks: stream_summary.total_bricks,
            data_bricks: stream_summary.data_bricks,
            manifest_brick: stream_summary.manifest_brick,
            manifest_brick_count: stream_summary.manifest_brick_count,
            logical_input_bytes: stream_summary.logical_input_bytes,
            merkle_root: stream_summary.merkle_root,
            dictionary_bytes,
            dict_auto_fallback,
            signed,
        })
    })?;
    Ok(summary)
}

/// Predict the data-brick count of every non-empty FEC segment in stream
/// order for automatic profile striping. The streaming writer emits:
/// - an optional dictionary brick as its own segment when solid members exist
///   (or merged with the non-solid segment otherwise);
/// - one brick per SOLID group frame, as its own segment;
/// - greedily raw-capped bricks for non-solid files, as one segment.
///
/// The prediction drives only stripe-size selection; if a pathological frame
/// overhead flush produces more bricks than predicted, the remaining bricks
/// stay valid but uncovered instead of corrupting the FEC table.
fn auto_fec_segment_bricks(
    entries: &[M1StreamEntry],
    feed_order: &[usize],
    plan: &M1ArchivePlan,
    max_frame_raw: u32,
    coalesce: bool,
) -> Vec<u64> {
    let max_raw = u64::from(max_frame_raw);
    if max_raw == 0 {
        return Vec::new();
    }
    let mut solid_bricks = 0u64;
    let mut solid_frame_raw = 0u64;
    for &idx in &plan.solid_members {
        let size = entries.get(idx).map_or(0, |entry| entry.size);
        if solid_frame_raw > 0 && solid_frame_raw.saturating_add(size) > max_raw {
            solid_bricks = solid_bricks.saturating_add(1);
            solid_frame_raw = 0;
        }
        solid_frame_raw = solid_frame_raw.saturating_add(size);
    }
    if solid_frame_raw > 0 {
        solid_bricks = solid_bricks.saturating_add(1);
    }

    let mut file_bricks = 0u64;
    let mut brick_raw = 0u64;
    if coalesce {
        let mut non_solid_bytes = 0u64;
        for &idx in feed_order {
            let Some(entry) = entries.get(idx) else {
                continue;
            };
            if entry.kind != 1 || plan.solid_members.binary_search(&idx).is_ok() {
                continue;
            }
            non_solid_bytes = non_solid_bytes.saturating_add(entry.size);
        }
        // Coalesced frames cut continuously at max_raw, so every full frame
        // occupies one brick and only the tail frame is partial.
        file_bricks = non_solid_bytes.div_ceil(max_raw);
    } else {
        for &idx in feed_order {
            let Some(entry) = entries.get(idx) else {
                continue;
            };
            if entry.kind != 1 || plan.solid_members.binary_search(&idx).is_ok() {
                continue;
            }
            let mut remaining = entry.size;
            while remaining > 0 {
                let frame = remaining.min(max_raw);
                if brick_raw > 0 && brick_raw.saturating_add(frame) > max_raw {
                    file_bricks = file_bricks.saturating_add(1);
                    brick_raw = 0;
                }
                brick_raw = brick_raw.saturating_add(frame);
                remaining -= frame;
            }
        }
        if brick_raw > 0 {
            file_bricks = file_bricks.saturating_add(1);
        }
    }

    let mut segments = Vec::new();
    if plan.dictionary.is_some() {
        if solid_bricks > 0 {
            segments.push(1);
            segments.push(solid_bricks);
            if file_bricks > 0 {
                segments.push(file_bricks);
            }
        } else {
            segments.push(1u64.saturating_add(file_bricks));
        }
    } else if file_bricks > 0 {
        segments.push(file_bricks);
    }
    segments
}

/// Minimum adaptive frame/brick target for a given logical input size. Large
/// archives keep a coarse floor to bound brick count and metadata growth;
/// smaller archives may go down to 256 KiB so files near the 4-brick FEC
/// boundary can become strippable.
fn adaptive_min_frame_raw(total_input_bytes: u64) -> u32 {
    const MIB: u64 = 1024 * 1024;
    if total_input_bytes >= 256 * MIB {
        1536 * 1024
    } else if total_input_bytes >= 64 * MIB {
        1024 * 1024
    } else if total_input_bytes >= 16 * MIB {
        512 * 1024
    } else {
        256 * 1024
    }
}

/// Rank a candidate frame/brick cap by upper-bound parity bytes plus
/// conservative metadata growth. Returns `(stripe_count, cost)`.
fn adaptive_fec_cost(segments: &[u64], parity_count: u16, frame_cap: u32) -> (u64, u128) {
    let mut stripes = 0u64;
    let mut total_bricks = 0u64;
    let mut parity_bytes = 0u128;
    for &bricks in segments {
        total_bricks = total_bricks.saturating_add(bricks);
        if bricks < 4 {
            continue;
        }
        let q = bricks.div_ceil(64);
        stripes = stripes.saturating_add(q);
        parity_bytes = parity_bytes
            .saturating_add(u128::from(parity_count) * u128::from(q) * u128::from(frame_cap));
    }
    let metadata = u128::from(total_bricks.saturating_mul(ADAPTIVE_FEC_BRICK_COST_BYTES))
        .saturating_add(u128::from(
            stripes.saturating_mul(ADAPTIVE_FEC_STRIPE_COST_BYTES),
        ));
    (stripes, parity_bytes.saturating_add(metadata))
}

/// Choose the best candidate frame/brick raw target for `light`/`balanced`
/// FEC using only size/brick-count prediction. Candidates are evaluated from
/// largest to smallest, so equal estimated costs keep the coarser target.
fn choose_adaptive_fec_frame_cap(
    entries: &[M1StreamEntry],
    feed_order: &[usize],
    plan: &M1ArchivePlan,
    base_cap: u32,
    parity_count: u16,
    total_input_bytes: u64,
    coalesce: bool,
) -> u32 {
    if base_cap == 0 {
        return base_cap;
    }
    let min_cap = adaptive_min_frame_raw(total_input_bytes).min(base_cap);
    let mut candidates = Vec::with_capacity(ADAPTIVE_FEC_CANDIDATE_KIB.len() + 1);
    candidates.push(base_cap);
    for &kib in ADAPTIVE_FEC_CANDIDATE_KIB {
        let cap = kib.saturating_mul(1024);
        if cap <= base_cap && cap >= min_cap {
            candidates.push(cap);
        }
    }
    candidates.sort_unstable_by(|a, b| b.cmp(a));
    candidates.dedup();

    let mut best: Option<(u32, u128)> = None;
    for cap in candidates {
        let segments = auto_fec_segment_bricks(entries, feed_order, plan, cap, coalesce);
        let (stripes, cost) = adaptive_fec_cost(&segments, parity_count, cap);
        if stripes == 0 {
            continue;
        }
        if best.is_none_or(|(_, best_cost)| cost < best_cost) {
            best = Some((cap, cost));
        }
    }
    best.map_or(base_cap, |(cap, _)| cap)
}

/// Sample up to four large files (> chosen cap) and test whether a 64 KiB
/// middle chunk compresses under the configured codec/compete/filter policy.
/// Returning `true` makes adaptive packing keep the historical frame cap so
/// splitting frames never silently trades compression ratio for FEC parity.
fn sample_frames_compressible(
    owned: &[OwnedEntry],
    chosen_cap: u32,
    pack_options: &M1PackOptions,
) -> bool {
    let mut candidates: Vec<&OwnedEntry> = owned
        .iter()
        .filter(|entry| {
            entry.kind == 1 && entry.size > u64::from(chosen_cap) && entry.source_path.is_some()
        })
        .collect();
    if candidates.is_empty() {
        return false;
    }
    candidates.sort_by(|a, b| {
        b.size
            .cmp(&a.size)
            .then_with(|| a.path.as_bytes().cmp(b.path.as_bytes()))
    });
    let mut picks = Vec::with_capacity(ADAPTIVE_FEC_SAMPLE_FILES);
    if candidates.len() <= ADAPTIVE_FEC_SAMPLE_FILES {
        picks.extend(0..candidates.len());
    } else {
        let last = candidates.len() - 1;
        for slot in 0..ADAPTIVE_FEC_SAMPLE_FILES {
            picks.push(last * slot / (ADAPTIVE_FEC_SAMPLE_FILES - 1));
        }
        picks.sort_unstable();
        picks.dedup();
    }

    let Ok(store_len) = crate::codec_policy::store_frame_encoded_len(ADAPTIVE_FEC_SAMPLE_BYTES)
    else {
        return true;
    };
    let mut probe_options = *pack_options;
    probe_options.max_frame_raw = ADAPTIVE_FEC_SAMPLE_BYTES as u32;
    for idx in picks {
        let entry = candidates[idx];
        let Some(path) = entry.source_path.as_ref() else {
            continue;
        };
        let Ok(mut file) = fs::File::open(path) else {
            return true;
        };
        let offset = (entry.size - ADAPTIVE_FEC_SAMPLE_BYTES as u64) / 2;
        if file.seek(SeekFrom::Start(offset)).is_err() {
            return true;
        }
        let mut sample = vec![0u8; ADAPTIVE_FEC_SAMPLE_BYTES];
        if file.read_exact(&mut sample).is_err() {
            return true;
        }
        let Ok(frame) = crate::codec_policy::encode_data_frame(
            &probe_options,
            &sample,
            None,
            0,
            2 * 1024 * 1024,
        ) else {
            return true;
        };
        if frame.len() < store_len {
            return true;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn select_adaptive_fec_frame_cap(
    owned: &[OwnedEntry],
    entries: &[M1StreamEntry],
    feed_order: &[usize],
    plan: &M1ArchivePlan,
    pack_options: &M1PackOptions,
    base_cap: u32,
    profile: FecProfile,
    total_input_bytes: u64,
    coalesce: bool,
) -> u32 {
    let Some(parity_count) = profile.auto_parity_count() else {
        return base_cap;
    };
    // Keep dictionary/solid plans on the historical frame cap: changing the
    // solid frame size would alter dictionary-assisted compression behavior.
    if plan.dictionary.is_some() {
        return base_cap;
    }
    let chosen = choose_adaptive_fec_frame_cap(
        entries,
        feed_order,
        plan,
        base_cap,
        parity_count,
        total_input_bytes,
        coalesce,
    );
    if chosen >= base_cap {
        return base_cap;
    }
    if matches!(pack_options.codec, M1Codec::Store) && !pack_options.compete {
        return chosen;
    }
    if sample_frames_compressible(owned, chosen, pack_options) {
        return base_cap;
    }
    chosen
}

fn collect_input(
    input: &Path,
    owned: &mut Vec<OwnedEntry>,
    name_policy: u8,
) -> Result<(), EngineError> {
    let meta = fs::symlink_metadata(input).map_err(|err| EngineError::io("stat input", err))?;
    if meta.file_type().is_symlink() {
        return Err(path_err("input path must not be a symlink"));
    }
    let raw_name = input
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| path_err("input name is not valid UTF-8"))?;
    if raw_name.is_empty() {
        return Err(path_err("input name is empty"));
    }
    let name = archive_component(raw_name, name_policy);
    if meta.is_file() {
        collect_file(input, &meta, &name, owned)
    } else if meta.is_dir() {
        collect_dir(input, &name, 1, owned, name_policy)
    } else {
        Err(path_err("input path is not a regular file or directory"))
    }
}

fn collect_dir(
    dir: &Path,
    archive_path: &str,
    depth: usize,
    owned: &mut Vec<OwnedEntry>,
    name_policy: u8,
) -> Result<(), EngineError> {
    if depth > MAX_WALK_DEPTH {
        return Err(path_err("path depth exceeds 256"));
    }
    if archive_path.len() > MAX_ARCHIVE_PATH_LEN {
        return Err(path_err("archive path exceeds 4096 bytes"));
    }
    let meta =
        fs::symlink_metadata(dir).map_err(|err| EngineError::io("stat input directory", err))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(path_err("input directory entry is not a directory"));
    }
    owned.push(OwnedEntry {
        path: archive_path.to_string(),
        kind: 2,
        source_path: None,
        size: 0,
        mode: M1_DIR_MODE,
        mtime_ns: metadata_ns(&meta),
    });

    let mut children: Vec<(String, PathBuf)> = Vec::new();
    let iter = fs::read_dir(dir).map_err(|err| EngineError::io("read input directory", err))?;
    for entry in iter {
        let entry = entry.map_err(|err| EngineError::io("read input directory entry", err))?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| path_err("input file name is not valid UTF-8"))?;
        children.push((name, entry.path()));
    }
    children.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    for (raw_name, child_path) in children {
        let name = archive_component(&raw_name, name_policy);
        let child_archive = format!("{archive_path}/{name}");
        if child_archive.len() > MAX_ARCHIVE_PATH_LEN {
            return Err(path_err("archive path exceeds 4096 bytes"));
        }
        let child_meta = fs::symlink_metadata(&child_path)
            .map_err(|err| EngineError::io("stat input entry", err))?;
        if child_meta.file_type().is_symlink() {
            return Err(path_err("input tree must not contain symlinks"));
        }
        if child_meta.is_dir() {
            collect_dir(&child_path, &child_archive, depth + 1, owned, name_policy)?;
        } else if child_meta.is_file() {
            collect_file(&child_path, &child_meta, &child_archive, owned)?;
        } else {
            return Err(path_err("input tree contains a non-regular file"));
        }
    }
    Ok(())
}

fn collect_file(
    path: &Path,
    meta: &fs::Metadata,
    archive_path: &str,
    owned: &mut Vec<OwnedEntry>,
) -> Result<(), EngineError> {
    if archive_path.len() > MAX_ARCHIVE_PATH_LEN {
        return Err(path_err("archive path exceeds 4096 bytes"));
    }
    owned.push(OwnedEntry {
        path: archive_path.to_string(),
        kind: 1,
        source_path: Some(path.to_path_buf()),
        size: meta.len(),
        mode: M1_FILE_MODE,
        mtime_ns: metadata_ns(meta),
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pakt_spec::name_policy::NAME_POLICY_LOOSE;

    #[test]
    fn default_pack_options_use_store_and_content_hash() {
        let options = PackOptions::default();
        assert!(matches!(options.codec, M1Codec::Store));
        assert!(options.content_hash);
        assert_eq!(options.name_policy, NAME_POLICY_PORTABLE);
        assert!(options.signing_key.is_none());
        assert!(!format!("{options:?}").contains("signing_key: Some"));
    }

    #[test]
    fn pack_options_debug_redacts_signing_key() {
        let key = SigningKeyPair::generate().unwrap();
        let options = PackOptions {
            signing_key: Some(key),
            ..PackOptions::default()
        };
        let text = format!("{options:?}");
        assert!(text.contains("signing_key: Some("));
        assert!(!text.contains("SigningKeyPair"));
    }

    #[test]
    fn loose_name_policy_preserves_raw_component() {
        let decomposed = "e\u{0301}";
        assert_eq!(archive_component(decomposed, NAME_POLICY_LOOSE), decomposed);
        assert_eq!(
            archive_component(decomposed, NAME_POLICY_PORTABLE),
            "\u{00e9}"
        );
    }
}
