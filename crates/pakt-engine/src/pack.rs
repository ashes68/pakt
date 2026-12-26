//! Write-side library entry point: collect input paths and produce a PAKT-1
//! archive through the streaming writer and two-phase atomic output.

use crate::archive::{M1PackOptions, Secret, M1_DIR_MODE, M1_FILE_MODE, M2_FAST_MAX_FRAME_RAW};
use crate::codec::{M1Codec, XzProfile};
use crate::error::EngineError;
use crate::fec_writer::FecParams;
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
use std::io::Read;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const MAX_ARCHIVE_PATH_LEN: usize = 4096;
const MAX_WALK_DEPTH: usize = 256;
const STREAM_READ_BUF: usize = 1024 * 1024;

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
    plan.fec = options.fec;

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
    let signed = options.signing_key.is_some();
    let summary = host::write_new_atomic_stream(out_path, None, |file| {
        let mut streaming = M1StreamingArchive::new_with_plan_and_write_options_and_recorder(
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
        )?;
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
