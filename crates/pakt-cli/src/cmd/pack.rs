//! `pakt pack -o out.pakt (--plaintext | -p PASS | --password-file F) INPUT...`
//!
//! M1-S5: metadata is walked first, then file bytes are streamed into a
//! two-phase temporary output; the CLI no longer buffers a whole archive (or
//! all input files) in memory and no longer enforces the M1-S2 32 MiB cap.

use crate::archive::{M1PackOptions, Secret, M1_DIR_MODE, M1_FILE_MODE, M2_FAST_MAX_FRAME_RAW};
use crate::cmd::{read_signing_key, resolve_secret, set_once};
use crate::codec::M1Codec;
use crate::error::CliError;
use crate::fec_writer::{FecParams, FEC_DEFAULT_K, FEC_DEFAULT_R};
use crate::fsutil::{now_ns, random_bytes, system_time_to_ns, write_new_atomic_stream};
use crate::stream::{
    decide_dict_auto, train_shared_dictionary, DictAutoDecision, M1ArchivePlan, M1StreamEntry,
    M1StreamMeta, M1StreamingArchive, DICT_TRAIN_CORPUS_CAP,
};
use pakt_spec::consts::{
    FILTER_ID_BCJ_ARM64, FILTER_ID_BCJ_X86, FILTER_ID_DELTA, FILTER_ID_NONE, FILTER_ID_SHUFFLE,
    MAX_FILTER_CHAIN,
};
use pakt_spec::error::{ErrorCode, PaktError};
use pakt_spec::frame::{FilterChain, FilterSpec};
use pakt_spec::name_policy::{normalize_component_nfc, NAME_POLICY_LOOSE, NAME_POLICY_PORTABLE};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const USAGE: &str = "usage: pakt pack -o out.pakt (--plaintext | -p PASS | --password-file F | --recipient pakt1... [--recipient ...]) [--sign-key FILE] [--loose-names] [--codec <store|paktlz|zstd|xz>] [--compete] [--content-hash | --no-content-hash] [--filter <none|delta:0-3|shuffle:1-4|bcj-x86|bcj-arm64> ...] [--dict auto] [--isolate] [--dedupe] [--fec | --fec=K,R] INPUT...\nnote: --sign-key FILE emits an M3-S1 dual-algorithm SignatureBlock (Ed25519 + ML-DSA-65); --loose-names writes name_policy=0 (不承诺跨平台、Windows 默认拒绝解压); without --compete, --codec defaults to paktlz FAST (4 MiB frames, 8 MiB window); use --codec store for no compression; with --compete the codec is selected per data frame; --content-hash is the default and --no-content-hash opts out; --filter may repeat up to 8 in frame-header order; --dict auto trains a shared dictionary and one solid group when >=64 small files, >=1 MiB eligible data and >=30% of manifest entries (paktlz/zstd only; otherwise one-line fallback); --isolate disables shared dictionary, solid groups and dedupe and conflicts with --dedupe; --dedupe is accepted as a no-op in M2; --fec enables Reed-Solomon FEC (bare --fec = 16,2; --fec=K,R requires k in 4..=64, r in 1..=8, k+r<=255; at least one complete stripe is required)";
const MAX_ARCHIVE_PATH_LEN: usize = 4096;
const MAX_WALK_DEPTH: usize = 256;
const STREAM_READ_BUF: usize = 1024 * 1024;

struct OwnedEntry {
    path: String,
    kind: u8,
    source_path: Option<PathBuf>,
    size: u64,
    mode: u16,
    mtime_ns: i64,
}

pub fn run(args: &[String]) -> Result<(), CliError> {
    let mut output: Option<String> = None;
    let mut plaintext = false;
    let mut loose_names = false;
    let mut codec: Option<M1Codec> = None;
    let mut compete = false;
    let mut content_hash: Option<bool> = None;
    let mut password: Option<String> = None;
    let mut password_file: Option<String> = None;
    let mut recipients: Vec<String> = Vec::new();
    let mut filters: Vec<FilterSpec> = Vec::new();
    let mut dict_auto = false;
    let mut isolate = false;
    let mut dedupe = false;
    let mut sign_key: Option<String> = None;
    let mut fec: Option<FecParams> = None;
    let mut positionals: Vec<String> = Vec::new();
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        match arg.as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(());
            }
            "-o" | "--output" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| CliError::arg("missing value for --output"))?;
                set_once(&mut output, value.clone(), "--output")?;
            }
            "--plaintext" => {
                if plaintext {
                    return Err(CliError::arg("duplicate option --plaintext"));
                }
                plaintext = true;
            }
            "--loose-names" => {
                if loose_names {
                    return Err(CliError::arg("duplicate option --loose-names"));
                }
                loose_names = true;
            }
            "--codec" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| CliError::arg("missing value for --codec"))?;
                if codec.is_some() {
                    return Err(CliError::arg("duplicate option --codec"));
                }
                codec = Some(M1Codec::parse_cli(value).ok_or_else(|| {
                    CliError::arg("invalid --codec (expected store, paktlz, zstd or xz)")
                })?);
            }
            "--compete" => {
                if compete {
                    return Err(CliError::arg("duplicate option --compete"));
                }
                compete = true;
            }
            "--content-hash" => {
                if content_hash == Some(true) {
                    return Err(CliError::arg("duplicate option --content-hash"));
                }
                if content_hash == Some(false) {
                    return Err(CliError::arg(
                        "--content-hash conflicts with --no-content-hash",
                    ));
                }
                content_hash = Some(true);
            }
            "--no-content-hash" => {
                if content_hash == Some(false) {
                    return Err(CliError::arg("duplicate option --no-content-hash"));
                }
                if content_hash == Some(true) {
                    return Err(CliError::arg(
                        "--no-content-hash conflicts with --content-hash",
                    ));
                }
                content_hash = Some(false);
            }
            "-p" | "--password" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| CliError::arg("missing value for --password"))?;
                set_once(&mut password, value.clone(), "--password")?;
            }
            "--password-file" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| CliError::arg("missing value for --password-file"))?;
                set_once(&mut password_file, value.clone(), "--password-file")?;
            }
            "--recipient" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| CliError::arg("missing value for --recipient"))?;
                recipients.push(value.clone());
            }
            "--filter" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| CliError::arg("missing value for --filter"))?;
                if filters.len() >= MAX_FILTER_CHAIN {
                    return Err(CliError::arg("at most 8 --filter options are allowed"));
                }
                filters.push(parse_filter_arg(value)?);
            }
            "--dict" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| CliError::arg("missing value for --dict"))?;
                if value != "auto" {
                    return Err(CliError::arg("invalid --dict (expected auto)"));
                }
                if dict_auto {
                    return Err(CliError::arg("duplicate option --dict"));
                }
                dict_auto = true;
            }
            "--isolate" => {
                if isolate {
                    return Err(CliError::arg("duplicate option --isolate"));
                }
                isolate = true;
            }
            "--dedupe" => {
                if dedupe {
                    return Err(CliError::arg("duplicate option --dedupe"));
                }
                dedupe = true;
            }
            "--sign-key" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| CliError::arg("missing value for --sign-key"))?;
                set_once(&mut sign_key, value.clone(), "--sign-key")?;
            }
            "--fec" => {
                if fec.is_some() {
                    return Err(CliError::arg("duplicate option --fec"));
                }
                fec = Some(
                    FecParams::new(FEC_DEFAULT_K, FEC_DEFAULT_R)
                        .map_err(|_| CliError::arg("invalid default --fec parameters"))?,
                );
            }
            other if other.starts_with("--fec=") => {
                if fec.is_some() {
                    return Err(CliError::arg("duplicate option --fec"));
                }
                fec = Some(parse_fec_arg(&other["--fec=".len()..])?);
            }
            other if other.starts_with('-') => {
                return Err(CliError::arg(format!("unknown option {other}")));
            }
            other => positionals.push(other.to_string()),
        }
        i += 1;
    }
    if positionals.is_empty() {
        return Err(CliError::arg(USAGE));
    }
    let output = output.ok_or_else(|| CliError::arg("missing -o/--output"))?;
    if isolate && dedupe {
        return Err(CliError::arg("--isolate conflicts with --dedupe"));
    }
    let secret = resolve_secret(plaintext, password, password_file, None, &recipients)?;
    let signing_key = match sign_key.as_deref() {
        Some(path) => Some(read_signing_key(path)?),
        None => None,
    };
    let name_policy = if loose_names {
        NAME_POLICY_LOOSE
    } else {
        NAME_POLICY_PORTABLE
    };

    let mut owned: Vec<OwnedEntry> = Vec::new();
    for input in &positionals {
        collect_input(Path::new(input), &mut owned, name_policy)?;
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
    // E-M3-01.2: change only the ordinary CLI default. An omitted codec
    // in competition mode keeps the previous dictionary eligibility/behavior.
    let codec = codec.unwrap_or(if compete {
        M1Codec::Store
    } else {
        M1Codec::PaktLz
    });
    let mut plan = match decide_dict_auto(&entries, dict_auto, true, isolate, codec) {
        None => M1ArchivePlan::default(),
        Some(DictAutoDecision::Fallback(reason)) => {
            eprintln!("--dict auto fallback: {reason}");
            M1ArchivePlan::default()
        }
        Some(DictAutoDecision::Trigger(members)) => {
            let mut corpus = Vec::new();
            let mut remaining = DICT_TRAIN_CORPUS_CAP;
            for &idx in &members {
                if remaining == 0 {
                    break;
                }
                let source_path = owned[idx]
                    .source_path
                    .as_ref()
                    .ok_or_else(|| CliError::arg("internal error: eligible entry has no source"))?;
                let file = fs::File::open(source_path)
                    .map_err(|e| CliError::io("open dictionary training input", e))?;
                let mut chunk = Vec::new();
                file.take(remaining as u64)
                    .read_to_end(&mut chunk)
                    .map_err(|e| CliError::io("read dictionary training input", e))?;
                remaining = remaining.saturating_sub(chunk.len());
                corpus.extend_from_slice(&chunk);
            }
            let dictionary = train_shared_dictionary(&corpus).map_err(CliError::pakt)?;
            M1ArchivePlan {
                dictionary: Some(dictionary),
                solid_members: members,
                fec: None,
            }
        }
    };
    plan.fec = fec;

    let created_ns = now_ns();
    let uuid = random_bytes::<16>()?;
    let salt = random_bytes::<32>()?;
    let dek = match secret.as_secret() {
        Secret::Plaintext => Zeroizing::new([0u8; 32]),
        Secret::Password(_) | Secret::RecipientPublicKeys(_) => {
            Zeroizing::new(random_bytes::<32>()?)
        }
        Secret::Identity(_) => {
            return Err(CliError::arg(
                "recipient identity can only unlock an existing archive",
            ));
        }
    };
    let mut options = M1PackOptions {
        name_policy,
        codec,
        compete,
        content_hash: content_hash.unwrap_or(true),
        filters: FilterChain::new(&filters).map_err(|_| CliError::arg("invalid --filter chain"))?,
        ..M1PackOptions::default()
    };
    if !compete && matches!(codec, M1Codec::PaktLz | M1Codec::Zstd) {
        options.max_frame_raw = M2_FAST_MAX_FRAME_RAW;
    }
    let entry_count = entries.len();
    let out_path = Path::new(&output);
    let mut feed_order: Vec<usize> = plan.solid_members.clone();
    feed_order.extend(
        (0..owned.len()).filter(|&idx| owned[idx].kind == 1 && !plan.solid_members.contains(&idx)),
    );
    let summary = write_new_atomic_stream(out_path, None, |file| {
        let mut streaming = M1StreamingArchive::new_with_plan(
            file,
            &entries,
            &options,
            M1StreamMeta {
                created_ns,
                uuid,
                salt,
                dek: &dek,
                secret: secret.as_secret(),
                signing_key: signing_key.as_ref(),
            },
            plan,
        )?;
        let mut buf = vec![0u8; STREAM_READ_BUF];
        for idx in feed_order {
            let entry = &owned[idx];
            let source_path = entry
                .source_path
                .as_ref()
                .ok_or_else(|| CliError::arg("internal error: file entry has no source path"))?;
            let mut input =
                fs::File::open(source_path).map_err(|e| CliError::io("open input file", e))?;
            streaming.begin_file(idx)?;
            loop {
                let n = input
                    .read(&mut buf)
                    .map_err(|e| CliError::io("read input file", e))?;
                if n == 0 {
                    break;
                }
                streaming.push_file_chunk(&buf[..n])?;
            }
            streaming.end_file()?;
        }
        let (_file, summary) = streaming.finish()?;
        Ok(summary)
    })?;
    println!(
        "packed {} ({} entries, {} bytes)",
        out_path.display(),
        entry_count,
        summary.archive_len
    );
    Ok(())
}

fn parse_fec_arg(value: &str) -> Result<FecParams, CliError> {
    let invalid = || {
        CliError::arg(
            "invalid --fec=K,R (expected decimal K,R with k in 4..=64, r in 1..=8, k+r<=255)",
        )
    };
    let mut parts = value.split(',');
    let k_text = parts.next().ok_or_else(invalid)?;
    let r_text = parts.next().ok_or_else(invalid)?;
    if parts.next().is_some() {
        return Err(invalid());
    }
    if k_text.is_empty()
        || r_text.is_empty()
        || !k_text.bytes().all(|b| b.is_ascii_digit())
        || !r_text.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(invalid());
    }
    let k = k_text.parse::<u16>().map_err(|_| invalid())?;
    let r = r_text.parse::<u16>().map_err(|_| invalid())?;
    FecParams::new(k, r).map_err(|_| invalid())
}

fn parse_filter_arg(value: &str) -> Result<FilterSpec, CliError> {
    let spec = match value {
        "none" => FilterSpec {
            id: FILTER_ID_NONE,
            param: 0,
        },
        "bcj-x86" => FilterSpec {
            id: FILTER_ID_BCJ_X86,
            param: 0,
        },
        "bcj-arm64" => FilterSpec {
            id: FILTER_ID_BCJ_ARM64,
            param: 0,
        },
        other => {
            if let Some(raw) = other.strip_prefix("delta:") {
                let param = raw.parse::<u8>().map_err(|_| {
                    CliError::arg("invalid --filter delta parameter (expected 0..3)")
                })?;
                if param > 3 {
                    return Err(CliError::arg(
                        "invalid --filter delta parameter (expected 0..3)",
                    ));
                }
                FilterSpec {
                    id: FILTER_ID_DELTA,
                    param,
                }
            } else if let Some(raw) = other.strip_prefix("shuffle:") {
                let param = raw.parse::<u8>().map_err(|_| {
                    CliError::arg("invalid --filter shuffle parameter (expected 1..4)")
                })?;
                if !(1..=4).contains(&param) {
                    return Err(CliError::arg(
                        "invalid --filter shuffle parameter (expected 1..4)",
                    ));
                }
                FilterSpec {
                    id: FILTER_ID_SHUFFLE,
                    param,
                }
            } else {
                return Err(CliError::arg(
                    "invalid --filter (expected none, delta:0-3, shuffle:1-4, bcj-x86 or bcj-arm64)",
                ));
            }
        }
    };
    spec.validate()
        .map_err(|_| CliError::arg("invalid --filter"))?;
    Ok(spec)
}

fn path_err(message: &'static str) -> CliError {
    CliError::pakt(PaktError::new(ErrorCode::Path, message))
}

fn metadata_ns(meta: &fs::Metadata) -> i64 {
    meta.modified().map(system_time_to_ns).unwrap_or(0)
}

fn archive_component(name: &str, name_policy: u8) -> String {
    if name_policy == NAME_POLICY_PORTABLE {
        normalize_component_nfc(name)
    } else {
        name.to_string()
    }
}

fn collect_input(
    input: &Path,
    owned: &mut Vec<OwnedEntry>,
    name_policy: u8,
) -> Result<(), CliError> {
    let meta = fs::symlink_metadata(input).map_err(|e| CliError::io("stat input", e))?;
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
) -> Result<(), CliError> {
    if depth > MAX_WALK_DEPTH {
        return Err(path_err("path depth exceeds 256"));
    }
    if archive_path.len() > MAX_ARCHIVE_PATH_LEN {
        return Err(path_err("archive path exceeds 4096 bytes"));
    }
    let meta = fs::symlink_metadata(dir).map_err(|e| CliError::io("stat input directory", e))?;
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
    let iter = fs::read_dir(dir).map_err(|e| CliError::io("read input directory", e))?;
    for entry in iter {
        let entry = entry.map_err(|e| CliError::io("read input directory entry", e))?;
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
        let child_meta =
            fs::symlink_metadata(&child_path).map_err(|e| CliError::io("stat input entry", e))?;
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
) -> Result<(), CliError> {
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
