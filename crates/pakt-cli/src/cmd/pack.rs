//! `pakt pack -o out.pakt (--plaintext | -p PASS | --password-file F) INPUT...`
//!
//! CLI thin shell: argument parsing, CLI-specific defaults and terminal
//! output only. Input walking, dictionary planning, the streaming writer and
//! atomic output publication live in `pakt_engine::pack_paths`.

use crate::cmd::{parse_write_options, resolve_secret, set_once};
use crate::error::CliError;
use crate::progress::{set_progress_mode, ProgressMode, ProgressReporter};
use pakt_engine::{
    pack_paths_with_strategy, read_signing_key, CancelToken, Codec, FecParams, FecProfile,
    FilterSpec, PackOptions, PackStrategy, XzProfile, ZstdProfile, FEC_DEFAULT_K, FEC_DEFAULT_R,
    NAME_POLICY_LOOSE, NAME_POLICY_PORTABLE,
};
use pakt_spec::consts::{
    FILTER_ID_BCJ_ARM64, FILTER_ID_BCJ_X86, FILTER_ID_DELTA, FILTER_ID_NONE, FILTER_ID_SHUFFLE,
    MAX_FILTER_CHAIN,
};
use std::path::Path;

const USAGE: &str = "usage: pakt pack -o out.pakt (--plaintext | -p PASS | --password-file F | --recipient pakt1... [--recipient ...]) [--sign-key FILE] [--loose-names] [--codec <store|paktlz|zstd|xz>] [--xz-profile <max|balanced|fast>] [--zstd-profile <fast|balanced|max>] [--coalesce] [--auto-filter] [--compete] [--threads N] [--content-hash | --no-content-hash] [--filter <none|delta:0-3|shuffle:1-4|bcj-x86|bcj-arm64> ...] [--dict auto] [--isolate] [--dedupe] [--fec | --fec=K,R | --fec-profile <light|balanced|strong>] [--progress | --no-progress] INPUT...\nnote: --sign-key FILE emits an M3-S1 dual-algorithm SignatureBlock (Ed25519 + ML-DSA-65); --loose-names writes name_policy=0 (不承诺跨平台、Windows 默认拒绝解压); --threads N uses up to N ordered frame-encoding workers within a bounded memory window (omitted or 1 keeps the original single-thread path; pure STORE parallelizes brick sealing/authentication instead of frame encoding; output is byte-identical for a fixed manifest/metadata); without --compete, --codec defaults to paktlz FAST (4 MiB frames, 8 MiB window; data frames >64 KiB probe 64 KiB and fall back to STORE when PaktLZ is not smaller, <=64 KiB frames unchanged); explicit --codec xz applies the same >64 KiB 64 KiB probe and STORE fallback (full XZ kept only when its complete frame is strictly smaller than STORE; <=64 KiB frames unchanged); use --codec store for no compression; with --compete the codec is selected per 4 MiB data frame; >64 KiB frames compare a 64 KiB sample and are written as STORE without whole-frame candidate encodes when no non-STORE candidate beats the STORE sample frame; --xz-profile selects the standard XZ encoder search effort for --codec xz or the XZ candidate under --compete (max=history preset 6 default (Normal BT4), balanced=Normal HC4 nice_len 32, fast=preset 1 (Fast HC4); all emit the same 0x11 XZ stream and remain readable); --content-hash is the default and --no-content-hash opts out; --filter may repeat up to 8 in frame-header order; --dict auto trains a shared dictionary and one solid group when >=64 small files, >=1 MiB eligible data and >=30% of manifest entries (paktlz/zstd only; otherwise one-line fallback); --isolate disables shared dictionary, solid groups and dedupe and conflicts with --dedupe; --dedupe is accepted as a no-op in M2; --fec enables Reed-Solomon FEC (bare --fec = 16,2; --fec=K,R requires k in 4..=64, r in 1..=8, k+r<=255; at least one complete stripe is required; fixed stripes leave trailing bricks uncovered); --fec-profile light|balanced auto-splits each contiguous data-brick segment into evenly sized stripes with k<=64, parity r=1 for light and r=2 for balanced, covering tail bricks (segments with fewer than 4 bricks cannot form a stripe), and adaptively selects a smaller frame/brick target when predicted parity savings outweigh metadata growth (compressible large-file samples and dictionary/solid plans keep the historical cap); --fec-profile strong is equivalent to fixed 16,2; --fec and --fec-profile are mutually exclusive; --coalesce packs non-solid file bytes continuously into shared frames via ordinary EXTENTS slices (better ratio across small/mixed files and no SOLID table; random single-file reads must decode the containing frame; full extraction commits files and emits Extract progress in member order; conflicts with --compete and --dict auto); --auto-filter picks per-frame filters (bcj-x86/delta/shuffle) from a 128 KiB stratified sample with 2% hysteresis (conflicts with explicit --filter and --compete); --zstd-profile fast|balanced|max selects Zstd level 3/7/13 for --codec zstd (default fast keeps historical bytes)";

pub fn run(args: &[String]) -> Result<(), CliError> {
    run_with_cancel(args, &CancelToken::new())
}

pub fn run_with_cancel(args: &[String], cancel: &CancelToken) -> Result<(), CliError> {
    let mut progress_mode = ProgressMode::Auto;
    let mut progress_seen = false;
    let mut output: Option<String> = None;
    let mut plaintext = false;
    let mut loose_names = false;
    let mut codec: Option<Codec> = None;
    let mut xz_profile: Option<XzProfile> = None;
    let mut zstd_profile: Option<ZstdProfile> = None;
    let mut coalesce = false;
    let mut auto_filter = false;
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
    let mut fec_profile: Option<FecProfile> = None;
    let mut threads: Option<String> = None;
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
                codec = Some(
                    Codec::parse_cli(value)
                        .filter(|codec| *codec != Codec::PaktLzHc)
                        .ok_or_else(|| {
                            CliError::arg("invalid --codec (expected store, paktlz, zstd or xz)")
                        })?,
                );
            }
            "--compete" => {
                if compete {
                    return Err(CliError::arg("duplicate option --compete"));
                }
                compete = true;
            }
            "--xz-profile" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| CliError::arg("missing value for --xz-profile"))?;
                if xz_profile.is_some() {
                    return Err(CliError::arg("duplicate option --xz-profile"));
                }
                xz_profile = Some(XzProfile::parse_cli(value).ok_or_else(|| {
                    CliError::arg("invalid --xz-profile (expected max, balanced or fast)")
                })?);
            }
            "--zstd-profile" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| CliError::arg("missing value for --zstd-profile"))?;
                if zstd_profile.is_some() {
                    return Err(CliError::arg("duplicate option --zstd-profile"));
                }
                zstd_profile = Some(ZstdProfile::parse_cli(value).ok_or_else(|| {
                    CliError::arg("invalid --zstd-profile (expected fast, balanced or max)")
                })?);
            }
            "--coalesce" => {
                if coalesce {
                    return Err(CliError::arg("duplicate option --coalesce"));
                }
                coalesce = true;
            }
            "--auto-filter" => {
                if auto_filter {
                    return Err(CliError::arg("duplicate option --auto-filter"));
                }
                auto_filter = true;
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
            "--threads" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| CliError::arg("missing value for --threads"))?;
                set_once(&mut threads, value.clone(), "--threads")?;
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
            "--fec-profile" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| CliError::arg("missing value for --fec-profile"))?;
                if fec_profile.is_some() {
                    return Err(CliError::arg("duplicate option --fec-profile"));
                }
                fec_profile = Some(FecProfile::parse_cli(value).ok_or_else(|| {
                    CliError::arg("invalid --fec-profile (expected light, balanced or strong)")
                })?);
            }
            "--progress" => {
                set_progress_mode(&mut progress_mode, &mut progress_seen, ProgressMode::Always)?;
            }
            "--no-progress" => {
                set_progress_mode(&mut progress_mode, &mut progress_seen, ProgressMode::Never)?;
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
    if fec.is_some() && fec_profile.is_some() {
        return Err(CliError::arg("--fec conflicts with --fec-profile"));
    }
    let secret = resolve_secret(plaintext, password, password_file, None, &recipients)?;
    let signing_key = match sign_key.as_deref() {
        Some(path) => Some(read_signing_key(Path::new(path))?),
        None => None,
    };
    // E-M3-01.2: change only the ordinary CLI default. An omitted codec
    // in competition mode keeps the previous dictionary eligibility/behavior.
    let codec = codec.unwrap_or(if compete { Codec::Store } else { Codec::PaktLz });
    if xz_profile.is_some() && !compete && codec != Codec::Xz {
        return Err(CliError::arg(
            "--xz-profile requires --codec xz or --compete",
        ));
    }
    if coalesce && compete {
        return Err(CliError::arg("--coalesce conflicts with --compete"));
    }
    if coalesce && dict_auto {
        return Err(CliError::arg("--coalesce conflicts with --dict auto"));
    }
    if auto_filter && !filters.is_empty() {
        return Err(CliError::arg("--auto-filter conflicts with --filter"));
    }
    if auto_filter && compete {
        return Err(CliError::arg("--auto-filter conflicts with --compete"));
    }
    if zstd_profile.is_some() && codec != Codec::Zstd {
        return Err(CliError::arg("--zstd-profile requires --codec zstd"));
    }
    let xz_profile = xz_profile.unwrap_or(XzProfile::Max);
    let options = PackOptions {
        codec,
        xz_profile,
        compete,
        content_hash: content_hash.unwrap_or(true),
        filters,
        dict_auto,
        isolate,
        fec,
        name_policy: if loose_names {
            NAME_POLICY_LOOSE
        } else {
            NAME_POLICY_PORTABLE
        },
        signing_key,
    };
    let out_path = Path::new(&output);
    let write_options = parse_write_options(threads)?;
    let progress = ProgressReporter::new(progress_mode);
    let strategy = PackStrategy {
        coalesce,
        auto_filter,
        zstd_profile: zstd_profile.unwrap_or(ZstdProfile::Fast),
        fec_profile,
    };
    let result = pack_paths_with_strategy(
        out_path,
        &positionals,
        secret.as_secret(),
        &options,
        &strategy,
        write_options,
        progress.control(cancel),
    );
    progress.finish(result.is_ok());
    let summary = result?;
    if let Some(reason) = summary.dict_auto_fallback {
        eprintln!("--dict auto fallback: {reason}");
    }
    println!(
        "packed {} ({} entries, {} bytes)",
        out_path.display(),
        summary.entry_count,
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
