//! `pakt pack -o out.pakt (--plaintext | -p PASS | --password-file F) INPUT...`

use crate::archive::{
    build_m1_archive_with_options, M1PackEntry, M1PackInput, M1PackOptions, Secret, M1_DIR_MODE,
    M1_FILE_MODE, M1_MAX_INPUT_TOTAL,
};
use crate::cmd::{resolve_secret, set_once};
use crate::codec::M1Codec;
use crate::error::CliError;
use crate::fsutil::{now_ns, random_bytes, system_time_to_ns, write_new_atomic};
use pakt_spec::error::{ErrorCode, PaktError};
use pakt_spec::name_policy::{normalize_component_nfc, NAME_POLICY_LOOSE, NAME_POLICY_PORTABLE};
use std::fs;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const USAGE: &str = "usage: pakt pack -o out.pakt (--plaintext | -p PASS | --password-file F) [--loose-names] [--codec <store|zstd|xz>] INPUT...\nnote: --loose-names writes name_policy=0 (不承诺跨平台、Windows 默认拒绝解压); --codec defaults to store";
const MAX_ARCHIVE_PATH_LEN: usize = 4096;
const MAX_WALK_DEPTH: usize = 256;

struct OwnedEntry {
    path: String,
    kind: u8,
    data: Vec<u8>,
    mode: u16,
    mtime_ns: i64,
}

pub fn run(args: &[String]) -> Result<(), CliError> {
    let mut output: Option<String> = None;
    let mut plaintext = false;
    let mut loose_names = false;
    let mut codec: Option<M1Codec> = None;
    let mut password: Option<String> = None;
    let mut password_file: Option<String> = None;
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
                    CliError::arg("invalid --codec (expected store, zstd or xz)")
                })?);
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
    let secret = resolve_secret(plaintext, password, password_file)?;
    let name_policy = if loose_names {
        NAME_POLICY_LOOSE
    } else {
        NAME_POLICY_PORTABLE
    };

    let mut owned: Vec<OwnedEntry> = Vec::new();
    let mut total_input = 0usize;
    for input in &positionals {
        collect_input(Path::new(input), &mut owned, &mut total_input, name_policy)?;
    }
    let entries: Vec<M1PackEntry<'_>> = owned
        .iter()
        .map(|entry| M1PackEntry {
            path: &entry.path,
            kind: entry.kind,
            data: &entry.data,
            mode: entry.mode,
            mtime_ns: entry.mtime_ns,
        })
        .collect();

    let created_ns = now_ns();
    let uuid = random_bytes::<16>()?;
    let salt = random_bytes::<32>()?;
    let dek = match secret.as_secret() {
        Secret::Plaintext => Zeroizing::new([0u8; 32]),
        Secret::Password(_) => Zeroizing::new(random_bytes::<32>()?),
    };
    let options = M1PackOptions {
        name_policy,
        codec: codec.unwrap_or(M1Codec::Store),
        ..M1PackOptions::default()
    };
    let archive = build_m1_archive_with_options(
        &M1PackInput {
            entries: &entries,
            created_ns,
            uuid,
            salt,
            dek: &dek,
            secret: secret.as_secret(),
        },
        &options,
    )?;
    let out_path = Path::new(&output);
    write_new_atomic(out_path, &archive)?;
    println!(
        "packed {} ({} entries, {} bytes)",
        out_path.display(),
        entries.len(),
        archive.len()
    );
    Ok(())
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
    total_input: &mut usize,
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
        collect_file(input, &meta, &name, owned, total_input)
    } else if meta.is_dir() {
        collect_dir(input, &name, 1, owned, total_input, name_policy)
    } else {
        Err(path_err("input path is not a regular file or directory"))
    }
}

fn collect_dir(
    dir: &Path,
    archive_path: &str,
    depth: usize,
    owned: &mut Vec<OwnedEntry>,
    total_input: &mut usize,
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
        data: Vec::new(),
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
            collect_dir(
                &child_path,
                &child_archive,
                depth + 1,
                owned,
                total_input,
                name_policy,
            )?;
        } else if child_meta.is_file() {
            collect_file(&child_path, &child_meta, &child_archive, owned, total_input)?;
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
    total_input: &mut usize,
) -> Result<(), CliError> {
    if archive_path.len() > MAX_ARCHIVE_PATH_LEN {
        return Err(path_err("archive path exceeds 4096 bytes"));
    }
    let declared = usize::try_from(meta.len())
        .map_err(|_| CliError::pakt(PaktError::new(ErrorCode::Quota, "input file is too large")))?;
    let projected = total_input
        .checked_add(declared)
        .ok_or_else(|| CliError::pakt(PaktError::new(ErrorCode::Quota, "input size overflow")))?;
    if projected > M1_MAX_INPUT_TOTAL {
        return Err(CliError::pakt(PaktError::new(
            ErrorCode::Quota,
            "input exceeds M1-S2 32 MiB total limit",
        )));
    }
    let data = fs::read(path).map_err(|e| CliError::io("read input file", e))?;
    let updated = total_input
        .checked_add(data.len())
        .ok_or_else(|| CliError::pakt(PaktError::new(ErrorCode::Quota, "input size overflow")))?;
    if updated > M1_MAX_INPUT_TOTAL {
        return Err(CliError::pakt(PaktError::new(
            ErrorCode::Quota,
            "input exceeds M1-S2 32 MiB total limit",
        )));
    }
    *total_input = updated;
    owned.push(OwnedEntry {
        path: archive_path.to_string(),
        kind: 1,
        data,
        mode: M1_FILE_MODE,
        mtime_ns: metadata_ns(meta),
    });
    Ok(())
}
