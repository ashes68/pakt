//! `pakt sign ARCHIVE -o OUT (--plaintext | -p PASS | --password-file F |
//! --identity KEYFILE) --sign-key FILE [--threads N]`
//!
//! M3-S1 (E-M3-03.3): fully verifies ARCHIVE with the supplied secret, then
//! writes a signed copy to OUT by preserving the brick/directory/slot prefix,
//! emitting a fresh 5405 B SignatureBlock (Ed25519 + ML-DSA-65) and final
//! superblock pair. Re-signing an already signed archive replaces the old
//! signature block and superblock pair without changing archive length.

use crate::cmd::{parse_read_options, read_signing_key, resolve_secret, set_once};
use crate::error::CliError;
use crate::fsutil::write_new_atomic_stream;
use crate::hexutil;
use crate::paths::open_archive_source;
use crate::signature::seal_superblock;
use crate::stream::verify_archive_source_with_options_unlocked;
use pakt_spec::consts::SUPERBLOCK_TAIL_LEN;
use pakt_spec::error::{ErrorCode, PaktError};
use pakt_spec::signature::SIGNATURE_BLOCK_LEN;
use pakt_spec::superblock::{Superblock, SB_FLAG_SIGNED};
use std::fs;
use std::io::{Read, Write};
use std::path::Path;

const USAGE: &str = "usage: pakt sign ARCHIVE -o OUT (--plaintext | -p PASS | --password-file F | --identity KEYFILE) --sign-key FILE [--threads N]";
const COPY_BUF: usize = 1024 * 1024;

pub fn run(args: &[String]) -> Result<(), CliError> {
    let mut archive: Option<String> = None;
    let mut output: Option<String> = None;
    let mut plaintext = false;
    let mut password: Option<String> = None;
    let mut password_file: Option<String> = None;
    let mut identity: Option<String> = None;
    let mut sign_key: Option<String> = None;
    let mut threads: Option<String> = None;
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        match arg.as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(());
            }
            "--plaintext" => {
                if plaintext {
                    return Err(CliError::arg("duplicate option --plaintext"));
                }
                plaintext = true;
            }
            "-o" | "--output" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| CliError::arg("missing value for --output"))?;
                set_once(&mut output, value.clone(), "--output")?;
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
            "--identity" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| CliError::arg("missing value for --identity"))?;
                set_once(&mut identity, value.clone(), "--identity")?;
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
            other if other.starts_with('-') => {
                return Err(CliError::arg(format!("unknown option {other}")));
            }
            other => {
                if archive.is_some() {
                    return Err(CliError::arg(format!(
                        "unexpected argument {other}\n{USAGE}"
                    )));
                }
                archive = Some(other.to_string());
            }
        }
        i += 1;
    }
    let archive = archive.ok_or_else(|| CliError::arg(USAGE))?;
    let output = output.ok_or_else(|| CliError::arg("missing -o/--output"))?;
    let sign_key = sign_key.ok_or_else(|| CliError::arg("missing --sign-key"))?;
    let archive_path = Path::new(&archive);
    let out_path = Path::new(&output);
    if archive_path == out_path || same_existing_file(archive_path, out_path) {
        return Err(CliError::arg("-o/--output must differ from input archive"));
    }
    let read_options = parse_read_options(threads)?;
    let secret = resolve_secret(plaintext, password, password_file, identity, &[])?;
    let signing_key = read_signing_key(&sign_key)?;
    let source = open_archive_source(archive_path)?;
    let file_len = source.len();
    let (summary, dek) = verify_archive_source_with_options_unlocked(
        &source,
        file_len,
        secret.as_secret(),
        None,
        read_options,
    )?;
    if file_len < SUPERBLOCK_TAIL_LEN as u64 {
        return Err(CliError::pakt(PaktError::new(
            ErrorCode::Truncated,
            "archive shorter than trailing superblock pair",
        )));
    }
    let old_superblock_offset = file_len - SUPERBLOCK_TAIL_LEN as u64;
    let old_sb = summary.superblock;
    let prefix_end = if old_sb.flags & SB_FLAG_SIGNED != 0 {
        old_sb.signature_offset
    } else {
        old_superblock_offset
    };
    if prefix_end < old_sb.key_slots_offset || prefix_end > old_superblock_offset {
        return Err(CliError::pakt(PaktError::new(
            ErrorCode::Format,
            "signature prefix end is outside the key slot/superblock region",
        )));
    }
    let slot_len = prefix_end - old_sb.key_slots_offset;
    let new_file_len = prefix_end
        .checked_add(SIGNATURE_BLOCK_LEN as u64)
        .and_then(|v| v.checked_add(SUPERBLOCK_TAIL_LEN as u64))
        .ok_or_else(|| {
            CliError::pakt(PaktError::new(
                ErrorCode::Format,
                "signed archive length overflow",
            ))
        })?;
    let mut new_sb = old_sb;
    new_sb.flags |= SB_FLAG_SIGNED;
    new_sb.signature_offset = prefix_end;
    new_sb.signature_len = SIGNATURE_BLOCK_LEN as u32;
    let (sb_bytes, sig_opt) = seal_superblock(new_sb, &dek, Some(&signing_key))?;
    let sig_bytes = sig_opt.ok_or_else(|| {
        CliError::message(1, "internal error: signing produced no signature block")
    })?;
    if sig_bytes.len() != SIGNATURE_BLOCK_LEN {
        return Err(CliError::message(
            1,
            "internal error: signature block length mismatch",
        ));
    }
    let final_sb = Superblock::from_bytes(&sb_bytes)?;
    final_sb.validate_offsets(new_file_len, slot_len)?;

    write_new_atomic_stream(out_path, None, |out| {
        let mut input =
            fs::File::open(archive_path).map_err(|e| CliError::io("open input archive", e))?;
        let mut remaining = prefix_end;
        let mut buf = vec![0u8; COPY_BUF];
        while remaining > 0 {
            let want = usize::try_from(remaining.min(COPY_BUF as u64))
                .map_err(|_| CliError::message(1, "internal error: copy length overflow"))?;
            let n = input
                .read(&mut buf[..want])
                .map_err(|e| CliError::io("read input archive", e))?;
            if n == 0 {
                return Err(CliError::message(
                    1,
                    "input archive ended before signed prefix",
                ));
            }
            out.write_all(&buf[..n])
                .map_err(|e| CliError::io("write signed output", e))?;
            remaining -= n as u64;
        }
        out.write_all(&sig_bytes)
            .map_err(|e| CliError::io("write signature block", e))?;
        out.write_all(&sb_bytes)
            .map_err(|e| CliError::io("write superblock", e))?;
        out.write_all(&sb_bytes)
            .map_err(|e| CliError::io("write superblock mirror", e))?;
        Ok(())
    })?;
    let fingerprint = hexutil::encode(&signing_key.fingerprint());
    println!(
        "signed {} ({} bytes, key_fingerprint: {fingerprint})",
        out_path.display(),
        new_file_len
    );
    Ok(())
}

fn same_existing_file(a: &Path, b: &Path) -> bool {
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}
