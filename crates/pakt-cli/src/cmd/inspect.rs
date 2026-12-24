//! `pakt inspect ARCHIVE [--all-fields]` (no key; unauthenticated field display, no writes).

use crate::error::CliError;
use crate::hexutil;
use crate::paths::open_archive_source;
use crate::stream::inspect_archive_source;
use std::path::Path;

const USAGE: &str = "usage: pakt inspect ARCHIVE [--all-fields]";

pub fn run(args: &[String]) -> Result<(), CliError> {
    let mut all_fields = false;
    let mut positionals: Vec<String> = Vec::new();
    for arg in args {
        match arg.as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(());
            }
            "--all-fields" => all_fields = true,
            other if other.starts_with('-') => {
                return Err(CliError::arg(format!("unknown option {other}")));
            }
            other => positionals.push(other.to_string()),
        }
    }
    if positionals.len() != 1 {
        return Err(CliError::arg(USAGE));
    }
    let source = open_archive_source(Path::new(&positionals[0]))?;
    let info = inspect_archive_source(&source, source.len())?;
    let sb = &info.superblock;
    if all_fields {
        println!("magic: PAKTARCH");
    }
    println!("file_len: {}", info.file_len);
    println!("format_version: {}", sb.format_version);
    println!("suite_id: {}", sb.suite_id);
    println!("flags: 0x{:x}", sb.flags);
    println!("total_bricks: {}", sb.total_bricks);
    println!("manifest_brick: {}", sb.manifest_brick);
    println!("manifest_brick_count: {}", sb.manifest_brick_count);
    println!("pad_unit: {}", sb.pad_unit);
    if all_fields {
        println!("prev_superblock: {}", sb.prev_superblock);
    }
    println!("generation: {}", sb.generation);
    println!("merkle_root: {}", hexutil::encode(&sb.merkle_root));
    println!("brick_dir_offset: {}", sb.brick_dir_offset);
    println!("key_slots_offset: {}", sb.key_slots_offset);
    println!("key_slot_count: {}", sb.key_slot_count);
    if all_fields {
        println!("reserved1: 0");
    }
    println!("max_decoder_mem_kib: {}", sb.max_decoder_mem_kib);
    println!("max_frame_raw: {}", sb.max_frame_raw);
    if all_fields {
        println!("fec_table_offset: {}", sb.fec_table_offset);
        println!("fec_table_len: {}", sb.fec_table_len);
        println!("signature_offset: {}", sb.signature_offset);
        println!("signature_len: {}", sb.signature_len);
    }
    println!("superblock_offset: {}", info.superblock_offset);
    println!("mirror_offset: {}", info.mirror_offset);
    println!("used_mirror: {}", info.used_mirror);
    println!("sb_crc32c: 0x{:08x}", sb.sb_crc32c);
    println!("brick_dir_hash: {}", hexutil::encode(&sb.brick_dir_hash));
    if all_fields {
        println!("fec_table_hash: {}", hexutil::encode(&sb.fec_table_hash));
    }
    println!("key_slots_hash: {}", hexutil::encode(&sb.key_slots_hash));
    println!("sb_mac: {}", hexutil::encode(&sb.sb_mac));
    if all_fields {
        println!("reserved: all_zero (232 bytes)");
        println!("trailer_magic: PAKTSB01");
    }
    println!("warning: unauthenticated superblock fields; run verify with a key to authenticate");
    Ok(())
}
