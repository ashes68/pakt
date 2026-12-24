//! Deterministic golden-vector files for `vector_set = v8` (M3-S2 FEC + repair).
//!
//! Frozen by `docs/Pakt-M3-勘误-v0.3.md` E-M3-04.5 (V8.00–V8.05). Every archive
//! emitted here is re-parsed and cross-checked before a vector file is
//! produced: directory / FEC-table / key-slot hashes, `validate_directory_layout`,
//! RS parity re-encode, `parity_mac`, Merkle root, full verify and extraction.
//! Brick boundaries and stripe membership are therefore measured, never assumed.
//!
//! Fixed salts, UUIDs and signing seeds are test fixtures only and must never
//! be used for production archives or keys.

use crate::hexutil;
use crate::vectors::{manifest_text, sha256_hex, VectorFile};
use pakt_crypto::fec::parity_mac;
use pakt_crypto::hash::{blake3_hash, sb_mac};
use pakt_crypto::merkle::{leaf_hash, merkle_root};
use pakt_crypto::signature::SigningKeyPair;
use pakt_engine::archive::{M1PackOptions, Secret, M1_FILE_MODE, M1_MAX_DECODER_MEM_KIB};
use pakt_engine::codec::M1Codec;
use pakt_engine::fec_writer::FecParams;
use pakt_engine::pipeline::ReadOptions;
use pakt_engine::source::MemorySource;
use pakt_engine::stream::{
    verify_archive_source_with_options, ArchiveReader, M1ArchivePlan, M1StreamEntry, M1StreamMeta,
    M1StreamingArchive,
};
#[cfg(test)]
use pakt_engine::{repair_keyed, repair_no_key, RepairMode};
use pakt_spec::brick::{BrickHeader, BRICK_FLAG_PARITY};
use pakt_spec::consts::{
    BRICK_DIR_ENTRY_LEN, BRICK_HEADER_LEN, MAX_BRICK_STORED, SUPERBLOCK_CRC_COVERED_LEN,
    SUPERBLOCK_CRC_OFFSET, SUPERBLOCK_LEN, SUPERBLOCK_MAC_OFFSET, SUPERBLOCK_TAIL_LEN,
};
use pakt_spec::crc32c::crc32c;
use pakt_spec::directory::DirectoryEntry;
use pakt_spec::error::{ErrorCode, PaktError};
use pakt_spec::fec::{encode_parity, FecTable, FEC_TABLE_ENTRY_LEN, FEC_TABLE_HEADER_LEN};
use pakt_spec::signature::{SignatureBlock, SIGNATURE_BLOCK_LEN, SIGNATURE_MESSAGE_LEN};
use pakt_spec::superblock::{select_from_tail, Superblock, SB_FLAG_FEC};

const V8_UUID: [u8; 16] = [
    0x88, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
];
const V8_TS_NS: i64 = 1_700_000_000_000_000_000;
const V8_SALT: [u8; 32] = [0x88; 32];
const V8_DEK: [u8; 32] = [0u8; 32];
const V8_PAD_UNIT: u32 = 1024;
const V8_MAX_FRAME_RAW: u32 = 1024;
const V8_FEC_K: u16 = 4;
const V8_FEC_R: u16 = 2;
const V8_TAIL_FEC_R: u16 = 1;

/// Superblock field offsets used by the structural negative cases.
const SB_FLAGS_OFFSET: usize = 12;
const SB_TOTAL_BRICKS_OFFSET: usize = 16;
const SB_MANIFEST_BRICK_OFFSET: usize = 24;
const SB_MANIFEST_COUNT_OFFSET: usize = 32;
const SB_PAD_UNIT_OFFSET: usize = 36;
const SB_BRICK_DIR_OFFSET: usize = 88;
const SB_KEY_SLOTS_OFFSET: usize = 96;
const SB_MAX_FRAME_RAW_OFFSET: usize = 112;
const SB_FEC_TABLE_OFFSET: usize = 116;
const SB_FEC_TABLE_LEN_OFFSET: usize = 124;
const SB_FEC_TABLE_HASH_OFFSET: usize = 176;

/// Directory entry field offsets (16 B entry).
const DIR_STORED_LEN_OFFSET: usize = 8;
const DIR_FLAGS_OFFSET: usize = 12;

const FILE_NAMES: [&str; 12] = [
    "f00.bin", "f01.bin", "f02.bin", "f03.bin", "f04.bin", "f05.bin", "f06.bin", "f07.bin",
    "f08.bin", "f09.bin", "f10.bin", "f11.bin",
];
/// V8.00/V8.01 file sizes: four bricks for stripe 0 (100 / 1024 / 1024 / 800)
/// and eight 500-byte files that pair up into the four bricks of stripe 1.
const BASIC_SIZES: [usize; 12] = [100, 1024, 1024, 800, 500, 500, 500, 500, 500, 500, 500, 500];
/// V8.02 file sizes: stripe 0 plus two tail bricks that stay below `k`.
const TAIL_SIZES: [usize; 7] = [100, 1024, 1024, 800, 500, 500, 500];

fn fixture_ed_seed() -> [u8; 32] {
    let mut seed = [0u8; 32];
    for (i, b) in seed.iter_mut().enumerate() {
        *b = 0x40u8.wrapping_add(i as u8);
    }
    seed
}

fn fixture_ml_seed() -> [u8; 32] {
    let mut seed = [0u8; 32];
    for (i, b) in seed.iter_mut().enumerate() {
        *b = 0xC0u8.wrapping_add(i as u8);
    }
    seed
}

struct V8File {
    path: &'static str,
    payload: Vec<u8>,
}

fn pattern(tag: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| {
            let v = (i as u32)
                .wrapping_mul(37)
                .wrapping_add(u32::from(tag).wrapping_mul(101));
            (v % 251) as u8
        })
        .collect()
}

fn basic_files() -> Vec<V8File> {
    (0..BASIC_SIZES.len())
        .map(|i| V8File {
            path: FILE_NAMES[i],
            payload: pattern(i as u8, BASIC_SIZES[i]),
        })
        .collect()
}

fn tail_files() -> Vec<V8File> {
    (0..TAIL_SIZES.len())
        .map(|i| V8File {
            path: FILE_NAMES[i],
            payload: pattern(i as u8, TAIL_SIZES[i]),
        })
        .collect()
}

fn format_err(msg: &'static str) -> PaktError {
    PaktError::new(ErrorCode::Format, msg)
}

fn stream_err(error: pakt_engine::stream::StreamError) -> PaktError {
    match error {
        pakt_engine::stream::StreamError::Pakt(error) => error,
        pakt_engine::stream::StreamError::Io(_) => {
            format_err("unexpected I/O in in-memory vector writer")
        }
    }
}

/// A parsed, fully cross-checked FEC archive.
struct FecArchive {
    bytes: Vec<u8>,
    sb: Superblock,
    directory: Vec<DirectoryEntry>,
    table: FecTable,
    leaves: Vec<[u8; 32]>,
    data_brick_count: u64,
}

impl FecArchive {
    fn sb_primary(&self) -> usize {
        self.bytes.len() - SUPERBLOCK_TAIL_LEN
    }

    fn brick_offset(&self, brick: usize) -> usize {
        self.directory[brick].brick_offset as usize
    }

    fn payload_start(&self, brick: usize) -> usize {
        self.brick_offset(brick) + BRICK_HEADER_LEN
    }

    fn payload(&self, brick: usize) -> &[u8] {
        let start = self.payload_start(brick);
        &self.bytes[start..start + self.directory[brick].stored_len as usize]
    }

    fn dir_bytes(&self) -> &[u8] {
        let start = self.sb.brick_dir_offset as usize;
        &self.bytes[start..start + self.directory.len() * BRICK_DIR_ENTRY_LEN]
    }

    fn table_bytes(&self) -> &[u8] {
        let start = self.sb.fec_table_offset as usize;
        &self.bytes[start..start + self.sb.fec_table_len as usize]
    }

    fn key_slots_range(&self) -> (usize, usize) {
        let start = self.sb.key_slots_offset as usize;
        let end = if self.sb.signature_offset != 0 {
            self.sb.signature_offset as usize
        } else {
            self.sb_primary()
        };
        (start, end)
    }

    fn last_parity_brick(&self) -> Result<usize, PaktError> {
        let last = self
            .table
            .entries
            .last()
            .ok_or_else(|| format_err("v8 FEC table is empty"))?;
        Ok((last.parity_start_brick + u64::from(last.parity_count) - 1) as usize)
    }
}

fn build_fec_archive(
    files: &[V8File],
    fec: FecParams,
    signing_key: Option<&SigningKeyPair>,
) -> Result<FecArchive, PaktError> {
    let entries: Vec<M1StreamEntry> = files
        .iter()
        .map(|file| M1StreamEntry {
            path: file.path.to_string(),
            kind: 1,
            size: file.payload.len() as u64,
            mode: M1_FILE_MODE,
            mtime_ns: V8_TS_NS,
        })
        .collect();
    let options = M1PackOptions {
        max_frame_raw: V8_MAX_FRAME_RAW,
        max_decoder_mem_kib: M1_MAX_DECODER_MEM_KIB,
        pad_unit: V8_PAD_UNIT,
        content_hash: true,
        ..M1PackOptions::default()
    };
    if options.codec != M1Codec::Store || options.pad_unit != V8_PAD_UNIT {
        return Err(format_err(
            "v8 vector requires default STORE/pad_unit options",
        ));
    }
    let plan = M1ArchivePlan {
        fec: Some(fec),
        ..M1ArchivePlan::default()
    };
    let mut writer = M1StreamingArchive::new_with_plan(
        Vec::new(),
        &entries,
        &options,
        M1StreamMeta {
            created_ns: V8_TS_NS,
            uuid: V8_UUID,
            salt: V8_SALT,
            dek: &V8_DEK,
            secret: Secret::Plaintext,
            signing_key,
        },
        plan,
    )?;
    for (idx, file) in files.iter().enumerate() {
        writer.begin_file(idx).map_err(stream_err)?;
        for chunk in file.payload.chunks(128) {
            writer.push_file_chunk(chunk).map_err(stream_err)?;
        }
        writer.end_file().map_err(stream_err)?;
    }
    let (archive, _summary) = writer.finish().map_err(stream_err)?;
    parse_and_self_check(&archive, files, signing_key)
}

fn parse_and_self_check(
    bytes: &[u8],
    files: &[V8File],
    signing_key: Option<&SigningKeyPair>,
) -> Result<FecArchive, PaktError> {
    let file_len = bytes.len() as u64;
    let source = MemorySource::new(bytes);
    let verified = verify_archive_source_with_options(
        &source,
        file_len,
        Secret::Plaintext,
        None,
        ReadOptions::sequential(),
    )?;
    match signing_key {
        Some(key) => {
            if verified.signature_fingerprint != Some(key.fingerprint()) {
                return Err(format_err("v8 signed vector fingerprint mismatch"));
            }
        }
        None => {
            if verified.signature_fingerprint.is_some() {
                return Err(format_err("v8 unsigned vector reported a signature"));
            }
        }
    }
    let reader = ArchiveReader::open(&source, file_len, Secret::Plaintext)?;
    for (idx, file) in files.iter().enumerate() {
        let mut out = Vec::new();
        reader.stream_file(idx, &mut out).map_err(stream_err)?;
        if out != file.payload {
            return Err(format_err("v8 extracted bytes mismatch"));
        }
    }

    let sb = select_from_tail(&bytes[bytes.len() - SUPERBLOCK_TAIL_LEN..])?.superblock;
    if sb.flags & SB_FLAG_FEC == 0 {
        return Err(format_err("v8 archive is not a FEC archive"));
    }

    let dir_start = sb.brick_dir_offset as usize;
    let dir_len = sb.total_bricks as usize * BRICK_DIR_ENTRY_LEN;
    let dir_bytes = &bytes[dir_start..dir_start + dir_len];
    if blake3_hash(dir_bytes) != sb.brick_dir_hash {
        return Err(format_err("v8 brick directory hash mismatch"));
    }
    let mut directory = Vec::with_capacity(sb.total_bricks as usize);
    for chunk in dir_bytes.as_chunks::<BRICK_DIR_ENTRY_LEN>().0 {
        directory.push(DirectoryEntry::decode(chunk)?);
    }

    let table_start = sb.fec_table_offset as usize;
    let table_len = sb.fec_table_len as usize;
    let table_bytes = &bytes[table_start..table_start + table_len];
    if blake3_hash(table_bytes) != sb.fec_table_hash {
        return Err(format_err("v8 FEC table hash mismatch"));
    }
    let table = FecTable::decode(table_bytes)?;
    table.validate_directory_layout(
        sb.total_bricks,
        sb.manifest_brick,
        sb.manifest_brick_count,
        &directory,
    )?;

    let (slots_start, slots_end) = (
        sb.key_slots_offset as usize,
        if sb.signature_offset != 0 {
            sb.signature_offset as usize
        } else {
            bytes.len() - SUPERBLOCK_TAIL_LEN
        },
    );
    if blake3_hash(&bytes[slots_start..slots_end]) != sb.key_slots_hash {
        return Err(format_err("v8 key slot region hash mismatch"));
    }
    if signing_key.is_some() {
        let sig_start = sb.signature_offset as usize;
        let sig_end = sig_start + SIGNATURE_BLOCK_LEN;
        if sb.signature_len as usize != SIGNATURE_BLOCK_LEN
            || sig_end != bytes.len() - SUPERBLOCK_TAIL_LEN
        {
            return Err(format_err("v8 signature layout mismatch"));
        }
        SignatureBlock::decode(&bytes[sig_start..sig_end])?;
    }

    let mut leaves = Vec::with_capacity(directory.len());
    let mut payloads: Vec<Vec<u8>> = Vec::with_capacity(directory.len());
    for (idx, entry) in directory.iter().enumerate() {
        let start = entry.brick_offset as usize;
        let header = BrickHeader::decode(&bytes[start..start + BRICK_HEADER_LEN])?;
        if header.brick_index != idx as u64
            || header.stored_len != entry.stored_len
            || header.flags != entry.flags
            || header.reserved != 0
        {
            return Err(format_err("v8 brick header disagrees with directory"));
        }
        let payload_start = start + BRICK_HEADER_LEN;
        let payload = &bytes[payload_start..payload_start + entry.stored_len as usize];
        leaves.push(leaf_hash(&header, payload)?);
        payloads.push(payload.to_vec());
    }
    if merkle_root(&leaves)? != sb.merkle_root {
        return Err(format_err("v8 Merkle root mismatch"));
    }

    let total_parity: u64 = table
        .entries
        .iter()
        .map(|entry| u64::from(entry.parity_count))
        .sum();
    let data_brick_count = sb.manifest_brick - total_parity;
    for entry in &table.entries {
        let k = usize::from(entry.data_count);
        let r = usize::from(entry.parity_count);
        let block_len = entry.block_len as usize;
        let data_start = entry.data_start_brick as usize;
        let parity_start = entry.parity_start_brick as usize;

        let mut padded: Vec<Vec<u8>> = Vec::with_capacity(k);
        for payload in payloads.iter().skip(data_start).take(k) {
            if payload.len() > block_len {
                return Err(format_err("v8 data payload exceeds FEC block_len"));
            }
            let mut buf = vec![0u8; block_len];
            buf[..payload.len()].copy_from_slice(payload);
            padded.push(buf);
        }
        let refs: Vec<&[u8]> = padded.iter().map(Vec::as_slice).collect();
        let expected = encode_parity(&refs, r)?;

        let parity_payloads: Vec<&[u8]> = payloads
            .iter()
            .skip(parity_start)
            .take(r)
            .map(Vec::as_slice)
            .collect();
        for (actual, expected_block) in parity_payloads.iter().zip(expected.iter()) {
            if *actual != expected_block.as_slice() {
                return Err(format_err("v8 parity payload does not match RS re-encode"));
            }
        }
        let mac = parity_mac(&V8_DEK, entry.stripe_id, &parity_payloads)?;
        if mac != entry.parity_mac {
            return Err(format_err("v8 parity_mac does not match recomputed value"));
        }
    }

    Ok(FecArchive {
        bytes: bytes.to_vec(),
        sb,
        directory,
        table,
        leaves,
        data_brick_count,
    })
}

fn check_basic_invariants(archive: &FecArchive) -> Result<(), PaktError> {
    let sb = &archive.sb;
    if archive.table.entries.len() != 2 {
        return Err(format_err("V8.00 must contain exactly two FEC stripes"));
    }
    if archive.data_brick_count != 8 {
        return Err(format_err("V8.00 must contain exactly eight data bricks"));
    }
    if sb.total_bricks != 13 || sb.manifest_brick != 12 || sb.manifest_brick_count != 1 {
        return Err(format_err("V8.00 brick region layout mismatch"));
    }
    let e0 = &archive.table.entries[0];
    let e1 = &archive.table.entries[1];
    if e0.stripe_id != 0 || e1.stripe_id != 1 {
        return Err(format_err("V8.00 stripe ids must be 0 and 1"));
    }
    if e0.data_start_brick != 0 || e1.data_start_brick != 4 {
        return Err(format_err(
            "V8.00 stripe data ranges must be [0,4) and [4,8)",
        ));
    }
    if e0.parity_start_brick != 8 || e1.parity_start_brick != 10 {
        return Err(format_err("V8.00 parity bricks must start at 8 and 10"));
    }
    if e0.block_len == e1.block_len {
        return Err(format_err("V8.00 stripes must use different block_len"));
    }
    if e0.block_len < 64 || e1.block_len < 64 {
        return Err(format_err("V8.00 block_len values must stay above 64 B"));
    }
    let lens: Vec<u32> = archive.directory[..8]
        .iter()
        .map(|entry| entry.stored_len)
        .collect();
    let mut distinct = lens.clone();
    distinct.sort_unstable();
    distinct.dedup();
    if distinct.len() < 2 {
        return Err(format_err(
            "V8.00 data bricks must not all share one stored_len",
        ));
    }
    for (idx, entry) in archive.directory.iter().enumerate() {
        let expect_parity = (8..12).contains(&idx);
        if (entry.flags & BRICK_FLAG_PARITY != 0) != expect_parity {
            return Err(format_err(
                "V8.00 PARITY flags must cover bricks 8..11 only",
            ));
        }
    }
    Ok(())
}

fn check_tail_invariants(archive: &FecArchive) -> Result<(), PaktError> {
    let sb = &archive.sb;
    if archive.table.entries.len() != 1 {
        return Err(format_err("V8.02 must contain exactly one FEC stripe"));
    }
    let e0 = &archive.table.entries[0];
    if archive.data_brick_count != 6 || sb.total_bricks != 8 || sb.manifest_brick != 7 {
        return Err(format_err("V8.02 brick region layout mismatch"));
    }
    if e0.data_start_brick != 0
        || e0.data_count != V8_FEC_K
        || e0.parity_count != V8_TAIL_FEC_R
        || e0.parity_start_brick != 6
    {
        return Err(format_err(
            "V8.02 stripe 0 must cover bricks [0,4) with parity at brick 6",
        ));
    }
    let uncovered = archive.data_brick_count - (e0.data_start_brick + u64::from(e0.data_count));
    if uncovered != 2 || uncovered >= u64::from(e0.data_count) {
        return Err(format_err(
            "V8.02 must leave exactly two uncovered tail bricks",
        ));
    }
    for idx in [4usize, 5] {
        let entry = &archive.directory[idx];
        if entry.flags & BRICK_FLAG_PARITY != 0 || entry.stored_len == 0 {
            return Err(format_err("V8.02 tail bricks must stay plain data bricks"));
        }
    }
    if archive.directory[6].flags & BRICK_FLAG_PARITY == 0 {
        return Err(format_err("V8.02 parity brick 6 must carry PARITY"));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Patch {
    offset: usize,
    bytes: Vec<u8>,
}

impl Patch {
    fn json(&self) -> String {
        format!(
            "{{\"offset\": {}, \"hex\": \"{}\"}}",
            self.offset,
            hexutil::encode(&self.bytes)
        )
    }
}

fn apply_patches(base: &[u8], patches: &[Patch]) -> Result<Vec<u8>, PaktError> {
    let mut out = base.to_vec();
    for patch in patches {
        let end = patch
            .offset
            .checked_add(patch.bytes.len())
            .ok_or_else(|| format_err("v8 patch offset overflow"))?;
        if end > out.len() {
            return Err(format_err("v8 patch exceeds archive length"));
        }
        out[patch.offset..end].copy_from_slice(&patch.bytes);
    }
    Ok(out)
}

fn flip_patch(base: &[u8], offset: usize) -> Result<Patch, PaktError> {
    let byte = *base
        .get(offset)
        .ok_or_else(|| format_err("v8 flip offset out of range"))?;
    Ok(Patch {
        offset,
        bytes: vec![byte ^ 1],
    })
}

fn patch_bytes(base: &[u8], offset: usize, bytes: &[u8]) -> Vec<u8> {
    let mut out = base.to_vec();
    out[offset..offset + bytes.len()].copy_from_slice(bytes);
    out
}

struct TableCase {
    name: &'static str,
    table: Vec<u8>,
    expected: ErrorCode,
}

/// Single 16 B directory-entry decode negatives (`DirectoryEntry::decode`).
struct DirectoryCase {
    name: &'static str,
    entry: Vec<u8>,
    expected: ErrorCode,
}

struct LayoutCase {
    name: &'static str,
    table: Vec<u8>,
    directory: Vec<u8>,
    total_bricks: u64,
    manifest_brick: u64,
    manifest_brick_count: u32,
    expected: ErrorCode,
}

struct SuperblockCase {
    name: &'static str,
    bytes: [u8; SUPERBLOCK_LEN],
    file_len: u64,
    key_slots_bytes: u64,
    expected: ErrorCode,
}

struct ArchiveCase {
    name: &'static str,
    patches: Vec<Patch>,
    expected: ErrorCode,
}

struct RepairPositive {
    patches: Vec<Patch>,
    missing: Vec<u64>,
    damaged_sha256: String,
    expected_repaired: usize,
}

struct RepairCase {
    name: &'static str,
    keyed: bool,
    missing: Vec<u64>,
    patches: Vec<Patch>,
    expected: ErrorCode,
}

struct V8Suite {
    base: FecArchive,
    signed: FecArchive,
    tail: FecArchive,
    basic_files: Vec<V8File>,
    tail_files: Vec<V8File>,
    signing_key: SigningKeyPair,
    table_cases: Vec<TableCase>,
    directory_cases: Vec<DirectoryCase>,
    layout_cases: Vec<LayoutCase>,
    superblock_cases: Vec<SuperblockCase>,
    archive_cases: Vec<ArchiveCase>,
    repair_positive: RepairPositive,
    repair_cases: Vec<RepairCase>,
    parity_mac_tamper: Vec<Patch>,
    parity_mac_tamper_sha256: String,
}

fn table_cases(base: &FecArchive) -> Result<Vec<TableCase>, PaktError> {
    let table = base.table_bytes().to_vec();
    let e0 = FEC_TABLE_HEADER_LEN;
    let e1 = FEC_TABLE_HEADER_LEN + FEC_TABLE_ENTRY_LEN;
    let first_stripe = base
        .table
        .entries
        .first()
        .ok_or_else(|| format_err("v8 FEC table is empty"))?
        .stripe_id;
    let second_stripe = base
        .table
        .entries
        .get(1)
        .ok_or_else(|| format_err("v8 FEC table needs two stripes"))?
        .stripe_id;
    let mut appended = table.clone();
    appended.push(0u8);
    Ok(vec![
        TableCase {
            name: "entry_count_zero",
            table: patch_bytes(&table, 0, &0u32.to_le_bytes()),
            expected: ErrorCode::Format,
        },
        TableCase {
            name: "entry_count_mismatch",
            table: patch_bytes(&table, 0, &3u32.to_le_bytes()),
            expected: ErrorCode::Format,
        },
        TableCase {
            name: "table_truncated",
            table: table[..table.len() - 1].to_vec(),
            expected: ErrorCode::Format,
        },
        TableCase {
            name: "table_appended",
            table: appended,
            expected: ErrorCode::Format,
        },
        TableCase {
            name: "entry_reserved_nonzero",
            table: patch_bytes(&table, e0 + 28, &[1u8, 0, 0, 0]),
            expected: ErrorCode::Format,
        },
        TableCase {
            name: "data_count_below_min",
            table: patch_bytes(&table, e0 + 4, &3u16.to_le_bytes()),
            expected: ErrorCode::Format,
        },
        TableCase {
            name: "parity_count_above_max",
            table: patch_bytes(&table, e0 + 6, &9u16.to_le_bytes()),
            expected: ErrorCode::Format,
        },
        TableCase {
            name: "block_len_below_min",
            table: patch_bytes(&table, e0 + 24, &8u32.to_le_bytes()),
            expected: ErrorCode::Format,
        },
        TableCase {
            name: "stripe_id_duplicate",
            table: patch_bytes(&table, e1, &first_stripe.to_le_bytes()),
            expected: ErrorCode::Canon,
        },
        TableCase {
            name: "stripe_id_descending",
            table: patch_bytes(&table, e0, &(second_stripe + 4).to_le_bytes()),
            expected: ErrorCode::Canon,
        },
    ])
}

/// Directory-entry decode negatives. `validate_directory_layout` only ever
/// sees already-decoded entries, so unknown flags / reserved / stored_len
/// range violations are reported by `DirectoryEntry::decode` as `E_BRICK_HEADER`.
fn directory_cases(base: &FecArchive) -> Result<Vec<DirectoryCase>, PaktError> {
    let dir = base.dir_bytes();
    let entry = dir[..BRICK_DIR_ENTRY_LEN].to_vec();
    Ok(vec![
        DirectoryCase {
            name: "entry_unknown_flags",
            entry: patch_bytes(&entry, DIR_FLAGS_OFFSET, &2u16.to_le_bytes()),
            expected: ErrorCode::BrickHeader,
        },
        DirectoryCase {
            name: "entry_reserved_nonzero",
            entry: patch_bytes(&entry, DIR_FLAGS_OFFSET + 2, &1u16.to_le_bytes()),
            expected: ErrorCode::BrickHeader,
        },
        DirectoryCase {
            name: "entry_stored_len_zero",
            entry: patch_bytes(&entry, DIR_STORED_LEN_OFFSET, &0u32.to_le_bytes()),
            expected: ErrorCode::BrickHeader,
        },
        DirectoryCase {
            name: "entry_stored_len_above_max",
            entry: patch_bytes(
                &entry,
                DIR_STORED_LEN_OFFSET,
                &(MAX_BRICK_STORED + 1).to_le_bytes(),
            ),
            expected: ErrorCode::BrickHeader,
        },
        DirectoryCase {
            name: "entry_truncated",
            entry: entry[..BRICK_DIR_ENTRY_LEN - 1].to_vec(),
            expected: ErrorCode::Truncated,
        },
    ])
}

fn layout_cases(base: &FecArchive) -> Result<Vec<LayoutCase>, PaktError> {
    let table = base.table_bytes().to_vec();
    let dir = base.dir_bytes().to_vec();
    let sb = &base.sb;
    let e0 = base
        .table
        .entries
        .first()
        .ok_or_else(|| format_err("v8 FEC table is empty"))?;
    let e1 = base
        .table
        .entries
        .get(1)
        .ok_or_else(|| format_err("v8 FEC table needs two stripes"))?;
    let e0_off = FEC_TABLE_HEADER_LEN;
    let e1_off = FEC_TABLE_HEADER_LEN + FEC_TABLE_ENTRY_LEN;
    let last_parity = base.last_parity_brick()?;

    let mut cases = Vec::new();
    let mut push = |name: &'static str,
                    table: Vec<u8>,
                    directory: Vec<u8>,
                    manifest_brick: u64,
                    manifest_brick_count: u32| {
        cases.push(LayoutCase {
            name,
            table,
            directory,
            total_bricks: sb.total_bricks,
            manifest_brick,
            manifest_brick_count,
            expected: ErrorCode::Format,
        });
    };

    push(
        "manifest_range_not_at_end",
        table.clone(),
        dir.clone(),
        sb.manifest_brick + 1,
        sb.manifest_brick_count,
    );
    push(
        "manifest_brick_count_mismatch",
        table.clone(),
        dir.clone(),
        sb.manifest_brick,
        sb.manifest_brick_count + 1,
    );
    push(
        "directory_count_mismatch",
        table.clone(),
        dir[..dir.len() - BRICK_DIR_ENTRY_LEN].to_vec(),
        sb.manifest_brick,
        sb.manifest_brick_count,
    );
    push(
        "block_len_below_data_stored_len",
        patch_bytes(&table, e0_off + 24, &(e0.block_len / 2).to_le_bytes()),
        dir.clone(),
        sb.manifest_brick,
        sb.manifest_brick_count,
    );
    push(
        "block_len_above_max_data_stored_len",
        patch_bytes(&table, e0_off + 24, &(e0.block_len * 2).to_le_bytes()),
        dir.clone(),
        sb.manifest_brick,
        sb.manifest_brick_count,
    );
    push(
        "parity_start_not_contiguous",
        patch_bytes(
            &table,
            e1_off + 16,
            &(e1.parity_start_brick + 1).to_le_bytes(),
        ),
        dir.clone(),
        sb.manifest_brick,
        sb.manifest_brick_count,
    );
    push(
        "data_range_beyond_data_region",
        patch_bytes(
            &table,
            e1_off + 8,
            &(base.data_brick_count - u64::from(e1.data_count) + 1).to_le_bytes(),
        ),
        dir.clone(),
        sb.manifest_brick,
        sb.manifest_brick_count,
    );

    // Overlapping stripe data ranges: move stripe 1 onto [2,6), widen its
    // block_len to the maximum stored_len of that range and align its PARITY
    // bricks so only the final overlap check can fire.
    let overlap_start = e0.data_start_brick + 2;
    let overlap_count = usize::from(e1.data_count);
    let mut overlap_block_len = 0u32;
    for entry in base
        .directory
        .iter()
        .skip(overlap_start as usize)
        .take(overlap_count)
    {
        overlap_block_len = overlap_block_len.max(entry.stored_len);
    }
    let mut overlap_table = patch_bytes(&table, e1_off + 8, &overlap_start.to_le_bytes());
    overlap_table = patch_bytes(
        &overlap_table,
        e1_off + 24,
        &overlap_block_len.to_le_bytes(),
    );
    let mut overlap_dir = dir.clone();
    for j in 0..u64::from(e1.parity_count) {
        let brick = (e1.parity_start_brick + j) as usize;
        overlap_dir = patch_bytes(
            &overlap_dir,
            brick * BRICK_DIR_ENTRY_LEN + DIR_STORED_LEN_OFFSET,
            &overlap_block_len.to_le_bytes(),
        );
    }
    push(
        "data_ranges_overlap",
        overlap_table,
        overlap_dir,
        sb.manifest_brick,
        sb.manifest_brick_count,
    );

    push(
        "parity_directory_count_mismatch",
        table.clone(),
        patch_bytes(&dir, DIR_FLAGS_OFFSET, &BRICK_FLAG_PARITY.to_le_bytes()),
        sb.manifest_brick,
        sb.manifest_brick_count,
    );
    let data_marked = patch_bytes(
        &dir,
        e0.data_start_brick as usize * BRICK_DIR_ENTRY_LEN + DIR_FLAGS_OFFSET,
        &BRICK_FLAG_PARITY.to_le_bytes(),
    );
    let data_marked = patch_bytes(
        &data_marked,
        e0.parity_start_brick as usize * BRICK_DIR_ENTRY_LEN + DIR_FLAGS_OFFSET,
        &0u16.to_le_bytes(),
    );
    push(
        "data_brick_marked_parity",
        table.clone(),
        data_marked,
        sb.manifest_brick,
        sb.manifest_brick_count,
    );
    let manifest_marked = patch_bytes(
        &dir,
        sb.manifest_brick as usize * BRICK_DIR_ENTRY_LEN + DIR_FLAGS_OFFSET,
        &BRICK_FLAG_PARITY.to_le_bytes(),
    );
    let manifest_marked = patch_bytes(
        &manifest_marked,
        last_parity * BRICK_DIR_ENTRY_LEN + DIR_FLAGS_OFFSET,
        &0u16.to_le_bytes(),
    );
    push(
        "manifest_brick_marked_parity",
        table.clone(),
        manifest_marked,
        sb.manifest_brick,
        sb.manifest_brick_count,
    );
    push(
        "parity_stored_len_mismatch",
        table.clone(),
        patch_bytes(
            &dir,
            e0.parity_start_brick as usize * BRICK_DIR_ENTRY_LEN + DIR_STORED_LEN_OFFSET,
            &(e0.block_len / 2).to_le_bytes(),
        ),
        sb.manifest_brick,
        sb.manifest_brick_count,
    );
    Ok(cases)
}

fn superblock_cases(base: &FecArchive) -> Result<Vec<SuperblockCase>, PaktError> {
    let primary = base.sb_primary();
    let original = &base.bytes[primary..primary + SUPERBLOCK_LEN];
    let (slots_start, slots_end) = base.key_slots_range();
    let key_slots_bytes = (slots_end - slots_start) as u64;
    let file_len = base.bytes.len() as u64;
    let sb = &base.sb;

    let mut cases = Vec::new();
    let mut push = |name: &'static str, expected: ErrorCode, edits: Vec<(usize, Vec<u8>)>| {
        let mut buf = [0u8; SUPERBLOCK_LEN];
        buf.copy_from_slice(original);
        for (offset, bytes) in edits {
            buf[offset..offset + bytes.len()].copy_from_slice(&bytes);
        }
        let crc = crc32c(&buf[..SUPERBLOCK_CRC_COVERED_LEN]);
        buf[SUPERBLOCK_CRC_OFFSET..SUPERBLOCK_CRC_OFFSET + 4].copy_from_slice(&crc.to_le_bytes());
        cases.push(SuperblockCase {
            name,
            bytes: buf,
            file_len,
            key_slots_bytes,
            expected,
        });
    };

    push(
        "fec_flag_cleared",
        ErrorCode::Format,
        vec![(
            SB_FLAGS_OFFSET,
            (sb.flags & !SB_FLAG_FEC).to_le_bytes().to_vec(),
        )],
    );
    push(
        "fec_table_len_not_4_plus_64n",
        ErrorCode::Format,
        vec![(
            SB_FEC_TABLE_LEN_OFFSET,
            (sb.fec_table_len + 1).to_le_bytes().to_vec(),
        )],
    );
    push(
        "fec_table_len_below_68",
        ErrorCode::Format,
        vec![(SB_FEC_TABLE_LEN_OFFSET, 4u32.to_le_bytes().to_vec())],
    );
    push(
        "fec_table_offset_not_adjacent",
        ErrorCode::Format,
        vec![(
            SB_FEC_TABLE_OFFSET,
            (sb.fec_table_offset + 16).to_le_bytes().to_vec(),
        )],
    );
    push(
        "fec_table_not_abutting_keyslots",
        ErrorCode::Format,
        vec![
            (
                SB_BRICK_DIR_OFFSET,
                (sb.brick_dir_offset + 16).to_le_bytes().to_vec(),
            ),
            (
                SB_FEC_TABLE_OFFSET,
                (sb.fec_table_offset + 16).to_le_bytes().to_vec(),
            ),
            (
                SB_KEY_SLOTS_OFFSET,
                (sb.key_slots_offset + 16).to_le_bytes().to_vec(),
            ),
        ],
    );
    push(
        "manifest_brick_beyond_total",
        ErrorCode::Format,
        vec![(
            SB_MANIFEST_BRICK_OFFSET,
            (sb.total_bricks + 1).to_le_bytes().to_vec(),
        )],
    );
    push(
        "unknown_flag_bit",
        ErrorCode::FlagUnknown,
        vec![(SB_FLAGS_OFFSET, (sb.flags | 0x10).to_le_bytes().to_vec())],
    );
    push(
        "pad_unit_illegal",
        ErrorCode::Format,
        vec![(SB_PAD_UNIT_OFFSET, 1000u32.to_le_bytes().to_vec())],
    );
    push(
        "max_frame_raw_out_of_range",
        ErrorCode::Format,
        vec![(SB_MAX_FRAME_RAW_OFFSET, 0u32.to_le_bytes().to_vec())],
    );
    push(
        "total_bricks_zero",
        ErrorCode::Format,
        vec![(SB_TOTAL_BRICKS_OFFSET, 0u64.to_le_bytes().to_vec())],
    );
    push(
        "manifest_brick_count_zero",
        ErrorCode::Format,
        vec![(SB_MANIFEST_COUNT_OFFSET, 0u32.to_le_bytes().to_vec())],
    );
    Ok(cases)
}

fn archive_cases(base: &FecArchive) -> Result<Vec<ArchiveCase>, PaktError> {
    let dir_start = base.sb.brick_dir_offset as usize;
    let table_start = base.sb.fec_table_offset as usize;
    let primary = base.sb_primary();
    let mirror = primary + SUPERBLOCK_LEN;
    let e0 = base
        .table
        .entries
        .first()
        .ok_or_else(|| format_err("v8 FEC table is empty"))?;
    let e1 = base
        .table
        .entries
        .get(1)
        .ok_or_else(|| format_err("v8 FEC table needs two stripes"))?;
    let data_brick = e0.data_start_brick as usize + 1;
    let data_brick_stripe1 = e1.data_start_brick as usize + 1;
    let parity_brick = (e0.parity_start_brick + 1) as usize;
    let parity_brick_stripe1 = e1.parity_start_brick as usize;
    let manifest_brick = base.sb.manifest_brick as usize;

    Ok(vec![
        ArchiveCase {
            name: "brick_dir_hash_mismatch",
            patches: vec![flip_patch(
                &base.bytes,
                dir_start + 3 * BRICK_DIR_ENTRY_LEN + DIR_STORED_LEN_OFFSET,
            )?],
            expected: ErrorCode::HashMismatch,
        },
        ArchiveCase {
            name: "fec_table_hash_mismatch",
            patches: vec![flip_patch(
                &base.bytes,
                table_start + FEC_TABLE_HEADER_LEN + FEC_TABLE_ENTRY_LEN + 63,
            )?],
            expected: ErrorCode::HashMismatch,
        },
        ArchiveCase {
            name: "sb_mac_mismatch",
            patches: vec![
                flip_patch(&base.bytes, primary + SUPERBLOCK_MAC_OFFSET)?,
                flip_patch(&base.bytes, mirror + SUPERBLOCK_MAC_OFFSET)?,
            ],
            expected: ErrorCode::SbMac,
        },
        ArchiveCase {
            name: "data_brick_header_mismatch",
            patches: vec![flip_patch(
                &base.bytes,
                base.brick_offset(data_brick) + DIR_STORED_LEN_OFFSET,
            )?],
            expected: ErrorCode::BrickHeader,
        },
        ArchiveCase {
            name: "parity_brick_header_mismatch",
            patches: vec![flip_patch(
                &base.bytes,
                base.brick_offset(parity_brick) + DIR_FLAGS_OFFSET,
            )?],
            expected: ErrorCode::BrickHeader,
        },
        ArchiveCase {
            name: "manifest_brick_header_mismatch",
            patches: vec![flip_patch(&base.bytes, base.brick_offset(manifest_brick))?],
            expected: ErrorCode::BrickHeader,
        },
        ArchiveCase {
            name: "data_payload_tamper",
            patches: vec![flip_patch(
                &base.bytes,
                base.payload_start(data_brick_stripe1) + 8,
            )?],
            expected: ErrorCode::BrickAuth,
        },
        ArchiveCase {
            name: "parity_payload_tamper",
            patches: vec![flip_patch(
                &base.bytes,
                base.payload_start(parity_brick_stripe1) + 8,
            )?],
            expected: ErrorCode::BrickAuth,
        },
    ])
}

/// Re-seal both superblock copies after a FEC table edit: recompute
/// `fec_table_hash`, `sb_mac` and `sb_crc32c` so the reader reaches the
/// `parity_mac` check instead of stopping at the hash check.
fn reseal_patches(base: &FecArchive, table_bytes: &[u8]) -> Result<Vec<Patch>, PaktError> {
    let mut sb = base.sb;
    sb.fec_table_hash = blake3_hash(table_bytes);
    let first = sb.to_bytes()?;
    sb.sb_mac = sb_mac(&V8_DEK, &first[..SUPERBLOCK_MAC_OFFSET])?;
    let encoded = sb.to_bytes()?;
    let primary = base.sb_primary();
    let mirror = primary + SUPERBLOCK_LEN;
    let mut patches = Vec::new();
    for offset in [primary, mirror] {
        patches.push(Patch {
            offset: offset + SB_FEC_TABLE_HASH_OFFSET,
            bytes: encoded[SB_FEC_TABLE_HASH_OFFSET..SB_FEC_TABLE_HASH_OFFSET + 32].to_vec(),
        });
        patches.push(Patch {
            offset: offset + SUPERBLOCK_MAC_OFFSET,
            bytes: encoded[SUPERBLOCK_MAC_OFFSET..SUPERBLOCK_MAC_OFFSET + 32].to_vec(),
        });
        patches.push(Patch {
            offset: offset + SUPERBLOCK_CRC_OFFSET,
            bytes: encoded[SUPERBLOCK_CRC_OFFSET..SUPERBLOCK_CRC_OFFSET + 4].to_vec(),
        });
    }
    Ok(patches)
}

fn parity_mac_tamper_patches(base: &FecArchive) -> Result<Vec<Patch>, PaktError> {
    let table_start = base.sb.fec_table_offset as usize;
    let mac_offset = table_start + FEC_TABLE_HEADER_LEN + 32;
    let mac_patch = flip_patch(&base.bytes, mac_offset)?;
    let mut table = base.table_bytes().to_vec();
    table[FEC_TABLE_HEADER_LEN + 32] ^= 1;
    let mut patches = vec![mac_patch];
    patches.extend(reseal_patches(base, &table)?);
    Ok(patches)
}

fn repair_positive(base: &FecArchive) -> Result<RepairPositive, PaktError> {
    let e0 = base
        .table
        .entries
        .first()
        .ok_or_else(|| format_err("v8 FEC table is empty"))?;
    let data_brick = (e0.data_start_brick + 2) as usize;
    let parity_brick = e0.parity_start_brick as usize;
    let patches = vec![
        flip_patch(&base.bytes, base.payload_start(data_brick) + 8)?,
        flip_patch(&base.bytes, base.brick_offset(parity_brick))?,
    ];
    let damaged = apply_patches(&base.bytes, &patches)?;
    Ok(RepairPositive {
        damaged_sha256: sha256_hex(&damaged),
        patches,
        missing: vec![data_brick as u64, parity_brick as u64],
        expected_repaired: 2,
    })
}

fn repair_cases(base: &FecArchive) -> Result<Vec<RepairCase>, PaktError> {
    let e0 = base
        .table
        .entries
        .first()
        .ok_or_else(|| format_err("v8 FEC table is empty"))?;
    let data_start = e0.data_start_brick as usize;
    let data_brick = data_start + 2;
    let parity_brick2 = (e0.parity_start_brick + 1) as usize;

    let mut cases = Vec::new();
    cases.push(RepairCase {
        name: "no_key_unlisted_parity_damage_merkle",
        keyed: false,
        missing: vec![data_brick as u64],
        patches: vec![flip_patch(
            &base.bytes,
            base.payload_start(parity_brick2) + 8,
        )?],
        expected: ErrorCode::Merkle,
    });
    cases.push(RepairCase {
        name: "no_key_too_many_erasures",
        keyed: false,
        missing: vec![
            data_start as u64,
            data_start as u64 + 1,
            data_start as u64 + 2,
        ],
        patches: Vec::new(),
        expected: ErrorCode::Format,
    });

    let mac_patches = parity_mac_tamper_patches(base)?;
    let mut mac_with_erasure = mac_patches.clone();
    mac_with_erasure.push(flip_patch(&base.bytes, base.payload_start(data_brick) + 8)?);
    cases.push(RepairCase {
        name: "keyed_parity_mac_tamper_with_data_erasure",
        keyed: true,
        missing: Vec::new(),
        patches: mac_with_erasure,
        expected: ErrorCode::BrickAuth,
    });
    cases.push(RepairCase {
        name: "keyed_parity_mac_tamper_only",
        keyed: true,
        missing: Vec::new(),
        patches: mac_patches,
        expected: ErrorCode::BrickAuth,
    });
    cases.push(RepairCase {
        name: "keyed_too_many_data_erasures",
        keyed: true,
        missing: Vec::new(),
        patches: vec![
            flip_patch(&base.bytes, base.payload_start(data_start) + 8)?,
            flip_patch(&base.bytes, base.payload_start(data_start + 1) + 8)?,
            flip_patch(&base.bytes, base.payload_start(data_start + 2) + 8)?,
        ],
        expected: ErrorCode::Format,
    });
    Ok(cases)
}

fn v8_suite() -> Result<V8Suite, PaktError> {
    let basic = basic_files();
    let tail_input = tail_files();
    let base = build_fec_archive(&basic, FecParams::new(V8_FEC_K, V8_FEC_R)?, None)?;
    check_basic_invariants(&base)?;

    let signing_key = SigningKeyPair::from_seeds(&fixture_ed_seed(), &fixture_ml_seed());
    let signed = build_fec_archive(
        &basic,
        FecParams::new(V8_FEC_K, V8_FEC_R)?,
        Some(&signing_key),
    )?;
    let tail = build_fec_archive(&tail_input, FecParams::new(V8_FEC_K, V8_TAIL_FEC_R)?, None)?;
    check_tail_invariants(&tail)?;

    let parity_mac_tamper = parity_mac_tamper_patches(&base)?;
    let tampered_bytes = apply_patches(&base.bytes, &parity_mac_tamper)?;
    let parity_mac_tamper_sha256 = sha256_hex(&tampered_bytes);

    Ok(V8Suite {
        table_cases: table_cases(&base)?,
        directory_cases: directory_cases(&base)?,
        layout_cases: layout_cases(&base)?,
        superblock_cases: superblock_cases(&base)?,
        archive_cases: archive_cases(&base)?,
        repair_positive: repair_positive(&base)?,
        repair_cases: repair_cases(&base)?,
        parity_mac_tamper,
        parity_mac_tamper_sha256,
        base,
        signed,
        tail,
        basic_files: basic,
        tail_files: tail_input,
        signing_key,
    })
}

fn files_json(files: &[V8File]) -> String {
    let items: Vec<String> = files
        .iter()
        .map(|file| {
            format!(
                "    {{\"path\": \"{}\", \"size\": {}, \"sha256\": \"{}\"}}",
                file.path,
                file.payload.len(),
                sha256_hex(&file.payload)
            )
        })
        .collect();
    format!("  \"files\": [\n{}\n  ]", items.join(",\n"))
}

fn superblock_json(archive: &FecArchive) -> String {
    let sb = &archive.sb;
    let primary = archive.sb_primary();
    format!(
        "  \"superblock\": {{\n    \"flags\": {},\n    \"total_bricks\": {},\n    \"manifest_brick\": {},\n    \"manifest_brick_count\": {},\n    \"pad_unit\": {},\n    \"max_frame_raw\": {},\n    \"max_decoder_mem_kib\": {},\n    \"generation\": {},\n    \"prev_superblock\": {},\n    \"brick_dir_offset\": {},\n    \"fec_table_offset\": {},\n    \"fec_table_len\": {},\n    \"key_slots_offset\": {},\n    \"key_slot_count\": {},\n    \"signature_offset\": {},\n    \"signature_len\": {},\n    \"superblock_offset\": {},\n    \"superblock_mirror_offset\": {},\n    \"merkle_root_hex\": \"{}\",\n    \"brick_dir_hash_hex\": \"{}\",\n    \"fec_table_hash_hex\": \"{}\",\n    \"key_slots_hash_hex\": \"{}\",\n    \"sb_mac_hex\": \"{}\"\n  }}",
        sb.flags,
        sb.total_bricks,
        sb.manifest_brick,
        sb.manifest_brick_count,
        sb.pad_unit,
        sb.max_frame_raw,
        sb.max_decoder_mem_kib,
        sb.generation,
        sb.prev_superblock,
        sb.brick_dir_offset,
        sb.fec_table_offset,
        sb.fec_table_len,
        sb.key_slots_offset,
        sb.key_slot_count,
        sb.signature_offset,
        sb.signature_len,
        primary,
        primary + SUPERBLOCK_LEN,
        hexutil::encode(&sb.merkle_root),
        hexutil::encode(&sb.brick_dir_hash),
        hexutil::encode(&sb.fec_table_hash),
        hexutil::encode(&sb.key_slots_hash),
        hexutil::encode(&sb.sb_mac),
    )
}

fn directory_json(directory: &[DirectoryEntry]) -> String {
    let items: Vec<String> = directory
        .iter()
        .enumerate()
        .map(|(idx, entry)| {
            format!(
                "    {{\"brick\": {}, \"brick_offset\": {}, \"stored_len\": {}, \"flags\": {}, \"reserved\": {}}}",
                idx, entry.brick_offset, entry.stored_len, entry.flags, entry.reserved
            )
        })
        .collect();
    format!("  \"directory\": [\n{}\n  ]", items.join(",\n"))
}

fn fec_table_json(table: &FecTable) -> String {
    let items: Vec<String> = table
        .entries
        .iter()
        .map(|entry| {
            format!(
                "    {{\"stripe_id\": {}, \"data_count\": {}, \"parity_count\": {}, \"data_start_brick\": {}, \"parity_start_brick\": {}, \"block_len\": {}, \"parity_mac_hex\": \"{}\"}}",
                entry.stripe_id,
                entry.data_count,
                entry.parity_count,
                entry.data_start_brick,
                entry.parity_start_brick,
                entry.block_len,
                hexutil::encode(&entry.parity_mac)
            )
        })
        .collect();
    format!("  \"fec_table\": [\n{}\n  ]", items.join(",\n"))
}

fn leaves_json(leaves: &[[u8; 32]]) -> String {
    let items: Vec<String> = leaves
        .iter()
        .map(|leaf| format!("    \"{}\"", hexutil::encode(leaf)))
        .collect();
    format!("  \"leaf_hashes_hex\": [\n{}\n  ]", items.join(",\n"))
}

fn parity_payloads_json(archive: &FecArchive) -> String {
    let mut items = Vec::new();
    for entry in &archive.table.entries {
        for j in 0..u64::from(entry.parity_count) {
            let brick = (entry.parity_start_brick + j) as usize;
            items.push(format!(
                "    \"{}\": \"{}\"",
                brick,
                hexutil::encode(archive.payload(brick))
            ));
        }
    }
    format!("  \"parity_payloads_hex\": {{\n{}\n  }}", items.join(",\n"))
}

fn stored_lens_json(archive: &FecArchive) -> String {
    let items: Vec<String> = archive.directory[..archive.data_brick_count as usize]
        .iter()
        .map(|entry| entry.stored_len.to_string())
        .collect();
    format!("[{}]", items.join(", "))
}

fn archive_json(archive: &FecArchive) -> String {
    format!(
        "  \"archive_len\": {},\n  \"archive_sha256\": \"{}\",\n  \"archive_hex\": \"{}\"",
        archive.bytes.len(),
        sha256_hex(&archive.bytes),
        hexutil::encode(&archive.bytes)
    )
}

fn archive_vector_json(
    id: &str,
    description: &str,
    extra: &str,
    archive: &FecArchive,
    files: &[V8File],
    fec_k: u16,
    fec_r: u16,
) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str(&format!(
        "  \"vector_set\": \"v8\",\n  \"id\": \"{id}\",\n  \"description\": \"{description}\",\n"
    ));
    out.push_str(extra);
    out.push_str("  \"secret\": \"plaintext\",\n");
    out.push_str(&format!(
        "  \"fec\": {{\"k\": {fec_k}, \"r\": {fec_r}, \"stripes\": {}}},\n",
        archive.table.entries.len()
    ));
    out.push_str(&format!(
        "  \"pad_unit\": {V8_PAD_UNIT},\n  \"max_frame_raw\": {V8_MAX_FRAME_RAW},\n"
    ));
    out.push_str(&format!(
        "  \"uuid_hex\": \"{}\",\n  \"created_ns\": {V8_TS_NS},\n  \"salt_hex\": \"{}\",\n  \"dek_hex\": \"{}\",\n",
        hexutil::encode(&V8_UUID),
        hexutil::encode(&V8_SALT),
        hexutil::encode(&V8_DEK)
    ));
    out.push_str(&files_json(files));
    out.push_str(",\n");
    out.push_str(&superblock_json(archive));
    out.push_str(",\n");
    out.push_str(&directory_json(&archive.directory));
    out.push_str(",\n");
    out.push_str(&fec_table_json(&archive.table));
    out.push_str(",\n");
    out.push_str(&leaves_json(&archive.leaves));
    out.push_str(",\n");
    out.push_str(&parity_payloads_json(archive));
    out.push_str(",\n");
    out.push_str(&format!(
        "  \"data_brick_count\": {},\n",
        archive.data_brick_count
    ));
    out.push_str(&format!(
        "  \"data_brick_stored_lens\": {},\n",
        stored_lens_json(archive)
    ));
    out.push_str(&archive_json(archive));
    out.push_str("\n}\n");
    out
}

fn patches_json(patches: &[Patch]) -> String {
    let items: Vec<String> = patches.iter().map(Patch::json).collect();
    format!("[{}]", items.join(", "))
}

fn u64_list_json(values: &[u64]) -> String {
    let items: Vec<String> = values.iter().map(u64::to_string).collect();
    format!("[{}]", items.join(", "))
}

fn table_cases_json(cases: &[TableCase]) -> String {
    let items: Vec<String> = cases
        .iter()
        .map(|case| {
            format!(
                "    {{\"name\": \"{}\", \"fec_table_hex\": \"{}\", \"expected_error\": \"{}\", \"expected_error_code\": {}}}",
                case.name,
                hexutil::encode(&case.table),
                case.expected.name(),
                case.expected.code()
            )
        })
        .collect();
    format!(
        "  \"fec_table_decode_cases\": [\n{}\n  ]",
        items.join(",\n")
    )
}

fn directory_cases_json(cases: &[DirectoryCase]) -> String {
    let items: Vec<String> = cases
        .iter()
        .map(|case| {
            format!(
                "    {{\"name\": \"{}\", \"directory_entry_hex\": \"{}\", \"expected_error\": \"{}\", \"expected_error_code\": {}}}",
                case.name,
                hexutil::encode(&case.entry),
                case.expected.name(),
                case.expected.code()
            )
        })
        .collect();
    format!(
        "  \"directory_entry_decode_cases\": [\n{}\n  ]",
        items.join(",\n")
    )
}

fn layout_cases_json(cases: &[LayoutCase]) -> String {
    let items: Vec<String> = cases
        .iter()
        .map(|case| {
            format!(
                "    {{\"name\": \"{}\", \"fec_table_hex\": \"{}\", \"directory_hex\": \"{}\", \"total_bricks\": {}, \"manifest_brick\": {}, \"manifest_brick_count\": {}, \"expected_error\": \"{}\", \"expected_error_code\": {}}}",
                case.name,
                hexutil::encode(&case.table),
                hexutil::encode(&case.directory),
                case.total_bricks,
                case.manifest_brick,
                case.manifest_brick_count,
                case.expected.name(),
                case.expected.code()
            )
        })
        .collect();
    format!(
        "  \"fec_table_layout_cases\": [\n{}\n  ]",
        items.join(",\n")
    )
}

fn superblock_cases_json(cases: &[SuperblockCase]) -> String {
    let items: Vec<String> = cases
        .iter()
        .map(|case| {
            format!(
                "    {{\"name\": \"{}\", \"superblock_hex\": \"{}\", \"file_len\": {}, \"key_slots_bytes\": {}, \"expected_error\": \"{}\", \"expected_error_code\": {}}}",
                case.name,
                hexutil::encode(&case.bytes),
                case.file_len,
                case.key_slots_bytes,
                case.expected.name(),
                case.expected.code()
            )
        })
        .collect();
    format!(
        "  \"superblock_offset_cases\": [\n{}\n  ]",
        items.join(",\n")
    )
}

fn archive_cases_json(cases: &[ArchiveCase]) -> String {
    let items: Vec<String> = cases
        .iter()
        .map(|case| {
            format!(
                "    {{\"name\": \"{}\", \"patches\": {}, \"expected_error\": \"{}\", \"expected_error_code\": {}}}",
                case.name,
                patches_json(&case.patches),
                case.expected.name(),
                case.expected.code()
            )
        })
        .collect();
    format!("  \"archive_verify_cases\": [\n{}\n  ]", items.join(",\n"))
}

fn repair_cases_json(cases: &[RepairCase], base: &FecArchive) -> Result<String, PaktError> {
    let mut items = Vec::new();
    for case in cases {
        let damaged = apply_patches(&base.bytes, &case.patches)?;
        items.push(format!(
            "    {{\"name\": \"{}\", \"mode\": \"{}\", \"secret\": \"{}\", \"missing\": {}, \"patches\": {}, \"damaged_archive_sha256\": \"{}\", \"expected_error\": \"{}\", \"expected_error_code\": {}, \"expected_archive_unchanged\": true}}",
            case.name,
            if case.keyed { "keyed" } else { "no_key" },
            if case.keyed { "plaintext" } else { "none" },
            u64_list_json(&case.missing),
            patches_json(&case.patches),
            sha256_hex(&damaged),
            case.expected.name(),
            case.expected.code()
        ));
    }
    Ok(format!("  \"repair_cases\": [\n{}\n  ]", items.join(",\n")))
}

/// Build all v8 golden vector files deterministically.
pub fn build_v8_vector_files() -> Result<Vec<VectorFile>, PaktError> {
    let suite = v8_suite()?;
    let base = &suite.base;
    let base_sha = sha256_hex(&base.bytes);
    let mut files = Vec::new();

    let v800 = archive_vector_json(
        "V8.00",
        "Deterministic plaintext FEC archive: k=4 r=2, two stripes with unequal data brick lengths and per-stripe block_len, full directory / FEC table / PARITY payload / parity_mac / Merkle evidence",
        "  \"expected_error\": \"none\",\n",
        base,
        &suite.basic_files,
        V8_FEC_K,
        V8_FEC_R,
    );
    files.push(VectorFile {
        name: "v800_fec_archive_basic.json",
        contents: v800,
    });

    let key = &suite.signing_key;
    let signed_sb = &suite.signed.sb;
    let sig_start = signed_sb.signature_offset as usize;
    let sig_extra = format!(
        "  \"expected_error\": \"none\",\n  \"ed25519_seed_hex\": \"{}\",\n  \"ml_dsa_65_seed_hex\": \"{}\",\n  \"key_fingerprint_hex\": \"{}\",\n  \"signature_message_len\": {},\n  \"signature_block_len\": {},\n  \"signature_block_hex\": \"{}\",\n",
        hexutil::encode(&fixture_ed_seed()),
        hexutil::encode(&fixture_ml_seed()),
        hexutil::encode(&key.fingerprint()),
        SIGNATURE_MESSAGE_LEN,
        SIGNATURE_BLOCK_LEN,
        hexutil::encode(&suite.signed.bytes[sig_start..sig_start + SIGNATURE_BLOCK_LEN]),
    );
    let v801 = archive_vector_json(
        "V8.01",
        "FEC archive with a dual Ed25519 + ML-DSA-65 PAKSIGN1 signature block: FEC layout, parity_mac and signature evidence in one archive",
        &sig_extra,
        &suite.signed,
        &suite.basic_files,
        V8_FEC_K,
        V8_FEC_R,
    );
    files.push(VectorFile {
        name: "v801_fec_signed_archive.json",
        contents: v801,
    });

    let stripe = &suite.tail.table.entries[0];
    let first_uncovered = stripe.data_start_brick + u64::from(stripe.data_count);
    let uncovered: Vec<u64> = (first_uncovered..suite.tail.data_brick_count).collect();
    let tail_extra = format!(
        "  \"expected_error\": \"none\",\n  \"uncovered_tail_bricks\": {},\n",
        u64_list_json(&uncovered)
    );
    let v802 = archive_vector_json(
        "V8.02",
        "FEC archive with k=4 r=1 and two trailing data bricks that never reach a full stripe: tail bricks stay out of the FEC table and manifest_brick follows the PARITY region",
        &tail_extra,
        &suite.tail,
        &suite.tail_files,
        V8_FEC_K,
        V8_TAIL_FEC_R,
    );
    files.push(VectorFile {
        name: "v802_fec_tail_uncovered.json",
        contents: v802,
    });

    let rp = &suite.repair_positive;
    let mut v803 = String::new();
    v803.push_str("{\n  \"vector_set\": \"v8\",\n  \"id\": \"V8.03\",\n");
    v803.push_str("  \"description\": \"Repair positive derived from V8.00: one data payload byte and one PARITY brick header byte are damaged; no-key repair with an explicit --missing list and keyed repair with automatic localisation both restore the V8.00 bytes\",\n");
    v803.push_str(&format!(
        "  \"source\": \"V8.00\",\n  \"source_archive_sha256\": \"{base_sha}\",\n"
    ));
    v803.push_str(&format!(
        "  \"patches\": {},\n  \"damaged_bricks\": {},\n  \"damaged_archive_sha256\": \"{}\",\n",
        patches_json(&rp.patches),
        u64_list_json(&rp.missing),
        rp.damaged_sha256
    ));
    v803.push_str(&format!(
        "  \"no_key\": {{\"missing\": {}, \"expected_repaired_bricks\": {}, \"expected_repaired_sha256\": \"{base_sha}\", \"expected_stdout_suffix\": \"(no-key: structural repair only; authenticity not verified)\"}},\n",
        u64_list_json(&rp.missing),
        rp.expected_repaired
    ));
    v803.push_str(&format!(
        "  \"keyed\": {{\"secret\": \"plaintext\", \"expected_repaired_bricks\": {}, \"expected_repaired_sha256\": \"{base_sha}\", \"expected_stdout_suffix\": \"(keyed; archive verified)\"}}\n",
        rp.expected_repaired
    ));
    v803.push_str("}\n");
    files.push(VectorFile {
        name: "v803_fec_repair_positive.json",
        contents: v803,
    });

    let mut v804 = String::new();
    v804.push_str("{\n  \"vector_set\": \"v8\",\n  \"id\": \"V8.04\",\n");
    v804.push_str("  \"description\": \"Structural FEC negatives derived from V8.00: FEC table decode, static layout (directory / stripe order / ranges / manifest adjacency), superblock offsets and flags, and archive-level hash / brick-header / payload tampering with expected error codes\",\n");
    v804.push_str(&format!(
        "  \"source\": \"V8.00\",\n  \"source_archive_sha256\": \"{base_sha}\",\n"
    ));
    v804.push_str(&table_cases_json(&suite.table_cases));
    v804.push_str(",\n");
    v804.push_str(&directory_cases_json(&suite.directory_cases));
    v804.push_str(",\n");
    v804.push_str(&layout_cases_json(&suite.layout_cases));
    v804.push_str(",\n");
    v804.push_str(&superblock_cases_json(&suite.superblock_cases));
    v804.push_str(",\n");
    v804.push_str(&archive_cases_json(&suite.archive_cases));
    v804.push_str("\n}\n");
    files.push(VectorFile {
        name: "v804_fec_structural_negative_blocks.json",
        contents: v804,
    });

    let mut v805 = String::new();
    v805.push_str("{\n  \"vector_set\": \"v8\",\n  \"id\": \"V8.05\",\n");
    v805.push_str("  \"description\": \"parity_mac tampering and repair failure cases derived from V8.00: FEC table parity_mac flipped with re-sealed fec_table_hash / sb_mac / sb_crc32c, unlisted silent damage, too many erasures and keyed repair refusals with expected error codes\",\n");
    v805.push_str(&format!(
        "  \"source\": \"V8.00\",\n  \"source_archive_sha256\": \"{base_sha}\",\n"
    ));
    v805.push_str(&format!(
        "  \"parity_mac_tamper_archive\": {{\"patches\": {}, \"archive_sha256\": \"{}\", \"verify_expected_error\": \"{}\", \"verify_expected_error_code\": {}, \"note\": \"fec_table_hash, sb_mac and sb_crc32c are re-sealed in both superblock copies so verification reaches the parity_mac check\"}},\n",
        patches_json(&suite.parity_mac_tamper),
        suite.parity_mac_tamper_sha256,
        ErrorCode::BrickAuth.name(),
        ErrorCode::BrickAuth.code()
    ));
    v805.push_str(&repair_cases_json(&suite.repair_cases, base)?);
    v805.push_str("\n}\n");
    files.push(VectorFile {
        name: "v805_fec_mac_and_repair_failures.json",
        contents: v805,
    });

    Ok(files)
}

pub fn manifest_text_v8(files: &[VectorFile]) -> String {
    manifest_text(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn suite() -> V8Suite {
        v8_suite().expect("v8 suite")
    }

    fn temp_archive_path(tag: &str) -> std::path::PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!("pakt-v8-{}-{}.pakt", std::process::id(), tag));
        path
    }

    #[test]
    fn v8_vectors_are_deterministic() {
        let first = build_v8_vector_files().expect("v8 vectors");
        let second = build_v8_vector_files().expect("v8 vectors");
        assert_eq!(first.len(), 6);
        for (a, b) in first.iter().zip(second.iter()) {
            assert_eq!(a.name, b.name);
            assert_eq!(a.contents, b.contents);
        }
    }

    #[test]
    fn v8_basic_archive_matches_frozen_layout() {
        let suite = suite();
        let base = &suite.base;
        assert_eq!(base.table.entries.len(), 2);
        assert_eq!(base.data_brick_count, 8);
        assert_eq!(base.sb.total_bricks, 13);
        assert_eq!(base.sb.manifest_brick, 12);
        let lens: Vec<u32> = base.directory[..8]
            .iter()
            .map(|entry| entry.stored_len)
            .collect();
        assert!(
            lens.iter().any(|&len| len != lens[0]),
            "data bricks must not all share one stored_len"
        );
        assert_ne!(
            base.table.entries[0].block_len,
            base.table.entries[1].block_len
        );
    }

    #[test]
    fn v8_signed_archive_verifies_with_fixture_key() {
        let suite = suite();
        assert_eq!(
            suite.signed.sb.signature_len as usize, SIGNATURE_BLOCK_LEN,
            "signed vector must carry a full signature block"
        );
        assert_eq!(suite.signed.table.entries.len(), 2);
        assert_eq!(suite.signed.data_brick_count, 8);
    }

    #[test]
    fn v8_tail_archive_leaves_uncovered_bricks() {
        let suite = suite();
        let tail = &suite.tail;
        assert_eq!(tail.table.entries.len(), 1);
        assert_eq!(tail.data_brick_count, 6);
        assert_eq!(tail.sb.manifest_brick, 7);
        assert_eq!(tail.sb.total_bricks, 8);
        assert_eq!(tail.directory[4].flags & BRICK_FLAG_PARITY, 0);
        assert_eq!(tail.directory[5].flags & BRICK_FLAG_PARITY, 0);
    }

    #[test]
    fn v8_table_decode_cases_report_expected_codes() {
        let suite = suite();
        for case in &suite.table_cases {
            match FecTable::decode(&case.table) {
                Ok(_) => panic!("case {} unexpectedly decoded", case.name),
                Err(err) => assert_eq!(err.code, case.expected, "case {}", case.name),
            }
        }
    }

    #[test]
    fn v8_directory_decode_cases_report_expected_codes() {
        let suite = suite();
        for case in &suite.directory_cases {
            match DirectoryEntry::decode(&case.entry) {
                Ok(_) => panic!("case {} unexpectedly decoded", case.name),
                Err(err) => assert_eq!(err.code, case.expected, "case {}", case.name),
            }
        }
    }

    #[test]
    fn v8_layout_cases_report_expected_codes() {
        let suite = suite();
        for case in &suite.layout_cases {
            let table = match FecTable::decode(&case.table) {
                Ok(table) => table,
                Err(err) => panic!("case {} table must decode: {err}", case.name),
            };
            let mut directory = Vec::new();
            for chunk in case.directory.as_chunks::<BRICK_DIR_ENTRY_LEN>().0 {
                match DirectoryEntry::decode(chunk) {
                    Ok(entry) => directory.push(entry),
                    Err(err) => panic!("case {} directory must decode: {err}", case.name),
                }
            }
            match table.validate_directory_layout(
                case.total_bricks,
                case.manifest_brick,
                case.manifest_brick_count,
                &directory,
            ) {
                Ok(()) => panic!("case {} unexpectedly passed layout validation", case.name),
                Err(err) => assert_eq!(err.code, case.expected, "case {}", case.name),
            }
        }
    }

    #[test]
    fn v8_superblock_cases_report_expected_codes() {
        let suite = suite();
        for case in &suite.superblock_cases {
            let result = Superblock::from_bytes(&case.bytes)
                .and_then(|sb| sb.validate_offsets(case.file_len, case.key_slots_bytes));
            match result {
                Ok(_) => panic!("case {} unexpectedly validated", case.name),
                Err(err) => assert_eq!(err.code, case.expected, "case {}", case.name),
            }
        }
    }

    #[test]
    fn v8_archive_cases_report_expected_codes() {
        let suite = suite();
        for case in &suite.archive_cases {
            let bytes = apply_patches(&suite.base.bytes, &case.patches).expect("patches");
            let source = MemorySource::new(&bytes);
            match verify_archive_source_with_options(
                &source,
                bytes.len() as u64,
                Secret::Plaintext,
                None,
                ReadOptions::sequential(),
            ) {
                Ok(_) => panic!("case {} unexpectedly verified", case.name),
                Err(err) => assert_eq!(err.code, case.expected, "case {}", case.name),
            }
        }
    }

    #[test]
    fn v8_parity_mac_tamper_archive_fails_verify() {
        let suite = suite();
        let bytes =
            apply_patches(&suite.base.bytes, &suite.parity_mac_tamper).expect("tamper patches");
        assert_eq!(sha256_hex(&bytes), suite.parity_mac_tamper_sha256);
        let source = MemorySource::new(&bytes);
        match verify_archive_source_with_options(
            &source,
            bytes.len() as u64,
            Secret::Plaintext,
            None,
            ReadOptions::sequential(),
        ) {
            Ok(_) => panic!("parity_mac tamper unexpectedly verified"),
            Err(err) => assert_eq!(err.code, ErrorCode::BrickAuth),
        }
    }

    #[test]
    fn v8_repair_positive_restores_base_bytes() {
        let suite = suite();
        let positive = &suite.repair_positive;
        let damaged = apply_patches(&suite.base.bytes, &positive.patches).expect("patches");
        assert_eq!(sha256_hex(&damaged), positive.damaged_sha256);

        let no_key_path = temp_archive_path("v803-no-key");
        std::fs::write(&no_key_path, &damaged).expect("write damaged archive");
        match repair_no_key(&no_key_path, &positive.missing) {
            Ok(outcome) => {
                assert_eq!(outcome.repaired, positive.expected_repaired);
                assert_eq!(outcome.mode, RepairMode::NoKeyStructuralOnly);
            }
            Err(err) => panic!("no-key repair failed: {err}"),
        }
        let repaired = std::fs::read(&no_key_path).expect("read repaired archive");
        assert_eq!(
            repaired, suite.base.bytes,
            "no-key repair must restore the V8.00 bytes"
        );
        let _ = std::fs::remove_file(&no_key_path);

        let keyed_path = temp_archive_path("v803-keyed");
        std::fs::write(&keyed_path, &damaged).expect("write damaged archive");
        match repair_keyed(&keyed_path, Secret::Plaintext) {
            Ok(outcome) => {
                assert_eq!(outcome.repaired, positive.expected_repaired);
                assert_eq!(outcome.mode, RepairMode::Keyed { verified: true });
            }
            Err(err) => panic!("keyed repair failed: {err}"),
        }
        let repaired = std::fs::read(&keyed_path).expect("read repaired archive");
        assert_eq!(
            repaired, suite.base.bytes,
            "keyed repair must restore the V8.00 bytes"
        );
        let _ = std::fs::remove_file(&keyed_path);
    }

    #[test]
    fn v8_repair_negative_cases_leave_archive_untouched() {
        let suite = suite();
        for case in &suite.repair_cases {
            let damaged = apply_patches(&suite.base.bytes, &case.patches).expect("patches");
            let path = temp_archive_path(case.name);
            std::fs::write(&path, &damaged).expect("write damaged archive");
            let result = if case.keyed {
                repair_keyed(&path, Secret::Plaintext).map(|_| ())
            } else {
                repair_no_key(&path, &case.missing).map(|_| ())
            };
            match result {
                Ok(()) => panic!("case {} unexpectedly repaired", case.name),
                Err(err) => {
                    let expected_exit = if case.expected == ErrorCode::Arg {
                        2
                    } else {
                        i32::from(case.expected.code())
                    };
                    let actual_exit = err
                        .code()
                        .map(|code| {
                            if code == ErrorCode::Arg {
                                2
                            } else {
                                i32::from(code.code())
                            }
                        })
                        .unwrap_or(2);
                    assert_eq!(actual_exit, expected_exit, "case {}", case.name);
                }
            }
            let after = std::fs::read(&path).expect("read archive after failed repair");
            assert_eq!(
                after, damaged,
                "failed repair must leave the archive byte-identical: {}",
                case.name
            );
            let _ = std::fs::remove_file(&path);
        }
    }
}
