//! In-place FEC repair for `pakt repair` (M3-S2e, E-M3-04.3/04.4).
//!
//! No-key mode trusts an explicit `--missing` erasure list and checks only
//! keyless structure/hash/Merkle consistency. Keyed mode locates damaged data
//! payloads through brick AEAD and damaged parity payloads through
//! `parity_mac`, reconstructs stripes, and fully re-verifies the temporary
//! copy before atomically replacing the archive.

use crate::archive::Secret;
use crate::control::{OperationControl, ProgressPhase};
use crate::error::EngineError;
use crate::host::{self, TempGuard};
use crate::layout::{validate_generation_chain, validate_static_directory};
use crate::pipeline::ReadOptions;
use crate::source::{BrickSource, FileSource};
use pakt_crypto::brick::BrickAeadVerifier;
use pakt_crypto::fec::ParityMacHasher;
use pakt_crypto::hash::blake3_hash;
use pakt_crypto::merkle::{lift_hash, node_hash, LeafHasher};
use pakt_spec::brick::BrickHeader;
use pakt_spec::consts::{BRICK_DIR_ENTRY_LEN, BRICK_HEADER_LEN, SUPERBLOCK_TAIL_LEN};
use pakt_spec::directory::DirectoryEntry;
use pakt_spec::error::{ErrorCode, PaktError};
use pakt_spec::fec::{encode_parity_chunk, ErasurePlan, FecTable, FecTableEntry};
use pakt_spec::superblock::{select_from_tail, Superblock, SB_FLAG_FEC, SB_FLAG_SIGNED};
use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;

const FEC_REPAIR_CHUNK_LEN: usize = 65_536;

/// How the repaired archive was verified before publication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepairMode {
    /// Keyed repair: every brick and the final archive were re-verified with
    /// the supplied secret. `verified` is always `true` for a successful
    /// repair; the field makes the guarantee explicit to callers.
    Keyed { verified: bool },
    /// No-key repair: only keyless structure, hashes and the Merkle root were
    /// checked. Authenticity of encrypted payloads was not verified.
    NoKeyStructuralOnly,
}

/// Result of an in-place repair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RepairOutcome {
    /// Number of repaired bricks (FEC-reconstructed data/parity or restored
    /// headers), as counted by the engine.
    pub repaired: usize,
    /// Which verification guarantee holds for the published archive.
    pub mode: RepairMode,
}

fn pakt_err(code: ErrorCode, message: &'static str) -> PaktError {
    PaktError::new(code, message)
}

fn format_err(message: &'static str) -> PaktError {
    pakt_err(ErrorCode::Format, message)
}

fn arg_err(message: &'static str) -> PaktError {
    pakt_err(ErrorCode::Arg, message)
}

fn brick_auth_err(message: &'static str) -> PaktError {
    pakt_err(ErrorCode::BrickAuth, message)
}

fn local_budget_err(message: &'static str) -> PaktError {
    pakt_err(ErrorCode::LocalBudget, message)
}

fn to_usize(value: u64, context: &'static str) -> Result<usize, PaktError> {
    usize::try_from(value).map_err(|_| format_err(context))
}

fn alloc_bytes(len: usize, context: &'static str) -> Result<Vec<u8>, PaktError> {
    let mut buf = Vec::new();
    buf.try_reserve_exact(len)
        .map_err(|_| local_budget_err(context))?;
    buf.resize(len, 0);
    Ok(buf)
}

fn validate_archive_path(path: &Path) -> Result<(), EngineError> {
    let meta = fs::symlink_metadata(path).map_err(|e| EngineError::io("stat archive", e))?;
    if meta.file_type().is_symlink() {
        return Err(EngineError::arg("archive must not be a symlink"));
    }
    if !meta.is_file() {
        return Err(EngineError::arg("archive path is not a regular file"));
    }
    Ok(())
}

struct TempCopy {
    file: File,
    guard: TempGuard,
}

impl TempCopy {
    fn file_mut(&mut self) -> &mut File {
        &mut self.file
    }

    fn path(&self) -> &Path {
        self.guard.path()
    }

    fn commit(self, dest: &Path) -> Result<(), EngineError> {
        let TempCopy { file, mut guard } = self;
        file.sync_all()
            .map_err(|e| EngineError::io("sync repaired archive", e))?;
        drop(file);
        fs::rename(guard.path(), dest)
            .map_err(|e| EngineError::io("replace repaired archive", e))?;
        guard.disarm();
        Ok(())
    }
}

fn create_temp_copy(
    archive: &Path,
    source: &FileSource,
    file_len: u64,
    control: OperationControl<'_>,
) -> Result<TempCopy, EngineError> {
    let (file, guard) = host::create_temp_sibling(archive, true, "create temporary repair file")?;
    let mut temp = TempCopy { file, guard };
    let mut buf = alloc_bytes(FEC_REPAIR_CHUNK_LEN, "repair copy buffer allocation failed")?;
    let mut offset = 0u64;
    while offset < file_len {
        control.check()?;
        let want = usize::try_from((file_len - offset).min(FEC_REPAIR_CHUNK_LEN as u64))
            .map_err(|_| format_err("internal error: copy length overflow"))?;
        source
            .read_at(offset, &mut buf[..want])
            .map_err(EngineError::from)?;
        temp.file_mut()
            .write_all(&buf[..want])
            .map_err(|e| EngineError::io("write temporary repair file", e))?;
        offset += want as u64;
        control.emit(ProgressPhase::Repair, 0, None, offset, Some(file_len));
    }
    #[cfg(unix)]
    {
        let permissions = fs::metadata(archive)
            .map_err(|e| EngineError::io("stat archive permissions", e))?
            .permissions();
        fs::set_permissions(temp.path(), permissions)
            .map_err(|e| EngineError::io("preserve archive permissions", e))?;
    }
    Ok(temp)
}

fn ensure_archive_writable(path: &Path) -> Result<(), EngineError> {
    let file = OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|e| EngineError::io("open archive for write", e))?;
    drop(file);
    Ok(())
}

fn write_at(file: &mut File, offset: u64, bytes: &[u8]) -> Result<(), EngineError> {
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| EngineError::io("seek repaired archive", e))?;
    file.write_all(bytes)
        .map_err(|e| EngineError::io("write repaired archive", e))?;
    Ok(())
}

fn expected_header(index: u64, entry: &DirectoryEntry) -> Result<BrickHeader, PaktError> {
    let header = BrickHeader {
        brick_index: index,
        stored_len: entry.stored_len,
        flags: entry.flags,
        reserved: entry.reserved,
    };
    let mut raw = [0u8; BRICK_HEADER_LEN];
    header.encode(&mut raw)?;
    Ok(header)
}

fn stripe_block<'a>(
    directory: &'a [DirectoryEntry],
    stripe: &FecTableEntry,
    position: usize,
) -> Result<(u64, &'a DirectoryEntry), PaktError> {
    let k = usize::from(stripe.data_count);
    let index = if position < k {
        let offset = u64::try_from(position).map_err(|_| format_err("FEC position overflow"))?;
        stripe
            .data_start_brick
            .checked_add(offset)
            .ok_or_else(|| format_err("FEC data brick index overflow"))?
    } else {
        let offset =
            u64::try_from(position - k).map_err(|_| format_err("FEC parity position overflow"))?;
        stripe
            .parity_start_brick
            .checked_add(offset)
            .ok_or_else(|| format_err("FEC parity brick index overflow"))?
    };
    let entry = directory
        .get(to_usize(index, "FEC brick index overflow")?)
        .ok_or_else(|| format_err("FEC brick missing from directory"))?;
    Ok((index, entry))
}

fn fill_stripe_chunk<S: BrickSource + ?Sized>(
    source: &S,
    directory: &[DirectoryEntry],
    stripe: &FecTableEntry,
    position: usize,
    offset: usize,
    chunk_len: usize,
    buf: &mut [u8],
) -> Result<(), PaktError> {
    buf[..chunk_len].fill(0);
    let (_, entry) = stripe_block(directory, stripe, position)?;
    let stored_len = if position < usize::from(stripe.data_count) {
        to_usize(
            u64::from(entry.stored_len),
            "data brick stored_len overflow",
        )?
    } else {
        to_usize(u64::from(stripe.block_len), "FEC block_len overflow")?
    };
    if offset >= stored_len {
        return Ok(());
    }
    let take = (stored_len - offset).min(chunk_len);
    let payload_offset = entry
        .brick_offset
        .checked_add(BRICK_HEADER_LEN as u64)
        .and_then(|value| value.checked_add(offset as u64))
        .ok_or_else(|| format_err("brick payload offset overflow"))?;
    source.read_at(payload_offset, &mut buf[..take])?;
    Ok(())
}

fn stripe_positions_for_missing(
    sb: &Superblock,
    table: &FecTable,
    missing: &[u64],
) -> Result<Vec<Vec<usize>>, PaktError> {
    let mut positions = Vec::new();
    positions
        .try_reserve_exact(table.entries.len())
        .map_err(|_| local_budget_err("repair stripe plan allocation failed"))?;
    for _ in &table.entries {
        positions.push(Vec::new());
    }
    for &brick_index in missing {
        if brick_index >= sb.total_bricks {
            return Err(arg_err("--missing brick index is out of range"));
        }
        let mut found = false;
        for (stripe_index, stripe) in table.entries.iter().enumerate() {
            let k = u64::from(stripe.data_count);
            let data_end = stripe
                .data_start_brick
                .checked_add(k)
                .ok_or_else(|| format_err("FEC data range overflow"))?;
            if brick_index >= stripe.data_start_brick && brick_index < data_end {
                positions[stripe_index].push(to_usize(
                    brick_index - stripe.data_start_brick,
                    "FEC position overflow",
                )?);
                found = true;
                break;
            }
            let r = u64::from(stripe.parity_count);
            let parity_end = stripe
                .parity_start_brick
                .checked_add(r)
                .ok_or_else(|| format_err("FEC parity range overflow"))?;
            if brick_index >= stripe.parity_start_brick && brick_index < parity_end {
                let local = to_usize(
                    brick_index - stripe.parity_start_brick,
                    "FEC position overflow",
                )?;
                positions[stripe_index].push(usize::from(stripe.data_count) + local);
                found = true;
                break;
            }
        }
        if !found {
            return Err(arg_err(
                "--missing brick index does not belong to any FEC stripe",
            ));
        }
    }
    for stripe_positions in &mut positions {
        stripe_positions.sort_unstable();
    }
    Ok(positions)
}

fn validate_unlisted_headers<S: BrickSource + ?Sized>(
    source: &S,
    directory: &[DirectoryEntry],
    missing: &[u64],
) -> Result<(), PaktError> {
    for (position, entry) in directory.iter().enumerate() {
        let index = u64::try_from(position).map_err(|_| format_err("brick index overflow"))?;
        if missing.binary_search(&index).is_ok() {
            continue;
        }
        let header = expected_header(index, entry)?;
        let mut expected = [0u8; BRICK_HEADER_LEN];
        header.encode(&mut expected)?;
        let mut actual = [0u8; BRICK_HEADER_LEN];
        source.read_at(entry.brick_offset, &mut actual)?;
        if actual != expected {
            return Err(pakt_err(
                ErrorCode::BrickHeader,
                "brick header does not match directory entry",
            ));
        }
    }
    Ok(())
}

fn recover_stripe_payloads<S: BrickSource + ?Sized>(
    source: &S,
    temp: &mut TempCopy,
    directory: &[DirectoryEntry],
    stripe: &FecTableEntry,
    missing_positions: &[usize],
    control: OperationControl<'_>,
) -> Result<(), EngineError> {
    if missing_positions.is_empty() {
        return Ok(());
    }
    let k = usize::from(stripe.data_count);
    let r = usize::from(stripe.parity_count);
    if missing_positions.len() > r {
        return Err(EngineError::from(format_err(
            "FEC erasure count exceeds parity count r",
        )));
    }
    let plan = ErasurePlan::new(k, r, missing_positions)?;
    let available = plan.available_indices();
    let block_len = to_usize(u64::from(stripe.block_len), "FEC block_len overflow")?;

    let mut survivor_bufs = Vec::new();
    survivor_bufs
        .try_reserve_exact(available.len())
        .map_err(|_| local_budget_err("repair survivor buffer allocation failed"))?;
    for _ in available {
        survivor_bufs.push(alloc_bytes(
            FEC_REPAIR_CHUNK_LEN,
            "repair survivor chunk allocation failed",
        )?);
    }
    let mut output_bufs = Vec::new();
    output_bufs
        .try_reserve_exact(missing_positions.len())
        .map_err(|_| local_budget_err("repair output buffer allocation failed"))?;
    for _ in missing_positions {
        output_bufs.push(alloc_bytes(
            FEC_REPAIR_CHUNK_LEN,
            "repair output chunk allocation failed",
        )?);
    }

    let mut offset = 0usize;
    while offset < block_len {
        control.check()?;
        let chunk_len = (block_len - offset).min(FEC_REPAIR_CHUNK_LEN);
        for (buf, &position) in survivor_bufs.iter_mut().zip(available.iter()) {
            fill_stripe_chunk(source, directory, stripe, position, offset, chunk_len, buf)?;
        }
        let survivors: Vec<&[u8]> = survivor_bufs.iter().map(|buf| &buf[..chunk_len]).collect();
        {
            let mut outputs: Vec<&mut [u8]> = output_bufs
                .iter_mut()
                .map(|buf| &mut buf[..chunk_len])
                .collect();
            plan.recover_chunk(&survivors, &mut outputs)?;
        }
        for (buf, &position) in output_bufs.iter().zip(plan.missing_indices().iter()) {
            let (_, entry) = stripe_block(directory, stripe, position)?;
            let stored_len = if position < k {
                to_usize(
                    u64::from(entry.stored_len),
                    "data brick stored_len overflow",
                )?
            } else {
                block_len
            };
            if offset >= stored_len {
                continue;
            }
            let take = (stored_len - offset).min(chunk_len);
            let payload_offset = entry
                .brick_offset
                .checked_add(BRICK_HEADER_LEN as u64)
                .and_then(|value| value.checked_add(offset as u64))
                .ok_or_else(|| format_err("brick payload offset overflow"))?;
            write_at(temp.file_mut(), payload_offset, &buf[..take])?;
        }
        offset += chunk_len;
    }
    Ok(())
}

struct MerkleAccumulator {
    pending: Vec<Option<[u8; 32]>>,
    count: u64,
}

impl MerkleAccumulator {
    fn new() -> Self {
        Self {
            pending: Vec::new(),
            count: 0,
        }
    }

    fn push(&mut self, leaf: [u8; 32]) -> Result<(), PaktError> {
        let mut node = leaf;
        let mut level = 0usize;
        loop {
            if level == self.pending.len() {
                self.pending
                    .try_reserve(1)
                    .map_err(|_| local_budget_err("Merkle accumulator allocation failed"))?;
                self.pending.push(None);
            }
            match self.pending[level].take() {
                None => {
                    self.pending[level] = Some(node);
                    break;
                }
                Some(left) => {
                    node = node_hash(&left, &node);
                    level += 1;
                }
            }
        }
        self.count = self
            .count
            .checked_add(1)
            .ok_or_else(|| format_err("Merkle leaf count overflow"))?;
        Ok(())
    }

    fn finalize(self) -> Result<[u8; 32], PaktError> {
        if self.count == 0 {
            return Err(format_err("merkle tree requires at least one leaf"));
        }
        let highest = self
            .pending
            .len()
            .checked_sub(1)
            .ok_or_else(|| format_err("merkle accumulator is empty"))?;
        let mut carry: Option<[u8; 32]> = None;
        for (level, waiting) in self.pending.into_iter().enumerate() {
            if level == highest {
                return match (waiting, carry) {
                    (Some(left), Some(right)) => Ok(node_hash(&left, &right)),
                    (Some(single), None) | (None, Some(single)) => Ok(single),
                    (None, None) => Err(format_err("merkle tree produced no root")),
                };
            }
            carry = match (waiting, carry) {
                (None, None) => None,
                (Some(node), None) | (None, Some(node)) => Some(lift_hash(&node)),
                (Some(left), Some(right)) => Some(node_hash(&left, &right)),
            };
        }
        Err(format_err("merkle tree produced no root"))
    }
}

fn compute_merkle_root<S: BrickSource + ?Sized>(
    source: &S,
    directory: &[DirectoryEntry],
    sb: &Superblock,
) -> Result<[u8; 32], PaktError> {
    let count = to_usize(sb.total_bricks, "total_bricks overflow")?;
    let mut accumulator = MerkleAccumulator::new();
    let mut buf = alloc_bytes(FEC_REPAIR_CHUNK_LEN, "Merkle read buffer allocation failed")?;
    for position in 0..count {
        let index = u64::try_from(position).map_err(|_| format_err("brick index overflow"))?;
        let entry = directory
            .get(position)
            .ok_or_else(|| format_err("brick directory entry missing"))?;
        let header = expected_header(index, entry)?;
        let mut expected = [0u8; BRICK_HEADER_LEN];
        header.encode(&mut expected)?;
        let mut actual = [0u8; BRICK_HEADER_LEN];
        source.read_at(entry.brick_offset, &mut actual)?;
        if actual != expected {
            return Err(pakt_err(
                ErrorCode::BrickHeader,
                "brick header does not match directory entry",
            ));
        }
        let mut leaf = LeafHasher::new(&header)?;
        let mut offset = entry
            .brick_offset
            .checked_add(BRICK_HEADER_LEN as u64)
            .ok_or_else(|| format_err("brick payload offset overflow"))?;
        let mut remaining = u64::from(entry.stored_len);
        while remaining > 0 {
            let want = to_usize(
                remaining.min(FEC_REPAIR_CHUNK_LEN as u64),
                "Merkle chunk length overflow",
            )?;
            source.read_at(offset, &mut buf[..want])?;
            leaf.update(&buf[..want]);
            offset = offset
                .checked_add(want as u64)
                .ok_or_else(|| format_err("Merkle payload offset overflow"))?;
            remaining -= want as u64;
        }
        accumulator.push(leaf.finalize())?;
    }
    accumulator.finalize()
}

struct NoKeyStructure {
    sb: Superblock,
    directory: Vec<DirectoryEntry>,
    fec_table: FecTable,
}

fn load_no_key_structure(source: &FileSource, file_len: u64) -> Result<NoKeyStructure, PaktError> {
    if file_len < SUPERBLOCK_TAIL_LEN as u64 {
        return Err(pakt_err(
            ErrorCode::Truncated,
            "archive shorter than trailing superblock pair",
        ));
    }
    let mut tail = [0u8; SUPERBLOCK_TAIL_LEN];
    source.read_at(file_len - SUPERBLOCK_TAIL_LEN as u64, &mut tail)?;
    let selected = select_from_tail(&tail)?;
    let sb = selected.superblock;
    if sb.flags & SB_FLAG_FEC == 0 {
        return Err(arg_err("repair requires a FEC archive"));
    }
    let superblock_offset = file_len - SUPERBLOCK_TAIL_LEN as u64;
    let signed = sb.flags & SB_FLAG_SIGNED != 0;
    let region_end = if signed {
        sb.signature_offset
    } else {
        superblock_offset
    };
    if sb.key_slots_offset > region_end || region_end > superblock_offset {
        return Err(format_err("key slots offset points past superblock"));
    }
    let slot_len_u64 = region_end - sb.key_slots_offset;
    sb.validate_offsets(file_len, slot_len_u64)?;
    validate_generation_chain(source, &sb)?;
    let sb_bytes = if selected.used_mirror {
        &tail[512..SUPERBLOCK_TAIL_LEN]
    } else {
        &tail[..512]
    };
    crate::signature::verify_signed_superblock(source, &sb, sb_bytes, superblock_offset)?;

    let dir_len = to_usize(
        sb.total_bricks
            .checked_mul(BRICK_DIR_ENTRY_LEN as u64)
            .ok_or_else(|| format_err("directory length overflow"))?,
        "directory length overflow",
    )?;
    let mut brick_dir = alloc_bytes(dir_len, "directory allocation failed")?;
    source.read_at(sb.brick_dir_offset, &mut brick_dir)?;
    if blake3_hash(&brick_dir) != sb.brick_dir_hash {
        return Err(pakt_err(
            ErrorCode::HashMismatch,
            "brick directory hash mismatch",
        ));
    }
    let fec_len = to_usize(u64::from(sb.fec_table_len), "fec table length overflow")?;
    let mut fec_bytes = alloc_bytes(fec_len, "FEC table allocation failed")?;
    source.read_at(sb.fec_table_offset, &mut fec_bytes)?;
    if blake3_hash(&fec_bytes) != sb.fec_table_hash {
        return Err(pakt_err(ErrorCode::HashMismatch, "fec table hash mismatch"));
    }
    let slot_len = to_usize(slot_len_u64, "key slot region overflow")?;
    let mut slot_bytes = alloc_bytes(slot_len, "key slot allocation failed")?;
    source.read_at(sb.key_slots_offset, &mut slot_bytes)?;
    if blake3_hash(&slot_bytes) != sb.key_slots_hash {
        return Err(pakt_err(
            ErrorCode::HashMismatch,
            "key slot region hash mismatch",
        ));
    }
    let directory = validate_static_directory(&sb, file_len, &brick_dir)?;
    let fec_table = FecTable::decode(&fec_bytes)?;
    fec_table.validate_directory_layout(
        sb.total_bricks,
        sb.manifest_brick,
        sb.manifest_brick_count,
        &directory,
    )?;
    Ok(NoKeyStructure {
        sb,
        directory,
        fec_table,
    })
}

/// Repair a FEC archive without a secret, using caller-supplied missing brick
/// indices. Returns a typed [`RepairOutcome`] whose mode is always
/// [`RepairMode::NoKeyStructuralOnly`].
pub fn repair_no_key(path: &Path, missing: &[u64]) -> Result<RepairOutcome, EngineError> {
    repair_no_key_with_control(path, missing, OperationControl::default())
}

/// No-key repair with optional progress and cooperative cancellation.
///
/// Cancellation is checked during the 64 KiB temporary copy and at each FEC
/// stripe; the temporary file is removed and the archive is untouched.
pub fn repair_no_key_with_control(
    path: &Path,
    missing: &[u64],
    control: OperationControl<'_>,
) -> Result<RepairOutcome, EngineError> {
    control.check()?;
    validate_archive_path(path)?;
    if missing.is_empty() {
        return Err(EngineError::arg(
            "no-key repair requires at least one --missing IDX",
        ));
    }
    let mut missing_sorted = missing.to_vec();
    missing_sorted.sort_unstable();
    if missing_sorted.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(EngineError::arg("duplicate --missing brick index"));
    }
    let source = FileSource::open(path).map_err(EngineError::from)?;
    let file_len = source.len();
    let structure = load_no_key_structure(&source, file_len)?;
    let positions =
        stripe_positions_for_missing(&structure.sb, &structure.fec_table, &missing_sorted)?;
    for (stripe_index, stripe) in structure.fec_table.entries.iter().enumerate() {
        if positions[stripe_index].len() > usize::from(stripe.parity_count) {
            return Err(EngineError::from(format_err(
                "missing bricks exceed FEC parity count r",
            )));
        }
    }
    validate_unlisted_headers(&source, &structure.directory, &missing_sorted)?;

    ensure_archive_writable(path)?;
    let mut temp = create_temp_copy(path, &source, file_len, control)?;
    let stripe_total = structure.fec_table.entries.len() as u64;
    for (stripe_index, stripe) in structure.fec_table.entries.iter().enumerate() {
        control.check()?;
        let stripe_positions = &positions[stripe_index];
        if stripe_positions.is_empty() {
            continue;
        }
        for &position in stripe_positions {
            let (index, entry) = stripe_block(&structure.directory, stripe, position)?;
            let header = expected_header(index, entry)?;
            let mut raw = [0u8; BRICK_HEADER_LEN];
            header.encode(&mut raw)?;
            write_at(temp.file_mut(), entry.brick_offset, &raw)?;
        }
        recover_stripe_payloads(
            &source,
            &mut temp,
            &structure.directory,
            stripe,
            stripe_positions,
            control,
        )?;
        control.emit(
            ProgressPhase::Repair,
            (stripe_index as u64).saturating_add(1),
            Some(stripe_total),
            file_len,
            Some(file_len),
        );
    }
    control.check()?;
    temp.file_mut()
        .flush()
        .map_err(|e| EngineError::io("flush temporary repair file", e))?;
    let temp_source = FileSource::open(temp.path()).map_err(EngineError::from)?;
    let root = compute_merkle_root(&temp_source, &structure.directory, &structure.sb)?;
    if root != structure.sb.merkle_root {
        return Err(EngineError::from(pakt_err(
            ErrorCode::Merkle,
            "Merkle root mismatch after repair",
        )));
    }
    drop(temp_source);
    drop(source);
    temp.commit(path)?;
    Ok(RepairOutcome {
        repaired: missing_sorted.len(),
        mode: RepairMode::NoKeyStructuralOnly,
    })
}

fn verify_brick_tag_streaming<S: BrickSource + ?Sized>(
    source: &S,
    dek: &[u8; 32],
    header: &BrickHeader,
    brick_offset: u64,
    buf: &mut [u8],
) -> Result<bool, PaktError> {
    if header.stored_len < 16 {
        return Ok(false);
    }
    let cipher_len = to_usize(
        u64::from(header.stored_len - 16),
        "brick ciphertext length overflow",
    )?;
    let mut verifier = BrickAeadVerifier::new(dek, header)?;
    let mut offset = brick_offset
        .checked_add(BRICK_HEADER_LEN as u64)
        .ok_or_else(|| format_err("brick payload offset overflow"))?;
    let mut remaining = cipher_len;
    while remaining > 0 {
        let take = remaining.min(buf.len());
        source.read_at(offset, &mut buf[..take])?;
        verifier.update(&buf[..take]);
        offset = offset
            .checked_add(take as u64)
            .ok_or_else(|| format_err("brick payload offset overflow"))?;
        remaining -= take;
    }
    let mut tag = [0u8; 16];
    source.read_at(offset, &mut tag)?;
    match verifier.verify(&tag) {
        Ok(()) => Ok(true),
        Err(err) if err.code == ErrorCode::BrickAuth => Ok(false),
        Err(err) => Err(err),
    }
}

fn parity_mac_streaming_ok<S: BrickSource + ?Sized>(
    source: &S,
    dek: &[u8; 32],
    stripe: &FecTableEntry,
    directory: &[DirectoryEntry],
    buf: &mut [u8],
) -> Result<bool, PaktError> {
    let mut hasher = ParityMacHasher::new(dek, stripe.stripe_id)?;
    let k = usize::from(stripe.data_count);
    let r = usize::from(stripe.parity_count);
    let block_len = to_usize(u64::from(stripe.block_len), "FEC block_len overflow")?;
    for parity_pos in 0..r {
        let (_, entry) = stripe_block(directory, stripe, k + parity_pos)?;
        let mut offset = entry
            .brick_offset
            .checked_add(BRICK_HEADER_LEN as u64)
            .ok_or_else(|| format_err("parity payload offset overflow"))?;
        let mut remaining = block_len;
        while remaining > 0 {
            let take = remaining.min(buf.len());
            source.read_at(offset, &mut buf[..take])?;
            hasher.update(&buf[..take]);
            offset = offset
                .checked_add(take as u64)
                .ok_or_else(|| format_err("parity payload offset overflow"))?;
            remaining -= take;
        }
    }
    match hasher.verify(&stripe.parity_mac) {
        Ok(()) => Ok(true),
        Err(err) if err.code == ErrorCode::BrickAuth => Ok(false),
        Err(err) => Err(err),
    }
}

fn encode_parity_chunkwise<S, F>(
    data_source: &S,
    directory: &[DirectoryEntry],
    stripe: &FecTableEntry,
    scratch: &mut [u8],
    control: OperationControl<'_>,
    mut consume: F,
) -> Result<(), EngineError>
where
    S: BrickSource + ?Sized,
    F: FnMut(usize, usize, &[&[u8]], &mut [u8]) -> Result<(), EngineError>,
{
    let k = usize::from(stripe.data_count);
    let r = usize::from(stripe.parity_count);
    let block_len = to_usize(u64::from(stripe.block_len), "FEC block_len overflow")?;
    let mut data_bufs = Vec::new();
    data_bufs
        .try_reserve_exact(k)
        .map_err(|_| local_budget_err("repair parity data buffer allocation failed"))?;
    for _ in 0..k {
        data_bufs.push(alloc_bytes(
            FEC_REPAIR_CHUNK_LEN,
            "repair parity data chunk allocation failed",
        )?);
    }
    let mut parity_bufs = Vec::new();
    parity_bufs
        .try_reserve_exact(r)
        .map_err(|_| local_budget_err("repair parity chunk allocation failed"))?;
    for _ in 0..r {
        parity_bufs.push(alloc_bytes(
            FEC_REPAIR_CHUNK_LEN,
            "repair parity chunk allocation failed",
        )?);
    }
    let mut offset = 0usize;
    while offset < block_len {
        control.check()?;
        let chunk_len = (block_len - offset).min(FEC_REPAIR_CHUNK_LEN);
        for (position, buf) in data_bufs.iter_mut().enumerate() {
            fill_stripe_chunk(
                data_source,
                directory,
                stripe,
                position,
                offset,
                chunk_len,
                buf,
            )?;
        }
        for buf in &mut parity_bufs {
            buf[..chunk_len].fill(0);
        }
        {
            let data_refs: Vec<&[u8]> = data_bufs.iter().map(|buf| &buf[..chunk_len]).collect();
            let mut parity_refs: Vec<&mut [u8]> = parity_bufs
                .iter_mut()
                .map(|buf| &mut buf[..chunk_len])
                .collect();
            encode_parity_chunk(&data_refs, &mut parity_refs)?;
        }
        let parity_slices: Vec<&[u8]> = parity_bufs.iter().map(|buf| &buf[..chunk_len]).collect();
        consume(offset, chunk_len, &parity_slices, scratch)?;
        offset += chunk_len;
    }
    Ok(())
}

fn verify_recomputed_parity_matches(
    original: &FileSource,
    temp_path: &Path,
    directory: &[DirectoryEntry],
    stripe: &FecTableEntry,
    scratch: &mut [u8],
    control: OperationControl<'_>,
) -> Result<(), EngineError> {
    let temp_source = FileSource::open(temp_path).map_err(EngineError::from)?;
    let k = usize::from(stripe.data_count);
    encode_parity_chunkwise(
        &temp_source,
        directory,
        stripe,
        scratch,
        control,
        |offset, chunk_len, parity_slices, scratch| {
            for (parity_pos, computed) in parity_slices.iter().enumerate() {
                let (_, entry) = stripe_block(directory, stripe, k + parity_pos)?;
                let absolute = entry
                    .brick_offset
                    .checked_add(BRICK_HEADER_LEN as u64)
                    .and_then(|value| value.checked_add(offset as u64))
                    .ok_or_else(|| format_err("parity payload offset overflow"))?;
                original.read_at(absolute, &mut scratch[..chunk_len])?;
                if &scratch[..chunk_len] != *computed {
                    return Err(EngineError::from(brick_auth_err(
                        "recomputed parity disagrees with authenticated parity payload",
                    )));
                }
            }
            Ok(())
        },
    )
}

fn rewrite_recomputed_parity(
    original: &FileSource,
    temp: &mut TempCopy,
    directory: &[DirectoryEntry],
    stripe: &FecTableEntry,
    scratch: &mut [u8],
    control: OperationControl<'_>,
) -> Result<Vec<bool>, EngineError> {
    let k = usize::from(stripe.data_count);
    let r = usize::from(stripe.parity_count);
    let mut changed = vec![false; r];
    encode_parity_chunkwise(
        original,
        directory,
        stripe,
        scratch,
        control,
        |offset, chunk_len, parity_slices, scratch| {
            for (parity_pos, computed) in parity_slices.iter().enumerate() {
                let (_, entry) = stripe_block(directory, stripe, k + parity_pos)?;
                let payload_offset = entry
                    .brick_offset
                    .checked_add(BRICK_HEADER_LEN as u64)
                    .and_then(|value| value.checked_add(offset as u64))
                    .ok_or_else(|| format_err("parity payload offset overflow"))?;
                original.read_at(payload_offset, &mut scratch[..chunk_len])?;
                if &scratch[..chunk_len] != *computed {
                    changed[parity_pos] = true;
                }
                write_at(temp.file_mut(), payload_offset, computed)?;
            }
            Ok(())
        },
    )?;
    Ok(changed)
}

fn repair_stripe_keyed(
    source: &FileSource,
    temp: &mut TempCopy,
    directory: &[DirectoryEntry],
    stripe: &FecTableEntry,
    dek: &[u8; 32],
    read_buf: &mut [u8],
    control: OperationControl<'_>,
) -> Result<usize, EngineError> {
    control.check()?;
    let k = usize::from(stripe.data_count);
    let r = usize::from(stripe.parity_count);
    let mut data_payload_ok = Vec::with_capacity(k);
    let mut data_header_bad = Vec::with_capacity(k);
    for position in 0..k {
        let (index, entry) = stripe_block(directory, stripe, position)?;
        let header = expected_header(index, entry)?;
        let mut expected = [0u8; BRICK_HEADER_LEN];
        header.encode(&mut expected)?;
        let mut actual = [0u8; BRICK_HEADER_LEN];
        source.read_at(entry.brick_offset, &mut actual)?;
        data_header_bad.push(actual != expected);
        data_payload_ok.push(verify_brick_tag_streaming(
            source,
            dek,
            &header,
            entry.brick_offset,
            read_buf,
        )?);
    }
    let mut parity_header_bad = Vec::with_capacity(r);
    for parity_pos in 0..r {
        let (index, entry) = stripe_block(directory, stripe, k + parity_pos)?;
        let header = expected_header(index, entry)?;
        let mut expected = [0u8; BRICK_HEADER_LEN];
        header.encode(&mut expected)?;
        let mut actual = [0u8; BRICK_HEADER_LEN];
        source.read_at(entry.brick_offset, &mut actual)?;
        parity_header_bad.push(actual != expected);
    }
    let parity_mac_ok = parity_mac_streaming_ok(source, dek, stripe, directory, read_buf)?;
    let erased_data = data_payload_ok.iter().filter(|ok| !**ok).count();
    if erased_data > r {
        return Err(EngineError::from(format_err(
            "damaged data bricks exceed FEC parity count r",
        )));
    }
    let any_data_damage = data_header_bad.iter().any(|bad| *bad) || erased_data > 0;
    let any_parity_header_damage = parity_header_bad.iter().any(|bad| *bad);
    if !any_data_damage && !any_parity_header_damage && parity_mac_ok {
        return Ok(0);
    }

    let mut repaired = 0usize;
    if parity_mac_ok {
        for position in 0..k {
            if data_header_bad[position] || !data_payload_ok[position] {
                let (index, entry) = stripe_block(directory, stripe, position)?;
                let header = expected_header(index, entry)?;
                let mut raw = [0u8; BRICK_HEADER_LEN];
                header.encode(&mut raw)?;
                write_at(temp.file_mut(), entry.brick_offset, &raw)?;
                repaired += 1;
            }
        }
        if erased_data > 0 {
            let missing_positions: Vec<usize> = (0..k)
                .filter(|position| !data_payload_ok[*position])
                .collect();
            recover_stripe_payloads(source, temp, directory, stripe, &missing_positions, control)?;
            temp.file_mut()
                .flush()
                .map_err(|e| EngineError::io("flush temporary repair file", e))?;
            let temp_source = FileSource::open(temp.path()).map_err(EngineError::from)?;
            for &position in &missing_positions {
                let (index, entry) = stripe_block(directory, stripe, position)?;
                let header = expected_header(index, entry)?;
                let ok = verify_brick_tag_streaming(
                    &temp_source,
                    dek,
                    &header,
                    entry.brick_offset,
                    read_buf,
                )?;
                if !ok {
                    return Err(EngineError::from(brick_auth_err(
                        "recovered data brick AEAD verification failed",
                    )));
                }
            }
            drop(temp_source);
            verify_recomputed_parity_matches(
                source,
                temp.path(),
                directory,
                stripe,
                read_buf,
                control,
            )?;
        }
        for (parity_pos, &header_bad) in parity_header_bad.iter().enumerate() {
            if header_bad {
                let (index, entry) = stripe_block(directory, stripe, k + parity_pos)?;
                let header = expected_header(index, entry)?;
                let mut raw = [0u8; BRICK_HEADER_LEN];
                header.encode(&mut raw)?;
                write_at(temp.file_mut(), entry.brick_offset, &raw)?;
                repaired += 1;
            }
        }
        return Ok(repaired);
    }

    if erased_data > 0 {
        return Err(EngineError::from(brick_auth_err(
            "parity_mac failed with data erasures",
        )));
    }
    for (position, &header_bad) in data_header_bad.iter().enumerate() {
        if header_bad {
            let (index, entry) = stripe_block(directory, stripe, position)?;
            let header = expected_header(index, entry)?;
            let mut raw = [0u8; BRICK_HEADER_LEN];
            header.encode(&mut raw)?;
            write_at(temp.file_mut(), entry.brick_offset, &raw)?;
            repaired += 1;
        }
    }
    let changed = rewrite_recomputed_parity(source, temp, directory, stripe, read_buf, control)?;
    for parity_pos in 0..r {
        let (index, entry) = stripe_block(directory, stripe, k + parity_pos)?;
        let header = expected_header(index, entry)?;
        let mut raw = [0u8; BRICK_HEADER_LEN];
        header.encode(&mut raw)?;
        write_at(temp.file_mut(), entry.brick_offset, &raw)?;
        if parity_header_bad[parity_pos] || changed[parity_pos] {
            repaired += 1;
        }
    }
    temp.file_mut()
        .flush()
        .map_err(|e| EngineError::io("flush temporary repair file", e))?;
    let temp_source = FileSource::open(temp.path()).map_err(EngineError::from)?;
    let mac_ok = parity_mac_streaming_ok(&temp_source, dek, stripe, directory, read_buf)?;
    if !mac_ok {
        return Err(EngineError::from(brick_auth_err(
            "recomputed parity does not match stored parity_mac",
        )));
    }
    Ok(repaired)
}

/// Repair a FEC archive with a secret, automatically locating damaged data
/// and parity bricks stripe by stripe, then fully re-verifying before publish.
/// A successful repair always reports [`RepairMode::Keyed`] with
/// `verified: true`.
pub fn repair_keyed(path: &Path, secret: Secret<'_>) -> Result<RepairOutcome, EngineError> {
    repair_keyed_with_control(path, secret, OperationControl::default())
}

/// Keyed repair with optional progress and cooperative cancellation.
///
/// Cancellation is checked during the 64 KiB copy/recovery/parity chunks and
/// at stripe boundaries, then during the final full verification. The
/// temporary copy is removed on cancellation or failure and the archive is
/// untouched.
pub fn repair_keyed_with_control(
    path: &Path,
    secret: Secret<'_>,
    control: OperationControl<'_>,
) -> Result<RepairOutcome, EngineError> {
    control.check()?;
    validate_archive_path(path)?;
    let source = FileSource::open(path).map_err(EngineError::from)?;
    let file_len = source.len();
    let base = crate::stream::unlock_for_repair(&source, file_len, secret)?;
    control.check()?;
    ensure_archive_writable(path)?;
    let mut temp = create_temp_copy(path, &source, file_len, control)?;
    let mut read_buf = alloc_bytes(FEC_REPAIR_CHUNK_LEN, "repair read buffer allocation failed")?;
    let mut repaired = 0usize;
    let stripe_total = base.fec_table.entries.len() as u64;
    for (stripe_index, stripe) in base.fec_table.entries.iter().enumerate() {
        control.check()?;
        repaired = repaired
            .checked_add(repair_stripe_keyed(
                &source,
                &mut temp,
                &base.directory,
                stripe,
                &base.dek,
                &mut read_buf,
                control,
            )?)
            .ok_or_else(|| format_err("internal error: repaired brick count overflow"))?;
        control.emit(
            ProgressPhase::Repair,
            (stripe_index as u64).saturating_add(1),
            Some(stripe_total),
            file_len,
            Some(file_len),
        );
    }
    control.check()?;
    temp.file_mut()
        .flush()
        .map_err(|e| EngineError::io("flush temporary repair file", e))?;
    drop(source);
    let temp_source = FileSource::open(temp.path()).map_err(EngineError::from)?;
    control.check()?;
    let _ = crate::stream::verify_archive_source_with_options_unlocked_control(
        &temp_source,
        file_len,
        secret,
        None,
        ReadOptions::sequential(),
        control,
    )
    .map_err(crate::control::engine_from_pakt)?;
    drop(temp_source);
    control.check()?;
    temp.commit(path)?;
    Ok(RepairOutcome {
        repaired,
        mode: RepairMode::Keyed { verified: true },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pakt_crypto::merkle::merkle_root;

    #[test]
    fn streaming_merkle_accumulator_matches_batch_root() {
        for count in 1usize..=33 {
            let leaves: Vec<[u8; 32]> = (0..count)
                .map(|i| {
                    let mut leaf = [0u8; 32];
                    leaf[0] = i as u8;
                    leaf[1] = (i * 7) as u8;
                    leaf
                })
                .collect();
            let mut accumulator = MerkleAccumulator::new();
            for &leaf in &leaves {
                accumulator.push(leaf).unwrap();
            }
            assert_eq!(
                accumulator.finalize().unwrap(),
                merkle_root(&leaves).unwrap(),
                "count={count}"
            );
        }
    }
}
