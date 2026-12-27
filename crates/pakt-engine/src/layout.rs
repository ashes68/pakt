//! M1 brick-directory static validation, O(1) brick reads, multi-brick
//! manifest assembly and read-only generation-chain checks (M1-E01/E02/E07).

use crate::codec::{decode_frame_body_with_dict, M1Codec};
use crate::source::BrickSource;
use pakt_crypto::brick::open_brick;
use pakt_filters::{invert_chain, invert_chain_bounded};
use pakt_spec::brick::{BrickHeader, BRICK_FLAG_PARITY};
use pakt_spec::consts::{
    BRICK_DIR_ENTRY_LEN, BRICK_HEADER_LEN, FILTER_ID_SHUFFLE, FORMAT_VERSION, MAX_BRICK_STORED,
    MAX_FRAME_RAW, SUPERBLOCK_LEN, SUPERBLOCK_TAIL_LEN, SUPERBLOCK_TRAILER_MAGIC,
};
use pakt_spec::directory::DirectoryEntry;
use pakt_spec::error::{ErrorCode, PaktError};
use pakt_spec::frame::{FilterChain, FrameHeader};
use pakt_spec::superblock::{Superblock, SB_FLAG_FEC, SB_FLAG_SIGNED};

fn err(code: ErrorCode, context: &'static str) -> PaktError {
    PaktError::new(code, context)
}

fn format_err(context: &'static str) -> PaktError {
    err(ErrorCode::Format, context)
}

fn to_usize(value: u64, context: &'static str) -> Result<usize, PaktError> {
    usize::try_from(value).map_err(|_| format_err(context))
}

const BRICK_DECODER_OVERHEAD_KIB: u64 = crate::codec::CODEC_WORKSPACE_OVERHEAD_KIB as u64;

fn ceil_kib(bytes: u64) -> u64 {
    bytes.div_ceil(1024)
}

/// Filter workspace accounted by the brick decoder budget: the bounded
/// in-place SHUFFLE transpose keeps one visited bit per byte
/// (`raw_len / 8`). The faster blocked transpose needs a `raw_len`-byte
/// scratch; `invert_frame_filters` only selects it when the remaining declared
/// decoder budget headroom covers that scratch, so this formula (and with it
/// brick sizing and old-archive acceptance) stays unchanged.
pub(crate) fn filter_workspace_kib(raw_len: u64, filters: &FilterChain) -> u64 {
    if filters
        .as_slice()
        .iter()
        .any(|filter| filter.id == FILTER_ID_SHUFFLE)
    {
        raw_len.div_ceil(64).saturating_mul(8).div_ceil(1024)
    } else {
        0
    }
}

/// Whole-brick peak memory estimate in KiB from already-accounted frame parts
/// `(raw_len, codec_workspace_kib, filter_workspace_kib)`.
///
/// Stages covered: sealed payload + opened plaintext coexist during AEAD open;
/// decode holds the brick plaintext input, resident DICTS table, decoded output
/// (for multi-frame bricks the exact-capacity logical buffer plus the current
/// frame buffer), codec workspace; inverse filters add the bounded SHUFFLE
/// bitmap (a fast blocked transpose's frame-sized scratch is only used when
/// extra headroom is proven, see `invert_frame_filters`).
/// Manifest/archive-wide bookkeeping and process startup are out of scope per
/// spec §6.5.
pub(crate) fn brick_mem_need_kib_from_parts(
    plaintext_len: u64,
    dict_table_bytes: u64,
    parts: &[(u64, u64, u64)],
) -> Result<u64, PaktError> {
    if parts.is_empty() {
        return Err(err(ErrorCode::Frame, "brick contains no frames"));
    }
    let stored_bytes = plaintext_len
        .checked_add(16)
        .ok_or_else(|| err(ErrorCode::LocalBudget, "brick stored length overflow"))?;
    let plaintext_kib = ceil_kib(plaintext_len);
    let dict_kib = ceil_kib(dict_table_bytes);
    let open_kib = ceil_kib(stored_bytes)
        .checked_add(plaintext_kib)
        .and_then(|v| v.checked_add(dict_kib))
        .ok_or_else(|| err(ErrorCode::LocalBudget, "brick open budget overflow"))?;
    let mut total_raw = 0u64;
    let mut max_raw = 0u64;
    let mut max_workspace = 0u64;
    let mut max_filter = 0u64;
    for &(raw_len, workspace_kib, filter_kib) in parts {
        total_raw = total_raw
            .checked_add(raw_len)
            .ok_or_else(|| err(ErrorCode::LocalBudget, "brick raw length overflow"))?;
        max_raw = max_raw.max(raw_len);
        max_workspace = max_workspace.max(workspace_kib);
        max_filter = max_filter.max(filter_kib);
    }
    let output_raw_kib = if parts.len() == 1 {
        0
    } else {
        ceil_kib(max_raw)
    };
    let base = plaintext_kib
        .checked_add(dict_kib)
        .and_then(|v| v.checked_add(ceil_kib(total_raw)))
        .and_then(|v| v.checked_add(output_raw_kib))
        .ok_or_else(|| err(ErrorCode::LocalBudget, "brick decode budget overflow"))?;
    let codec_kib = base
        .checked_add(max_workspace)
        .ok_or_else(|| err(ErrorCode::LocalBudget, "brick codec budget overflow"))?;
    let filter_kib = base
        .checked_add(max_filter)
        .ok_or_else(|| err(ErrorCode::LocalBudget, "brick filter budget overflow"))?;
    open_kib
        .max(codec_kib)
        .max(filter_kib)
        .checked_add(BRICK_DECODER_OVERHEAD_KIB)
        .ok_or_else(|| err(ErrorCode::LocalBudget, "brick budget overflow"))
}

pub(crate) fn brick_mem_need_kib_for_encoded_frames<'a>(
    frames: impl IntoIterator<Item = &'a [u8]>,
    pad_unit: u32,
    max_frame_raw: u32,
    dict: Option<&[u8]>,
    dict_table_bytes: usize,
) -> Result<u64, PaktError> {
    let pad = to_usize(u64::from(pad_unit), "pad_unit overflow")?;
    if pad == 0 {
        return Err(format_err("pad_unit must be non-zero"));
    }
    let mut total_plain = 0usize;
    let mut parts = Vec::new();
    for frame in frames {
        let (header, used) = FrameHeader::decode_m1_with_dict(frame, u64::from(max_frame_raw))?;
        let body_len = to_usize(header.body_len, "frame body_len overflow")?;
        let end = used
            .checked_add(body_len)
            .ok_or_else(|| err(ErrorCode::RawLen, "frame body end overflow"))?;
        if end != frame.len() {
            return Err(err(
                ErrorCode::RawLen,
                "encoded frame body length does not match frame span",
            ));
        }
        let body = frame
            .get(used..end)
            .ok_or_else(|| err(ErrorCode::RawLen, "frame body out of range"))?;
        let frame_dict = if header.dict_ref == 0 {
            None
        } else {
            Some(dict.ok_or_else(|| format_err("encoded frame references missing dictionary"))?)
        };
        let workspace_kib = crate::codec::frame_codec_workspace_kib(
            header.codec_id,
            header.raw_len,
            body,
            frame_dict,
        )?;
        let filter_kib = filter_workspace_kib(header.raw_len, &header.filters);
        parts.push((header.raw_len, workspace_kib, filter_kib));
        total_plain = total_plain
            .checked_add(frame.len())
            .ok_or_else(|| err(ErrorCode::LocalBudget, "brick plaintext overflow"))?;
    }
    if parts.is_empty() {
        return Err(err(ErrorCode::Frame, "brick contains no frames"));
    }
    let plaintext_len = total_plain
        .checked_next_multiple_of(pad)
        .ok_or_else(|| err(ErrorCode::LocalBudget, "brick padding overflow"))?;
    brick_mem_need_kib_from_parts(
        u64::try_from(plaintext_len).map_err(|_| format_err("brick length overflow"))?,
        u64::try_from(dict_table_bytes).map_err(|_| format_err("dict table overflow"))?,
        &parts,
    )
}

fn ensure_brick_budget(
    sb: &Superblock,
    need_kib: u64,
    context: &'static str,
) -> Result<(), PaktError> {
    let limit_kib = u64::from(crate::codec::effective_mem_limit(sb.max_decoder_mem_kib));
    if need_kib > limit_kib {
        return Err(err(ErrorCode::LocalBudget, context));
    }
    Ok(())
}

fn ensure_brick_open_budget(
    sb: &Superblock,
    stored_len: u32,
    dict_table_bytes: u64,
) -> Result<(), PaktError> {
    let stored_bytes = u64::from(stored_len);
    let plaintext_bytes = stored_bytes
        .checked_sub(16)
        .ok_or_else(|| err(ErrorCode::RawLen, "brick stored_len underflow"))?;
    let dict_bytes = dict_table_bytes;
    let need = ceil_kib(stored_bytes)
        .checked_add(ceil_kib(plaintext_bytes))
        .and_then(|v| v.checked_add(ceil_kib(dict_bytes)))
        .and_then(|v| v.checked_add(BRICK_DECODER_OVERHEAD_KIB))
        .ok_or_else(|| err(ErrorCode::LocalBudget, "brick open budget overflow"))?;
    ensure_brick_budget(
        sb,
        need,
        "brick input/open buffers exceed declared decoder budget",
    )
}

/// Read a brick only after proving the sealed-payload + opened-plaintext peak
/// fits the declared whole-brick budget.
pub(crate) fn read_brick_budgeted<S: BrickSource + ?Sized>(
    source: &S,
    sb: &Superblock,
    index: u64,
    dict_table_bytes: u64,
) -> Result<(BrickHandle, Vec<u8>), PaktError> {
    let handle = read_brick_header(source, sb, index)?;
    ensure_brick_open_budget(sb, handle.header.stored_len, dict_table_bytes)?;
    let payload = read_brick_payload(source, &handle)?;
    Ok((handle, payload))
}

/// Read a brick using an already validated in-memory directory entry. The
/// brick header is still read and checked against that entry, and the declared
/// decoder-memory budget is still enforced before its payload is read.
pub(crate) fn read_brick_budgeted_with_directory_entry<S: BrickSource + ?Sized>(
    source: &S,
    sb: &Superblock,
    index: u64,
    entry: DirectoryEntry,
    dict_table_bytes: u64,
) -> Result<(BrickHandle, Vec<u8>), PaktError> {
    let handle = read_brick_header_with_directory_entry(source, sb, index, entry)?;
    ensure_brick_open_budget(sb, handle.header.stored_len, dict_table_bytes)?;
    let payload = read_brick_payload(source, &handle)?;
    Ok((handle, payload))
}

/// A directory entry paired with the brick header read from its brick offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrickHandle {
    pub index: u64,
    pub entry: DirectoryEntry,
    pub header: BrickHeader,
}

/// Static directory validation for all `total_bricks` entries (M1-E02 §3).
///
/// This reads no brick payload. Callers must run it after unlock and before
/// reading any payload.
pub fn validate_static_directory(
    sb: &Superblock,
    file_len: u64,
    dir_bytes: &[u8],
) -> Result<Vec<DirectoryEntry>, PaktError> {
    if sb.flags
        & !(pakt_spec::superblock::SB_FLAG_SIGNED
            | pakt_spec::superblock::SB_FLAG_FEC
            | pakt_spec::superblock::SB_FLAG_PLAINTEXT)
        != 0
    {
        return Err(err(
            ErrorCode::Format,
            "unknown superblock flags in static directory validation",
        ));
    }
    if file_len < SUPERBLOCK_TAIL_LEN as u64 {
        return Err(err(
            ErrorCode::Truncated,
            "file shorter than trailing superblock pair",
        ));
    }
    let dir_len = sb
        .total_bricks
        .checked_mul(BRICK_DIR_ENTRY_LEN as u64)
        .ok_or_else(|| format_err("directory length overflow"))?;
    if dir_len != dir_bytes.len() as u64 {
        return Err(format_err("directory byte length mismatch"));
    }
    let dir_end = sb
        .brick_dir_offset
        .checked_add(dir_len)
        .ok_or_else(|| format_err("directory end overflow"))?;
    let superblock_offset = file_len - SUPERBLOCK_TAIL_LEN as u64;
    let signed = sb.flags & SB_FLAG_SIGNED != 0;
    let region_end = if signed {
        sb.signature_offset
    } else {
        superblock_offset
    };
    if sb.key_slots_offset > region_end
        || region_end > superblock_offset
        || dir_end > sb.key_slots_offset
        || sb.brick_dir_offset > sb.key_slots_offset
    {
        return Err(format_err(
            "archive structural regions overlap or are unsorted",
        ));
    }
    let manifest_end = sb
        .manifest_brick
        .checked_add(u64::from(sb.manifest_brick_count))
        .ok_or_else(|| format_err("manifest brick range overflow"))?;
    if sb.manifest_brick_count == 0 || manifest_end > sb.total_bricks {
        return Err(format_err("manifest bricks exceed total_bricks"));
    }

    let pad = u64::from(sb.pad_unit);
    let brick_count = to_usize(sb.total_bricks, "total_bricks overflow")?;
    let mut entries = Vec::with_capacity(brick_count);
    let mut intervals: Vec<(u64, u64, usize)> = Vec::with_capacity(brick_count);
    for i in 0..brick_count {
        let start = i
            .checked_mul(BRICK_DIR_ENTRY_LEN)
            .ok_or_else(|| format_err("directory entry offset overflow"))?;
        let chunk = dir_bytes
            .get(start..start + BRICK_DIR_ENTRY_LEN)
            .ok_or_else(|| format_err("directory entry out of range"))?;
        let entry = DirectoryEntry::decode(chunk)?;
        if entry.flags & BRICK_FLAG_PARITY != 0 && sb.flags & SB_FLAG_FEC == 0 {
            return Err(err(
                ErrorCode::BrickHeader,
                "PARITY bricks are not allowed without FEC",
            ));
        }
        let stored = u64::from(entry.stored_len);
        if stored > u64::from(MAX_BRICK_STORED)
            || stored < pad.saturating_add(16)
            || (stored - 16) % pad != 0
        {
            return Err(format_err(
                "brick stored_len violates pad_unit padding rule",
            ));
        }
        if entry.brick_offset >= sb.brick_dir_offset {
            return Err(format_err("brick offset must be before brick directory"));
        }
        let end = entry
            .brick_offset
            .checked_add(BRICK_HEADER_LEN as u64)
            .and_then(|v| v.checked_add(stored))
            .ok_or_else(|| format_err("brick region end overflow"))?;
        if end > sb.brick_dir_offset {
            return Err(format_err("brick region overlaps structure area"));
        }
        intervals.push((entry.brick_offset, end, i));
        entries.push(entry);
    }

    // Pairwise non-overlap must hold for every generation.
    intervals.sort_unstable_by_key(|&(start, _, _)| start);
    for pair in intervals.windows(2) {
        let (_, prev_end, _) = pair[0];
        let (next_start, _, _) = pair[1];
        if next_start < prev_end {
            return Err(format_err("brick intervals overlap"));
        }
    }

    if sb.generation == 1 {
        let mut expected = 0u64;
        for entry in &entries {
            if entry.brick_offset != expected {
                return Err(format_err(
                    "generation 1 bricks must be contiguous from offset 0",
                ));
            }
            expected = entry
                .brick_offset
                .checked_add(BRICK_HEADER_LEN as u64)
                .and_then(|v| v.checked_add(u64::from(entry.stored_len)))
                .ok_or_else(|| format_err("brick region end overflow"))?;
        }
        if expected != sb.brick_dir_offset {
            return Err(format_err(
                "generation 1 brick region must end at brick_dir_offset",
            ));
        }
    }
    Ok(entries)
}

/// Step 1+2 of M1-E02: read directory entry `index` at its fixed offset, then
/// read and cross-check the brick header. No payload is read.
pub fn read_brick_header<S: BrickSource + ?Sized>(
    source: &S,
    sb: &Superblock,
    index: u64,
) -> Result<BrickHandle, PaktError> {
    if index >= sb.total_bricks {
        return Err(format_err("brick index out of range"));
    }
    let dir_entry_offset = index
        .checked_mul(BRICK_DIR_ENTRY_LEN as u64)
        .and_then(|v| sb.brick_dir_offset.checked_add(v))
        .ok_or_else(|| format_err("directory entry offset overflow"))?;
    let mut entry_buf = [0u8; BRICK_DIR_ENTRY_LEN];
    source.read_at(dir_entry_offset, &mut entry_buf)?;
    let entry = DirectoryEntry::decode(&entry_buf)?;
    read_brick_header_with_directory_entry(source, sb, index, entry)
}

/// Read and cross-check a brick header against an already decoded directory
/// entry. The caller must have validated the entry as part of the authenticated
/// full directory before using this shortcut.
pub(crate) fn read_brick_header_with_directory_entry<S: BrickSource + ?Sized>(
    source: &S,
    sb: &Superblock,
    index: u64,
    entry: DirectoryEntry,
) -> Result<BrickHandle, PaktError> {
    if index >= sb.total_bricks {
        return Err(format_err("brick index out of range"));
    }
    let mut header_buf = [0u8; BRICK_HEADER_LEN];
    source.read_at(entry.brick_offset, &mut header_buf)?;
    let header = BrickHeader::decode(&header_buf)?;
    if header.brick_index != index
        || header.stored_len != entry.stored_len
        || header.flags != entry.flags
        || header.reserved != entry.reserved
    {
        return Err(err(
            ErrorCode::BrickHeader,
            "brick header does not match directory entry",
        ));
    }
    if header.flags & BRICK_FLAG_PARITY != 0 && sb.flags & SB_FLAG_FEC == 0 {
        return Err(err(
            ErrorCode::BrickHeader,
            "PARITY brick is not allowed when FEC is absent",
        ));
    }
    Ok(BrickHandle {
        index,
        entry,
        header,
    })
}

/// Step 3 of M1-E02: read the brick payload only when its content is needed.
pub fn read_brick_payload<S: BrickSource + ?Sized>(
    source: &S,
    handle: &BrickHandle,
) -> Result<Vec<u8>, PaktError> {
    let payload_offset = handle
        .entry
        .brick_offset
        .checked_add(BRICK_HEADER_LEN as u64)
        .ok_or_else(|| format_err("brick payload offset overflow"))?;
    let len = to_usize(u64::from(handle.entry.stored_len), "brick payload overflow")?;
    let mut payload = vec![0u8; len];
    source.read_at(payload_offset, &mut payload)?;
    Ok(payload)
}

/// Convenience wrapper for the fixed three-step positional read.
pub fn read_brick<S: BrickSource + ?Sized>(
    source: &S,
    sb: &Superblock,
    index: u64,
) -> Result<(BrickHandle, Vec<u8>), PaktError> {
    let handle = read_brick_header(source, sb, index)?;
    let payload = read_brick_payload(source, &handle)?;
    Ok((handle, payload))
}

/// Read-only generation-chain validation (M1-E07).
pub fn validate_generation_chain<S: BrickSource + ?Sized>(
    source: &S,
    sb: &Superblock,
) -> Result<(), PaktError> {
    if sb.generation == 1 {
        if sb.prev_superblock != 0 {
            return Err(format_err("generation 1 requires prev_superblock = 0"));
        }
        return Ok(());
    }
    if sb.prev_superblock == 0 {
        return Err(format_err("generation > 1 requires prev_superblock != 0"));
    }
    let prev_end = sb
        .prev_superblock
        .checked_add(SUPERBLOCK_TAIL_LEN as u64)
        .ok_or_else(|| format_err("previous superblock range overflow"))?;
    if prev_end > sb.brick_dir_offset {
        return Err(format_err("previous superblock range exceeds brick area"));
    }
    let mut prev = [0u8; SUPERBLOCK_LEN];
    source.read_at(sb.prev_superblock, &mut prev)?;
    let primary_check = validate_previous_generation(&prev, sb.generation - 1);
    if primary_check.is_ok() {
        return Ok(());
    }
    // E-M3-05 preserves the old pair byte-for-byte, including a damaged
    // primary when the source was opened successfully through its mirror.
    let mut pair = [0u8; SUPERBLOCK_TAIL_LEN];
    let fallback = source
        .read_at(sb.prev_superblock, &mut pair)
        .and_then(|()| {
            let selected = pakt_spec::superblock::select_from_tail(&pair)?;
            if selected.superblock.generation != sb.generation - 1 {
                return Err(format_err("previous superblock generation mismatch"));
            }
            Ok(())
        });
    fallback.or(primary_check)
}

fn validate_previous_generation(
    prev: &[u8; SUPERBLOCK_LEN],
    expected_generation: u64,
) -> Result<(), PaktError> {
    if prev[504..SUPERBLOCK_LEN] != SUPERBLOCK_TRAILER_MAGIC {
        return Err(err(
            ErrorCode::Magic,
            "previous superblock trailer magic mismatch",
        ));
    }
    let version = u16::from_le_bytes([prev[8], prev[9]]);
    if version != FORMAT_VERSION {
        return Err(err(
            ErrorCode::Version,
            "previous superblock format_version unsupported",
        ));
    }
    let generation = u64::from_le_bytes([
        prev[48], prev[49], prev[50], prev[51], prev[52], prev[53], prev[54], prev[55],
    ]);
    if generation != expected_generation {
        return Err(format_err("previous superblock generation mismatch"));
    }
    Ok(())
}

/// Decode the single frame of an opened brick plaintext (STORE, ZSTD or XZ)
/// and return its decoded raw bytes. Padding must be zero and shorter than
/// `pad_unit`.
pub fn decode_single_frame_raw(opened: &[u8], sb: &Superblock) -> Result<Vec<u8>, PaktError> {
    let pad = to_usize(u64::from(sb.pad_unit), "pad_unit overflow")?;
    if pad == 0 || !opened.len().is_multiple_of(pad) {
        return Err(err(
            ErrorCode::RawLen,
            "brick plaintext length is not pad_unit aligned",
        ));
    }
    let (frame, used) = FrameHeader::decode_m1_with_dict(opened, u64::from(MAX_FRAME_RAW))?;
    if frame.dict_ref != 0 {
        return Err(format_err(
            "single-frame path must not reference a dictionary",
        ));
    }
    let body_len = to_usize(frame.body_len, "frame body_len overflow")?;
    let raw_len = to_usize(frame.raw_len, "frame raw_len overflow")?;
    let end = used
        .checked_add(body_len)
        .ok_or_else(|| err(ErrorCode::RawLen, "frame body end overflow"))?;
    if end > opened.len() {
        return Err(err(ErrorCode::RawLen, "frame body truncated"));
    }
    let padding = &opened[end..];
    if padding.len() >= pad {
        return Err(err(
            ErrorCode::RawLen,
            "single-frame padding must be shorter than pad_unit",
        ));
    }
    if padding.iter().any(|&b| b != 0) {
        return Err(err(ErrorCode::RawLen, "frame padding must be zero"));
    }
    let body = opened
        .get(used..end)
        .ok_or_else(|| err(ErrorCode::RawLen, "frame body out of range"))?;
    let workspace_kib =
        crate::codec::frame_codec_workspace_kib(frame.codec_id, frame.raw_len, body, None)?;
    let filter_kib = filter_workspace_kib(frame.raw_len, &frame.filters);
    let need_kib = brick_mem_need_kib_from_parts(
        u64::try_from(opened.len()).map_err(|_| format_err("brick length overflow"))?,
        0,
        &[(frame.raw_len, workspace_kib, filter_kib)],
    )?;
    ensure_brick_budget(
        sb,
        need_kib,
        "single-frame brick decoding exceeds declared decoder budget",
    )?;
    let mut decoded = decode_frame_body_with_dict(
        frame.codec_id,
        frame.raw_len,
        body,
        None,
        sb.max_decoder_mem_kib,
    )?;
    let limit_kib = u64::from(crate::codec::effective_mem_limit(sb.max_decoder_mem_kib));
    let scratch_kib =
        ceil_kib(pakt_filters::invert_scratch_bytes(&frame.filters, decoded.len()) as u64);
    invert_frame_filters(
        &frame.filters,
        &mut decoded,
        scratch_kib,
        limit_kib.saturating_sub(need_kib),
    )?;
    if decoded.len() != raw_len {
        return Err(err(ErrorCode::RawLen, "decoded frame length mismatch"));
    }
    Ok(decoded)
}

/// Decode a DICTS dictionary brick: it must be exactly one STORE frame with an
/// empty filter chain and no dictionary reference; the decoded raw bytes are
/// the shared dictionary content (E-M2-12).
pub fn decode_dictionary_frame(opened: &[u8], sb: &Superblock) -> Result<Vec<u8>, PaktError> {
    let pad = to_usize(u64::from(sb.pad_unit), "pad_unit overflow")?;
    if pad == 0 || !opened.len().is_multiple_of(pad) {
        return Err(err(
            ErrorCode::RawLen,
            "brick plaintext length is not pad_unit aligned",
        ));
    }
    let (frame, used) = FrameHeader::decode_m1_with_dict(opened, u64::from(sb.max_frame_raw))?;
    if frame.codec_id != M1Codec::Store.codec_id()
        || !frame.filters.is_empty()
        || frame.dict_ref != 0
    {
        return Err(format_err(
            "dictionary brick must be a single unfiltered STORE frame",
        ));
    }
    let body_len = to_usize(frame.body_len, "frame body_len overflow")?;
    let raw_len = to_usize(frame.raw_len, "frame raw_len overflow")?;
    let end = used
        .checked_add(body_len)
        .ok_or_else(|| err(ErrorCode::RawLen, "frame body end overflow"))?;
    if end > opened.len() {
        return Err(err(ErrorCode::RawLen, "frame body truncated"));
    }
    let padding = &opened[end..];
    if padding.len() >= pad {
        return Err(err(
            ErrorCode::RawLen,
            "single-frame padding must be shorter than pad_unit",
        ));
    }
    if padding.iter().any(|&b| b != 0) {
        return Err(err(ErrorCode::RawLen, "frame padding must be zero"));
    }
    let body = opened
        .get(used..end)
        .ok_or_else(|| err(ErrorCode::RawLen, "frame body out of range"))?;
    let need_kib = brick_mem_need_kib_from_parts(
        u64::try_from(opened.len()).map_err(|_| format_err("brick length overflow"))?,
        0,
        &[(
            u64::try_from(raw_len).map_err(|_| format_err("dictionary length overflow"))?,
            0,
            0,
        )],
    )?;
    ensure_brick_budget(
        sb,
        need_kib,
        "dictionary brick decoding exceeds declared decoder budget",
    )?;
    let raw = body.to_vec();
    if raw.is_empty() || raw.len() != raw_len {
        return Err(format_err("dictionary bytes must be non-empty STORE raw"));
    }
    Ok(raw)
}

/// Frame interval in a brick's logical byte stream (M1-E03 §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameSpan {
    pub raw_start: u64,
    pub raw_len: u64,
}

/// Parsed brick plaintext: decoded output bytes plus frame spans.
#[derive(Debug, Clone)]
pub struct ParsedBrick {
    pub logical: Vec<u8>,
    pub frames: Vec<FrameSpan>,
}

/// Parse a multi-frame brick plaintext without DICTS (all frames must carry
/// `dict_ref == 0`; a non-zero reference is `E_FORMAT`).
pub fn parse_brick_frames(opened: &[u8], sb: &Superblock) -> Result<ParsedBrick, PaktError> {
    parse_brick_frames_with_dicts(opened, sb, &[])
}

/// Parse a multi-frame brick plaintext with the manifest DICTS table.
///
/// `dicts[i]` is `(codec_id, raw_dictionary_bytes)` for `dict_ref = i + 1`.
/// The logical byte stream is the concatenation of decoded frame outputs;
/// padding is zero and shorter than `pad_unit`; at least one frame is required.
pub fn parse_brick_frames_with_dicts(
    opened: &[u8],
    sb: &Superblock,
    dicts: &[(u8, Vec<u8>)],
) -> Result<ParsedBrick, PaktError> {
    parse_brick_frames_observed(opened, sb, dicts, &mut |_| {})
}

#[derive(Clone, Copy)]
#[doc(hidden)]
pub enum VerifyPhase {
    Other,
    Read,
    Open,
    Decode,
    Filter,
    Aggregate,
}

/// Minimum decoded bytes before intra-brick frame parallelism is considered.
/// Below this, thread setup costs more than decoding a handful of small frames.
const MIN_FRAME_PARALLEL_BYTES: usize = 512 * 1024;

#[cfg(test)]
thread_local! {
    static PARALLEL_FRAME_DECODES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn parallel_frame_decodes() -> usize {
    PARALLEL_FRAME_DECODES.with(std::cell::Cell::get)
}

#[cfg(test)]
fn note_parallel_frame_decode() {
    PARALLEL_FRAME_DECODES.with(|count| count.set(count.get() + 1));
}

#[cfg(test)]
thread_local! {
    static FAST_SHUFFLE_TRANSPOSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn fast_shuffle_transposes() -> usize {
    FAST_SHUFFLE_TRANSPOSES.with(std::cell::Cell::get)
}

#[cfg(test)]
fn note_fast_shuffle_transpose() {
    FAST_SHUFFLE_TRANSPOSES.with(|count| count.set(count.get() + 1));
}

/// Invert one decoded frame's filter chain. The blocked SHUFFLE transpose
/// (one frame-sized scratch buffer) is only used when the caller proved the
/// transient scratch fits the remaining declared decoder budget; otherwise
/// the bounded in-place cycle transpose keeps the historical memory peak.
fn invert_frame_filters(
    filters: &FilterChain,
    data: &mut [u8],
    scratch_kib: u64,
    headroom_kib: u64,
) -> Result<(), PaktError> {
    if scratch_kib > 0 && scratch_kib <= headroom_kib {
        #[cfg(test)]
        note_fast_shuffle_transpose();
        invert_chain(filters, data)
    } else {
        invert_chain_bounded(filters, data)
    }
}

pub(crate) fn parse_brick_frames_observed(
    opened: &[u8],
    sb: &Superblock,
    dicts: &[(u8, Vec<u8>)],
    observe: &mut impl FnMut(VerifyPhase),
) -> Result<ParsedBrick, PaktError> {
    parse_brick_frames_inner(opened, sb, dicts, 1, observe)
}

/// Parse a brick, decoding up to `max_frame_workers` frames concurrently while
/// still aggregating in frame order. Concurrency is clamped so the declared
/// per-brick decoder budget covers all simultaneously live workspace/output
/// buffers; baseline sequential budget checks and error codes are unchanged.
pub(crate) fn parse_brick_frames_parallel_observed(
    opened: &[u8],
    sb: &Superblock,
    dicts: &[(u8, Vec<u8>)],
    max_frame_workers: usize,
    observe: &mut impl FnMut(VerifyPhase),
) -> Result<ParsedBrick, PaktError> {
    parse_brick_frames_inner(opened, sb, dicts, max_frame_workers, observe)
}

fn parse_brick_frames_inner(
    opened: &[u8],
    sb: &Superblock,
    dicts: &[(u8, Vec<u8>)],
    max_frame_workers: usize,
    observe: &mut impl FnMut(VerifyPhase),
) -> Result<ParsedBrick, PaktError> {
    let pad = to_usize(u64::from(sb.pad_unit), "pad_unit overflow")?;
    if pad == 0 || !opened.len().is_multiple_of(pad) {
        return Err(err(
            ErrorCode::RawLen,
            "brick plaintext length is not pad_unit aligned",
        ));
    }
    struct PendingFrame {
        header: FrameHeader,
        body_start: usize,
        body_end: usize,
        dict_index: Option<usize>,
    }
    let max_frame_raw = u64::from(sb.max_frame_raw);
    let mut pending: Vec<PendingFrame> = Vec::new();
    let mut pos = 0usize;
    while pos < opened.len() {
        let remaining = &opened[pos..];
        if remaining.iter().all(|&b| b == 0) {
            if remaining.len() < pad {
                break;
            }
            if pending.is_empty() {
                return Err(err(
                    ErrorCode::Frame,
                    "all-zero brick plaintext contains no frame",
                ));
            }
            return Err(err(
                ErrorCode::RawLen,
                "frame padding must be shorter than pad_unit",
            ));
        }
        let (header, header_len) = match FrameHeader::decode_m1_with_dict(remaining, max_frame_raw)
        {
            Ok(parsed) => parsed,
            Err(err) => {
                // A single flipped byte inside trailing zero padding must map
                // to E_RAW_LEN, not to a spurious frame header error.
                let isolated = !pending.is_empty()
                    && remaining.len() < pad
                    && remaining.iter().filter(|&&b| b != 0).count() <= 1;
                if isolated {
                    return Err(PaktError::new(
                        ErrorCode::RawLen,
                        "frame padding must be zero",
                    ));
                }
                return Err(err);
            }
        };
        let body_len = to_usize(header.body_len, "frame body_len overflow")?;
        let body_start = pos
            .checked_add(header_len)
            .ok_or_else(|| PaktError::new(ErrorCode::RawLen, "frame body offset overflow"))?;
        let body_end = body_start
            .checked_add(body_len)
            .ok_or_else(|| PaktError::new(ErrorCode::RawLen, "frame body end overflow"))?;
        if body_end > opened.len() {
            return Err(PaktError::new(
                ErrorCode::RawLen,
                "frame body exceeds brick plaintext",
            ));
        }
        let dict_index = if header.dict_ref == 0 {
            None
        } else {
            let index = usize::try_from(header.dict_ref - 1)
                .map_err(|_| format_err("dict_ref out of range"))?;
            let Some((dict_codec, _)) = dicts.get(index) else {
                return Err(format_err("dict_ref out of range or DICTS section absent"));
            };
            if *dict_codec != header.codec_id {
                return Err(err(
                    ErrorCode::Codec,
                    "dict_ref codec_id does not match frame codec_id",
                ));
            }
            Some(index)
        };
        pending.push(PendingFrame {
            header,
            body_start,
            body_end,
            dict_index,
        });
        pos = body_end;
    }
    if pending.is_empty() {
        return Err(err(ErrorCode::Frame, "brick plaintext contains no frame"));
    }

    let dict_table_bytes = dicts.iter().try_fold(0u64, |acc, (_, bytes)| {
        acc.checked_add(u64::try_from(bytes.len()).map_err(|_| format_err("dict table overflow"))?)
            .ok_or_else(|| format_err("dict table overflow"))
    })?;
    let mut parts = Vec::with_capacity(pending.len());
    for item in &pending {
        let body = opened
            .get(item.body_start..item.body_end)
            .ok_or_else(|| PaktError::new(ErrorCode::RawLen, "frame body out of range"))?;
        let dict = item.dict_index.map(|index| dicts[index].1.as_slice());
        let workspace_kib = crate::codec::frame_codec_workspace_kib(
            item.header.codec_id,
            item.header.raw_len,
            body,
            dict,
        )?;
        let filter_kib = filter_workspace_kib(item.header.raw_len, &item.header.filters);
        parts.push((item.header.raw_len, workspace_kib, filter_kib));
    }
    let need_kib = brick_mem_need_kib_from_parts(
        u64::try_from(opened.len()).map_err(|_| format_err("brick length overflow"))?,
        dict_table_bytes,
        &parts,
    )?;
    ensure_brick_budget(
        sb,
        need_kib,
        "brick decoding exceeds declared decoder budget",
    )?;
    let limit_kib = u64::from(crate::codec::effective_mem_limit(sb.max_decoder_mem_kib));
    let headroom_kib = limit_kib.saturating_sub(need_kib);

    let multi_frame = pending.len() > 1;
    let total_raw: usize = if multi_frame {
        pending.iter().try_fold(0usize, |acc, item| {
            let raw_len = to_usize(item.header.raw_len, "frame raw_len overflow")?;
            acc.checked_add(raw_len)
                .ok_or_else(|| PaktError::new(ErrorCode::RawLen, "logical stream length overflow"))
        })?
    } else {
        0
    };
    let has_frame_decode_work = pending
        .iter()
        .any(|item| item.header.codec_id != 0 || !item.header.filters.as_slice().is_empty());
    let frame_workers = if has_frame_decode_work {
        select_frame_workers(
            sb,
            opened.len(),
            dict_table_bytes,
            total_raw,
            &parts,
            max_frame_workers.min(pending.len()),
        )?
    } else {
        1
    };
    // Multi-frame bricks reserve exact logical capacity up front so
    // aggregation never relies on allocator-specific realloc transients.
    let mut logical = if multi_frame {
        Vec::with_capacity(total_raw)
    } else {
        Vec::new()
    };
    let mut frames: Vec<FrameSpan> = Vec::with_capacity(pending.len());
    if frame_workers > 1 {
        #[cfg(test)]
        note_parallel_frame_decode();
        observe(VerifyPhase::Decode);
        crate::scheduler::for_each_ordered::<Vec<u8>, _, _, PaktError>(
            pending.len(),
            frame_workers,
            |index| {
                let item = pending
                    .get(index)
                    .ok_or_else(|| format_err("frame job index out of range"))?;
                let raw_len = to_usize(item.header.raw_len, "frame raw_len overflow")?;
                let body = opened
                    .get(item.body_start..item.body_end)
                    .ok_or_else(|| PaktError::new(ErrorCode::RawLen, "frame body out of range"))?;
                let dict = item.dict_index.map(|index| dicts[index].1.as_slice());
                let mut decoded = decode_frame_body_with_dict(
                    item.header.codec_id,
                    item.header.raw_len,
                    body,
                    dict,
                    sb.max_decoder_mem_kib,
                )?;
                // Concurrent frame workers keep the bounded in-place SHUFFLE
                // transpose: select_frame_workers reserves one output per
                // worker, not a second frame-sized scratch per worker.
                invert_chain_bounded(&item.header.filters, &mut decoded)?;
                if decoded.len() != raw_len {
                    return Err(PaktError::new(
                        ErrorCode::RawLen,
                        "decoded frame length mismatch",
                    ));
                }
                Ok(decoded)
            },
            |_index, decoded| {
                let raw_start = u64::try_from(logical.len()).map_err(|_| {
                    PaktError::new(ErrorCode::RawLen, "logical stream offset overflow")
                })?;
                let raw_len = u64::try_from(decoded.len())
                    .map_err(|_| PaktError::new(ErrorCode::RawLen, "frame raw_len overflow"))?;
                logical.extend_from_slice(&decoded);
                frames.push(FrameSpan { raw_start, raw_len });
                observe(VerifyPhase::Aggregate);
                Ok(())
            },
        )?;
        return Ok(ParsedBrick { logical, frames });
    }
    for item in pending {
        let raw_len = to_usize(item.header.raw_len, "frame raw_len overflow")?;
        let body = opened
            .get(item.body_start..item.body_end)
            .ok_or_else(|| PaktError::new(ErrorCode::RawLen, "frame body out of range"))?;
        let dict = item.dict_index.map(|index| dicts[index].1.as_slice());
        observe(VerifyPhase::Decode);
        let mut decoded = decode_frame_body_with_dict(
            item.header.codec_id,
            item.header.raw_len,
            body,
            dict,
            sb.max_decoder_mem_kib,
        )?;
        observe(VerifyPhase::Filter);
        let scratch_kib = ceil_kib(pakt_filters::invert_scratch_bytes(
            &item.header.filters,
            decoded.len(),
        ) as u64);
        // Both single- and multi-frame bricks need explicit headroom for the
        // frame-sized scratch: the multi-frame reserve (`total_raw + max_raw`)
        // covers the logical buffer plus one decoded frame, but during
        // inversion the decoded frame and its scratch coexist on top of that.
        invert_frame_filters(
            &item.header.filters,
            &mut decoded,
            scratch_kib,
            headroom_kib,
        )?;
        observe(VerifyPhase::Aggregate);
        if decoded.len() != raw_len {
            return Err(PaktError::new(
                ErrorCode::RawLen,
                "decoded frame length mismatch",
            ));
        }
        let raw_start = u64::try_from(logical.len())
            .map_err(|_| PaktError::new(ErrorCode::RawLen, "logical stream offset overflow"))?;
        if multi_frame {
            logical.extend_from_slice(&decoded);
        } else {
            logical = decoded;
        }
        frames.push(FrameSpan {
            raw_start,
            raw_len: item.header.raw_len,
        });
    }
    Ok(ParsedBrick { logical, frames })
}

fn select_frame_workers(
    sb: &Superblock,
    plaintext_len: usize,
    dict_table_bytes: u64,
    total_raw: usize,
    parts: &[(u64, u64, u64)],
    requested: usize,
) -> Result<usize, PaktError> {
    if requested <= 1 || total_raw < MIN_FRAME_PARALLEL_BYTES {
        return Ok(1);
    }
    let limit_kib = u64::from(crate::codec::effective_mem_limit(sb.max_decoder_mem_kib));
    let plaintext_kib =
        ceil_kib(u64::try_from(plaintext_len).map_err(|_| format_err("brick length overflow"))?);
    let dict_kib = ceil_kib(dict_table_bytes);
    let total_raw_kib =
        ceil_kib(u64::try_from(total_raw).map_err(|_| format_err("brick raw length overflow"))?);
    let base_kib = plaintext_kib
        .checked_add(dict_kib)
        .and_then(|v| v.checked_add(total_raw_kib))
        .ok_or_else(|| {
            err(
                ErrorCode::LocalBudget,
                "brick parallel decode budget overflow",
            )
        })?;
    let mut frame_costs: Vec<u64> = parts
        .iter()
        .map(|&(raw_len, workspace_kib, filter_kib)| {
            ceil_kib(raw_len).saturating_add(workspace_kib.max(filter_kib))
        })
        .collect();
    frame_costs.sort_unstable_by(|a, b| b.cmp(a));
    // Baseline already proved one frame fits. Add the largest remaining frame
    // costs one by one while the declared per-brick decoder limit allows.
    let mut workers = 1usize;
    let top = frame_costs.first().copied().unwrap_or(0);
    let mut extra = 0u64;
    for cost in frame_costs.iter().skip(1).take(requested - 1) {
        let candidate = extra.checked_add(*cost).ok_or_else(|| {
            err(
                ErrorCode::LocalBudget,
                "brick parallel decode budget overflow",
            )
        })?;
        let need = base_kib
            .checked_add(top)
            .and_then(|v| v.checked_add(candidate))
            .and_then(|v| v.checked_add(BRICK_DECODER_OVERHEAD_KIB))
            .ok_or_else(|| {
                err(
                    ErrorCode::LocalBudget,
                    "brick parallel decode budget overflow",
                )
            })?;
        if need <= limit_kib {
            extra = candidate;
            workers += 1;
        } else {
            break;
        }
    }
    Ok(workers)
}

/// Assemble manifest raw bytes from already decoded slices, enforcing M1-E01
/// slice count, per-slice lengths and L/M relation.
pub fn assemble_manifest_slices(slices: &[&[u8]], sb: &Superblock) -> Result<Vec<u8>, PaktError> {
    let count = usize::try_from(sb.manifest_brick_count)
        .map_err(|_| format_err("manifest_brick_count overflow"))?;
    if count == 0 || slices.len() != count {
        return Err(format_err("manifest brick count mismatch"));
    }
    let max_raw = to_usize(u64::from(sb.max_frame_raw), "max_frame_raw overflow")?;
    if max_raw == 0 {
        return Err(format_err("max_frame_raw must be non-zero"));
    }
    let mut total = 0usize;
    for (k, raw) in slices.iter().enumerate() {
        let last = k + 1 == count;
        if last {
            if raw.is_empty() || raw.len() > max_raw {
                return Err(format_err("last manifest slice raw_len out of range"));
            }
        } else if raw.len() != max_raw {
            return Err(format_err(
                "non-last manifest slice raw_len must equal max_frame_raw",
            ));
        }
        total = total
            .checked_add(raw.len())
            .ok_or_else(|| format_err("manifest length overflow"))?;
    }
    if total == 0 {
        return Err(format_err("manifest byte stream must not be empty"));
    }
    let total_u64 = u64::try_from(total).map_err(|_| format_err("manifest length overflow"))?;
    let expected_count = total_u64.div_ceil(u64::from(sb.max_frame_raw));
    if expected_count != u64::from(sb.manifest_brick_count) {
        return Err(format_err(
            "manifest brick count does not equal ceil(L / max_frame_raw)",
        ));
    }
    let mut out = Vec::with_capacity(total);
    for raw in slices {
        out.extend_from_slice(raw);
    }
    Ok(out)
}

/// Read and assemble `manifest_brick .. manifest_brick + count` via O(1)
/// positional reads, decrypt each brick and concatenate the single-frame raws.
pub fn read_manifest_bytes<S: BrickSource + ?Sized>(
    source: &S,
    sb: &Superblock,
    dek: &[u8; 32],
) -> Result<Vec<u8>, PaktError> {
    read_manifest_bytes_inner(source, sb, dek, None)
}

/// Manifest reader variant for callers that already authenticated the complete
/// directory. Brick headers and payloads remain read and checked normally.
pub(crate) fn read_manifest_bytes_with_directory<S: BrickSource + ?Sized>(
    source: &S,
    sb: &Superblock,
    dek: &[u8; 32],
    directory: &[DirectoryEntry],
) -> Result<Vec<u8>, PaktError> {
    read_manifest_bytes_inner(source, sb, dek, Some(directory))
}

fn read_manifest_bytes_inner<S: BrickSource + ?Sized>(
    source: &S,
    sb: &Superblock,
    dek: &[u8; 32],
    directory: Option<&[DirectoryEntry]>,
) -> Result<Vec<u8>, PaktError> {
    let count_u64 = u64::from(sb.manifest_brick_count);
    if sb.manifest_brick_count == 0 {
        return Err(format_err("manifest_brick_count must be at least 1"));
    }
    let manifest_end = sb
        .manifest_brick
        .checked_add(count_u64)
        .ok_or_else(|| format_err("manifest brick range overflow"))?;
    if manifest_end > sb.total_bricks {
        return Err(format_err("manifest bricks exceed total_bricks"));
    }
    let count = usize::try_from(count_u64).map_err(|_| format_err("manifest count overflow"))?;
    let max_raw = to_usize(u64::from(sb.max_frame_raw), "max_frame_raw overflow")?;
    if max_raw == 0 {
        return Err(format_err("max_frame_raw must be non-zero"));
    }
    let mut out = Vec::new();
    for k in 0..count {
        let brick_index = sb
            .manifest_brick
            .checked_add(k as u64)
            .ok_or_else(|| format_err("manifest brick index overflow"))?;
        let (handle, payload) = match directory {
            Some(directory) => {
                let entry = *directory
                    .get(to_usize(brick_index, "manifest brick index overflow")?)
                    .ok_or_else(|| format_err("manifest brick missing from directory"))?;
                read_brick_budgeted_with_directory_entry(source, sb, brick_index, entry, 0)?
            }
            None => read_brick_budgeted(source, sb, brick_index, 0)?,
        };
        if handle.header.flags & BRICK_FLAG_PARITY != 0 {
            return Err(err(
                ErrorCode::BrickHeader,
                "manifest brick must not be PARITY",
            ));
        }
        let opened = open_brick(dek, &handle.header, &payload)?;
        drop(payload);
        let expected_len = handle
            .header
            .stored_len
            .checked_sub(16)
            .ok_or_else(|| err(ErrorCode::RawLen, "brick stored_len underflow"))?;
        let pad = to_usize(u64::from(sb.pad_unit), "pad_unit overflow")?;
        if opened.len() != to_usize(u64::from(expected_len), "brick plaintext overflow")?
            || opened.len() % pad != 0
        {
            return Err(err(ErrorCode::RawLen, "brick plaintext length mismatch"));
        }
        let raw = decode_single_frame_raw(&opened, sb)?;
        let last = k + 1 == count;
        if last {
            if raw.is_empty() || raw.len() > max_raw {
                return Err(format_err("last manifest slice raw_len out of range"));
            }
        } else if raw.len() != max_raw {
            return Err(format_err(
                "non-last manifest slice raw_len must equal max_frame_raw",
            ));
        }
        let next_len = out
            .len()
            .checked_add(raw.len())
            .ok_or_else(|| format_err("manifest length overflow"))?;
        out.reserve(next_len - out.len());
        out.extend_from_slice(&raw);
    }
    let total_u64 = u64::try_from(out.len()).map_err(|_| format_err("manifest length overflow"))?;
    if total_u64 == 0 {
        return Err(format_err("manifest byte stream must not be empty"));
    }
    let expected_count = total_u64.div_ceil(u64::from(sb.max_frame_raw));
    if expected_count != count_u64 {
        return Err(format_err(
            "manifest brick count does not equal ceil(L / max_frame_raw)",
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::MemorySource;
    use crate::testutil::{
        build_m1_fixture, frame_plaintext, v1_archive_bytes, v1_manifest_bytes, M1Fixture,
        TEST_MAX_FRAME_RAW, TEST_PAD_UNIT,
    };
    use pakt_spec::consts::{CODEC_ID_STORE, MAX_BRICK_STORED};
    use pakt_spec::frame::{FilterChain, FilterSpec};
    use pakt_spec::superblock::{select_from_tail, SB_FLAG_FEC};
    use std::sync::Mutex;

    struct RecordingSource<'a> {
        inner: MemorySource<'a>,
        reads: Mutex<Vec<(u64, usize)>>,
    }

    impl<'a> RecordingSource<'a> {
        fn new(bytes: &'a [u8]) -> Self {
            Self {
                inner: MemorySource::new(bytes),
                reads: Mutex::new(Vec::new()),
            }
        }

        fn snapshot(&self) -> Vec<(u64, usize)> {
            self.reads.lock().expect("recording lock").clone()
        }
    }

    impl BrickSource for RecordingSource<'_> {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), PaktError> {
            self.reads
                .lock()
                .map_err(|_| format_err("recording lock poisoned"))?
                .push((offset, buf.len()));
            self.inner.read_at(offset, buf)
        }
    }

    fn superblock_from_archive(bytes: &[u8]) -> Superblock {
        let tail = &bytes[bytes.len() - SUPERBLOCK_TAIL_LEN..];
        select_from_tail(tail)
            .expect("select superblock")
            .superblock
    }

    fn dir_bytes(fixture: &M1Fixture) -> Vec<u8> {
        let start = fixture.brick_dir_offset as usize;
        fixture.bytes[start..start + 3 * BRICK_DIR_ENTRY_LEN].to_vec()
    }

    fn encode_entries(entries: &[DirectoryEntry]) -> Vec<u8> {
        let mut out = vec![0u8; entries.len() * BRICK_DIR_ENTRY_LEN];
        for (i, entry) in entries.iter().enumerate() {
            let start = i * BRICK_DIR_ENTRY_LEN;
            entry
                .encode(&mut out[start..start + BRICK_DIR_ENTRY_LEN])
                .expect("encode directory entry");
        }
        out
    }

    fn entry(offset: u64, stored_len: u32, flags: u16) -> DirectoryEntry {
        DirectoryEntry {
            brick_offset: offset,
            stored_len,
            flags,
            reserved: 0,
        }
    }

    #[test]
    fn static_directory_validates_m1_layout_and_reports_errors() {
        let fixture = build_m1_fixture(false).expect("fixture");
        let sb = fixture.superblock;
        let valid_dir = dir_bytes(&fixture);
        let entries =
            validate_static_directory(&sb, fixture.file_len, &valid_dir).expect("valid dir");
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].brick_offset, 0);
        assert_eq!(entries[1].brick_offset, 4128);
        assert_eq!(entries[2].brick_offset, 8256);

        // reserved / unknown flags / stored_len bounds -> E_BRICK_HEADER.
        let mut bad = valid_dir.clone();
        bad[14] = 1;
        assert_eq!(
            validate_static_directory(&sb, fixture.file_len, &bad)
                .unwrap_err()
                .code,
            ErrorCode::BrickHeader
        );
        let mut bad = valid_dir.clone();
        bad[12] = 2;
        assert_eq!(
            validate_static_directory(&sb, fixture.file_len, &bad)
                .unwrap_err()
                .code,
            ErrorCode::BrickHeader
        );
        let mut bad = valid_dir.clone();
        bad[8..12].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            validate_static_directory(&sb, fixture.file_len, &bad)
                .unwrap_err()
                .code,
            ErrorCode::BrickHeader
        );
        let mut bad = valid_dir.clone();
        bad[8..12].copy_from_slice(&(MAX_BRICK_STORED + 1).to_le_bytes());
        assert_eq!(
            validate_static_directory(&sb, fixture.file_len, &bad)
                .unwrap_err()
                .code,
            ErrorCode::BrickHeader
        );

        // stored_len padding rules -> E_FORMAT.
        for stored_len in [4096u32, 4113, 8207] {
            let mut bad = valid_dir.clone();
            bad[8..12].copy_from_slice(&stored_len.to_le_bytes());
            let err = validate_static_directory(&sb, fixture.file_len, &bad).unwrap_err();
            assert_eq!(err.code, ErrorCode::Format, "stored_len {stored_len}");
        }

        // Offset at/after directory or end beyond directory -> E_FORMAT.
        let mut bad = valid_dir.clone();
        bad[0..8].copy_from_slice(&sb.brick_dir_offset.to_le_bytes());
        assert_eq!(
            validate_static_directory(&sb, fixture.file_len, &bad)
                .unwrap_err()
                .code,
            ErrorCode::Format
        );
        let mut bad = valid_dir.clone();
        bad[0..8].copy_from_slice(&(sb.brick_dir_offset - 100).to_le_bytes());
        assert_eq!(
            validate_static_directory(&sb, fixture.file_len, &bad)
                .unwrap_err()
                .code,
            ErrorCode::Format
        );

        // PARITY without FEC -> E_BRICK_HEADER; with FEC flag static directory
        // validation allows PARITY entries (FEC table layout checks follow).
        let parity_dir = encode_entries(&[
            entry(0, 4112, BRICK_FLAG_PARITY),
            entry(4128, 4112, 0),
            entry(8256, 4112, 0),
        ]);
        assert_eq!(
            validate_static_directory(&sb, fixture.file_len, &parity_dir)
                .unwrap_err()
                .code,
            ErrorCode::BrickHeader
        );
        let mut fec_sb = sb;
        fec_sb.flags |= SB_FLAG_FEC;
        let fec_entries = validate_static_directory(&fec_sb, fixture.file_len, &parity_dir)
            .expect("PARITY entries allowed when FEC is flagged");
        assert_eq!(fec_entries[0].flags, BRICK_FLAG_PARITY);

        // Manifest range out of bounds -> E_FORMAT.
        let mut bad_sb = sb;
        bad_sb.manifest_brick = 2;
        bad_sb.manifest_brick_count = 2;
        assert_eq!(
            validate_static_directory(&bad_sb, fixture.file_len, &valid_dir)
                .unwrap_err()
                .code,
            ErrorCode::Format
        );
    }

    #[test]
    fn static_directory_generation1_requires_contiguous_but_generation2_allows_gaps() {
        let fixture = build_m1_fixture(false).expect("fixture");
        let mut base_sb = fixture.superblock;
        let dir_offset = 20_000u64;
        let key_offset = 20_048u64;
        let superblock_offset = 20_111u64;
        let file_len = superblock_offset + SUPERBLOCK_TAIL_LEN as u64;
        base_sb.brick_dir_offset = dir_offset;
        base_sb.key_slots_offset = key_offset;
        base_sb.total_bricks = 3;
        base_sb.manifest_brick = 1;
        base_sb.manifest_brick_count = 2;
        base_sb.generation = 1;
        base_sb.prev_superblock = 0;
        let gap_dir = encode_entries(&[
            entry(0, 4112, 0),
            entry(5000, 4112, 0),
            entry(10_000, 4112, 0),
        ]);
        assert_eq!(
            validate_static_directory(&base_sb, file_len, &gap_dir)
                .unwrap_err()
                .code,
            ErrorCode::Format
        );

        // Generation 2 may be non-contiguous, but entries must not overlap.
        base_sb.generation = 2;
        base_sb.prev_superblock = 512;
        validate_static_directory(&base_sb, file_len, &gap_dir).expect("gen2 gap layout");

        let overlap_dir = encode_entries(&[
            entry(0, 4112, 0),
            entry(4096, 4112, 0),
            entry(10_000, 4112, 0),
        ]);
        assert_eq!(
            validate_static_directory(&base_sb, file_len, &overlap_dir)
                .unwrap_err()
                .code,
            ErrorCode::Format
        );
    }

    #[test]
    fn brick_reads_use_fixed_o1_three_step_offsets() {
        let bytes = v1_archive_bytes();
        let sb = superblock_from_archive(&bytes);

        let rec = RecordingSource::new(&bytes);
        let handle = read_brick_header(&rec, &sb, 2).expect("header brick 2");
        assert_eq!(handle.index, 2);
        assert_eq!(handle.header.brick_index, 2);
        assert_eq!(
            rec.snapshot(),
            vec![(sb.brick_dir_offset + 32, 16), (8256, 16)]
        );

        let rec = RecordingSource::new(&bytes);
        let (handle, payload) = read_brick(&rec, &sb, 1).expect("full brick 1");
        assert_eq!(handle.header.stored_len, 4112);
        assert_eq!(payload.len(), 4112);
        assert_eq!(
            rec.snapshot(),
            vec![(sb.brick_dir_offset + 16, 16), (4128, 16), (4144, 4112)]
        );

        // Header cross-check mismatch maps to E_BRICK_HEADER.
        let mut bad = bytes.clone();
        bad[4128] ^= 0x01;
        assert_eq!(
            read_brick_header(&MemorySource::new(&bad), &sb, 1)
                .unwrap_err()
                .code,
            ErrorCode::BrickHeader
        );
    }

    #[test]
    fn multi_brick_manifest_reads_only_manifest_bricks_via_three_step_reads() {
        let bytes = v1_archive_bytes();
        let sb = superblock_from_archive(&bytes);
        let rec = RecordingSource::new(&bytes);
        let manifest = read_manifest_bytes(&rec, &sb, &[0u8; 32]).expect("manifest bytes");
        assert_eq!(manifest, v1_manifest_bytes());
        assert_eq!(manifest.len(), 281);
        let view = pakt_spec::manifest::decode_manifest(&manifest).expect("decode manifest");
        assert_eq!(view.meta.generator, "pakt-m1");
        assert_eq!(
            rec.snapshot(),
            vec![
                (sb.brick_dir_offset + 16, 16),
                (4128, 16),
                (4144, 4112),
                (sb.brick_dir_offset + 32, 16),
                (8256, 16),
                (8272, 4112),
            ]
        );

        // max_frame_raw smaller than a manifest slice -> E_FORMAT.
        let mut bad_sb = sb;
        bad_sb.max_frame_raw = 128;
        assert_eq!(
            read_manifest_bytes(&MemorySource::new(&bytes), &bad_sb, &[0u8; 32])
                .unwrap_err()
                .code,
            ErrorCode::Format
        );
        bad_sb.max_frame_raw = 256;
        bad_sb.manifest_brick_count = 4;
        assert_eq!(
            read_manifest_bytes(&MemorySource::new(&bytes), &bad_sb, &[0u8; 32])
                .unwrap_err()
                .code,
            ErrorCode::Format
        );
    }

    #[test]
    fn manifest_slice_assembly_rejects_shape_mismatches() {
        let fixture = build_m1_fixture(false).expect("fixture");
        let sb = fixture.superblock;
        let s0: &[u8] = &fixture.manifest_slices[0];
        let s1: &[u8] = &fixture.manifest_slices[1];
        let assembled = assemble_manifest_slices(&[s0, s1], &sb).expect("valid assembly");
        assert_eq!(assembled, fixture.manifest);
        assert_eq!(s0.len(), 256);
        assert_eq!(s1.len(), 25);

        assert_eq!(
            assemble_manifest_slices(&[&s0[..255], s1], &sb)
                .unwrap_err()
                .code,
            ErrorCode::Format
        );
        assert_eq!(
            assemble_manifest_slices(&[s0, &[]], &sb).unwrap_err().code,
            ErrorCode::Format
        );
        let too_long = vec![0u8; 257];
        assert_eq!(
            assemble_manifest_slices(&[s0, &too_long], &sb)
                .unwrap_err()
                .code,
            ErrorCode::Format
        );
        assert_eq!(
            assemble_manifest_slices(&[s0], &sb).unwrap_err().code,
            ErrorCode::Format
        );
        assert_eq!(
            assemble_manifest_slices(&[s0, s1, &[]], &sb)
                .unwrap_err()
                .code,
            ErrorCode::Format
        );
    }

    #[test]
    fn dict_ref_rejects_missing_out_of_range_and_codec_mismatch() {
        let sb = build_m1_fixture(false).expect("fixture").superblock;
        let build = |dict_ref: u64| {
            let header = FrameHeader {
                codec_id: 0x01,
                filters: FilterChain::empty(),
                dict_ref,
                raw_len: 1,
                body_len: 1,
            };
            let mut hdr = [0u8; 16];
            let n = header.encode_m1(&mut hdr).expect("encode header");
            let mut pt = Vec::new();
            pt.extend_from_slice(&hdr[..n]);
            pt.push(0);
            let pad = sb.pad_unit as usize;
            pt.resize(pt.len().div_ceil(pad) * pad, 0);
            pt
        };
        let no_dicts: &[(u8, Vec<u8>)] = &[];
        assert_eq!(
            parse_brick_frames_with_dicts(&build(1), &sb, no_dicts)
                .unwrap_err()
                .code,
            ErrorCode::Format
        );
        let wrong_codec = [(0x10u8, vec![7u8])];
        assert_eq!(
            parse_brick_frames_with_dicts(&build(1), &sb, &wrong_codec)
                .unwrap_err()
                .code,
            ErrorCode::Codec
        );
        let one_dict = [(0x01u8, vec![7u8])];
        assert_eq!(
            parse_brick_frames_with_dicts(&build(2), &sb, &one_dict)
                .unwrap_err()
                .code,
            ErrorCode::Format
        );
    }

    fn multi_frame_plaintext(frames: &[&[u8]]) -> Vec<u8> {
        let mut raw = Vec::new();
        for frame in frames {
            let header = FrameHeader::store(frame.len() as u64);
            let mut hdr = [0u8; 16];
            let hdr_len = header.encode(&mut hdr).expect("encode header");
            raw.extend_from_slice(&hdr[..hdr_len]);
            raw.extend_from_slice(frame);
        }
        let pad = TEST_PAD_UNIT as usize;
        let total = raw.len().div_ceil(pad) * pad;
        raw.resize(total, 0);
        raw
    }

    fn filtered_frame_plaintext(raw: &[u8], filters: FilterChain) -> Vec<u8> {
        let mut filtered = raw.to_vec();
        pakt_filters::apply_chain(&filters, &mut filtered).expect("apply chain");
        let header = FrameHeader {
            codec_id: 0x00,
            filters,
            dict_ref: 0,
            raw_len: raw.len() as u64,
            body_len: filtered.len() as u64,
        };
        let mut hdr = [0u8; 32];
        let hdr_len = header.encode_m1(&mut hdr).expect("encode header");
        let mut out = Vec::new();
        out.extend_from_slice(&hdr[..hdr_len]);
        out.extend_from_slice(&filtered);
        let pad = TEST_PAD_UNIT as usize;
        out.resize(out.len().div_ceil(pad) * pad, 0);
        out
    }

    #[test]
    fn plain_store_multi_frame_parser_stays_sequential_and_parallel_budget_is_clamped() {
        let fixture = build_m1_fixture(false).expect("fixture");
        let mut sb = fixture.superblock;
        sb.max_frame_raw = 1024 * 1024;
        sb.max_decoder_mem_kib = 24 * 1024;
        let frame: Vec<u8> = (0..256 * 1024).map(|i| (i % 251) as u8).collect();
        let frames = [
            frame.as_slice(),
            frame.as_slice(),
            frame.as_slice(),
            frame.as_slice(),
        ];
        let plain = multi_frame_plaintext(&frames);
        let sequential = parse_brick_frames(&plain, &sb).expect("sequential");
        let before = parallel_frame_decodes();
        let same = parse_brick_frames_parallel_observed(&plain, &sb, &[], 4, &mut |_| {})
            .expect("store only");
        assert_eq!(same.logical, sequential.logical);
        assert_eq!(same.frames, sequential.frames);
        assert_eq!(
            parallel_frame_decodes(),
            before,
            "plain STORE copies must not pay worker spawn overhead"
        );

        // Baseline sequential layout fits, but two 3 MiB frames with 3 MiB
        // workspaces each would exceed the 24 MiB declared decoder budget.
        let mib = 1024 * 1024u64;
        let parts = [(3 * mib, 3 * mib, 0), (3 * mib, 3 * mib, 0)];
        assert_eq!(
            select_frame_workers(&sb, 6 * mib as usize, 0, 6 * mib as usize, &parts, 2).unwrap(),
            1
        );
    }

    #[test]
    fn parallel_multi_frame_parser_matches_sequential_for_compressed_frames() {
        use crate::codec::{encode_frame_body, M1Codec};
        let fixture = build_m1_fixture(false).expect("fixture");
        let mut sb = fixture.superblock;
        sb.max_frame_raw = 1024 * 1024;
        sb.max_decoder_mem_kib = 24 * 1024;
        let pad = TEST_PAD_UNIT as usize;
        let raw: Vec<u8> = (0..256 * 1024)
            .map(|i| b"pakt-parallel-frame-pattern-0123456789"[(i / 7) % 37])
            .collect();
        let mut brick = Vec::new();
        for _ in 0..4 {
            let body = encode_frame_body(M1Codec::PaktLz, &raw, sb.max_frame_raw).unwrap();
            let header = FrameHeader {
                codec_id: M1Codec::PaktLz.codec_id(),
                filters: FilterChain::empty(),
                dict_ref: 0,
                raw_len: raw.len() as u64,
                body_len: body.len() as u64,
            };
            let mut hdr = [0u8; 32];
            let n = header.encode_m1(&mut hdr).unwrap();
            brick.extend_from_slice(&hdr[..n]);
            brick.extend_from_slice(&body);
        }
        brick.resize(brick.len().div_ceil(pad) * pad, 0);
        let sequential = parse_brick_frames(&brick, &sb).expect("sequential compressed");
        let before = parallel_frame_decodes();
        let parallel = parse_brick_frames_parallel_observed(&brick, &sb, &[], 4, &mut |_| {})
            .expect("parallel compressed");
        assert_eq!(parallel.logical, sequential.logical);
        assert_eq!(parallel.frames, sequential.frames);
        assert_eq!(parallel.logical.len(), 4 * raw.len());
        assert!(
            parallel_frame_decodes() > before,
            "compressed fixture must exercise the parallel frame path"
        );
    }

    #[test]
    fn single_and_multi_frame_decoders_invert_filter_chains() {
        let fixture = build_m1_fixture(false).expect("fixture");
        let sb = fixture.superblock;
        let chain = FilterChain::new(&[
            FilterSpec::new(0x01, 1).expect("delta"),
            FilterSpec::new(0x02, 2).expect("shuffle"),
        ])
        .expect("chain");
        let raw = [0x01u8, 0x02, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60];
        let plain = filtered_frame_plaintext(&raw, chain);
        // Frozen V5.01 frame prefix: header 10 B + filtered body 8 B.
        assert_eq!(
            &plain[..18],
            &[
                0x00, 0x00, 0x02, 0x01, 0x01, 0x02, 0x02, 0x00, 0x08, 0x08, 0x01, 0x20, 0x02, 0x20,
                0x0f, 0x20, 0x1e, 0x20
            ]
        );
        assert_eq!(decode_single_frame_raw(&plain, &sb).unwrap(), raw);
        let parsed = parse_brick_frames(&plain, &sb).expect("filtered single frame");
        assert_eq!(parsed.logical, raw);
        assert_eq!(
            parsed.frames,
            vec![FrameSpan {
                raw_start: 0,
                raw_len: raw.len() as u64
            }]
        );

        // Filtered frame followed by an unfiltered frame in the same brick.
        let mut mixed = Vec::new();
        let first = filtered_frame_plaintext(b"abcdefgh", chain);
        mixed.extend_from_slice(&first[..18]);
        let mut second_hdr = [0u8; 16];
        let second = FrameHeader::store(3);
        let second_hdr_len = second.encode(&mut second_hdr).expect("m0 header");
        mixed.extend_from_slice(&second_hdr[..second_hdr_len]);
        mixed.extend_from_slice(b"xyz");
        let pad = TEST_PAD_UNIT as usize;
        mixed.resize(mixed.len().div_ceil(pad) * pad, 0);
        let parsed = parse_brick_frames(&mixed, &sb).expect("mixed filtered brick");
        assert_eq!(parsed.logical, b"abcdefghxyz");
        assert_eq!(
            parsed.frames,
            vec![
                FrameSpan {
                    raw_start: 0,
                    raw_len: 8
                },
                FrameSpan {
                    raw_start: 8,
                    raw_len: 3
                }
            ]
        );

        // Illegal filter id in the header is rejected as E_FRAME, not panicking.
        let mut bad = plain.clone();
        bad[3] = 0x12;
        assert_eq!(
            decode_single_frame_raw(&bad, &sb).unwrap_err().code,
            ErrorCode::Frame
        );
        assert_eq!(
            parse_brick_frames(&bad, &sb).unwrap_err().code,
            ErrorCode::Frame
        );
    }

    #[test]
    fn multi_frame_parser_produces_logical_stream_and_spans() {
        let fixture = build_m1_fixture(false).expect("fixture");
        let sb = fixture.superblock;
        let plain = multi_frame_plaintext(&[b"ab", b"cde", b"f"]);
        let parsed = parse_brick_frames(&plain, &sb).expect("multi-frame brick");
        assert_eq!(parsed.logical, b"abcdef");
        assert_eq!(
            parsed.frames,
            vec![
                FrameSpan {
                    raw_start: 0,
                    raw_len: 2
                },
                FrameSpan {
                    raw_start: 2,
                    raw_len: 3
                },
                FrameSpan {
                    raw_start: 5,
                    raw_len: 1
                },
            ]
        );

        // raw_len == 0 in the second frame -> E_FRAME.
        let mut zero_len = multi_frame_plaintext(&[b"ab", b"cde"]);
        zero_len[12] = 0;
        zero_len[13] = 0;
        assert_eq!(
            parse_brick_frames(&zero_len, &sb).unwrap_err().code,
            ErrorCode::Frame
        );

        // Frame flags / filters / codec / raw_len limit errors.
        let base = multi_frame_plaintext(&[b"a"]);
        let mut bad = base.clone();
        bad[1] = 1;
        assert_eq!(
            parse_brick_frames(&bad, &sb).unwrap_err().code,
            ErrorCode::Frame
        );
        let mut bad = base.clone();
        bad[2] = 1;
        assert_eq!(
            parse_brick_frames(&bad, &sb).unwrap_err().code,
            ErrorCode::Frame
        );
        let mut bad = base;
        bad[0] = 0x7f;
        assert_eq!(
            parse_brick_frames(&bad, &sb).unwrap_err().code,
            ErrorCode::Codec
        );

        let long = vec![0x5Au8; TEST_MAX_FRAME_RAW as usize + 1];
        let plain = multi_frame_plaintext(&[&long]);
        assert_eq!(
            parse_brick_frames(&plain, &sb).unwrap_err().code,
            ErrorCode::Frame
        );

        // All-zero plaintext (no frame) -> E_FRAME.
        let zeros = vec![0u8; TEST_PAD_UNIT as usize];
        assert_eq!(
            parse_brick_frames(&zeros, &sb).unwrap_err().code,
            ErrorCode::Frame
        );

        // Body length beyond plaintext remaining -> E_RAW_LEN: fill the
        // 4096-byte plaintext with 30 x 127-byte frames, then keep a truncated
        // 31st frame header at offset 3990.
        let frame_body = vec![0x5Au8; 127];
        let mut overflowing = Vec::new();
        for _ in 0..30 {
            let header = FrameHeader::store(127);
            let mut hdr = [0u8; 16];
            let hdr_len = header.encode(&mut hdr).expect("encode header");
            overflowing.extend_from_slice(&hdr[..hdr_len]);
            overflowing.extend_from_slice(&frame_body);
        }
        let header = FrameHeader::store(127);
        let mut hdr = [0u8; 16];
        let hdr_len = header.encode(&mut hdr).expect("encode header");
        overflowing.extend_from_slice(&hdr[..hdr_len]);
        overflowing.extend_from_slice(&frame_body);
        assert!(overflowing.len() > TEST_PAD_UNIT as usize);
        overflowing.truncate(TEST_PAD_UNIT as usize);
        assert_eq!(
            parse_brick_frames(&overflowing, &sb).unwrap_err().code,
            ErrorCode::RawLen
        );

        // Non-zero trailing padding (single flipped byte) -> E_RAW_LEN.
        let mut bad_pad = multi_frame_plaintext(&[b"abc"]);
        let pad_pos = 6 + 3;
        bad_pad[pad_pos] = 1;
        assert_eq!(
            parse_brick_frames(&bad_pad, &sb).unwrap_err().code,
            ErrorCode::RawLen
        );
    }

    #[test]
    fn single_frame_padding_rules_are_enforced() {
        let fixture = build_m1_fixture(false).expect("fixture");
        let sb = fixture.superblock;
        let good = frame_plaintext(b"abc").expect("frame plaintext");
        assert_eq!(decode_single_frame_raw(&good, &sb).unwrap(), b"abc");

        let mut nonzero = good.clone();
        *nonzero.last_mut().expect("padding") = 1;
        assert_eq!(
            decode_single_frame_raw(&nonzero, &sb).unwrap_err().code,
            ErrorCode::RawLen
        );
        let mut overlong_padding = good;
        overlong_padding.extend_from_slice(&vec![0u8; 4096]);
        assert_eq!(
            decode_single_frame_raw(&overlong_padding, &sb)
                .unwrap_err()
                .code,
            ErrorCode::RawLen
        );
        // Unknown codec in the frame header -> E_CODEC.
        let mut bad_codec = frame_plaintext(b"abc").expect("frame plaintext");
        bad_codec[0] = 0x7f;
        assert_eq!(
            decode_single_frame_raw(&bad_codec, &sb).unwrap_err().code,
            ErrorCode::Codec
        );
        assert_ne!(CODEC_ID_STORE, 0x7f);
    }

    #[test]
    fn single_and_multi_frame_decoders_accept_zstd_and_xz() {
        use crate::codec::{encode_frame_body, M1Codec};
        let fixture = build_m1_fixture(false).expect("fixture");
        let sb = fixture.superblock;
        let build_frame = |codec: M1Codec, raw: &[u8]| -> Vec<u8> {
            let body = encode_frame_body(codec, raw, sb.max_frame_raw).expect("encode body");
            let header = FrameHeader {
                codec_id: codec.codec_id(),
                filters: FilterChain::empty(),
                dict_ref: 0,
                raw_len: raw.len() as u64,
                body_len: body.len() as u64,
            };
            let mut hdr = [0u8; 32];
            let n = header.encode_m1(&mut hdr).expect("encode header");
            let mut out = Vec::with_capacity(n + body.len());
            out.extend_from_slice(&hdr[..n]);
            out.extend_from_slice(&body);
            out
        };
        let pad = TEST_PAD_UNIT as usize;

        // Single compressed manifest-style frame decodes to exact raw bytes.
        let raw = b"pakt compressed manifest frame payload";
        for codec in [M1Codec::PaktLz, M1Codec::Zstd, M1Codec::Xz] {
            let frame = build_frame(codec, raw);
            let mut plain = frame.clone();
            plain.resize(plain.len().div_ceil(pad) * pad, 0);
            assert_eq!(decode_single_frame_raw(&plain, &sb).unwrap(), raw);

            // Wrong declared raw_len -> E_RAW_LEN.
            let body = encode_frame_body(codec, raw, sb.max_frame_raw).unwrap();
            let bad_header = FrameHeader {
                codec_id: codec.codec_id(),
                filters: FilterChain::empty(),
                dict_ref: 0,
                raw_len: raw.len() as u64 + 1,
                body_len: body.len() as u64,
            };
            let mut hdr = [0u8; 32];
            let n = bad_header.encode_m1(&mut hdr).unwrap();
            let mut bad = Vec::new();
            bad.extend_from_slice(&hdr[..n]);
            bad.extend_from_slice(&body);
            bad.resize(bad.len().div_ceil(pad) * pad, 0);
            assert_eq!(
                decode_single_frame_raw(&bad, &sb).unwrap_err().code,
                ErrorCode::RawLen
            );
        }

        // Mixed compressed frames in one data brick preserve spans and order.
        let first = build_frame(M1Codec::PaktLz, b"hello paktlz");
        let second = build_frame(M1Codec::Zstd, b" world zstd");
        let third = build_frame(M1Codec::Xz, b" xz");
        let mut brick = Vec::new();
        brick.extend_from_slice(&first);
        brick.extend_from_slice(&second);
        brick.extend_from_slice(&third);
        brick.resize(brick.len().div_ceil(pad) * pad, 0);
        let parsed = parse_brick_frames(&brick, &sb).expect("mixed compressed brick");
        assert_eq!(parsed.logical, b"hello paktlz world zstd xz");
        assert_eq!(
            parsed.frames,
            vec![
                FrameSpan {
                    raw_start: 0,
                    raw_len: 12
                },
                FrameSpan {
                    raw_start: 12,
                    raw_len: 11
                },
                FrameSpan {
                    raw_start: 23,
                    raw_len: 3
                }
            ]
        );
    }

    #[test]
    fn frame_decoders_accept_paktlz_for_both_codec_ids() {
        use crate::paktlz::{encode_fixture_blocks, FixtureBlock, FixtureToken};
        let fixture = build_m1_fixture(false).expect("fixture");
        let sb = fixture.superblock;
        let block = FixtureBlock {
            tokens: vec![
                FixtureToken {
                    literals: b"paktlz ".to_vec(),
                    match_len: 6,
                    distance: 7,
                },
                FixtureToken {
                    literals: b"layout".to_vec(),
                    match_len: 0,
                    distance: 0,
                },
            ],
            literal_model: 1,
        };
        let (body, raw) = encode_fixture_blocks(&[block], 12).expect("paktlz fixture");
        assert_eq!(raw, b"paktlz paktlzlayout");
        let pad = TEST_PAD_UNIT as usize;
        for codec_id in [0x01u8, 0x02u8] {
            let header = FrameHeader {
                codec_id,
                filters: FilterChain::empty(),
                dict_ref: 0,
                raw_len: raw.len() as u64,
                body_len: body.len() as u64,
            };
            let mut hdr = [0u8; 32];
            let n = header.encode_m1(&mut hdr).expect("encode header");
            let mut frame = Vec::new();
            frame.extend_from_slice(&hdr[..n]);
            frame.extend_from_slice(&body);
            frame.resize(frame.len().div_ceil(pad) * pad, 0);
            assert_eq!(decode_single_frame_raw(&frame, &sb).unwrap(), raw);
            let parsed = parse_brick_frames(&frame, &sb).expect("paktlz brick");
            assert_eq!(parsed.logical, raw);
            assert_eq!(
                parsed.frames,
                vec![FrameSpan {
                    raw_start: 0,
                    raw_len: raw.len() as u64
                }]
            );
        }
    }

    fn prev_superblock_buffer() -> [u8; SUPERBLOCK_LEN] {
        let mut prev = [0u8; SUPERBLOCK_LEN];
        prev[4..8].copy_from_slice(b"PAKT");
        prev[8..10].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
        prev[48..56].copy_from_slice(&1u64.to_le_bytes());
        prev[504..512].copy_from_slice(&SUPERBLOCK_TRAILER_MAGIC);
        prev
    }

    #[test]
    fn generation_chain_checks_prev_magic_version_generation_and_range() {
        let fixture = build_m1_fixture(false).expect("fixture");
        let mut sb = fixture.superblock;
        sb.generation = 2;
        sb.prev_superblock = 512;
        sb.brick_dir_offset = 2048;
        let prev = prev_superblock_buffer();
        let mut bytes = vec![0u8; 4096];
        bytes[512..1024].copy_from_slice(&prev);
        validate_generation_chain(&MemorySource::new(&bytes), &sb).expect("valid prev chain");

        let mut bad = bytes.clone();
        bad[512 + 504] ^= 1;
        assert_eq!(
            validate_generation_chain(&MemorySource::new(&bad), &sb)
                .unwrap_err()
                .code,
            ErrorCode::Magic
        );
        let mut bad = bytes.clone();
        bad[512 + 8] = 2;
        assert_eq!(
            validate_generation_chain(&MemorySource::new(&bad), &sb)
                .unwrap_err()
                .code,
            ErrorCode::Version
        );
        let mut bad = bytes.clone();
        bad[512 + 48..512 + 56].copy_from_slice(&2u64.to_le_bytes());
        assert_eq!(
            validate_generation_chain(&MemorySource::new(&bad), &sb)
                .unwrap_err()
                .code,
            ErrorCode::Format
        );

        let mut gen1 = sb;
        gen1.generation = 1;
        gen1.prev_superblock = 0;
        validate_generation_chain(&MemorySource::new(&bytes), &gen1).expect("gen1 ok");
        gen1.prev_superblock = 512;
        assert_eq!(
            validate_generation_chain(&MemorySource::new(&bytes), &gen1)
                .unwrap_err()
                .code,
            ErrorCode::Format
        );

        let mut gen2_zero = sb;
        gen2_zero.prev_superblock = 0;
        assert_eq!(
            validate_generation_chain(&MemorySource::new(&bytes), &gen2_zero)
                .unwrap_err()
                .code,
            ErrorCode::Format
        );
        let mut gen2_range = sb;
        gen2_range.prev_superblock = 1025;
        assert_eq!(
            validate_generation_chain(&MemorySource::new(&bytes), &gen2_range)
                .unwrap_err()
                .code,
            ErrorCode::Format
        );
        let mut gen2_overflow = sb;
        gen2_overflow.prev_superblock = u64::MAX - 100;
        assert_eq!(
            validate_generation_chain(&MemorySource::new(&bytes), &gen2_overflow)
                .unwrap_err()
                .code,
            ErrorCode::Format
        );
    }

    #[test]
    fn whole_brick_budget_formula_accounts_for_each_peak_phase() {
        let mib = 1024 * 1024u64;
        let plain = mib;
        let need = brick_mem_need_kib_from_parts(plain, 0, &[(mib - 16, 0, 0)]).unwrap();
        let open = (mib + 16).div_ceil(1024) + mib.div_ceil(1024);
        let decode = mib.div_ceil(1024) + (mib - 16).div_ceil(1024);
        assert_eq!(need, open.max(decode) + BRICK_DECODER_OVERHEAD_KIB);

        let need_ws = brick_mem_need_kib_from_parts(plain, 0, &[(mib - 16, 512, 0)]).unwrap();
        assert_eq!(need_ws, open.max(decode + 512) + BRICK_DECODER_OVERHEAD_KIB);
        let need_filter = brick_mem_need_kib_from_parts(plain, 0, &[(mib - 16, 0, 128)]).unwrap();
        assert_eq!(
            need_filter,
            open.max(decode + 128) + BRICK_DECODER_OVERHEAD_KIB
        );

        let two_mib = 2 * mib;
        let need_multi =
            brick_mem_need_kib_from_parts(two_mib, 0, &[(mib, 0, 0), (mib, 0, 0)]).unwrap();
        assert_eq!(
            need_multi,
            (2048 + 2048 + 1024) + BRICK_DECODER_OVERHEAD_KIB
        );

        let half_mib = mib / 2;
        let need_dict = brick_mem_need_kib_from_parts(half_mib, 4096, &[(half_mib, 0, 0)]).unwrap();
        let dict_open = (half_mib + 16).div_ceil(1024) + 512 + 4;
        let dict_decode = 512 + 4 + 512;
        assert_eq!(
            need_dict,
            dict_open.max(dict_decode) + BRICK_DECODER_OVERHEAD_KIB
        );

        assert_eq!(
            brick_mem_need_kib_from_parts(plain, 0, &[])
                .unwrap_err()
                .code,
            ErrorCode::Frame
        );
    }

    #[test]
    fn brick_parser_and_open_guard_reject_over_budget_bricks() {
        let raw = vec![0x5a; 1024 * 1024];
        let mut sb = build_m1_fixture(false).expect("fixture").superblock;
        sb.max_frame_raw = u32::try_from(raw.len()).unwrap();
        let frame = crate::archive::encode_m1_frame(
            crate::codec::M1Codec::Store,
            &raw,
            sb.max_frame_raw,
            FilterChain::empty(),
        )
        .unwrap();
        let plain =
            crate::archive::build_m1_brick_plaintext(std::slice::from_ref(&frame), 4096).unwrap();
        let need = brick_mem_need_kib_for_encoded_frames(
            std::iter::once(frame.as_slice()),
            sb.pad_unit,
            sb.max_frame_raw,
            None,
            0,
        )
        .unwrap();
        sb.max_decoder_mem_kib = u32::try_from(need).unwrap();
        let parsed = parse_brick_frames_with_dicts(&plain, &sb, &[]).unwrap();
        assert_eq!(parsed.logical, raw);

        sb.max_decoder_mem_kib = u32::try_from(need - 1).unwrap();
        assert_eq!(
            parse_brick_frames_with_dicts(&plain, &sb, &[])
                .unwrap_err()
                .code,
            ErrorCode::LocalBudget
        );

        // A resident DICTS table counts toward the same brick budget even
        // when the current frame does not reference it.
        let dicts = [(CODEC_ID_STORE, vec![0u8; 2 * 1024 * 1024])];
        let need_with_dict = brick_mem_need_kib_for_encoded_frames(
            std::iter::once(frame.as_slice()),
            sb.pad_unit,
            sb.max_frame_raw,
            None,
            dicts[0].1.len(),
        )
        .unwrap();
        assert_eq!(
            need_with_dict,
            need + 2 * 1024,
            "2 MiB table adds 2048 KiB to open and decode peaks"
        );
        sb.max_decoder_mem_kib = u32::try_from(need).unwrap();
        assert_eq!(
            parse_brick_frames_with_dicts(&plain, &sb, &dicts)
                .unwrap_err()
                .code,
            ErrorCode::LocalBudget
        );

        let stored_len = u32::try_from(plain.len() + 16).unwrap();
        let mut low = sb;
        low.max_decoder_mem_kib = 1024;
        assert_eq!(
            ensure_brick_open_budget(&low, stored_len, 0)
                .unwrap_err()
                .code,
            ErrorCode::LocalBudget
        );
    }
}
