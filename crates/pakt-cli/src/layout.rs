//! M1 brick-directory static validation, O(1) brick reads, multi-brick
//! manifest assembly and read-only generation-chain checks (M1-E01/E02/E07).

use crate::codec::{decode_frame_body_with_dict, M1Codec};
use crate::source::BrickSource;
use pakt_crypto::brick::open_brick;
use pakt_filters::invert_chain;
use pakt_spec::brick::{BrickHeader, BRICK_FLAG_PARITY};
use pakt_spec::consts::{
    BRICK_DIR_ENTRY_LEN, BRICK_HEADER_LEN, FORMAT_VERSION, MAX_BRICK_STORED, MAX_FRAME_RAW,
    SUPERBLOCK_LEN, SUPERBLOCK_TAIL_LEN, SUPERBLOCK_TRAILER_MAGIC,
};
use pakt_spec::directory::DirectoryEntry;
use pakt_spec::error::{ErrorCode, PaktError};
use pakt_spec::frame::FrameHeader;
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
    if sb.flags & (SB_FLAG_SIGNED | SB_FLAG_FEC) != 0 {
        return Err(err(
            ErrorCode::SuiteUnsupported,
            "signed/FEC archives are not supported in M1",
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
    if dir_end > sb.key_slots_offset
        || sb.key_slots_offset > superblock_offset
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
        if entry.flags & BRICK_FLAG_PARITY != 0 {
            return Err(err(
                ErrorCode::BrickHeader,
                "PARITY bricks are not supported without FEC",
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
    if generation != sb.generation - 1 {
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
    let mut decoded = decode_frame_body_with_dict(
        frame.codec_id,
        frame.raw_len,
        body,
        None,
        sb.max_decoder_mem_kib,
    )?;
    invert_chain(&frame.filters, &mut decoded)?;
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
    let raw = opened
        .get(used..end)
        .ok_or_else(|| err(ErrorCode::RawLen, "frame body out of range"))?
        .to_vec();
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
    let pad = to_usize(u64::from(sb.pad_unit), "pad_unit overflow")?;
    if pad == 0 || !opened.len().is_multiple_of(pad) {
        return Err(err(
            ErrorCode::RawLen,
            "brick plaintext length is not pad_unit aligned",
        ));
    }
    let max_frame_raw = u64::from(sb.max_frame_raw);
    let mut logical = Vec::new();
    let mut frames: Vec<FrameSpan> = Vec::new();
    let mut pos = 0usize;
    while pos < opened.len() {
        let remaining = &opened[pos..];
        if remaining.iter().all(|&b| b == 0) {
            if remaining.len() < pad {
                break;
            }
            if frames.is_empty() {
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
                let isolated = !frames.is_empty()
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
        let raw_len = to_usize(header.raw_len, "frame raw_len overflow")?;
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
        let body = opened
            .get(body_start..body_end)
            .ok_or_else(|| PaktError::new(ErrorCode::RawLen, "frame body out of range"))?;
        let dict = if header.dict_ref == 0 {
            None
        } else {
            let index = usize::try_from(header.dict_ref - 1)
                .map_err(|_| format_err("dict_ref out of range"))?;
            let Some((dict_codec, bytes)) = dicts.get(index) else {
                return Err(format_err("dict_ref out of range or DICTS section absent"));
            };
            if *dict_codec != header.codec_id {
                return Err(err(
                    ErrorCode::Codec,
                    "dict_ref codec_id does not match frame codec_id",
                ));
            }
            Some(bytes.as_slice())
        };
        let mut decoded = decode_frame_body_with_dict(
            header.codec_id,
            header.raw_len,
            body,
            dict,
            sb.max_decoder_mem_kib,
        )?;
        invert_chain(&header.filters, &mut decoded)?;
        if decoded.len() != raw_len {
            return Err(PaktError::new(
                ErrorCode::RawLen,
                "decoded frame length mismatch",
            ));
        }
        let raw_start = u64::try_from(logical.len())
            .map_err(|_| PaktError::new(ErrorCode::RawLen, "logical stream offset overflow"))?;
        logical.reserve(raw_len);
        logical.extend_from_slice(&decoded);
        frames.push(FrameSpan {
            raw_start,
            raw_len: header.raw_len,
        });
        pos = body_end;
    }
    if frames.is_empty() {
        return Err(err(ErrorCode::Frame, "brick plaintext contains no frame"));
    }
    Ok(ParsedBrick { logical, frames })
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
        let (handle, payload) = read_brick(source, sb, brick_index)?;
        if handle.header.flags & BRICK_FLAG_PARITY != 0 {
            return Err(err(
                ErrorCode::BrickHeader,
                "manifest brick must not be PARITY",
            ));
        }
        let opened = open_brick(dek, &handle.header, &payload)?;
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

        // PARITY without FEC -> E_BRICK_HEADER; with FEC flag -> E_SUITE_UNSUPPORTED.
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
        assert_eq!(
            validate_static_directory(&fec_sb, fixture.file_len, &parity_dir)
                .unwrap_err()
                .code,
            ErrorCode::SuiteUnsupported
        );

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
}
