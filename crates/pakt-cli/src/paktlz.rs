//! PaktLZ (`0x01`) / PaktLZ-HC (`0x02`) PZL1 bitstream decoder and a
//! deterministic reference fixture encoder used by vectors v2 and tests.
//!
//! The byte-level layout is frozen in `docs/Pakt-M2-勘误-v0.2.md` (E-M2-02).
//! Both codec ids share this decoder; M2-S4 will add the production FAST/HC
//! match finders on top of the same stream writer primitives.

use pakt_spec::consts::MAX_FRAME_RAW;
use pakt_spec::error::{ErrorCode, PaktError};
use pakt_spec::varint;

pub const PAKTLZ_MAGIC: [u8; 4] = *b"PZL1";
pub const PAKTLZ_WINDOW_LOG_MIN: u8 = 12;
pub const PAKTLZ_WINDOW_LOG_MAX: u8 = 25;
pub const PAKTLZ_LANES: usize = 4;
pub const PAKTLZ_RANS_L: u32 = 1 << 23;
pub const PAKTLZ_RANS_MAX_STATE: u32 = PAKTLZ_RANS_L << 8;
pub const PAKTLZ_ORDER0_SCALE_BITS: u32 = 12;
pub const PAKTLZ_ORDER0_TOTAL: u32 = 1 << PAKTLZ_ORDER0_SCALE_BITS;
pub const PAKTLZ_ORDER1_SCALE_BITS: u32 = 10;
pub const PAKTLZ_ORDER1_TOTAL: u32 = 1 << PAKTLZ_ORDER1_SCALE_BITS;
pub const PAKTLZ_MAX_LEN_SYMBOL: u8 = 88;
pub const PAKTLZ_MAX_DISTANCE_SYMBOL: u8 = 29;
/// Decoder workspace ceiling excluding the `raw_len` output buffer (tables,
/// stream state, temporary buffers and allocator headroom).
pub const PAKTLZ_FIXED_WORKSPACE_KIB: u32 = 1024;
const MAX_FRAME_RAW_USIZE: usize = MAX_FRAME_RAW as usize;

fn codec_err(msg: &'static str) -> PaktError {
    PaktError::new(ErrorCode::Codec, msg)
}

fn raw_len_err(msg: &'static str) -> PaktError {
    PaktError::new(ErrorCode::RawLen, msg)
}

fn budget_err(msg: &'static str) -> PaktError {
    PaktError::new(ErrorCode::LocalBudget, msg)
}

fn frame_err(msg: &'static str) -> PaktError {
    PaktError::new(ErrorCode::Frame, msg)
}

fn push_varint(out: &mut Vec<u8>, value: u64) -> Result<(), PaktError> {
    let mut buf = [0u8; varint::MAX_VARINT_LEN];
    let len = varint::encode(value, &mut buf)?;
    out.extend_from_slice(&buf[..len]);
    Ok(())
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], PaktError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| codec_err("paktlz length overflow"))?;
        if end > self.bytes.len() {
            return Err(codec_err("paktlz body truncated"));
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, PaktError> {
        Ok(self.take(1)?[0])
    }

    fn u16_le(&mut self) -> Result<u16, PaktError> {
        let bytes = self.take(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn u32_le(&mut self) -> Result<u32, PaktError> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn varint(&mut self) -> Result<u64, PaktError> {
        if self.pos >= self.bytes.len() {
            return Err(codec_err("paktlz varint truncated"));
        }
        let (value, used) = varint::decode(&self.bytes[self.pos..])
            .map_err(|_| codec_err("invalid paktlz varint"))?;
        self.pos += used;
        Ok(value)
    }

    fn finish(&self) -> Result<(), PaktError> {
        if self.pos != self.bytes.len() {
            return Err(codec_err("trailing bytes after paktlz stream"));
        }
        Ok(())
    }
}

struct FreqTable {
    scale_bits: u32,
    freq: [u16; 256],
    start: [u16; 256],
    decode: Vec<u16>,
}

impl FreqTable {
    fn from_freqs(freq: [u16; 256], scale_bits: u32) -> Result<Self, PaktError> {
        let total = 1u32 << scale_bits;
        let mut sum = 0u32;
        for &value in &freq {
            sum = sum
                .checked_add(u32::from(value))
                .ok_or_else(|| codec_err("paktlz frequency sum overflow"))?;
        }
        if sum != total {
            return Err(codec_err("paktlz frequency table sum mismatch"));
        }
        let mut start = [0u16; 256];
        let mut cursor = 0u32;
        for symbol in 0..256 {
            start[symbol] = cursor as u16;
            cursor += u32::from(freq[symbol]);
        }
        let mut decode = vec![0u16; total as usize];
        for symbol in 0..256 {
            let count = usize::from(freq[symbol]);
            if count > 0 {
                let begin = usize::from(start[symbol]);
                decode[begin..begin + count].fill(symbol as u16);
            }
        }
        Ok(Self {
            scale_bits,
            freq,
            start,
            decode,
        })
    }

    fn total(&self) -> u32 {
        1u32 << self.scale_bits
    }
}

struct Order1Table {
    rows: Vec<Option<FreqTable>>,
}

fn parse_order0_table(cur: &mut Cursor<'_>) -> Result<FreqTable, PaktError> {
    let mut freq = [0u16; 256];
    for slot in &mut freq {
        *slot = cur.u16_le()?;
    }
    FreqTable::from_freqs(freq, PAKTLZ_ORDER0_SCALE_BITS)
}

fn parse_order1_table(cur: &mut Cursor<'_>) -> Result<Order1Table, PaktError> {
    let ctx_count = cur.varint()?;
    if ctx_count > 256 {
        return Err(codec_err("paktlz order1 context count exceeds 256"));
    }
    let mut rows: Vec<Option<FreqTable>> = (0..256).map(|_| None).collect();
    let mut previous_ctx: Option<u8> = None;
    for _ in 0..ctx_count {
        let context = cur.u8()?;
        if let Some(previous) = previous_ctx {
            if context <= previous {
                return Err(codec_err(
                    "paktlz order1 context rows must be strictly ascending",
                ));
            }
        }
        previous_ctx = Some(context);
        let entry_count = cur.varint()?;
        if entry_count == 0 || entry_count > 256 {
            return Err(codec_err("paktlz order1 entry_count out of range"));
        }
        let mut freq = [0u16; 256];
        let mut previous_symbol: Option<u8> = None;
        for _ in 0..entry_count {
            let symbol = cur.u8()?;
            if let Some(previous) = previous_symbol {
                if symbol <= previous {
                    return Err(codec_err(
                        "paktlz order1 row symbols must be strictly ascending",
                    ));
                }
            }
            previous_symbol = Some(symbol);
            let value = cur.u16_le()?;
            if value == 0 {
                return Err(codec_err("paktlz order1 zero frequency entry"));
            }
            freq[usize::from(symbol)] = value;
        }
        rows[usize::from(context)] = Some(FreqTable::from_freqs(freq, PAKTLZ_ORDER1_SCALE_BITS)?);
    }
    Ok(Order1Table { rows })
}

struct RansStream<'a> {
    states: [u32; 4],
    payloads: [&'a [u8]; 4],
    cursors: [usize; 4],
    next_lane: usize,
    remaining: u64,
}

impl<'a> RansStream<'a> {
    fn parse(cur: &mut Cursor<'a>, symbol_count: u64) -> Result<Self, PaktError> {
        let mut states = [0u32; 4];
        for state in &mut states {
            let value = cur.u32_le()?;
            if !(PAKTLZ_RANS_L..PAKTLZ_RANS_MAX_STATE).contains(&value) {
                return Err(codec_err("paktlz rANS initial state out of range"));
            }
            *state = value;
        }
        let mut lengths = [0usize; 4];
        let mut total = 0usize;
        for length in &mut lengths {
            let value = cur.varint()?;
            let length_usize = usize::try_from(value)
                .map_err(|_| codec_err("paktlz rANS lane length overflow"))?;
            total = total
                .checked_add(length_usize)
                .ok_or_else(|| codec_err("paktlz rANS lane total overflow"))?;
            *length = length_usize;
        }
        if total > cur.remaining() {
            return Err(codec_err("paktlz rANS payload truncated"));
        }
        let mut payloads: [&'a [u8]; 4] = [&[], &[], &[], &[]];
        for lane in 0..4 {
            payloads[lane] = cur.take(lengths[lane])?;
        }
        if symbol_count == 0
            && (states != [PAKTLZ_RANS_L; 4] || lengths.iter().any(|&length| length != 0))
        {
            return Err(codec_err(
                "paktlz empty rANS stream must have L states and zero lanes",
            ));
        }
        Ok(Self {
            states,
            payloads,
            cursors: [0; 4],
            next_lane: 0,
            remaining: symbol_count,
        })
    }

    fn decode_symbol(&mut self, table: &FreqTable) -> Result<u8, PaktError> {
        if self.remaining == 0 {
            return Err(codec_err("paktlz rANS symbol count exhausted"));
        }
        let lane = self.next_lane;
        self.next_lane = (self.next_lane + 1) & 3;
        let state = self.states[lane];
        let total = table.total();
        let mask = total - 1;
        let slot = (state & mask) as usize;
        let symbol = table.decode[slot];
        let freq = u32::from(table.freq[usize::from(symbol)]);
        if freq == 0 {
            return Err(codec_err("paktlz rANS decoded zero-frequency symbol"));
        }
        let start = u32::from(table.start[usize::from(symbol)]);
        let slot_u32 = (slot as u32) & mask;
        if slot_u32 < start || slot_u32 - start >= freq {
            return Err(codec_err("paktlz rANS decode slot mismatch"));
        }
        let new_state =
            u64::from(freq) * u64::from(state >> table.scale_bits) + u64::from(slot_u32 - start);
        if new_state >= u64::from(PAKTLZ_RANS_MAX_STATE) {
            return Err(codec_err("paktlz rANS state overflow"));
        }
        let mut updated = new_state as u32;
        while updated < PAKTLZ_RANS_L {
            let payload = self.payloads[lane];
            let cursor = self.cursors[lane];
            if cursor >= payload.len() {
                return Err(codec_err("paktlz rANS payload truncated"));
            }
            updated = (updated << 8) | u32::from(payload[cursor]);
            self.cursors[lane] = cursor + 1;
            if updated >= PAKTLZ_RANS_MAX_STATE {
                return Err(codec_err("paktlz rANS state overflow after renorm"));
            }
        }
        self.states[lane] = updated;
        self.remaining -= 1;
        Ok(symbol as u8)
    }

    fn finish(self) -> Result<(), PaktError> {
        if self.remaining != 0 {
            return Err(codec_err("paktlz rANS symbols remaining"));
        }
        for lane in 0..4 {
            if self.states[lane] != PAKTLZ_RANS_L || self.cursors[lane] != self.payloads[lane].len()
            {
                return Err(codec_err("paktlz rANS stream end mismatch"));
            }
        }
        Ok(())
    }
}

struct ExtraReader<'a> {
    bytes: &'a [u8],
    bit_pos: usize,
}

impl<'a> ExtraReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, bit_pos: 0 }
    }

    fn read_bits(&mut self, count: u32) -> Result<u32, PaktError> {
        if count == 0 {
            return Ok(0);
        }
        if count > 32 {
            return Err(codec_err("paktlz extra bit count exceeds 32"));
        }
        let total_bits = self
            .bytes
            .len()
            .checked_mul(8)
            .ok_or_else(|| codec_err("paktlz extra bit length overflow"))?;
        let end = self
            .bit_pos
            .checked_add(count as usize)
            .ok_or_else(|| codec_err("paktlz extra bit position overflow"))?;
        if end > total_bits {
            return Err(codec_err("paktlz extra bits truncated"));
        }
        let mut value = 0u32;
        for bit_index in 0..count {
            let byte = self.bytes[self.bit_pos >> 3];
            let bit = (byte >> (self.bit_pos & 7)) & 1;
            value |= u32::from(bit) << bit_index;
            self.bit_pos += 1;
        }
        Ok(value)
    }

    fn finish(&self) -> Result<(), PaktError> {
        let consumed_bytes = self.bit_pos.div_ceil(8);
        if consumed_bytes != self.bytes.len() {
            return Err(codec_err("paktlz extra bytes length mismatch"));
        }
        let total_bits = self.bytes.len() * 8;
        for bit_pos in self.bit_pos..total_bits {
            let byte = self.bytes[bit_pos >> 3];
            if (byte >> (bit_pos & 7)) & 1 != 0 {
                return Err(codec_err("paktlz extra padding bits must be zero"));
            }
        }
        Ok(())
    }
}

fn decode_length(symbol: u8, extra: &mut ExtraReader<'_>) -> Result<u64, PaktError> {
    if symbol < 64 {
        Ok(u64::from(symbol))
    } else if symbol <= PAKTLZ_MAX_LEN_SYMBOL {
        let n = u32::from(symbol - 64);
        let extra_value = u64::from(extra.read_bits(n)?);
        Ok(63u64 + (1u64 << n) + extra_value)
    } else {
        Err(codec_err("paktlz length symbol out of range"))
    }
}

fn precheck_budget(raw_len: u64, dict_len: usize, limit_kib: u32) -> Result<(), PaktError> {
    let raw_kib = raw_len.div_ceil(1024);
    let dict_kib = (dict_len as u64).div_ceil(1024);
    let need = raw_kib
        .checked_add(dict_kib)
        .and_then(|value| value.checked_add(u64::from(PAKTLZ_FIXED_WORKSPACE_KIB)))
        .ok_or_else(|| budget_err("paktlz decoder budget overflow"))?;
    if need > u64::from(limit_kib) {
        return Err(budget_err(
            "paktlz frame working set exceeds declared decoder budget",
        ));
    }
    Ok(())
}

/// Decode a PZL1 frame body. `dict` is reserved for the M2-S5 DICTS path and
/// is empty (`None`) for M2-S1 vectors; when present it is treated as history
/// bytes before the frame output and counted in the working-set precheck.
pub fn decode(
    body: &[u8],
    raw_len: u64,
    dict: Option<&[u8]>,
    limit_kib: u32,
) -> Result<Vec<u8>, PaktError> {
    if raw_len == 0 || raw_len > u64::from(MAX_FRAME_RAW) {
        return Err(frame_err("paktlz raw_len out of range"));
    }
    let raw_len_usize =
        usize::try_from(raw_len).map_err(|_| budget_err("paktlz raw length exceeds platform"))?;
    let dict = dict.unwrap_or(&[]);
    precheck_budget(raw_len, dict.len(), limit_kib)?;

    let mut cur = Cursor::new(body);
    let magic = cur.take(4)?;
    if magic != PAKTLZ_MAGIC {
        return Err(codec_err("paktlz magic mismatch"));
    }
    let flags = cur.u8()?;
    if flags != 0 {
        return Err(codec_err("paktlz flags must be zero"));
    }
    let window_log = cur.u8()?;
    if !(PAKTLZ_WINDOW_LOG_MIN..=PAKTLZ_WINDOW_LOG_MAX).contains(&window_log) {
        return Err(codec_err("paktlz window_log out of range"));
    }
    let window_size = 1u64 << window_log;
    let block_count = cur.varint()?;
    if block_count == 0 {
        return Err(codec_err("paktlz block_count must be positive"));
    }
    if block_count > raw_len || block_count > body.len() as u64 {
        return Err(codec_err("paktlz block_count out of range"));
    }

    let mut out = Vec::with_capacity(raw_len_usize);
    let mut rep = [0u64; 4];
    for _ in 0..block_count {
        decode_block(&mut cur, raw_len, &mut out, window_size, dict, &mut rep)?;
    }
    cur.finish()?;
    if out.len() as u64 != raw_len {
        return Err(raw_len_err("paktlz decoded length does not match raw_len"));
    }
    Ok(out)
}

fn decode_block(
    cur: &mut Cursor<'_>,
    raw_len: u64,
    out: &mut Vec<u8>,
    window_size: u64,
    dict: &[u8],
    rep: &mut [u64; 4],
) -> Result<(), PaktError> {
    let seq_count = cur.varint()?;
    let literal_count = cur.varint()?;
    let literal_model = cur.u8()?;
    let extra_len_u64 = cur.varint()?;
    if seq_count == 0 {
        return Err(codec_err("paktlz seq_count must be positive"));
    }
    if literal_count > raw_len {
        return Err(raw_len_err("paktlz literal_count exceeds raw_len"));
    }
    let match_count = seq_count - 1;
    let min_matches = match_count
        .checked_mul(3)
        .ok_or_else(|| codec_err("paktlz match_count overflow"))?;
    let min_output = literal_count
        .checked_add(min_matches)
        .ok_or_else(|| codec_err("paktlz block output count overflow"))?;
    if min_output == 0 {
        return Err(codec_err("paktlz block produces no output"));
    }
    let remaining_raw = raw_len
        .checked_sub(out.len() as u64)
        .ok_or_else(|| raw_len_err("paktlz output exceeds raw_len"))?;
    if min_output > remaining_raw {
        return Err(raw_len_err("paktlz block minimum output exceeds raw_len"));
    }
    let extra_len =
        usize::try_from(extra_len_u64).map_err(|_| codec_err("paktlz extra_len overflow"))?;
    if extra_len > cur.remaining() {
        return Err(codec_err("paktlz extra bytes truncated"));
    }
    let extra_bytes = cur.take(extra_len)?;
    let mut extra = ExtraReader::new(extra_bytes);

    let literal_table = match literal_model {
        0 => LiteralTable::Order0(Box::new(parse_order0_table(cur)?)),
        1 => LiteralTable::Order1(parse_order1_table(cur)?),
        _ => return Err(codec_err("paktlz literal_model must be 0 or 1")),
    };
    let mut lit_stream = RansStream::parse(cur, literal_count)?;
    let litlen_table = parse_order0_table(cur)?;
    let mut litlen_stream = RansStream::parse(cur, seq_count)?;
    let (matchlen_table, mut matchlen_stream, distance_table, mut distance_stream) =
        if match_count > 0 {
            let mlen_table = parse_order0_table(cur)?;
            let mlen_stream = RansStream::parse(cur, match_count)?;
            let dist_table = parse_order0_table(cur)?;
            let dist_stream = RansStream::parse(cur, match_count)?;
            (
                Some(mlen_table),
                Some(mlen_stream),
                Some(dist_table),
                Some(dist_stream),
            )
        } else {
            (None, None, None, None)
        };

    let block_start = out.len();
    let mut literal_decoded = 0u64;
    let mut literal_ctx = 0u8;
    for sequence in 0..seq_count {
        let lit_len_symbol = litlen_stream.decode_symbol(&litlen_table)?;
        let lit_len = decode_length(lit_len_symbol, &mut extra)?;
        if lit_len > raw_len - out.len() as u64 {
            return Err(raw_len_err("paktlz literal run exceeds raw_len"));
        }
        let next_literal_total = literal_decoded
            .checked_add(lit_len)
            .ok_or_else(|| codec_err("paktlz literal count overflow"))?;
        if next_literal_total > literal_count {
            return Err(codec_err(
                "paktlz literal_count does not match literal runs",
            ));
        }
        for _ in 0..lit_len {
            let byte = match &literal_table {
                LiteralTable::Order0(table) => lit_stream.decode_symbol(table.as_ref())?,
                LiteralTable::Order1(table) => {
                    let row = table.rows[usize::from(literal_ctx)]
                        .as_ref()
                        .ok_or_else(|| codec_err("paktlz missing order1 context row"))?;
                    let value = lit_stream.decode_symbol(row)?;
                    literal_ctx = value;
                    value
                }
            };
            out.push(byte);
        }
        literal_decoded = next_literal_total;

        if sequence < match_count {
            let mlen_table = matchlen_table
                .as_ref()
                .ok_or_else(|| codec_err("paktlz missing match_len table"))?;
            let mlen_stream = matchlen_stream
                .as_mut()
                .ok_or_else(|| codec_err("paktlz missing match_len stream"))?;
            let match_len_symbol = mlen_stream.decode_symbol(mlen_table)?;
            let match_len_base = decode_length(match_len_symbol, &mut extra)?;
            let match_len = match_len_base
                .checked_add(3)
                .ok_or_else(|| codec_err("paktlz match_len overflow"))?;
            if match_len > raw_len - out.len() as u64 {
                return Err(raw_len_err("paktlz match exceeds raw_len"));
            }

            let dist_table = distance_table
                .as_ref()
                .ok_or_else(|| codec_err("paktlz missing distance table"))?;
            let dist_stream = distance_stream
                .as_mut()
                .ok_or_else(|| codec_err("paktlz missing distance stream"))?;
            let dist_symbol = dist_stream.decode_symbol(dist_table)?;
            let mut rep_index: Option<usize> = None;
            let dist = if dist_symbol < 4 {
                let r = usize::from(dist_symbol);
                let value = rep[r];
                if value == 0 {
                    return Err(codec_err("paktlz rep distance is uninitialized"));
                }
                rep_index = Some(r);
                value
            } else if dist_symbol <= PAKTLZ_MAX_DISTANCE_SYMBOL {
                let slot = u32::from(dist_symbol - 4);
                let extra_value = if slot == 0 {
                    0u64
                } else {
                    u64::from(extra.read_bits(slot)?)
                };
                (1u64 << slot) + extra_value
            } else {
                return Err(codec_err("paktlz distance symbol out of range"));
            };
            let history_len = dict.len() as u64 + out.len() as u64;
            if dist == 0 || dist > window_size || dist > history_len {
                return Err(codec_err("paktlz distance exceeds window or history"));
            }
            if let Some(r) = rep_index {
                if r > 0 {
                    for index in (1..=r).rev() {
                        rep[index] = rep[index - 1];
                    }
                    rep[0] = dist;
                }
            } else {
                rep[3] = rep[2];
                rep[2] = rep[1];
                rep[1] = rep[0];
                rep[0] = dist;
            }

            let match_len_usize =
                usize::try_from(match_len).map_err(|_| raw_len_err("paktlz match_len overflow"))?;
            let dist_usize =
                usize::try_from(dist).map_err(|_| codec_err("paktlz distance overflow"))?;
            let dict_len = dict.len();
            let source_start = dict_len + out.len() - dist_usize;
            for offset in 0..match_len_usize {
                let source = source_start + offset;
                let byte = if source < dict_len {
                    dict[source]
                } else {
                    out[source - dict_len]
                };
                out.push(byte);
            }
        }
    }

    if literal_decoded != literal_count {
        return Err(codec_err("paktlz literal stream count mismatch"));
    }
    extra.finish()?;
    lit_stream.finish()?;
    litlen_stream.finish()?;
    if let Some(stream) = matchlen_stream {
        stream.finish()?;
    }
    if let Some(stream) = distance_stream {
        stream.finish()?;
    }
    if out.len() == block_start {
        return Err(codec_err("paktlz block produced no output"));
    }
    Ok(())
}

enum LiteralTable {
    Order0(Box<FreqTable>),
    Order1(Order1Table),
}

// ---------------------------------------------------------------------------
// Deterministic reference fixture encoder (vectors v2 and unit tests only).
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixtureToken {
    pub literals: Vec<u8>,
    /// `0` means trailing literals only (only allowed on the last token of a block).
    pub match_len: u32,
    /// Raw distance in bytes; ignored when `match_len == 0`.
    pub distance: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixtureBlock {
    pub tokens: Vec<FixtureToken>,
    /// `0` = order 0, `1` = order 1 sparse literal model.
    pub literal_model: u8,
}

struct BitWriter {
    bytes: Vec<u8>,
    current: u8,
    used_bits: u8,
}

impl BitWriter {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            current: 0,
            used_bits: 0,
        }
    }

    fn write_bits(&mut self, value: u32, count: u32) {
        for bit in 0..count {
            if (value >> bit) & 1 != 0 {
                self.current |= 1u8 << self.used_bits;
            }
            self.used_bits += 1;
            if self.used_bits == 8 {
                self.bytes.push(self.current);
                self.current = 0;
                self.used_bits = 0;
            }
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.used_bits > 0 {
            self.bytes.push(self.current);
        }
        self.bytes
    }
}

fn encode_length_value(value: u32) -> Result<(u8, u32, u32), PaktError> {
    if value < 64 {
        return Ok((value as u8, 0, 0));
    }
    let t = u64::from(value) - 63;
    let n = 63 - t.leading_zeros();
    if n > 24 || 64 + n > u32::from(PAKTLZ_MAX_LEN_SYMBOL) {
        return Err(codec_err("paktlz fixture length exceeds symbol range"));
    }
    let extra = (t - (1u64 << n)) as u32;
    Ok(((64 + n) as u8, extra, n))
}

fn encode_distance_value(distance: u32) -> Result<(u8, u32, u32), PaktError> {
    let slot = 31 - distance.leading_zeros();
    if slot > 25 {
        return Err(codec_err("paktlz fixture distance exceeds slot range"));
    }
    let extra = distance - (1u32 << slot);
    Ok(((4 + slot) as u8, extra, slot))
}

fn normalize_counts(counts: &[u32; 256], total: u32) -> Result<[u16; 256], PaktError> {
    let total_count: u64 = counts.iter().map(|&count| u64::from(count)).sum();
    let mut freqs = [0u16; 256];
    if total_count == 0 {
        freqs[0] = total as u16;
        return Ok(freqs);
    }
    let observed: Vec<usize> = (0..256).filter(|&symbol| counts[symbol] > 0).collect();
    if observed.len() as u64 > u64::from(total) {
        return Err(codec_err(
            "paktlz too many observed symbols for frequency total",
        ));
    }
    let remaining = u64::from(total) - observed.len() as u64;
    let mut freq_u32 = [0u32; 256];
    for &symbol in &observed {
        freq_u32[symbol] = 1;
    }
    if remaining > 0 {
        let mut fractions: Vec<(u64, usize)> = Vec::with_capacity(observed.len());
        let mut assigned = 0u64;
        for &symbol in &observed {
            let product = u64::from(counts[symbol])
                .checked_mul(remaining)
                .ok_or_else(|| codec_err("paktlz normalization overflow"))?;
            let base = product / total_count;
            let remainder = product % total_count;
            freq_u32[symbol] += base as u32;
            assigned += base;
            fractions.push((remainder, symbol));
        }
        let leftover = remaining - assigned;
        fractions.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        if leftover > fractions.len() as u64 {
            return Err(codec_err("paktlz normalization leftover overflow"));
        }
        for &(_, symbol) in fractions.iter().take(leftover as usize) {
            freq_u32[symbol] += 1;
        }
    }
    let mut sum = 0u64;
    for symbol in 0..256 {
        let value = u16::try_from(freq_u32[symbol])
            .map_err(|_| codec_err("paktlz normalized frequency overflow"))?;
        freqs[symbol] = value;
        sum += u64::from(value);
    }
    if sum != u64::from(total) {
        return Err(codec_err("paktlz normalization sum mismatch"));
    }
    Ok(freqs)
}

fn write_rans_stream(
    out: &mut Vec<u8>,
    symbols: &[u8],
    freqs: &[u16],
    starts: &[u16],
    scale_bits: u32,
) -> Result<(), PaktError> {
    if symbols.len() != freqs.len() || symbols.len() != starts.len() {
        return Err(codec_err("paktlz rANS encoder parameter length mismatch"));
    }
    let total = 1u32 << scale_bits;
    let mut states = [PAKTLZ_RANS_L; 4];
    let mut reversed_payloads: [Vec<u8>; 4] = [Vec::new(), Vec::new(), Vec::new(), Vec::new()];
    for index in (0..symbols.len()).rev() {
        let lane = index & 3;
        let freq = u32::from(freqs[index]);
        let start = u32::from(starts[index]);
        if freq == 0 || start >= total || start.saturating_add(freq) > total {
            return Err(codec_err("paktlz rANS encoder invalid frequency entry"));
        }
        let x_max = (u64::from(PAKTLZ_RANS_L >> scale_bits) << 8) * u64::from(freq);
        let mut state = states[lane];
        while u64::from(state) >= x_max {
            reversed_payloads[lane].push((state & 0xff) as u8);
            state >>= 8;
        }
        let new_state =
            (u64::from(state / freq) << scale_bits) + u64::from(state % freq) + u64::from(start);
        if new_state >= u64::from(PAKTLZ_RANS_MAX_STATE) {
            return Err(codec_err("paktlz rANS encoder state overflow"));
        }
        states[lane] = new_state as u32;
    }
    let mut payloads: [Vec<u8>; 4] = [Vec::new(), Vec::new(), Vec::new(), Vec::new()];
    for lane in 0..4 {
        let mut payload = std::mem::take(&mut reversed_payloads[lane]);
        payload.reverse();
        payloads[lane] = payload;
    }
    for state in states {
        out.extend_from_slice(&state.to_le_bytes());
    }
    for payload in &payloads {
        push_varint(out, payload.len() as u64)?;
    }
    for payload in &payloads {
        out.extend_from_slice(payload);
    }
    Ok(())
}

fn write_order0_table(out: &mut Vec<u8>, freqs: &[u16; 256]) {
    for &freq in freqs {
        out.extend_from_slice(&freq.to_le_bytes());
    }
}

struct Order1Encoded {
    rows: Vec<(u8, [u16; 256])>,
    symbols: Vec<u8>,
    freqs: Vec<u16>,
    starts: Vec<u16>,
}

fn encode_order1_literals(literals: &[u8]) -> Result<Order1Encoded, PaktError> {
    let mut counts: Vec<[u32; 256]> = vec![[0u32; 256]; 256];
    let mut ctx = 0u8;
    for &byte in literals {
        let count = &mut counts[usize::from(ctx)][usize::from(byte)];
        *count = count
            .checked_add(1)
            .ok_or_else(|| codec_err("paktlz order1 literal count overflow"))?;
        ctx = byte;
    }
    let mut rows: Vec<(u8, [u16; 256])> = Vec::new();
    let mut tables: Vec<Option<FreqTable>> = (0..256).map(|_| None).collect();
    for context in 0..256usize {
        if counts[context].iter().any(|&count| count > 0) {
            let freqs = normalize_counts(&counts[context], PAKTLZ_ORDER1_TOTAL)?;
            let table = FreqTable::from_freqs(freqs, PAKTLZ_ORDER1_SCALE_BITS)?;
            rows.push((context as u8, freqs));
            tables[context] = Some(table);
        }
    }
    let mut symbols = Vec::with_capacity(literals.len());
    let mut freqs = Vec::with_capacity(literals.len());
    let mut starts = Vec::with_capacity(literals.len());
    let mut ctx = 0u8;
    for &literal in literals {
        let table = tables[usize::from(ctx)]
            .as_ref()
            .ok_or_else(|| codec_err("paktlz order1 encoder missing context row"))?;
        symbols.push(literal);
        freqs.push(table.freq[usize::from(literal)]);
        starts.push(table.start[usize::from(literal)]);
        ctx = literal;
    }
    Ok(Order1Encoded {
        rows,
        symbols,
        freqs,
        starts,
    })
}

struct PreparedOrder0 {
    freqs: [u16; 256],
    symbol_freqs: Vec<u16>,
    symbol_starts: Vec<u16>,
}

fn prepare_order0_stream(symbols: &[u8]) -> Result<PreparedOrder0, PaktError> {
    let mut counts = [0u32; 256];
    for &symbol in symbols {
        counts[usize::from(symbol)] = counts[usize::from(symbol)]
            .checked_add(1)
            .ok_or_else(|| codec_err("paktlz symbol count overflow"))?;
    }
    let freqs = normalize_counts(&counts, PAKTLZ_ORDER0_TOTAL)?;
    let table = FreqTable::from_freqs(freqs, PAKTLZ_ORDER0_SCALE_BITS)?;
    let symbol_freqs = symbols
        .iter()
        .map(|&symbol| table.freq[usize::from(symbol)])
        .collect();
    let symbol_starts = symbols
        .iter()
        .map(|&symbol| table.start[usize::from(symbol)])
        .collect();
    Ok(PreparedOrder0 {
        freqs,
        symbol_freqs,
        symbol_starts,
    })
}

/// Encode fixture blocks into `(body, raw_bytes)` using the frozen PZL1
/// layout. This is a small deterministic reference writer for golden vectors
/// and decoder tests, not the M2-S4 compression encoder.
pub fn encode_fixture_blocks(
    blocks: &[FixtureBlock],
    window_log: u8,
) -> Result<(Vec<u8>, Vec<u8>), PaktError> {
    if blocks.is_empty() {
        return Err(codec_err("paktlz fixture blocks must not be empty"));
    }
    if !(PAKTLZ_WINDOW_LOG_MIN..=PAKTLZ_WINDOW_LOG_MAX).contains(&window_log) {
        return Err(codec_err("paktlz fixture window_log out of range"));
    }
    let window_size = 1u64 << window_log;
    let mut body = Vec::new();
    body.extend_from_slice(&PAKTLZ_MAGIC);
    body.push(0);
    body.push(window_log);
    push_varint(&mut body, blocks.len() as u64)?;

    let mut raw: Vec<u8> = Vec::new();
    let mut rep = [0u64; 4];

    for block in blocks {
        if block.tokens.is_empty() {
            return Err(codec_err("paktlz fixture block must have a token"));
        }
        if block.literal_model > 1 {
            return Err(codec_err("paktlz fixture literal_model must be 0 or 1"));
        }
        let token_count = block.tokens.len();
        let mut literals: Vec<u8> = Vec::new();
        let mut lit_lens: Vec<u8> = Vec::new();
        let mut match_lens: Vec<u8> = Vec::new();
        let mut distances: Vec<u8> = Vec::new();
        let mut bits = BitWriter::new();
        let raw_start = raw.len();

        for (index, token) in block.tokens.iter().enumerate() {
            let is_last = index + 1 == token_count;
            if is_last {
                if token.match_len != 0 {
                    return Err(codec_err(
                        "paktlz fixture final token must not contain a match",
                    ));
                }
            } else if token.match_len < 3 {
                return Err(codec_err(
                    "paktlz fixture non-final token match_len must be >= 3",
                ));
            }
            let lit_len = u32::try_from(token.literals.len())
                .map_err(|_| codec_err("paktlz fixture literal run too large"))?;
            let new_raw_len = raw
                .len()
                .checked_add(token.literals.len())
                .ok_or_else(|| raw_len_err("paktlz fixture raw length overflow"))?;
            if new_raw_len > MAX_FRAME_RAW_USIZE {
                return Err(raw_len_err("paktlz fixture raw exceeds MAX_FRAME_RAW"));
            }
            literals.extend_from_slice(&token.literals);
            raw.extend_from_slice(&token.literals);
            let (lit_len_symbol, lit_len_extra, lit_len_bits) = encode_length_value(lit_len)?;
            lit_lens.push(lit_len_symbol);
            bits.write_bits(lit_len_extra, lit_len_bits);

            if token.match_len > 0 {
                if token.match_len < 3 {
                    return Err(codec_err("paktlz fixture match_len must be >= 3"));
                }
                if token.distance == 0 {
                    return Err(codec_err("paktlz fixture distance must be positive"));
                }
                let distance = u64::from(token.distance);
                if distance > window_size || distance > raw.len() as u64 {
                    return Err(codec_err(
                        "paktlz fixture distance exceeds window or history",
                    ));
                }
                let match_value = token.match_len - 3;
                let (match_symbol, match_extra, match_bits) = encode_length_value(match_value)?;
                match_lens.push(match_symbol);
                bits.write_bits(match_extra, match_bits);

                let rep_index = rep.iter().position(|&value| value == distance);
                let (dist_symbol, dist_extra, dist_bits) = if let Some(r) = rep_index {
                    (r as u8, 0, 0)
                } else {
                    encode_distance_value(token.distance)?
                };
                distances.push(dist_symbol);
                bits.write_bits(dist_extra, dist_bits);
                if let Some(r) = rep_index {
                    if r > 0 {
                        for position in (1..=r).rev() {
                            rep[position] = rep[position - 1];
                        }
                        rep[0] = distance;
                    }
                } else {
                    rep[3] = rep[2];
                    rep[2] = rep[1];
                    rep[1] = rep[0];
                    rep[0] = distance;
                }

                let new_len = raw
                    .len()
                    .checked_add(token.match_len as usize)
                    .ok_or_else(|| raw_len_err("paktlz fixture match raw overflow"))?;
                if new_len > MAX_FRAME_RAW_USIZE {
                    return Err(raw_len_err("paktlz fixture raw exceeds MAX_FRAME_RAW"));
                }
                for _ in 0..token.match_len {
                    let source = raw.len() - token.distance as usize;
                    let byte = raw[source];
                    raw.push(byte);
                }
            }
        }
        if raw.len() == raw_start {
            return Err(codec_err("paktlz fixture block produces no output"));
        }

        let seq_count = token_count as u64;
        let literal_count = literals.len() as u64;
        let extra_bytes = bits.finish();
        push_varint(&mut body, seq_count)?;
        push_varint(&mut body, literal_count)?;
        body.push(block.literal_model);
        push_varint(&mut body, extra_bytes.len() as u64)?;
        body.extend_from_slice(&extra_bytes);

        if block.literal_model == 0 {
            let prepared = prepare_order0_stream(&literals)?;
            write_order0_table(&mut body, &prepared.freqs);
            write_rans_stream(
                &mut body,
                &literals,
                &prepared.symbol_freqs,
                &prepared.symbol_starts,
                PAKTLZ_ORDER0_SCALE_BITS,
            )?;
        } else {
            let encoded = encode_order1_literals(&literals)?;
            push_varint(&mut body, encoded.rows.len() as u64)?;
            for (context, freqs) in &encoded.rows {
                body.push(*context);
                let entry_count = freqs.iter().filter(|&&freq| freq > 0).count();
                push_varint(&mut body, entry_count as u64)?;
                for (symbol, &freq) in freqs.iter().enumerate() {
                    if freq > 0 {
                        body.push(symbol as u8);
                        body.extend_from_slice(&freq.to_le_bytes());
                    }
                }
            }
            write_rans_stream(
                &mut body,
                &encoded.symbols,
                &encoded.freqs,
                &encoded.starts,
                PAKTLZ_ORDER1_SCALE_BITS,
            )?;
        }

        let litlen = prepare_order0_stream(&lit_lens)?;
        write_order0_table(&mut body, &litlen.freqs);
        write_rans_stream(
            &mut body,
            &lit_lens,
            &litlen.symbol_freqs,
            &litlen.symbol_starts,
            PAKTLZ_ORDER0_SCALE_BITS,
        )?;
        if !match_lens.is_empty() {
            let match_len_stream = prepare_order0_stream(&match_lens)?;
            write_order0_table(&mut body, &match_len_stream.freqs);
            write_rans_stream(
                &mut body,
                &match_lens,
                &match_len_stream.symbol_freqs,
                &match_len_stream.symbol_starts,
                PAKTLZ_ORDER0_SCALE_BITS,
            )?;
            let distance = prepare_order0_stream(&distances)?;
            write_order0_table(&mut body, &distance.freqs);
            write_rans_stream(
                &mut body,
                &distances,
                &distance.symbol_freqs,
                &distance.symbol_starts,
                PAKTLZ_ORDER0_SCALE_BITS,
            )?;
        }
    }

    if raw.is_empty() || blocks.len() as u64 > raw.len() as u64 {
        return Err(codec_err("paktlz fixture block_count exceeds raw_len"));
    }
    Ok((body, raw))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(literals: &[u8], match_len: u32, distance: u32) -> FixtureToken {
        FixtureToken {
            literals: literals.to_vec(),
            match_len,
            distance,
        }
    }

    fn literal_block(literals: &[u8], model: u8) -> FixtureBlock {
        FixtureBlock {
            tokens: vec![token(literals, 0, 0)],
            literal_model: model,
        }
    }

    #[test]
    fn paktlz_literal_only_order0_roundtrip() {
        let raw_expected = b"hello paktlz\n";
        let (body, raw) = encode_fixture_blocks(&[literal_block(raw_expected, 0)], 12).unwrap();
        assert_eq!(raw, raw_expected);
        assert_eq!(&body[..4], &PAKTLZ_MAGIC);
        let decoded = decode(&body, raw_expected.len() as u64, None, 24_576).unwrap();
        assert_eq!(decoded, raw_expected);
    }

    #[test]
    fn paktlz_matches_rep_extra_and_literal_model_roundtrip() {
        let blocks = vec![
            FixtureBlock {
                tokens: vec![token(b"abc", 70, 3), token(b"XY", 3, 3), token(b"Q", 0, 0)],
                literal_model: 0,
            },
            FixtureBlock {
                tokens: vec![token(b"loop-", 4, 6), token(&[b'z'; 100], 0, 0)],
                literal_model: 1,
            },
        ];
        let (body, raw) = encode_fixture_blocks(&blocks, 12).unwrap();
        assert!(raw.len() > 100);
        let decoded = decode(&body, raw.len() as u64, None, 24_576).unwrap();
        assert_eq!(decoded, raw);
    }

    #[test]
    fn paktlz_multi_block_rep_cache_and_history_persist() {
        let blocks = vec![
            FixtureBlock {
                tokens: vec![token(b"abcd", 3, 4), token(b"!", 0, 0)],
                literal_model: 0,
            },
            FixtureBlock {
                tokens: vec![token(b"+", 3, 4), token(b"?", 0, 0)],
                literal_model: 0,
            },
        ];
        let (body, raw) = encode_fixture_blocks(&blocks, 12).unwrap();
        let decoded = decode(&body, raw.len() as u64, None, 24_576).unwrap();
        assert_eq!(decoded, raw);
        assert_eq!(raw, b"abcdabc!+bc!?");
    }

    #[test]
    fn paktlz_budget_precheck_and_bad_raw_len() {
        let (body, raw) = encode_fixture_blocks(&[literal_block(b"abcdef", 0)], 12).unwrap();
        let err = decode(&body, raw.len() as u64, None, 1024).unwrap_err();
        assert_eq!(err.code, ErrorCode::LocalBudget);
        let err = decode(&body, raw.len() as u64 - 1, None, 24_576).unwrap_err();
        assert_eq!(err.code, ErrorCode::RawLen);
        let err = decode(&body, 0, None, 24_576).unwrap_err();
        assert_eq!(err.code, ErrorCode::Frame);
        let err = decode(&body, u64::from(MAX_FRAME_RAW) + 1, None, 24_576).unwrap_err();
        assert_eq!(err.code, ErrorCode::Frame);
    }

    #[test]
    fn paktlz_header_and_trailing_negative_cases() {
        let (body, raw) = encode_fixture_blocks(&[literal_block(b"abcdef", 0)], 12).unwrap();
        let raw_len = raw.len() as u64;
        let mut bad = body.clone();
        bad[0] = b'X';
        assert_eq!(
            decode(&bad, raw_len, None, 24_576).unwrap_err().code,
            ErrorCode::Codec
        );
        let mut bad = body.clone();
        bad[4] = 1;
        assert_eq!(
            decode(&bad, raw_len, None, 24_576).unwrap_err().code,
            ErrorCode::Codec
        );
        let mut bad = body.clone();
        bad[5] = 11;
        assert_eq!(
            decode(&bad, raw_len, None, 24_576).unwrap_err().code,
            ErrorCode::Codec
        );
        let mut bad = body.clone();
        bad[5] = 26;
        assert_eq!(
            decode(&bad, raw_len, None, 24_576).unwrap_err().code,
            ErrorCode::Codec
        );
        let mut bad = body.clone();
        bad.push(0);
        assert_eq!(
            decode(&bad, raw_len, None, 24_576).unwrap_err().code,
            ErrorCode::Codec
        );
        let mut truncated = body.clone();
        truncated.truncate(body.len() - 1);
        assert_eq!(
            decode(&truncated, raw_len, None, 24_576).unwrap_err().code,
            ErrorCode::Codec
        );
        let mut zero_blocks = body.clone();
        zero_blocks.truncate(6);
        zero_blocks.push(0);
        assert_eq!(
            decode(&zero_blocks, raw_len, None, 24_576)
                .unwrap_err()
                .code,
            ErrorCode::Codec
        );
    }

    #[test]
    fn paktlz_table_negative_cases() {
        let (body, raw) = encode_fixture_blocks(&[literal_block(b"abcdef", 0)], 12).unwrap();
        let raw_len = raw.len() as u64;
        // Header is magic(4)+flags(1)+window_log(1)+block_count(1) = 7 bytes;
        // block header seq_count(1)+literal_count(1)+model(1)+extra_len(1)=4;
        // then the order-0 frequency table starts at offset 11.
        let table_offset = 11usize;
        let mut bad_sum = body.clone();
        bad_sum[table_offset] ^= 0x01;
        assert_eq!(
            decode(&bad_sum, raw_len, None, 24_576).unwrap_err().code,
            ErrorCode::Codec
        );
        let mut bad_model = body.clone();
        bad_model[9] = 2;
        assert_eq!(
            decode(&bad_model, raw_len, None, 24_576).unwrap_err().code,
            ErrorCode::Codec
        );
        let mut bad_extra_len = body.clone();
        bad_extra_len[10] = 1;
        assert_eq!(
            decode(&bad_extra_len, raw_len, None, 24_576)
                .unwrap_err()
                .code,
            ErrorCode::Codec
        );
    }

    #[test]
    fn paktlz_order1_context_missing_and_out_of_window_negative() {
        let block = FixtureBlock {
            tokens: vec![token(b"banana bandana", 0, 0)],
            literal_model: 1,
        };
        let (body, raw) = encode_fixture_blocks(&[block], 12).unwrap();
        assert!(decode(&body, raw.len() as u64, None, 24_576).is_ok());
        // Header(7) + block header(4) = 11: ctx_count at 11, first row context at 12.
        // The first row covers context 0; renaming it to 1 keeps row order valid but
        // leaves the initial context 0 without a row.
        assert_eq!(body[12], 0);
        let mut missing_ctx = body.clone();
        missing_ctx[12] = 1;
        assert_eq!(
            decode(&missing_ctx, raw.len() as u64, None, 24_576)
                .unwrap_err()
                .code,
            ErrorCode::Codec
        );

        let match_block = FixtureBlock {
            tokens: vec![token(&[b'a'; 5000], 3, 5000), token(b"", 0, 0)],
            literal_model: 0,
        };
        let (body, raw) = encode_fixture_blocks(&[match_block], 13).unwrap();
        assert!(decode(&body, raw.len() as u64, None, 24_576).is_ok());
        let mut patched = body.clone();
        patched[5] = 12;
        assert_eq!(
            decode(&patched, raw.len() as u64, None, 24_576)
                .unwrap_err()
                .code,
            ErrorCode::Codec
        );
    }

    #[test]
    fn paktlz_extra_padding_nonzero_and_distance_symbol_edges() {
        let extra_block = FixtureBlock {
            tokens: vec![token(b"abc", 70, 3), token(b"!", 0, 0)],
            literal_model: 0,
        };
        let (body, raw) = encode_fixture_blocks(&[extra_block], 12).unwrap();
        assert!(decode(&body, raw.len() as u64, None, 24_576).is_ok());
        // extra_len is a single byte at offset 10 and the extra payload starts at 11;
        // 3 used extra bits leave bit 7 as zero padding.
        assert_eq!(body[10], 1);
        let mut bad_padding = body.clone();
        bad_padding[11] |= 0x80;
        assert_eq!(
            decode(&bad_padding, raw.len() as u64, None, 24_576)
                .unwrap_err()
                .code,
            ErrorCode::Codec
        );

        let build_match = |dist_symbol: u8| -> Vec<u8> {
            let mut body = Vec::new();
            body.extend_from_slice(&PAKTLZ_MAGIC);
            body.push(0);
            body.push(12);
            push_varint(&mut body, 1).unwrap();
            push_varint(&mut body, 2).unwrap();
            push_varint(&mut body, 3).unwrap();
            body.push(0);
            push_varint(&mut body, 0).unwrap();
            let lit = prepare_order0_stream(b"abc").unwrap();
            write_order0_table(&mut body, &lit.freqs);
            write_rans_stream(
                &mut body,
                b"abc",
                &lit.symbol_freqs,
                &lit.symbol_starts,
                PAKTLZ_ORDER0_SCALE_BITS,
            )
            .unwrap();
            let litlens = [3u8, 0u8];
            let ll = prepare_order0_stream(&litlens).unwrap();
            write_order0_table(&mut body, &ll.freqs);
            write_rans_stream(
                &mut body,
                &litlens,
                &ll.symbol_freqs,
                &ll.symbol_starts,
                PAKTLZ_ORDER0_SCALE_BITS,
            )
            .unwrap();
            let mlen = [0u8];
            let ml = prepare_order0_stream(&mlen).unwrap();
            write_order0_table(&mut body, &ml.freqs);
            write_rans_stream(
                &mut body,
                &mlen,
                &ml.symbol_freqs,
                &ml.symbol_starts,
                PAKTLZ_ORDER0_SCALE_BITS,
            )
            .unwrap();
            let mut dist_freqs = [0u16; 256];
            dist_freqs[usize::from(dist_symbol)] = PAKTLZ_ORDER0_TOTAL as u16;
            let dist_table = FreqTable::from_freqs(dist_freqs, PAKTLZ_ORDER0_SCALE_BITS).unwrap();
            let dist_freqs_per = [PAKTLZ_ORDER0_TOTAL as u16];
            let dist_starts = [dist_table.start[usize::from(dist_symbol)]];
            write_order0_table(&mut body, &dist_freqs);
            write_rans_stream(
                &mut body,
                &[dist_symbol],
                &dist_freqs_per,
                &dist_starts,
                PAKTLZ_ORDER0_SCALE_BITS,
            )
            .unwrap();
            body
        };

        // Symbol 4 (slot 0) is distance 1 with no extra bits: "abc" copies 'c' 3 times.
        let valid = build_match(4);
        assert_eq!(decode(&valid, 6, None, 24_576).unwrap(), b"abcccc".to_vec());
        let uninitialized_rep = build_match(0);
        assert_eq!(
            decode(&uninitialized_rep, 6, None, 24_576)
                .unwrap_err()
                .code,
            ErrorCode::Codec
        );
        let reserved_distance = build_match(30);
        assert_eq!(
            decode(&reserved_distance, 6, None, 24_576)
                .unwrap_err()
                .code,
            ErrorCode::Codec
        );
    }

    #[test]
    fn paktlz_length_and_distance_helpers_cover_edges() {
        for value in [0u32, 63, 64, 65, 127, 128, 255, 65_535, 16_777_215] {
            let (symbol, extra, bits) = encode_length_value(value).unwrap();
            let mut bytes = Vec::new();
            let mut writer = BitWriter::new();
            writer.write_bits(extra, bits);
            bytes.extend_from_slice(&writer.finish());
            let mut reader = ExtraReader::new(&bytes);
            assert_eq!(
                decode_length(symbol, &mut reader).unwrap(),
                u64::from(value)
            );
            reader.finish().unwrap();
        }
        assert!(encode_length_value(33_554_495).is_err());
        for distance in [1u32, 2, 3, 4, 7, 8, 8192, 1 << 25] {
            let (symbol, extra, bits) = encode_distance_value(distance).unwrap();
            assert_eq!(symbol, 4 + (31 - distance.leading_zeros()) as u8);
            assert_eq!((extra, bits), (distance - (1 << bits), bits));
        }
    }

    #[test]
    fn paktlz_direct_length_and_distance_symbol_guard() {
        let mut extra = ExtraReader::new(&[]);
        assert_eq!(
            decode_length(89, &mut extra).unwrap_err().code,
            ErrorCode::Codec
        );
        assert_eq!(
            decode_length(88, &mut extra).unwrap_err().code,
            ErrorCode::Codec
        );
        let mut extra = ExtraReader::new(&[0u8; 4]);
        assert_eq!(decode_length(88, &mut extra).unwrap(), 63 + (1 << 24));
    }

    #[test]
    fn paktlz_encoder_rejects_bad_fixture_shapes() {
        let err = encode_fixture_blocks(&[], 12).unwrap_err();
        assert_eq!(err.code, ErrorCode::Codec);
        let block = FixtureBlock {
            tokens: vec![token(b"a", 0, 0), token(b"b", 3, 1)],
            literal_model: 0,
        };
        assert_eq!(
            encode_fixture_blocks(&[block], 12).unwrap_err().code,
            ErrorCode::Codec
        );
        let block = FixtureBlock {
            tokens: vec![token(b"abc", 3, 4), token(b"", 0, 0)],
            literal_model: 0,
        };
        assert_eq!(
            encode_fixture_blocks(&[block], 12).unwrap_err().code,
            ErrorCode::Codec
        );
    }

    #[test]
    fn paktlz_dict_is_counted_in_budget_and_does_not_change_no_dict_frames() {
        let (body, raw) = encode_fixture_blocks(&[literal_block(b"abcdef", 0)], 12).unwrap();
        let dict = vec![0u8; 4096];
        assert_eq!(
            decode(&body, raw.len() as u64, Some(&dict), 1024)
                .unwrap_err()
                .code,
            ErrorCode::LocalBudget
        );
        let decoded = decode(&body, raw.len() as u64, Some(&dict), 2048).unwrap();
        assert_eq!(decoded, raw);
    }
}
