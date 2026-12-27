//! PZL1 encoders and shared decoder for PaktLZ FAST (`0x01`) and HC (`0x02`).
//!
//! The byte-level layout is frozen in `docs/Pakt-M2-勘误-v0.2.md` (E-M2-02).
//! Production encoders share the stream writer but choose their own parse and literal models.
//! The reference fixture encoder remains separate for vectors v2 and tests.

mod literals;
use literals::{LiteralPolicy, LONG_LITERAL_MIN};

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

fn build_starts(freq: &[u16; 256]) -> [u16; 256] {
    let mut start = [0u16; 256];
    let mut cursor = 0u32;
    for symbol in 0..256 {
        start[symbol] = cursor as u16;
        cursor += u32::from(freq[symbol]);
    }
    start
}

fn build_flat_decode_row(freq: &[u16; 256], start: &[u16; 256]) -> [u32; 1024] {
    let mut decode = [0u32; 1024];
    for symbol in 0..256usize {
        let count = usize::from(freq[symbol]);
        if count > 0 {
            let begin = usize::from(start[symbol]);
            let packed = (symbol as u32)
                | ((u32::from(freq[symbol]) - 1) << 8)
                | (u32::from(start[symbol]) << 20);
            decode[begin..begin + count].fill(packed);
        }
    }
    decode
}

enum Order0Table {
    Single(u8),
    Packed(Box<[u32; 4096]>),
    Compact(Box<CompactOrder0>),
}

struct CompactOrder0 {
    freq: [u16; 256],
    start: [u16; 256],
    symbols: [u8; 4096],
}

impl Order0Table {
    fn from_freqs(freq: [u16; 256], pack: bool) -> Result<Self, PaktError> {
        let mut sum = 0u32;
        for &value in &freq {
            sum = sum
                .checked_add(u32::from(value))
                .ok_or_else(|| codec_err("paktlz frequency sum overflow"))?;
        }
        if sum != PAKTLZ_ORDER0_TOTAL {
            return Err(codec_err("paktlz frequency table sum mismatch"));
        }
        if let Some(symbol) = freq
            .iter()
            .position(|&n| u32::from(n) == PAKTLZ_ORDER0_TOTAL)
        {
            return Ok(Self::Single(symbol as u8));
        }
        // Only use the wider table for order-0 literals, where no large
        // order-1 table is live. Sequence tables stay at 5 KiB each (v2: 9 KiB).
        if !pack {
            let start = build_starts(&freq);
            let mut symbols = [0u8; 4096];
            for (symbol, (&begin, &count)) in start.iter().zip(&freq).enumerate() {
                let start = usize::from(begin);
                symbols[start..start + usize::from(count)].fill(symbol as u8);
            }
            return Ok(Self::Compact(Box::new(CompactOrder0 {
                freq,
                start,
                symbols,
            })));
        }
        let mut decode = Box::new([0u32; 4096]);
        let mut start = 0usize;
        for (symbol, freq) in freq.into_iter().enumerate() {
            if freq != 0 {
                // A multi-symbol table fits freq and the in-span offset in
                // 12 bits each. One lookup yields the entire decoder step.
                let entry = symbol as u32 | (u32::from(freq) << 8);
                let end = start + usize::from(freq);
                for (offset, slot) in decode[start..end].iter_mut().enumerate() {
                    *slot = entry | ((offset as u32) << 20);
                }
                start = end;
            }
        }
        Ok(Self::Packed(decode))
    }
}

struct Order1Table {
    offsets: [u16; 256],
    rows: Box<[u32]>,
}

impl Order1Table {
    fn row_offset(&self, context: u8) -> Result<usize, PaktError> {
        let row = self.offsets[usize::from(context)];
        if row == u16::MAX {
            return Err(codec_err("paktlz missing order1 context row"));
        }
        Ok(usize::from(row) * 1024)
    }
}

fn parse_order0_table(cur: &mut Cursor<'_>, pack: bool) -> Result<Order0Table, PaktError> {
    let mut freq = [0u16; 256];
    let (encoded, _) = cur.take(512)?.as_chunks::<2>();
    for (slot, &bytes) in freq.iter_mut().zip(encoded) {
        *slot = u16::from_le_bytes(bytes);
    }
    Order0Table::from_freqs(freq, pack)
}

fn parse_order1_table(cur: &mut Cursor<'_>) -> Result<Order1Table, PaktError> {
    let ctx_count = cur.varint()?;
    if ctx_count > 256 {
        return Err(codec_err("paktlz order1 context count exceeds 256"));
    }
    let mut offsets = [u16::MAX; 256];
    let mut flat_rows: Vec<u32> =
        Vec::with_capacity(usize::try_from(ctx_count).unwrap_or(0) * 1024);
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
        let mut sum = 0u32;
        for &value in &freq {
            sum = sum
                .checked_add(u32::from(value))
                .ok_or_else(|| codec_err("paktlz frequency sum overflow"))?;
        }
        if sum != PAKTLZ_ORDER1_TOTAL {
            return Err(codec_err("paktlz frequency table sum mismatch"));
        }
        let start = build_starts(&freq);
        let row_index = flat_rows.len() / 1024;
        offsets[usize::from(context)] =
            u16::try_from(row_index).map_err(|_| codec_err("paktlz order1 row index overflow"))?;
        let row = build_flat_decode_row(&freq, &start);
        flat_rows.extend_from_slice(&row);
    }
    Ok(Order1Table {
        offsets,
        rows: flat_rows.into_boxed_slice(),
    })
}

#[inline(always)]
fn rans_renorm(state: u32, payload: &[u8], cursor: &mut usize) -> Result<u32, PaktError> {
    if state >= PAKTLZ_RANS_L {
        return Ok(state);
    }
    // Validated tables and initial states give a post-step state >= L >> 12.
    // Thus at most two bytes are needed. Below L >> 8 the first byte alone
    // cannot reach L; at or above that threshold it always reaches L.
    if state >= (PAKTLZ_RANS_L >> 8) {
        let Some(&byte) = payload.get(*cursor) else {
            return Err(codec_err("paktlz rANS payload truncated"));
        };
        *cursor += 1;
        Ok((state << 8) | u32::from(byte))
    } else {
        let Some(&bytes) = payload.get(*cursor..).and_then(<[u8]>::first_chunk::<2>) else {
            return Err(codec_err("paktlz rANS payload truncated"));
        };
        *cursor += 2;
        Ok((state << 16) | u32::from(u16::from_be_bytes(bytes)))
    }
}

#[inline(always)]
fn rans_step_o0(
    state: &mut u32,
    payload: &[u8],
    cursor: &mut usize,
    lookup: impl Fn(usize) -> (u8, u32, u32),
) -> Result<u8, PaktError> {
    let current = *state;
    let (symbol, freq, offset) = lookup((current & 4095) as usize);
    let updated = freq * (current >> 12) + offset;
    *state = rans_renorm(updated, payload, cursor)?;
    Ok(symbol)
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

    #[inline(always)]
    fn decode_symbol_raw(
        &mut self,
        lookup: impl Fn(usize) -> (u8, u32, u32),
    ) -> Result<u8, PaktError> {
        let lane = self.next_lane;
        self.next_lane = (lane + 1) & 3;
        rans_step_o0(
            &mut self.states[lane],
            self.payloads[lane],
            &mut self.cursors[lane],
            lookup,
        )
    }

    fn decode_symbols_o0_raw(
        &mut self,
        table: &Order0Table,
        dst: &mut [u8],
    ) -> Result<(), PaktError> {
        match table {
            Order0Table::Single(symbol) => {
                // A full-frequency symbol is the identity rANS step: no
                // lane state or payload changes. finish() still checks both.
                dst.fill(*symbol);
                self.next_lane = (self.next_lane + dst.len()) & 3;
                Ok(())
            }
            Order0Table::Packed(slots) => self.decode_o0_batch(dst, |slot| {
                let entry = slots[slot];
                (entry as u8, (entry >> 8) & 4095, entry >> 20)
            }),
            Order0Table::Compact(table) => self.decode_o0_batch(dst, |slot| {
                let symbol = table.symbols[slot];
                let index = usize::from(symbol);
                let offset = slot as u32 - u32::from(table.start[index]);
                (symbol, u32::from(table.freq[index]), offset)
            }),
        }
    }

    fn decode_o0_batch(
        &mut self,
        dst: &mut [u8],
        lookup: impl Fn(usize) -> (u8, u32, u32) + Copy,
    ) -> Result<(), PaktError> {
        if dst.len() < 16 {
            for slot in dst.iter_mut() {
                *slot = self.decode_symbol_raw(lookup)?;
            }
            return Ok(());
        }
        let mut pos = 0usize;
        while pos < dst.len() && self.next_lane != 0 {
            dst[pos] = self.decode_symbol_raw(lookup)?;
            pos += 1;
        }
        let groups = (dst.len() - pos) / 4;
        if groups > 0 {
            let mut s0 = self.states[0];
            let mut s1 = self.states[1];
            let mut s2 = self.states[2];
            let mut s3 = self.states[3];
            let [p0, p1, p2, p3] = self.payloads;
            let mut c0 = self.cursors[0];
            let mut c1 = self.cursors[1];
            let mut c2 = self.cursors[2];
            let mut c3 = self.cursors[3];
            let (chunks, _) = dst[pos..pos + groups * 4].as_chunks_mut::<4>();
            for chunk in chunks {
                chunk[0] = rans_step_o0(&mut s0, p0, &mut c0, lookup)?;
                chunk[1] = rans_step_o0(&mut s1, p1, &mut c1, lookup)?;
                chunk[2] = rans_step_o0(&mut s2, p2, &mut c2, lookup)?;
                chunk[3] = rans_step_o0(&mut s3, p3, &mut c3, lookup)?;
            }
            self.states = [s0, s1, s2, s3];
            self.cursors = [c0, c1, c2, c3];
            pos += groups * 4;
            self.next_lane = 0;
        }
        while pos < dst.len() {
            dst[pos] = self.decode_symbol_raw(lookup)?;
            pos += 1;
        }
        Ok(())
    }

    #[inline(always)]
    fn decode_symbol_order1_raw(&mut self, row: &[u32]) -> Result<u8, PaktError> {
        let lane = self.next_lane;
        self.next_lane = (lane + 1) & 3;
        let current = self.states[lane];
        let slot = (current as usize) & 1023;
        let entry = row[slot];
        let symbol = entry & 0xff;
        let freq = ((entry >> 8) & 0xfff) + 1;
        let start = entry >> 20;
        let updated = freq * (current >> 10) + ((slot as u32) - start);
        let payload = self.payloads[lane];
        let mut cursor = self.cursors[lane];
        self.states[lane] = rans_renorm(updated, payload, &mut cursor)?;
        self.cursors[lane] = cursor;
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

#[inline(always)]
fn decode_o0_chunk(
    stream: &mut RansStream<'_>,
    table: &Order0Table,
    dst: &mut [u8],
) -> Result<(), PaktError> {
    let count = dst.len() as u64;
    if count > stream.remaining {
        return Err(codec_err("paktlz rANS symbol count exhausted"));
    }
    stream.decode_symbols_o0_raw(table, dst)?;
    stream.remaining -= count;
    Ok(())
}

struct ExtraReader<'a> {
    bytes: &'a [u8],
    bit_pos: usize,
    bit_len: usize,
}

impl<'a> ExtraReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            bit_pos: 0,
            bit_len: bytes.len().saturating_mul(8),
        }
    }

    #[inline(always)]
    fn read_bits(&mut self, count: u32) -> Result<u32, PaktError> {
        if count == 0 {
            return Ok(0);
        }
        if count > 32 {
            return Err(codec_err("paktlz extra bit count exceeds 32"));
        }
        let end = self.bit_pos + count as usize;
        if end > self.bit_len {
            return Err(codec_err("paktlz extra bits truncated"));
        }
        let byte_index = self.bit_pos >> 3;
        let bit_offset = self.bit_pos & 7;
        let bytes_needed = (bit_offset + count as usize + 7) >> 3;
        let tail = &self.bytes[byte_index..];
        let mut packed = if tail.len() >= 4 {
            u32::from_le_bytes([tail[0], tail[1], tail[2], tail[3]])
        } else {
            let mut value = 0u32;
            for (index, &byte) in tail[..bytes_needed].iter().enumerate() {
                value |= u32::from(byte) << (8 * index);
            }
            value
        } as u64;
        if bytes_needed > 4 {
            packed |= u64::from(tail[4]) << 32;
        }
        let mask = if count == 32 {
            u64::from(u32::MAX)
        } else {
            (1u64 << count) - 1
        };
        self.bit_pos = end;
        Ok(((packed >> bit_offset) & mask) as u32)
    }

    fn finish(&self) -> Result<(), PaktError> {
        let consumed_bytes = self.bit_pos.div_ceil(8);
        if consumed_bytes != self.bytes.len() {
            return Err(codec_err("paktlz extra bytes length mismatch"));
        }
        let total_bits = self.bit_len;
        for bit_pos in self.bit_pos..total_bits {
            let byte = self.bytes[bit_pos >> 3];
            if (byte >> (bit_pos & 7)) & 1 != 0 {
                return Err(codec_err("paktlz extra padding bits must be zero"));
            }
        }
        Ok(())
    }
}

#[inline(always)]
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

    let mut out = vec![0u8; raw_len_usize];
    let mut out_len = 0usize;
    let mut rep = [0u64; 4];
    for _ in 0..block_count {
        decode_block(
            &mut cur,
            raw_len,
            &mut out,
            &mut out_len,
            window_size,
            dict,
            &mut rep,
        )?;
    }
    cur.finish()?;
    if out_len as u64 != raw_len {
        return Err(raw_len_err("paktlz decoded length does not match raw_len"));
    }
    Ok(out)
}

trait LiteralModel {
    fn decode_literals(
        &self,
        stream: &mut RansStream<'_>,
        dst: &mut [u8],
        ctx: &mut u8,
    ) -> Result<(), PaktError>;
}

impl LiteralModel for Order0Table {
    #[inline(always)]
    fn decode_literals(
        &self,
        stream: &mut RansStream<'_>,
        dst: &mut [u8],
        _ctx: &mut u8,
    ) -> Result<(), PaktError> {
        stream.decode_symbols_o0_raw(self, dst)
    }
}

impl LiteralModel for Order1Table {
    #[inline(always)]
    fn decode_literals(
        &self,
        stream: &mut RansStream<'_>,
        dst: &mut [u8],
        ctx: &mut u8,
    ) -> Result<(), PaktError> {
        let mut current_ctx = *ctx;
        for slot in dst.iter_mut() {
            let offset = self.row_offset(current_ctx)?;
            let row = &self.rows[offset..offset + 1024];
            let value = stream.decode_symbol_order1_raw(row)?;
            *slot = value;
            current_ctx = value;
        }
        *ctx = current_ctx;
        Ok(())
    }
}

fn decode_block(
    cur: &mut Cursor<'_>,
    raw_len: u64,
    out: &mut [u8],
    out_len: &mut usize,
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
        .checked_sub(*out_len as u64)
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
        0 => LiteralTable::Order0(Box::new(parse_order0_table(cur, true)?)),
        1 => LiteralTable::Order1(Box::new(parse_order1_table(cur)?)),
        _ => return Err(codec_err("paktlz literal_model must be 0 or 1")),
    };
    match &literal_table {
        LiteralTable::Order0(table) => decode_block_sequences(
            &**table,
            cur,
            raw_len,
            window_size,
            seq_count,
            literal_count,
            match_count,
            &mut extra,
            out,
            out_len,
            dict,
            rep,
        ),
        LiteralTable::Order1(table) => decode_block_sequences(
            &**table,
            cur,
            raw_len,
            window_size,
            seq_count,
            literal_count,
            match_count,
            &mut extra,
            out,
            out_len,
            dict,
            rep,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn decode_block_sequences<L: LiteralModel>(
    literal_model: &L,
    cur: &mut Cursor<'_>,
    raw_len: u64,
    window_size: u64,
    seq_count: u64,
    literal_count: u64,
    match_count: u64,
    extra: &mut ExtraReader<'_>,
    out: &mut [u8],
    out_len: &mut usize,
    dict: &[u8],
    rep: &mut [u64; 4],
) -> Result<(), PaktError> {
    let mut lit_stream = RansStream::parse(cur, literal_count)?;
    let litlen_table = parse_order0_table(cur, false)?;
    let mut litlen_stream = RansStream::parse(cur, seq_count)?;
    let block_start = *out_len;
    let mut produced = block_start;
    let mut literal_decoded = 0u64;
    let mut literal_ctx = 0u8;

    if match_count > 0 {
        let mlen_table = parse_order0_table(cur, false)?;
        let mut mlen_stream = RansStream::parse(cur, match_count)?;
        let dist_table = parse_order0_table(cur, false)?;
        let mut dist_stream = RansStream::parse(cur, match_count)?;
        let dict_len = dict.len();
        let dict_len_u64 = dict_len as u64;
        let mut remaining_matches = match_count;
        let mut litlen_chunk = [0u8; 1024];
        let mut matchlen_chunk = [0u8; 1024];
        let mut dist_chunk = [0u8; 1024];
        while remaining_matches > 0 {
            let take = remaining_matches.min(1024) as usize;
            decode_o0_chunk(&mut litlen_stream, &litlen_table, &mut litlen_chunk[..take])?;
            decode_o0_chunk(&mut mlen_stream, &mlen_table, &mut matchlen_chunk[..take])?;
            decode_o0_chunk(&mut dist_stream, &dist_table, &mut dist_chunk[..take])?;
            for index in 0..take {
                let lit_len_symbol = litlen_chunk[index];
                let lit_len = decode_length(lit_len_symbol, extra)?;
                decode_literal_run(
                    raw_len,
                    literal_count,
                    &mut literal_decoded,
                    lit_len,
                    literal_model,
                    &mut lit_stream,
                    out,
                    &mut produced,
                    &mut literal_ctx,
                )?;

                let match_len_symbol = matchlen_chunk[index];
                let match_len_base = decode_length(match_len_symbol, extra)?;
                let match_len = match_len_base
                    .checked_add(3)
                    .ok_or_else(|| codec_err("paktlz match_len overflow"))?;
                if match_len > raw_len - produced as u64 {
                    return Err(raw_len_err("paktlz match exceeds raw_len"));
                }

                let dist_symbol = dist_chunk[index];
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
                let history_len = dict_len_u64 + produced as u64;
                if dist == 0 || dist > window_size || dist > history_len {
                    return Err(codec_err("paktlz distance exceeds window or history"));
                }
                match rep_index {
                    Some(0) => {}
                    Some(1) => {
                        rep[1] = rep[0];
                        rep[0] = dist;
                    }
                    Some(2) => {
                        rep[2] = rep[1];
                        rep[1] = rep[0];
                        rep[0] = dist;
                    }
                    Some(3) => {
                        rep[3] = rep[2];
                        rep[2] = rep[1];
                        rep[1] = rep[0];
                        rep[0] = dist;
                    }
                    Some(_) => return Err(codec_err("paktlz rep distance index out of range")),
                    None => {
                        rep[3] = rep[2];
                        rep[2] = rep[1];
                        rep[1] = rep[0];
                        rep[0] = dist;
                    }
                }

                let match_len_usize = usize::try_from(match_len)
                    .map_err(|_| raw_len_err("paktlz match_len overflow"))?;
                let dist_usize =
                    usize::try_from(dist).map_err(|_| codec_err("paktlz distance overflow"))?;
                let source_start = dict_len + produced - dist_usize;
                if source_start >= dict_len {
                    let src = source_start - dict_len;
                    let dst = produced;
                    if dist_usize == 1 {
                        let value = out[src];
                        out[dst..dst + match_len_usize].fill(value);
                    } else if dist_usize >= match_len_usize {
                        if match_len_usize <= 4 && dist_usize >= 4 && dst + 4 <= out.len() {
                            out.copy_within(src..src + 4, dst);
                        } else if match_len_usize <= 8 && dist_usize >= 8 && dst + 8 <= out.len() {
                            out.copy_within(src..src + 8, dst);
                        } else if match_len_usize <= 16 && dist_usize >= 16 && dst + 16 <= out.len()
                        {
                            out.copy_within(src..src + 16, dst);
                        } else if match_len_usize <= 32 && dist_usize >= 32 && dst + 32 <= out.len()
                        {
                            out.copy_within(src..src + 32, dst);
                        } else {
                            out.copy_within(src..src + match_len_usize, dst);
                        }
                    } else {
                        out.copy_within(src..src + dist_usize, dst);
                        let mut copied = dist_usize;
                        while copied < match_len_usize {
                            let step = (match_len_usize - copied).min(copied);
                            out.copy_within(dst..dst + step, dst + copied);
                            copied += step;
                        }
                    }
                } else {
                    for offset in 0..match_len_usize {
                        let source = source_start + offset;
                        let byte = if source < dict_len {
                            dict[source]
                        } else {
                            out[source - dict_len]
                        };
                        out[produced + offset] = byte;
                    }
                }
                produced += match_len_usize;
            }
            remaining_matches -= take as u64;
        }
        mlen_stream.finish()?;
        dist_stream.finish()?;
    }

    let mut litlen_tail = [0u8; 1];
    decode_o0_chunk(&mut litlen_stream, &litlen_table, &mut litlen_tail)?;
    let lit_len_symbol = litlen_tail[0];
    let lit_len = decode_length(lit_len_symbol, extra)?;
    decode_literal_run(
        raw_len,
        literal_count,
        &mut literal_decoded,
        lit_len,
        literal_model,
        &mut lit_stream,
        out,
        &mut produced,
        &mut literal_ctx,
    )?;

    if literal_decoded != literal_count {
        return Err(codec_err("paktlz literal stream count mismatch"));
    }
    extra.finish()?;
    lit_stream.finish()?;
    litlen_stream.finish()?;
    if produced == block_start {
        return Err(codec_err("paktlz block produced no output"));
    }
    *out_len = produced;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
#[inline(always)]
fn decode_literal_run<L: LiteralModel>(
    raw_len: u64,
    literal_count: u64,
    literal_decoded: &mut u64,
    lit_len: u64,
    literal_model: &L,
    lit_stream: &mut RansStream<'_>,
    out: &mut [u8],
    produced: &mut usize,
    literal_ctx: &mut u8,
) -> Result<(), PaktError> {
    if lit_len == 0 {
        return Ok(());
    }
    if lit_len > raw_len - *produced as u64 {
        return Err(raw_len_err("paktlz literal run exceeds raw_len"));
    }
    let remaining_literals = literal_count - *literal_decoded;
    if lit_len > remaining_literals {
        return Err(codec_err(
            "paktlz literal_count does not match literal runs",
        ));
    }
    if lit_len > lit_stream.remaining {
        return Err(codec_err("paktlz rANS symbol count exhausted"));
    }
    let lit_len_usize =
        usize::try_from(lit_len).map_err(|_| raw_len_err("paktlz literal run overflow"))?;
    let dst = &mut out[*produced..*produced + lit_len_usize];
    literal_model.decode_literals(lit_stream, dst, literal_ctx)?;
    lit_stream.remaining -= lit_len;
    *produced += lit_len_usize;
    *literal_decoded += lit_len;
    Ok(())
}

enum LiteralTable {
    Order0(Box<Order0Table>),
    Order1(Box<Order1Table>),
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
        if count == 0 {
            return;
        }
        debug_assert!(count <= 32 && u64::from(value) < (1u64 << count));
        let pending = u64::from(self.current) | (u64::from(value) << self.used_bits);
        let bits = u32::from(self.used_bits) + count;
        let full_bytes = (bits / 8) as usize;
        self.bytes
            .extend_from_slice(&pending.to_le_bytes()[..full_bytes]);
        self.current = (pending >> (full_bytes * 8)) as u8;
        self.used_bits = (bits & 7) as u8;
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
    let mut tables: Vec<Option<([u16; 256], [u16; 256])>> = (0..256).map(|_| None).collect();
    for context in 0..256usize {
        if counts[context].iter().any(|&count| count > 0) {
            let freqs = normalize_counts(&counts[context], PAKTLZ_ORDER1_TOTAL)?;
            let starts = build_starts(&freqs);
            rows.push((context as u8, freqs));
            tables[context] = Some((freqs, starts));
        }
    }
    let mut symbols = Vec::with_capacity(literals.len());
    let mut freqs = Vec::with_capacity(literals.len());
    let mut starts = Vec::with_capacity(literals.len());
    let mut ctx = 0u8;
    for &literal in literals {
        let (row_freqs, row_starts) = tables[usize::from(ctx)]
            .as_ref()
            .ok_or_else(|| codec_err("paktlz order1 encoder missing context row"))?;
        symbols.push(literal);
        freqs.push(row_freqs[usize::from(literal)]);
        starts.push(row_starts[usize::from(literal)]);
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
    let starts = build_starts(&freqs);
    let symbol_freqs = symbols
        .iter()
        .map(|&symbol| freqs[usize::from(symbol)])
        .collect();
    let symbol_starts = symbols
        .iter()
        .map(|&symbol| starts[usize::from(symbol)])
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

// ---------------------------------------------------------------------------
// PaktLZ FAST production encoder (`0x01`), E-M2-11 implementation contract.
// ---------------------------------------------------------------------------
//
// The PZL1 bitstream is frozen (E-M2-11 / vectors v2); only the encoder's
// parse and coding decisions live here. This encoder is tuned for low-overhead
// single-threaded encoding while keeping compressed size in the same class as
// the original greedy + lazy parser and leaving the decoder untouched.
//
// Structure (v3, 2026-12-27):
// 1. Probe/parse loop: greedy with a 1-step lazy check for matches shorter
//    than 16 bytes, rep-cache probes first, and a 5-byte minimum match.
//    - Hash chains are keyed on 5 bytes (the minimum match length), so a
//      chain only links positions that can actually reach MIN_MATCH; entries
//      that share four bytes but not the fifth no longer consume chain
//      budget. Positions with fewer than 5 bytes left are not inserted.
//    - Long literal runs advance by a bounded skip step
//      `1 + (literal_run >> SKIP_SHIFT)` capped at `MAX_SKIP` (256), so
//      incompressible data costs a small fraction of a probe per byte instead
//      of a full hash-chain probe per byte. The cap keeps compressible islands
//      after long literal runs discoverable.
//    - Hash chains hold up to 64 candidates, but an adaptive early exit stops
//      after 16 candidates once the best match is at least 16 bytes, avoiding
//      deep walks on repetitive data while preserving long-match discovery in
//      heterogeneous data.
//    - The lazy lookahead at `pos + 1` uses a shallow 4-candidate walk: it
//      only needs to detect a clearly better match one byte later, and a
//      full-depth probe there dominated short-match cost.
//    - A hash-chain candidate must exceed a rep match by one byte
//      (`REP_BIAS`), so cheap rep distances are kept when lengths tie.
//    - A match records its start position plus the next 24 bytes (bounded
//      prefix indexing). Fully inserting match interiors is redundant and
//      expensive, but indexing a short prefix discovers matches that start
//      inside earlier matches without the full-insert cost.
// 2. Literal coding: order-0 is always built as the fallback; order-1 counts
//    are collected once, an integer-only entropy estimate skips encoding
//    order-1 when it cannot beat order-0 by at least 0.5% (uniform literal
//    blocks), and rows are normalized into a reusable scratch buffer instead
//    of per-symbol frequency/start vectors.
// 3. rANS: the encoder walks symbols backwards reading frequencies/starts
//    straight from the 256-entry order-0 table or the 256-row order-1 table.
//    Division by the normalized frequency uses a compile-time reciprocal table
//    (`ceil(2^48 / d)`, exact for dividends below 2^31), removing hardware
//    division from the per-symbol hot path.

pub const PAKTLZ_FAST_MAX_FRAME_RAW: usize = 4 * 1024 * 1024;
pub const PAKTLZ_FAST_WINDOW_LOG: u8 = 23;
const PAKTLZ_FAST_BLOCK_TARGET: usize = 512 * 1024;
const PAKTLZ_FAST_MAX_CHAIN: usize = 64;
const PAKTLZ_FAST_CHAIN_FAST: usize = 16;
const PAKTLZ_FAST_CHAIN_KEEP: usize = 16;
const PAKTLZ_FAST_NICE_LEN: usize = 128;
/// 1-step lazy check threshold: matches shorter than this probe `pos + 1`.
const PAKTLZ_FAST_LAZY_MAX: usize = 16;
/// Shallow chain budget for the lazy lookahead at `pos + 1`.
const PAKTLZ_FAST_LAZY_CHAIN: usize = 4;
/// Extra hash insertions at the start of a match (prefix indexing).
const PAKTLZ_FAST_INSERT_EXTRA: usize = 24;
/// A hash-chain candidate must beat a rep match by this many bytes.
const PAKTLZ_FAST_REP_BIAS: usize = 1;
const PAKTLZ_FAST_MIN_MATCH: usize = 5;
const PAKTLZ_FAST_LAZY_GAIN: usize = 2;
pub(crate) const PAKTLZ_FAST_MIN_HASH_BITS: u32 = 12;
pub(crate) const PAKTLZ_FAST_MAX_HASH_BITS: u32 = 22;
const PAKTLZ_FAST_SKIP_SHIFT: u32 = 7;
const PAKTLZ_FAST_MAX_SKIP: usize = 256;

#[derive(Debug, Clone, Copy)]
struct FastMatch {
    len: usize,
    dist: usize,
}

fn fast_hash_bits(raw_len: usize) -> u32 {
    let mut bits = PAKTLZ_FAST_MIN_HASH_BITS;
    while bits < PAKTLZ_FAST_MAX_HASH_BITS && (1usize << bits) < raw_len.saturating_mul(2) {
        bits += 1;
    }
    bits
}

#[inline]
fn fast_hash4(word: u32, hash_bits: u32) -> usize {
    (word.wrapping_mul(0x9E37_79B1) >> (32 - hash_bits)) as usize
}

/// 5-byte hash used by the FAST encoder's chains. Keying on the minimum match
/// length keeps 4-byte-only coincidences out of the chain; the fifth byte is
/// folded into the high half of the 64-bit product input.
#[inline]
fn fast_hash5(raw: &[u8], pos: usize, hash_bits: u32) -> Option<usize> {
    let bytes = raw.get(pos..pos + 5)?;
    let word = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let word5 = u64::from(word) | (u64::from(bytes[4]) << 32);
    Some((word5.wrapping_mul(0x9E37_79B1_85EB_CA87) >> (64 - hash_bits)) as usize)
}

fn fast_hash_insert(raw: &[u8], pos: usize, hash_bits: u32, head: &mut [u32], prev: &mut [u32]) {
    if let Some(&word) = raw[pos..].first_chunk::<4>() {
        let hash = fast_hash4(u32::from_le_bytes(word), hash_bits);
        prev[pos] = head[hash];
        head[hash] = (pos + 1) as u32;
    }
}

/// Insert `pos` into the FAST encoder's 5-byte hash chain. Positions with
/// fewer than 5 remaining bytes cannot start a match and are skipped.
fn fast_hash_insert5(raw: &[u8], pos: usize, hash_bits: u32, head: &mut [u32], prev: &mut [u32]) {
    if let Some(hash) = fast_hash5(raw, pos, hash_bits) {
        prev[pos] = head[hash];
        head[hash] = (pos + 1) as u32;
    }
}

#[inline(always)]
fn fast_match_length(raw: &[u8], source: usize, pos: usize, start: usize) -> usize {
    let target = &raw[pos + start..];
    let prior = &raw[source + start..source + start + target.len()];
    let (target_words, target_tail) = target.as_chunks::<8>();
    let (prior_words, prior_tail) = prior.as_chunks::<8>();
    let mut len = start;
    for (&a, &b) in target_words.iter().zip(prior_words) {
        let diff = u64::from_le_bytes(a) ^ u64::from_le_bytes(b);
        if diff != 0 {
            return len + (diff.trailing_zeros() / 8) as usize;
        }
        len += 8;
    }
    for (&a, &b) in target_tail.iter().zip(prior_tail) {
        if a != b {
            break;
        }
        len += 1;
    }
    len
}

#[allow(clippy::too_many_arguments)]
fn fast_find_match(
    raw: &[u8],
    pos: usize,
    window_size: usize,
    rep: &[usize; 4],
    head: &[u32],
    prev: &[u32],
    hash_bits: u32,
    depth_limit: usize,
) -> Option<FastMatch> {
    let remaining = raw.len() - pos;
    if remaining < PAKTLZ_FAST_MIN_MATCH {
        return None;
    }
    let mut best_len = 0usize;
    let mut best_dist = 0usize;
    let mut best_is_rep = false;
    for &dist in rep {
        if dist == 0 || dist > pos || dist > window_size {
            continue;
        }
        let source = pos - dist;
        if raw[source] != raw[pos]
            || raw[source + 1] != raw[pos + 1]
            || raw[source + 2] != raw[pos + 2]
        {
            continue;
        }
        let len = fast_match_length(raw, source, pos, 3);
        if len > best_len {
            best_len = len;
            best_dist = dist;
            best_is_rep = true;
            if len == remaining {
                return Some(FastMatch {
                    len: best_len,
                    dist: best_dist,
                });
            }
        }
    }
    if let Some(&target) = raw[pos..].first_chunk::<4>() {
        let target_word = u32::from_le_bytes(target);
        let mut candidate = fast_hash5(raw, pos, hash_bits).map_or(0, |hash| head[hash]);
        let mut depth = 0usize;
        while candidate != 0 && depth < depth_limit {
            let source = (candidate - 1) as usize;
            if source >= pos {
                break;
            }
            let dist = pos - source;
            if dist > window_size {
                break;
            }
            let next_candidate = prev[source]; // overlap chain link load with candidate compare
            if best_len < remaining {
                if let Some(&prefix) = raw[source..].first_chunk::<4>() {
                    if u32::from_le_bytes(prefix) == target_word // best_len byte gate cannot skip a winning len
                        && (best_len < 4 || raw[source + best_len] == raw[pos + best_len])
                    {
                        let len = fast_match_length(raw, source, pos, 4);
                        let needed = if best_is_rep {
                            best_len + 1 + PAKTLZ_FAST_REP_BIAS
                        } else {
                            best_len + 1
                        };
                        if len >= needed {
                            best_len = len;
                            best_dist = dist;
                            best_is_rep = false;
                            if len == remaining || len >= PAKTLZ_FAST_NICE_LEN {
                                break;
                            }
                        }
                    }
                }
            }
            candidate = next_candidate;
            depth += 1;
            if depth >= PAKTLZ_FAST_CHAIN_FAST && best_len >= PAKTLZ_FAST_CHAIN_KEEP {
                break;
            }
        }
    }
    (best_len >= PAKTLZ_FAST_MIN_MATCH).then_some(FastMatch {
        len: best_len,
        dist: best_dist,
    })
}

fn push_length_symbol(
    symbols: &mut Vec<u8>,
    bits: &mut BitWriter,
    value: u32,
) -> Result<(), PaktError> {
    let (symbol, extra, extra_bits) = encode_length_value(value)?;
    symbols.push(symbol);
    bits.write_bits(extra, extra_bits);
    Ok(())
}

fn varint_len(value: usize) -> usize {
    let mut remaining = value as u64;
    let mut len = 1usize;
    while remaining >= 0x80 {
        remaining >>= 7;
        len += 1;
    }
    len
}

/// Reusable scratch buffers for the FAST encoder's order-1 literal trial.
/// Allocated lazily on the first literal block with >= 1024 literals so tiny
/// frames pay nothing.
struct FastLiteralScratch {
    counts: Vec<[u32; 256]>,
    row_freqs: Vec<[u16; 256]>,
    row_starts: Vec<[u16; 256]>,
    row_totals: [u32; 256],
}

impl FastLiteralScratch {
    fn new() -> Self {
        Self {
            counts: Vec::new(),
            row_freqs: Vec::new(),
            row_starts: Vec::new(),
            row_totals: [0u32; 256],
        }
    }

    fn ensure_allocated(&mut self) {
        if self.counts.is_empty() {
            self.counts = vec![[0u32; 256]; 256];
            self.row_freqs = vec![[0u16; 256]; 256];
            self.row_starts = vec![[0u16; 256]; 256];
        }
    }
}

/// Normalize `counts` into `freqs` summing to `total`, without heap
/// allocation. Same largest-remainder rule and tie-break as `normalize_counts`
/// (remainder descending, then symbol ascending), so outputs are identical.
fn normalize_counts_into(
    counts: &[u32; 256],
    total: u32,
    freqs: &mut [u16; 256],
) -> Result<(), PaktError> {
    let mut total_count = 0u64;
    let mut observed = [0u8; 256];
    let mut observed_len = 0usize;
    for (symbol, &count) in counts.iter().enumerate() {
        if count > 0 {
            observed[observed_len] = symbol as u8;
            observed_len += 1;
            total_count += u64::from(count);
        }
    }
    freqs.fill(0);
    if total_count == 0 {
        freqs[0] = total as u16;
        return Ok(());
    }
    if observed_len as u64 > u64::from(total) {
        return Err(codec_err(
            "paktlz too many observed symbols for frequency total",
        ));
    }
    let remaining = u64::from(total) - observed_len as u64;
    let mut freq_u32 = [0u32; 256];
    let mut fractions = [(0u64, 0u16); 256];
    for index in 0..observed_len {
        freq_u32[usize::from(observed[index])] = 1;
    }
    if remaining > 0 {
        let mut assigned = 0u64;
        for index in 0..observed_len {
            let symbol = usize::from(observed[index]);
            let product = u64::from(counts[symbol])
                .checked_mul(remaining)
                .ok_or_else(|| codec_err("paktlz normalization overflow"))?;
            let base = product / total_count;
            let remainder = product % total_count;
            freq_u32[symbol] += base as u32;
            assigned += base;
            fractions[index] = (remainder, symbol as u16);
        }
        let leftover = remaining - assigned;
        if leftover > observed_len as u64 {
            return Err(codec_err("paktlz normalization leftover overflow"));
        }
        let leftover = leftover as usize;
        if leftover > 0 {
            // Only the winning set matters. The symbol tie-break keeps it
            // identical to the deterministically sorted prefix.
            if leftover < observed_len {
                fractions[..observed_len]
                    .select_nth_unstable_by(leftover, |a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
            }
            for &(_, symbol) in &fractions[..leftover] {
                freq_u32[usize::from(symbol)] += 1;
            }
        }
    }
    let mut sum = 0u64;
    for symbol in 0..256usize {
        let value = u16::try_from(freq_u32[symbol])
            .map_err(|_| codec_err("paktlz normalized frequency overflow"))?;
        freqs[symbol] = value;
        sum += u64::from(value);
    }
    if sum != u64::from(total) {
        return Err(codec_err("paktlz normalization sum mismatch"));
    }
    Ok(())
}

/// `log2(1 + idx / 256)` in Q12 fixed point for `idx` in 0..256, computed by
/// integer-only binary squaring (compile-time constant, cross-platform
/// deterministic).
const fn build_log2_mantissa_q12() -> [u16; 256] {
    let mut table = [0u16; 256];
    let mut idx = 0usize;
    while idx < 256 {
        let mut value = (1u64 << 30) + ((idx as u64) << 22); // (1 + idx/256) in Q30
        let mut frac = 0u64;
        let mut step = 0;
        while step < 16 {
            value = (value * value) >> 30;
            frac <<= 1;
            if value >= (2u64 << 30) {
                frac |= 1;
                value >>= 1;
            }
            step += 1;
        }
        table[idx] = ((frac + 8) >> 4) as u16;
        idx += 1;
    }
    table
}

const LOG2_MANTISSA_Q12: [u16; 256] = build_log2_mantissa_q12();

/// Integer-only approximation of `log2(x) * 4096` (truncated to the top 8
/// mantissa bits; error < 0.006 bits). Used only for the order-1 trial gate.
fn log2_q12(x: u32) -> u32 {
    let leading = 31 - x.leading_zeros();
    if leading == 0 {
        return 0;
    }
    let idx = if leading >= 8 {
        ((x >> (leading - 8)) & 0xff) as usize
    } else {
        ((x << (8 - leading)) & 0xff) as usize
    };
    (leading << 12) + u32::from(LOG2_MANTISSA_Q12[idx])
}

/// Optimistic integer estimate of the order-1 rANS payload bytes (fixed-point
/// bits converted to bytes, rounded up). Used before encoding order-1 so a
/// uniform literal block does not pay for an order-1 trial it will reject.
fn estimate_order1_payload_bytes(counts: &[[u32; 256]], row_totals: &[u32; 256]) -> u64 {
    let mut bits_q12 = 0u64;
    for (row, &row_total) in counts.iter().zip(row_totals) {
        if row_total == 0 {
            continue;
        }
        let row_log = u64::from(log2_q12(row_total));
        for &count in row {
            if count > 0 {
                let count_log = u64::from(log2_q12(count));
                bits_q12 += u64::from(count) * row_log.saturating_sub(count_log);
            }
        }
    }
    bits_q12.div_ceil(32_768)
}

/// Magic multipliers for exact division by `d` in `1..=4096` for dividends
/// below `2^31`: `q = (n * ceil(2^48 / d)) >> 48` (error < 2^-17 < 1/d).
const fn build_rans_div_magic() -> [u64; 4097] {
    let mut table = [0u64; 4097];
    let mut d = 1usize;
    while d <= 4096 {
        table[d] = (1u64 << 48).div_ceil(d as u64);
        d += 1;
    }
    table
}

static RANS_DIV_MAGIC: [u64; 4097] = build_rans_div_magic();

#[inline(always)]
fn rans_div_pow2(state: u32, freq: u32) -> u32 {
    ((u128::from(state) * u128::from(RANS_DIV_MAGIC[freq as usize])) >> 48) as u32
}

/// Core 4-lane rANS encoder. `lookup(index)` returns `(freq, start)` for the
/// symbol at `index`; symbols are encoded backwards across lanes `index & 3`
/// and payload bytes are emitted in decoder order.
fn write_rans_core<F>(
    out: &mut Vec<u8>,
    symbol_count: usize,
    scale_bits: u32,
    mut lookup: F,
) -> Result<(), PaktError>
where
    F: FnMut(usize) -> (u32, u32),
{
    let total = 1u32 << scale_bits;
    let x_max_base = (PAKTLZ_RANS_L >> scale_bits) << 8;
    let mut states = [PAKTLZ_RANS_L; 4];
    let lane_capacity = symbol_count.div_ceil(4) + 32;
    let mut reversed: [Vec<u8>; 4] = [
        Vec::with_capacity(lane_capacity),
        Vec::with_capacity(lane_capacity),
        Vec::with_capacity(lane_capacity),
        Vec::with_capacity(lane_capacity),
    ];
    for index in (0..symbol_count).rev() {
        let lane = index & 3;
        let (freq, start) = lookup(index);
        if freq == 0 || start >= total || start.saturating_add(freq) > total {
            return Err(codec_err("paktlz rANS encoder invalid frequency entry"));
        }
        // The validated frequency is at most 2^scale_bits, so x_max
        // fits in 31 bits. After renormalization the quotient is below
        // x_max_base and (remainder + start) is below 2^scale_bits.
        let x_max = x_max_base * freq;
        let mut state = states[lane];
        if state >= x_max {
            reversed[lane].push(state as u8);
            state >>= 8;
            // At scale 10 or 12, x_max >= 2^19; two bytes always suffice.
            if state >= x_max {
                reversed[lane].push(state as u8);
                state >>= 8;
            }
        }
        let quotient = rans_div_pow2(state, freq);
        let remainder = state - quotient * freq;
        states[lane] = (quotient << scale_bits) + remainder + start;
    }
    for state in states {
        out.extend_from_slice(&state.to_le_bytes());
    }
    for lane in &reversed {
        push_varint(out, lane.len() as u64)?;
    }
    for lane in &mut reversed {
        lane.reverse();
        out.extend_from_slice(lane);
    }
    Ok(())
}

/// Order-0 rANS stream written straight from the 256-entry frequency table.
fn write_rans_stream_o0(
    out: &mut Vec<u8>,
    symbols: &[u8],
    freqs: &[u16; 256],
    starts: &[u16; 256],
    scale_bits: u32,
) -> Result<(), PaktError> {
    write_rans_core(out, symbols.len(), scale_bits, |index| {
        let symbol = usize::from(symbols[index]);
        (u32::from(freqs[symbol]), u32::from(starts[symbol]))
    })
}

/// Order-1 rANS stream written straight from the 256-row tables; the context
/// of symbol `index` is the previous literal (`0` for the first symbol).
fn write_rans_stream_order1(
    out: &mut Vec<u8>,
    literals: &[u8],
    row_freqs: &[[u16; 256]],
    row_starts: &[[u16; 256]],
) -> Result<(), PaktError> {
    write_rans_core(out, literals.len(), PAKTLZ_ORDER1_SCALE_BITS, |index| {
        let context = if index == 0 {
            0usize
        } else {
            usize::from(literals[index - 1])
        };
        let symbol = usize::from(literals[index]);
        (
            u32::from(row_freqs[context][symbol]),
            u32::from(row_starts[context][symbol]),
        )
    })
}

#[cfg(test)]
fn encode_fast_literal_section(literals: &[u8]) -> Result<(u8, Vec<u8>), PaktError> {
    let mut scratch = FastLiteralScratch::new();
    encode_fast_literal_section_with_scratch(literals, &mut scratch)
}

fn encode_fast_literal_section_with_scratch(
    literals: &[u8],
    scratch: &mut FastLiteralScratch,
) -> Result<(u8, Vec<u8>), PaktError> {
    // Order-0 is always built first: it is the fallback model and for a
    // uniform literal block it is already optimal.
    let mut order0_counts = [0u32; 256];
    for &byte in literals {
        // The complete literal stream fits inside one FAST frame (4 MiB).
        order0_counts[usize::from(byte)] += 1;
    }
    let mut order0_freqs = [0u16; 256];
    normalize_counts_into(&order0_counts, PAKTLZ_ORDER0_TOTAL, &mut order0_freqs)?;
    let order0_starts = build_starts(&order0_freqs);
    let mut order0 = Vec::with_capacity(literals.len() + 640);
    write_order0_table(&mut order0, &order0_freqs);
    write_rans_stream_o0(
        &mut order0,
        literals,
        &order0_freqs,
        &order0_starts,
        PAKTLZ_ORDER0_SCALE_BITS,
    )?;
    if literals.len() < LONG_LITERAL_MIN {
        return Ok((0, order0));
    }

    // Single order-1 count pass. Contexts are literal[i - 1] (0 for i == 0).
    scratch.ensure_allocated();
    for row in &mut scratch.counts {
        row.fill(0);
    }
    scratch.row_totals.fill(0);
    let mut context = 0u8;
    for &byte in literals {
        scratch.counts[usize::from(context)][usize::from(byte)] += 1;
        context = byte;
    }
    let mut row_count = 0usize;
    let mut table_bytes = 0usize;
    for ctx in 0..256usize {
        let row = &scratch.counts[ctx];
        // Every row is a partition of a FAST frame (at most 4 MiB).
        // Independent reductions also allow LLVM to vectorize the scan.
        let total = row.iter().copied().sum::<u32>();
        let entries = row.iter().map(|&n| usize::from(n != 0)).sum::<usize>();
        scratch.row_totals[ctx] = total;
        if entries > 0 {
            row_count += 1;
            table_bytes += 1 + varint_len(entries) + entries * 3;
        }
    }
    table_bytes += varint_len(row_count);
    if table_bytes >= order0.len() {
        return Ok((0, order0));
    }
    // Skip the order-1 rANS trial unless it can plausibly beat order-0 by at
    // least 0.5% (the integer estimate error is well under that margin).
    let estimated = estimate_order1_payload_bytes(&scratch.counts, &scratch.row_totals);
    let margin = order0.len() / 200;
    let threshold = (order0.len() as u64).saturating_sub(margin as u64);
    if (table_bytes as u64).saturating_add(estimated) >= threshold {
        return Ok((0, order0));
    }
    for ctx in 0..256usize {
        if scratch.row_totals[ctx] > 0 {
            normalize_counts_into(
                &scratch.counts[ctx],
                PAKTLZ_ORDER1_TOTAL,
                &mut scratch.row_freqs[ctx],
            )?;
            scratch.row_starts[ctx] = build_starts(&scratch.row_freqs[ctx]);
        }
    }
    let mut bytes = Vec::new();
    push_varint(&mut bytes, row_count as u64)?;
    for ctx in 0..256usize {
        if scratch.row_totals[ctx] == 0 {
            continue;
        }
        bytes.push(ctx as u8);
        let freqs = &scratch.row_freqs[ctx];
        let entry_count = freqs.iter().filter(|&&freq| freq > 0).count();
        push_varint(&mut bytes, entry_count as u64)?;
        for (symbol, &freq) in freqs.iter().enumerate() {
            if freq > 0 {
                bytes.push(symbol as u8);
                bytes.extend_from_slice(&freq.to_le_bytes());
            }
        }
    }
    write_rans_stream_order1(
        &mut bytes,
        literals,
        &scratch.row_freqs,
        &scratch.row_starts,
    )?;
    if bytes.len() < order0.len() {
        Ok((1, bytes))
    } else {
        Ok((0, order0))
    }
}

/// Encode one order-0 symbol stream (literal lengths, match lengths or
/// distance symbols) without building per-symbol frequency/start vectors.
fn encode_fast_o0_stream(out: &mut Vec<u8>, symbols: &[u8]) -> Result<(), PaktError> {
    let mut counts = [0u32; 256];
    for &symbol in symbols {
        let count = &mut counts[usize::from(symbol)];
        *count = count
            .checked_add(1)
            .ok_or_else(|| codec_err("paktlz symbol count overflow"))?;
    }
    let mut freqs = [0u16; 256];
    normalize_counts_into(&counts, PAKTLZ_ORDER0_TOTAL, &mut freqs)?;
    let starts = build_starts(&freqs);
    write_order0_table(out, &freqs);
    write_rans_stream_o0(out, symbols, &freqs, &starts, PAKTLZ_ORDER0_SCALE_BITS)
}

fn write_pzl1_block(
    literal_count: usize,
    (literal_model, literal_section): (u8, Vec<u8>),
    lit_lens: &[u8],
    match_lens: &[u8],
    distances: &[u8],
    extra_bytes: Vec<u8>,
) -> Result<Vec<u8>, PaktError> {
    if lit_lens.len() != match_lens.len() + 1 || distances.len() != match_lens.len() {
        return Err(codec_err("paktlz block stream count mismatch"));
    }
    let mut out = Vec::with_capacity(literal_section.len() + 2048);
    push_varint(&mut out, lit_lens.len() as u64)?;
    push_varint(&mut out, literal_count as u64)?;
    out.push(literal_model);
    push_varint(&mut out, extra_bytes.len() as u64)?;
    out.extend_from_slice(&extra_bytes);
    out.extend_from_slice(&literal_section);
    encode_fast_o0_stream(&mut out, lit_lens)?;
    if !match_lens.is_empty() {
        encode_fast_o0_stream(&mut out, match_lens)?;
        encode_fast_o0_stream(&mut out, distances)?;
    }
    Ok(out)
}

/// Shared PZL1 serializer. Callers own the parse and block boundaries; the
/// writer emits the same streams and rep-cache transitions for both encoders.
struct Pzl1Writer {
    blocks: Vec<Vec<u8>>,
    literals: Vec<u8>,
    lit_lens: Vec<u8>,
    match_lens: Vec<u8>,
    distances: Vec<u8>,
    bits: BitWriter,
    scratch: FastLiteralScratch,
    literal_policy: LiteralPolicy,
}

impl Pzl1Writer {
    fn new(raw_len: usize, literal_policy: LiteralPolicy) -> Self {
        Self {
            blocks: Vec::new(),
            literals: Vec::with_capacity(raw_len),
            lit_lens: Vec::with_capacity(raw_len / 16 + 64),
            match_lens: Vec::with_capacity(raw_len / 16 + 64),
            distances: Vec::with_capacity(raw_len / 16 + 64),
            bits: BitWriter::new(),
            scratch: FastLiteralScratch::new(),
            literal_policy,
        }
    }

    fn push_literals(&mut self, literals: &[u8]) -> Result<(), PaktError> {
        self.literals.extend_from_slice(literals);
        let len = u32::try_from(literals.len())
            .map_err(|_| codec_err("paktlz literal run exceeds u32"))?;
        push_length_symbol(&mut self.lit_lens, &mut self.bits, len)
    }

    fn push_match(
        &mut self,
        literals: &[u8],
        len: usize,
        dist: usize,
        rep: &mut [usize; 4],
    ) -> Result<(), PaktError> {
        self.push_literals(literals)?;
        let value = len
            .checked_sub(3)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| codec_err("paktlz match length out of range"))?;
        push_length_symbol(&mut self.match_lens, &mut self.bits, value)?;
        if let Some(index) = rep.iter().position(|&value| value == dist) {
            self.distances.push(index as u8);
            if index > 0 {
                rep.copy_within(..index, 1);
                rep[0] = dist;
            }
        } else {
            let dist = u32::try_from(dist).map_err(|_| codec_err("paktlz distance exceeds u32"))?;
            let (symbol, extra, count) = encode_distance_value(dist)?;
            self.distances.push(symbol);
            self.bits.write_bits(extra, count);
            rep.copy_within(..3, 1);
            rep[0] = dist as usize;
        }
        Ok(())
    }

    fn finish_block(&mut self, trailing: &[u8]) -> Result<(), PaktError> {
        self.push_literals(trailing)?;
        let extra = std::mem::replace(&mut self.bits, BitWriter::new()).finish();
        let literal_section = self
            .literal_policy
            .select(&self.literals, &mut self.scratch)?;
        self.blocks.push(write_pzl1_block(
            self.literals.len(),
            literal_section,
            &self.lit_lens,
            &self.match_lens,
            &self.distances,
            extra,
        )?);
        self.literals.clear();
        self.lit_lens.clear();
        self.match_lens.clear();
        self.distances.clear();
        Ok(())
    }

    fn finish_frame(self, window_log: u8) -> Result<Vec<u8>, PaktError> {
        let mut body = Vec::new();
        body.extend_from_slice(&PAKTLZ_MAGIC);
        body.push(0);
        body.push(window_log);
        push_varint(&mut body, self.blocks.len() as u64)?;
        for block in self.blocks {
            body.extend_from_slice(&block);
        }
        Ok(body)
    }
}

/// Encode one FAST PaktLZ (`0x01`) frame body without a dictionary.
pub fn encode_fast(raw: &[u8]) -> Result<Vec<u8>, PaktError> {
    encode_fast_with_dict(raw, &[])
}

/// Encode one FAST PaktLZ (`0x01`) frame body with optional raw-content
/// dictionary history (M2-S5). With an empty dictionary the output is
/// byte-identical to `encode_fast(raw)`. History positions are available for
/// normal matches and rep offsets, with combined distance semantics
/// `dist = dict.len() + raw_pos - source_combined`.
pub fn encode_fast_with_dict(raw: &[u8], dict: &[u8]) -> Result<Vec<u8>, PaktError> {
    if raw.is_empty() || raw.len() > PAKTLZ_FAST_MAX_FRAME_RAW {
        return Err(frame_err("paktlz fast frame raw length out of range"));
    }
    if dict.len() > (1usize << PAKTLZ_FAST_WINDOW_LOG) {
        return Err(codec_err("paktlz dictionary exceeds window"));
    }
    let base = dict.len();
    let combined_storage;
    let combined: &[u8] = if base == 0 {
        raw
    } else {
        let mut buf = Vec::with_capacity(base + raw.len());
        buf.extend_from_slice(dict);
        buf.extend_from_slice(raw);
        combined_storage = buf;
        &combined_storage
    };
    let window_size = 1usize << PAKTLZ_FAST_WINDOW_LOG;
    let hash_bits = fast_hash_bits(raw.len());
    // Positions are stored as pos + 1, allowing both tables to use a
    // zero sentinel instead of eagerly filling the hash table with 0xff.
    let mut head = vec![0u32; 1usize << hash_bits];
    let mut prev = vec![0u32; combined.len()];
    for history_pos in 0..base {
        fast_hash_insert5(combined, history_pos, hash_bits, &mut head, &mut prev);
    }
    let mut writer = Pzl1Writer::new(raw.len(), LiteralPolicy::Fast);
    let mut rep = [0usize; 4];
    let mut block_raw_len = 0usize;
    let mut pos = base;
    let mut lit_start = base;
    let mut pending_match: Option<FastMatch> = None;

    while pos < combined.len() {
        let Some(matched) = pending_match.take().or_else(|| {
            fast_find_match(
                combined,
                pos,
                window_size,
                &rep,
                &head,
                &prev,
                hash_bits,
                PAKTLZ_FAST_MAX_CHAIN,
            )
        }) else {
            fast_hash_insert5(combined, pos, hash_bits, &mut head, &mut prev);
            let literal_run = pos - lit_start;
            let step = (1 + (literal_run >> PAKTLZ_FAST_SKIP_SHIFT)).min(PAKTLZ_FAST_MAX_SKIP);
            pos = (pos + step).min(combined.len());
            let pending_literals = pos - lit_start;
            if pos < combined.len() && block_raw_len + pending_literals >= PAKTLZ_FAST_BLOCK_TARGET
            {
                writer.finish_block(&combined[lit_start..pos])?;
                lit_start = pos;
                block_raw_len = 0;
            }
            continue;
        };
        let mut pos_inserted = false;
        if matched.len < PAKTLZ_FAST_LAZY_MAX && pos + 1 < combined.len() {
            fast_hash_insert5(combined, pos, hash_bits, &mut head, &mut prev);
            pos_inserted = true;
            if let Some(next) = fast_find_match(
                combined,
                pos + 1,
                window_size,
                &rep,
                &head,
                &prev,
                hash_bits,
                PAKTLZ_FAST_LAZY_CHAIN,
            ) {
                if next.len >= matched.len + PAKTLZ_FAST_LAZY_GAIN {
                    // Advancing one literal changes neither tables nor rep
                    // state, so the same search need not run twice at pos + 1.
                    pending_match = Some(next);
                    pos += 1;
                    continue;
                }
            }
        }
        let match_len = matched.len;
        writer.push_match(&combined[lit_start..pos], match_len, matched.dist, &mut rep)?;
        block_raw_len += pos - lit_start + match_len;

        if !pos_inserted {
            fast_hash_insert5(combined, pos, hash_bits, &mut head, &mut prev);
        }
        let mut off = 1usize;
        while off <= PAKTLZ_FAST_INSERT_EXTRA && off < match_len {
            fast_hash_insert5(combined, pos + off, hash_bits, &mut head, &mut prev);
            off += 1;
        }
        pos += match_len;
        lit_start = pos;
        if pos < combined.len() && block_raw_len >= PAKTLZ_FAST_BLOCK_TARGET {
            writer.finish_block(&[])?;
            block_raw_len = 0;
        }
    }
    let trailing = &combined[lit_start..];
    if block_raw_len + trailing.len() == 0 {
        return Err(codec_err("paktlz fast frame produced no output"));
    }
    writer.finish_block(trailing)?;
    writer.finish_frame(PAKTLZ_FAST_WINDOW_LOG)
}

mod hc;
pub use hc::{encode_hc, encode_hc_with_dict, PAKTLZ_HC_MAX_FRAME_RAW, PAKTLZ_HC_WINDOW_LOG};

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

    fn fast_pseudo_random(len: usize) -> Vec<u8> {
        let mut state = 0x1234_5678_9abc_def0u64;
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            out.push((state >> 32) as u8);
        }
        out
    }

    fn fast_decode(body: &[u8], raw_len: usize) -> Vec<u8> {
        decode(body, raw_len as u64, None, 24_576).expect("fast paktlz decode")
    }

    #[test]
    fn bit_writer_matches_bitwise_reference_at_every_alignment() {
        for alignment in 0..8 {
            for width in 0..=32 {
                let mut writer = BitWriter::new();
                let mut reference = [0u8; 6];
                let mask = ((1u64 << width) - 1) as u32;
                let value = 0xaeb4_29d7 & mask;
                let mut offset = 0usize;
                for (value, bits) in [((1 << alignment) - 1, alignment), (value, width), (5, 3)] {
                    writer.write_bits(value, bits);
                    for bit in 0..bits {
                        reference[offset / 8] |= (((value >> bit) & 1) as u8) << (offset % 8);
                        offset += 1;
                    }
                }
                assert_eq!(writer.finish(), &reference[..offset.div_ceil(8)]);
            }
        }
    }

    #[test]
    fn order0_table_representations_decode_the_same_stream() {
        let mut freqs = [0u16; 256];
        freqs[0] = 1;
        freqs[42] = 4094;
        freqs[255] = 1;
        let starts = build_starts(&freqs);
        let symbols = [0, 42, 42, 255, 42, 0, 255].repeat(23);
        let mut body = Vec::new();
        write_rans_stream_o0(
            &mut body,
            &symbols,
            &freqs,
            &starts,
            PAKTLZ_ORDER0_SCALE_BITS,
        )
        .unwrap();
        for packed in [false, true] {
            let table = Order0Table::from_freqs(freqs, packed).unwrap();
            let mut cur = Cursor::new(&body);
            let mut stream = RansStream::parse(&mut cur, symbols.len() as u64).unwrap();
            let mut actual = vec![0u8; symbols.len()];
            let (prefix, tail) = actual.split_at_mut(3);
            decode_o0_chunk(&mut stream, &table, prefix).unwrap();
            decode_o0_chunk(&mut stream, &table, tail).unwrap();
            stream.finish().unwrap();
            cur.finish().unwrap();
            assert_eq!(actual, symbols);
        }
    }

    #[test]
    fn order0_single_symbol_still_validates_stream_end() {
        let mut freqs = [0u16; 256];
        freqs[255] = PAKTLZ_ORDER0_TOTAL as u16;
        let table = Order0Table::from_freqs(freqs, true).unwrap();
        for (state_change, extra_byte) in [(false, false), (true, false), (false, true)] {
            let mut body = Vec::new();
            for lane in 0..4 {
                let state = PAKTLZ_RANS_L + u32::from(lane == 0 && state_change);
                body.extend_from_slice(&state.to_le_bytes());
            }
            body.extend_from_slice(&[u8::from(extra_byte), 0, 0, 0]);
            if extra_byte {
                body.push(0);
            }
            let mut cur = Cursor::new(&body);
            let mut stream = RansStream::parse(&mut cur, 17).unwrap();
            let mut actual = [0; 17];
            decode_o0_chunk(&mut stream, &table, &mut actual).unwrap();
            assert_eq!(actual, [255; 17]);
            assert_eq!(stream.finish().is_ok(), !state_change && !extra_byte);
        }
    }

    #[test]
    fn rans_renorm_reads_exactly_the_required_bytes() {
        const ONE_BYTE: u32 = PAKTLZ_RANS_L >> 8;
        const LOWEST: u32 = PAKTLZ_RANS_L >> PAKTLZ_ORDER0_SCALE_BITS;
        let data = [0x7a, 0xbc, 0xde];
        for (state, expected, consumed) in [
            (PAKTLZ_RANS_L, PAKTLZ_RANS_L, 0),
            (ONE_BYTE, (ONE_BYTE << 8) | 0x7a, 1),
            (ONE_BYTE - 1, ((ONE_BYTE - 1) << 16) | 0x7abc, 2),
            (LOWEST, (LOWEST << 16) | 0x7abc, 2),
        ] {
            let mut cursor = 0;
            assert_eq!(rans_renorm(state, &data, &mut cursor).unwrap(), expected);
            assert_eq!(cursor, consumed);
            for len in 0..consumed {
                let mut cursor = 0;
                let err = rans_renorm(state, &data[..len], &mut cursor).unwrap_err();
                assert_eq!(err.code, ErrorCode::Codec);
            }
        }
    }

    #[test]
    fn fast_encoder_roundtrips_edge_and_structured_inputs() {
        let pieces: Vec<Vec<u8>> = vec![
            b"a".to_vec(),
            b"ab".to_vec(),
            b"abc".to_vec(),
            b"abcd".to_vec(),
            b"hello paktlz fast encoder\n".to_vec(),
            b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_vec(),
            b"the quick brown fox jumps over the lazy dog ".repeat(80),
            fast_pseudo_random(4096),
            vec![0u8; 70_000],
        ];
        for raw in pieces {
            let body = encode_fast(&raw).unwrap();
            assert_eq!(&body[..4], &PAKTLZ_MAGIC);
            assert_eq!(body[4], 0);
            assert_eq!(body[5], PAKTLZ_FAST_WINDOW_LOG);
            assert_eq!(fast_decode(&body, raw.len()), raw);
        }
        let mut multi = Vec::new();
        for line in 0..30_000u32 {
            multi.extend_from_slice(format!("line {line:05} abcdefghijklmnop\n").as_bytes());
        }
        assert!(multi.len() > 600_000);
        let body = encode_fast(&multi).unwrap();
        let (blocks, used) = varint::decode(&body[6..]).unwrap();
        assert!(used >= 1 && blocks > 1, "expected multi-block stream");
        assert_eq!(fast_decode(&body, multi.len()), multi);
    }

    #[test]
    fn fast_encoder_is_deterministic_and_compresses_repetitive() {
        let raw = b"2026-12-22 paktlz fast tier repeated log line\n".repeat(1500);
        let first = encode_fast(&raw).unwrap();
        let second = encode_fast(&raw).unwrap();
        assert_eq!(first, second);
        assert!(
            first.len() < raw.len() / 4,
            "expected >4x compression, got {} from {}",
            first.len(),
            raw.len()
        );
        assert_eq!(fast_decode(&first, raw.len()), raw);
    }

    #[test]
    fn fast_literal_model_prefers_order1_for_contextual_data() {
        let literals = b"abababababababababababababababab".repeat(200);
        let (model, section) = encode_fast_literal_section(&literals).unwrap();
        assert_eq!(model, 1);
        assert!(section.len() < literals.len() / 4);
        let raw = literals.clone();
        let body = encode_fast(&raw).unwrap();
        assert_eq!(fast_decode(&body, raw.len()), raw);
    }

    #[test]
    fn fast_encoder_rejects_empty_and_oversized_and_accepts_four_mib() {
        assert_eq!(encode_fast(&[]).unwrap_err().code, ErrorCode::Frame);
        let oversized = vec![0u8; PAKTLZ_FAST_MAX_FRAME_RAW + 1];
        assert_eq!(encode_fast(&oversized).unwrap_err().code, ErrorCode::Frame);
        let boundary = vec![0u8; PAKTLZ_FAST_MAX_FRAME_RAW];
        let body = encode_fast(&boundary).unwrap();
        assert_eq!(fast_decode(&body, boundary.len()), boundary);
    }

    #[test]
    fn fast_encoder_splits_literal_only_run_at_block_target() {
        let mut raw = Vec::with_capacity(150_000 * 4);
        for value in 0..150_000u32 {
            raw.push(0xA5);
            raw.extend_from_slice(&value.to_le_bytes()[..3]);
        }
        assert!(raw.len() > PAKTLZ_FAST_BLOCK_TARGET);
        assert!(raw.len() <= PAKTLZ_FAST_MAX_FRAME_RAW);
        let body = encode_fast(&raw).unwrap();
        let (blocks, _) = varint::decode(&body[6..]).unwrap();
        assert!(
            blocks == 2,
            "expected 512 KiB literal target split, got {blocks} blocks"
        );
        assert_eq!(fast_decode(&body, raw.len()), raw);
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
            let dist_freqs_per = [PAKTLZ_ORDER0_TOTAL as u16];
            let dist_starts_all = build_starts(&dist_freqs);
            let dist_starts = [dist_starts_all[usize::from(dist_symbol)]];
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

    #[test]
    fn fast_dict_encoder_empty_dict_is_identical_and_rejects_oversize_dict() {
        let raw = b"2026-12-22 INFO worker=7 status=ok frame=123456\n".repeat(40);
        let plain = encode_fast(&raw).expect("encode");
        assert_eq!(
            encode_fast_with_dict(&raw, &[]).expect("encode dict"),
            plain
        );
        assert_eq!(
            encode_fast_with_dict(&raw, &vec![0u8; (1usize << PAKTLZ_FAST_WINDOW_LOG) + 1])
                .unwrap_err()
                .code,
            ErrorCode::Codec
        );
    }

    #[test]
    fn fast_dict_encoder_references_shared_dictionary_and_roundtrips() {
        let shared = {
            let mut v =
                b"2026-12-22 INFO worker=7 service=indexer status=finished payload=".to_vec();
            v.extend_from_slice(&[b'Q'; 400]);
            v.push(b'\n');
            v
        };
        let raw = shared.clone();
        let with_dict = encode_fast_with_dict(&raw, &shared).expect("encode with dict");
        let without = encode_fast(&raw).expect("encode without dict");
        assert!(
            with_dict.len() < without.len(),
            "dictionary should reduce body size"
        );
        assert_eq!(
            decode(&with_dict, raw.len() as u64, Some(&shared), 24_576).expect("dict decode"),
            raw
        );
        assert!(decode(&with_dict, raw.len() as u64, None, 24_576).is_err());
    }
}
