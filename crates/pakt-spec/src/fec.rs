//! FEC table codec, GF(2^8) Reed-Solomon helpers, and static layout checks
//! (M3 E-M3-04, spec v0.7 §4.7 / §4.10).
//!
//! Pure byte/math logic: no cryptography and no I/O. `parity_mac` lives in
//! `pakt-crypto` because it derives a key from the archive DEK.

use alloc::vec;
use alloc::vec::Vec;

use crate::brick::{BrickHeader, BRICK_FLAG_PARITY};
use crate::consts::MAX_BRICK_STORED;
use crate::directory::DirectoryEntry;
use crate::error::{ErrorCode, PaktError};

pub const FEC_TABLE_HEADER_LEN: usize = 4;
pub const FEC_TABLE_ENTRY_LEN: usize = 64;
pub const FEC_TABLE_HEADER_AND_ONE_ENTRY_LEN: usize = FEC_TABLE_HEADER_LEN + FEC_TABLE_ENTRY_LEN;
pub const FEC_DATA_COUNT_MIN: usize = 4;
pub const FEC_DATA_COUNT_MAX: usize = 64;
pub const FEC_PARITY_COUNT_MIN: usize = 1;
pub const FEC_PARITY_COUNT_MAX: usize = 8;
pub const FEC_TOTAL_COUNT_MAX: usize = 255;
pub const FEC_BLOCK_LEN_MIN: u32 = 16;
pub const FEC_BLOCK_LEN_MAX: u32 = MAX_BRICK_STORED;
pub const FEC_MAC_LEN: usize = 32;

const GF_POLY_LOW: u8 = 0x1D;
const FEC_ENTRY_RESERVED_OFFSET: usize = 28;

fn format_err(msg: &'static str) -> PaktError {
    PaktError::new(ErrorCode::Format, msg)
}

fn canon_err(msg: &'static str) -> PaktError {
    PaktError::new(ErrorCode::Canon, msg)
}

fn arg_err(msg: &'static str) -> PaktError {
    PaktError::new(ErrorCode::Arg, msg)
}

fn check_fec_params_u16(data_count: u16, parity_count: u16) -> Result<(), PaktError> {
    let k = usize::from(data_count);
    let r = usize::from(parity_count);
    if !(FEC_DATA_COUNT_MIN..=FEC_DATA_COUNT_MAX).contains(&k)
        || !(FEC_PARITY_COUNT_MIN..=FEC_PARITY_COUNT_MAX).contains(&r)
        || k + r > FEC_TOTAL_COUNT_MAX
    {
        return Err(format_err(
            "FEC k must be 4..=64, r must be 1..=8, and k+r must be <= 255",
        ));
    }
    Ok(())
}

fn check_rs_params(data_count: usize, parity_count: usize) -> Result<(), PaktError> {
    if !(FEC_DATA_COUNT_MIN..=FEC_DATA_COUNT_MAX).contains(&data_count)
        || !(FEC_PARITY_COUNT_MIN..=FEC_PARITY_COUNT_MAX).contains(&parity_count)
        || data_count + parity_count > FEC_TOTAL_COUNT_MAX
    {
        return Err(arg_err(
            "RS parameters require k in 4..=64, r in 1..=8, k+r <= 255",
        ));
    }
    Ok(())
}

/// Multiplication in GF(2^8) with primitive polynomial `0x11D` and alpha = 2.
pub fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut out = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            out ^= a;
        }
        let high = a & 0x80;
        a <<= 1;
        if high != 0 {
            a ^= GF_POLY_LOW;
        }
        b >>= 1;
    }
    out
}

/// Multiplicative inverse in GF(2^8), with `0 -> 0` (callers never feed 0).
fn gf_inv(a: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    // a^254 = a^-1 in GF(2^8)* (order 255).
    let mut out = 1u8;
    let mut base = a;
    let mut exp = 254u8;
    while exp != 0 {
        if exp & 1 != 0 {
            out = gf_mul(out, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    out
}

fn eval_points(total: usize) -> Vec<u8> {
    let mut xs = Vec::with_capacity(total);
    let mut x = 1u8;
    for _ in 0..total {
        xs.push(x);
        x = gf_mul(x, 2);
    }
    xs
}

/// Lagrange basis coefficients for evaluating degree `< k` polynomial at
/// `target_x` from its values at `source_indices` (exactly k distinct points).
fn lagrange_coeffs(
    data_count: usize,
    parity_count: usize,
    source_indices: &[usize],
    target_index: usize,
) -> Result<Vec<u8>, PaktError> {
    check_rs_params(data_count, parity_count)?;
    if source_indices.len() != data_count {
        return Err(arg_err("Lagrange source must contain exactly k points"));
    }
    let total = data_count + parity_count;
    if target_index >= total {
        return Err(arg_err("Lagrange target index out of range"));
    }
    let xs = eval_points(total);
    let target_x = xs[target_index];
    for (i, &idx) in source_indices.iter().enumerate() {
        if idx >= total {
            return Err(arg_err("Lagrange source index out of range"));
        }
        if source_indices[..i].contains(&idx) {
            return Err(arg_err("Lagrange source indices must be distinct"));
        }
    }

    let mut coeffs = Vec::with_capacity(data_count);
    for (i, &idx_i) in source_indices.iter().enumerate() {
        let xi = xs[idx_i];
        let mut num = 1u8;
        let mut den = 1u8;
        for (j, &idx_j) in source_indices.iter().enumerate() {
            if i == j {
                continue;
            }
            let xj = xs[idx_j];
            num = gf_mul(num, target_x ^ xj);
            den = gf_mul(den, xi ^ xj);
        }
        coeffs.push(gf_mul(num, gf_inv(den)));
    }
    Ok(coeffs)
}

/// Systematic RS parity coefficient matrix: `matrix[p][i]` multiplies data
/// block `i` to produce parity block `p` at `x_{k+p}`.
pub fn parity_matrix(data_count: usize, parity_count: usize) -> Result<Vec<Vec<u8>>, PaktError> {
    check_rs_params(data_count, parity_count)?;
    let sources: Vec<usize> = (0..data_count).collect();
    let mut matrix = Vec::with_capacity(parity_count);
    for p in 0..parity_count {
        matrix.push(lagrange_coeffs(
            data_count,
            parity_count,
            &sources,
            data_count + p,
        )?);
    }
    Ok(matrix)
}

/// Encode parity bytes for one equal-length chunk of k data blocks.
///
/// `data.len()` is k and `parity.len()` is r; every slice must have the same
/// non-empty length. The caller owns chunking and block-length policy.
pub fn encode_parity_chunk(data: &[&[u8]], parity: &mut [&mut [u8]]) -> Result<(), PaktError> {
    let k = data.len();
    let r = parity.len();
    check_rs_params(k, r)?;
    let block_len = data.first().map_or(0, |b| b.len());
    if block_len == 0
        || block_len > FEC_BLOCK_LEN_MAX as usize
        || data.iter().any(|b| b.len() != block_len)
        || parity.iter().any(|b| b.len() != block_len)
    {
        return Err(arg_err(
            "RS chunk blocks must be non-empty, equal-length, and <= 20 MiB",
        ));
    }
    let matrix = parity_matrix(k, r)?;
    for (p, out_block) in parity.iter_mut().enumerate() {
        out_block.fill(0);
        for (i, data_block) in data.iter().enumerate() {
            let coeff = matrix[p][i];
            if coeff == 0 {
                continue;
            }
            for (out_byte, &data_byte) in out_block.iter_mut().zip(data_block.iter()) {
                *out_byte ^= gf_mul(coeff, data_byte);
            }
        }
    }
    Ok(())
}

/// Convenience wrapper that allocates r parity blocks of the common data length.
pub fn encode_parity(data: &[&[u8]], parity_count: usize) -> Result<Vec<Vec<u8>>, PaktError> {
    let k = data.len();
    check_rs_params(k, parity_count)?;
    let block_len = data.first().map_or(0, |b| b.len());
    if block_len == 0
        || block_len > FEC_BLOCK_LEN_MAX as usize
        || data.iter().any(|b| b.len() != block_len)
    {
        return Err(arg_err(
            "RS data blocks must be non-empty, equal-length, and <= 20 MiB",
        ));
    }
    let mut parity = vec![vec![0u8; block_len]; parity_count];
    {
        let mut slices: Vec<&mut [u8]> = parity.iter_mut().map(Vec::as_mut_slice).collect();
        encode_parity_chunk(data, &mut slices)?;
    }
    Ok(parity)
}

/// Precomputed erasure-recovery plan for one stripe: chooses the first k
/// surviving positions in ascending order and computes linear coefficients
/// from those k blocks to every missing position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErasurePlan {
    data_count: usize,
    parity_count: usize,
    available: Vec<usize>,
    missing: Vec<usize>,
    coeffs: Vec<Vec<u8>>,
}

impl ErasurePlan {
    /// `missing` must be strictly increasing, non-empty, within `0..k+r`, and
    /// contain at most r positions. Fewer than k survivors yields `E_FORMAT`.
    pub fn new(
        data_count: usize,
        parity_count: usize,
        missing: &[usize],
    ) -> Result<Self, PaktError> {
        check_rs_params(data_count, parity_count)?;
        let total = data_count + parity_count;
        if missing.is_empty() {
            return Err(format_err(
                "erasure plan requires at least one missing block",
            ));
        }
        if missing.len() > parity_count {
            return Err(format_err("erasure count exceeds FEC parity count r"));
        }
        for (i, &idx) in missing.iter().enumerate() {
            if idx >= total {
                return Err(format_err("erasure index out of stripe range"));
            }
            if i > 0 && idx <= missing[i - 1] {
                return Err(format_err(
                    "erasure indices must be strictly increasing and distinct",
                ));
            }
        }
        let available: Vec<usize> = (0..total)
            .filter(|idx| missing.binary_search(idx).is_err())
            .take(data_count)
            .collect();
        if available.len() != data_count {
            return Err(format_err("FEC stripe has fewer than k surviving blocks"));
        }
        let mut coeffs = Vec::with_capacity(missing.len());
        for &target in missing {
            coeffs.push(lagrange_coeffs(
                data_count,
                parity_count,
                &available,
                target,
            )?);
        }
        Ok(Self {
            data_count,
            parity_count,
            available,
            missing: missing.to_vec(),
            coeffs,
        })
    }

    pub fn data_count(&self) -> usize {
        self.data_count
    }

    pub fn parity_count(&self) -> usize {
        self.parity_count
    }

    /// Chosen k survivor indices in ascending order.
    pub fn available_indices(&self) -> &[usize] {
        &self.available
    }

    /// Missing indices in the order required for `recover_chunk` outputs.
    pub fn missing_indices(&self) -> &[usize] {
        &self.missing
    }

    /// Recover missing block chunks from k survivor chunks of equal non-empty
    /// length; `survivors` matches `available_indices()`, `out` matches
    /// `missing_indices()`.
    pub fn recover_chunk(
        &self,
        survivors: &[&[u8]],
        out: &mut [&mut [u8]],
    ) -> Result<(), PaktError> {
        if survivors.len() != self.available.len() || out.len() != self.missing.len() {
            return Err(arg_err(
                "erasure recovery survivor/output counts do not match plan",
            ));
        }
        let block_len = survivors.first().map_or(0, |b| b.len());
        if block_len == 0
            || block_len > FEC_BLOCK_LEN_MAX as usize
            || survivors.iter().any(|b| b.len() != block_len)
            || out.iter().any(|b| b.len() != block_len)
        {
            return Err(arg_err(
                "erasure recovery chunks must be non-empty and equal-length",
            ));
        }
        for (row, out_block) in self.coeffs.iter().zip(out.iter_mut()) {
            out_block.fill(0);
            for (&coeff, survivor) in row.iter().zip(survivors.iter()) {
                if coeff == 0 {
                    continue;
                }
                for (out_byte, &in_byte) in out_block.iter_mut().zip(survivor.iter()) {
                    *out_byte ^= gf_mul(coeff, in_byte);
                }
            }
        }
        Ok(())
    }
}

/// Decode an array of `k+r` optional equal-length shards in one call.
/// Returns all `k+r` shards materialized; `E_FORMAT` if >r are missing or the
/// available shards do not define a homogeneous non-empty block length.
pub fn decode_erasures(
    shards: &[Option<&[u8]>],
    data_count: usize,
    parity_count: usize,
) -> Result<Vec<Vec<u8>>, PaktError> {
    check_rs_params(data_count, parity_count)?;
    let total = data_count + parity_count;
    if shards.len() != total {
        return Err(format_err("erasure shard count must equal k+r"));
    }
    let block_len = shards
        .iter()
        .find_map(|s| s.map(<[u8]>::len))
        .ok_or_else(|| format_err("erasure decode requires at least one survivor"))?;
    if block_len == 0
        || block_len > FEC_BLOCK_LEN_MAX as usize
        || shards.iter().flatten().any(|s| s.len() != block_len)
    {
        return Err(format_err(
            "erasure shard lengths must be non-empty and equal",
        ));
    }
    let missing: Vec<usize> = shards
        .iter()
        .enumerate()
        .filter_map(|(i, s)| s.is_none().then_some(i))
        .collect();
    if missing.is_empty() {
        return Ok(shards.iter().map(|s| s.unwrap_or(&[]).to_vec()).collect());
    }
    if missing.len() > parity_count {
        return Err(format_err("erasure count exceeds FEC parity count r"));
    }
    let plan = ErasurePlan::new(data_count, parity_count, &missing)?;
    let survivors: Vec<&[u8]> = plan
        .available_indices()
        .iter()
        .map(|&idx| {
            shards[idx].ok_or_else(|| format_err("erasure plan selected a missing survivor"))
        })
        .collect::<Result<_, _>>()?;
    let mut recovered = vec![vec![0u8; block_len]; missing.len()];
    {
        let mut out_slices: Vec<&mut [u8]> = recovered.iter_mut().map(Vec::as_mut_slice).collect();
        plan.recover_chunk(&survivors, &mut out_slices)?;
    }
    let mut result: Vec<Vec<u8>> = Vec::with_capacity(total);
    for (idx, shard) in shards.iter().enumerate() {
        if let Some(bytes) = shard {
            result.push(bytes.to_vec());
        } else {
            let pos = missing
                .iter()
                .position(|&m| m == idx)
                .ok_or_else(|| format_err("missing shard index not in erasure plan"))?;
            result.push(recovered[pos].clone());
        }
    }
    Ok(result)
}

/// One 64-byte FEC table entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FecTableEntry {
    pub stripe_id: u32,
    pub data_count: u16,
    pub parity_count: u16,
    pub data_start_brick: u64,
    pub parity_start_brick: u64,
    pub block_len: u32,
    pub parity_mac: [u8; FEC_MAC_LEN],
}

impl FecTableEntry {
    pub fn validate(&self) -> Result<(), PaktError> {
        check_fec_params_u16(self.data_count, self.parity_count)?;
        if !(FEC_BLOCK_LEN_MIN..=FEC_BLOCK_LEN_MAX).contains(&self.block_len) {
            return Err(format_err("FEC block_len must be within [16, 20 MiB]"));
        }
        let k = u64::from(self.data_count);
        let r = u64::from(self.parity_count);
        self.data_start_brick
            .checked_add(k)
            .ok_or_else(|| format_err("FEC data range overflow"))?;
        self.parity_start_brick
            .checked_add(r)
            .ok_or_else(|| format_err("FEC parity range overflow"))?;
        Ok(())
    }

    pub fn to_bytes(&self) -> Result<[u8; FEC_TABLE_ENTRY_LEN], PaktError> {
        self.validate()?;
        let mut out = [0u8; FEC_TABLE_ENTRY_LEN];
        out[0..4].copy_from_slice(&self.stripe_id.to_le_bytes());
        out[4..6].copy_from_slice(&self.data_count.to_le_bytes());
        out[6..8].copy_from_slice(&self.parity_count.to_le_bytes());
        out[8..16].copy_from_slice(&self.data_start_brick.to_le_bytes());
        out[16..24].copy_from_slice(&self.parity_start_brick.to_le_bytes());
        out[24..28].copy_from_slice(&self.block_len.to_le_bytes());
        // bytes 28..32 reserved = 0
        out[32..64].copy_from_slice(&self.parity_mac);
        Ok(out)
    }

    pub fn decode(input: &[u8]) -> Result<Self, PaktError> {
        if input.len() != FEC_TABLE_ENTRY_LEN {
            return Err(format_err("FEC table entry must be exactly 64 bytes"));
        }
        if input[FEC_ENTRY_RESERVED_OFFSET..32].iter().any(|&b| b != 0) {
            return Err(format_err("FEC table entry reserved field must be zero"));
        }
        let mut mac = [0u8; FEC_MAC_LEN];
        mac.copy_from_slice(&input[32..64]);
        let entry = Self {
            stripe_id: u32::from_le_bytes([input[0], input[1], input[2], input[3]]),
            data_count: u16::from_le_bytes([input[4], input[5]]),
            parity_count: u16::from_le_bytes([input[6], input[7]]),
            data_start_brick: u64::from_le_bytes([
                input[8], input[9], input[10], input[11], input[12], input[13], input[14],
                input[15],
            ]),
            parity_start_brick: u64::from_le_bytes([
                input[16], input[17], input[18], input[19], input[20], input[21], input[22],
                input[23],
            ]),
            block_len: u32::from_le_bytes([input[24], input[25], input[26], input[27]]),
            parity_mac: mac,
        };
        entry.validate()?;
        Ok(entry)
    }
}

/// FEC table: `u32_le entry_count` followed by `entry_count` 64-byte entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FecTable {
    pub entries: Vec<FecTableEntry>,
}

impl FecTable {
    pub fn new(entries: Vec<FecTableEntry>) -> Result<Self, PaktError> {
        let table = Self { entries };
        table.validate()?;
        Ok(table)
    }

    /// Validate entry fields and strict `stripe_id` ordering.
    pub fn validate(&self) -> Result<(), PaktError> {
        if self.entries.is_empty() {
            return Err(format_err("FEC table must contain at least one stripe"));
        }
        let mut prev: Option<u32> = None;
        for entry in &self.entries {
            entry.validate()?;
            if let Some(p) = prev {
                if entry.stripe_id <= p {
                    return Err(canon_err("FEC stripe_id must be strictly increasing"));
                }
            }
            prev = Some(entry.stripe_id);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, PaktError> {
        self.validate()?;
        let count = u32::try_from(self.entries.len())
            .map_err(|_| format_err("FEC entry_count exceeds u32"))?;
        let body_len = self
            .entries
            .len()
            .checked_mul(FEC_TABLE_ENTRY_LEN)
            .and_then(|v| v.checked_add(FEC_TABLE_HEADER_LEN))
            .ok_or_else(|| format_err("FEC table length overflow"))?;
        let mut out = Vec::with_capacity(body_len);
        out.extend_from_slice(&count.to_le_bytes());
        for entry in &self.entries {
            out.extend_from_slice(&entry.to_bytes()?);
        }
        Ok(out)
    }

    /// Decode a complete table. Length/field errors map to `E_FORMAT`;
    /// `stripe_id` duplicates or descending order map to `E_CANON`.
    pub fn decode(input: &[u8]) -> Result<Self, PaktError> {
        if input.len() < FEC_TABLE_HEADER_LEN {
            return Err(format_err("FEC table header truncated"));
        }
        let entry_count = u32::from_le_bytes([input[0], input[1], input[2], input[3]]);
        if entry_count == 0 {
            return Err(format_err("FEC table entry_count must be at least 1"));
        }
        let entry_count_usize = usize::try_from(entry_count)
            .map_err(|_| format_err("FEC entry_count does not fit usize"))?;
        let expected_len = entry_count_usize
            .checked_mul(FEC_TABLE_ENTRY_LEN)
            .and_then(|v| v.checked_add(FEC_TABLE_HEADER_LEN))
            .ok_or_else(|| format_err("FEC table length overflow"))?;
        if input.len() != expected_len {
            return Err(format_err(
                "FEC table length must equal 4 + 64 * entry_count",
            ));
        }
        let mut entries = Vec::with_capacity(entry_count_usize);
        for i in 0..entry_count_usize {
            let start = FEC_TABLE_HEADER_LEN + i * FEC_TABLE_ENTRY_LEN;
            entries.push(FecTableEntry::decode(
                &input[start..start + FEC_TABLE_ENTRY_LEN],
            )?);
        }
        let table = Self { entries };
        // `validate` repeats field validation but also enforces E_CANON order.
        table.validate()?;
        Ok(table)
    }

    /// Validate the complete static layout against a decoded directory and
    /// the superblock brick-index fields (SOLID-group boundary checks need
    /// the decrypted manifest and belong to M3-S2d).
    ///
    /// Canonical layout (E-M3-04.2):
    /// data bricks `0..D-1`, PARITY bricks grouped after data bricks in stripe
    /// order, then manifest bricks ending at `total_bricks`.
    pub fn validate_directory_layout(
        &self,
        total_bricks: u64,
        manifest_brick: u64,
        manifest_brick_count: u32,
        directory: &[DirectoryEntry],
    ) -> Result<(), PaktError> {
        self.validate()?;
        if total_bricks == 0 || manifest_brick_count == 0 {
            return Err(format_err(
                "FEC layout requires total_bricks > 0 and manifest_brick_count > 0",
            ));
        }
        let dir_count = u64::try_from(directory.len())
            .map_err(|_| format_err("directory length does not fit u64"))?;
        if dir_count != total_bricks {
            return Err(format_err("directory entry count must equal total_bricks"));
        }

        let manifest_len = u64::from(manifest_brick_count);
        let manifest_end = manifest_brick
            .checked_add(manifest_len)
            .ok_or_else(|| format_err("manifest brick range overflow"))?;
        if manifest_end != total_bricks {
            return Err(format_err(
                "manifest brick range must end at total_bricks with FEC layout",
            ));
        }

        let mut total_parity = 0u64;
        for entry in &self.entries {
            total_parity = total_parity
                .checked_add(u64::from(entry.parity_count))
                .ok_or_else(|| format_err("total FEC parity brick count overflow"))?;
        }
        let data_brick_count = total_bricks
            .checked_sub(total_parity)
            .and_then(|v| v.checked_sub(manifest_len))
            .ok_or_else(|| format_err("FEC brick regions exceed total_bricks"))?;
        if data_brick_count == 0 {
            return Err(format_err("FEC archive must contain data bricks"));
        }
        if manifest_brick != data_brick_count + total_parity {
            return Err(format_err(
                "manifest_brick must immediately follow data and PARITY regions",
            ));
        }

        let mut parity_entries = 0u64;
        for entry in directory {
            if entry.flags & !BRICK_FLAG_PARITY != 0 || entry.reserved != 0 {
                return Err(format_err("directory entry has unknown flags/reserved"));
            }
            if entry.stored_len == 0 || entry.stored_len > MAX_BRICK_STORED {
                return Err(format_err("directory stored_len out of range"));
            }
            if entry.flags & BRICK_FLAG_PARITY != 0 {
                parity_entries += 1;
            }
        }
        if parity_entries != total_parity {
            return Err(format_err(
                "PARITY directory entries must exactly match FEC parity ranges",
            ));
        }
        for entry in directory
            .get(
                usize::try_from(manifest_brick)
                    .map_err(|_| format_err("manifest_brick does not fit usize"))?
                    ..usize::try_from(manifest_end)
                        .map_err(|_| format_err("manifest end does not fit usize"))?,
            )
            .ok_or_else(|| format_err("manifest brick range out of directory"))?
        {
            if entry.flags & BRICK_FLAG_PARITY != 0 {
                return Err(format_err("manifest brick must not be PARITY"));
            }
        }

        let mut parity_cursor = data_brick_count;
        let mut data_ranges: Vec<(u64, u64)> = Vec::with_capacity(self.entries.len());
        for entry in &self.entries {
            let k = u64::from(entry.data_count);
            let r = u64::from(entry.parity_count);
            let data_start = entry.data_start_brick;
            let data_end = data_start
                .checked_add(k)
                .ok_or_else(|| format_err("FEC data range overflow"))?;
            if data_end > data_brick_count {
                return Err(format_err(
                    "FEC data range must lie within the data brick region",
                ));
            }
            if entry.parity_start_brick != parity_cursor {
                return Err(format_err(
                    "FEC parity bricks must be contiguous in stripe order after data bricks",
                ));
            }
            let parity_end = entry
                .parity_start_brick
                .checked_add(r)
                .ok_or_else(|| format_err("FEC parity range overflow"))?;
            if parity_end > manifest_brick {
                return Err(format_err("FEC parity range overlaps manifest region"));
            }
            parity_cursor = parity_end;

            let mut max_data_len = 0u32;
            let start_idx = usize::try_from(data_start)
                .map_err(|_| format_err("FEC data_start_brick does not fit usize"))?;
            let end_idx = usize::try_from(data_end)
                .map_err(|_| format_err("FEC data end does not fit usize"))?;
            for de in &directory[start_idx..end_idx] {
                if de.flags & BRICK_FLAG_PARITY != 0 {
                    return Err(format_err("FEC stripe data brick must not be PARITY"));
                }
                if de.stored_len > entry.block_len {
                    return Err(format_err(
                        "FEC block_len must be >= every data brick stored_len",
                    ));
                }
                max_data_len = max_data_len.max(de.stored_len);
            }
            if max_data_len != entry.block_len {
                return Err(format_err(
                    "FEC block_len must equal max data brick stored_len",
                ));
            }

            let p_start = usize::try_from(entry.parity_start_brick)
                .map_err(|_| format_err("FEC parity_start_brick does not fit usize"))?;
            let p_end = usize::try_from(parity_end)
                .map_err(|_| format_err("FEC parity end does not fit usize"))?;
            for de in &directory[p_start..p_end] {
                if de.flags & BRICK_FLAG_PARITY == 0 {
                    return Err(format_err("FEC parity brick must carry PARITY flag"));
                }
                if de.stored_len != entry.block_len {
                    return Err(format_err(
                        "PARITY brick stored_len must equal FEC block_len",
                    ));
                }
            }
            data_ranges.push((data_start, data_end));
        }
        if parity_cursor != manifest_brick {
            return Err(format_err(
                "FEC parity region must end immediately before manifest bricks",
            ));
        }

        data_ranges.sort_unstable_by_key(|&(start, _)| start);
        for pair in data_ranges.windows(2) {
            if pair[0].1 > pair[1].0 {
                return Err(format_err("FEC stripe data ranges overlap"));
            }
        }
        Ok(())
    }
}

/// Construct and validate a PARITY `BrickHeader` (`flags=0x0001`,
/// `reserved=0`, `stored_len = block_len` in [16, 20 MiB]).
pub fn parity_brick_header(brick_index: u64, block_len: u32) -> Result<BrickHeader, PaktError> {
    if !(FEC_BLOCK_LEN_MIN..=FEC_BLOCK_LEN_MAX).contains(&block_len) {
        return Err(format_err("FEC block_len must be within [16, 20 MiB]"));
    }
    let header = BrickHeader {
        brick_index,
        stored_len: block_len,
        flags: BRICK_FLAG_PARITY,
        reserved: 0,
    };
    let mut raw = [0u8; 16];
    header.encode(&mut raw)?;
    Ok(header)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(
        stripe_id: u32,
        k: u16,
        r: u16,
        data_start: u64,
        parity_start: u64,
        l: u32,
    ) -> FecTableEntry {
        FecTableEntry {
            stripe_id,
            data_count: k,
            parity_count: r,
            data_start_brick: data_start,
            parity_start_brick: parity_start,
            block_len: l,
            parity_mac: [0x5a; 32],
        }
    }

    fn de(offset: u64, stored_len: u32, flags: u16) -> DirectoryEntry {
        DirectoryEntry {
            brick_offset: offset,
            stored_len,
            flags,
            reserved: 0,
        }
    }

    fn sample_table() -> FecTable {
        FecTable::new(vec![
            entry(0, 4, 2, 0, 8, 4128),
            entry(1, 4, 2, 4, 10, 4144),
        ])
        .unwrap()
    }

    fn sample_directory() -> Vec<DirectoryEntry> {
        let mut dir = Vec::new();
        let mut offset = 0u64;
        for (i, len) in [4112u32, 4112, 4128, 4112, 4128, 4144, 4144, 4144]
            .into_iter()
            .enumerate()
        {
            dir.push(de(offset, len, 0));
            offset += 16 + u64::from(len);
            let _ = i;
        }
        for len in [4128u32, 4128, 4144, 4144] {
            dir.push(de(offset, len, BRICK_FLAG_PARITY));
            offset += 16 + u64::from(len);
        }
        // manifest brick (brick index 12)
        dir.push(de(offset, 4096, 0));
        dir
    }

    #[test]
    fn gf256_inverses_and_field_laws() {
        for a in 1u8..=255 {
            let inv = gf_inv(a);
            assert_eq!(gf_mul(a, inv), 1, "inverse of {a}");
            assert_eq!(gf_mul(inv, a), 1);
        }
        assert_eq!(gf_inv(0), 0);
        for a in 0u8..=255 {
            for b in 0u8..=255 {
                assert_eq!(gf_mul(a, b), gf_mul(b, a));
                assert_eq!(gf_mul(a, 1), a);
                assert_eq!(gf_mul(a, 0), 0);
                if a < 128 && b < 128 {
                    assert_eq!(gf_mul(a, b), gf_mul(b, a));
                }
            }
        }
        for a in [1u8, 2, 3, 7, 0x80, 0xff] {
            for b in [1u8, 5, 9, 0x55, 0xaa] {
                for c in [0u8, 1, 0x42, 0xff] {
                    assert_eq!(
                        gf_mul(a, b ^ c),
                        gf_mul(a, b) ^ gf_mul(a, c),
                        "distributivity {a}/{b}/{c}"
                    );
                }
            }
        }
    }

    #[test]
    fn rs_normative_single_byte_vectors_and_matrix() {
        // k=4, r=2 normative vectors from spec v0.7 §4.7 / E-M3-04.
        for (data_bytes, expected_parity) in [
            ([0x01u8, 0x02, 0x03, 0x04], [0xD6u8, 0x36]),
            ([0xFFu8, 0x00, 0xAA, 0x55], [0x58u8, 0xBD]),
        ] {
            let data: Vec<&[u8]> = data_bytes.iter().map(core::slice::from_ref).collect();
            let parity = encode_parity(&data, 2).unwrap();
            assert_eq!(parity.len(), 2);
            assert_eq!(parity[0], [expected_parity[0]]);
            assert_eq!(parity[1], [expected_parity[1]]);
        }
        assert_eq!(
            parity_matrix(4, 2).unwrap(),
            vec![vec![0x40, 0x78, 0x36, 0x0F], vec![0xE7, 0xD2, 0x57, 0x63],]
        );
    }

    fn xorshift(state: &mut u64) -> u8 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        (*state >> 24) as u8
    }

    #[test]
    fn rs_encode_and_erase_decode_round_trip_for_representative_k_r() {
        let mut seed = 0x1234_5678_9abc_def0u64;
        for &(k, r) in &[
            (4usize, 1usize),
            (4, 2),
            (4, 8),
            (7, 3),
            (16, 2),
            (16, 6),
            (32, 4),
            (64, 1),
            (64, 8),
        ] {
            let block_len = 37 + k;
            let mut data_blocks = Vec::new();
            for _ in 0..k {
                let mut b = vec![0u8; block_len];
                for byte in &mut b {
                    *byte = xorshift(&mut seed);
                }
                data_blocks.push(b);
            }
            let data_refs: Vec<&[u8]> = data_blocks.iter().map(Vec::as_slice).collect();
            let parity_blocks = encode_parity(&data_refs, r).unwrap();
            let mut blocks = data_blocks.clone();
            blocks.extend(parity_blocks.clone());

            // All-data-unavailable combinations are impossible when missing <= r
            // because k >= 4; test several missing patterns including mixed
            // data/parity and up to r erasures.
            let patterns: Vec<Vec<usize>> = vec![
                vec![0],
                vec![k - 1],
                vec![k],
                (0..r).map(|i| k + i).collect(),
                (0..r).map(|i| (i * 3) % (k + r)).collect(),
                {
                    let mut p: Vec<usize> = (0..r).map(|i| (i * 5 + 1) % (k + r)).collect();
                    p.sort_unstable();
                    p.dedup();
                    p
                },
            ];
            for missing in patterns {
                if missing.is_empty() || missing.len() > r || missing.iter().any(|&m| m >= k + r) {
                    continue;
                }
                let mut shards: Vec<Option<&[u8]>> = blocks
                    .iter()
                    .map(Some)
                    .map(|o: Option<&Vec<u8>>| o.map(Vec::as_slice))
                    .collect();
                for &m in &missing {
                    shards[m] = None;
                }
                let recovered = decode_erasures(&shards, k, r).unwrap();
                assert_eq!(recovered, blocks, "k={k} r={r} missing={missing:?}");
            }
        }
    }

    #[test]
    fn rs_rejects_too_many_erasures_and_bad_shapes() {
        let data = vec![vec![1u8; 8], vec![2u8; 8], vec![3u8; 8], vec![4u8; 8]];
        let refs: Vec<&[u8]> = data.iter().map(Vec::as_slice).collect();
        let parity = encode_parity(&refs, 1).unwrap();
        let mut blocks = data;
        blocks.extend(parity);
        let none = [
            None,
            Some(blocks[1].as_slice()),
            Some(blocks[2].as_slice()),
            Some(blocks[3].as_slice()),
            None,
        ];
        assert_eq!(
            decode_erasures(&none, 4, 1).unwrap_err().code,
            ErrorCode::Format
        );
        let too_many: Vec<Option<&[u8]>> = vec![
            None,
            None,
            Some(&blocks[2]),
            Some(&blocks[3]),
            Some(&blocks[4]),
        ];
        assert_eq!(
            decode_erasures(&too_many, 4, 1).unwrap_err().code,
            ErrorCode::Format
        );
        assert_eq!(
            decode_erasures(&[None; 5], 4, 1).unwrap_err().code,
            ErrorCode::Format
        );
        assert_eq!(
            ErasurePlan::new(4, 2, &[3, 3]).unwrap_err().code,
            ErrorCode::Format
        );
        assert_eq!(
            ErasurePlan::new(4, 2, &[6]).unwrap_err().code,
            ErrorCode::Format
        );
        assert_eq!(
            ErasurePlan::new(3, 2, &[0]).unwrap_err().code,
            ErrorCode::Arg
        );
        assert_eq!(
            encode_parity(&[&[1u8][..], &[2u8, 3u8][..]], 1)
                .unwrap_err()
                .code,
            ErrorCode::Arg
        );
    }

    #[test]
    fn rs_erasure_plan_chunk_helpers_work() {
        let k = 4;
        let r = 2;
        let data = [
            [0x01u8, 0x80, 0x55],
            [0x02, 0x11, 0xaa],
            [0x03, 0x22, 0xf0],
            [0x04, 0x33, 0x0f],
        ];
        let data_refs: Vec<&[u8]> = data.iter().map(|b| &b[..]).collect();
        let parity = encode_parity(&data_refs, r).unwrap();
        let plan = ErasurePlan::new(k, r, &[1, k + 1]).unwrap();
        assert_eq!(plan.available_indices(), &[0, 2, 3, 4]);
        assert_eq!(plan.missing_indices(), &[1, 5]);
        let survivors = [&data[0][..], &data[2][..], &data[3][..], &parity[0][..]];
        let mut out0 = [0u8; 3];
        let mut out1 = [0u8; 3];
        let mut out: [&mut [u8]; 2] = [&mut out0, &mut out1];
        plan.recover_chunk(&survivors, &mut out).unwrap();
        assert_eq!(out0, data[1]);
        assert_eq!(out1, parity[1].as_slice());
        assert_eq!(plan.data_count(), 4);
        assert_eq!(plan.parity_count(), 2);
    }

    #[test]
    fn fec_table_exact_bytes_round_trip() {
        let table = FecTable::new(vec![entry(0, 4, 2, 0, 8, 4112)]).unwrap();
        let bytes = table.encode().unwrap();
        assert_eq!(bytes.len(), 68);
        assert_eq!(&bytes[0..4], &1u32.to_le_bytes());
        assert_eq!(&bytes[4..8], &0u32.to_le_bytes());
        assert_eq!(&bytes[8..10], &4u16.to_le_bytes());
        assert_eq!(&bytes[10..12], &2u16.to_le_bytes());
        assert_eq!(&bytes[12..20], &0u64.to_le_bytes());
        assert_eq!(&bytes[20..28], &8u64.to_le_bytes());
        assert_eq!(&bytes[28..32], &4112u32.to_le_bytes());
        assert_eq!(&bytes[32..36], &[0, 0, 0, 0]);
        assert_eq!(&bytes[36..68], &[0x5a; 32]);
        let decoded = FecTable::decode(&bytes).unwrap();
        assert_eq!(decoded, table);

        let two = sample_table().encode().unwrap();
        assert_eq!(two.len(), 132);
        assert_eq!(&two[0..4], &2u32.to_le_bytes());
        assert_eq!(FecTable::decode(&two).unwrap(), sample_table());
    }

    #[test]
    fn fec_table_decode_rejects_bad_lengths_fields_and_order() {
        let good = FecTable::new(vec![entry(0, 4, 2, 0, 8, 4112)])
            .unwrap()
            .encode()
            .unwrap();

        assert_eq!(
            FecTable::decode(&good[..3]).unwrap_err().code,
            ErrorCode::Format
        );
        assert_eq!(
            FecTable::decode(&good[..67]).unwrap_err().code,
            ErrorCode::Format
        );
        let mut extra = good.clone();
        extra.push(0);
        assert_eq!(
            FecTable::decode(&extra).unwrap_err().code,
            ErrorCode::Format
        );
        let mut zero_count = good.clone();
        zero_count[0..4].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            FecTable::decode(&zero_count).unwrap_err().code,
            ErrorCode::Format
        );

        let mut reserved = good.clone();
        reserved[32] = 1; // entry reserved at overall offset 4+28
        assert_eq!(
            FecTable::decode(&reserved).unwrap_err().code,
            ErrorCode::Format
        );

        for (k, r) in [(3u16, 1u16), (65, 1), (4, 0), (4, 9)] {
            let mut raw = good.clone();
            raw[8..10].copy_from_slice(&k.to_le_bytes());
            raw[10..12].copy_from_slice(&r.to_le_bytes());
            assert_eq!(FecTable::decode(&raw).unwrap_err().code, ErrorCode::Format);
        }
        for block_len in [0u32, 15, MAX_BRICK_STORED + 1] {
            let mut raw = good.clone();
            raw[28..32].copy_from_slice(&block_len.to_le_bytes());
            assert_eq!(FecTable::decode(&raw).unwrap_err().code, ErrorCode::Format);
        }

        let dup = FecTable {
            entries: vec![entry(0, 4, 2, 0, 8, 4112), entry(0, 4, 2, 4, 10, 4144)],
        };
        assert_eq!(dup.validate().unwrap_err().code, ErrorCode::Canon);
        let desc = FecTable {
            entries: vec![entry(2, 4, 2, 0, 8, 4112), entry(1, 4, 2, 4, 10, 4144)],
        };
        assert_eq!(desc.validate().unwrap_err().code, ErrorCode::Canon);
        let empty = FecTable {
            entries: Vec::new(),
        };
        assert_eq!(empty.validate().unwrap_err().code, ErrorCode::Format);

        // Decode must surface E_CANON (not E_FORMAT) for non-increasing IDs.
        for entries in [&dup.entries, &desc.entries] {
            let mut raw = 2u32.to_le_bytes().to_vec();
            for e in entries {
                raw.extend_from_slice(&e.to_bytes().unwrap());
            }
            assert_eq!(FecTable::decode(&raw).unwrap_err().code, ErrorCode::Canon);
        }
    }

    #[test]
    fn fec_table_allows_non_contiguous_increasing_stripe_ids() {
        let table = FecTable::new(vec![
            entry(0, 4, 2, 0, 8, 4128),
            entry(5, 4, 2, 4, 10, 4144),
        ])
        .unwrap();
        let dir = sample_directory();
        assert!(table.validate_directory_layout(13, 12, 1, &dir).is_ok());
    }

    #[test]
    fn fec_table_directory_layout_accepts_canonical_layout() {
        let table = sample_table();
        let dir = sample_directory();
        table
            .validate_directory_layout(13, 12, 1, &dir)
            .expect("canonical layout");
    }

    #[test]
    fn fec_table_directory_layout_rejects_structural_violations() {
        let table = sample_table();
        let base = sample_directory();
        let check_err = |table: &FecTable,
                         total: u64,
                         manifest: u64,
                         count: u32,
                         dir: &[DirectoryEntry],
                         code: ErrorCode| {
            assert_eq!(
                table
                    .validate_directory_layout(total, manifest, count, dir)
                    .unwrap_err()
                    .code,
                code
            );
        };

        // Directory length mismatch.
        check_err(&table, 13, 12, 1, &base[..12], ErrorCode::Format);
        // Manifest not at end / wrong position.
        let mut dir = base.clone();
        dir.push(de(99999, 4096, 0));
        check_err(&table, 14, 12, 1, &dir, ErrorCode::Format);
        // Manifest brick carries PARITY flag (and breaks parity count too).
        let mut dir = base.clone();
        dir[12].flags = BRICK_FLAG_PARITY;
        check_err(&table, 13, 12, 1, &dir, ErrorCode::Format);
        // Unreferenced extra PARITY brick in data region.
        let mut dir = base.clone();
        dir[7].flags = BRICK_FLAG_PARITY;
        check_err(&table, 13, 12, 1, &dir, ErrorCode::Format);
        // Data range points to PARITY brick.
        let mut t = table.clone();
        t.entries[0].data_start_brick = 8;
        check_err(&t, 13, 12, 1, &base, ErrorCode::Format);
        // Data range overlaps another stripe.
        let mut t = table.clone();
        t.entries[1].data_start_brick = 3;
        check_err(&t, 13, 12, 1, &base, ErrorCode::Format);
        // Data range out of bounds.
        let mut t = table.clone();
        t.entries[1].data_start_brick = 5;
        check_err(&t, 13, 12, 1, &base, ErrorCode::Format);
        // Parity start not contiguous in stripe order.
        let mut t = table.clone();
        t.entries[1].parity_start_brick = 11;
        check_err(&t, 13, 12, 1, &base, ErrorCode::Format);
        // Parity range overlaps manifest.
        let mut t = table.clone();
        t.entries[1].parity_start_brick = 11;
        check_err(&t, 13, 12, 1, &base, ErrorCode::Format);
        // Manifest position wrong.
        check_err(&table, 13, 11, 2, &base, ErrorCode::Format);
        // block_len != max data stored_len.
        let mut t = table.clone();
        t.entries[0].block_len = 4160;
        let mut dir = base.clone();
        for d in &mut dir[8..10] {
            d.stored_len = 4160;
        }
        check_err(&t, 13, 12, 1, &dir, ErrorCode::Format);
        // Parity stored_len != block_len.
        let mut dir = base.clone();
        dir[8].stored_len = 4130;
        check_err(&table, 13, 12, 1, &dir, ErrorCode::Format);
        // Parity range points to non-PARITY brick.
        let mut dir = base.clone();
        dir[8].flags = 0;
        check_err(&table, 13, 12, 1, &dir, ErrorCode::Format);
        // Data brick stored_len exceeds block_len.
        let mut dir = base.clone();
        dir[0].stored_len = 4200;
        check_err(&table, 13, 12, 1, &dir, ErrorCode::Format);
        // Directory unknown flags/reserved.
        let mut dir = base.clone();
        dir[0].flags = 0x0002;
        check_err(&table, 13, 12, 1, &dir, ErrorCode::Format);
        let mut dir = base.clone();
        dir[0].reserved = 1;
        check_err(&table, 13, 12, 1, &dir, ErrorCode::Format);
        // Basic bad layout arguments.
        check_err(&table, 0, 0, 0, &[], ErrorCode::Format);
    }

    #[test]
    fn parity_brick_header_contract() {
        let h = parity_brick_header(7, 4096).unwrap();
        assert_eq!(h.brick_index, 7);
        assert_eq!(h.stored_len, 4096);
        assert_eq!(h.flags, BRICK_FLAG_PARITY);
        assert_eq!(h.reserved, 0);
        let mut raw = [0u8; 16];
        h.encode(&mut raw).unwrap();
        assert_eq!(&raw[12..14], &[1, 0]);
        assert_eq!(
            parity_brick_header(7, 15).unwrap_err().code,
            ErrorCode::Format
        );
        assert_eq!(
            parity_brick_header(7, MAX_BRICK_STORED + 1)
                .unwrap_err()
                .code,
            ErrorCode::Format
        );
    }
}
