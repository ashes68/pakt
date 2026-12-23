//! Streaming FEC parity encoder for `pack --fec` (E-M3-04).
//!
//! Data bricks arrive in ascending brick order. Each contiguous segment is cut
//! from its start into `k`-brick stripes; a trailing partial stripe is ignored.
//! Parity bytes are accumulated incrementally as bricks arrive (`r * L` bytes
//! of working memory, where `L` is the maximum payload length seen in the
//! current stripe). Completed stripe payloads are spooled to a private
//! temporary file so only the current stripe stays in memory; the PARITY
//! bricks are appended after all data bricks from that spool.

use crate::fsutil::random_bytes;
use crate::hexutil;
use pakt_crypto::fec::parity_mac;
use pakt_spec::error::{ErrorCode, PaktError};
use pakt_spec::fec::{
    gf_mul, parity_matrix, FecTable, FecTableEntry, FEC_BLOCK_LEN_MAX, FEC_BLOCK_LEN_MIN,
    FEC_DATA_COUNT_MAX, FEC_DATA_COUNT_MIN, FEC_PARITY_COUNT_MAX, FEC_PARITY_COUNT_MIN,
    FEC_TOTAL_COUNT_MAX,
};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use zeroize::Zeroizing;

pub const FEC_DEFAULT_K: u16 = 16;
pub const FEC_DEFAULT_R: u16 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FecParams {
    pub data_count: u16,
    pub parity_count: u16,
}

impl FecParams {
    pub fn new(data_count: u16, parity_count: u16) -> Result<Self, PaktError> {
        let params = Self {
            data_count,
            parity_count,
        };
        params.validate()?;
        Ok(params)
    }

    pub fn validate(&self) -> Result<(), PaktError> {
        let k = usize::from(self.data_count);
        let r = usize::from(self.parity_count);
        if !(FEC_DATA_COUNT_MIN..=FEC_DATA_COUNT_MAX).contains(&k)
            || !(FEC_PARITY_COUNT_MIN..=FEC_PARITY_COUNT_MAX).contains(&r)
            || k + r > FEC_TOTAL_COUNT_MAX
        {
            return Err(PaktError::new(
                ErrorCode::Arg,
                "FEC k must be 4..=64, r must be 1..=8, and k+r must be <= 255",
            ));
        }
        Ok(())
    }
}

#[derive(Debug)]
pub(crate) enum FecWriterError {
    Pakt(PaktError),
    Io(io::Error),
}

impl From<PaktError> for FecWriterError {
    fn from(value: PaktError) -> Self {
        Self::Pakt(value)
    }
}

impl From<io::Error> for FecWriterError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl FecWriterError {
    pub(crate) fn into_stream(self) -> crate::stream::StreamError {
        match self {
            Self::Pakt(err) => crate::stream::StreamError::Pakt(err),
            Self::Io(err) => crate::stream::StreamError::Io(err),
        }
    }
}

struct ParitySpool {
    file: Option<File>,
    path: PathBuf,
}

impl ParitySpool {
    fn create() -> io::Result<Self> {
        let dir = std::env::temp_dir();
        let pid = std::process::id();
        for _ in 0..16 {
            let rnd: [u8; 8] = random_bytes::<8>()
                .map_err(|err| io::Error::other(format!("FEC spool RNG failed: {err}")))?;
            let path = dir.join(format!(".pakt-fec-{pid}-{}.tmp", hexutil::encode(&rnd)));
            match OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(file) => {
                    return Ok(Self {
                        file: Some(file),
                        path,
                    });
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not allocate a unique FEC spool file",
        ))
    }

    fn file_mut(&mut self) -> &mut File {
        self.file.as_mut().expect("FEC spool file is open")
    }
}

impl Drop for ParitySpool {
    fn drop(&mut self) {
        drop(self.file.take());
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Bounded-memory parity encoder for one archive. Segment boundaries are
/// driven by the caller: `observe_data_brick` auto-starts an open segment and
/// `end_segment` discards any trailing partial stripe.
pub(crate) struct FecWriter {
    params: FecParams,
    matrix: Vec<Vec<u8>>,
    mul_table: Vec<u8>,
    dek: Zeroizing<[u8; 32]>,
    segment_open: bool,
    stripe_pos: u16,
    data_start_brick: u64,
    next_stripe_id: u32,
    parity_buffers: Vec<Vec<u8>>,
    entries: Vec<FecTableEntry>,
    spool: Option<ParitySpool>,
}

impl FecWriter {
    pub(crate) fn new(params: FecParams, dek: &[u8; 32]) -> Result<Self, PaktError> {
        params.validate()?;
        let k = usize::from(params.data_count);
        let r = usize::from(params.parity_count);
        let matrix = parity_matrix(k, r)?;
        let mut mul_table = vec![0u8; 256 * 256];
        for (a, row) in mul_table.as_chunks_mut::<256>().0.iter_mut().enumerate() {
            for (b, cell) in row.iter_mut().enumerate() {
                *cell = gf_mul(a as u8, b as u8);
            }
        }
        Ok(Self {
            params,
            matrix,
            mul_table,
            dek: Zeroizing::new(*dek),
            segment_open: false,
            stripe_pos: 0,
            data_start_brick: 0,
            next_stripe_id: 0,
            parity_buffers: (0..r).map(|_| Vec::new()).collect(),
            entries: Vec::new(),
            spool: None,
        })
    }

    /// Account for one encrypted data brick payload in the current segment.
    pub(crate) fn observe_data_brick(
        &mut self,
        brick_index: u64,
        payload: &[u8],
    ) -> Result<(), FecWriterError> {
        if payload.is_empty() || payload.len() > FEC_BLOCK_LEN_MAX as usize {
            return Err(PaktError::new(
                ErrorCode::Format,
                "data brick payload length out of FEC range",
            )
            .into());
        }
        if !self.segment_open {
            self.segment_open = true;
            self.stripe_pos = 0;
            self.data_start_brick = brick_index;
        }
        let k = usize::from(self.params.data_count);
        let r = usize::from(self.params.parity_count);
        if self.stripe_pos == 0 {
            if brick_index != self.data_start_brick {
                self.data_start_brick = brick_index;
            }
            for buf in &mut self.parity_buffers {
                buf.clear();
                buf.resize(payload.len(), 0);
            }
        } else {
            let expected = self
                .data_start_brick
                .checked_add(u64::from(self.stripe_pos))
                .ok_or_else(|| {
                    PaktError::new(ErrorCode::Format, "FEC stripe brick index overflow")
                })?;
            if brick_index != expected {
                return Err(PaktError::new(
                    ErrorCode::Format,
                    "FEC stripe data bricks must be contiguous",
                )
                .into());
            }
            let current_len = self.parity_buffers[0].len();
            if payload.len() > current_len {
                for buf in &mut self.parity_buffers {
                    buf.resize(payload.len(), 0);
                }
            }
        }
        let pos = usize::from(self.stripe_pos);
        for p in 0..r {
            let coeff = self.matrix[p][pos];
            if coeff == 0 {
                continue;
            }
            let row_start = usize::from(coeff) * 256;
            let table_row = &self.mul_table[row_start..row_start + 256];
            let out = &mut self.parity_buffers[p][..payload.len()];
            for (out_byte, &data_byte) in out.iter_mut().zip(payload.iter()) {
                *out_byte ^= table_row[usize::from(data_byte)];
            }
        }
        self.stripe_pos = self
            .stripe_pos
            .checked_add(1)
            .ok_or_else(|| PaktError::new(ErrorCode::Format, "FEC stripe position overflow"))?;
        if usize::from(self.stripe_pos) == k {
            self.finish_stripe()?;
            self.stripe_pos = 0;
        }
        Ok(())
    }

    fn finish_stripe(&mut self) -> Result<(), FecWriterError> {
        let block_len = self.parity_buffers[0].len();
        if block_len < FEC_BLOCK_LEN_MIN as usize || block_len > FEC_BLOCK_LEN_MAX as usize {
            return Err(PaktError::new(
                ErrorCode::Format,
                "FEC stripe block_len is outside [16, 20 MiB]",
            )
            .into());
        }
        let block_len_u32 = u32::try_from(block_len)
            .map_err(|_| PaktError::new(ErrorCode::Format, "FEC block_len overflow"))?;
        let parity_refs: Vec<&[u8]> = self.parity_buffers.iter().map(Vec::as_slice).collect();
        let mac = parity_mac(&self.dek, self.next_stripe_id, &parity_refs)?;
        let entry = FecTableEntry {
            stripe_id: self.next_stripe_id,
            data_count: self.params.data_count,
            parity_count: self.params.parity_count,
            data_start_brick: self.data_start_brick,
            parity_start_brick: 0,
            block_len: block_len_u32,
            parity_mac: mac,
        };
        entry.validate()?;
        if self.spool.is_none() {
            self.spool = Some(ParitySpool::create()?);
        }
        let spool = self.spool.as_mut().expect("FEC spool created");
        for buf in &self.parity_buffers {
            spool.file_mut().write_all(buf)?;
        }
        self.entries.push(entry);
        self.next_stripe_id = self
            .next_stripe_id
            .checked_add(1)
            .ok_or_else(|| PaktError::new(ErrorCode::Format, "FEC stripe_id overflow"))?;
        for buf in &mut self.parity_buffers {
            buf.clear();
        }
        Ok(())
    }

    /// Close the current segment, discarding any incomplete trailing stripe.
    pub(crate) fn end_segment(&mut self) {
        self.segment_open = false;
        self.stripe_pos = 0;
        for buf in &mut self.parity_buffers {
            buf.clear();
        }
    }

    /// Finish the data phase, fill `parity_start_brick` for the final data
    /// brick count `data_bricks`, and validate the complete table.
    pub(crate) fn finish_data(&mut self, data_bricks: u64) -> Result<FecTable, FecWriterError> {
        self.end_segment();
        if self.entries.is_empty() {
            return Err(PaktError::new(
                ErrorCode::Arg,
                "FEC requires at least one complete k-brick stripe",
            )
            .into());
        }
        let r = u64::from(self.params.parity_count);
        for (index, entry) in self.entries.iter_mut().enumerate() {
            let stripe = u64::try_from(index)
                .map_err(|_| PaktError::new(ErrorCode::Format, "FEC stripe index overflow"))?;
            let offset = stripe
                .checked_mul(r)
                .ok_or_else(|| PaktError::new(ErrorCode::Format, "FEC parity offset overflow"))?;
            entry.parity_start_brick = data_bricks.checked_add(offset).ok_or_else(|| {
                PaktError::new(ErrorCode::Format, "FEC parity start brick overflow")
            })?;
            entry.validate()?;
        }
        let table = FecTable::new(self.entries.clone())?;
        if let Some(spool) = self.spool.as_mut() {
            spool.file_mut().seek(SeekFrom::Start(0))?;
        }
        Ok(table)
    }

    /// Read the next PARITY payload (`block_len` bytes) from the spool in
    /// stripe-major, parity-index order.
    pub(crate) fn read_next_parity(&mut self, block_len: usize) -> Result<Vec<u8>, FecWriterError> {
        let spool = self.spool.as_mut().ok_or_else(|| {
            PaktError::new(
                ErrorCode::Format,
                "FEC spool is missing for completed stripes",
            )
        })?;
        let mut buf = vec![0u8; block_len];
        spool.file_mut().read_exact(&mut buf)?;
        Ok(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dek() -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, b) in out.iter_mut().enumerate() {
            *b = i as u8;
        }
        out
    }

    #[test]
    fn incremental_parity_matches_one_shot_padded_rs() {
        let params = FecParams::new(4, 2).unwrap();
        let mut writer = FecWriter::new(params, &dek()).unwrap();
        let payloads: Vec<Vec<u8>> = vec![
            (0..20u8).collect(),
            (100..132u8).collect(),
            (7..31u8).collect(),
            (200..240u8).collect(),
        ];
        for (i, payload) in payloads.iter().enumerate() {
            writer.observe_data_brick(i as u64, payload).unwrap();
        }
        let table = writer.finish_data(4).unwrap();
        assert_eq!(table.entries.len(), 1);
        let entry = table.entries[0];
        assert_eq!(entry.stripe_id, 0);
        assert_eq!(entry.data_start_brick, 0);
        assert_eq!(entry.parity_start_brick, 4);
        assert_eq!(entry.block_len, 40);
        let mut padded: Vec<Vec<u8>> = payloads
            .iter()
            .map(|p| {
                let mut block = p.clone();
                block.resize(40, 0);
                block
            })
            .collect();
        let refs: Vec<&[u8]> = padded.iter().map(Vec::as_slice).collect();
        let expected = pakt_spec::fec::encode_parity(&refs, 2).unwrap();
        let p0 = writer.read_next_parity(40).unwrap();
        let p1 = writer.read_next_parity(40).unwrap();
        assert_eq!(p0, expected[0]);
        assert_eq!(p1, expected[1]);
        assert_eq!(
            entry.parity_mac,
            parity_mac(&dek(), 0, &[&p0, &p1]).unwrap()
        );
        padded.clear();
    }

    #[test]
    fn segments_reset_stripes_and_discard_partial_tails() {
        let params = FecParams::new(4, 1).unwrap();
        let mut writer = FecWriter::new(params, &dek()).unwrap();
        // Segment 1: 6 bricks -> 1 stripe (0..4) and 2 uncovered tail bricks.
        for i in 0..6u64 {
            writer
                .observe_data_brick(i, &[(i as u8).wrapping_add(1); 16])
                .unwrap();
        }
        writer.end_segment();
        // Segment 2: 4 bricks starting at 6 -> stripe_id 1.
        for i in 6..10u64 {
            writer
                .observe_data_brick(i, &[(i as u8).wrapping_add(1); 24])
                .unwrap();
        }
        let table = writer.finish_data(10).unwrap();
        assert_eq!(table.entries.len(), 2);
        assert_eq!(table.entries[0].data_start_brick, 0);
        assert_eq!(table.entries[0].parity_start_brick, 10);
        assert_eq!(table.entries[0].block_len, 16);
        assert_eq!(table.entries[1].stripe_id, 1);
        assert_eq!(table.entries[1].data_start_brick, 6);
        assert_eq!(table.entries[1].parity_start_brick, 11);
        assert_eq!(table.entries[1].block_len, 24);
        let _ = writer.read_next_parity(16).unwrap();
        let _ = writer.read_next_parity(24).unwrap();
    }
}
