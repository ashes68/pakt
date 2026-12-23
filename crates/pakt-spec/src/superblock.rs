//! Superblock 512 B codec, structural validation, and trailing dual-copy selection.
//!
//! Field offsets follow PAKT-1 spec v0.7 §4.2 and M0 v0.4 §2.7.
//! This module is pure byte/layout logic: CRC32C is verified, while BLAKE3
//! hashes, Merkle roots and `sb_mac` are opaque fields until later milestones.

use crate::consts::{
    BRICK_DIR_ENTRY_LEN, FILE_MAGIC, FORMAT_VERSION, KEYSLOT_FIXED_LEN, KEY_SLOT_REGION_MAX,
    MAX_FRAME_RAW, PAD_UNITS, SUITE_ID_XCHACHA20_POLY1305, SUPERBLOCK_CRC_COVERED_LEN,
    SUPERBLOCK_CRC_OFFSET, SUPERBLOCK_LEN, SUPERBLOCK_RESERVED_OFFSET, SUPERBLOCK_TAIL_LEN,
    SUPERBLOCK_TRAILER_MAGIC, SUPERBLOCK_TRAILER_OFFSET,
};
use crate::crc32c::crc32c;
use crate::error::{ErrorCode, PaktError};
use crate::fec::{FEC_TABLE_ENTRY_LEN, FEC_TABLE_HEADER_LEN};

pub const SB_FLAG_SIGNED: u32 = 0x0000_0001;
pub const SB_FLAG_FEC: u32 = 0x0000_0002;
pub const SB_FLAG_PLAINTEXT: u32 = 0x0000_0008;
const SB_KNOWN_FLAGS: u32 = SB_FLAG_SIGNED | SB_FLAG_FEC | SB_FLAG_PLAINTEXT;
const SB_RESERVED1_OFFSET: usize = 106;
const SB_RESERVED1_END: usize = 108;
const SB_MERKLE_OFFSET: usize = 56;
const SB_SB_MAC_OFFSET: usize = 240;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Superblock {
    pub format_version: u16,
    pub suite_id: u16,
    pub flags: u32,
    pub total_bricks: u64,
    pub manifest_brick: u64,
    pub manifest_brick_count: u32,
    pub pad_unit: u32,
    pub prev_superblock: u64,
    pub generation: u64,
    pub merkle_root: [u8; 32],
    pub brick_dir_offset: u64,
    pub key_slots_offset: u64,
    pub key_slot_count: u16,
    pub max_decoder_mem_kib: u32,
    pub max_frame_raw: u32,
    pub fec_table_offset: u64,
    pub fec_table_len: u32,
    pub signature_offset: u64,
    pub signature_len: u32,
    pub sb_crc32c: u32,
    pub brick_dir_hash: [u8; 32],
    pub fec_table_hash: [u8; 32],
    pub key_slots_hash: [u8; 32],
    pub sb_mac: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelectedSuperblock {
    pub superblock: Superblock,
    pub used_mirror: bool,
}

fn format_err(msg: &'static str) -> PaktError {
    PaktError::new(ErrorCode::Format, msg)
}

fn flag_err(msg: &'static str) -> PaktError {
    PaktError::new(ErrorCode::FlagUnknown, msg)
}

fn rd_u16(input: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([input[off], input[off + 1]])
}

fn rd_u32(input: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([input[off], input[off + 1], input[off + 2], input[off + 3]])
}

fn rd_u64(input: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        input[off],
        input[off + 1],
        input[off + 2],
        input[off + 3],
        input[off + 4],
        input[off + 5],
        input[off + 6],
        input[off + 7],
    ])
}

fn rd_arr32(input: &[u8], off: usize) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&input[off..off + 32]);
    out
}

fn wr_u16(out: &mut [u8; SUPERBLOCK_LEN], off: usize, value: u16) {
    out[off..off + 2].copy_from_slice(&value.to_le_bytes());
}

fn wr_u32(out: &mut [u8; SUPERBLOCK_LEN], off: usize, value: u32) {
    out[off..off + 4].copy_from_slice(&value.to_le_bytes());
}

fn wr_u64(out: &mut [u8; SUPERBLOCK_LEN], off: usize, value: u64) {
    out[off..off + 8].copy_from_slice(&value.to_le_bytes());
}

impl Superblock {
    /// Structural validation independent of file length and cryptographic MACs.
    pub fn validate(&self) -> Result<(), PaktError> {
        if self.format_version != FORMAT_VERSION {
            return Err(PaktError::new(
                ErrorCode::Version,
                "unsupported format_version",
            ));
        }
        if self.suite_id != SUITE_ID_XCHACHA20_POLY1305 {
            // Suite 2 is defined by the format but not implemented in M0.
            return Err(PaktError::new(
                ErrorCode::SuiteUnsupported,
                "unsupported suite_id in M0",
            ));
        }
        if self.flags & !SB_KNOWN_FLAGS != 0 {
            return Err(flag_err("unknown or cancelled superblock flag bits"));
        }

        let signed = self.flags & SB_FLAG_SIGNED != 0;
        let has_fec = self.flags & SB_FLAG_FEC != 0;
        if signed != (self.signature_offset != 0) {
            return Err(format_err("flags.bit0 must equal (signature_offset != 0)"));
        }
        if has_fec != (self.fec_table_offset != 0) {
            return Err(format_err("flags.bit1 must equal (fec_table_offset != 0)"));
        }
        if !signed && self.signature_len != 0 {
            return Err(format_err("signature_len must be 0 without signature"));
        }
        if signed && self.signature_len == 0 {
            return Err(format_err("signature_len must be non-zero when signed"));
        }
        if !has_fec {
            if self.fec_table_len != 0 {
                return Err(format_err("fec_table_len must be 0 without FEC"));
            }
        } else {
            let header_len = FEC_TABLE_HEADER_LEN as u32;
            let entry_len = FEC_TABLE_ENTRY_LEN as u32;
            if self.fec_table_len < header_len + entry_len
                || !(self.fec_table_len - header_len).is_multiple_of(entry_len)
            {
                return Err(format_err(
                    "fec_table_len must equal 4 + 64 * N with N >= 1",
                ));
            }
        }

        if !PAD_UNITS.contains(&self.pad_unit) {
            return Err(format_err("pad_unit is not a legal value"));
        }
        if self.max_frame_raw == 0 || self.max_frame_raw > MAX_FRAME_RAW {
            return Err(format_err("max_frame_raw out of range"));
        }
        if self.max_decoder_mem_kib == 0 {
            return Err(format_err("max_decoder_mem_kib must be non-zero"));
        }
        if self.total_bricks == 0 {
            return Err(format_err("total_bricks must be at least 1"));
        }
        if self.manifest_brick_count == 0 {
            return Err(format_err("manifest_brick_count must be at least 1"));
        }
        if self.key_slot_count == 0 {
            return Err(format_err("key_slot_count must be at least 1"));
        }
        if self.generation == 0 {
            return Err(format_err("generation must be at least 1"));
        }
        let manifest_end = self
            .manifest_brick
            .checked_add(self.manifest_brick_count as u64)
            .ok_or_else(|| format_err("manifest brick range overflow"))?;
        if manifest_end > self.total_bricks {
            return Err(format_err("manifest bricks exceed total_bricks"));
        }
        if self.generation == 1 {
            if self.prev_superblock != 0 {
                return Err(format_err("generation 1 requires prev_superblock = 0"));
            }
        } else {
            if self.prev_superblock == 0 {
                return Err(format_err("generation > 1 requires prev_superblock != 0"));
            }
            let prev_end = self
                .prev_superblock
                .checked_add(SUPERBLOCK_TAIL_LEN as u64)
                .ok_or_else(|| format_err("prev_superblock range overflow"))?;
            if prev_end > self.brick_dir_offset {
                return Err(format_err(
                    "prev_superblock + 1024 must not exceed brick_dir_offset",
                ));
            }
        }
        Ok(())
    }

    /// Encode to 512 B; `sb_crc32c` is always recomputed over bytes `0..140`.
    pub fn to_bytes(&self) -> Result<[u8; SUPERBLOCK_LEN], PaktError> {
        self.validate()?;
        let mut out = [0u8; SUPERBLOCK_LEN];
        out[0..8].copy_from_slice(&FILE_MAGIC);
        wr_u16(&mut out, 8, self.format_version);
        wr_u16(&mut out, 10, self.suite_id);
        wr_u32(&mut out, 12, self.flags);
        wr_u64(&mut out, 16, self.total_bricks);
        wr_u64(&mut out, 24, self.manifest_brick);
        wr_u32(&mut out, 32, self.manifest_brick_count);
        wr_u32(&mut out, 36, self.pad_unit);
        wr_u64(&mut out, 40, self.prev_superblock);
        wr_u64(&mut out, 48, self.generation);
        out[SB_MERKLE_OFFSET..SB_MERKLE_OFFSET + 32].copy_from_slice(&self.merkle_root);
        wr_u64(&mut out, 88, self.brick_dir_offset);
        wr_u64(&mut out, 96, self.key_slots_offset);
        wr_u16(&mut out, 104, self.key_slot_count);
        // reserved1 at 106..108 remains zero
        wr_u32(&mut out, 108, self.max_decoder_mem_kib);
        wr_u32(&mut out, 112, self.max_frame_raw);
        wr_u64(&mut out, 116, self.fec_table_offset);
        wr_u32(&mut out, 124, self.fec_table_len);
        wr_u64(&mut out, 128, self.signature_offset);
        wr_u32(&mut out, 136, self.signature_len);
        // CRC field at 140..144 is written below.
        out[144..176].copy_from_slice(&self.brick_dir_hash);
        out[176..208].copy_from_slice(&self.fec_table_hash);
        out[208..240].copy_from_slice(&self.key_slots_hash);
        out[SB_SB_MAC_OFFSET..SB_SB_MAC_OFFSET + 32].copy_from_slice(&self.sb_mac);
        // reserved 272..504 remains zero
        out[SUPERBLOCK_TRAILER_OFFSET..SUPERBLOCK_LEN].copy_from_slice(&SUPERBLOCK_TRAILER_MAGIC);
        let crc = crc32c(&out[..SUPERBLOCK_CRC_COVERED_LEN]);
        out[SUPERBLOCK_CRC_OFFSET..SUPERBLOCK_CRC_OFFSET + 4].copy_from_slice(&crc.to_le_bytes());
        Ok(out)
    }

    /// Parse and structurally validate exactly 512 B.
    pub fn from_bytes(input: &[u8]) -> Result<Self, PaktError> {
        if input.len() < SUPERBLOCK_LEN {
            return Err(PaktError::new(ErrorCode::Truncated, "superblock truncated"));
        }
        if input.len() > SUPERBLOCK_LEN {
            return Err(format_err("superblock input must be exactly 512 bytes"));
        }
        if input[0..8] != FILE_MAGIC {
            return Err(PaktError::new(
                ErrorCode::Magic,
                "superblock leading magic mismatch",
            ));
        }
        if input[SUPERBLOCK_TRAILER_OFFSET..SUPERBLOCK_LEN] != SUPERBLOCK_TRAILER_MAGIC {
            return Err(PaktError::new(
                ErrorCode::Magic,
                "superblock trailer magic mismatch",
            ));
        }
        let stored_crc = rd_u32(input, SUPERBLOCK_CRC_OFFSET);
        if stored_crc != crc32c(&input[..SUPERBLOCK_CRC_COVERED_LEN]) {
            return Err(format_err("superblock CRC32C mismatch"));
        }
        if input[SB_RESERVED1_OFFSET..SB_RESERVED1_END]
            .iter()
            .any(|&b| b != 0)
        {
            return Err(flag_err("superblock reserved1 must be zero"));
        }
        if input[SUPERBLOCK_RESERVED_OFFSET..SUPERBLOCK_TRAILER_OFFSET]
            .iter()
            .any(|&b| b != 0)
        {
            return Err(flag_err("superblock reserved area must be zero"));
        }

        let sb = Self {
            format_version: rd_u16(input, 8),
            suite_id: rd_u16(input, 10),
            flags: rd_u32(input, 12),
            total_bricks: rd_u64(input, 16),
            manifest_brick: rd_u64(input, 24),
            manifest_brick_count: rd_u32(input, 32),
            pad_unit: rd_u32(input, 36),
            prev_superblock: rd_u64(input, 40),
            generation: rd_u64(input, 48),
            merkle_root: rd_arr32(input, SB_MERKLE_OFFSET),
            brick_dir_offset: rd_u64(input, 88),
            key_slots_offset: rd_u64(input, 96),
            key_slot_count: rd_u16(input, 104),
            max_decoder_mem_kib: rd_u32(input, 108),
            max_frame_raw: rd_u32(input, 112),
            fec_table_offset: rd_u64(input, 116),
            fec_table_len: rd_u32(input, 124),
            signature_offset: rd_u64(input, 128),
            signature_len: rd_u32(input, 136),
            sb_crc32c: stored_crc,
            brick_dir_hash: rd_arr32(input, 144),
            fec_table_hash: rd_arr32(input, 176),
            key_slots_hash: rd_arr32(input, 208),
            sb_mac: rd_arr32(input, SB_SB_MAC_OFFSET),
        };
        sb.validate()?;
        Ok(sb)
    }

    /// Validate segment layout equalities from spec v0.7 §4.10 item 3.
    /// `key_slots_bytes` is the byte length of the KeySlot region.
    pub fn validate_offsets(&self, file_len: u64, key_slots_bytes: u64) -> Result<(), PaktError> {
        self.validate()?;
        if file_len < SUPERBLOCK_TAIL_LEN as u64 {
            return Err(PaktError::new(
                ErrorCode::Truncated,
                "file shorter than trailing superblock pair",
            ));
        }
        let superblock_offset = file_len - SUPERBLOCK_TAIL_LEN as u64;
        let dir_len = self
            .total_bricks
            .checked_mul(BRICK_DIR_ENTRY_LEN as u64)
            .ok_or_else(|| format_err("brick directory size overflow"))?;
        let dir_end = self
            .brick_dir_offset
            .checked_add(dir_len)
            .ok_or_else(|| format_err("brick directory end overflow"))?;
        let has_fec = self.flags & SB_FLAG_FEC != 0;
        let after_dir = if has_fec {
            self.fec_table_offset
        } else {
            self.key_slots_offset
        };
        if dir_end != after_dir {
            return Err(format_err(
                "brick directory must abut FEC table or KeySlot region",
            ));
        }
        if has_fec {
            let fec_end = self
                .fec_table_offset
                .checked_add(self.fec_table_len as u64)
                .ok_or_else(|| format_err("FEC table end overflow"))?;
            if fec_end != self.key_slots_offset {
                return Err(format_err("FEC table must abut KeySlot region"));
            }
        }
        if key_slots_bytes > KEY_SLOT_REGION_MAX as u64 {
            return Err(format_err("KeySlot region exceeds 64 KiB"));
        }
        let min_slots_bytes = (self.key_slot_count as u64)
            .checked_mul(KEYSLOT_FIXED_LEN as u64)
            .ok_or_else(|| format_err("minimum KeySlot bytes overflow"))?;
        if min_slots_bytes > key_slots_bytes {
            return Err(format_err(
                "KeySlot region too small for key_slot_count slots",
            ));
        }
        let after_slots = self
            .key_slots_offset
            .checked_add(key_slots_bytes)
            .ok_or_else(|| format_err("KeySlot region end overflow"))?;
        let signed = self.flags & SB_FLAG_SIGNED != 0;
        let expected_slots_end = if signed {
            self.signature_offset
        } else {
            superblock_offset
        };
        if after_slots != expected_slots_end {
            return Err(format_err(
                "KeySlot region must abut signature block or superblock pair",
            ));
        }
        if signed {
            let signature_end = self
                .signature_offset
                .checked_add(self.signature_len as u64)
                .ok_or_else(|| format_err("signature block end overflow"))?;
            if signature_end != superblock_offset {
                return Err(format_err(
                    "signature block must abut trailing superblock pair",
                ));
            }
        }
        Ok(())
    }
}

fn check_copy(bytes: &[u8]) -> Result<(), PaktError> {
    if bytes.len() != SUPERBLOCK_LEN {
        return Err(PaktError::new(
            ErrorCode::Truncated,
            "superblock copy truncated",
        ));
    }
    if bytes[SUPERBLOCK_TRAILER_OFFSET..SUPERBLOCK_LEN] != SUPERBLOCK_TRAILER_MAGIC {
        return Err(PaktError::new(
            ErrorCode::Magic,
            "superblock trailer magic mismatch",
        ));
    }
    let stored_crc = rd_u32(bytes, SUPERBLOCK_CRC_OFFSET);
    if stored_crc != crc32c(&bytes[..SUPERBLOCK_CRC_COVERED_LEN]) {
        return Err(format_err("superblock CRC32C mismatch"));
    }
    Ok(())
}

/// Select the valid copy from the trailing 1024 B (primary then mirror).
///
/// Rules (spec v0.7 §4.2):
/// - both copies pass trailer+CRC and are identical -> use primary;
/// - only one passes -> use that copy (`used_mirror` records which);
/// - both pass but differ -> `E_FORMAT`;
/// - neither passes -> `E_MAGIC` if either failed trailer magic, else `E_FORMAT`.
///
/// After selection the chosen copy receives full structural validation via
/// `Superblock::from_bytes`.
pub fn select_from_tail(tail: &[u8]) -> Result<SelectedSuperblock, PaktError> {
    if tail.len() < SUPERBLOCK_TAIL_LEN {
        return Err(PaktError::new(
            ErrorCode::Truncated,
            "trailing superblock pair truncated",
        ));
    }
    if tail.len() > SUPERBLOCK_TAIL_LEN {
        return Err(format_err("tail input must be exactly 1024 bytes"));
    }
    let primary = &tail[..SUPERBLOCK_LEN];
    let mirror = &tail[SUPERBLOCK_LEN..SUPERBLOCK_TAIL_LEN];
    let primary_check = check_copy(primary);
    let mirror_check = check_copy(mirror);

    let (chosen, used_mirror) = match (primary_check, mirror_check) {
        (Ok(()), Ok(())) => {
            if primary == mirror {
                (primary, false)
            } else {
                return Err(format_err("both superblock copies are valid but differ"));
            }
        }
        (Ok(()), Err(_)) => (primary, false),
        (Err(_), Ok(())) => (mirror, true),
        (Err(p_err), Err(m_err)) => {
            if p_err.code == ErrorCode::Magic || m_err.code == ErrorCode::Magic {
                return Err(PaktError::new(
                    ErrorCode::Magic,
                    "both superblock copies failed magic check",
                ));
            }
            return Err(format_err("both superblock copies failed CRC check"));
        }
    };
    let superblock = Superblock::from_bytes(chosen)?;
    Ok(SelectedSuperblock {
        superblock,
        used_mirror,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m0_plain_superblock() -> Superblock {
        Superblock {
            format_version: 1,
            suite_id: 1,
            flags: SB_FLAG_PLAINTEXT,
            total_bricks: 2,
            manifest_brick: 1,
            manifest_brick_count: 1,
            pad_unit: 4096,
            prev_superblock: 0,
            generation: 1,
            merkle_root: [0x11; 32],
            brick_dir_offset: 8256,
            key_slots_offset: 8288,
            key_slot_count: 1,
            max_decoder_mem_kib: 24576,
            max_frame_raw: 8_388_608,
            fec_table_offset: 0,
            fec_table_len: 0,
            signature_offset: 0,
            signature_len: 0,
            sb_crc32c: 0,
            brick_dir_hash: [0x22; 32],
            fec_table_hash: [0; 32],
            key_slots_hash: [0x33; 32],
            sb_mac: [0x44; 32],
        }
    }

    fn valid_bytes(sb: &Superblock) -> [u8; SUPERBLOCK_LEN] {
        sb.to_bytes().expect("encode superblock")
    }

    fn tail_with(sb_bytes: &[u8; SUPERBLOCK_LEN]) -> [u8; SUPERBLOCK_TAIL_LEN] {
        let mut tail = [0u8; SUPERBLOCK_TAIL_LEN];
        tail[..SUPERBLOCK_LEN].copy_from_slice(sb_bytes);
        tail[SUPERBLOCK_LEN..].copy_from_slice(sb_bytes);
        tail
    }

    fn recalc_crc(raw: &mut [u8; SUPERBLOCK_LEN]) {
        let crc = crc32c(&raw[..SUPERBLOCK_CRC_COVERED_LEN]);
        raw[SUPERBLOCK_CRC_OFFSET..SUPERBLOCK_CRC_OFFSET + 4].copy_from_slice(&crc.to_le_bytes());
    }

    #[test]
    fn superblock_512b_field_offsets_and_round_trip() {
        let sb = m0_plain_superblock();
        let bytes = valid_bytes(&sb);
        assert_eq!(bytes.len(), 512);
        assert_eq!(&bytes[0..8], b"PAKTARCH");
        assert_eq!(&bytes[8..10], &[1, 0]);
        assert_eq!(&bytes[10..12], &[1, 0]);
        assert_eq!(&bytes[12..16], &SB_FLAG_PLAINTEXT.to_le_bytes());
        assert_eq!(&bytes[16..24], &2u64.to_le_bytes());
        assert_eq!(&bytes[24..32], &1u64.to_le_bytes());
        assert_eq!(&bytes[32..36], &1u32.to_le_bytes());
        assert_eq!(&bytes[36..40], &4096u32.to_le_bytes());
        assert_eq!(&bytes[40..48], &0u64.to_le_bytes());
        assert_eq!(&bytes[48..56], &1u64.to_le_bytes());
        assert_eq!(&bytes[56..88], &[0x11; 32]);
        assert_eq!(&bytes[88..96], &8256u64.to_le_bytes());
        assert_eq!(&bytes[96..104], &8288u64.to_le_bytes());
        assert_eq!(&bytes[104..106], &1u16.to_le_bytes());
        assert_eq!(&bytes[106..108], &[0, 0]);
        assert_eq!(&bytes[108..112], &24576u32.to_le_bytes());
        assert_eq!(&bytes[112..116], &8_388_608u32.to_le_bytes());
        assert_eq!(&bytes[116..140], &[0u8; 24]);
        assert_eq!(&bytes[140..144], &crc32c(&bytes[..140]).to_le_bytes());
        assert_eq!(&bytes[144..176], &[0x22; 32]);
        assert_eq!(&bytes[176..208], &[0u8; 32]);
        assert_eq!(&bytes[208..240], &[0x33; 32]);
        assert_eq!(&bytes[240..272], &[0x44; 32]);
        assert!(bytes[272..504].iter().all(|&b| b == 0));
        assert_eq!(&bytes[504..512], b"PAKTSB01");

        let decoded = Superblock::from_bytes(&bytes).expect("decode superblock");
        assert_eq!(decoded.sb_crc32c, crc32c(&bytes[..140]));
        assert_eq!(decoded.to_bytes().unwrap(), bytes);

        let mut expected = sb;
        expected.sb_crc32c = crc32c(&bytes[..140]);
        assert_eq!(decoded, expected);
    }

    #[test]
    fn crc_covers_only_first_140_bytes() {
        let bytes = valid_bytes(&m0_plain_superblock());
        let mut changed_after_crc = bytes;
        changed_after_crc[150] ^= 0x01; // inside brick_dir_hash, outside CRC coverage
        let decoded = Superblock::from_bytes(&changed_after_crc).expect("CRC still valid");
        assert_ne!(decoded.brick_dir_hash, [0x22; 32]);

        let mut changed_in_crc = bytes;
        changed_in_crc[100] ^= 0x01; // offset is covered by CRC, CRC not updated
        assert_eq!(
            Superblock::from_bytes(&changed_in_crc).unwrap_err().code,
            ErrorCode::Format
        );
    }

    #[test]
    fn select_from_tail_all_valid_and_single_copy_faults() {
        let sb = m0_plain_superblock();
        let bytes = valid_bytes(&sb);
        let tail = tail_with(&bytes);

        let selected = select_from_tail(&tail).expect("identical copies");
        assert!(!selected.used_mirror);
        assert_eq!(selected.superblock, Superblock::from_bytes(&bytes).unwrap());

        // Primary damaged inside CRC coverage -> mirror heals.
        let mut primary_bad = tail;
        primary_bad[100] ^= 0x01;
        let selected = select_from_tail(&primary_bad).expect("mirror heals");
        assert!(selected.used_mirror);
        assert_eq!(selected.superblock, Superblock::from_bytes(&bytes).unwrap());

        // Mirror damaged inside CRC coverage -> primary used.
        let mut mirror_bad = tail;
        mirror_bad[SUPERBLOCK_LEN + 100] ^= 0x01;
        let selected = select_from_tail(&mirror_bad).expect("primary heals");
        assert!(!selected.used_mirror);

        // Single copy damaged in trailer magic -> other copy heals.
        let mut trailer_bad = tail;
        trailer_bad[SUPERBLOCK_LEN + 504] ^= 0x01;
        let selected = select_from_tail(&trailer_bad).expect("primary heals magic");
        assert!(!selected.used_mirror);
    }

    #[test]
    fn select_from_tail_rejects_divergent_valid_copies() {
        let bytes = valid_bytes(&m0_plain_superblock());
        let mut tail = tail_with(&bytes);
        // Outside CRC coverage, so both copies still pass trailer+CRC but differ.
        tail[SUPERBLOCK_LEN + 300] ^= 0x01;
        assert_eq!(select_from_tail(&tail).unwrap_err().code, ErrorCode::Format);
    }

    #[test]
    fn select_from_tail_reports_both_invalid_reasons() {
        let bytes = valid_bytes(&m0_plain_superblock());
        let tail = tail_with(&bytes);

        // Both copies flip same byte inside CRC coverage -> both CRC fail.
        let mut both_crc = tail;
        both_crc[100] ^= 0x01;
        both_crc[SUPERBLOCK_LEN + 100] ^= 0x01;
        assert_eq!(
            select_from_tail(&both_crc).unwrap_err().code,
            ErrorCode::Format
        );

        // Both copies flip same trailer magic byte -> both magic fail.
        let mut both_magic = tail;
        both_magic[504] ^= 0x01;
        both_magic[SUPERBLOCK_LEN + 504] ^= 0x01;
        assert_eq!(
            select_from_tail(&both_magic).unwrap_err().code,
            ErrorCode::Magic
        );

        // Mixed failures: primary trailer bad, mirror CRC bad -> magic wins.
        let mut mixed = tail;
        mixed[504] ^= 0x01;
        mixed[SUPERBLOCK_LEN + 100] ^= 0x01;
        assert_eq!(select_from_tail(&mixed).unwrap_err().code, ErrorCode::Magic);

        // Too-short tail.
        assert_eq!(
            select_from_tail(&tail[..1023]).unwrap_err().code,
            ErrorCode::Truncated
        );
    }

    #[test]
    fn identical_reserved_corruption_survives_selection_then_flag_unknown() {
        let bytes = valid_bytes(&m0_plain_superblock());
        let mut raw = bytes;
        raw[300] = 1; // reserved area; not covered by CRC
        let tail = tail_with(&raw);
        assert_eq!(
            select_from_tail(&tail).unwrap_err().code,
            ErrorCode::FlagUnknown
        );
    }

    #[test]
    fn structural_validation_rejects_bad_fields() {
        let bytes = valid_bytes(&m0_plain_superblock());

        // from_bytes error paths with valid CRC where needed.
        let mut raw = bytes;
        raw[0] ^= 1; // leading magic
        assert_eq!(
            Superblock::from_bytes(&raw).unwrap_err().code,
            ErrorCode::Magic
        );

        let mut raw = bytes;
        raw[504] ^= 1; // trailer magic
        assert_eq!(
            Superblock::from_bytes(&raw).unwrap_err().code,
            ErrorCode::Magic
        );

        assert_eq!(
            Superblock::from_bytes(&bytes[..511]).unwrap_err().code,
            ErrorCode::Truncated
        );
        let mut too_long = [0u8; 513];
        too_long[..512].copy_from_slice(&bytes);
        assert_eq!(
            Superblock::from_bytes(&too_long).unwrap_err().code,
            ErrorCode::Format
        );

        // Version: valid CRC, unsupported version.
        let mut raw = bytes;
        raw[8..10].copy_from_slice(&2u16.to_le_bytes());
        recalc_crc(&mut raw);
        assert_eq!(
            Superblock::from_bytes(&raw).unwrap_err().code,
            ErrorCode::Version
        );

        // Suite 2 is defined but unsupported in M0; unknown suite also unsupported.
        for suite in [2u16, 99] {
            let mut raw = bytes;
            raw[10..12].copy_from_slice(&suite.to_le_bytes());
            recalc_crc(&mut raw);
            assert_eq!(
                Superblock::from_bytes(&raw).unwrap_err().code,
                ErrorCode::SuiteUnsupported
            );
        }

        // bit2 cancelled / bits4+ unknown.
        for bad_flags in [SB_FLAG_PLAINTEXT | 0x04, SB_FLAG_PLAINTEXT | 0x10] {
            let mut raw = bytes;
            raw[12..16].copy_from_slice(&bad_flags.to_le_bytes());
            recalc_crc(&mut raw);
            assert_eq!(
                Superblock::from_bytes(&raw).unwrap_err().code,
                ErrorCode::FlagUnknown
            );
        }

        // bit0 set without signature_offset.
        let mut raw = bytes;
        raw[12..16].copy_from_slice(&(SB_FLAG_PLAINTEXT | SB_FLAG_SIGNED).to_le_bytes());
        recalc_crc(&mut raw);
        assert_eq!(
            Superblock::from_bytes(&raw).unwrap_err().code,
            ErrorCode::Format
        );

        // reserved1 non-zero.
        let mut raw = bytes;
        raw[106] = 1;
        recalc_crc(&mut raw);
        assert_eq!(
            Superblock::from_bytes(&raw).unwrap_err().code,
            ErrorCode::FlagUnknown
        );

        // reserved area non-zero.
        let mut raw = bytes;
        raw[272] = 1;
        assert_eq!(
            Superblock::from_bytes(&raw).unwrap_err().code,
            ErrorCode::FlagUnknown
        );

        // Illegal pad_unit.
        let mut raw = bytes;
        raw[36..40].copy_from_slice(&3000u32.to_le_bytes());
        recalc_crc(&mut raw);
        assert_eq!(
            Superblock::from_bytes(&raw).unwrap_err().code,
            ErrorCode::Format
        );

        // manifest range exceeds total_bricks.
        let mut raw = bytes;
        raw[24..32].copy_from_slice(&2u64.to_le_bytes());
        recalc_crc(&mut raw);
        assert_eq!(
            Superblock::from_bytes(&raw).unwrap_err().code,
            ErrorCode::Format
        );

        // generation 1 with prev_superblock != 0.
        let mut raw = bytes;
        raw[40..48].copy_from_slice(&1u64.to_le_bytes());
        recalc_crc(&mut raw);
        assert_eq!(
            Superblock::from_bytes(&raw).unwrap_err().code,
            ErrorCode::Format
        );

        // generation 2 with prev_superblock == 0.
        let mut raw = bytes;
        raw[48..56].copy_from_slice(&2u64.to_le_bytes());
        recalc_crc(&mut raw);
        assert_eq!(
            Superblock::from_bytes(&raw).unwrap_err().code,
            ErrorCode::Format
        );

        // generation 2 with prev + 1024 > brick_dir_offset.
        let mut raw = bytes;
        raw[40..48].copy_from_slice(&8256u64.to_le_bytes());
        raw[48..56].copy_from_slice(&2u64.to_le_bytes());
        recalc_crc(&mut raw);
        assert_eq!(
            Superblock::from_bytes(&raw).unwrap_err().code,
            ErrorCode::Format
        );
    }

    #[test]
    fn validate_offsets_checks_m0_segment_equalities() {
        let sb = m0_plain_superblock();
        assert!(sb.validate_offsets(9375, 63).is_ok());
        assert_eq!(
            sb.validate_offsets(9376, 63).unwrap_err().code,
            ErrorCode::Format
        );
        assert_eq!(
            sb.validate_offsets(9375, 64).unwrap_err().code,
            ErrorCode::Format
        );
        assert_eq!(
            sb.validate_offsets(1023, 63).unwrap_err().code,
            ErrorCode::Truncated
        );
        assert_eq!(
            sb.validate_offsets(9375, 65_537).unwrap_err().code,
            ErrorCode::Format
        );
    }

    #[test]
    fn validate_offsets_with_fec_and_signature_branches() {
        let mut sb = m0_plain_superblock();
        sb.flags = SB_FLAG_PLAINTEXT | SB_FLAG_FEC | SB_FLAG_SIGNED;
        sb.fec_table_offset = 8288;
        sb.fec_table_len = 68;
        sb.key_slots_offset = 8356;
        sb.signature_offset = 8419;
        sb.signature_len = 100;
        // after slots = 8356 + 63 = 8419 = signature_offset;
        // signature end = 8419 + 100 = 8519 = file_len - 1024 -> file_len 9543.
        assert!(sb.validate_offsets(9543, 63).is_ok());

        sb.signature_len = 99;
        assert_eq!(
            sb.validate_offsets(9543, 63).unwrap_err().code,
            ErrorCode::Format
        );
    }

    #[test]
    fn fec_table_len_requires_4_plus_64n() {
        let mut sb = m0_plain_superblock();
        sb.flags = SB_FLAG_PLAINTEXT | SB_FLAG_FEC;
        sb.fec_table_offset = 8288;
        for bad in [0u32, 4, 64, 67, 69, 128, 131, 132 + 1] {
            sb.fec_table_len = bad;
            assert_eq!(
                sb.validate().unwrap_err().code,
                ErrorCode::Format,
                "len={bad}"
            );
        }
        for good in [68u32, 132, 4 + 64 * 100] {
            sb.fec_table_len = good;
            assert!(sb.validate().is_ok(), "len={good}");
        }
    }
}
