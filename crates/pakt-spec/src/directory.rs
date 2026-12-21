use crate::brick::BRICK_FLAG_PARITY;
use crate::consts::{BRICK_DIR_ENTRY_LEN, MAX_BRICK_STORED};
use crate::error::{ErrorCode, PaktError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectoryEntry {
    pub brick_offset: u64,
    pub stored_len: u32,
    pub flags: u16,
    pub reserved: u16,
}

impl DirectoryEntry {
    fn validate(&self) -> Result<(), PaktError> {
        if self.stored_len == 0 || self.stored_len > MAX_BRICK_STORED {
            return Err(PaktError::new(
                ErrorCode::BrickHeader,
                "directory stored_len out of range",
            ));
        }
        if self.flags & !BRICK_FLAG_PARITY != 0 {
            return Err(PaktError::new(
                ErrorCode::BrickHeader,
                "unknown directory flags",
            ));
        }
        if self.reserved != 0 {
            return Err(PaktError::new(
                ErrorCode::BrickHeader,
                "directory reserved must be zero",
            ));
        }
        Ok(())
    }

    pub fn encode(&self, out: &mut [u8]) -> Result<usize, PaktError> {
        self.validate()?;
        if out.len() < BRICK_DIR_ENTRY_LEN {
            return Err(PaktError::new(
                ErrorCode::Arg,
                "directory entry output buffer too small",
            ));
        }
        out[0..8].copy_from_slice(&self.brick_offset.to_le_bytes());
        out[8..12].copy_from_slice(&self.stored_len.to_le_bytes());
        out[12..14].copy_from_slice(&self.flags.to_le_bytes());
        out[14..16].copy_from_slice(&self.reserved.to_le_bytes());
        Ok(BRICK_DIR_ENTRY_LEN)
    }

    pub fn decode(input: &[u8]) -> Result<Self, PaktError> {
        if input.len() < BRICK_DIR_ENTRY_LEN {
            return Err(PaktError::new(
                ErrorCode::Truncated,
                "directory entry truncated",
            ));
        }
        let entry = Self {
            brick_offset: u64::from_le_bytes([
                input[0], input[1], input[2], input[3], input[4], input[5], input[6], input[7],
            ]),
            stored_len: u32::from_le_bytes([input[8], input[9], input[10], input[11]]),
            flags: u16::from_le_bytes([input[12], input[13]]),
            reserved: u16::from_le_bytes([input[14], input[15]]),
        };
        entry.validate()?;
        Ok(entry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directory_two_entries_m0_layout() {
        let entries = [
            DirectoryEntry {
                brick_offset: 0,
                stored_len: 4112,
                flags: 0,
                reserved: 0,
            },
            DirectoryEntry {
                brick_offset: 4128,
                stored_len: 4112,
                flags: 0,
                reserved: 0,
            },
        ];
        let mut dir = [0u8; 32];
        entries[0].encode(&mut dir[..16]).unwrap();
        entries[1].encode(&mut dir[16..]).unwrap();
        assert_eq!(&dir[0..8], &0u64.to_le_bytes());
        assert_eq!(&dir[8..12], &4112u32.to_le_bytes());
        assert_eq!(&dir[16..24], &4128u64.to_le_bytes());
        assert_eq!(&dir[24..28], &4112u32.to_le_bytes());
        assert_eq!(DirectoryEntry::decode(&dir[..16]).unwrap(), entries[0]);
        assert_eq!(DirectoryEntry::decode(&dir[16..]).unwrap(), entries[1]);
    }

    #[test]
    fn directory_entry_rejects_reserved_and_truncation() {
        let mut buf = [0u8; 16];
        DirectoryEntry {
            brick_offset: 0,
            stored_len: 4112,
            flags: 0,
            reserved: 0,
        }
        .encode(&mut buf)
        .unwrap();
        let mut bad = buf;
        bad[14] = 1;
        assert_eq!(
            DirectoryEntry::decode(&bad).unwrap_err().code,
            ErrorCode::BrickHeader
        );
        assert_eq!(
            DirectoryEntry::decode(&buf[..15]).unwrap_err().code,
            ErrorCode::Truncated
        );
    }
}
