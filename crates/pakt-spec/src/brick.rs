use crate::consts::{BRICK_HEADER_LEN, LABEL_BRICK, MAX_BRICK_STORED};
use crate::error::{ErrorCode, PaktError};

pub const BRICK_FLAG_PARITY: u16 = 0x0001;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrickHeader {
    pub brick_index: u64,
    pub stored_len: u32,
    pub flags: u16,
    pub reserved: u16,
}

impl BrickHeader {
    fn validate(&self) -> Result<(), PaktError> {
        if self.stored_len == 0 || self.stored_len > MAX_BRICK_STORED {
            return Err(PaktError::new(
                ErrorCode::BrickHeader,
                "stored_len out of range",
            ));
        }
        if self.flags & !BRICK_FLAG_PARITY != 0 {
            return Err(PaktError::new(
                ErrorCode::BrickHeader,
                "unknown brick flags",
            ));
        }
        if self.reserved != 0 {
            return Err(PaktError::new(
                ErrorCode::BrickHeader,
                "brick header reserved must be zero",
            ));
        }
        Ok(())
    }

    fn raw_bytes(&self) -> [u8; BRICK_HEADER_LEN] {
        let mut raw = [0u8; BRICK_HEADER_LEN];
        raw[0..8].copy_from_slice(&self.brick_index.to_le_bytes());
        raw[8..12].copy_from_slice(&self.stored_len.to_le_bytes());
        raw[12..14].copy_from_slice(&self.flags.to_le_bytes());
        raw[14..16].copy_from_slice(&self.reserved.to_le_bytes());
        raw
    }

    pub fn encode(&self, out: &mut [u8]) -> Result<usize, PaktError> {
        self.validate()?;
        if out.len() < BRICK_HEADER_LEN {
            return Err(PaktError::new(
                ErrorCode::Arg,
                "brick header output buffer too small",
            ));
        }
        out[..BRICK_HEADER_LEN].copy_from_slice(&self.raw_bytes());
        Ok(BRICK_HEADER_LEN)
    }

    pub fn decode(input: &[u8]) -> Result<Self, PaktError> {
        if input.len() < BRICK_HEADER_LEN {
            return Err(PaktError::new(
                ErrorCode::Truncated,
                "brick header truncated",
            ));
        }
        let header = Self {
            brick_index: u64::from_le_bytes([
                input[0], input[1], input[2], input[3], input[4], input[5], input[6], input[7],
            ]),
            stored_len: u32::from_le_bytes([input[8], input[9], input[10], input[11]]),
            flags: u16::from_le_bytes([input[12], input[13]]),
            reserved: u16::from_le_bytes([input[14], input[15]]),
        };
        header.validate()?;
        Ok(header)
    }

    /// `AAD_brick = L_BRICK (13 B) || BrickHeader (16 B)` = 29 bytes.
    pub fn brick_aad(&self) -> Result<[u8; 29], PaktError> {
        self.validate()?;
        let mut aad = [0u8; 29];
        aad[..LABEL_BRICK.len()].copy_from_slice(LABEL_BRICK);
        aad[LABEL_BRICK.len()..].copy_from_slice(&self.raw_bytes());
        Ok(aad)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn brick_header_round_trip_and_bytes() {
        let header = BrickHeader {
            brick_index: 0,
            stored_len: 4112,
            flags: 0,
            reserved: 0,
        };
        let mut buf = [0u8; BRICK_HEADER_LEN];
        assert_eq!(header.encode(&mut buf).unwrap(), BRICK_HEADER_LEN);
        assert_eq!(
            buf,
            [
                0, 0, 0, 0, 0, 0, 0, 0, // brick_index = 0
                0x10, 0x10, 0, 0, // stored_len = 4112
                0, 0, 0, 0
            ]
        );
        assert_eq!(BrickHeader::decode(&buf).unwrap(), header);
    }

    #[test]
    fn brick_header_parity_flag_and_aad() {
        let header = BrickHeader {
            brick_index: 7,
            stored_len: 4096,
            flags: BRICK_FLAG_PARITY,
            reserved: 0,
        };
        let mut raw = [0u8; BRICK_HEADER_LEN];
        header.encode(&mut raw).unwrap();
        let aad = header.brick_aad().unwrap();
        assert_eq!(aad.len(), 29);
        assert_eq!(&aad[..13], LABEL_BRICK);
        assert_eq!(&aad[13..], &raw[..]);
    }

    #[test]
    fn brick_header_rejects_invalid_fields() {
        let mut buf = [0u8; BRICK_HEADER_LEN];
        BrickHeader {
            brick_index: 0,
            stored_len: 4112,
            flags: 0,
            reserved: 0,
        }
        .encode(&mut buf)
        .unwrap();

        let mut bad_flags = buf;
        bad_flags[12] = 0x02;
        assert_eq!(
            BrickHeader::decode(&bad_flags).unwrap_err().code,
            ErrorCode::BrickHeader
        );

        let mut bad_reserved = buf;
        bad_reserved[14] = 0x01;
        assert_eq!(
            BrickHeader::decode(&bad_reserved).unwrap_err().code,
            ErrorCode::BrickHeader
        );

        let mut bad_len = buf;
        bad_len[8..12].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            BrickHeader::decode(&bad_len).unwrap_err().code,
            ErrorCode::BrickHeader
        );

        assert_eq!(
            BrickHeader::decode(&buf[..15]).unwrap_err().code,
            ErrorCode::Truncated
        );
    }
}
