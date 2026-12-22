use crate::consts::{CODEC_ID_STORE, MAX_FRAME_RAW};
use crate::error::{ErrorCode, PaktError};
use crate::varint;

/// M0 FrameHeader: STORE only, no filters, no codec params.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub codec_id: u8,
    pub raw_len: u64,
    pub body_len: u64,
}

impl FrameHeader {
    pub const fn store(raw_len: u64) -> Self {
        Self {
            codec_id: CODEC_ID_STORE,
            raw_len,
            body_len: raw_len,
        }
    }

    fn validate(&self) -> Result<(), PaktError> {
        if self.codec_id != CODEC_ID_STORE {
            return Err(PaktError::new(
                ErrorCode::Codec,
                "M0 FrameHeader only supports STORE",
            ));
        }
        if self.raw_len == 0 || self.raw_len > MAX_FRAME_RAW as u64 {
            return Err(PaktError::new(ErrorCode::Frame, "raw_len out of range"));
        }
        if self.body_len != self.raw_len {
            return Err(PaktError::new(
                ErrorCode::Frame,
                "STORE body_len must equal raw_len",
            ));
        }
        Ok(())
    }

    /// Encode as `codec_id | frame_flags=0 | filter_count=0 | param_count=0 | raw_len | body_len`.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, PaktError> {
        self.validate()?;
        let needed = 4 + varint::encoded_len(self.raw_len) + varint::encoded_len(self.body_len);
        if out.len() < needed {
            return Err(PaktError::new(
                ErrorCode::Arg,
                "frame header output buffer too small",
            ));
        }
        out[0] = self.codec_id;
        out[1] = 0; // frame_flags
        out[2] = 0; // filter_count
        out[3] = 0; // param_count varint
        let mut pos = 4;
        pos += varint::encode(self.raw_len, &mut out[pos..])?;
        pos += varint::encode(self.body_len, &mut out[pos..])?;
        Ok(pos)
    }

    /// M1 frame header decode with a superblock-scoped `max_frame_raw` limit.
    ///
    /// M1-S2 supports STORE only; codecs 0x10/0x11 are introduced in M1-S4.
    /// `filter_count` and `frame_flags` must be zero (M2 filters not enabled).
    pub fn decode_m1(input: &[u8], max_frame_raw: u64) -> Result<(Self, usize), PaktError> {
        if input.len() < 4 {
            return Err(PaktError::new(
                ErrorCode::Truncated,
                "frame header truncated",
            ));
        }
        let codec_id = input[0];
        if codec_id != CODEC_ID_STORE {
            return Err(PaktError::new(
                ErrorCode::Codec,
                "unsupported codec in M1-S2 frame header",
            ));
        }
        if input[1] != 0 {
            return Err(PaktError::new(ErrorCode::Frame, "frame_flags must be zero"));
        }
        let filter_count = input[2];
        if filter_count != 0 {
            return Err(PaktError::new(
                ErrorCode::Frame,
                "filter_count must be zero in M1",
            ));
        }
        let (param_count, param_used) = varint::decode(&input[3..])?;
        let mut pos = 3 + param_used;
        if param_count != 0 {
            return Err(PaktError::new(
                ErrorCode::Frame,
                "STORE codec_params must be empty",
            ));
        }
        let (raw_len, raw_used) = varint::decode(&input[pos..])?;
        pos += raw_used;
        let (body_len, body_used) = varint::decode(&input[pos..])?;
        pos += body_used;
        let limit = max_frame_raw.min(u64::from(MAX_FRAME_RAW));
        if raw_len == 0 || raw_len > limit {
            return Err(PaktError::new(ErrorCode::Frame, "raw_len out of M1 range"));
        }
        if body_len != raw_len {
            return Err(PaktError::new(
                ErrorCode::Frame,
                "STORE body_len must equal raw_len",
            ));
        }
        let header = Self {
            codec_id,
            raw_len,
            body_len,
        };
        Ok((header, pos))
    }

    pub fn decode(input: &[u8]) -> Result<(Self, usize), PaktError> {
        if input.len() < 4 {
            return Err(PaktError::new(
                ErrorCode::Truncated,
                "frame header truncated",
            ));
        }
        let codec_id = input[0];
        if codec_id != CODEC_ID_STORE {
            return Err(PaktError::new(
                ErrorCode::Codec,
                "unsupported codec in M0 frame header",
            ));
        }
        if input[1] != 0 {
            return Err(PaktError::new(ErrorCode::Frame, "frame_flags must be zero"));
        }
        if input[2] != 0 {
            return Err(PaktError::new(
                ErrorCode::Frame,
                "filter_count must be zero in M0",
            ));
        }
        let (param_count, param_used) = varint::decode(&input[3..])?;
        let mut pos = 3 + param_used;
        if param_count != 0 {
            return Err(PaktError::new(
                ErrorCode::Frame,
                "codec_params must be empty in M0",
            ));
        }
        let (raw_len, raw_used) = varint::decode(&input[pos..])?;
        pos += raw_used;
        let (body_len, body_used) = varint::decode(&input[pos..])?;
        pos += body_used;
        let header = Self {
            codec_id,
            raw_len,
            body_len,
        };
        header.validate()?;
        Ok((header, pos))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v007_store_hello_frame_header() {
        let header = FrameHeader::store(5);
        let mut buf = [0u8; 16];
        let len = header.encode(&mut buf).expect("encode");
        assert_eq!(&buf[..len], &[0x00, 0x00, 0x00, 0x00, 0x05, 0x05]);

        let (decoded, used) = FrameHeader::decode(&buf[..len]).expect("decode");
        assert_eq!(decoded, header);
        assert_eq!(used, len);
    }

    #[test]
    fn v007_store_manifest_84b_frame_header() {
        // Fixed seed generator "pakt-m0" is 7 bytes, so META body is 46 B and
        // the minimal manifest is 84 B (M0 v0.4 counted the generator as 8 B).
        let header = FrameHeader::store(84);
        let mut buf = [0u8; 16];
        let len = header.encode(&mut buf).expect("encode");
        assert_eq!(&buf[..len], &[0x00, 0x00, 0x00, 0x00, 0x54, 0x54]);
        let (decoded, used) = FrameHeader::decode(&buf[..len]).expect("decode");
        assert_eq!(decoded, header);
        assert_eq!(used, len);
    }

    #[test]
    fn frame_header_rejects_negative_cases() {
        // truncated
        assert_eq!(
            FrameHeader::decode(&[0x00, 0x00, 0x00]).unwrap_err().code,
            ErrorCode::Truncated
        );
        // non-zero frame_flags
        assert_eq!(
            FrameHeader::decode(&[0x00, 0x01, 0x00, 0x00, 0x05, 0x05])
                .unwrap_err()
                .code,
            ErrorCode::Frame
        );
        // non-zero filter_count
        assert_eq!(
            FrameHeader::decode(&[0x00, 0x00, 0x01, 0x00, 0x05, 0x05])
                .unwrap_err()
                .code,
            ErrorCode::Frame
        );
        // unknown codec
        assert_eq!(
            FrameHeader::decode(&[0x10, 0x00, 0x00, 0x00, 0x05, 0x05])
                .unwrap_err()
                .code,
            ErrorCode::Codec
        );
        // STORE body_len != raw_len
        assert_eq!(
            FrameHeader::decode(&[0x00, 0x00, 0x00, 0x00, 0x05, 0x04])
                .unwrap_err()
                .code,
            ErrorCode::Frame
        );
    }

    #[test]
    fn m1_decode_enforces_superblock_max_frame_raw_and_header_fields() {
        let header = FrameHeader::store(5);
        let mut buf = [0u8; 16];
        let len = header.encode(&mut buf).expect("encode");
        let (decoded, used) =
            FrameHeader::decode_m1(&buf[..len], 5).expect("decode at exact limit");
        assert_eq!(decoded, header);
        assert_eq!(used, len);

        assert_eq!(
            FrameHeader::decode_m1(&buf[..len], 4).unwrap_err().code,
            ErrorCode::Frame
        );
        // frame_flags / filter_count / params / raw_len=0 / body mismatch.
        let mut bad = buf;
        bad[1] = 1;
        assert_eq!(
            FrameHeader::decode_m1(&bad[..len], 8).unwrap_err().code,
            ErrorCode::Frame
        );
        let mut bad = buf;
        bad[2] = 1;
        assert_eq!(
            FrameHeader::decode_m1(&bad[..len], 8).unwrap_err().code,
            ErrorCode::Frame
        );
        let mut bad = buf;
        bad[3] = 1;
        assert_eq!(
            FrameHeader::decode_m1(&bad[..len], 8).unwrap_err().code,
            ErrorCode::Frame
        );
        assert_eq!(
            FrameHeader::decode_m1(&[0, 0, 0, 0, 0, 0], 8)
                .unwrap_err()
                .code,
            ErrorCode::Frame
        );
        let mut bad = buf;
        bad[5] = 4;
        assert_eq!(
            FrameHeader::decode_m1(&bad[..len], 8).unwrap_err().code,
            ErrorCode::Frame
        );
        bad = buf;
        bad[0] = 0x02;
        assert_eq!(
            FrameHeader::decode_m1(&bad[..len], 8).unwrap_err().code,
            ErrorCode::Codec
        );
        assert_eq!(
            FrameHeader::decode_m1(&[0, 0, 0], 8).unwrap_err().code,
            ErrorCode::Truncated
        );
    }

    #[test]
    fn frame_header_rejects_small_output_without_mutation() {
        let header = FrameHeader::store(128);
        let mut buf = [0xAAu8; 4];
        let err = header.encode(&mut buf).expect_err("must fail");
        assert_eq!(err.code, ErrorCode::Arg);
        assert_eq!(buf, [0xAA; 4]);
    }
}
