use crate::error::{ErrorCode, PaktError};

pub const MAX_VARINT_LEN: usize = 10;

/// Number of bytes the canonical encoding of `value` will occupy.
pub const fn encoded_len(mut value: u64) -> usize {
    let mut len = 1;
    while value >= 0x80 {
        value >>= 7;
        len += 1;
    }
    len
}

/// Encode a u64 as canonical unsigned LEB128 (1..=10 bytes).
///
/// On error the output buffer is left untouched.
pub fn encode(mut value: u64, out: &mut [u8]) -> Result<usize, PaktError> {
    let mut tmp = [0u8; MAX_VARINT_LEN];
    let mut len = 0;
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            tmp[len] = byte;
            len += 1;
            break;
        }
        tmp[len] = byte | 0x80;
        len += 1;
    }

    if out.len() < len {
        return Err(PaktError::new(
            ErrorCode::Arg,
            "varint output buffer too small",
        ));
    }
    out[..len].copy_from_slice(&tmp[..len]);
    Ok(len)
}

/// Decode a canonical u64 varint. Returns (value, bytes_consumed).
///
/// Errors: E_TRUNCATED (input ends early), E_CANON (overlong form),
/// E_FORMAT (10th byte invalid or more than 10 bytes).
pub fn decode(input: &[u8]) -> Result<(u64, usize), PaktError> {
    let mut value = 0u64;

    for index in 0..MAX_VARINT_LEN {
        let byte = match input.get(index) {
            Some(b) => *b,
            None => return Err(PaktError::new(ErrorCode::Truncated, "varint truncated")),
        };

        if index == 9 {
            if byte == 0 {
                return Err(PaktError::new(ErrorCode::Canon, "overlong varint"));
            }
            if byte != 0x01 {
                return Err(PaktError::new(
                    ErrorCode::Format,
                    "varint 10th byte must be 0x01",
                ));
            }
            value |= 1u64 << 63;
            return Ok((value, MAX_VARINT_LEN));
        }

        value |= ((byte & 0x7f) as u64) << (7 * index);
        if byte & 0x80 == 0 {
            if index > 0 && byte == 0 {
                return Err(PaktError::new(ErrorCode::Canon, "overlong varint"));
            }
            return Ok((value, index + 1));
        }
    }

    Err(PaktError::new(ErrorCode::Format, "varint exceeds 10 bytes"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enc(value: u64) -> ([u8; MAX_VARINT_LEN], usize) {
        let mut buf = [0u8; MAX_VARINT_LEN];
        let len = encode(value, &mut buf).expect("encode");
        (buf, len)
    }

    #[test]
    fn v001_valid_vectors_encode() {
        let cases: [(u64, &[u8]); 8] = [
            (0, &[0x00]),
            (127, &[0x7f]),
            (128, &[0x80, 0x01]),
            (300, &[0xac, 0x02]),
            (16383, &[0xff, 0x7f]),
            (16384, &[0x80, 0x80, 0x01]),
            (1u64 << 32, &[0x80, 0x80, 0x80, 0x80, 0x10]),
            (
                u64::MAX,
                &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01],
            ),
        ];
        for (value, expected) in cases {
            let (buf, len) = enc(value);
            assert_eq!(&buf[..len], expected, "encoding {value}");
        }
    }

    #[test]
    fn v001_valid_vectors_decode() {
        let cases: [(u64, &[u8]); 8] = [
            (0, &[0x00]),
            (127, &[0x7f]),
            (128, &[0x80, 0x01]),
            (300, &[0xac, 0x02]),
            (16383, &[0xff, 0x7f]),
            (16384, &[0x80, 0x80, 0x01]),
            (1u64 << 32, &[0x80, 0x80, 0x80, 0x80, 0x10]),
            (
                u64::MAX,
                &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01],
            ),
        ];
        for (value, bytes) in cases {
            let (decoded, used) = decode(bytes).expect("decode");
            assert_eq!(decoded, value, "decoding {bytes:02x?}");
            assert_eq!(used, bytes.len());
        }
    }

    #[test]
    fn v001_invalid_vectors() {
        let cases: [(&[u8], ErrorCode); 5] = [
            (&[0x80, 0x00], ErrorCode::Canon),
            (&[0x80], ErrorCode::Truncated),
            // 10th byte > 0x01
            (
                &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02],
                ErrorCode::Format,
            ),
            // 10th byte still has continuation bit
            (
                &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x81],
                ErrorCode::Format,
            ),
            // 10-byte form with final zero byte is overlong
            (
                &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00],
                ErrorCode::Canon,
            ),
        ];
        for (bytes, expected) in cases {
            let err = decode(bytes).expect_err("must reject");
            assert_eq!(err.code, expected, "input {bytes:02x?}");
        }
    }

    #[test]
    fn encode_rejects_short_buffer_without_panicking() {
        let mut buf = [0u8; 1];
        let err = encode(128, &mut buf).expect_err("must fail");
        assert_eq!(err.code, ErrorCode::Arg);
        assert_eq!(buf, [0x00]);
    }

    #[test]
    fn decode_reports_bytes_consumed_when_trailing_data_exists() {
        let (value, used) = decode(&[0xac, 0x02, 0xde, 0xad]).expect("decode");
        assert_eq!(value, 300);
        assert_eq!(used, 2);
    }

    #[test]
    fn encoded_len_matches_encode_output() {
        for value in [0u64, 127, 128, 300, 16383, 16384, 1u64 << 32, u64::MAX] {
            let (_, len) = enc(value);
            assert_eq!(encoded_len(value), len, "value {value}");
        }
    }
}
