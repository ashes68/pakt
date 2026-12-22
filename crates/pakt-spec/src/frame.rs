use crate::consts::{
    CODEC_ID_PAKTLZ, CODEC_ID_PAKTLZ_HC, CODEC_ID_STORE, CODEC_ID_XZ_PASSTHRU,
    CODEC_ID_ZSTD_PASSTHRU, FILTER_ID_BCJ_ARM64, FILTER_ID_BCJ_X86, FILTER_ID_DELTA,
    FILTER_ID_NONE, FILTER_ID_SHUFFLE, MAX_FILTER_CHAIN, MAX_FRAME_RAW,
};
use crate::error::{ErrorCode, PaktError};
use crate::varint;

/// One frame filter chain entry `(filter_id, filter_param)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FilterSpec {
    pub id: u8,
    pub param: u8,
}

impl FilterSpec {
    pub fn new(id: u8, param: u8) -> Result<Self, PaktError> {
        let spec = Self { id, param };
        spec.validate()?;
        Ok(spec)
    }

    pub const fn none() -> Self {
        Self {
            id: FILTER_ID_NONE,
            param: 0,
        }
    }

    /// Validate the M2 mandatory filter set and each filter's parameter range.
    pub fn validate(&self) -> Result<(), PaktError> {
        let ok = match self.id {
            FILTER_ID_NONE => self.param == 0,
            FILTER_ID_DELTA => self.param <= 3,
            FILTER_ID_SHUFFLE => (1..=4).contains(&self.param),
            FILTER_ID_BCJ_X86 | FILTER_ID_BCJ_ARM64 => self.param == 0,
            _ => false,
        };
        if !ok {
            return Err(PaktError::new(
                ErrorCode::Frame,
                "unsupported filter id or parameter",
            ));
        }
        Ok(())
    }
}

/// Bounded frame filter chain (`len <= 8`), stored inline in `FrameHeader`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FilterChain {
    count: u8,
    items: [FilterSpec; MAX_FILTER_CHAIN],
}

impl FilterChain {
    pub const fn empty() -> Self {
        Self {
            count: 0,
            items: [FilterSpec::none(); MAX_FILTER_CHAIN],
        }
    }

    pub fn new(specs: &[FilterSpec]) -> Result<Self, PaktError> {
        if specs.len() > MAX_FILTER_CHAIN {
            return Err(PaktError::new(
                ErrorCode::Frame,
                "filter chain exceeds 8 entries",
            ));
        }
        let mut items = [FilterSpec::none(); MAX_FILTER_CHAIN];
        for (slot, spec) in items.iter_mut().zip(specs.iter()) {
            spec.validate()?;
            *slot = *spec;
        }
        Ok(Self {
            count: specs.len() as u8,
            items,
        })
    }

    pub fn as_slice(&self) -> &[FilterSpec] {
        &self.items[..self.count as usize]
    }

    pub const fn len(&self) -> usize {
        self.count as usize
    }

    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn validate(&self) -> Result<(), PaktError> {
        if self.count as usize > MAX_FILTER_CHAIN {
            return Err(PaktError::new(
                ErrorCode::Frame,
                "filter chain exceeds 8 entries",
            ));
        }
        for spec in self.as_slice() {
            spec.validate()?;
        }
        Ok(())
    }
}

impl Default for FilterChain {
    fn default() -> Self {
        Self::empty()
    }
}

/// M0/M1/M2 FrameHeader. M0 requires STORE and an empty filter chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub codec_id: u8,
    pub filters: FilterChain,
    /// `codec_params[0]` dictionary reference: `0` = none, `n >= 1` selects
    /// `DICTS[n - 1]`. Encoded as `param_count = 0` when zero (frozen legacy
    /// bytes), else `param_count = 1` + uvarint(dict_ref).
    pub dict_ref: u64,
    pub raw_len: u64,
    pub body_len: u64,
}

impl FrameHeader {
    pub const fn store(raw_len: u64) -> Self {
        Self {
            codec_id: CODEC_ID_STORE,
            filters: FilterChain::empty(),
            dict_ref: 0,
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
        if !self.filters.is_empty() {
            return Err(PaktError::new(
                ErrorCode::Frame,
                "filters are not supported in M0 FrameHeader",
            ));
        }
        if self.dict_ref != 0 {
            return Err(PaktError::new(
                ErrorCode::Frame,
                "dictionary references are not supported in M0 FrameHeader",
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

    fn validate_m1(&self) -> Result<(), PaktError> {
        if self.raw_len == 0 || self.raw_len > MAX_FRAME_RAW as u64 {
            return Err(PaktError::new(ErrorCode::Frame, "raw_len out of range"));
        }
        self.filters.validate()?;
        match self.codec_id {
            CODEC_ID_STORE | CODEC_ID_XZ_PASSTHRU => {
                if self.dict_ref != 0 {
                    return Err(PaktError::new(
                        ErrorCode::Frame,
                        "this codec must not carry a dictionary reference",
                    ));
                }
                if self.codec_id == CODEC_ID_STORE && self.body_len != self.raw_len {
                    return Err(PaktError::new(
                        ErrorCode::Frame,
                        "STORE body_len must equal raw_len",
                    ));
                }
                if self.body_len == 0 {
                    return Err(PaktError::new(
                        ErrorCode::Frame,
                        "frame body_len must be positive",
                    ));
                }
            }
            CODEC_ID_ZSTD_PASSTHRU | CODEC_ID_PAKTLZ | CODEC_ID_PAKTLZ_HC => {
                if self.body_len == 0 {
                    return Err(PaktError::new(
                        ErrorCode::Frame,
                        "compressed body_len must be positive",
                    ));
                }
            }
            _ => {
                return Err(PaktError::new(
                    ErrorCode::Codec,
                    "unsupported codec in M1 frame header",
                ));
            }
        }
        Ok(())
    }

    /// Encode an M1/M2 frame header (`dict_ref` as `codec_params[0]`, flags
    /// zero, `self.filters` in header order).
    pub fn encode_m1(&self, out: &mut [u8]) -> Result<usize, PaktError> {
        self.validate_m1()?;
        let filter_bytes = 2 * self.filters.len();
        let param_bytes = if self.dict_ref == 0 {
            1usize
        } else {
            1usize + varint::encoded_len(self.dict_ref)
        };
        let needed = 3
            + filter_bytes
            + param_bytes
            + varint::encoded_len(self.raw_len)
            + varint::encoded_len(self.body_len);
        if out.len() < needed {
            return Err(PaktError::new(
                ErrorCode::Arg,
                "frame header output buffer too small",
            ));
        }
        out[0] = self.codec_id;
        out[1] = 0; // frame_flags
        out[2] = self.filters.len() as u8;
        let mut pos = 3;
        for spec in self.filters.as_slice() {
            out[pos] = spec.id;
            out[pos + 1] = spec.param;
            pos += 2;
        }
        if self.dict_ref == 0 {
            out[pos] = 0; // param_count varint
            pos += 1;
        } else {
            out[pos] = 1;
            pos += 1;
            pos += varint::encode(self.dict_ref, &mut out[pos..])?;
        }
        pos += varint::encode(self.raw_len, &mut out[pos..])?;
        pos += varint::encode(self.body_len, &mut out[pos..])?;
        Ok(pos)
    }

    /// M1/M2 frame header decode with a superblock-scoped `max_frame_raw` limit.
    ///
    /// Supports STORE (`0x00`), PaktLZ (`0x01`), PaktLZ-HC (`0x02`),
    /// ZSTD-PASSTHRU (`0x10`) and XZ-PASSTHRU (`0x11`). `frame_flags` must be
    /// zero; `filter_count <= 8` and every filter `(id,param)` must be in the
    /// M2 mandatory set. Codec params: STORE/XZ must be empty; ZSTD/PaktLZ
    /// accepts empty or one uvarint `dict_ref` (0 = none, n >= 1 = DICTS[n-1]).
    /// Manifest-aware range/codec checks happen in the archive layer.
    pub fn decode_m1(input: &[u8], max_frame_raw: u64) -> Result<(Self, usize), PaktError> {
        Self::decode_m1_impl(input, max_frame_raw, false)
    }

    /// M2-S5 extended decoder: additionally accepts `codec_params[0]` as a
    /// `dict_ref` (0 = none, n >= 1 = DICTS[n-1]). `decode_m1` keeps the
    /// frozen M2-S1 rule (non-zero params rejected) so v5 golden vectors and
    /// legacy callers remain byte-compatible.
    pub fn decode_m1_with_dict(
        input: &[u8],
        max_frame_raw: u64,
    ) -> Result<(Self, usize), PaktError> {
        Self::decode_m1_impl(input, max_frame_raw, true)
    }

    fn decode_m1_impl(
        input: &[u8],
        max_frame_raw: u64,
        allow_dict_ref: bool,
    ) -> Result<(Self, usize), PaktError> {
        if input.len() < 4 {
            return Err(PaktError::new(
                ErrorCode::Truncated,
                "frame header truncated",
            ));
        }
        let codec_id = input[0];
        if !matches!(
            codec_id,
            CODEC_ID_STORE
                | CODEC_ID_PAKTLZ
                | CODEC_ID_PAKTLZ_HC
                | CODEC_ID_ZSTD_PASSTHRU
                | CODEC_ID_XZ_PASSTHRU
        ) {
            return Err(PaktError::new(
                ErrorCode::Codec,
                "unsupported codec in M1 frame header",
            ));
        }
        if input[1] != 0 {
            return Err(PaktError::new(ErrorCode::Frame, "frame_flags must be zero"));
        }
        let filter_count = input[2];
        if filter_count as usize > MAX_FILTER_CHAIN {
            return Err(PaktError::new(
                ErrorCode::Frame,
                "filter chain exceeds 8 entries",
            ));
        }
        let filters_end = 3 + 2 * filter_count as usize;
        if input.len() < filters_end {
            return Err(PaktError::new(
                ErrorCode::Truncated,
                "frame filter chain truncated",
            ));
        }
        let mut specs = [FilterSpec::none(); MAX_FILTER_CHAIN];
        for (i, slot) in specs.iter_mut().take(filter_count as usize).enumerate() {
            let id = input[3 + 2 * i];
            let param = input[4 + 2 * i];
            *slot = FilterSpec::new(id, param)?;
        }
        let filters = FilterChain::new(&specs[..filter_count as usize])?;
        let mut pos = filters_end;
        let mut dict_ref = 0u64;
        let (param_count, param_used) = varint::decode(&input[pos..])?;
        pos += param_used;
        match codec_id {
            CODEC_ID_STORE | CODEC_ID_XZ_PASSTHRU => {
                if param_count != 0 {
                    return Err(PaktError::new(
                        ErrorCode::Frame,
                        "codec_params must be empty for this codec",
                    ));
                }
            }
            CODEC_ID_ZSTD_PASSTHRU | CODEC_ID_PAKTLZ | CODEC_ID_PAKTLZ_HC => {
                if param_count > 1 {
                    return Err(PaktError::new(
                        ErrorCode::Frame,
                        "codec_params accepts at most one param",
                    ));
                }
                if param_count == 1 {
                    let (param, used) = varint::decode(&input[pos..])?;
                    pos += used;
                    if !allow_dict_ref && param != 0 {
                        return Err(PaktError::new(
                            ErrorCode::Codec,
                            "codec_params[0] must be zero in M1/M2-S1",
                        ));
                    }
                    dict_ref = param;
                }
            }
            _ => {}
        }
        let (raw_len, raw_used) = varint::decode(&input[pos..])?;
        pos += raw_used;
        let (body_len, body_used) = varint::decode(&input[pos..])?;
        pos += body_used;
        let limit = max_frame_raw.min(u64::from(MAX_FRAME_RAW));
        if raw_len == 0 || raw_len > limit {
            return Err(PaktError::new(ErrorCode::Frame, "raw_len out of M1 range"));
        }
        let header = Self {
            codec_id,
            filters,
            dict_ref,
            raw_len,
            body_len,
        };
        header.validate_m1()?;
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
            filters: FilterChain::empty(),
            dict_ref: 0,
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
        bad[0] = 0x7f;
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
    fn m1_frame_header_codec_params_and_body_len_rules() {
        // ZSTD without params and with the allowed single param [0].
        let (zstd, used) =
            FrameHeader::decode_m1(&[0x10, 0, 0, 0, 5, 9], 8).expect("zstd empty params");
        assert_eq!(
            zstd,
            FrameHeader {
                codec_id: 0x10,
                filters: FilterChain::empty(),
                dict_ref: 0,
                raw_len: 5,
                body_len: 9
            }
        );
        assert_eq!(used, 6);
        let (zstd_param0, used) =
            FrameHeader::decode_m1(&[0x10, 0, 0, 1, 0, 5, 9], 8).expect("zstd zero param");
        assert_eq!(zstd_param0, zstd);
        assert_eq!(used, 7);
        // Non-zero dictionary reference is parsed as codec_params[0];
        // range/codec checks happen against DICTS in the archive layer.
        let (zstd_dict, used) =
            FrameHeader::decode_m1_with_dict(&[0x10, 0, 0, 1, 1, 5, 9], 8).expect("zstd dict ref");
        assert_eq!(zstd_dict.dict_ref, 1);
        assert_eq!(used, 7);
        assert_eq!(
            FrameHeader::decode_m1(&[0x10, 0, 0, 1, 1, 5, 9], 8)
                .unwrap_err()
                .code,
            ErrorCode::Codec
        );
        assert_eq!(
            FrameHeader::decode_m1(&[0x10, 0, 0, 2, 0, 0, 5, 9], 8)
                .unwrap_err()
                .code,
            ErrorCode::Frame
        );
        // XZ params must be empty; body_len 0 invalid.
        let (xz, used) = FrameHeader::decode_m1(&[0x11, 0, 0, 0, 5, 9], 8).expect("xz header");
        assert_eq!(xz.codec_id, 0x11);
        assert_eq!(used, 6);
        assert_eq!(
            FrameHeader::decode_m1(&[0x11, 0, 0, 1, 0, 5, 9], 8)
                .unwrap_err()
                .code,
            ErrorCode::Frame
        );
        assert_eq!(
            FrameHeader::decode_m1(&[0x11, 0, 0, 0, 5, 0], 8)
                .unwrap_err()
                .code,
            ErrorCode::Frame
        );
        // PaktLZ 0x01/0x02 share the same header rules: empty or single zero param.
        for codec_id in [0x01u8, 0x02u8] {
            let (paktlz, used) =
                FrameHeader::decode_m1(&[codec_id, 0, 0, 0, 5, 9], 8).expect("paktlz header");
            assert_eq!(paktlz.codec_id, codec_id);
            assert_eq!(used, 6);
            let (paktlz_zero, used) = FrameHeader::decode_m1(&[codec_id, 0, 0, 1, 0, 5, 9], 8)
                .expect("paktlz zero param");
            assert_eq!(paktlz_zero, paktlz);
            assert_eq!(used, 7);
            let (paktlz_dict, used) =
                FrameHeader::decode_m1_with_dict(&[codec_id, 0, 0, 1, 1, 5, 9], 8)
                    .expect("paktlz dict ref");
            assert_eq!(paktlz_dict.dict_ref, 1);
            assert_eq!(used, 7);
            assert_eq!(
                FrameHeader::decode_m1(&[codec_id, 0, 0, 1, 1, 5, 9], 8)
                    .unwrap_err()
                    .code,
                ErrorCode::Codec
            );
            assert_eq!(
                FrameHeader::decode_m1(&[codec_id, 0, 0, 2, 0, 0, 5, 9], 8)
                    .unwrap_err()
                    .code,
                ErrorCode::Frame
            );
            assert_eq!(
                FrameHeader::decode_m1(&[codec_id, 0, 0, 0, 5, 0], 8)
                    .unwrap_err()
                    .code,
                ErrorCode::Frame
            );
        }
        let header = FrameHeader {
            codec_id: 0x01,
            filters: FilterChain::empty(),
            dict_ref: 0,
            raw_len: 5,
            body_len: 9,
        };
        let mut buf = [0u8; 16];
        let len = header.encode_m1(&mut buf).expect("encode paktlz header");
        assert_eq!(&buf[..len], &[0x01, 0, 0, 0, 5, 9]);
        // Encode uses empty params and body_len distinct from raw_len for codecs.
        let header = FrameHeader {
            codec_id: 0x10,
            filters: FilterChain::empty(),
            dict_ref: 0,
            raw_len: 5,
            body_len: 9,
        };
        let mut buf = [0u8; 16];
        let len = header.encode_m1(&mut buf).expect("encode");
        assert_eq!(&buf[..len], &[0x10, 0, 0, 0, 5, 9]);
        let (decoded, used) = FrameHeader::decode_m1(&buf[..len], 8).expect("decode");
        assert_eq!(decoded, header);
        assert_eq!(used, len);
    }

    #[test]
    fn m1_frame_header_filter_chain_roundtrip() {
        let chain = FilterChain::new(&[
            FilterSpec::new(0x01, 1).expect("delta"),
            FilterSpec::new(0x02, 2).expect("shuffle"),
        ])
        .expect("chain");
        let header = FrameHeader {
            codec_id: 0x00,
            filters: chain,
            dict_ref: 0,
            raw_len: 8,
            body_len: 8,
        };
        let mut buf = [0u8; 16];
        let len = header.encode_m1(&mut buf).expect("encode filtered header");
        assert_eq!(
            &buf[..len],
            &[0x00, 0x00, 0x02, 0x01, 0x01, 0x02, 0x02, 0x00, 0x08, 0x08]
        );
        let (decoded, used) = FrameHeader::decode_m1(&buf[..len], 8).expect("decode");
        assert_eq!(decoded, header);
        assert_eq!(used, len);
        assert_eq!(decoded.filters.len(), 2);
        assert_eq!(
            decoded.filters.as_slice()[0],
            FilterSpec { id: 0x01, param: 1 }
        );
        assert_eq!(
            decoded.filters.as_slice()[1],
            FilterSpec { id: 0x02, param: 2 }
        );
    }

    #[test]
    fn m1_frame_header_filter_chain_max_eight() {
        let eight = [FilterSpec::none(); 8];
        let chain = FilterChain::new(&eight).expect("8 entries");
        let header = FrameHeader {
            codec_id: 0x00,
            filters: chain,
            dict_ref: 0,
            raw_len: 1,
            body_len: 1,
        };
        let mut buf = [0u8; 32];
        let len = header.encode_m1(&mut buf).expect("encode");
        assert_eq!(buf[2], 8);
        assert_eq!(len, 3 + 16 + 3);
        let (decoded, used) = FrameHeader::decode_m1(&buf[..len], 1).expect("decode");
        assert_eq!(decoded, header);
        assert_eq!(used, len);
        assert!(FilterChain::new(&[FilterSpec::none(); 9]).is_err());
    }

    #[test]
    fn m1_frame_header_rejects_illegal_filter_chains_and_truncation() {
        // Count > 8 is rejected before reading any filter entry.
        assert_eq!(
            FrameHeader::decode_m1(&[0, 0, 9, 0, 1, 1], 8)
                .unwrap_err()
                .code,
            ErrorCode::Frame
        );
        let illegal_pairs: &[(u8, u8)] = &[
            (0x00, 1),
            (0x01, 4),
            (0x02, 0),
            (0x02, 5),
            (0x10, 1),
            (0x11, 1),
            (0x12, 0),
            (0x03, 0),
            (0x20, 0),
            (0xe0, 0),
        ];
        for &(id, param) in illegal_pairs {
            let raw = [0u8, 0, 1, id, param, 0, 1, 1];
            assert_eq!(
                FrameHeader::decode_m1(&raw, 8).unwrap_err().code,
                ErrorCode::Frame,
                "pair ({id:#x},{param})"
            );
        }
        // Truncated filter entries -> E_TRUNCATED (count=1 needs 5 bytes).
        assert_eq!(
            FrameHeader::decode_m1(&[0, 0, 1, 0], 8).unwrap_err().code,
            ErrorCode::Truncated
        );
        assert_eq!(
            FrameHeader::decode_m1(&[0, 0, 2, 1, 1, 2], 8)
                .unwrap_err()
                .code,
            ErrorCode::Truncated
        );
        // M0 encode rejects a non-empty filter chain without touching output.
        let filtered = FrameHeader {
            codec_id: 0x00,
            filters: FilterChain::new(&[FilterSpec::none()]).expect("chain"),
            dict_ref: 0,
            raw_len: 5,
            body_len: 5,
        };
        let mut buf = [0xAAu8; 16];
        assert_eq!(
            filtered.encode(&mut buf).unwrap_err().code,
            ErrorCode::Frame
        );
        assert_eq!(&buf[..4], &[0xAA; 4]);
    }

    #[test]
    fn m1_frame_header_encodes_dict_ref_and_rejects_store_xz_params() {
        let header = FrameHeader {
            codec_id: 0x01,
            filters: FilterChain::empty(),
            dict_ref: 300,
            raw_len: 5,
            body_len: 9,
        };
        let mut buf = [0u8; 16];
        let len = header.encode_m1(&mut buf).expect("encode dict ref");
        assert_eq!(
            &buf[..len],
            &[0x01, 0, 0, 1, 0xac, 0x02, 5, 9],
            "dict_ref 300 uses uvarint ac 02"
        );
        let (decoded, used) = FrameHeader::decode_m1_with_dict(&buf[..len], 8).expect("decode");
        assert_eq!(decoded, header);
        assert_eq!(used, len);
        for codec_id in [0x00u8, 0x11u8] {
            let bad = FrameHeader {
                codec_id,
                filters: FilterChain::empty(),
                dict_ref: 1,
                raw_len: 5,
                body_len: 5,
            };
            assert_eq!(
                bad.encode_m1(&mut buf).unwrap_err().code,
                ErrorCode::Frame,
                "codec {codec_id:#x} must reject dict_ref"
            );
        }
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
