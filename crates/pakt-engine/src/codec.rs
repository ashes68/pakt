//! Frame codec adapters: PaktLZ FAST (`0x01`), PaktLZ-HC (`0x02`),
//! ZSTD-PASSTHRU (`0x10`) and XZ-PASSTHRU (`0x11`). The two PaktLZ
//! encoders share the PZL1 wire format and decoder.
//!
//! Frame payload bytes are kept as one complete external codec stream:
//! exactly one zstd frame for `0x10`, exactly one single-block single-stream
//! LZMA2 `.xz` stream for `0x11`. All container-level validation and memory
//! prechecks live here so archive/layout code stays codec-agnostic.

use lzma_rust2::{
    lzma2_get_memory_usage, CheckType, EncodeMode, MfType, XzOptions, XzReader, XzWriter,
};
use pakt_spec::consts::{
    CODEC_ID_PAKTLZ, CODEC_ID_PAKTLZ_HC, CODEC_ID_STORE, CODEC_ID_XZ_PASSTHRU,
    CODEC_ID_ZSTD_PASSTHRU, MAX_FRAME_RAW,
};
use pakt_spec::error::{ErrorCode, PaktError};
use std::io::{Cursor, Read, Write};
use structured_zstd::decoding::errors::FrameDecoderError;
use structured_zstd::decoding::{
    find_frame_compressed_size, read_frame_header_info, ContentChecksum, FrameContentSize,
    FrameDecoder,
};
use structured_zstd::encoding::{CompressionLevel, FrameCompressor};

/// Opt-in Zstd encoder profile for `0x10 ZSTD-PASSTHRU` frames.
///
/// All three profiles emit the exact same standard single-frame Zstandard
/// stream; readers, frame headers, and memory budgets are unchanged.
/// `Fast` keeps the historical level 3 output byte-for-byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ZstdProfile {
    /// Historical level 3 output (byte-identical default).
    #[default]
    Fast,
    /// Level 7: balanced speed and ratio.
    Balanced,
    /// Level 13: higher compression ratio, same fast Zstd decoding.
    Max,
}

impl ZstdProfile {
    /// CLI spelling (`fast`, `balanced`, `max`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fast => "fast",
            Self::Balanced => "balanced",
            Self::Max => "max",
        }
    }

    /// Parse a CLI spelling (`fast`, `balanced`, `max`).
    pub fn parse_cli(value: &str) -> Option<Self> {
        match value {
            "fast" => Some(Self::Fast),
            "balanced" => Some(Self::Balanced),
            "max" => Some(Self::Max),
            _ => None,
        }
    }

    pub(crate) const fn level(self) -> i32 {
        match self {
            Self::Fast => 3,
            Self::Balanced => 7,
            Self::Max => 13,
        }
    }
}

/// Local decoder workspace ceiling declared by the M1 profile (KiB).
pub const M1_LOCAL_DECODER_MEM_KIB: u32 = 24_576;
/// Conservative non-codec decoder workspace overhead included in the precheck.
/// Measured 2026-12-22: XZ 8 MiB dict + 8 MiB output adds ~1.18 MiB above
/// dict+output; 2 MiB leaves headroom for allocator/library state.
pub const CODEC_WORKSPACE_OVERHEAD_KIB: u32 = 2_048;
/// Default and maximum XZ LZMA2 dictionary sizes written by this encoder.
pub const XZ_DEFAULT_DICT_SIZE: u32 = 8 * 1024 * 1024;
pub const XZ_MAX_DICT_SIZE: u32 = 32 * 1024 * 1024;
/// Presets used for `0x11` encoding (single block, CRC64, patched dict below).
/// `Balanced` seeds from preset 5 (Normal mode, nice length 32) and switches
/// the match finder to HC4 while keeping the frame dictionary override.
const XZ_ENCODER_PRESET_MAX: u32 = 6;
const XZ_ENCODER_PRESET_BALANCED: u32 = 5;
const XZ_ENCODER_PRESET_FAST: u32 = 1;
const XZ_BALANCED_NICE_LEN: u32 = 32;
const XZ_FALLBACK_DICT_SIZE: u32 = 4 * 1024 * 1024;

/// Encoder speed/ratio profile for `0x11 XZ-PASSTHRU` frames.
///
/// A profile changes only the encoder parameters; every value emits a
/// standard single-block, single-stream LZMA2 `.xz` payload with CRC64 and
/// keeps `0x11` frame headers unchanged. Readers accept all profiles without
/// any archive-format change. The default is [`XzProfile::Max`], which keeps
/// the historical `preset 6` byte-for-byte behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum XzProfile {
    /// Historical default: XZ preset 6 (Normal mode, BT4), smallest output.
    #[default]
    Max,
    /// Balanced: Normal mode with the HC4 hash-chain match finder and
    /// `nice_len = 32` (automatic depth), using the same frame dictionary as
    /// other profiles. Faster than `Max` with a smaller ratio cost than the
    /// old preset-3 fast-mode profile; still an ordinary standard `.xz` stream.
    Balanced,
    /// XZ preset 1 (Fast mode, HC4, shorter nice length), fastest.
    Fast,
}

impl XzProfile {
    /// CLI spelling (`max`, `balanced`, `fast`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Max => "max",
            Self::Balanced => "balanced",
            Self::Fast => "fast",
        }
    }

    /// Parse a CLI spelling (`max`, `balanced`, `fast`).
    pub fn parse_cli(value: &str) -> Option<Self> {
        match value {
            "max" => Some(Self::Max),
            "balanced" => Some(Self::Balanced),
            "fast" => Some(Self::Fast),
            _ => None,
        }
    }

    /// Base `lzma-rust2` XZ preset used to seed encoder options.
    ///
    /// `Balanced` starts from preset 5 and overrides the match finder to HC4
    /// (plus explicit `nice_len = 32` and automatic depth); all profiles
    /// override the dictionary to the frame/sample size.
    pub const fn preset(self) -> u32 {
        match self {
            Self::Max => XZ_ENCODER_PRESET_MAX,
            Self::Balanced => XZ_ENCODER_PRESET_BALANCED,
            Self::Fast => XZ_ENCODER_PRESET_FAST,
        }
    }
}

const XZ_MAGIC: [u8; 6] = [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00];
const XZ_FILTER_LZMA2: u64 = 0x21;
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];

/// M1 supported frame codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum M1Codec {
    Store,
    /// PaktLZ FAST (`0x01`).
    ///
    /// When writing archives (`pack_paths`, `PushArchiveWriter`, in-memory
    /// builders) with `compete == false` (CLI default `pack` and explicit
    /// `--codec paktlz` included), data frames larger than 64 KiB first run a
    /// 64 KiB PaktLZ pre-check on the first 64 KiB (after applying the
    /// configured pre-compression filter chain and dictionary reference):
    /// if the sample body is not strictly smaller than 64 KiB, the frame is
    /// written directly as `STORE` (`codec_id=0x00`, empty filter chain,
    /// `dict_ref=0`) without encoding the whole frame. If the pre-check
    /// passes, PaktLZ is kept only when its complete encoded frame is strictly
    /// smaller than the `STORE` frame (ties prefer `STORE`).
    ///
    /// Data frames of at most 64 KiB, other codecs, and pure codec entry points
    /// (`paktlz::encode_fast*`, `pakt bench codec`) are unchanged. Competing
    /// archives (`compete == true`) use their own 4 MiB frame limit and 64 KiB
    /// sample fast-exit rule: when no non-STORE candidate beats STORE on the
    /// sample, the frame is written as STORE without whole-frame encodes. The
    /// PZL1 bitstream and `META.tier_id` (`1`, policy label) are unchanged;
    /// readers dispatch each frame by its own frame-header `codec_id`.
    PaktLz,
    /// Experimental PaktLZ-HC encoder (PAKT-1 codec id `0x02`).
    ///
    /// Retained for decoding existing `0x02` frames and for internal
    /// experiments. The `pakt` CLI does not expose it, it is not a default,
    /// and it is excluded from the public stability promise; prefer
    /// [`M1Codec::PaktLz`], [`M1Codec::Zstd`] or [`M1Codec::Xz`] for new
    /// archives.
    PaktLzHc,
    Zstd,
    /// XZ-PASSTHRU (`0x11`) using the selected [`XzProfile`].
    ///
    /// When writing archives (`pack_paths`, `PushArchiveWriter`, in-memory
    /// builders) with `compete == false`, data frames larger than 64 KiB first
    /// run a 64 KiB XZ pre-check with a 64 KiB dictionary and the configured
    /// [`XzProfile`] (after applying the configured filter chain). If that
    /// sample body is not strictly smaller than 64 KiB, the frame is written
    /// directly as `STORE` (`codec_id=0x00`, empty filter chain, `dict_ref=0`)
    /// without encoding the whole frame. If the pre-check passes, XZ is kept
    /// only when its complete encoded frame is strictly smaller than the
    /// unfiltered `STORE` frame (ties prefer `STORE`). Frames of at most
    /// 64 KiB, competing archives, other codecs and pure codec entry points
    /// are unchanged by this fallback; readers are unchanged and accept every
    /// standard `.xz` stream produced by any profile.
    Xz,
}

impl M1Codec {
    /// Parse a CLI-exposed `--codec` value (`store`, `paktlz`, `zstd`, `xz`).
    ///
    /// `paktlz-hc` is intentionally rejected: [`M1Codec::PaktLzHc`] is an
    /// experimental codec that is not exposed by the `pakt` CLI.
    pub fn parse_cli(value: &str) -> Option<Self> {
        match value {
            "store" => Some(Self::Store),
            "paktlz" => Some(Self::PaktLz),
            "zstd" => Some(Self::Zstd),
            "xz" => Some(Self::Xz),
            _ => None,
        }
    }

    pub const fn codec_id(self) -> u8 {
        match self {
            Self::Store => CODEC_ID_STORE,
            Self::PaktLz => CODEC_ID_PAKTLZ,
            Self::PaktLzHc => CODEC_ID_PAKTLZ_HC,
            Self::Zstd => CODEC_ID_ZSTD_PASSTHRU,
            Self::Xz => CODEC_ID_XZ_PASSTHRU,
        }
    }

    /// META `tier_id` mapping: store=0, fast codecs=1, HC/XZ=2
    /// (D-M1-07; PaktLZ 0x01 maps to FAST=1 per E-M2-11).
    pub const fn tier_id(self) -> u8 {
        match self {
            Self::Store => 0,
            Self::PaktLz => 1,
            Self::Zstd => 1,
            Self::PaktLzHc | Self::Xz => 2,
        }
    }

    pub const fn supports_dictionary(self) -> bool {
        matches!(self, Self::PaktLz | Self::PaktLzHc | Self::Zstd)
    }

    pub(crate) fn validate_pack_mode(self, compete: bool) -> Result<(), PaktError> {
        if compete && self == Self::PaktLzHc {
            return Err(PaktError::new(
                ErrorCode::Arg,
                "paktlz-hc cannot be combined with --compete",
            ));
        }
        Ok(())
    }

    pub const fn from_codec_id(codec_id: u8) -> Option<Self> {
        match codec_id {
            CODEC_ID_STORE => Some(Self::Store),
            CODEC_ID_PAKTLZ => Some(Self::PaktLz),
            CODEC_ID_PAKTLZ_HC => Some(Self::PaktLzHc),
            CODEC_ID_ZSTD_PASSTHRU => Some(Self::Zstd),
            CODEC_ID_XZ_PASSTHRU => Some(Self::Xz),
            _ => None,
        }
    }
}

fn codec_err(msg: &'static str) -> PaktError {
    PaktError::new(ErrorCode::Codec, msg)
}

fn raw_len_err(msg: &'static str) -> PaktError {
    PaktError::new(ErrorCode::RawLen, msg)
}

/// Encode one M1 frame body for `codec` without a dictionary.
pub fn encode_frame_body(
    codec: M1Codec,
    raw: &[u8],
    max_frame_raw: u32,
) -> Result<Vec<u8>, PaktError> {
    encode_frame_body_with_dict(codec, raw, max_frame_raw, None)
}

/// Encode one M1 frame body for `codec` with an optional raw-content
/// dictionary (PaktLZ/ZSTD only). `raw` must be non-empty and no larger than
/// `max_frame_raw` (and the format ceiling).
pub fn encode_frame_body_with_dict(
    codec: M1Codec,
    raw: &[u8],
    max_frame_raw: u32,
    dict: Option<&[u8]>,
) -> Result<Vec<u8>, PaktError> {
    encode_frame_body_with_dict_profile(codec, raw, max_frame_raw, dict, XzProfile::Max)
}

/// Encode one frame body with an explicit XZ encoder profile.
///
/// Non-XZ codecs ignore `xz_profile`. This is crate-internal: archive
/// callers select the profile through `PackOptions::xz_profile`, while the
/// public pure-codec helpers keep their historical `XzProfile::Max` output.
pub(crate) fn encode_frame_body_with_dict_profile(
    codec: M1Codec,
    raw: &[u8],
    max_frame_raw: u32,
    dict: Option<&[u8]>,
    xz_profile: XzProfile,
) -> Result<Vec<u8>, PaktError> {
    encode_frame_body_with_strategy(
        codec,
        raw,
        max_frame_raw,
        dict,
        xz_profile,
        ZstdProfile::Fast,
    )
}

/// Encode one frame body with explicit XZ and Zstd profiles. With
/// `zstd_profile == ZstdProfile::Fast` the Zstd bytes are identical to the
/// historical level-3 output.
pub(crate) fn encode_frame_body_with_strategy(
    codec: M1Codec,
    raw: &[u8],
    max_frame_raw: u32,
    dict: Option<&[u8]>,
    xz_profile: XzProfile,
    zstd_profile: ZstdProfile,
) -> Result<Vec<u8>, PaktError> {
    let limit = u64::from(max_frame_raw.min(MAX_FRAME_RAW));
    if raw.is_empty() || raw.len() as u64 > limit {
        return Err(PaktError::new(
            ErrorCode::Frame,
            "frame raw length exceeds limit",
        ));
    }
    if dict.is_some_and(|d| !d.is_empty()) && !codec.supports_dictionary() {
        return Err(PaktError::new(
            ErrorCode::Frame,
            "codec does not accept a dictionary",
        ));
    }
    match codec {
        M1Codec::Store => Ok(raw.to_vec()),
        M1Codec::PaktLz => {
            if raw.len() > crate::paktlz::PAKTLZ_FAST_MAX_FRAME_RAW {
                return Err(PaktError::new(
                    ErrorCode::Frame,
                    "paktlz fast frame exceeds 4 MiB",
                ));
            }
            crate::paktlz::encode_fast_with_dict(raw, dict.unwrap_or(&[]))
        }
        M1Codec::PaktLzHc => crate::paktlz::encode_hc_with_dict(raw, dict.unwrap_or(&[])),
        M1Codec::Zstd => encode_zstd(raw, max_frame_raw, dict, zstd_profile),
        M1Codec::Xz => encode_xz(raw, max_frame_raw, xz_profile),
    }
}

fn encode_zstd(
    raw: &[u8],
    max_frame_raw: u32,
    dict: Option<&[u8]>,
    zstd_profile: ZstdProfile,
) -> Result<Vec<u8>, PaktError> {
    let mut compressor: FrameCompressor =
        FrameCompressor::new(CompressionLevel::Level(zstd_profile.level()));
    if let Some(dict) = dict.filter(|d| !d.is_empty()) {
        compressor
            .set_dictionary_from_bytes(dict)
            .map_err(|_| codec_err("zstd dictionary is invalid"))?;
    }
    compressor.set_content_checksum(true);
    let encoded = compressor.compress_independent_frame(raw);
    let info = read_frame_header_info(&encoded, false)
        .map_err(|_| codec_err("zstd encoder produced invalid frame header"))?;
    if info.dictionary_id.is_some()
        || info.window_size > u64::from(max_frame_raw.min(MAX_FRAME_RAW))
        || info.content_size != FrameContentSize::Known(raw.len() as u64)
    {
        return Err(PaktError::new(
            ErrorCode::Frame,
            "zstd encoder output violates M1 frame constraints",
        ));
    }
    Ok(encoded)
}

fn xz_encoder_dict_size(max_frame_raw: u32) -> u32 {
    let ceil = max_frame_raw.min(MAX_FRAME_RAW);
    let mut dict = 4096u32;
    while dict < ceil && dict < XZ_DEFAULT_DICT_SIZE {
        dict *= 2;
    }
    dict.min(XZ_MAX_DICT_SIZE)
}

/// XZ encoder hash4 table entry count, mirroring the match finder sizing in
/// `lzma-rust2` (the public decoder `lzma2_get_memory_usage` only covers
/// dictionary/decoder state and under-counts the encoder tables).
fn xz_hash4_entries(dict_size: u32) -> u64 {
    let mut h = u64::from(dict_size.saturating_sub(1));
    h |= h >> 1;
    h |= h >> 2;
    h |= h >> 4;
    h |= h >> 8;
    h >>= 1;
    h |= 0xFFFF;
    if h > (1 << 24) {
        h >>= 1;
    }
    h + 1
}

/// Conservative XZ encoder working-set ceiling in KiB, including the LZ window
/// buffer, match-finder tables and a small allocator/state margin. P0 measured
/// the 8 MiB-dict process peak at ~89 MiB (Max) and ~57 MiB (Balanced/Fast,
/// working set; theoretical allocation is slightly higher).
fn xz_encoder_workspace_upper_kib(dict_size: u32, xz_profile: XzProfile) -> u64 {
    let dict = u64::from(dict_size);
    let hash_bytes = (1024u64 + 65_536 + xz_hash4_entries(dict_size)).saturating_mul(4);
    let hash_kib = hash_bytes.div_ceil(1024);
    let reserve_bytes = (dict / 2 + 256 * 1024).min(512 * 1024 * 1024);
    let window_kib = dict
        .saturating_add(273)
        .saturating_add(reserve_bytes)
        .div_ceil(1024);
    let table_kib = match xz_profile {
        XzProfile::Max => dict.saturating_add(1).saturating_mul(8).div_ceil(1024),
        XzProfile::Balanced | XzProfile::Fast => {
            dict.saturating_add(1).saturating_mul(4).div_ceil(1024)
        }
    };
    hash_kib
        .saturating_add(window_kib)
        .saturating_add(table_kib)
        .saturating_add(512)
}

/// Conservative write-side encoder working-set ceiling in KiB. The table was
/// frozen after the P0 peak-working-set probe: XZ now accounts for the actual
/// BT4/HC4 match-finder tables (the decoder-only `lzma2_get_memory_usage`
/// under-counted XZ Max by more than 2x); PaktLZ/ZSTD keep their conservative
/// ceilings. `compete` takes the max across eligible codecs because candidates
/// are encoded sequentially inside one worker.
pub(crate) fn encoder_workspace_upper_kib(
    codec: M1Codec,
    max_frame_raw: u32,
    compete: bool,
    xz_profile: XzProfile,
) -> u64 {
    let raw_kib = u64::from(max_frame_raw.min(MAX_FRAME_RAW)).div_ceil(1024);
    // P1 formula recalibrated by the 2026-12-26 mixed-workload matrix: PaktLZ
    // needs one more raw-sized scratch band plus 4 MiB fixed margin. The old
    // `3 * raw + 1024` (22,228 KiB at 4 MiB) was slightly below observed mixed
    // working-set peaks (up to ~110 MiB for four slots on WSL warm runs vs
    // 88.9 MiB planned; 4 MiB reserve = 29,396 KiB gives measurable headroom).
    let paktlz = raw_kib.saturating_mul(4).saturating_add(4096);
    let paktlz_hc = {
        // PaktLZ-HC (experimental 0x02) owns a hash-chain index sized from the
        // frame plus an optional dictionary up to the 8 MiB window: a head
        // table of up to 2^22 u32 entries, one u32 link per input byte, and a
        // joined dictionary+frame copy when a dictionary is present. P1's
        // PaktLZ formula does not include those tables; the multi-frame
        // calibration measured HC heap peaks roughly 2x its old reserve, so
        // reserve them explicitly here without touching frozen PaktLZ values.
        let hc_raw_bytes =
            u64::from(max_frame_raw.min(crate::paktlz::PAKTLZ_HC_MAX_FRAME_RAW as u32));
        let hc_raw_kib = hc_raw_bytes.div_ceil(1024);
        let hc_window_kib = (1u64 << crate::paktlz::PAKTLZ_HC_WINDOW_LOG) / 1024;
        let hc_input_kib = hc_window_kib.saturating_add(hc_raw_kib);
        let mut hash_bits = crate::paktlz::PAKTLZ_FAST_MIN_HASH_BITS;
        let raw_len = usize::try_from(hc_raw_bytes).unwrap_or(usize::MAX);
        while hash_bits < crate::paktlz::PAKTLZ_FAST_MAX_HASH_BITS
            && (1usize << hash_bits) < raw_len.saturating_mul(2)
        {
            hash_bits += 1;
        }
        let hc_heads_kib = (4u64 << hash_bits) / 1024;
        let hc_links_kib = hc_input_kib.saturating_mul(4);
        let hc_index_kib = hc_heads_kib
            .saturating_add(hc_links_kib)
            .saturating_add(hc_input_kib);
        paktlz.saturating_add(hc_index_kib)
    };
    let zstd = raw_kib.saturating_mul(3).saturating_add(2048);
    let xz_dict = xz_encoder_dict_size(max_frame_raw);
    let xz = xz_encoder_workspace_upper_kib(xz_dict, xz_profile);
    if compete {
        paktlz.max(zstd).max(xz)
    } else {
        match codec {
            M1Codec::Store => 0,
            M1Codec::PaktLz => paktlz,
            M1Codec::PaktLzHc => paktlz_hc,
            M1Codec::Zstd => zstd,
            M1Codec::Xz => xz,
        }
    }
}

fn encode_xz(raw: &[u8], max_frame_raw: u32, xz_profile: XzProfile) -> Result<Vec<u8>, PaktError> {
    let dict_size = xz_encoder_dict_size(max_frame_raw);
    let encoded = match xz_first_pass_limit(raw.len() as u64, dict_size) {
        None => encode_xz_with_dict_profile(raw, dict_size, xz_profile, Vec::new())?,
        Some(0) => encode_xz_with_dict_profile(raw, XZ_FALLBACK_DICT_SIZE, xz_profile, Vec::new())?,
        Some(limit) => {
            let mut output = XzCappedOutput {
                encoded: Vec::new(),
                limit,
                limit_exceeded: false,
            };
            match encode_xz_with_dict_profile(raw, dict_size, xz_profile, &mut output).map(|_| ()) {
                Ok(()) => output.encoded,
                Err(_) if output.limit_exceeded => {
                    drop(output);
                    encode_xz_with_dict_profile(raw, XZ_FALLBACK_DICT_SIZE, xz_profile, Vec::new())?
                }
                Err(err) => return Err(err),
            }
        }
    };
    let layout = validate_xz_layout(&encoded)?;
    if layout.dict_size > u64::from(XZ_DEFAULT_DICT_SIZE) {
        return Err(PaktError::new(
            ErrorCode::Frame,
            "xz encoder dictionary exceeds limit",
        ));
    }
    Ok(encoded)
}

fn xz_first_pass_limit(raw_len: u64, dict_size: u32) -> Option<usize> {
    if dict_size <= XZ_FALLBACK_DICT_SIZE {
        return None;
    }
    // Same whole-brick estimate as the final-size retry rule: the frame
    // output, XZ workspace, worst-case SHUFFLE bitmap and fixed brick
    // overhead leave a whole-KiB plaintext budget. Subtract the frame header
    // and 64 KiB max pad unit to get the inclusive limit in encoded bytes.
    let workspace_kib = u64::from(lzma2_get_memory_usage(dict_size).max(dict_size.div_ceil(1024)));
    let filter_kib = raw_len.div_ceil(64).saturating_mul(8).div_ceil(1024);
    let fixed_kib = raw_len
        .div_ceil(1024)
        .saturating_add(workspace_kib)
        .saturating_add(filter_kib)
        .saturating_add(u64::from(CODEC_WORKSPACE_OVERHEAD_KIB));
    let plaintext_kib = u64::from(M1_LOCAL_DECODER_MEM_KIB).saturating_sub(fixed_kib);
    Some((plaintext_kib * 1024).saturating_sub(4096 + 65536) as usize)
}

// XzWriter only appends to its sink. Once a write would exceed the bound,
// finishing that stream cannot change the dictionary retry decision.
struct XzCappedOutput {
    encoded: Vec<u8>,
    limit: usize,
    limit_exceeded: bool,
}

impl Write for XzCappedOutput {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.len() > self.limit - self.encoded.len() {
            self.limit_exceeded = true;
            return Err(std::io::ErrorKind::FileTooLarge.into());
        }
        self.encoded.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn xz_encoder_options(xz_profile: XzProfile, dict_size: u32) -> XzOptions {
    let mut options = XzOptions::with_preset(xz_profile.preset());
    options.lzma_options.dict_size = dict_size;
    options.check_type = CheckType::Crc64;
    options.block_size = None;
    options.filters.clear();
    if xz_profile == XzProfile::Balanced {
        // Keep Normal optimal parsing but trade the BT4 tree match finder for
        // the cheaper HC4 hash chain, with a moderate nice length and automatic
        // depth (lzma-rust2 uses 4 + nice_len / 4 when depth_limit == 0).
        options.lzma_options.mode = EncodeMode::Normal;
        options.lzma_options.mf = MfType::Hc4;
        options.lzma_options.nice_len = XZ_BALANCED_NICE_LEN;
        options.lzma_options.depth_limit = 0;
    }
    options
}

fn encode_xz_with_dict_profile<W: Write>(
    raw: &[u8],
    dict_size: u32,
    xz_profile: XzProfile,
    output: W,
) -> Result<W, PaktError> {
    let options = xz_encoder_options(xz_profile, dict_size);
    let mut writer = XzWriter::new(output, options)
        .map_err(|_| codec_err("xz encoder initialization failed"))?;
    writer
        .write_all(raw)
        .map_err(|_| codec_err("xz encoding failed"))?;
    writer
        .finish()
        .map_err(|_| codec_err("xz encoder finish failed"))
}

pub(crate) fn effective_mem_limit(max_decoder_mem_kib: u32) -> u32 {
    max_decoder_mem_kib.min(M1_LOCAL_DECODER_MEM_KIB)
}

/// Conservative per-frame codec working set in KiB, excluding the brick
/// plaintext input buffer, the decoded frame output buffer, the raw DICTS
/// table, filters, and the fixed whole-brick overhead.
pub(crate) fn frame_codec_workspace_kib(
    codec_id: u8,
    raw_len: u64,
    body: &[u8],
    dict: Option<&[u8]>,
) -> Result<u64, PaktError> {
    match codec_id {
        CODEC_ID_STORE => {
            if body.len() as u64 != raw_len {
                return Err(raw_len_err("store body length mismatch"));
            }
            Ok(0)
        }
        CODEC_ID_PAKTLZ | CODEC_ID_PAKTLZ_HC => {
            Ok(u64::from(crate::paktlz::PAKTLZ_FIXED_WORKSPACE_KIB))
        }
        CODEC_ID_ZSTD_PASSTHRU => {
            if body.len() < 4 || body.get(..4) != Some(ZSTD_MAGIC.as_slice()) {
                return Err(codec_err("zstd body must start with a standard frame"));
            }
            let info = read_frame_header_info(body, false)
                .map_err(|_| codec_err("invalid zstd frame header"))?;
            if info.dictionary_id.is_some_and(|id| id != 0) {
                return Err(codec_err("zstd dictionary_id must be zero"));
            }
            match info.content_size {
                FrameContentSize::Known(n) => {
                    if n != raw_len {
                        return Err(raw_len_err("zstd frame content size mismatches raw_len"));
                    }
                }
                FrameContentSize::Unknown => {}
            }
            let frame_size = find_frame_compressed_size(body)
                .map_err(|_| codec_err("zstd body is truncated or multi-frame"))?;
            if frame_size != body.len() {
                return Err(codec_err("zstd body must be exactly one frame"));
            }
            let dict_len = dict.map_or(0u64, |d| d.len() as u64);
            info.window_size
                .checked_add(dict_len)
                .map(|bytes| bytes.div_ceil(1024))
                .ok_or_else(|| PaktError::new(ErrorCode::LocalBudget, "zstd workspace overflow"))
        }
        CODEC_ID_XZ_PASSTHRU => {
            let layout = validate_xz_layout(body)?;
            let dict_u32 = u32::try_from(layout.dict_size)
                .map_err(|_| PaktError::new(ErrorCode::LocalBudget, "xz dictionary exceeds u32"))?;
            let usage = u64::from(lzma2_get_memory_usage(dict_u32));
            Ok(usage.max(layout.dict_size.div_ceil(1024)))
        }
        _ => Err(codec_err("unsupported codec")),
    }
}

fn precheck_mem(window_or_dict_bytes: u64, raw_len: u64, limit_kib: u32) -> Result<u32, PaktError> {
    let limit = u64::from(limit_kib);
    let working_kib = window_or_dict_bytes.div_ceil(1024);
    let raw_kib = raw_len.div_ceil(1024);
    let need = working_kib
        .checked_add(raw_kib)
        .and_then(|n| n.checked_add(u64::from(CODEC_WORKSPACE_OVERHEAD_KIB)))
        .ok_or_else(|| PaktError::new(ErrorCode::LocalBudget, "decoder budget overflow"))?;
    if need > limit {
        return Err(PaktError::new(
            ErrorCode::LocalBudget,
            "frame working set exceeds declared decoder budget",
        ));
    }
    u32::try_from(limit).map_err(|_| PaktError::new(ErrorCode::LocalBudget, "decoder budget"))
}

/// Decode one M1 frame body and enforce:
/// - exact single container stream/frame,
/// - declared raw length exact match (never writes past it),
/// - memory precheck before any allocation (window/dict + raw + overhead),
/// - codec errors mapped to E_CODEC (or E_RAW_LEN for length overflow).
pub fn decode_frame_body(
    codec_id: u8,
    raw_len: u64,
    body: &[u8],
    max_decoder_mem_kib: u32,
) -> Result<Vec<u8>, PaktError> {
    decode_frame_body_with_dict(codec_id, raw_len, body, None, max_decoder_mem_kib)
}

/// Decode one M1 frame body with optional raw-content dictionary. The caller
/// resolves `dict_ref` against DICTS; this layer enforces codec support,
/// single-stream layout, raw length and decoder memory precheck (dictionary
/// bytes included).
pub fn decode_frame_body_with_dict(
    codec_id: u8,
    raw_len: u64,
    body: &[u8],
    dict: Option<&[u8]>,
    max_decoder_mem_kib: u32,
) -> Result<Vec<u8>, PaktError> {
    let is_paktlz = matches!(codec_id, CODEC_ID_PAKTLZ | CODEC_ID_PAKTLZ_HC);
    if dict.is_some_and(|d| !d.is_empty()) && !is_paktlz && codec_id != CODEC_ID_ZSTD_PASSTHRU {
        return Err(PaktError::new(
            ErrorCode::Frame,
            "codec does not accept a dictionary",
        ));
    }
    let codec = if is_paktlz {
        None
    } else {
        Some(M1Codec::from_codec_id(codec_id).ok_or_else(|| codec_err("unsupported codec"))?)
    };
    let limit_kib = effective_mem_limit(max_decoder_mem_kib);
    if limit_kib == 0 {
        return Err(PaktError::new(
            ErrorCode::LocalBudget,
            "decoder budget is zero",
        ));
    }
    if raw_len == 0 {
        return Err(PaktError::new(ErrorCode::Frame, "raw_len must be positive"));
    }
    let raw_len_usize = usize::try_from(raw_len)
        .map_err(|_| PaktError::new(ErrorCode::LocalBudget, "raw length exceeds platform"))?;
    if raw_len > u64::from(MAX_FRAME_RAW) {
        return Err(PaktError::new(
            ErrorCode::Frame,
            "raw_len exceeds M1 frame limit",
        ));
    }
    if is_paktlz {
        return crate::paktlz::decode(body, raw_len, dict, limit_kib);
    }
    match codec.expect("non-paktlz codec") {
        M1Codec::Store => {
            if body.len() as u64 != raw_len {
                return Err(raw_len_err("store body length mismatch"));
            }
            Ok(body.to_vec())
        }
        M1Codec::PaktLz | M1Codec::PaktLzHc => Err(codec_err("paktlz decode dispatch error")),
        M1Codec::Zstd => decode_zstd(raw_len_usize, body, limit_kib, dict),
        M1Codec::Xz => decode_xz(raw_len, raw_len_usize, body, limit_kib),
    }
}

fn decode_zstd(
    raw_len: usize,
    body: &[u8],
    limit_kib: u32,
    dict: Option<&[u8]>,
) -> Result<Vec<u8>, PaktError> {
    if body.len() < 4 || body.get(..4) != Some(ZSTD_MAGIC.as_slice()) {
        return Err(codec_err("zstd body must start with a standard frame"));
    }
    let info =
        read_frame_header_info(body, false).map_err(|_| codec_err("invalid zstd frame header"))?;
    if info.dictionary_id.is_some_and(|id| id != 0) {
        return Err(codec_err("zstd dictionary_id must be zero"));
    }
    match info.content_size {
        FrameContentSize::Known(n) => {
            if n != raw_len as u64 {
                return Err(raw_len_err("zstd frame content size mismatches raw_len"));
            }
        }
        FrameContentSize::Unknown => {}
    }
    let frame_size = find_frame_compressed_size(body)
        .map_err(|_| codec_err("zstd body is truncated or multi-frame"))?;
    if frame_size != body.len() {
        return Err(codec_err("zstd body must be exactly one frame"));
    }
    let dict_len = dict.map_or(0usize, <[u8]>::len);
    let working = info.window_size.saturating_add(dict_len as u64);
    let limit = precheck_mem(working, raw_len as u64, limit_kib)?;
    let max_window = (u64::from(limit) * 1024).max(info.window_size).min(1 << 30);
    if max_window < info.window_size {
        return Err(PaktError::new(
            ErrorCode::LocalBudget,
            "zstd window too big",
        ));
    }
    let mut decoder = FrameDecoder::new();
    decoder
        .set_max_window_size(max_window)
        .map_err(|_| codec_err("zstd window limit invalid"))?;
    decoder.set_content_checksum(ContentChecksum::Verify);
    let mut out = vec![0u8; raw_len];
    let decoded = match dict.filter(|d| !d.is_empty()) {
        Some(dict) => {
            let dictionary =
                structured_zstd::decoding::Dictionary::from_raw_content(0, dict.to_vec())
                    .map_err(|_| codec_err("invalid raw zstd dictionary"))?;
            let handle = structured_zstd::decoding::DictionaryHandle::from_dictionary(dictionary);
            decoder.decode_all_with_dict_handle(body, &mut out, &handle)
        }
        None => decoder.decode_all(body, &mut out),
    };
    let written = match decoded {
        Ok(n) => n,
        Err(FrameDecoderError::TargetTooSmall) => {
            return Err(raw_len_err("zstd decoded output exceeds raw_len"));
        }
        Err(FrameDecoderError::WindowSizeTooBig { .. }) => {
            return Err(PaktError::new(
                ErrorCode::LocalBudget,
                "zstd window exceeds budget",
            ));
        }
        Err(_) => return Err(codec_err("zstd decode failed")),
    };
    if written != raw_len {
        return Err(raw_len_err("zstd output length mismatches raw_len"));
    }
    Ok(out)
}

fn decode_xz(
    raw_len_u64: u64,
    raw_len: usize,
    body: &[u8],
    limit_kib: u32,
) -> Result<Vec<u8>, PaktError> {
    let layout = validate_xz_layout(body)?;
    precheck_mem(layout.dict_size, raw_len_u64, limit_kib)?;
    let dict_u32 = u32::try_from(layout.dict_size)
        .map_err(|_| PaktError::new(ErrorCode::LocalBudget, "xz dictionary exceeds u32"))?;
    let needs_kib = u64::from(lzma2_get_memory_usage(dict_u32));
    if needs_kib > u64::from(limit_kib) {
        return Err(PaktError::new(
            ErrorCode::LocalBudget,
            "xz dictionary working set exceeds budget",
        ));
    }
    let cursor = Cursor::new(body);
    let mut reader = XzReader::new_mem_limit(cursor, false, limit_kib);
    let mut out = Vec::with_capacity(raw_len);
    let mut buf = [0u8; 16 * 1024];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if out.len().checked_add(n).is_some_and(|len| len > raw_len) {
                    return Err(raw_len_err("xz output exceeds raw_len"));
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(_) => return Err(codec_err("xz decode failed")),
        }
    }
    if out.len() != raw_len {
        return Err(raw_len_err("xz output length mismatches raw_len"));
    }
    let inner = reader.into_inner();
    if inner.position() != body.len() as u64 {
        return Err(codec_err("xz stream did not consume body exactly"));
    }
    Ok(out)
}

struct XzLayout {
    dict_size: u64,
}

fn read_u32_le(input: &[u8]) -> Option<u32> {
    let bytes: [u8; 4] = input.get(..4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn read_vli(input: &[u8], pos: &mut usize, end: usize) -> Result<u64, PaktError> {
    let mut value = 0u64;
    for i in 0..9u32 {
        if *pos >= end {
            return Err(codec_err("truncated xz integer"));
        }
        let byte = *input
            .get(*pos)
            .ok_or_else(|| codec_err("truncated xz integer"))?;
        *pos += 1;
        let chunk = u64::from(byte & 0x7F)
            .checked_shl(i * 7)
            .ok_or_else(|| codec_err("xz integer overflow"))?;
        value |= chunk;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(codec_err("xz integer too long"))
}

fn round_up_4(value: u64) -> Option<u64> {
    value.checked_add(3).map(|v| v & !3)
}

/// Validate a complete `.xz` stream: header -> single LZMA2 block ->
/// index with one record -> footer, with no padding/extra bytes or streams.
fn validate_xz_layout(body: &[u8]) -> Result<XzLayout, PaktError> {
    let header = body
        .get(..12)
        .ok_or_else(|| codec_err("xz stream header truncated"))?;
    if header.get(..6) != Some(XZ_MAGIC.as_slice()) {
        return Err(codec_err("xz magic mismatch"));
    }
    let stream_flags = [header[6], header[7]];
    if stream_flags[0] != 0 || stream_flags[1] & 0xF0 != 0 {
        return Err(codec_err("xz reserved stream flags set"));
    }
    let check_id = stream_flags[1] & 0x0F;
    let check_size = match check_id {
        0x00 => 0usize,
        0x01 => 4,
        0x04 => 8,
        0x0A => 32,
        _ => return Err(codec_err("unsupported xz check id")),
    };
    let header_crc = read_u32_le(&header[8..12]).ok_or_else(|| codec_err("xz header crc"))?;
    if header_crc != crc32(&stream_flags) {
        return Err(codec_err("xz header crc mismatch"));
    }
    if body.len() < 12 + 12 {
        return Err(codec_err("xz footer truncated"));
    }
    let footer_off = body.len() - 12;
    let footer = body
        .get(footer_off..)
        .ok_or_else(|| codec_err("xz footer missing"))?;
    if footer.get(10..12) != Some(b"YZ".as_slice()) {
        return Err(codec_err("xz footer magic mismatch"));
    }
    let footer_crc = read_u32_le(footer).ok_or_else(|| codec_err("xz footer crc"))?;
    if footer_crc != crc32(&footer[4..10]) {
        return Err(codec_err("xz footer crc mismatch"));
    }
    if footer[8] != stream_flags[0] || footer[9] != stream_flags[1] {
        return Err(codec_err("xz footer/header stream flags mismatch"));
    }
    let backward = read_u32_le(&footer[4..8]).ok_or_else(|| codec_err("xz footer index size"))?;
    let index_size = u64::from(backward)
        .checked_add(1)
        .and_then(|n| n.checked_mul(4))
        .ok_or_else(|| codec_err("xz index size overflow"))?;
    let index_start_u64 = (footer_off as u64)
        .checked_sub(index_size)
        .ok_or_else(|| codec_err("xz index truncated"))?;
    let index_start = usize::try_from(index_start_u64).map_err(|_| codec_err("xz index offset"))?;
    if index_start < 12 {
        return Err(codec_err("xz index overlaps header"));
    }
    let index = body
        .get(index_start..footer_off)
        .ok_or_else(|| codec_err("xz index missing"))?;
    if index.len() < 6 || index.len() % 4 != 0 {
        return Err(codec_err("xz index size invalid"));
    }
    let crc_off = index.len() - 4;
    let recorded_crc = read_u32_le(&index[crc_off..]).ok_or_else(|| codec_err("xz index crc"))?;
    if recorded_crc != crc32(&index[..crc_off]) {
        return Err(codec_err("xz index crc mismatch"));
    }
    let mut pos = 0usize;
    let indicator = *index.first().ok_or_else(|| codec_err("xz index empty"))?;
    if indicator != 0 {
        return Err(codec_err("xz index indicator must be zero"));
    }
    pos += 1;
    let records = read_vli(index, &mut pos, crc_off)?;
    if records != 1 {
        return Err(codec_err("xz stream must contain exactly one block"));
    }
    let unpadded_size = read_vli(index, &mut pos, crc_off)?;
    let uncompressed_size = read_vli(index, &mut pos, crc_off)?;
    if unpadded_size < 4 || uncompressed_size == 0 {
        return Err(codec_err("xz index sizes invalid"));
    }
    let expected_crc_off = round_up_4(pos as u64).ok_or_else(|| codec_err("xz index padding"))?;
    if expected_crc_off != crc_off as u64 {
        return Err(codec_err("xz index padding length invalid"));
    }
    if index
        .get(pos..crc_off)
        .is_none_or(|pad| pad.iter().any(|&byte| byte != 0))
    {
        return Err(codec_err("xz index padding non-zero"));
    }

    let block_start = 12usize;
    let bh_size_byte = *body
        .get(block_start)
        .ok_or_else(|| codec_err("xz block header missing"))?;
    if bh_size_byte == 0 {
        return Err(codec_err("xz zero-block stream is not accepted"));
    }
    let bh_size = (usize::from(bh_size_byte) + 1) * 4;
    if !(8..=1024).contains(&bh_size) {
        return Err(codec_err("xz block header size invalid"));
    }
    let bh_end = block_start
        .checked_add(bh_size)
        .ok_or_else(|| codec_err("xz block header overflow"))?;
    if bh_end > index_start {
        return Err(codec_err("xz block header overlaps index"));
    }
    let bh_crc = read_u32_le(&body[bh_end - 4..bh_end]).ok_or_else(|| codec_err("xz block crc"))?;
    if bh_crc != crc32(&body[block_start..bh_end - 4]) {
        return Err(codec_err("xz block header crc mismatch"));
    }
    let bh_data = &body[block_start + 1..bh_end - 4];
    let block_flags = *bh_data.first().ok_or_else(|| codec_err("xz block flags"))?;
    if block_flags & 0x3C != 0 {
        return Err(codec_err("xz block reserved flags set"));
    }
    if (block_flags & 0x03) + 1 != 1 {
        return Err(codec_err("xz block must contain exactly one filter"));
    }
    let has_compressed = block_flags & 0x40 != 0;
    let has_uncompressed = block_flags & 0x80 != 0;
    let mut bpos = 1usize;
    let compressed_size = if has_compressed {
        Some(read_vli(bh_data, &mut bpos, bh_data.len())?)
    } else {
        None
    };
    let uncompressed_size_field = if has_uncompressed {
        Some(read_vli(bh_data, &mut bpos, bh_data.len())?)
    } else {
        None
    };
    let filter_id = read_vli(bh_data, &mut bpos, bh_data.len())?;
    if filter_id != XZ_FILTER_LZMA2 {
        return Err(codec_err("xz block filter must be LZMA2"));
    }
    let props_size = read_vli(bh_data, &mut bpos, bh_data.len())?;
    if props_size != 1 {
        return Err(codec_err("xz LZMA2 properties size must be one"));
    }
    if bpos >= bh_data.len() {
        return Err(codec_err("xz LZMA2 properties missing"));
    }
    let prop = bh_data[bpos];
    bpos += 1;
    if prop > 40 {
        return Err(codec_err("xz LZMA2 properties invalid"));
    }
    if bh_data
        .get(bpos..)
        .is_some_and(|rest| rest.iter().any(|&byte| byte != 0))
    {
        return Err(codec_err("xz block header padding non-zero"));
    }
    let dict_size = (2u64 | u64::from(prop & 1)) << (prop / 2 + 11);
    let compressed_data_len = unpadded_size
        .checked_sub(bh_size as u64)
        .and_then(|n| n.checked_sub(check_size as u64))
        .ok_or_else(|| codec_err("xz block unpadded size too small"))?;
    if compressed_data_len == 0 {
        return Err(codec_err("xz block has no compressed data"));
    }
    if let Some(field) = compressed_size {
        if field != compressed_data_len {
            return Err(codec_err("xz block compressed size field mismatch"));
        }
    }
    if let Some(field) = uncompressed_size_field {
        if field != uncompressed_size {
            return Err(codec_err("xz block uncompressed size field mismatch"));
        }
    }
    let compressed_data_start = block_start
        .checked_add(bh_size)
        .ok_or_else(|| codec_err("xz compressed data offset overflow"))?;
    let compressed_data_end = (compressed_data_start as u64)
        .checked_add(compressed_data_len)
        .ok_or_else(|| codec_err("xz compressed data end overflow"))?;
    let compressed_data_end_usize =
        usize::try_from(compressed_data_end).map_err(|_| codec_err("xz block offset"))?;
    let data_padding = (4 - (compressed_data_len % 4)) % 4;
    let padded_data_end = compressed_data_end
        .checked_add(data_padding)
        .ok_or_else(|| codec_err("xz block padding overflow"))?;
    let padded_data_end_usize =
        usize::try_from(padded_data_end).map_err(|_| codec_err("xz padding offset"))?;
    let block_end = padded_data_end
        .checked_add(check_size as u64)
        .ok_or_else(|| codec_err("xz block end overflow"))?;
    if block_end != index_start as u64 {
        return Err(codec_err("xz block/index boundaries mismatch"));
    }
    if body
        .get(compressed_data_end_usize..padded_data_end_usize)
        .is_none_or(|pad| pad.iter().any(|&byte| byte != 0))
    {
        return Err(codec_err("xz block padding non-zero"));
    }
    Ok(XzLayout { dict_size })
}

/// CRC-32 (IEEE 802.3, reflected polynomial `0xEDB88320`) used by XZ header,
/// footer, block header and index.
fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;
    use lzma_rust2::LzmaOptions;

    fn sample() -> Vec<u8> {
        let mut data = Vec::new();
        for i in 0..2000u32 {
            data.extend_from_slice(format!("2026-12-22 line {i:04} pakt codec test\n").as_bytes());
        }
        data
    }

    #[test]
    fn codec_ids_and_tiers_match_frozen_mapping() {
        assert_eq!(M1Codec::parse_cli("store"), Some(M1Codec::Store));
        assert_eq!(M1Codec::parse_cli("paktlz"), Some(M1Codec::PaktLz));
        assert_eq!(M1Codec::parse_cli("zstd"), Some(M1Codec::Zstd));
        assert_eq!(M1Codec::parse_cli("xz"), Some(M1Codec::Xz));
        assert_eq!(M1Codec::parse_cli("ZSTD"), None);
        assert_eq!(M1Codec::Store.codec_id(), 0x00);
        assert_eq!(M1Codec::PaktLz.codec_id(), 0x01);
        assert_eq!(M1Codec::Zstd.codec_id(), 0x10);
        assert_eq!(M1Codec::Xz.codec_id(), 0x11);
        assert_eq!(M1Codec::Store.tier_id(), 0);
        assert_eq!(M1Codec::PaktLz.tier_id(), 1);
        assert_eq!(M1Codec::Zstd.tier_id(), 1);
        assert_eq!(M1Codec::Xz.tier_id(), 2);
        assert_eq!(M1Codec::from_codec_id(0x10), Some(M1Codec::Zstd));
        assert_eq!(M1Codec::from_codec_id(0x01), Some(M1Codec::PaktLz));
        assert_eq!(M1Codec::parse_cli("paktlz-hc"), None);
        assert_eq!(M1Codec::PaktLzHc.codec_id(), 0x02);
        assert_eq!(M1Codec::PaktLzHc.tier_id(), 2);
        assert!(M1Codec::PaktLzHc.supports_dictionary());
        assert_eq!(M1Codec::from_codec_id(0x02), Some(M1Codec::PaktLzHc));
    }

    #[test]
    fn paktlz_fast_roundtrip_and_frame_limit() {
        let raw = sample();
        let encoded = encode_frame_body(M1Codec::PaktLz, &raw, 4 * 1024 * 1024).unwrap();
        assert_eq!(&encoded[..4], b"PZL1");
        assert_eq!(
            decode_frame_body(0x01, raw.len() as u64, &encoded, 24_576).unwrap(),
            raw
        );
        assert_eq!(
            decode_frame_body(0x02, raw.len() as u64, &encoded, 24_576).unwrap(),
            raw
        );
        let too_big = vec![0u8; crate::paktlz::PAKTLZ_FAST_MAX_FRAME_RAW + 1];
        assert_eq!(
            encode_frame_body(M1Codec::PaktLz, &too_big, 8 * 1024 * 1024)
                .unwrap_err()
                .code,
            ErrorCode::Frame
        );
    }

    #[test]
    fn store_roundtrip_and_length_guards() {
        let raw = b"hello store";
        let encoded = encode_frame_body(M1Codec::Store, raw, 8 * 1024 * 1024).unwrap();
        assert_eq!(encoded, raw);
        let decoded = decode_frame_body(0x00, raw.len() as u64, &encoded, 24_576).unwrap();
        assert_eq!(decoded, raw);
        let err = decode_frame_body(0x00, raw.len() as u64 + 1, &encoded, 24_576).unwrap_err();
        assert_eq!(err.code, ErrorCode::RawLen);
        let err = encode_frame_body(M1Codec::Store, b"", 1024).unwrap_err();
        assert_eq!(err.code, ErrorCode::Frame);
    }

    #[test]
    fn paktlz_dispatch_supports_both_codec_ids_and_budget() {
        use crate::paktlz::{encode_fixture_blocks, FixtureBlock, FixtureToken};
        let raw = b"paktlz dispatch";
        let block = FixtureBlock {
            tokens: vec![FixtureToken {
                literals: raw.to_vec(),
                match_len: 0,
                distance: 0,
            }],
            literal_model: 0,
        };
        let (body, fixture_raw) = encode_fixture_blocks(&[block], 12).unwrap();
        assert_eq!(fixture_raw, raw);
        for codec_id in [0x01u8, 0x02u8] {
            let decoded = decode_frame_body(codec_id, raw.len() as u64, &body, 24_576).unwrap();
            assert_eq!(decoded, raw);
        }
        assert_eq!(
            decode_frame_body(0x01, raw.len() as u64, &body, 0)
                .unwrap_err()
                .code,
            ErrorCode::LocalBudget
        );
        assert_eq!(
            decode_frame_body(0x01, raw.len() as u64 + 1, &body, 24_576)
                .unwrap_err()
                .code,
            ErrorCode::RawLen
        );
    }

    #[test]
    fn zstd_roundtrip_uses_single_standard_frame() {
        let raw = sample();
        let encoded = encode_frame_body(M1Codec::Zstd, &raw, 8 * 1024 * 1024).unwrap();
        assert_eq!(encoded.get(..4), Some(ZSTD_MAGIC.as_slice()));
        let info = read_frame_header_info(&encoded, false).unwrap();
        assert!(info.dictionary_id.is_none());
        assert_eq!(info.content_size, FrameContentSize::Known(raw.len() as u64));
        assert!(info.window_size <= 8 * 1024 * 1024);
        assert_eq!(find_frame_compressed_size(&encoded).unwrap(), encoded.len());
        let decoded = decode_frame_body(0x10, raw.len() as u64, &encoded, 24_576).unwrap();
        assert_eq!(decoded, raw);
    }

    #[test]
    fn zstd_solid_raw_dictionary_roundtrip() {
        let mut state = 0x5eed_1234u32;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        };
        let dict: Vec<_> = (0..16 * 1024).map(|_| next()).collect();
        let mut raw = Vec::new();
        for i in 0..64 {
            let start = i * 257 % (dict.len() - 3072 + 1);
            raw.extend_from_slice(&dict[start..start + 3072]);
            raw.extend((0..1024).map(|_| next()));
        }
        let encoded = encode_frame_body_with_dict(M1Codec::Zstd, &raw, 262_144, Some(&dict))
            .expect("encode a SOLID frame");
        assert_eq!(
            decode_frame_body_with_dict(0x10, raw.len() as u64, &encoded, Some(&dict), 24_576)
                .expect("decode a SOLID frame with its raw dictionary"),
            raw
        );
    }

    #[test]
    fn xz_roundtrip_is_single_block_crc64_lzma2() {
        let raw = sample();
        let encoded = encode_frame_body(M1Codec::Xz, &raw, 8 * 1024 * 1024).unwrap();
        assert_eq!(encoded.get(..6), Some(XZ_MAGIC.as_slice()));
        assert_eq!(encoded[7] & 0x0F, 0x04);
        let layout = validate_xz_layout(&encoded).unwrap();
        assert_eq!(layout.dict_size, u64::from(XZ_DEFAULT_DICT_SIZE));
        let decoded = decode_frame_body(0x11, raw.len() as u64, &encoded, 24_576).unwrap();
        assert_eq!(decoded, raw);
    }

    #[test]
    fn xz_profiles_roundtrip_and_default_keeps_legacy_bytes() {
        let raw = sample();
        let default_body = encode_frame_body(M1Codec::Xz, &raw, 4 * 1024 * 1024).unwrap();
        let max_body = encode_frame_body_with_dict_profile(
            M1Codec::Xz,
            &raw,
            4 * 1024 * 1024,
            None,
            XzProfile::Max,
        )
        .unwrap();
        assert_eq!(default_body, max_body);
        for profile in [XzProfile::Max, XzProfile::Balanced, XzProfile::Fast] {
            let body = encode_frame_body_with_dict_profile(
                M1Codec::Xz,
                &raw,
                4 * 1024 * 1024,
                None,
                profile,
            )
            .unwrap();
            let layout = validate_xz_layout(&body).unwrap();
            assert_eq!(layout.dict_size, u64::from(XZ_FALLBACK_DICT_SIZE));
            assert_eq!(
                decode_frame_body(0x11, raw.len() as u64, &body, 24_576).unwrap(),
                raw
            );
        }
        assert_eq!(XzProfile::default(), XzProfile::Max);
        assert_eq!(XzProfile::parse_cli("max"), Some(XzProfile::Max));
        assert_eq!(XzProfile::parse_cli("balanced"), Some(XzProfile::Balanced));
        assert_eq!(XzProfile::parse_cli("fast"), Some(XzProfile::Fast));
        assert_eq!(XzProfile::parse_cli("ultra"), None);
        assert_eq!(XzProfile::Max.preset(), 6);
        assert_eq!(XzProfile::Balanced.preset(), 5);
        assert_eq!(XzProfile::Fast.preset(), 1);
        let balanced = xz_encoder_options(XzProfile::Balanced, XZ_DEFAULT_DICT_SIZE);
        assert_eq!(balanced.lzma_options.mode, EncodeMode::Normal);
        assert_eq!(balanced.lzma_options.mf, MfType::Hc4);
        assert_eq!(balanced.lzma_options.nice_len, XZ_BALANCED_NICE_LEN);
        assert_eq!(balanced.lzma_options.depth_limit, 0);
        assert_eq!(balanced.lzma_options.dict_size, XZ_DEFAULT_DICT_SIZE);
        let max = xz_encoder_options(XzProfile::Max, XZ_DEFAULT_DICT_SIZE);
        assert_eq!(max.lzma_options.mode, EncodeMode::Normal);
        assert_eq!(max.lzma_options.mf, MfType::Bt4);
        assert_eq!(max.lzma_options.nice_len, 64);
        let fast = xz_encoder_options(XzProfile::Fast, XZ_DEFAULT_DICT_SIZE);
        assert_eq!(fast.lzma_options.mode, EncodeMode::Fast);
        assert_eq!(fast.lzma_options.mf, MfType::Hc4);
        assert_eq!(fast.lzma_options.nice_len, 128);
    }

    #[test]
    fn xz_retry_respects_budget_at_byte_boundaries() {
        let mib = 1024 * 1024;
        let dict = XZ_DEFAULT_DICT_SIZE;
        // Compare the rearranged byte cutoff with the previous final-size
        // calculation, including both KiB and SHUFFLE-bitmap boundaries.
        let previous_retry = |encoded_len: u64, raw_len: u64| {
            (encoded_len + 4096 + 65536).div_ceil(1024)
                + raw_len.div_ceil(1024)
                + u64::from(lzma2_get_memory_usage(dict).max(dict.div_ceil(1024)))
                + (raw_len.div_ceil(64) * 8).div_ceil(1024)
                + u64::from(CODEC_WORKSPACE_OVERHEAD_KIB)
                > u64::from(M1_LOCAL_DECODER_MEM_KIB)
        };
        for raw in [1, 4 * mib, 8 * mib - 1, 8 * mib, 8 * mib + 1, 16 * mib] {
            let limit = xz_first_pass_limit(raw, dict).unwrap() as u64;
            assert!(previous_retry(limit + 1, raw));
            if limit > 0 {
                assert!(!previous_retry(limit, raw));
            }
        }
        assert_eq!(xz_first_pass_limit(16 * mib, dict), Some(0));
        assert_eq!(xz_first_pass_limit(8 * mib, XZ_FALLBACK_DICT_SIZE), None);
    }

    #[test]
    fn xz_cap_includes_the_final_stream_bytes() {
        let raw = sample();
        let unbounded =
            encode_xz_with_dict_profile(&raw, XZ_DEFAULT_DICT_SIZE, XzProfile::Max, Vec::new())
                .unwrap();
        assert_eq!(
            encode_xz(&raw, XZ_DEFAULT_DICT_SIZE, XzProfile::Max).unwrap(),
            unbounded
        );
        for limit in [unbounded.len() - 1, unbounded.len()] {
            let mut output = XzCappedOutput {
                encoded: Vec::new(),
                limit,
                limit_exceeded: false,
            };
            let result = encode_xz_with_dict_profile(
                &raw,
                XZ_DEFAULT_DICT_SIZE,
                XzProfile::Max,
                &mut output,
            );
            let fits = limit == unbounded.len();
            assert_eq!(result.is_ok(), fits);
            assert_eq!(output.limit_exceeded, !fits);
            if fits {
                assert_eq!(output.encoded, unbounded);
            }
        }
    }

    #[test]
    fn xz_retries_low_compressibility_frames_with_a_smaller_dictionary() {
        let mut state = 0x5eed_1234u32;
        let raw: Vec<_> = (0..8 * 1024 * 1024)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as u8
            })
            .collect();
        let legacy =
            encode_xz_with_dict_profile(&raw, XZ_DEFAULT_DICT_SIZE, XzProfile::Max, Vec::new())
                .unwrap();
        let encoded = encode_frame_body(M1Codec::Xz, &raw, 8 * 1024 * 1024).unwrap();
        let unbounded_fallback =
            encode_xz_with_dict_profile(&raw, XZ_FALLBACK_DICT_SIZE, XzProfile::Max, Vec::new())
                .unwrap();
        assert_eq!(encoded, unbounded_fallback);
        let whole_brick_kib = |body: &[u8]| {
            let plaintext = (16 + body.len() as u64).div_ceil(4096) * 4096;
            let workspace =
                frame_codec_workspace_kib(CODEC_ID_XZ_PASSTHRU, raw.len() as u64, body, None)
                    .unwrap();
            crate::layout::brick_mem_need_kib_from_parts(
                plaintext,
                0,
                &[(raw.len() as u64, workspace, 0)],
            )
            .unwrap()
        };
        assert!(whole_brick_kib(&legacy) > u64::from(M1_LOCAL_DECODER_MEM_KIB));
        assert!(whole_brick_kib(&encoded) <= u64::from(M1_LOCAL_DECODER_MEM_KIB));
        for (body, dictionary, limit) in [
            (legacy, XZ_DEFAULT_DICT_SIZE, 18_432),
            (encoded, XZ_FALLBACK_DICT_SIZE, 14_336),
        ] {
            assert_eq!(
                validate_xz_layout(&body).unwrap().dict_size,
                u64::from(dictionary)
            );
            assert_eq!(
                decode_frame_body(0x11, raw.len() as u64, &body, limit - 1)
                    .unwrap_err()
                    .code,
                ErrorCode::LocalBudget
            );
            assert_eq!(
                decode_frame_body(0x11, raw.len() as u64, &body, limit).unwrap(),
                raw
            );
        }
    }

    #[test]
    fn zstd_negative_container_and_length_errors() {
        let raw = sample();
        let encoded = encode_frame_body(M1Codec::Zstd, &raw, 8 * 1024 * 1024).unwrap();

        // Skippable frame only.
        let skippable = [0x50, 0x2A, 0x4D, 0x18, 0, 0, 0, 0];
        assert_eq!(
            decode_frame_body(0x10, raw.len() as u64, &skippable, 24_576)
                .unwrap_err()
                .code,
            ErrorCode::Codec
        );
        // Trailing bytes after the single frame.
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert_eq!(
            decode_frame_body(0x10, raw.len() as u64, &trailing, 24_576)
                .unwrap_err()
                .code,
            ErrorCode::Codec
        );
        // Second concatenated frame.
        let mut twice = encoded.clone();
        twice.extend_from_slice(&encoded);
        assert_eq!(
            decode_frame_body(0x10, raw.len() as u64, &twice, 24_576)
                .unwrap_err()
                .code,
            ErrorCode::Codec
        );
        // Skippable frame after a valid frame.
        let mut with_skip = encoded.clone();
        with_skip.extend_from_slice(&skippable);
        assert_eq!(
            decode_frame_body(0x10, raw.len() as u64, &with_skip, 24_576)
                .unwrap_err()
                .code,
            ErrorCode::Codec
        );
        // raw_len mismatches.
        assert_eq!(
            decode_frame_body(0x10, raw.len() as u64 + 1, &encoded, 24_576)
                .unwrap_err()
                .code,
            ErrorCode::RawLen
        );
        assert_eq!(
            decode_frame_body(0x10, raw.len() as u64 - 1, &encoded, 24_576)
                .unwrap_err()
                .code,
            ErrorCode::RawLen
        );
        // Truncated frame.
        let cut = encoded.len() - 5;
        assert_eq!(
            decode_frame_body(0x10, raw.len() as u64, &encoded[..cut], 24_576)
                .unwrap_err()
                .code,
            ErrorCode::Codec
        );
        // Checksum bit flip (frame has checksum enabled by our encoder).
        let info = read_frame_header_info(&encoded, false).unwrap();
        assert!(info.content_checksum);
        let mut corrupt = encoded.clone();
        let last = corrupt.len() - 1;
        corrupt[last] ^= 0x55;
        assert_eq!(
            decode_frame_body(0x10, raw.len() as u64, &corrupt, 24_576)
                .unwrap_err()
                .code,
            ErrorCode::Codec
        );
        // Declared budget too small.
        assert_eq!(
            decode_frame_body(0x10, raw.len() as u64, &encoded, 512)
                .unwrap_err()
                .code,
            ErrorCode::LocalBudget
        );

        // Non-zero Dictionary_ID in the zstd frame header -> E_CODEC.
        let mut dict_frame = Vec::new();
        dict_frame.extend_from_slice(&encoded[..4]);
        dict_frame.push(encoded[4] | 0x01);
        dict_frame.push(0x01);
        dict_frame.extend_from_slice(&encoded[5..]);
        assert_eq!(
            read_frame_header_info(&dict_frame, false)
                .unwrap()
                .dictionary_id,
            Some(1)
        );
        assert_eq!(
            decode_frame_body(0x10, raw.len() as u64, &dict_frame, 24_576)
                .unwrap_err()
                .code,
            ErrorCode::Codec
        );

        // Large declared window with a tiny body -> E_LOCAL_BUDGET before
        // any decoder allocation (descriptor 0x78 declares a 32 MiB window).
        let mut big_window = Vec::new();
        big_window.extend_from_slice(&encoded[..4]);
        big_window.push(encoded[4] & !0x20);
        big_window.push(0x78);
        big_window.extend_from_slice(&encoded[5..]);
        assert_eq!(
            read_frame_header_info(&big_window, false)
                .unwrap()
                .window_size,
            32 * 1024 * 1024
        );
        assert_eq!(
            decode_frame_body(0x10, raw.len() as u64, &big_window, 65_536)
                .unwrap_err()
                .code,
            ErrorCode::LocalBudget
        );

        // Unknown content size is accepted when the frame still yields exact
        // raw_len output (reference streaming encoders emit this form).
        let mut unknown_fcs = Vec::new();
        unknown_fcs.extend_from_slice(&encoded[..4]);
        unknown_fcs.push(encoded[4] & 0x04);
        unknown_fcs.push(0x68);
        unknown_fcs.extend_from_slice(&encoded[info.header_size..]);
        assert_eq!(
            read_frame_header_info(&unknown_fcs, false)
                .unwrap()
                .content_size,
            FrameContentSize::Unknown
        );
        assert_eq!(
            decode_frame_body(0x10, raw.len() as u64, &unknown_fcs, 24_576).unwrap(),
            raw
        );
    }

    fn xz_block_header(encoded: &[u8]) -> (usize, usize) {
        let start = 12usize;
        let size = (usize::from(encoded[start]) + 1) * 4;
        (start, start + size)
    }

    fn fix_xz_block_header_crc(encoded: &mut [u8]) {
        let (start, end) = xz_block_header(encoded);
        let crc = crc32(&encoded[start..end - 4]);
        encoded[end - 4..end].copy_from_slice(&crc.to_le_bytes());
    }

    fn xz_block_filter_positions(encoded: &[u8]) -> (usize, usize) {
        let (start, _end) = xz_block_header(encoded);
        let flags = encoded[start + 1];
        let mut pos = start + 2;
        for bit in [0x40u8, 0x80] {
            if flags & bit != 0 {
                loop {
                    let byte = encoded[pos];
                    pos += 1;
                    if byte & 0x80 == 0 {
                        break;
                    }
                }
            }
        }
        let filter_pos = pos;
        assert_eq!(encoded[filter_pos], 0x21);
        assert_eq!(encoded[filter_pos + 1], 1);
        (filter_pos, filter_pos + 2)
    }

    #[test]
    fn xz_negative_container_and_length_errors() {
        let raw = sample();
        let encoded = encode_frame_body(M1Codec::Xz, &raw, 8 * 1024 * 1024).unwrap();

        // Trailing bytes after footer.
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert_eq!(
            decode_frame_body(0x11, raw.len() as u64, &trailing, 24_576)
                .unwrap_err()
                .code,
            ErrorCode::Codec
        );
        // Second concatenated stream.
        let mut twice = encoded.clone();
        twice.extend_from_slice(&encoded);
        assert_eq!(
            decode_frame_body(0x11, raw.len() as u64, &twice, 24_576)
                .unwrap_err()
                .code,
            ErrorCode::Codec
        );
        // Truncated footer.
        let cut = encoded.len() - 4;
        assert_eq!(
            decode_frame_body(0x11, raw.len() as u64, &encoded[..cut], 24_576)
                .unwrap_err()
                .code,
            ErrorCode::Codec
        );
        // Corrupted CRC64 check byte.
        let index_start = encoded.len() - 12 - {
            let footer = &encoded[encoded.len() - 12..];
            let backward = read_u32_le(&footer[4..8]).unwrap();
            (usize::try_from(backward).unwrap() + 1) * 4
        };
        let mut bad_check = encoded.clone();
        // Last block check byte sits immediately before the index start.
        let last_block_byte = index_start - 1;
        bad_check[last_block_byte] ^= 0x01;
        assert_eq!(
            decode_frame_body(0x11, raw.len() as u64, &bad_check, 24_576)
                .unwrap_err()
                .code,
            ErrorCode::Codec
        );
        // raw_len mismatch (both shorter and longer).
        assert_eq!(
            decode_frame_body(0x11, raw.len() as u64 - 1, &encoded, 24_576)
                .unwrap_err()
                .code,
            ErrorCode::RawLen
        );
        assert_eq!(
            decode_frame_body(0x11, raw.len() as u64 + 1, &encoded, 24_576)
                .unwrap_err()
                .code,
            ErrorCode::RawLen
        );
        // Unknown check id in header flags (and footer/header CRC adjusted).
        let mut unknown_check = encoded.clone();
        unknown_check[7] = (unknown_check[7] & 0xF0) | 0x02;
        let hcrc = crc32(&unknown_check[6..8]);
        unknown_check[8..12].copy_from_slice(&hcrc.to_le_bytes());
        assert_eq!(
            decode_frame_body(0x11, raw.len() as u64, &unknown_check, 24_576)
                .unwrap_err()
                .code,
            ErrorCode::Codec
        );
        // Declared budget too small (dict 8 MiB + output + overhead).
        assert_eq!(
            decode_frame_body(0x11, raw.len() as u64, &encoded, 4096)
                .unwrap_err()
                .code,
            ErrorCode::LocalBudget
        );

        // Multi-filter chain (e.g. BCJ + LZMA2) -> E_CODEC.
        let mut multi_filter = encoded.clone();
        let (bh_start, _) = xz_block_header(&encoded);
        multi_filter[bh_start + 1] |= 0x01;
        fix_xz_block_header_crc(&mut multi_filter);
        assert_eq!(
            decode_frame_body(0x11, raw.len() as u64, &multi_filter, 24_576)
                .unwrap_err()
                .code,
            ErrorCode::Codec
        );

        // Non-LZMA2 filter id -> E_CODEC.
        let mut non_lzma2 = encoded.clone();
        let (filter_pos, _) = xz_block_filter_positions(&encoded);
        non_lzma2[filter_pos] = 0x03;
        fix_xz_block_header_crc(&mut non_lzma2);
        assert_eq!(
            decode_frame_body(0x11, raw.len() as u64, &non_lzma2, 24_576)
                .unwrap_err()
                .code,
            ErrorCode::Codec
        );

        // 32 MiB LZMA2 dictionary exceeds the local 24 MiB ceiling -> budget
        // rejection before allocation, even if the archive declares more.
        let mut big_dict = encoded.clone();
        let (_, prop_pos) = xz_block_filter_positions(&encoded);
        big_dict[prop_pos] = 26; // (2 | 0) << (13 + 11) = 32 MiB
        fix_xz_block_header_crc(&mut big_dict);
        assert_eq!(
            validate_xz_layout(&big_dict).unwrap().dict_size,
            32 * 1024 * 1024
        );
        assert_eq!(
            decode_frame_body(0x11, raw.len() as u64, &big_dict, 65_536)
                .unwrap_err()
                .code,
            ErrorCode::LocalBudget
        );

        // Multi-block XZ stream (index has multiple records) -> E_CODEC.
        let multi_raw: Vec<u8> = (0..12_000usize).map(|i| (i % 251) as u8).collect();
        let mut options = XzOptions::with_preset(6);
        options.lzma_options = LzmaOptions {
            dict_size: 4096,
            ..LzmaOptions::with_preset(6)
        };
        options.check_type = CheckType::Crc64;
        options.block_size = std::num::NonZeroU64::new(4096);
        options.filters.clear();
        let mut writer = XzWriter::new(Vec::new(), options).unwrap();
        writer.write_all(&multi_raw).unwrap();
        let multi_block = writer.finish().unwrap();
        assert_eq!(
            decode_frame_body(0x11, multi_raw.len() as u64, &multi_block, 24_576)
                .unwrap_err()
                .code,
            ErrorCode::Codec
        );

        // Declared budget above the local ceiling is still capped locally.
        assert_eq!(
            decode_frame_body(0x11, raw.len() as u64, &encoded, 1_000_000)
                .unwrap()
                .len(),
            raw.len()
        );
    }
}
