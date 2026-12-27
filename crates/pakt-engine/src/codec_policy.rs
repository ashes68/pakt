//! Encoding strategy for whole data frames (codec selection policies).
//!
//! Codec bitstreams stay pure in `codec.rs` / `paktlz.rs`; this module owns the
//! archive-level decisions around them: non-competing STORE pre-check/fallback,
//! competing candidate generation, deterministic ranking, sample fast exit, and
//! memory/brick fit verification. Keeping these policies here prevents
//! `archive.rs` (container assembly) and `codec.rs` (pure encode/decode) from
//! accumulating mode-specific heuristics. The emitted bytes are unchanged.

use crate::archive::{
    encode_m1_frame_with_dict_profile, encode_m1_frame_with_strategy, M1PackOptions,
};
use crate::codec::{
    decode_frame_body_with_dict, effective_mem_limit, encode_frame_body_with_dict_profile, M1Codec,
    ZstdProfile,
};
use crate::layout::brick_mem_need_kib_for_encoded_frames;
use pakt_spec::error::{ErrorCode, PaktError};
use pakt_spec::frame::{FilterChain, FrameHeader};

fn format_err(context: &'static str) -> PaktError {
    PaktError::new(ErrorCode::Format, context)
}

#[derive(Clone, Copy)]
pub(crate) struct FrameCandidate {
    pub(crate) codec: M1Codec,
    pub(crate) filters: FilterChain,
}

impl FrameCandidate {
    pub(crate) fn cmp(self, size: usize, other: Self, other_size: usize) -> core::cmp::Ordering {
        size.cmp(&other_size)
            .then_with(|| self.codec.codec_id().cmp(&other.codec.codec_id()))
            .then_with(|| {
                self.filters
                    .as_slice()
                    .iter()
                    .map(|f| (f.id, f.param))
                    .cmp(other.filters.as_slice().iter().map(|f| (f.id, f.param)))
            })
    }
}

/// Prefix sample size for non-competing codec STORE pre-checks (64 KiB).
pub(crate) const NONCOMPETE_STORE_PROBE_U32: u32 = 64 * 1024;
pub(crate) const NONCOMPETE_STORE_PROBE_BYTES: usize = NONCOMPETE_STORE_PROBE_U32 as usize;

/// Non-competing PaktLZ prefix pre-check: frames no larger than 64 KiB always
/// go to full PaktLZ; larger frames are skipped straight to STORE only when
/// PaktLZ does not make the filtered 64 KiB prefix smaller than itself.
/// Probe errors are not treated as a skip so full encoding stays authoritative.
pub(crate) fn paktlz_probe_accepts(
    options: &M1PackOptions,
    raw: &[u8],
    dict: Option<&[u8]>,
) -> bool {
    if raw.len() <= NONCOMPETE_STORE_PROBE_BYTES {
        return true;
    }
    let mut sample = raw[..NONCOMPETE_STORE_PROBE_BYTES].to_vec();
    if pakt_filters::apply_chain(&options.filters, &mut sample).is_err() {
        return true;
    }
    match crate::codec::encode_frame_body_with_dict(
        M1Codec::PaktLz,
        &sample,
        NONCOMPETE_STORE_PROBE_U32,
        dict,
    ) {
        Ok(body) => body.len() < sample.len(),
        Err(_) => true,
    }
}

/// Non-competing XZ prefix pre-check with the same 64 KiB rule as PaktLZ:
/// frames no larger than 64 KiB always go to full XZ; larger frames are
/// skipped straight to STORE only when the filtered 64 KiB XZ body is not
/// strictly smaller than the sample itself. The sample uses a 64 KiB XZ
/// dictionary (via `max_frame_raw`) and the caller-selected `xz_profile`.
/// Probe errors are not treated as a skip so full encoding stays authoritative.
pub(crate) fn xz_probe_accepts(options: &M1PackOptions, raw: &[u8]) -> bool {
    if raw.len() <= NONCOMPETE_STORE_PROBE_BYTES {
        return true;
    }
    let mut sample = raw[..NONCOMPETE_STORE_PROBE_BYTES].to_vec();
    if pakt_filters::apply_chain(&options.filters, &mut sample).is_err() {
        return true;
    }
    match encode_frame_body_with_dict_profile(
        M1Codec::Xz,
        &sample,
        NONCOMPETE_STORE_PROBE_U32,
        None,
        options.xz_profile,
    ) {
        Ok(body) => body.len() < sample.len(),
        Err(_) => true,
    }
}

/// PaktLZ is kept only when its complete encoded frame is strictly smaller
/// than the STORE frame for the same input bytes; ties go to STORE.
pub(crate) fn prefer_paktlz_over_store(paktlz_frame_len: usize, store_frame_len: usize) -> bool {
    paktlz_frame_len < store_frame_len
}

/// XZ is kept only when its complete encoded frame is strictly smaller than
/// the unfiltered STORE frame for the same raw input bytes; ties go to STORE.
pub(crate) fn prefer_xz_over_store(xz_frame_len: usize, store_frame_len: usize) -> bool {
    xz_frame_len < store_frame_len
}

/// Exact encoded byte length of the STORE candidate frame without allocating
/// or copying `raw`. For STORE the body is the input bytes (`body_len == raw_len`,
/// enforced by `encode_m1`) and `FrameHeader::store` matches the STORE candidate
/// fields (empty filters, `dict_ref = 0`).
pub(crate) fn store_frame_encoded_len(raw_len: usize) -> Result<usize, PaktError> {
    let raw_len_u64 =
        u64::try_from(raw_len).map_err(|_| format_err("frame raw length overflow"))?;
    let header = FrameHeader::store(raw_len_u64);
    let mut hdr = [0u8; 32];
    let hdr_len = header.encode_m1(&mut hdr)?;
    hdr_len
        .checked_add(raw_len)
        .ok_or_else(|| format_err("encoded frame size overflow"))
}

/// Opt-in frame-level ratio strategy. `Default` preserves historical byte
/// output on every existing packing entry point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FrameStrategy {
    /// Coalesce non-solid file bytes continuously into shared frames with
    /// ordinary EXTENTS slices (no SOLID groups or dictionary bricks).
    pub coalesce: bool,
    /// Select per-frame pre-compression filters from a 128 KiB stratified
    /// sample with a 2% savings hysteresis threshold.
    pub auto_filter: bool,
    /// Zstd encoder profile for `0x10` frames (`Fast` = level 3 default).
    pub zstd_profile: ZstdProfile,
}

pub(crate) fn encode_frame_strategy(
    options: &M1PackOptions,
    raw: &[u8],
    dict: Option<&[u8]>,
    dict_ref: u64,
    max_brick_plain: usize,
    strategy: FrameStrategy,
) -> Result<Vec<u8>, PaktError> {
    if strategy.coalesce {
        return encode_coalesce_frame(options, raw, max_brick_plain, strategy);
    }
    if strategy.auto_filter && !options.compete {
        let filters = pick_auto_filters(options.codec, raw)?;
        let mut effective = *options;
        effective.filters = filters;
        return encode_data_frame_impl(
            &effective,
            raw,
            dict,
            dict_ref,
            max_brick_plain,
            strategy.zstd_profile,
        );
    }
    encode_data_frame_impl(
        options,
        raw,
        dict,
        dict_ref,
        max_brick_plain,
        strategy.zstd_profile,
    )
}

pub(crate) fn encode_data_frame(
    options: &M1PackOptions,
    raw: &[u8],
    dict: Option<&[u8]>,
    dict_ref: u64,
    max_brick_plain: usize,
) -> Result<Vec<u8>, PaktError> {
    encode_data_frame_impl(
        options,
        raw,
        dict,
        dict_ref,
        max_brick_plain,
        ZstdProfile::Fast,
    )
}

fn encode_data_frame_impl(
    options: &M1PackOptions,
    raw: &[u8],
    dict: Option<&[u8]>,
    dict_ref: u64,
    max_brick_plain: usize,
    zstd_profile: ZstdProfile,
) -> Result<Vec<u8>, PaktError> {
    let encode = |candidate: FrameCandidate, bytes: &[u8]| {
        let (dict, dict_ref) = if candidate.codec == options.codec {
            (dict, dict_ref)
        } else {
            (None, 0)
        };
        encode_m1_frame_with_strategy(
            candidate.codec,
            bytes,
            options.max_frame_raw,
            candidate.filters,
            dict,
            dict_ref,
            options.xz_profile,
            zstd_profile,
        )
    };
    let selected = FrameCandidate {
        codec: options.codec,
        filters: options.filters,
    };
    let store = FrameCandidate {
        codec: M1Codec::Store,
        filters: FilterChain::empty(),
    };
    if !options.compete {
        // Only data frames larger than 64 KiB opt into PaktLZ/XZ probe /
        // STORE fallback. Smaller frames (small files, tail fragments, tiny
        // solid groups) keep byte-identical legacy output.
        if selected.codec == M1Codec::PaktLz && raw.len() > NONCOMPETE_STORE_PROBE_BYTES {
            if !paktlz_probe_accepts(options, raw, dict) {
                return encode(store, raw);
            }
            let paktlz_frame = encode(selected, raw)?;
            let store_frame_len = store_frame_encoded_len(raw.len())?;
            return if prefer_paktlz_over_store(paktlz_frame.len(), store_frame_len) {
                Ok(paktlz_frame)
            } else {
                encode(store, raw)
            };
        }
        if selected.codec == M1Codec::Xz && raw.len() > NONCOMPETE_STORE_PROBE_BYTES {
            if !xz_probe_accepts(options, raw) {
                return encode(store, raw);
            }
            let xz_frame = encode(selected, raw)?;
            let store_frame_len = store_frame_encoded_len(raw.len())?;
            return if prefer_xz_over_store(xz_frame.len(), store_frame_len) {
                Ok(xz_frame)
            } else {
                encode(store, raw)
            };
        }
        return encode(selected, raw);
    }
    const SAMPLE: usize = 64 * 1024;
    let mut candidates = Vec::new();
    for codec in [M1Codec::Store, M1Codec::PaktLz, M1Codec::Zstd, M1Codec::Xz] {
        if codec == M1Codec::PaktLz && raw.len() > crate::archive::M2_FAST_MAX_FRAME_RAW as usize {
            continue;
        }
        candidates.push(FrameCandidate {
            codec,
            filters: FilterChain::empty(),
        });
        if !options.filters.as_slice().is_empty() {
            candidates.push(FrameCandidate {
                codec,
                filters: options.filters,
            });
        }
    }
    if raw.len() > SAMPLE {
        let mut ranked = Vec::new();
        for c in candidates.into_iter().filter(|c| c.codec != M1Codec::Store) {
            let size = if c.codec == M1Codec::Xz {
                // XZ ignores dictionaries here; cap its sample dictionary to
                // the 64 KiB sample length instead of allocating the full
                // frame dictionary for every probe.
                encode_m1_frame_with_dict_profile(
                    c.codec,
                    &raw[..SAMPLE],
                    SAMPLE as u32,
                    c.filters,
                    None,
                    0,
                    options.xz_profile,
                )?
                .len()
            } else {
                encode(c, &raw[..SAMPLE])?.len()
            };
            ranked.push((c, size));
        }
        // Fast exit for incompressible large frames: when no non-STORE
        // candidate even beats the STORE sample frame on the 64 KiB prefix,
        // skip every whole-frame candidate encode and use STORE directly.
        // Ties go to STORE, matching the full-frame ordering rule.
        let store_sample_len = store_frame_encoded_len(SAMPLE)?;
        if ranked.iter().all(|(_, size)| *size >= store_sample_len) {
            candidates = vec![store];
        } else {
            ranked.sort_by(|(a, a_size), (b, b_size)| a.cmp(*a_size, *b, *b_size));
            candidates = std::iter::once(store)
                .chain(ranked.into_iter().take(2).map(|(c, _)| c))
                .collect();
        }
    }
    let mut best: Option<(FrameCandidate, Vec<u8>)> = None;
    let dict_table_bytes = dict.map_or(0, <[u8]>::len);
    let limit_kib = u64::from(effective_mem_limit(options.max_decoder_mem_kib));
    for c in candidates {
        let frame = match encode(c, raw) {
            Ok(frame) => frame,
            Err(error) if error.code == ErrorCode::LocalBudget => continue,
            Err(error) => return Err(error),
        };
        if crate::archive::padded_len(frame.len(), options.pad_unit as usize)? > max_brick_plain {
            continue;
        }
        let need_kib = brick_mem_need_kib_for_encoded_frames(
            std::iter::once(frame.as_slice()),
            options.pad_unit,
            options.max_frame_raw,
            dict,
            dict_table_bytes,
        )?;
        if need_kib > limit_kib {
            continue;
        }
        if best
            .as_ref()
            .is_none_or(|(b, bytes)| c.cmp(frame.len(), *b, bytes.len()).is_lt())
        {
            // In competition an encoder can produce a smaller stream that the
            // current reader or its budget cannot accept (e.g. a dictionary
            // stream). Only select candidates that round-trip through it.
            let (header, head_len) =
                FrameHeader::decode_m1_with_dict(&frame, options.max_frame_raw.into())?;
            let decode_dict = if header.dict_ref != 0 { dict } else { None };
            let Ok(mut decoded) = decode_frame_body_with_dict(
                header.codec_id,
                header.raw_len,
                &frame[head_len..],
                decode_dict,
                options.max_decoder_mem_kib,
            ) else {
                continue;
            };
            pakt_filters::invert_chain(&c.filters, &mut decoded)?;
            if decoded != raw {
                continue;
            }
            best = Some((c, frame));
        }
    }
    best.map(|(_, bytes)| bytes)
        .ok_or_else(|| PaktError::new(ErrorCode::Quota, "no competing frame fits a brick"))
}

/// Stratified sample across the whole frame: four evenly spaced chunks.
fn stratified_sample(raw: &[u8], target: usize) -> Vec<u8> {
    if raw.len() <= target {
        return raw.to_vec();
    }
    const PIECES: usize = 4;
    let chunk = target / PIECES;
    let mut out = Vec::with_capacity(target);
    for i in 0..PIECES {
        let max_start = raw.len() - chunk;
        let start = max_start * i / (PIECES - 1);
        out.extend_from_slice(&raw[start..start + chunk]);
    }
    out
}

/// Low-cost automatic filter picker: scores a small fixed pool on a 128 KiB
/// stratified sample with PaktLZ FAST and applies hysteresis of 2% before
/// enabling any filter. Integer arithmetic avoids float rounding drift.
/// STORE frames never receive filters (filters do not shrink STORE bytes).
pub(crate) fn pick_auto_filters(codec: M1Codec, raw: &[u8]) -> Result<FilterChain, PaktError> {
    if codec == M1Codec::Store || raw.len() < NONCOMPETE_STORE_PROBE_BYTES {
        return Ok(FilterChain::empty());
    }
    use pakt_spec::consts::{FILTER_ID_BCJ_X86, FILTER_ID_DELTA, FILTER_ID_SHUFFLE};
    let specs: [&[pakt_spec::frame::FilterSpec]; 5] = [
        &[],
        &[pakt_spec::frame::FilterSpec {
            id: FILTER_ID_BCJ_X86,
            param: 0,
        }],
        &[
            pakt_spec::frame::FilterSpec {
                id: FILTER_ID_DELTA,
                param: 2,
            },
            pakt_spec::frame::FilterSpec {
                id: FILTER_ID_SHUFFLE,
                param: 2,
            },
        ],
        &[pakt_spec::frame::FilterSpec {
            id: FILTER_ID_DELTA,
            param: 2,
        }],
        &[pakt_spec::frame::FilterSpec {
            id: FILTER_ID_SHUFFLE,
            param: 2,
        }],
    ];
    let sample = stratified_sample(raw, 128 * 1024);
    let sample_len_u32 = u32::try_from(sample.len())
        .map_err(|_| format_err("auto filter sample length overflow"))?;
    let mut sizes = Vec::with_capacity(specs.len());
    for chain_specs in specs {
        let chain = FilterChain::new(chain_specs)?;
        let mut filtered = sample.clone();
        if pakt_filters::apply_chain(&chain, &mut filtered).is_err() {
            sizes.push(sample.len());
            continue;
        }
        let size = crate::codec::encode_frame_body(M1Codec::PaktLz, &filtered, sample_len_u32)
            .map(|body| body.len())
            .unwrap_or(sample.len());
        sizes.push(size);
    }
    let mut best = 0usize;
    for i in 1..sizes.len() {
        if sizes[i] < sizes[best] {
            best = i;
        }
    }
    // Require at least 2% sample savings over unfiltered: sizes[best] * 100 < sizes[0] * 98.
    let best_u64 = u64::try_from(sizes[best]).unwrap_or(u64::MAX);
    let base_u64 = u64::try_from(sizes[0]).unwrap_or(u64::MAX);
    if best_u64.saturating_mul(100) >= base_u64.saturating_mul(98) {
        best = 0;
    }
    FilterChain::new(specs[best])
}

fn coalesce_frame_fits_budget(
    frame: &[u8],
    options: &M1PackOptions,
    max_brick_plain: usize,
) -> Result<bool, PaktError> {
    if crate::archive::padded_len(frame.len(), options.pad_unit as usize)? > max_brick_plain {
        return Ok(false);
    }
    let need_kib = brick_mem_need_kib_for_encoded_frames(
        std::iter::once(frame),
        options.pad_unit,
        options.max_frame_raw,
        None,
        0,
    )?;
    Ok(need_kib <= u64::from(effective_mem_limit(options.max_decoder_mem_kib)))
}

/// Coalesced frame encoder: encodes the complete frame with the chosen codec,
/// optional auto/manual filter chain, and explicit Zstd profile, then compares
/// against full unfiltered STORE without the 64 KiB prefix veto. This avoids
/// throwing away cross-file matches when only the first 64 KiB is incompressible.
fn encode_coalesce_frame(
    options: &M1PackOptions,
    raw: &[u8],
    max_brick_plain: usize,
    strategy: FrameStrategy,
) -> Result<Vec<u8>, PaktError> {
    let encode_with = |codec: M1Codec, filters: FilterChain| {
        encode_m1_frame_with_strategy(
            codec,
            raw,
            options.max_frame_raw,
            filters,
            None,
            0,
            options.xz_profile,
            strategy.zstd_profile,
        )
    };
    let store_len = store_frame_encoded_len(raw.len())?;
    let beats_store = |frame_len: usize| match options.codec {
        M1Codec::PaktLz => prefer_paktlz_over_store(frame_len, store_len),
        M1Codec::Xz => prefer_xz_over_store(frame_len, store_len),
        _ => frame_len < store_len,
    };

    let filters = if strategy.auto_filter {
        pick_auto_filters(options.codec, raw)?
    } else {
        options.filters
    };
    if options.codec != M1Codec::Store {
        let candidate = encode_with(options.codec, filters)?;
        if beats_store(candidate.len())
            && coalesce_frame_fits_budget(&candidate, options, max_brick_plain)?
        {
            return Ok(candidate);
        }
        if !filters.is_empty() {
            let unfiltered = encode_with(options.codec, FilterChain::empty())?;
            if beats_store(unfiltered.len())
                && coalesce_frame_fits_budget(&unfiltered, options, max_brick_plain)?
            {
                return Ok(unfiltered);
            }
        }
    }
    encode_with(M1Codec::Store, FilterChain::empty())
}
