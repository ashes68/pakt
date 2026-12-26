//! Encoding strategy for whole data frames (codec selection policies).
//!
//! Codec bitstreams stay pure in `codec.rs` / `paktlz.rs`; this module owns the
//! archive-level decisions around them: non-competing STORE pre-check/fallback,
//! competing candidate generation, deterministic ranking, sample fast exit, and
//! memory/brick fit verification. Keeping these policies here prevents
//! `archive.rs` (container assembly) and `codec.rs` (pure encode/decode) from
//! accumulating mode-specific heuristics. The emitted bytes are unchanged.

use crate::archive::{encode_m1_frame_with_dict_profile, M1PackOptions};
use crate::codec::{
    decode_frame_body_with_dict, effective_mem_limit, encode_frame_body_with_dict_profile, M1Codec,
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

pub(crate) fn encode_data_frame(
    options: &M1PackOptions,
    raw: &[u8],
    dict: Option<&[u8]>,
    dict_ref: u64,
    max_brick_plain: usize,
) -> Result<Vec<u8>, PaktError> {
    let encode = |candidate: FrameCandidate, bytes: &[u8]| {
        let (dict, dict_ref) = if candidate.codec == options.codec {
            (dict, dict_ref)
        } else {
            (None, 0)
        };
        encode_m1_frame_with_dict_profile(
            candidate.codec,
            bytes,
            options.max_frame_raw,
            candidate.filters,
            dict,
            dict_ref,
            options.xz_profile,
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
