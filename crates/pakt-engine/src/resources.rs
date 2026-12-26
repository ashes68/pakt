//! Central codec-capability and task-memory resource descriptors.
//!
//! Planning (`tuning.rs`), routing (`schedule.rs`) and execution
//! (`frame_window.rs`, `archive.rs`) all derive per-frame limits and memory
//! reservations from this module. Codec bitstream code stays in `codec.rs`;
//! this file answers only "what resources and frame cap does this codec need
//! for this mode". P0/P1 reservation numbers are frozen unless an explicit
//! recalibration record updates them; the 2026-12-26 multi-frame matrix
//! calibrated PaktLZ and PaktLZ-HC (see `docs/Pack-多帧峰值校准记录-v2.md`).

use crate::archive::{M1_MAX_FRAME_RAW, M2_FAST_MAX_FRAME_RAW};
use crate::codec::{encoder_workspace_upper_kib, M1Codec, XzProfile};

/// P0-frozen scratch reservation: 64 KiB sample probes (including filtered
/// sample copies), temporary buffers and small per-task allocations.
const PROBE_SCRATCH_KIB: u64 = 128;
/// P0-frozen fixed per-task bookkeeping reserve (frame header, queue slot,
/// small buffers). Conservatively above the observed steady overhead.
const FIXED_FRAME_TASK_OVERHEAD_KIB: u64 = 64;

/// Static capability and resource model for one frame codec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CodecDescriptor {
    codec: M1Codec,
}

impl CodecDescriptor {
    pub(crate) const fn new(codec: M1Codec) -> Self {
        Self { codec }
    }

    /// Whether this codec is excluded from the public stability promise.
    pub(crate) const fn experimental(self) -> bool {
        matches!(self.codec, M1Codec::PaktLzHc)
    }

    /// Default pack frame cap used by planning when the caller does not set a
    /// smaller explicit cap. PaktLZ/Zstd and every competition archive use the
    /// 4 MiB PaktLZ FAST ceiling; XZ alone keeps the 8 MiB M1 ceiling.
    pub(crate) fn pack_frame_cap(self, compete: bool) -> u32 {
        let mut cap = M1_MAX_FRAME_RAW;
        if self.experimental() {
            cap = cap.min(crate::paktlz::PAKTLZ_HC_MAX_FRAME_RAW as u32);
        }
        if compete || matches!(self.codec, M1Codec::PaktLz | M1Codec::Zstd) {
            cap = cap.min(M2_FAST_MAX_FRAME_RAW);
        }
        cap
    }

    /// Lower an explicit `M1PackOptions::max_frame_raw` exactly like the
    /// historical `with_effective_frame_cap`: PaktLZ-HC uses its format cap
    /// and competition uses the 4 MiB ceiling. Other modes keep the caller's
    /// value so existing archives remain byte-identical.
    pub(crate) fn lower_options_frame_cap(self, requested: u32, compete: bool) -> u32 {
        let mut cap = requested;
        if self.experimental() {
            cap = cap.min(crate::paktlz::PAKTLZ_HC_MAX_FRAME_RAW as u32);
        }
        if compete {
            cap = cap.min(M2_FAST_MAX_FRAME_RAW);
        }
        cap
    }

    /// Conservative encoder working-set ceiling in KiB under this codec and
    /// mode. Competing candidates are encoded sequentially in one worker, so
    /// competition takes the maximum across candidates.
    pub(crate) fn encoder_workspace_kib(
        self,
        max_frame_raw: u32,
        compete: bool,
        xz_profile: XzProfile,
    ) -> u64 {
        encoder_workspace_upper_kib(self.codec, max_frame_raw, compete, xz_profile)
    }

    /// P0-frozen per-frame working-memory reservation for the write window.
    pub(crate) fn write_task_reserve_kib(
        self,
        max_frame_raw: u32,
        xz_profile: XzProfile,
        compete: bool,
        has_filters: bool,
    ) -> u64 {
        let raw_kib = u64::from(max_frame_raw).div_ceil(1024);
        let filter_peak_kib = if has_filters {
            raw_kib.saturating_add(1)
        } else {
            0
        };
        let output_peak_kib = if compete {
            raw_kib.saturating_mul(2).saturating_add(4)
        } else {
            raw_kib.saturating_add(4)
        };
        let codec_workspace_kib = self.encoder_workspace_kib(max_frame_raw, compete, xz_profile);
        let allocator_slack_kib = raw_kib.div_ceil(8).saturating_add(16);
        raw_kib
            .saturating_add(filter_peak_kib)
            .saturating_add(output_peak_kib)
            .saturating_add(codec_workspace_kib)
            .saturating_add(PROBE_SCRATCH_KIB)
            .saturating_add(FIXED_FRAME_TASK_OVERHEAD_KIB)
            .saturating_add(allocator_slack_kib)
    }
}

pub(crate) const fn descriptor(codec: M1Codec) -> CodecDescriptor {
    CodecDescriptor::new(codec)
}

/// P0-frozen per-frame working-memory reservation for the write window.
///
/// Kept as a free function for existing internal callers; the formula lives in
/// [`CodecDescriptor::write_task_reserve_kib`].
#[cfg(test)]
pub(crate) fn write_task_reserve_kib_parts(
    codec: M1Codec,
    max_frame_raw: u32,
    xz_profile: XzProfile,
    compete: bool,
    has_filters: bool,
) -> u64 {
    descriptor(codec).write_task_reserve_kib(max_frame_raw, xz_profile, compete, has_filters)
}

/// Working-memory reservation for one in-flight STORE brick sealing job.
///
/// Peak residency is bounded by two whole brick buffers (`frames + plaintext`
/// or `plaintext + payload`) plus allocator slack and fixed bookkeeping.
pub(crate) fn store_seal_task_reserve_kib(max_brick_plain: usize) -> u64 {
    let plain_kib = u64::try_from(max_brick_plain)
        .unwrap_or(u64::MAX)
        .div_ceil(1024);
    let allocator_slack_kib = plain_kib.div_ceil(8).saturating_add(16);
    plain_kib
        .saturating_mul(2)
        .saturating_add(allocator_slack_kib)
        .saturating_add(FIXED_FRAME_TASK_OVERHEAD_KIB)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_frame_caps_match_frozen_planner_table() {
        let store = descriptor(M1Codec::Store);
        assert_eq!(store.pack_frame_cap(false), 8 * 1024 * 1024);
        assert_eq!(store.pack_frame_cap(true), 4 * 1024 * 1024);

        let paktlz = descriptor(M1Codec::PaktLz);
        assert_eq!(paktlz.pack_frame_cap(false), 4 * 1024 * 1024);
        assert_eq!(
            paktlz.lower_options_frame_cap(8 * 1024 * 1024, false),
            8 * 1024 * 1024
        );

        let zstd = descriptor(M1Codec::Zstd);
        assert_eq!(zstd.pack_frame_cap(false), 4 * 1024 * 1024);

        let xz = descriptor(M1Codec::Xz);
        assert_eq!(xz.pack_frame_cap(false), 8 * 1024 * 1024);
        assert_eq!(xz.pack_frame_cap(true), 4 * 1024 * 1024);
        assert_eq!(
            xz.lower_options_frame_cap(8 * 1024 * 1024, true),
            4 * 1024 * 1024
        );

        let hc = descriptor(M1Codec::PaktLzHc);
        assert!(hc.experimental());
        assert_eq!(
            hc.pack_frame_cap(false),
            crate::paktlz::PAKTLZ_HC_MAX_FRAME_RAW as u32
        );
    }

    #[test]
    fn hc_reserve_accounts_hash_chain_index_workspace() {
        let paktlz = descriptor(M1Codec::PaktLz);
        let hc = descriptor(M1Codec::PaktLzHc);
        let frame = crate::paktlz::PAKTLZ_HC_MAX_FRAME_RAW as u32;
        // 4 MiB frame: head table 16 MiB + 12 MiB input links (8 MiB window +
        // frame) + 12 MiB optional joined dictionary/frame copy, on top of the
        // frozen PaktLZ scratch formula. Task reserve is 107,220 KiB, so the
        // 256 MiB window admits two HC slots rather than four.
        assert_eq!(
            hc.write_task_reserve_kib(frame, XzProfile::Max, false, false),
            107_220
        );
        assert!(
            hc.write_task_reserve_kib(frame, XzProfile::Max, false, false)
                > paktlz.write_task_reserve_kib(frame, XzProfile::Max, false, false)
        );
    }

    #[test]
    fn store_reserve_matches_frozen_value() {
        assert_eq!(store_seal_task_reserve_kib(20 * 1024 * 1024 - 16), 43_600);
    }
}
