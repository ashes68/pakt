//! Bounded dynamic ordered window and worker pool for parallel frame encoding.
//!
//! This module owns the frame-specific contract and memory reservation; the
//! shared scheduling machinery lives in [`crate::ordered_window`]. It
//! deliberately knows nothing about archive state, writers, bricks, or
//! concrete codecs.

use crate::archive::M1PackOptions;
use crate::codec::{encoder_workspace_upper_kib, M1Codec, XzProfile};
use crate::ordered_window::OrderedWindow;
use pakt_spec::error::PaktError;
use std::sync::Arc;

/// P0-frozen scratch reservation: 64 KiB sample probes (including filtered
/// sample copies), temporary buffers and small per-task allocations.
const PROBE_SCRATCH_KIB: u64 = 128;
/// P0-frozen fixed per-task bookkeeping reserve (frame header, queue slot,
/// small buffers). Conservatively above the observed steady overhead.
const FIXED_FRAME_TASK_OVERHEAD_KIB: u64 = 64;

/// P0-frozen per-frame working-memory reservation for the write window.
///
/// This is the memory model shared by `WriteOptions::effective_slots` and the
/// `tuning` planner. It intentionally over-reserves relative to the measured
/// process peak; the budget limits the sum of in-flight task reservations, not
/// the process RSS (baseline, manifest, brick buffers and allocator retention
/// are outside the window). `has_filters` accounts for a full-frame filtered
/// copy when the filter chain is non-empty; empty chains use the zero-copy
/// fast path added in P1.
pub(crate) fn write_task_reserve_kib_parts(
    codec: M1Codec,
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
    let codec_workspace_kib =
        encoder_workspace_upper_kib(codec, max_frame_raw, compete, xz_profile);
    let allocator_slack_kib = raw_kib.div_ceil(8).saturating_add(16);
    raw_kib
        .saturating_add(filter_peak_kib)
        .saturating_add(output_peak_kib)
        .saturating_add(codec_workspace_kib)
        .saturating_add(PROBE_SCRATCH_KIB)
        .saturating_add(allocator_slack_kib)
        .saturating_add(FIXED_FRAME_TASK_OVERHEAD_KIB)
}

pub(crate) fn write_task_reserve_kib(options: &M1PackOptions) -> u64 {
    write_task_reserve_kib_parts(
        options.codec,
        options.max_frame_raw,
        options.xz_profile,
        options.compete,
        !options.filters.is_empty(),
    )
}

/// Working-memory reservation for one in-flight STORE brick sealing job.
///
/// The worker receives encoded STORE frames, builds the padded brick
/// plaintext, drops the frames, seals the brick and computes its Merkle leaf.
/// Peak residency is therefore `frames + plaintext` or `plaintext + payload`,
/// each bounded by `max_brick_plain`; the reservation covers two whole brick
/// buffers plus allocator slack and fixed bookkeeping. It intentionally limits
/// the sum of in-flight task reservations, not process RSS.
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

/// Pure per-frame encoder used by workers. It must not touch archive state or
/// external I/O; all mutable encoder state is local to one call.
pub(crate) trait FrameEncoder: Send + Sync + 'static {
    fn encode(&self, raw: &[u8]) -> Result<Vec<u8>, PaktError>;
}

impl<F> FrameEncoder for F
where
    F: Fn(&[u8]) -> Result<Vec<u8>, PaktError> + Send + Sync + 'static,
{
    fn encode(&self, raw: &[u8]) -> Result<Vec<u8>, PaktError> {
        self(raw)
    }
}

struct FrameJob {
    entry_index: usize,
    raw_len: u64,
    raw: Vec<u8>,
}

struct FrameResult {
    entry_index: usize,
    raw_len: u64,
    bytes: Vec<u8>,
}

#[derive(Debug)]
pub(crate) struct FrameOutput {
    pub(crate) entry_index: usize,
    pub(crate) raw_len: u64,
    pub(crate) result: Result<Vec<u8>, PaktError>,
}

/// Dynamic bounded ordered window for complete frame encodes.
pub(crate) struct FrameWindow {
    inner: OrderedWindow<FrameJob, FrameResult>,
}

impl FrameWindow {
    pub(crate) fn new(capacity: usize, encoder: Arc<dyn FrameEncoder>) -> Result<Self, PaktError> {
        let work = Arc::new(move |job: FrameJob| -> Result<FrameResult, PaktError> {
            let FrameJob {
                entry_index,
                raw_len,
                raw,
            } = job;
            let bytes = encoder.encode(&raw)?;
            Ok(FrameResult {
                entry_index,
                raw_len,
                bytes,
            })
        });
        Ok(Self {
            inner: OrderedWindow::new(capacity, "pakt-pack-worker", work)?,
        })
    }

    pub(crate) const fn capacity(&self) -> usize {
        self.inner.capacity()
    }

    pub(crate) fn in_flight(&self) -> usize {
        self.inner.in_flight()
    }

    pub(crate) fn submit(
        &mut self,
        entry_index: usize,
        raw_len: u64,
        raw: Vec<u8>,
    ) -> Result<(), PaktError> {
        self.inner.submit(FrameJob {
            entry_index,
            raw_len,
            raw,
        })
    }

    pub(crate) fn wait_next(&mut self) -> Result<FrameOutput, PaktError> {
        let result = self.inner.wait_next()?;
        Ok(FrameOutput {
            entry_index: result.entry_index,
            raw_len: result.raw_len,
            result: Ok(result.bytes),
        })
    }

    pub(crate) fn close(&mut self) {
        self.inner.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ordered_window::TEST_FAIL_SPAWN_AT;
    use pakt_spec::error::ErrorCode;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    #[test]
    fn store_seal_task_reserve_is_frozen() {
        // MAX_BRICK_STORED - 16 = 20,971,504 bytes = 20,480 KiB.
        assert_eq!(store_seal_task_reserve_kib(20 * 1024 * 1024 - 16), 43_600);
    }

    #[test]
    fn results_follow_submission_order_despite_worker_completion_order() {
        let active = Arc::new(AtomicUsize::new(0));
        let max_seen = Arc::new(AtomicUsize::new(0));
        let encoder = {
            let active = Arc::clone(&active);
            let max_seen = Arc::clone(&max_seen);
            Arc::new(move |raw: &[u8]| {
                let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                max_seen.fetch_max(now, Ordering::SeqCst);
                if raw[0] == 0 {
                    std::thread::sleep(Duration::from_millis(30));
                }
                active.fetch_sub(1, Ordering::SeqCst);
                Ok(vec![raw[0]])
            })
        };
        let mut window = FrameWindow::new(2, encoder).unwrap();
        window.submit(0, 1, vec![0]).unwrap();
        window.submit(1, 1, vec![1]).unwrap();
        assert_eq!(window.in_flight(), 2);
        let first = window.wait_next().unwrap();
        assert_eq!(first.result.unwrap(), vec![0]);
        assert_eq!(first.entry_index, 0);
        window.submit(2, 1, vec![2]).unwrap();
        assert_eq!(window.wait_next().unwrap().result.unwrap(), vec![1]);
        assert_eq!(window.wait_next().unwrap().result.unwrap(), vec![2]);
        assert_eq!(window.in_flight(), 0);
        assert_eq!(max_seen.load(Ordering::SeqCst), 2);
        window.close();
    }

    #[test]
    fn worker_panic_is_mapped_to_format_error_and_window_stays_joined() {
        let encoder = Arc::new(|raw: &[u8]| {
            if raw == b"panic" {
                panic!("injected worker panic");
            }
            Ok(raw.to_vec())
        });
        let mut window = FrameWindow::new(2, encoder).unwrap();
        window.submit(0, 5, b"panic".to_vec()).unwrap();
        let error = window.wait_next().unwrap_err();
        assert_eq!(error.code, ErrorCode::Format);
        assert!(error.context.contains("panicked"));
        window.close();
    }

    #[test]
    fn spawn_failure_cleans_up_created_workers() {
        TEST_FAIL_SPAWN_AT.with(|cell| cell.set(Some(1)));
        let encoder = Arc::new(|raw: &[u8]| Ok(raw.to_vec()));
        let result = FrameWindow::new(2, encoder);
        TEST_FAIL_SPAWN_AT.with(|cell| cell.set(None));
        let error = match result {
            Ok(_) => panic!("spawn failure was not injected"),
            Err(error) => error,
        };
        assert_eq!(error.code, ErrorCode::LocalBudget);
    }

    #[test]
    fn submit_rejects_full_window_and_closed_window() {
        let encoder = Arc::new(|raw: &[u8]| Ok(raw.to_vec()));
        let mut window = FrameWindow::new(2, encoder).unwrap();
        window.submit(0, 1, vec![1]).unwrap();
        window.submit(1, 1, vec![2]).unwrap();
        let error = window.submit(2, 1, vec![3]).unwrap_err();
        assert_eq!(error.code, ErrorCode::LocalBudget);
        window.close();
        let error = window.submit(3, 1, vec![4]).unwrap_err();
        assert_eq!(error.code, ErrorCode::LocalBudget);
    }
}
