//! Bounded dynamic ordered window and worker pool for parallel frame encoding.
//!
//! This module owns only scheduling: jobs are submitted by the coordinator,
//! workers run the pure frame encoder, and results become consumable strictly
//! in submission order. It deliberately knows nothing about archive state,
//! writers, keys, bricks, or concrete codecs.

use crate::archive::M1PackOptions;
use crate::codec::{encoder_workspace_upper_kib, M1Codec, XzProfile};
use pakt_spec::error::{ErrorCode, PaktError};
use std::collections::VecDeque;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{Builder, JoinHandle};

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
    seq: u64,
    entry_index: usize,
    raw_len: u64,
    raw: Vec<u8>,
}

pub(crate) struct FrameOutput {
    pub(crate) entry_index: usize,
    pub(crate) raw_len: u64,
    pub(crate) result: Result<Vec<u8>, PaktError>,
    seq: u64,
}

struct WindowState {
    queue: VecDeque<FrameJob>,
    done: Vec<Option<FrameOutput>>,
    closed: bool,
}

struct Shared {
    state: Mutex<WindowState>,
    ready: Condvar,
    encoder: Arc<dyn FrameEncoder>,
    capacity: usize,
}

struct SlotGuard {
    shared: Arc<Shared>,
    seq: u64,
    entry_index: usize,
    raw_len: u64,
    armed: bool,
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let slot = (self.seq % self.shared.capacity as u64) as usize;
        if state.done[slot].is_none() {
            state.done[slot] = Some(FrameOutput {
                entry_index: self.entry_index,
                raw_len: self.raw_len,
                result: Err(PaktError::new(
                    ErrorCode::Format,
                    "frame worker aborted before publishing a result",
                )),
                seq: self.seq,
            });
            self.shared.ready.notify_all();
        }
    }
}

#[cfg(test)]
thread_local! {
    static TEST_FAIL_SPAWN_AT: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

fn run_worker(shared: Arc<Shared>) {
    loop {
        let job = {
            let mut state = shared
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            loop {
                if state.closed {
                    return;
                }
                if let Some(job) = state.queue.pop_front() {
                    break job;
                }
                state = shared
                    .ready
                    .wait(state)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
            }
        };
        let mut guard = SlotGuard {
            shared: Arc::clone(&shared),
            seq: job.seq,
            entry_index: job.entry_index,
            raw_len: job.raw_len,
            armed: true,
        };
        let result = catch_unwind(AssertUnwindSafe(|| shared.encoder.encode(&job.raw)))
            .unwrap_or_else(|_| {
                Err(PaktError::new(
                    ErrorCode::Format,
                    "frame worker panicked during encode",
                ))
            });
        {
            let mut state = shared
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let slot = (job.seq % shared.capacity as u64) as usize;
            if state.done[slot].is_none() {
                state.done[slot] = Some(FrameOutput {
                    entry_index: job.entry_index,
                    raw_len: job.raw_len,
                    result,
                    seq: job.seq,
                });
                shared.ready.notify_all();
            }
            guard.armed = false;
        }
    }
}

/// Dynamic bounded ordered window. The coordinator submits at most
/// `capacity` jobs and consumes results strictly in sequence order.
pub(crate) struct FrameWindow {
    shared: Arc<Shared>,
    workers: Vec<JoinHandle<()>>,
    capacity: usize,
    next_seq: u64,
    next_consume: u64,
}

impl FrameWindow {
    pub(crate) fn new(capacity: usize, encoder: Arc<dyn FrameEncoder>) -> Result<Self, PaktError> {
        if capacity == 0 {
            return Err(PaktError::new(
                ErrorCode::Arg,
                "frame window capacity must be at least 1",
            ));
        }
        let shared = Arc::new(Shared {
            state: Mutex::new(WindowState {
                queue: VecDeque::new(),
                done: (0..capacity).map(|_| None).collect(),
                closed: false,
            }),
            ready: Condvar::new(),
            encoder,
            capacity,
        });
        let mut workers = Vec::with_capacity(capacity);
        for attempt in 0..capacity {
            #[cfg(not(test))]
            let _ = attempt;
            #[cfg(test)]
            let inject_failure = TEST_FAIL_SPAWN_AT.with(|cell| cell.get() == Some(attempt));
            #[cfg(not(test))]
            let inject_failure = false;
            let worker_shared = Arc::clone(&shared);
            let spawned = if inject_failure {
                Err(std::io::Error::other("injected frame worker spawn failure"))
            } else {
                Builder::new()
                    .name("pakt-pack-worker".to_owned())
                    .spawn(move || run_worker(worker_shared))
            };
            match spawned {
                Ok(handle) => workers.push(handle),
                Err(_) => {
                    {
                        let mut state = shared
                            .state
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        state.closed = true;
                        state.queue.clear();
                        shared.ready.notify_all();
                    }
                    for handle in workers {
                        let _ = handle.join();
                    }
                    return Err(PaktError::new(
                        ErrorCode::LocalBudget,
                        "failed to spawn frame worker thread",
                    ));
                }
            }
        }
        Ok(Self {
            shared,
            workers,
            capacity,
            next_seq: 0,
            next_consume: 0,
        })
    }

    pub(crate) const fn capacity(&self) -> usize {
        self.capacity
    }

    pub(crate) fn in_flight(&self) -> usize {
        (self.next_seq - self.next_consume) as usize
    }

    pub(crate) fn submit(
        &mut self,
        entry_index: usize,
        raw_len: u64,
        raw: Vec<u8>,
    ) -> Result<(), PaktError> {
        if self.in_flight() >= self.capacity {
            return Err(PaktError::new(
                ErrorCode::LocalBudget,
                "frame window is full",
            ));
        }
        let seq = self.next_seq;
        let slot = (seq % self.capacity as u64) as usize;
        {
            let mut state = self
                .shared
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if state.closed {
                return Err(PaktError::new(
                    ErrorCode::LocalBudget,
                    "frame window is closed",
                ));
            }
            if state.done[slot].is_some() {
                return Err(PaktError::new(
                    ErrorCode::Format,
                    "frame window slot is still occupied",
                ));
            }
            state.queue.push_back(FrameJob {
                seq,
                entry_index,
                raw_len,
                raw,
            });
            self.shared.ready.notify_all();
        }
        self.next_seq += 1;
        Ok(())
    }

    pub(crate) fn wait_next(&mut self) -> Result<FrameOutput, PaktError> {
        if self.next_consume >= self.next_seq {
            return Err(PaktError::new(
                ErrorCode::Format,
                "no in-flight frame to wait for",
            ));
        }
        let seq = self.next_consume;
        let slot = (seq % self.capacity as u64) as usize;
        let output = {
            let mut state = self
                .shared
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            loop {
                if let Some(output) = state.done[slot].take() {
                    break output;
                }
                if state.closed {
                    return Err(PaktError::new(
                        ErrorCode::Format,
                        "frame window closed before result was published",
                    ));
                }
                state = self
                    .shared
                    .ready
                    .wait(state)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
            }
        };
        if output.seq != seq {
            return Err(PaktError::new(
                ErrorCode::Format,
                "frame window result sequence mismatch",
            ));
        }
        self.next_consume += 1;
        Ok(output)
    }

    pub(crate) fn close(&mut self) {
        if self.workers.is_empty() {
            return;
        }
        {
            let mut state = self
                .shared
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.closed = true;
            state.queue.clear();
            self.shared.ready.notify_all();
        }
        for handle in self.workers.drain(..) {
            let _ = handle.join();
        }
    }
}

impl Drop for FrameWindow {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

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
        let output = window.wait_next().unwrap();
        let error = output.result.unwrap_err();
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
