//! Bounded dynamic ordered window and worker pool for parallel frame encoding.
//!
//! This module owns the frame-specific contract and memory reservation; the
//! shared scheduling machinery lives in the internal `scheduler` module. It
//! deliberately knows nothing about archive state, writers, bricks, or
//! concrete codecs.

#[cfg(test)]
use crate::resources::store_seal_task_reserve_kib;
use crate::scheduler::OrderedWindow;
use pakt_spec::error::PaktError;
use std::sync::Arc;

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

    pub(crate) fn capacity(&self) -> usize {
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
