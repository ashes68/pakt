//! Shared ordered-window state machine and the owned persistent-worker adapter.

use pakt_spec::error::{ErrorCode, PaktError};
use std::collections::VecDeque;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{Builder, JoinHandle};

/// Type-erased pure job function accepted by an owned [`OrderedWindow`].
pub(crate) type OrderedWork<J, O> = dyn Fn(J) -> Result<O, PaktError> + Send + Sync + 'static;

pub(crate) struct PendingJob<J> {
    pub(crate) seq: u64,
    pub(crate) input: J,
}

struct JobDone<O> {
    seq: u64,
    result: Result<O, PaktError>,
}

struct WindowState<J, O> {
    queue: VecDeque<PendingJob<J>>,
    done: Vec<Option<JobDone<O>>>,
    closed: bool,
}

/// Queue and fixed-slot result storage shared by the coordinator and workers.
/// The lock is only held for bookkeeping, never while running user work.
pub(crate) struct Shared<J, O> {
    state: Mutex<WindowState<J, O>>,
    ready: Condvar,
    capacity: usize,
}

/// Coordinator-side ordered window state shared by both scheduler adapters.
pub(crate) struct Core<J, O> {
    shared: Arc<Shared<J, O>>,
    next_seq: u64,
    next_consume: u64,
}

impl<J, O> Core<J, O> {
    pub(crate) fn new(capacity: usize) -> Result<Self, PaktError> {
        if capacity == 0 {
            return Err(PaktError::new(
                ErrorCode::Arg,
                "ordered window capacity must be at least 1",
            ));
        }
        let shared = Arc::new(Shared {
            state: Mutex::new(WindowState {
                queue: VecDeque::new(),
                done: (0..capacity).map(|_| None).collect(),
                closed: false,
            }),
            ready: Condvar::new(),
            capacity,
        });
        Ok(Self {
            shared,
            next_seq: 0,
            next_consume: 0,
        })
    }

    pub(crate) fn capacity(&self) -> usize {
        self.shared.capacity
    }

    pub(crate) fn shared(&self) -> &Arc<Shared<J, O>> {
        &self.shared
    }

    pub(crate) fn in_flight(&self) -> usize {
        (self.next_seq - self.next_consume) as usize
    }

    pub(crate) fn submit(&mut self, input: J) -> Result<(), PaktError> {
        if self.in_flight() >= self.capacity() {
            return Err(PaktError::new(
                ErrorCode::LocalBudget,
                "ordered window is full",
            ));
        }
        let seq = self.next_seq;
        let slot = (seq % self.capacity() as u64) as usize;
        {
            let mut state = self
                .shared
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if state.closed {
                return Err(PaktError::new(
                    ErrorCode::LocalBudget,
                    "ordered window is closed",
                ));
            }
            if state.done[slot].is_some() {
                return Err(PaktError::new(
                    ErrorCode::Format,
                    "ordered window slot is still occupied",
                ));
            }
            state.queue.push_back(PendingJob { seq, input });
            self.shared.ready.notify_all();
        }
        self.next_seq += 1;
        Ok(())
    }

    pub(crate) fn wait_next(&mut self) -> Result<O, PaktError> {
        if self.next_consume >= self.next_seq {
            return Err(PaktError::new(
                ErrorCode::Format,
                "no in-flight ordered job to wait for",
            ));
        }
        let seq = self.next_consume;
        let slot = (seq % self.capacity() as u64) as usize;
        let done = {
            let mut state = self
                .shared
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            loop {
                if let Some(done) = state.done[slot].take() {
                    break done;
                }
                if state.closed {
                    return Err(PaktError::new(
                        ErrorCode::Format,
                        "ordered window closed before result was published",
                    ));
                }
                state = self
                    .shared
                    .ready
                    .wait(state)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
            }
        };
        if done.seq != seq {
            return Err(PaktError::new(
                ErrorCode::Format,
                "ordered window result sequence mismatch",
            ));
        }
        self.next_consume += 1;
        done.result
    }

    pub(crate) fn close(&self) {
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.closed = true;
        state.queue.clear();
        self.shared.ready.notify_all();
    }
}

struct SlotGuard<'a, J, O> {
    shared: &'a Shared<J, O>,
    seq: u64,
    armed: bool,
}

impl<J, O> Drop for SlotGuard<'_, J, O> {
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
            state.done[slot] = Some(JobDone {
                seq: self.seq,
                result: Err(PaktError::new(
                    ErrorCode::Format,
                    "ordered worker aborted before publishing a result",
                )),
            });
            self.shared.ready.notify_all();
        }
    }
}

#[cfg(test)]
pub(crate) mod test_hooks {
    use std::cell::Cell;

    thread_local! {
        static FAIL_SPAWN_AT: Cell<Option<usize>> = const { Cell::new(None) };
    }

    pub(crate) fn set_fail_spawn_at(at: Option<usize>) {
        FAIL_SPAWN_AT.with(|cell| cell.set(at));
    }

    pub(crate) fn should_fail_spawn(attempt: usize) -> bool {
        FAIL_SPAWN_AT.with(|cell| cell.get() == Some(attempt))
    }
}

#[cfg(not(test))]
pub(crate) mod test_hooks {
    pub(crate) fn should_fail_spawn(_attempt: usize) -> bool {
        false
    }
}

/// Shared worker loop used by both the owned and scoped adapters.
pub(crate) fn run_worker<J, O, F>(shared: &Shared<J, O>, work: &F)
where
    J: Send,
    O: Send,
    F: Fn(J) -> Result<O, PaktError> + Sync + ?Sized,
{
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
        let PendingJob { seq, input } = job;
        let mut guard = SlotGuard {
            shared,
            seq,
            armed: true,
        };
        let result = catch_unwind(AssertUnwindSafe(|| work(input))).unwrap_or_else(|_| {
            Err(PaktError::new(
                ErrorCode::Format,
                "ordered worker panicked during work",
            ))
        });
        {
            let mut state = shared
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let slot = (seq % shared.capacity as u64) as usize;
            if state.done[slot].is_none() {
                state.done[slot] = Some(JobDone { seq, result });
                shared.ready.notify_all();
            }
            guard.armed = false;
        }
    }
}

/// Dynamic bounded ordered window backed by persistent worker threads.
///
/// The coordinator submits at most `capacity` jobs and consumes results strictly
/// in sequence order. Workers own their inputs and never touch archive state.
pub(crate) struct OrderedWindow<J, O> {
    core: Core<J, O>,
    workers: Vec<JoinHandle<()>>,
}

impl<J: Send + 'static, O: Send + 'static> OrderedWindow<J, O> {
    /// Spawn `capacity` workers named `worker_name` running the pure `work`
    /// closure. Spawn failure closes the window and joins any workers already
    /// created before returning `E_LOCAL_BUDGET`.
    pub(crate) fn new(
        capacity: usize,
        worker_name: &'static str,
        work: Arc<OrderedWork<J, O>>,
    ) -> Result<Self, PaktError> {
        let core = Core::new(capacity)?;
        let mut workers = Vec::with_capacity(capacity);
        for attempt in 0..capacity {
            let worker_shared = Arc::clone(core.shared());
            let worker_work = Arc::clone(&work);
            let spawned = if test_hooks::should_fail_spawn(attempt) {
                Err(std::io::Error::other(
                    "injected ordered worker spawn failure",
                ))
            } else {
                Builder::new().name(worker_name.to_owned()).spawn(move || {
                    run_worker(worker_shared.as_ref(), worker_work.as_ref());
                })
            };
            match spawned {
                Ok(handle) => workers.push(handle),
                Err(_) => {
                    core.close();
                    for handle in workers {
                        let _ = handle.join();
                    }
                    return Err(PaktError::new(
                        ErrorCode::LocalBudget,
                        "failed to spawn ordered worker thread",
                    ));
                }
            }
        }
        Ok(Self { core, workers })
    }

    pub(crate) fn in_flight(&self) -> usize {
        self.core.in_flight()
    }

    pub(crate) fn submit(&mut self, input: J) -> Result<(), PaktError> {
        self.core.submit(input)
    }

    pub(crate) fn wait_next(&mut self) -> Result<O, PaktError> {
        self.core.wait_next()
    }
}

impl<J, O> OrderedWindow<J, O> {
    pub(crate) fn capacity(&self) -> usize {
        self.core.capacity()
    }

    /// Close the queue, wake workers, and join them. Safe to call repeatedly.
    pub(crate) fn close(&mut self) {
        if self.workers.is_empty() {
            return;
        }
        self.core.close();
        for handle in self.workers.drain(..) {
            let _ = handle.join();
        }
    }
}

impl<J, O> Drop for OrderedWindow<J, O> {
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
    fn results_follow_submission_order_and_bound_workers() {
        let active = Arc::new(AtomicUsize::new(0));
        let max_seen = Arc::new(AtomicUsize::new(0));
        let work = {
            let active = Arc::clone(&active);
            let max_seen = Arc::clone(&max_seen);
            Arc::new(move |value: u8| -> Result<u8, PaktError> {
                let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                max_seen.fetch_max(now, Ordering::SeqCst);
                if value == 0 {
                    std::thread::sleep(Duration::from_millis(25));
                }
                active.fetch_sub(1, Ordering::SeqCst);
                Ok(value)
            })
        };
        let mut window = OrderedWindow::new(2, "pakt-test-worker", work).unwrap();
        window.submit(0).unwrap();
        window.submit(1).unwrap();
        assert_eq!(window.in_flight(), 2);
        assert_eq!(window.wait_next().unwrap(), 0);
        window.submit(2).unwrap();
        assert_eq!(window.wait_next().unwrap(), 1);
        assert_eq!(window.wait_next().unwrap(), 2);
        assert_eq!(window.in_flight(), 0);
        assert_eq!(max_seen.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn worker_panic_is_mapped_to_format_error() {
        let work = Arc::new(|raw: &[u8]| -> Result<u8, PaktError> {
            if raw == b"panic" {
                panic!("injected ordered worker panic");
            }
            Ok(raw[0])
        });
        let mut window = OrderedWindow::new(2, "pakt-test-worker", work).unwrap();
        window.submit(b"panic".as_slice()).unwrap();
        let error = window.wait_next().unwrap_err();
        assert_eq!(error.code, ErrorCode::Format);
        assert!(error.context.contains("panicked"));
    }

    #[test]
    fn spawn_failure_cleans_up_created_workers() {
        for fail_at in [0usize, 1] {
            test_hooks::set_fail_spawn_at(Some(fail_at));
            let work = Arc::new(|value: u8| -> Result<u8, PaktError> { Ok(value) });
            let result = OrderedWindow::new(2, "pakt-test-worker", work);
            test_hooks::set_fail_spawn_at(None);
            let error = match result {
                Ok(_) => panic!("spawn failure was not injected"),
                Err(error) => error,
            };
            assert_eq!(error.code, ErrorCode::LocalBudget);
        }
    }

    #[test]
    fn submit_rejects_full_and_closed_windows() {
        let work = Arc::new(|value: u8| -> Result<u8, PaktError> { Ok(value) });
        let mut window = OrderedWindow::new(2, "pakt-test-worker", work).unwrap();
        window.submit(1).unwrap();
        window.submit(2).unwrap();
        let error = window.submit(3).unwrap_err();
        assert_eq!(error.code, ErrorCode::LocalBudget);
        window.close();
        let error = window.submit(4).unwrap_err();
        assert_eq!(error.code, ErrorCode::LocalBudget);
    }
}
