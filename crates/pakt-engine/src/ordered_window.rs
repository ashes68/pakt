//! Generic bounded ordered work window used by write-side parallel stages.
//!
//! Jobs are submitted by the coordinator; worker threads run a pure closure
//! over an owned input and publish results into fixed slots. Results (and
//! errors) become consumable strictly in submission order. This module owns
//! only scheduling and worker lifecycle: it knows nothing about frames,
//! bricks, keys, writers or archive state.

use pakt_spec::error::{ErrorCode, PaktError};
use std::collections::VecDeque;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{Builder, JoinHandle};

pub(crate) type OrderedWork<J, O> = dyn Fn(J) -> Result<O, PaktError> + Send + Sync + 'static;

struct PendingJob<J> {
    seq: u64,
    input: J,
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

struct Shared<J, O> {
    state: Mutex<WindowState<J, O>>,
    ready: Condvar,
    work: Arc<OrderedWork<J, O>>,
    capacity: usize,
}

struct SlotGuard<J, O> {
    shared: Arc<Shared<J, O>>,
    seq: u64,
    armed: bool,
}

impl<J, O> Drop for SlotGuard<J, O> {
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
std::thread_local! {
    pub(crate) static TEST_FAIL_SPAWN_AT: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

fn run_worker<J, O>(shared: Arc<Shared<J, O>>) {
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
            shared: Arc::clone(&shared),
            seq,
            armed: true,
        };
        let result = catch_unwind(AssertUnwindSafe(|| (shared.work)(input))).unwrap_or_else(|_| {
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

/// Dynamic bounded ordered window. The coordinator submits at most
/// `capacity` jobs and consumes results strictly in sequence order. A job
/// takes ownership of its input so workers can drop intermediate buffers
/// early; the worker closure must be pure and must not touch archive state.
pub(crate) struct OrderedWindow<J, O> {
    shared: Arc<Shared<J, O>>,
    workers: Vec<JoinHandle<()>>,
    capacity: usize,
    next_seq: u64,
    next_consume: u64,
}

impl<J: Send + 'static, O: Send + 'static> OrderedWindow<J, O> {
    pub(crate) fn new(
        capacity: usize,
        worker_name: &'static str,
        work: Arc<OrderedWork<J, O>>,
    ) -> Result<Self, PaktError> {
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
            work,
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
                Err(std::io::Error::other(
                    "injected ordered worker spawn failure",
                ))
            } else {
                Builder::new()
                    .name(worker_name.to_owned())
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
                        "failed to spawn ordered worker thread",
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

    pub(crate) fn submit(&mut self, input: J) -> Result<(), PaktError> {
        if self.in_flight() >= self.capacity {
            return Err(PaktError::new(
                ErrorCode::LocalBudget,
                "ordered window is full",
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
        let slot = (seq % self.capacity as u64) as usize;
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
}

impl<J, O> OrderedWindow<J, O> {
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

impl<J, O> Drop for OrderedWindow<J, O> {
    fn drop(&mut self) {
        self.close();
    }
}
