//! Shared read-path concurrency policy and ordered brick window (M2-S7).
//!
//! The scheduler keeps at most `slots` brick jobs between dispatch and
//! ordered consumption. Each slot owns its result until the coordinator
//! consumes it; workers never block sending large results through a channel.
//! Bookkeeping locks cover only queue/slot state, never I/O or decoding.

use pakt_spec::error::{ErrorCode, PaktError};
use std::collections::VecDeque;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Condvar, Mutex};

/// Default read concurrency for M2 CLI and library wrappers.
pub const DEFAULT_READ_THREADS: usize = 1;
/// Upper bound on effective in-flight brick slots.
pub const MAX_READ_SLOTS: usize = 64;
/// Desktop CLI window budget when `--threads > 1` (96 MiB, local policy).
pub const DESKTOP_READ_WINDOW_BUDGET_KIB: u64 = 98_304;

/// Local single-brick decoder reservation in KiB for a declared archive limit.
/// Mirrors the M1/M2 24 MiB whole-brick contract without exposing codec internals.
pub fn single_brick_limit_kib(declared_max_decoder_mem_kib: u32) -> u64 {
    u64::from(crate::codec::effective_mem_limit(
        declared_max_decoder_mem_kib,
    ))
}

/// Default write concurrency for path-based and push-based packing.
pub const DEFAULT_WRITE_THREADS: usize = 1;
/// Upper bound on effective in-flight write frame slots.
pub const MAX_WRITE_SLOTS: usize = 64;
/// Desktop write window budget when `--threads > 1` (256 MiB, frozen by P0;
/// the budget bounds the sum of in-flight frame reservations, not process RSS).
pub const DESKTOP_WRITE_WINDOW_BUDGET_KIB: u64 = 262_144;

/// Single source of truth for the bounded ordered-window slot formula used by
/// both read and write options and by the `tuning` planner. `threads` is a
/// ceiling; the result is clamped by `max_slots` and the KiB budget, and is at
/// least 1 whenever `threads > 0`.
pub(crate) fn effective_slot_cap(
    threads: usize,
    max_slots: usize,
    budget_kib: u64,
    reserve_kib: u64,
) -> usize {
    if threads == 0 {
        return 0;
    }
    let reserve = reserve_kib.max(1);
    let budget_slots = (budget_kib / reserve) as usize;
    threads.min(max_slots).min(budget_slots).max(1)
}

/// Runtime options for the parallel write path.
///
/// `threads` is a requested ceiling; the effective ordered-window slot count
/// is further limited by `max_inflight_mem_kib`, the per-task reserve, and
/// [`MAX_WRITE_SLOTS`]. `WriteOptions::default()` and
/// [`WriteOptions::sequential`] both keep the historical single-thread path.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteOptions {
    threads: usize,
    max_inflight_mem_kib: u64,
}

impl Default for WriteOptions {
    fn default() -> Self {
        Self::sequential()
    }
}

impl WriteOptions {
    /// Sequential options used by existing library entry points.
    pub const fn sequential() -> Self {
        Self {
            threads: DEFAULT_WRITE_THREADS,
            max_inflight_mem_kib: DESKTOP_WRITE_WINDOW_BUDGET_KIB,
        }
    }

    /// Requested concurrency ceiling sharing the desktop write budget.
    pub const fn with_threads(threads: usize) -> Self {
        Self {
            threads,
            max_inflight_mem_kib: DESKTOP_WRITE_WINDOW_BUDGET_KIB,
        }
    }

    /// Explicit concurrency and window memory ceiling in KiB.
    pub const fn new(threads: usize, max_inflight_mem_kib: u64) -> Self {
        Self {
            threads,
            max_inflight_mem_kib,
        }
    }

    /// Requested thread ceiling.
    pub const fn threads(&self) -> usize {
        self.threads
    }

    /// Window memory ceiling in KiB.
    pub const fn max_inflight_mem_kib(&self) -> u64 {
        self.max_inflight_mem_kib
    }

    /// Validate runtime options before any archive state is created.
    pub fn validate(&self) -> Result<(), PaktError> {
        if self.threads == 0 {
            return Err(PaktError::new(ErrorCode::Arg, "threads must be at least 1"));
        }
        Ok(())
    }

    /// Effective ordered-window slot count for a single-frame working-memory
    /// reservation of `reserve_kib`. Zero threads yields zero slots; otherwise
    /// the result is at least 1 and at most [`MAX_WRITE_SLOTS`].
    pub fn effective_slots(&self, reserve_kib: u64) -> usize {
        effective_slot_cap(
            self.threads,
            MAX_WRITE_SLOTS,
            self.max_inflight_mem_kib,
            reserve_kib,
        )
    }
}

/// Runtime options for the parallel read path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadOptions {
    pub threads: usize,
    pub max_inflight_mem_kib: u64,
}

impl Default for ReadOptions {
    fn default() -> Self {
        Self {
            threads: DEFAULT_READ_THREADS,
            max_inflight_mem_kib: DESKTOP_READ_WINDOW_BUDGET_KIB,
        }
    }
}

impl ReadOptions {
    /// Sequential options used by existing library entry points.
    pub const fn sequential() -> Self {
        Self {
            threads: 1,
            max_inflight_mem_kib: DESKTOP_READ_WINDOW_BUDGET_KIB,
        }
    }

    /// CLI options: `threads` is the requested concurrency ceiling; explicit
    /// multi-thread requests share the 96 MiB desktop window budget.
    pub const fn with_threads(threads: usize) -> Self {
        Self {
            threads,
            max_inflight_mem_kib: DESKTOP_READ_WINDOW_BUDGET_KIB,
        }
    }

    pub const fn new(threads: usize, max_inflight_mem_kib: u64) -> Self {
        Self {
            threads,
            max_inflight_mem_kib,
        }
    }

    /// Validate runtime options before touching archive data.
    pub fn validate(&self) -> Result<(), PaktError> {
        if self.threads == 0 {
            return Err(PaktError::new(ErrorCode::Arg, "threads must be at least 1"));
        }
        Ok(())
    }

    /// Effective ordered-window slot count for an archive whose single-brick
    /// working-memory reservation is `reserve_kib`. `threads` is a ceiling;
    /// total bricks, the 64-slot cap and the window budget may reduce it.
    pub fn effective_slots(&self, total_bricks: u64, reserve_kib: u64) -> usize {
        if self.threads == 0 || total_bricks == 0 {
            return 0;
        }
        let brick_count = usize::try_from(total_bricks).unwrap_or(usize::MAX);
        effective_slot_cap(
            self.threads,
            MAX_READ_SLOTS,
            self.max_inflight_mem_kib,
            reserve_kib,
        )
        .min(brick_count)
        .max(1)
    }
}

struct WindowState<T> {
    queue: VecDeque<usize>,
    done: Vec<Option<Result<T, PaktError>>>,
    closed: bool,
}

struct Shared<T> {
    state: Mutex<WindowState<T>>,
    ready: Condvar,
}

#[cfg(test)]
thread_local! {
    static TEST_FAIL_SPAWN_AT: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

struct SlotGuard<'a, T> {
    shared: &'a Shared<T>,
    slot_capacity: usize,
    job: usize,
    armed: bool,
}

impl<T> Drop for SlotGuard<'_, T> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let slot = self.job % self.slot_capacity;
        if state.done[slot].is_none() {
            state.done[slot] = Some(Err(PaktError::new(
                ErrorCode::Format,
                "brick worker aborted before publishing a result",
            )));
            self.shared.ready.notify_all();
        }
    }
}

fn run_worker<T, F>(shared: &Shared<T>, slot_capacity: usize, work: &F)
where
    T: Send,
    F: Fn(usize) -> Result<T, PaktError> + Sync,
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
        let mut guard = SlotGuard {
            shared,
            slot_capacity,
            job,
            armed: true,
        };
        let result = catch_unwind(AssertUnwindSafe(|| work(job))).unwrap_or_else(|_| {
            Err(PaktError::new(
                ErrorCode::Format,
                "brick worker panicked during decode",
            ))
        });
        {
            let mut state = shared
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let slot = job % slot_capacity;
            if state.done[slot].is_none() {
                state.done[slot] = Some(result);
                shared.ready.notify_all();
            }
            guard.armed = false;
        }
    }
}

/// Run jobs `0..count` with at most `slots` live results and consume them in
/// ascending job index order. Worker errors are only returned when their job
/// is the next in order; higher-index errors never preempt lower-index work.
/// When `slots <= 1` the work runs inline on the caller thread.
pub(crate) fn for_each_ordered<T, F, C, E>(
    count: usize,
    slots: usize,
    work: F,
    mut consume: C,
) -> Result<(), E>
where
    T: Send,
    F: Fn(usize) -> Result<T, PaktError> + Sync,
    C: FnMut(usize, T) -> Result<(), E>,
    E: From<PaktError>,
{
    if count == 0 {
        return Ok(());
    }
    let capacity = slots.min(count).max(1);
    if capacity <= 1 {
        for job in 0..count {
            let value = work(job)?;
            consume(job, value)?;
        }
        return Ok(());
    }

    let initial = capacity.min(count);
    let shared = Shared {
        state: Mutex::new(WindowState {
            queue: (0..initial).collect(),
            done: (0..capacity).map(|_| None).collect(),
            closed: false,
        }),
        ready: Condvar::new(),
    };
    let spawn_result: Result<(), E> = std::thread::scope(|scope| {
        for attempt in 0..capacity {
            #[cfg(not(test))]
            let _ = attempt;
            let worker_shared = &shared;
            let worker_work = &work;
            #[cfg(test)]
            let inject_failure = TEST_FAIL_SPAWN_AT.with(|cell| cell.get() == Some(attempt));
            #[cfg(not(test))]
            let inject_failure = false;
            let spawned = if inject_failure {
                Err(std::io::Error::other("injected worker spawn failure"))
            } else {
                std::thread::Builder::new()
                    .name("pakt-read-worker".to_owned())
                    .spawn_scoped(scope, move || {
                        run_worker(worker_shared, capacity, worker_work);
                    })
            };
            if spawned.is_err() {
                let mut state = shared
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                state.closed = true;
                state.queue.clear();
                shared.ready.notify_all();
                return Err(PaktError::new(
                    ErrorCode::LocalBudget,
                    "failed to spawn brick worker thread",
                )
                .into());
            }
        }

        let mut next_dispatch = initial;
        let mut next_consume = 0usize;
        while next_consume < count {
            let result = {
                let mut state = shared
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let slot = next_consume % capacity;
                loop {
                    if let Some(result) = state.done[slot].take() {
                        break result;
                    }
                    state = shared
                        .ready
                        .wait(state)
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                }
            };
            match result {
                Ok(value) => {
                    if let Err(err) = consume(next_consume, value) {
                        let mut state = shared
                            .state
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        state.closed = true;
                        state.queue.clear();
                        shared.ready.notify_all();
                        return Err(err);
                    }
                    next_consume += 1;
                    if next_dispatch < count {
                        let mut state = shared
                            .state
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        state.queue.push_back(next_dispatch);
                        next_dispatch += 1;
                        shared.ready.notify_all();
                    }
                }
                Err(err) => {
                    let mut state = shared
                        .state
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    state.closed = true;
                    state.queue.clear();
                    shared.ready.notify_all();
                    return Err(err.into());
                }
            }
        }
        let mut state = shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.closed = true;
        shared.ready.notify_all();
        Ok(())
    });
    spawn_result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};

    #[test]
    fn effective_slots_respects_budget_threads_bricks_and_cap() {
        let opts = ReadOptions::new(8, 98_304);
        assert_eq!(opts.effective_slots(100, 24_576), 4);
        assert_eq!(opts.effective_slots(3, 24_576), 3);
        assert_eq!(ReadOptions::new(8, 24_576).effective_slots(100, 24_576), 1);
        assert_eq!(ReadOptions::new(64, u64::MAX).effective_slots(1_000, 1), 64);
        assert_eq!(opts.effective_slots(0, 24_576), 0);
        assert_eq!(ReadOptions::new(0, 98_304).effective_slots(100, 24_576), 0);
    }

    #[test]
    fn ordered_window_consumes_in_order_with_bounded_concurrency() {
        let active = AtomicUsize::new(0);
        let max_active = AtomicUsize::new(0);
        let mut consumed = Vec::new();
        for_each_ordered::<usize, _, _, PaktError>(
            16,
            4,
            |job| {
                let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                max_active.fetch_max(now, Ordering::SeqCst);
                std::thread::sleep(std::time::Duration::from_millis((15 - job % 15) as u64));
                active.fetch_sub(1, Ordering::SeqCst);
                Ok(job * 10)
            },
            |job, value| {
                consumed.push((job, value));
                Ok(())
            },
        )
        .expect("ordered window");
        assert_eq!(consumed, (0..16).map(|i| (i, i * 10)).collect::<Vec<_>>());
        assert!(max_active.load(Ordering::SeqCst) <= 4);
    }

    #[test]
    fn inline_window_uses_caller_thread() {
        let caller = std::thread::current().id();
        let seen = Mutex::new(Vec::new());
        for_each_ordered::<usize, _, _, PaktError>(
            3,
            1,
            |job| {
                seen.lock().expect("lock").push(std::thread::current().id());
                Ok(job)
            },
            |_, _| Ok(()),
        )
        .expect("inline");
        assert!(seen.lock().expect("lock").iter().all(|&id| id == caller));
    }

    #[test]
    fn error_order_waits_for_lower_jobs_even_when_higher_fails_first() {
        let barrier = Barrier::new(2);
        let mut consumed = Vec::new();
        let result = for_each_ordered::<usize, _, _, PaktError>(
            3,
            2,
            |job| match job {
                0 => {
                    barrier.wait();
                    std::thread::sleep(std::time::Duration::from_millis(30));
                    Err(PaktError::new(ErrorCode::Frame, "brick 0 failed"))
                }
                1 => {
                    barrier.wait();
                    Err(PaktError::new(ErrorCode::RawLen, "brick 1 failed first"))
                }
                _ => Ok(2),
            },
            |job, value| {
                consumed.push((job, value));
                Ok(())
            },
        );
        let err = result.expect_err("brick 0 must win");
        assert_eq!(err.code, ErrorCode::Frame);
        assert_eq!(err.context, "brick 0 failed");
        assert!(consumed.is_empty());
    }

    #[test]
    fn worker_panic_returns_deterministic_error_and_joins() {
        let result = for_each_ordered::<usize, _, _, PaktError>(
            2,
            2,
            |job| {
                if job == 1 {
                    panic!("injected worker panic");
                }
                Ok(job)
            },
            |_, _| Ok(()),
        );
        let err = result.expect_err("panic is fail-closed");
        assert_eq!(err.code, ErrorCode::Format);
        assert_eq!(err.context, "brick worker panicked during decode");
    }

    #[test]
    fn spawn_failure_closes_partial_window_and_returns_local_budget() {
        for fail_at in [0usize, 1] {
            TEST_FAIL_SPAWN_AT.with(|cell| cell.set(Some(fail_at)));
            let result = for_each_ordered::<usize, _, _, PaktError>(6, 3, Ok, |_, _| Ok(()));
            TEST_FAIL_SPAWN_AT.with(|cell| cell.set(None));
            let err = result.expect_err("injected spawn failure must fail closed");
            assert_eq!(err.code, ErrorCode::LocalBudget);
            assert_eq!(err.context, "failed to spawn brick worker thread");
        }
    }

    #[test]
    fn consume_error_stops_workers_and_returns_consume_error() {
        let started = Arc::new(AtomicUsize::new(0));
        let started_worker = Arc::clone(&started);
        let result = for_each_ordered::<usize, _, _, PaktError>(
            8,
            4,
            move |_job| {
                started_worker.fetch_add(1, Ordering::SeqCst);
                Ok(1usize)
            },
            |job, _| {
                if job == 1 {
                    Err(PaktError::new(ErrorCode::Arg, "consume stopped"))
                } else {
                    Ok(())
                }
            },
        );
        let err = result.expect_err("consume error wins");
        assert_eq!(err.code, ErrorCode::Arg);
        assert_eq!(err.context, "consume stopped");
    }
}
