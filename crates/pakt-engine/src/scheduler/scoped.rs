//! Scoped parallel-for adapter over the shared ordered-window core.

use super::ordered::{run_worker, test_hooks, Core};
use pakt_spec::error::{ErrorCode, PaktError};
use std::thread::Builder;

/// Run jobs `0..count` with at most `slots` live results and consume them in
/// ascending job index order.
///
/// Worker errors are only returned when their job is the next in order;
/// higher-index errors never preempt lower-index work. When `slots <= 1` the
/// work runs inline on the caller thread without spawning workers. Scoped
/// worker threads borrow `work`; all workers are joined before this function
/// returns.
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
    let mut core = Core::new(capacity)?;
    for job in 0..initial {
        core.submit(job)?;
    }
    let shared = core.shared().clone();
    std::thread::scope(|scope| {
        for attempt in 0..capacity {
            if test_hooks::should_fail_spawn(attempt) {
                core.close();
                return Err(PaktError::new(
                    ErrorCode::LocalBudget,
                    "failed to spawn brick worker thread",
                )
                .into());
            }
            let worker_shared = shared.as_ref();
            let worker_work = &work;
            let spawned = Builder::new()
                .name("pakt-read-worker".to_owned())
                .spawn_scoped(scope, move || {
                    run_worker(worker_shared, worker_work);
                });
            if spawned.is_err() {
                core.close();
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
            match core.wait_next() {
                Ok(value) => {
                    if let Err(err) = consume(next_consume, value) {
                        core.close();
                        return Err(err);
                    }
                    next_consume += 1;
                    if next_dispatch < count {
                        if let Err(err) = core.submit(next_dispatch) {
                            core.close();
                            return Err(err.into());
                        }
                        next_dispatch += 1;
                    }
                }
                Err(err) => {
                    core.close();
                    return Err(err.into());
                }
            }
        }
        core.close();
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scheduler::ordered::test_hooks;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier, Mutex};
    use std::time::Duration;

    #[test]
    fn consumes_in_order_with_bounded_concurrency() {
        let active = AtomicUsize::new(0);
        let max_active = AtomicUsize::new(0);
        let mut consumed = Vec::new();
        for_each_ordered::<usize, _, _, PaktError>(
            16,
            4,
            |job| {
                let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                max_active.fetch_max(now, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis((15 - job % 15) as u64));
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
                    std::thread::sleep(Duration::from_millis(25));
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
    fn worker_panic_returns_deterministic_error() {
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
        assert_eq!(err.context, "ordered worker panicked during work");
    }

    #[test]
    fn spawn_failure_closes_partial_window_and_returns_local_budget() {
        for fail_at in [0usize, 1] {
            test_hooks::set_fail_spawn_at(Some(fail_at));
            let result = for_each_ordered::<usize, _, _, PaktError>(6, 3, Ok, |_, _| Ok(()));
            test_hooks::set_fail_spawn_at(None);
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
