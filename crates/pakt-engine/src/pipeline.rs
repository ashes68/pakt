//! Public read/write concurrency options and desktop window budgets.
//!
//! The slot-count formula lives in `crate::scheduler::effective_slot_cap`; the
//! ordered worker window implementations live in the internal `scheduler`
//! module. This module only owns the Pakt-facing option types, defaults and
//! budgets.

use crate::scheduler::effective_slot_cap;
use pakt_spec::error::{ErrorCode, PaktError};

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

#[cfg(test)]
mod tests {
    use super::*;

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
}
