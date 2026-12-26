//! Pakt-specific execution routing derived from public options and task reserve.
//!
//! This module is the single place that turns `WriteOptions`/`ReadOptions` plus
//! archive parameters into the concrete parallel route used by `tuning.rs`,
//! `stream.rs` and `layout.rs`: frame window, STORE seal window, brick-level
//! read, or intra-brick frame parallel. Generic queue/worker machinery lives in
//! `pakt-scheduler`; codec capability and task-memory reservation formulas
//! live in `resources.rs` / `frame_window.rs`.

use crate::archive::M1PackOptions;
use crate::codec::M1Codec;
use crate::pipeline::{ReadOptions, WriteOptions};
use crate::resources::{descriptor, store_seal_task_reserve_kib};

/// Concrete write-side execution route selected for one archive operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WriteRoute {
    /// Run everything inline on the coordinator thread.
    Sync,
    /// Encode complete frames on a bounded ordered `FrameWindow`.
    FrameParallel { slots: usize },
    /// Assemble/seal/hash STORE bricks on a bounded ordered `SealWindow`.
    StoreSealParallel { slots: usize },
}

impl WriteRoute {
    pub(crate) const fn is_frame_parallel(&self) -> bool {
        matches!(self, Self::FrameParallel { .. })
    }

    pub(crate) const fn is_store_seal_parallel(&self) -> bool {
        matches!(self, Self::StoreSealParallel { .. })
    }

    #[cfg(test)]
    pub(crate) const fn slots(&self) -> usize {
        match self {
            Self::Sync => 1,
            Self::FrameParallel { slots } | Self::StoreSealParallel { slots } => *slots,
        }
    }
}

/// Write-side plan outcome: route plus the exact reserve/budget used to derive
/// its slots. `stream.rs` consumes `route`; `tuning.rs` reports the same three
/// values in its public `ExecutionPlan` so planning and execution cannot drift.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WriteSchedule {
    pub(crate) route: WriteRoute,
    pub(crate) reserve_kib: u64,
    pub(crate) budget_kib: u64,
}

#[cfg(test)]
impl WriteSchedule {
    pub(crate) const fn slots(&self) -> usize {
        self.route.slots()
    }
}

/// Pure write-route decision from already-resolved pure-STORE classification,
/// runtime options and one-task reserve. Shared by `plan_write` (execution)
/// and `tuning::plan_execution` (planning) so both always agree.
pub(crate) fn write_schedule_from_parts(
    pure_store: bool,
    write_options: WriteOptions,
    reserve_kib: u64,
) -> WriteSchedule {
    let budget_kib = write_options.max_inflight_mem_kib();
    if write_options.threads() <= 1 {
        return WriteSchedule {
            route: WriteRoute::Sync,
            reserve_kib,
            budget_kib,
        };
    }
    let slots = write_options.effective_slots(reserve_kib);
    let route = if slots <= 1 {
        WriteRoute::Sync
    } else if pure_store {
        WriteRoute::StoreSealParallel { slots }
    } else {
        WriteRoute::FrameParallel { slots }
    };
    WriteSchedule {
        route,
        reserve_kib,
        budget_kib,
    }
}

/// Pure write-route decision for finalized pack options and window options.
/// Pure STORE (`Store && !compete`) routes to the seal window; other codecs and
/// `--compete` route to the frame window. A one-slot budget keeps the
/// historical synchronous path.
pub(crate) fn plan_write(
    options: &M1PackOptions,
    write_options: WriteOptions,
    max_brick_plain: usize,
) -> WriteSchedule {
    let pure_store = options.codec == M1Codec::Store && !options.compete;
    let reserve_kib = if pure_store {
        store_seal_task_reserve_kib(max_brick_plain)
    } else {
        descriptor(options.codec).write_task_reserve_kib(
            options.max_frame_raw,
            options.xz_profile,
            options.compete,
            !options.filters.is_empty(),
        )
    };
    write_schedule_from_parts(pure_store, write_options, reserve_kib)
}

/// Read-side routing outcome for one verify/extract/stream operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReadSchedule {
    /// Bounded in-flight brick slots (0 or 1 means run without brick workers).
    pub(crate) brick_slots: usize,
    /// Concrete worker count for intra-brick frame decoding when brick-level
    /// parallelism is not active; always 1 when brick workers are active to
    /// avoid nested oversubscription.
    pub(crate) frame_workers: usize,
}

impl ReadSchedule {
    pub(crate) const fn brick_parallel(&self) -> bool {
        self.brick_slots > 1
    }
}

/// Pure read-route decision shared by verify, stream-file extraction and
/// intra-brick parsing callers.
///
/// `parallel_bricks` is the number of useful brick jobs (for verify this is the
/// count of non-manifest/non-PARITY data bricks; for member streaming it is the
/// number of brick runs). When the effective window cannot hold at least two
/// bricks, the requested thread count is spent on intra-brick frame decoding
/// instead, never both.
pub(crate) fn plan_read(
    options: ReadOptions,
    total_bricks: u64,
    reserve_kib: u64,
    parallel_bricks: usize,
) -> ReadSchedule {
    let brick_slots = options
        .effective_slots(total_bricks, reserve_kib)
        .min(parallel_bricks);
    if brick_slots > 1 {
        ReadSchedule {
            brick_slots,
            frame_workers: 1,
        }
    } else {
        ReadSchedule {
            brick_slots,
            frame_workers: options.threads.max(1),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::{M1_MAX_DECODER_MEM_KIB, M1_MAX_FRAME_RAW};
    use crate::codec::XzProfile;
    use pakt_spec::consts::MAX_BRICK_STORED;

    fn max_brick_plain() -> usize {
        usize::try_from(MAX_BRICK_STORED - 16).expect("fits usize")
    }

    #[test]
    fn write_route_separates_sync_frame_and_store_seal() {
        let store = M1PackOptions {
            codec: M1Codec::Store,
            ..M1PackOptions::default()
        };
        assert_eq!(
            plan_write(&store, WriteOptions::sequential(), max_brick_plain()).route,
            WriteRoute::Sync
        );
        assert_eq!(
            plan_write(&store, WriteOptions::with_threads(4), max_brick_plain()).route,
            WriteRoute::StoreSealParallel { slots: 4 }
        );

        let compete_store = M1PackOptions {
            codec: M1Codec::Store,
            compete: true,
            ..M1PackOptions::default()
        };
        assert!(matches!(
            plan_write(
                &compete_store,
                WriteOptions::with_threads(4),
                max_brick_plain()
            )
            .route,
            WriteRoute::FrameParallel { .. }
        ));

        let paktlz = M1PackOptions {
            codec: M1Codec::PaktLz,
            ..M1PackOptions::default()
        };
        assert!(matches!(
            plan_write(&paktlz, WriteOptions::with_threads(2), max_brick_plain()).route,
            WriteRoute::FrameParallel { .. }
        ));

        let xz = M1PackOptions {
            codec: M1Codec::Xz,
            max_frame_raw: M1_MAX_FRAME_RAW,
            xz_profile: XzProfile::Max,
            ..M1PackOptions::default()
        };
        let tiny_budget = WriteOptions::new(4, 32 * 1024);
        assert_eq!(
            plan_write(&xz, tiny_budget, max_brick_plain()).route,
            WriteRoute::Sync
        );
    }

    #[test]
    fn write_schedule_exposes_the_reserve_and_budget_that_derived_slots() {
        let paktlz = M1PackOptions {
            codec: M1Codec::PaktLz,
            max_frame_raw: crate::archive::M2_FAST_MAX_FRAME_RAW,
            ..M1PackOptions::default()
        };
        let schedule = plan_write(&paktlz, WriteOptions::new(4, 262_144), max_brick_plain());
        assert_eq!(schedule.reserve_kib, 22_228);
        assert_eq!(schedule.budget_kib, 262_144);
        assert_eq!(schedule.slots(), 4);
        assert_eq!(
            write_schedule_from_parts(false, WriteOptions::new(4, 262_144), 22_228),
            schedule
        );
    }

    #[test]
    fn read_schedule_avoids_nested_parallelism() {
        let options = ReadOptions::with_threads(4);
        let reserve = u64::from(crate::codec::effective_mem_limit(M1_MAX_DECODER_MEM_KIB));
        let brick_parallel = plan_read(options, 8, reserve, 2);
        assert_eq!(
            brick_parallel,
            ReadSchedule {
                brick_slots: 2,
                frame_workers: 1
            }
        );
        assert!(brick_parallel.brick_parallel());

        let single_brick = plan_read(options, 8, reserve, 1);
        assert_eq!(
            single_brick,
            ReadSchedule {
                brick_slots: 1,
                frame_workers: 4
            }
        );
        assert!(!single_brick.brick_parallel());

        let no_bricks = plan_read(options, 8, reserve, 0);
        assert_eq!(no_bricks.brick_slots, 0);
        assert_eq!(no_bricks.frame_workers, 4);
    }
}
