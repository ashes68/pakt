//! Opt-in runtime execution accounting for pack and verify operations.
//!
//! [`ExecutionRecorder`] is a shared handle attached to an operation through
//! [`crate::OperationContext`]. It snapshots the planned route/reserve/budget
//! selected by the same scheduling arithmetic the runtime uses, together with
//! the observed peak number of in-flight scheduled work units.
//!
//! The observed peak is a **scheduler-accounted reservation peak**
//! (`peak_in_flight_slots * task_reserve_kib`), not process resident memory.
//! For OS/heap calibration use the standalone peak probe next to the
//! benchmark tools. Without an attached recorder the hot path is unchanged and
//! no atomics are touched.
//!
//! One recorder should be attached to at most one operation at a time; cloning
//! shares the same state. Reusing a recorder for a later operation resets its
//! counters when the next operation starts.

use crate::pipeline::{ReadOptions, WriteOptions};
use crate::schedule::{ReadSchedule, WriteRoute, WriteSchedule};
use crate::tuning::{ExecutionRoute, WorkloadOperation};
use std::fmt;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// Point-in-time execution accounting snapshot.
///
/// `planned_*` values come from the route and resource schedule actually
/// selected for the operation; `peak_*` values are observed during execution.
/// `peak_in_flight_slots` counts concurrent reserved work units: frame encodes
/// for frame-parallel pack, brick seals for STORE seal-parallel pack, the
/// synchronous unit for sequential pack/verify, and decoded bricks for verify.
/// In a single-brick frame-parallel verify those workers share one brick
/// reservation, so `planned_peak_reserved_kib` is one brick reserve rather
/// than `route.slots() * task_reserve_kib`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionReport {
    operation: WorkloadOperation,
    route: ExecutionRoute,
    requested_threads: usize,
    planned_slots: usize,
    task_reserve_kib: u64,
    window_budget_kib: u64,
    planned_peak_reserved_kib: u64,
    completed_tasks: u64,
    peak_in_flight_slots: usize,
    peak_reserved_kib: u64,
}

impl ExecutionReport {
    /// Operation family that produced this report.
    pub const fn operation(&self) -> WorkloadOperation {
        self.operation
    }

    /// Concrete route selected for this operation.
    pub const fn route(&self) -> ExecutionRoute {
        self.route
    }

    /// Caller-requested thread ceiling.
    pub const fn requested_threads(&self) -> usize {
        self.requested_threads
    }

    /// Planned worker slots implied by [`Self::route`] (`1` for sequential).
    pub const fn planned_slots(&self) -> usize {
        self.planned_slots
    }

    /// Fixed per-work-unit reservation in KiB used by the resource model.
    pub const fn task_reserve_kib(&self) -> u64 {
        self.task_reserve_kib
    }

    /// Window memory budget in KiB passed to the operation.
    pub const fn window_budget_kib(&self) -> u64 {
        self.window_budget_kib
    }

    /// Planned upper bound on accounted reserved memory in KiB.
    pub const fn planned_peak_reserved_kib(&self) -> u64 {
        self.planned_peak_reserved_kib
    }

    /// Work units that completed and released their reservation.
    pub const fn completed_tasks(&self) -> u64 {
        self.completed_tasks
    }

    /// Observed peak number of concurrent reserved work units.
    pub const fn peak_in_flight_slots(&self) -> usize {
        self.peak_in_flight_slots
    }

    /// Observed peak accounted reservation in KiB
    /// (`peak_in_flight_slots * task_reserve_kib`).
    pub const fn peak_reserved_kib(&self) -> u64 {
        self.peak_reserved_kib
    }

    /// True when the observed accounted peak stayed within the planned ceiling.
    pub const fn within_planned_peak(&self) -> bool {
        self.peak_reserved_kib <= self.planned_peak_reserved_kib
    }

    /// Remaining window-budget room after the observed accounted peak, in KiB.
    pub const fn budget_headroom_kib(&self) -> u64 {
        self.window_budget_kib
            .saturating_sub(self.peak_reserved_kib)
    }
}

#[derive(Debug, Clone, Copy)]
struct ReportSpec {
    operation: WorkloadOperation,
    route: ExecutionRoute,
    requested_threads: usize,
    planned_slots: usize,
    task_reserve_kib: u64,
    window_budget_kib: u64,
    planned_peak_reserved_kib: u64,
}

#[derive(Default)]
struct Shared {
    spec: Mutex<Option<ReportSpec>>,
    live: AtomicUsize,
    peak: AtomicUsize,
    completed: AtomicU64,
}

/// Opt-in recorder shared with one pack or verify operation.
#[derive(Clone, Default)]
pub struct ExecutionRecorder {
    shared: Arc<Shared>,
}

impl fmt::Debug for ExecutionRecorder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExecutionRecorder")
            .field("has_report", &self.report().is_some())
            .finish()
    }
}

impl ExecutionRecorder {
    /// Create a fresh recorder with no operation attached yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Return the latest snapshot, or `None` if no operation has started with
    /// this recorder yet.
    pub fn report(&self) -> Option<ExecutionReport> {
        let spec = {
            let guard = self
                .shared
                .spec
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            (*guard)?
        };
        let peak_in_flight_slots = self.shared.peak.load(Ordering::Acquire);
        let peak_reserved_kib = (peak_in_flight_slots as u64).saturating_mul(spec.task_reserve_kib);
        Some(ExecutionReport {
            operation: spec.operation,
            route: spec.route,
            requested_threads: spec.requested_threads,
            planned_slots: spec.planned_slots,
            task_reserve_kib: spec.task_reserve_kib,
            window_budget_kib: spec.window_budget_kib,
            planned_peak_reserved_kib: spec.planned_peak_reserved_kib,
            completed_tasks: self.shared.completed.load(Ordering::Acquire),
            peak_in_flight_slots,
            peak_reserved_kib,
        })
    }

    fn begin(&self, spec: ReportSpec) {
        {
            let mut guard = self
                .shared
                .spec
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *guard = Some(spec);
        }
        self.shared.live.store(0, Ordering::Release);
        self.shared.peak.store(0, Ordering::Release);
        self.shared.completed.store(0, Ordering::Release);
    }

    pub(crate) fn begin_write(&self, schedule: WriteSchedule, options: WriteOptions) {
        let planned_slots = schedule.route.slots();
        let route = match schedule.route {
            WriteRoute::Sync => ExecutionRoute::Sequential,
            WriteRoute::FrameParallel { slots } => ExecutionRoute::FrameParallel { slots },
            WriteRoute::StoreSealParallel { slots } => ExecutionRoute::StoreSealParallel { slots },
        };
        let planned_peak_reserved_kib = (planned_slots as u64).saturating_mul(schedule.reserve_kib);
        self.begin(ReportSpec {
            operation: WorkloadOperation::Pack,
            route,
            requested_threads: options.threads(),
            planned_slots,
            task_reserve_kib: schedule.reserve_kib,
            window_budget_kib: schedule.budget_kib,
            planned_peak_reserved_kib,
        });
    }

    pub(crate) fn begin_verify(
        &self,
        schedule: ReadSchedule,
        options: ReadOptions,
        reserve_kib: u64,
    ) {
        let route = if schedule.brick_slots > 1 {
            ExecutionRoute::ReadBrickParallel {
                slots: schedule.brick_slots,
            }
        } else if schedule.frame_workers > 1 {
            ExecutionRoute::ReadFrameParallel {
                slots: schedule.frame_workers,
            }
        } else {
            ExecutionRoute::Sequential
        };
        let planned_slots = route.slots();
        let planned_peak_reserved_kib = if schedule.brick_slots > 1 {
            (schedule.brick_slots as u64).saturating_mul(reserve_kib)
        } else {
            reserve_kib
        };
        self.begin(ReportSpec {
            operation: WorkloadOperation::Verify,
            route,
            requested_threads: options.threads,
            planned_slots,
            task_reserve_kib: reserve_kib,
            window_budget_kib: options.max_inflight_mem_kib,
            planned_peak_reserved_kib,
        });
    }

    /// Record an already-admitted in-flight unit count.
    pub(crate) fn note_in_flight(&self, slots: usize) {
        self.shared.peak.fetch_max(slots, Ordering::AcqRel);
    }

    /// Record one completed work unit.
    pub(crate) fn note_completed(&self) {
        self.shared.completed.fetch_add(1, Ordering::AcqRel);
    }

    /// Start an RAII-tracked work unit that may migrate across threads.
    pub(crate) fn begin_owned_task(&self) -> OwnedTaskGuard {
        let live = self.shared.live.fetch_add(1, Ordering::AcqRel) + 1;
        self.shared.peak.fetch_max(live, Ordering::AcqRel);
        OwnedTaskGuard {
            recorder: self.clone(),
        }
    }
}

pub(crate) struct OwnedTaskGuard {
    recorder: ExecutionRecorder,
}

impl Drop for OwnedTaskGuard {
    fn drop(&mut self) {
        self.recorder.shared.live.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline::DESKTOP_WRITE_WINDOW_BUDGET_KIB;

    #[test]
    fn recorder_is_empty_until_an_operation_begins() {
        let recorder = ExecutionRecorder::new();
        assert!(recorder.report().is_none());
    }

    #[test]
    fn write_report_tracks_peak_and_completed_units() {
        let recorder = ExecutionRecorder::new();
        let schedule = WriteSchedule {
            route: WriteRoute::FrameParallel { slots: 4 },
            reserve_kib: 22_228,
            budget_kib: DESKTOP_WRITE_WINDOW_BUDGET_KIB,
        };
        recorder.begin_write(schedule, WriteOptions::with_threads(6));
        recorder.note_in_flight(2);
        recorder.note_in_flight(4);
        recorder.note_in_flight(1);
        recorder.note_completed();
        recorder.note_completed();
        let report = recorder.report().unwrap();
        assert_eq!(report.operation(), WorkloadOperation::Pack);
        assert_eq!(report.route(), ExecutionRoute::FrameParallel { slots: 4 });
        assert_eq!(report.requested_threads(), 6);
        assert_eq!(report.planned_slots(), 4);
        assert_eq!(report.task_reserve_kib(), 22_228);
        assert_eq!(report.window_budget_kib(), DESKTOP_WRITE_WINDOW_BUDGET_KIB);
        assert_eq!(report.planned_peak_reserved_kib(), 4 * 22_228);
        assert_eq!(report.peak_in_flight_slots(), 4);
        assert_eq!(report.peak_reserved_kib(), 4 * 22_228);
        assert_eq!(report.completed_tasks(), 2);
        assert!(report.within_planned_peak());
        assert_eq!(
            report.budget_headroom_kib(),
            DESKTOP_WRITE_WINDOW_BUDGET_KIB - 4 * 22_228
        );
    }

    #[test]
    fn owned_guard_tracks_cross_thread_live_peak() {
        let recorder = ExecutionRecorder::new();
        let schedule = WriteSchedule {
            route: WriteRoute::FrameParallel { slots: 2 },
            reserve_kib: 10,
            budget_kib: 100,
        };
        recorder.begin_write(schedule, WriteOptions::with_threads(2));
        let first = recorder.begin_owned_task();
        let second = recorder.begin_owned_task();
        drop(first);
        let third = recorder.begin_owned_task();
        drop(second);
        drop(third);
        let report = recorder.report().unwrap();
        assert_eq!(report.peak_in_flight_slots(), 2);
        assert_eq!(report.peak_reserved_kib(), 20);
    }

    #[test]
    fn verify_report_uses_one_brick_ceiling_for_frame_parallel() {
        let recorder = ExecutionRecorder::new();
        let schedule = ReadSchedule {
            brick_slots: 1,
            frame_workers: 4,
        };
        recorder.begin_verify(schedule, ReadOptions::with_threads(4), 24_576);
        recorder.note_in_flight(1);
        let report = recorder.report().unwrap();
        assert_eq!(report.operation(), WorkloadOperation::Verify);
        assert_eq!(
            report.route(),
            ExecutionRoute::ReadFrameParallel { slots: 4 }
        );
        assert_eq!(report.planned_slots(), 4);
        assert_eq!(report.planned_peak_reserved_kib(), 24_576);
        assert_eq!(report.peak_reserved_kib(), 24_576);
        assert!(report.within_planned_peak());
    }
}
