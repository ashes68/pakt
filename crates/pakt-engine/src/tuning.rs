//! Pure device-performance adaptive planning for `pakt-engine`.
//!
//! [`plan_execution`] turns a caller-supplied [`DeviceProfile`], a
//! [`WorkloadHint`] and an [`ExecutionPolicy`] into an [`ExecutionPlan`]. It
//! performs no system probes, environment reads or benchmarks, so the same
//! input always yields the same plan. `DeviceProfile::basic()` only samples
//! `std::thread::available_parallelism()` once at construction; hosts should
//! supply battery/thermal/available-memory/storage hints themselves. Auto read
//! operations also apply conservative concurrency caps for HDD/removable/network
//! and cold-cache storage (`with_cold_storage`), while explicit `Fixed` plans
//! and pack operations bypass those read storage caps.
//!
//! The auto mode is conservative: it only selects concurrency when CPU,
//! memory, workload size and task count all make parallel work worthwhile,
//! and never changes `PackOptions` (codec, filters, encryption or XZ profile).
//! The returned [`WriteOptions`]/[`ReadOptions`] can be passed directly to
//! pack, push-write, extract and verify entry points. An [`ExecutionPlan`] is a
//! **single-operation** plan: if the host runs several operations at once it
//! must partition `ExecutionPolicy::max_memory_bytes` / `max_threads` across
//! them rather than assuming each operation's budget is additive.

use crate::archive::{M1_MAX_DECODER_MEM_KIB, M1_MAX_FRAME_RAW, M2_FAST_MAX_FRAME_RAW};
use crate::codec::{M1Codec, XzProfile};
use crate::pack::PackOptions;
use crate::pipeline::{
    single_brick_limit_kib, ReadOptions, WriteOptions, DESKTOP_READ_WINDOW_BUDGET_KIB,
    DESKTOP_WRITE_WINDOW_BUDGET_KIB, MAX_READ_SLOTS, MAX_WRITE_SLOTS,
};
use crate::resources::{descriptor, store_seal_task_reserve_kib};
use crate::schedule::{write_schedule_from_parts, WriteRoute};
use crate::scheduler::effective_slot_cap;
use pakt_spec::consts::MAX_BRICK_STORED;
use pakt_spec::error::{ErrorCode, PaktError};

/// P0-frozen auto-mode small-task cutoff: below 8 MiB the cost of starting
/// workers/queueing is not worth it for either packing or reading.
const AUTO_MIN_INPUT_BYTES: u64 = 8 * 1024 * 1024;
/// P0-frozen auto-mode device memory policy: use at most 1/4 of the caller's
/// reported available memory as the operation window cap.
const AUTO_MEMORY_DIVISOR: u64 = 4;

/// Storage class hint supplied by the host; unknown by default.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StorageClass {
    #[default]
    Unknown,
    Hdd,
    SataSsd,
    Nvme,
    Removable,
    Network,
}

/// Operation being planned.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkloadOperation {
    Pack,
    Verify,
    Extract,
    List,
}

/// Static device snapshot supplied by the host to [`plan_execution`].
///
/// Use [`DeviceProfile::basic`] for logical CPUs and then attach host-reported
/// hints with the `with_*` builders. `available_memory_bytes` means currently
/// available memory, not installed total memory.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceProfile {
    logical_cpus: usize,
    physical_cpus: Option<usize>,
    available_memory_bytes: Option<u64>,
    reserve_cores: usize,
    power_saver: bool,
    thermal_limited: bool,
    storage_class: StorageClass,
    cold_storage: bool,
}

impl DeviceProfile {
    /// Create a profile with at least the given logical CPU count (0 is
    /// rejected later by [`plan_execution`] with `E_ARG`).
    pub const fn new(logical_cpus: usize) -> Self {
        Self {
            logical_cpus,
            physical_cpus: None,
            available_memory_bytes: None,
            reserve_cores: 0,
            power_saver: false,
            thermal_limited: false,
            storage_class: StorageClass::Unknown,
            cold_storage: false,
        }
    }

    /// Basic profile using `std::thread::available_parallelism()` (at least 1).
    /// Memory, physical-core count, power/thermal state and storage are left
    /// unknown/conservative for the host to fill in.
    pub fn basic() -> Self {
        let logical = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(1)
            .max(1);
        Self::new(logical)
    }

    /// Attach host-reported physical core count.
    pub const fn with_physical_cpus(mut self, physical_cpus: usize) -> Self {
        self.physical_cpus = Some(physical_cpus);
        self
    }

    /// Attach host-reported currently available memory in bytes.
    pub const fn with_available_memory(mut self, available_memory_bytes: u64) -> Self {
        self.available_memory_bytes = Some(available_memory_bytes);
        self
    }

    /// Reserve cores for UI/system/other work (interactive apps usually 1).
    pub const fn with_reserve_cores(mut self, reserve_cores: usize) -> Self {
        self.reserve_cores = reserve_cores;
        self
    }

    /// Host hint: OS/battery power-saver mode is on.
    pub const fn with_power_saver(mut self, power_saver: bool) -> Self {
        self.power_saver = power_saver;
        self
    }

    /// Host hint: OS thermal throttling / low-performance mode is active.
    pub const fn with_thermal_limited(mut self, thermal_limited: bool) -> Self {
        self.thermal_limited = thermal_limited;
        self
    }

    /// Host storage-class hint.
    pub const fn with_storage_class(mut self, storage_class: StorageClass) -> Self {
        self.storage_class = storage_class;
        self
    }

    /// Host hint that the archive/input storage cache is cold (first touch,
    /// spun-down disk, or freshly mounted network share). Auto mode applies
    /// stricter read concurrency caps for slow storage; SSD/NVMe and explicit
    /// `Fixed` plans are unaffected.
    pub const fn with_cold_storage(mut self, cold_storage: bool) -> Self {
        self.cold_storage = cold_storage;
        self
    }

    pub const fn logical_cpus(&self) -> usize {
        self.logical_cpus
    }

    pub const fn physical_cpus(&self) -> Option<usize> {
        self.physical_cpus
    }

    pub const fn available_memory_bytes(&self) -> Option<u64> {
        self.available_memory_bytes
    }

    pub const fn reserve_cores(&self) -> usize {
        self.reserve_cores
    }

    pub const fn power_saver(&self) -> bool {
        self.power_saver
    }

    pub const fn thermal_limited(&self) -> bool {
        self.thermal_limited
    }

    pub const fn storage_class(&self) -> StorageClass {
        self.storage_class
    }

    pub const fn cold_storage(&self) -> bool {
        self.cold_storage
    }
}

/// Workload hint for one planned operation. Unknown fields may be left `None`;
/// the planner then avoids rejecting solely because data is unknown.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkloadHint {
    operation: WorkloadOperation,
    codec: Option<M1Codec>,
    compete: bool,
    xz_profile: Option<XzProfile>,
    has_filters: bool,
    input_bytes: Option<u64>,
    estimated_frames: Option<u64>,
    estimated_bricks: Option<u64>,
}

impl WorkloadHint {
    /// Start a hint for the given operation.
    pub const fn new(operation: WorkloadOperation) -> Self {
        Self {
            operation,
            codec: None,
            compete: false,
            xz_profile: None,
            has_filters: false,
            input_bytes: None,
            estimated_frames: None,
            estimated_bricks: None,
        }
    }

    /// Convenience constructor for packing: mirrors the fields of
    /// [`PackOptions`] that affect memory/slot planning and derives an
    /// estimated frame count when `input_bytes` is known. The returned hint is
    /// advisory only; it never modifies `PackOptions`.
    pub fn for_pack(options: &PackOptions, input_bytes: Option<u64>) -> Self {
        let cap = descriptor(options.codec).pack_frame_cap(options.compete);
        let mut hint = Self::new(WorkloadOperation::Pack)
            .with_codec(options.codec)
            .with_compete(options.compete)
            .with_xz_profile(options.xz_profile)
            .with_filters(!options.filters.is_empty());
        if let Some(bytes) = input_bytes {
            hint = hint
                .with_input_bytes(bytes)
                .with_estimated_frames(bytes.div_ceil(u64::from(cap)));
        }
        hint
    }

    pub const fn with_codec(mut self, codec: M1Codec) -> Self {
        self.codec = Some(codec);
        self
    }

    pub const fn with_compete(mut self, compete: bool) -> Self {
        self.compete = compete;
        self
    }

    /// XZ profile used by the pack options; `None` means the default
    /// [`XzProfile::Max`] for reserve sizing.
    pub const fn with_xz_profile(mut self, xz_profile: XzProfile) -> Self {
        self.xz_profile = Some(xz_profile);
        self
    }

    /// Whether a non-empty pre-compression filter chain is configured.
    pub const fn with_filters(mut self, has_filters: bool) -> Self {
        self.has_filters = has_filters;
        self
    }

    pub const fn with_input_bytes(mut self, input_bytes: u64) -> Self {
        self.input_bytes = Some(input_bytes);
        self
    }

    pub const fn with_estimated_frames(mut self, estimated_frames: u64) -> Self {
        self.estimated_frames = Some(estimated_frames);
        self
    }

    pub const fn with_estimated_bricks(mut self, estimated_bricks: u64) -> Self {
        self.estimated_bricks = Some(estimated_bricks);
        self
    }

    pub const fn operation(&self) -> WorkloadOperation {
        self.operation
    }

    pub const fn codec(&self) -> Option<M1Codec> {
        self.codec
    }

    pub const fn compete(&self) -> bool {
        self.compete
    }

    pub const fn xz_profile(&self) -> Option<XzProfile> {
        self.xz_profile
    }

    pub const fn has_filters(&self) -> bool {
        self.has_filters
    }

    pub const fn input_bytes(&self) -> Option<u64> {
        self.input_bytes
    }

    pub const fn estimated_frames(&self) -> Option<u64> {
        self.estimated_frames
    }

    pub const fn estimated_bricks(&self) -> Option<u64> {
        self.estimated_bricks
    }
}

/// Concurrency mode chosen by the caller.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConcurrencyMode {
    /// Always sequential (`threads = 1`).
    Off,
    /// Conservative static planning based on device/workload hints.
    Auto,
    /// Explicit override; the planner still enforces 64-slot/fixed memory and
    /// caller hard-cap bounds. `max_inflight_mem_kib = None` uses the
    /// operation default window.
    Fixed {
        threads: usize,
        max_inflight_mem_kib: Option<u64>,
    },
}

/// Policy controlling [`plan_execution`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionPolicy {
    mode: ConcurrencyMode,
    max_threads: Option<usize>,
    max_memory_bytes: Option<u64>,
    allow_encoder_tradeoff: bool,
}

impl Default for ExecutionPolicy {
    fn default() -> Self {
        Self::auto()
    }
}

impl ExecutionPolicy {
    /// Auto mode (the default): conservative static heuristics.
    pub const fn auto() -> Self {
        Self {
            mode: ConcurrencyMode::Auto,
            max_threads: None,
            max_memory_bytes: None,
            allow_encoder_tradeoff: false,
        }
    }

    /// Always request a sequential plan.
    pub const fn off() -> Self {
        Self {
            mode: ConcurrencyMode::Off,
            max_threads: None,
            max_memory_bytes: None,
            allow_encoder_tradeoff: false,
        }
    }

    /// Explicit thread ceiling using the operation default window budget.
    pub const fn fixed(threads: usize) -> Self {
        Self {
            mode: ConcurrencyMode::Fixed {
                threads,
                max_inflight_mem_kib: None,
            },
            max_threads: None,
            max_memory_bytes: None,
            allow_encoder_tradeoff: false,
        }
    }

    /// Explicit thread and window-budget request (KiB).
    pub const fn fixed_with_memory(threads: usize, max_inflight_mem_kib: u64) -> Self {
        Self {
            mode: ConcurrencyMode::Fixed {
                threads,
                max_inflight_mem_kib: Some(max_inflight_mem_kib),
            },
            max_threads: None,
            max_memory_bytes: None,
            allow_encoder_tradeoff: false,
        }
    }

    /// Application-level hard thread cap applied in every mode.
    pub const fn with_max_threads(mut self, max_threads: usize) -> Self {
        self.max_threads = Some(max_threads);
        self
    }

    /// Application-level hard memory-window cap in bytes, applied in every
    /// mode after conversion to KiB floor.
    pub const fn with_max_memory_bytes(mut self, max_memory_bytes: u64) -> Self {
        self.max_memory_bytes = Some(max_memory_bytes);
        self
    }

    /// Allow `suggested_xz_profile` to be populated. It is advisory only;
    /// `PackOptions::xz_profile` is never changed automatically.
    pub const fn with_allow_encoder_tradeoff(mut self, allow: bool) -> Self {
        self.allow_encoder_tradeoff = allow;
        self
    }

    pub const fn mode(&self) -> ConcurrencyMode {
        self.mode
    }

    pub const fn max_threads(&self) -> Option<usize> {
        self.max_threads
    }

    pub const fn max_memory_bytes(&self) -> Option<u64> {
        self.max_memory_bytes
    }

    pub const fn allow_encoder_tradeoff(&self) -> bool {
        self.allow_encoder_tradeoff
    }
}

/// Normalized result reason, in the fixed priority order used by the planner.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanReason {
    Enabled { threads: usize },
    DisabledByPolicy,
    DisabledByPowerOrThermal,
    DisabledByCpu,
    DisabledByMemory,
    DisabledByWorkloadSize,
    DisabledBySingleTask,
    DisabledByStorePack,
    DisabledByStorage,
}

impl PlanReason {
    /// `true` when the plan enables more than one worker slot.
    pub const fn is_enabled(&self) -> bool {
        matches!(self, Self::Enabled { .. })
    }
}

/// Concrete execution route selected by a plan.
///
/// Write plans name the exact window that will run: `FrameParallel` for
/// non-STORE codecs/competition, `StoreSealParallel` for pure STORE. Read
/// plans use `ReadBrickParallel` when multiple useful bricks are expected and
/// `ReadFrameParallel` when only one brick is expected; at runtime
/// `schedule::plan_read` still clamps the route to actual useful brick/run
/// count without nesting brick and frame parallelism.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionRoute {
    Sequential,
    FrameParallel { slots: usize },
    StoreSealParallel { slots: usize },
    ReadBrickParallel { slots: usize },
    ReadFrameParallel { slots: usize },
}

impl ExecutionRoute {
    /// Effective worker slots implied by this route (1 for sequential).
    pub const fn slots(&self) -> usize {
        match self {
            Self::Sequential => 1,
            Self::FrameParallel { slots }
            | Self::StoreSealParallel { slots }
            | Self::ReadBrickParallel { slots }
            | Self::ReadFrameParallel { slots } => *slots,
        }
    }
}

/// Result of [`plan_execution`]: a single-operation concurrency plan.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionPlan {
    multithreading: bool,
    read: ReadOptions,
    write: WriteOptions,
    reason: PlanReason,
    suggested_xz_profile: Option<XzProfile>,
    route: ExecutionRoute,
    task_reserve_kib: u64,
    window_budget_kib: u64,
}

impl ExecutionPlan {
    /// Sequential plan with read/write options at `threads = 1`.
    pub const fn sequential(reason: PlanReason) -> Self {
        Self {
            multithreading: false,
            read: ReadOptions::sequential(),
            write: WriteOptions::sequential(),
            reason,
            suggested_xz_profile: None,
            route: ExecutionRoute::Sequential,
            task_reserve_kib: 0,
            window_budget_kib: 0,
        }
    }

    /// Whether the operation should use more than one slot.
    pub const fn multithreading(&self) -> bool {
        self.multithreading
    }

    /// Options for verify/extract/list (sequential for pack plans).
    pub const fn read(&self) -> ReadOptions {
        self.read
    }

    /// Options for pack/push-write (sequential for read plans).
    pub const fn write(&self) -> WriteOptions {
        self.write
    }

    pub const fn reason(&self) -> PlanReason {
        self.reason
    }

    /// Concrete route selected from the same reserve/budget arithmetic the
    /// runtime scheduler uses. Sequential plans report `Sequential`.
    pub const fn route(&self) -> ExecutionRoute {
        self.route
    }

    /// One-task working-memory reserve used by this plan, in KiB. Zero only for
    /// the bare [`ExecutionPlan::sequential`] constructor without workload
    /// context; `plan_execution` always fills the workload-dependent value.
    pub const fn task_reserve_kib(&self) -> u64 {
        self.task_reserve_kib
    }

    /// Effective window budget used by this plan, in KiB.
    pub const fn window_budget_kib(&self) -> u64 {
        self.window_budget_kib
    }

    /// Effective worker slots implied by [`Self::route`] (1 when sequential).
    pub const fn planned_slots(&self) -> usize {
        self.route.slots()
    }

    /// Advisory XZ profile, only when `allow_encoder_tradeoff == true` and the
    /// workload is an XZ pack still using the default/unknown profile. The
    /// caller must opt in by writing `PackOptions::xz_profile` itself.
    pub const fn suggested_xz_profile(&self) -> Option<XzProfile> {
        self.suggested_xz_profile
    }

    /// Human-readable reason without exposing sensitive device details.
    pub fn explain(&self) -> String {
        match self.reason {
            PlanReason::Enabled { threads } => format!("enabled: {threads} thread(s)"),
            PlanReason::DisabledByPolicy => "sequential: disabled by policy".into(),
            PlanReason::DisabledByPowerOrThermal => {
                "sequential: power saver or thermal limit".into()
            }
            PlanReason::DisabledByCpu => "sequential: not enough available CPU cores".into(),
            PlanReason::DisabledByMemory => {
                "sequential: memory budget fits fewer than two task slots".into()
            }
            PlanReason::DisabledByWorkloadSize => {
                "sequential: workload below parallel threshold".into()
            }
            PlanReason::DisabledBySingleTask => "sequential: fewer than two parallel tasks".into(),
            PlanReason::DisabledByStorePack => {
                "sequential: pure STORE storage policy keeps this workload sequential".into()
            }
            PlanReason::DisabledByStorage => "sequential: storage class limits parallel I/O".into(),
        }
    }
}

/// Plan concurrency for one operation from static hints.
///
/// This function is pure and deterministic. It returns `E_ARG` for invalid
/// device/policy values (`logical_cpus == 0`, `physical_cpus == Some(0)`,
/// `Fixed { threads: 0 }`, zero fixed window budget, zero `max_threads` or zero
/// `max_memory_bytes`). Resource shortage is not an error: it yields a
/// sequential plan with the corresponding [`PlanReason`].
pub fn plan_execution(
    device: &DeviceProfile,
    workload: &WorkloadHint,
    policy: &ExecutionPolicy,
) -> Result<ExecutionPlan, PaktError> {
    validate_inputs(device, policy)?;

    let suggestion = suggested_xz(workload, policy);
    let reserve_kib = task_reserve_kib(workload);
    let baseline_budget_kib = match policy.mode {
        ConcurrencyMode::Fixed {
            max_inflight_mem_kib: Some(budget),
            ..
        } => budget,
        _ => default_budget_kib(workload.operation),
    };
    let budget_kib = effective_budget_kib(device, policy, baseline_budget_kib);
    let sequential = |reason| ExecutionPlan {
        suggested_xz_profile: suggestion,
        task_reserve_kib: reserve_kib,
        window_budget_kib: budget_kib,
        ..ExecutionPlan::sequential(reason)
    };

    if policy.mode == ConcurrencyMode::Off {
        return Ok(sequential(PlanReason::DisabledByPolicy));
    }
    if policy.max_threads == Some(1) {
        return Ok(sequential(PlanReason::DisabledByPolicy));
    }

    let budget_slots = usize::try_from(budget_kib / reserve_kib.max(1)).unwrap_or(usize::MAX);

    match policy.mode {
        ConcurrencyMode::Off => Ok(sequential(PlanReason::DisabledByPolicy)),
        ConcurrencyMode::Fixed { threads, .. } => {
            let hard_thread_cap = policy.max_threads.unwrap_or(threads).min(threads);
            let requested_cap = hard_thread_cap.min(slot_cap_for(workload.operation));
            if requested_cap <= 1 {
                return Ok(sequential(PlanReason::DisabledByPolicy));
            }
            if budget_slots < 2 {
                return Ok(sequential(PlanReason::DisabledByMemory));
            }
            let planned = effective_slot_cap(
                requested_cap,
                slot_cap_for(workload.operation),
                budget_kib,
                reserve_kib,
            );
            if planned <= 1 {
                return Ok(sequential(if budget_slots < 2 {
                    PlanReason::DisabledByMemory
                } else {
                    PlanReason::DisabledByPolicy
                }));
            }
            Ok(enabled_plan(
                workload,
                planned,
                budget_kib,
                reserve_kib,
                suggestion,
            ))
        }
        ConcurrencyMode::Auto => {
            if device.power_saver || device.thermal_limited {
                return Ok(sequential(PlanReason::DisabledByPowerOrThermal));
            }
            let effective_cpus = match device.physical_cpus {
                Some(physical) => device.logical_cpus.min(physical),
                None => device.logical_cpus,
            };
            let cpu_cap = effective_cpus.saturating_sub(device.reserve_cores).max(1);
            if cpu_cap <= 1 {
                return Ok(sequential(PlanReason::DisabledByCpu));
            }
            if estimated_single_task(workload) {
                return Ok(sequential(PlanReason::DisabledBySingleTask));
            }
            if workload
                .input_bytes
                .is_some_and(|bytes| bytes < AUTO_MIN_INPUT_BYTES)
            {
                return Ok(sequential(PlanReason::DisabledByWorkloadSize));
            }
            if (is_pure_store_pack(workload)
                || (is_read_operation(workload.operation)
                    && workload.codec == Some(M1Codec::Store)
                    && !workload.compete))
                && !matches!(
                    device.storage_class,
                    StorageClass::SataSsd | StorageClass::Nvme
                )
            {
                return Ok(sequential(PlanReason::DisabledByStorePack));
            }
            let storage_cap = auto_read_storage_cap(device, workload.operation);
            if storage_cap <= 1 {
                return Ok(sequential(PlanReason::DisabledByStorage));
            }
            let thread_cap = cpu_cap
                .min(policy.max_threads.unwrap_or(cpu_cap))
                .min(slot_cap_for(workload.operation))
                .min(storage_cap);
            let planned = effective_slot_cap(
                thread_cap,
                slot_cap_for(workload.operation),
                budget_kib,
                reserve_kib,
            );
            if budget_slots < 2 || planned <= 1 {
                return Ok(sequential(PlanReason::DisabledByMemory));
            }
            Ok(enabled_plan(
                workload,
                planned,
                budget_kib,
                reserve_kib,
                suggestion,
            ))
        }
    }
}

fn validate_inputs(device: &DeviceProfile, policy: &ExecutionPolicy) -> Result<(), PaktError> {
    if device.logical_cpus == 0 {
        return Err(PaktError::new(
            ErrorCode::Arg,
            "logical_cpus must be at least 1",
        ));
    }
    if device.physical_cpus == Some(0) {
        return Err(PaktError::new(
            ErrorCode::Arg,
            "physical_cpus must be at least 1 when provided",
        ));
    }
    if let ConcurrencyMode::Fixed {
        threads,
        max_inflight_mem_kib,
    } = policy.mode
    {
        if threads == 0 {
            return Err(PaktError::new(
                ErrorCode::Arg,
                "fixed threads must be at least 1",
            ));
        }
        if max_inflight_mem_kib == Some(0) {
            return Err(PaktError::new(
                ErrorCode::Arg,
                "fixed window memory must be at least 1 KiB",
            ));
        }
    }
    if policy.max_threads == Some(0) {
        return Err(PaktError::new(
            ErrorCode::Arg,
            "max_threads must be at least 1",
        ));
    }
    if policy.max_memory_bytes == Some(0) {
        return Err(PaktError::new(
            ErrorCode::Arg,
            "max_memory_bytes must be at least 1",
        ));
    }
    Ok(())
}

fn enabled_plan(
    workload: &WorkloadHint,
    threads: usize,
    budget_kib: u64,
    reserve_kib: u64,
    suggested_xz_profile: Option<XzProfile>,
) -> ExecutionPlan {
    let operation = workload.operation;
    let read = if operation == WorkloadOperation::Pack {
        ReadOptions::sequential()
    } else {
        ReadOptions::new(threads, budget_kib)
    };
    let write = if operation == WorkloadOperation::Pack {
        WriteOptions::new(threads, budget_kib)
    } else {
        WriteOptions::sequential()
    };
    let route = if operation == WorkloadOperation::Pack {
        let schedule = write_schedule_from_parts(is_pure_store_pack(workload), write, reserve_kib);
        match schedule.route {
            WriteRoute::Sync => ExecutionRoute::Sequential,
            WriteRoute::FrameParallel { slots } => ExecutionRoute::FrameParallel { slots },
            WriteRoute::StoreSealParallel { slots } => ExecutionRoute::StoreSealParallel { slots },
        }
    } else if workload.estimated_bricks == Some(1) {
        ExecutionRoute::ReadFrameParallel { slots: threads }
    } else {
        ExecutionRoute::ReadBrickParallel { slots: threads }
    };
    let multithreading = route.slots() > 1;
    ExecutionPlan {
        multithreading,
        read,
        write,
        reason: if multithreading {
            PlanReason::Enabled {
                threads: route.slots(),
            }
        } else {
            PlanReason::DisabledByMemory
        },
        suggested_xz_profile,
        route,
        task_reserve_kib: reserve_kib,
        window_budget_kib: budget_kib,
    }
}

fn suggested_xz(workload: &WorkloadHint, policy: &ExecutionPolicy) -> Option<XzProfile> {
    if !policy.allow_encoder_tradeoff
        || workload.operation != WorkloadOperation::Pack
        || workload.codec != Some(M1Codec::Xz)
    {
        return None;
    }
    match workload.xz_profile {
        Some(XzProfile::Balanced | XzProfile::Fast) => None,
        Some(XzProfile::Max) | None => Some(XzProfile::Balanced),
    }
}

fn default_budget_kib(operation: WorkloadOperation) -> u64 {
    if operation == WorkloadOperation::Pack {
        DESKTOP_WRITE_WINDOW_BUDGET_KIB
    } else {
        DESKTOP_READ_WINDOW_BUDGET_KIB
    }
}

fn slot_cap_for(operation: WorkloadOperation) -> usize {
    if operation == WorkloadOperation::Pack {
        MAX_WRITE_SLOTS
    } else {
        MAX_READ_SLOTS
    }
}

fn is_read_operation(operation: WorkloadOperation) -> bool {
    matches!(
        operation,
        WorkloadOperation::Verify | WorkloadOperation::Extract | WorkloadOperation::List
    )
}

fn is_pure_store_pack(workload: &WorkloadHint) -> bool {
    workload.operation == WorkloadOperation::Pack
        && workload.codec == Some(M1Codec::Store)
        && !workload.compete
}

/// Auto-mode concurrency ceiling for read operations on slower storage.
///
/// Read workers issue positional reads directly, so many concurrent workers on
/// a spinning/removable disk cause seek interleaving, while network shares
/// benefit from a few outstanding requests to hide latency. `Unknown` is only
/// capped when the host explicitly reports a cold cache; this preserves the
/// previous hot/unknown default. Pack is CPU/sequential-write bound and its
/// only storage policy is the pure-STORE SSD/NVMe gate above.
fn auto_read_storage_cap(device: &DeviceProfile, operation: WorkloadOperation) -> usize {
    if !is_read_operation(operation) {
        return usize::MAX;
    }
    match device.storage_class {
        StorageClass::Hdd | StorageClass::Removable => {
            if device.cold_storage {
                1
            } else {
                2
            }
        }
        StorageClass::Network => {
            if device.cold_storage {
                2
            } else {
                4
            }
        }
        StorageClass::Unknown => {
            if device.cold_storage {
                2
            } else {
                usize::MAX
            }
        }
        StorageClass::SataSsd | StorageClass::Nvme => usize::MAX,
    }
}

fn effective_budget_kib(
    device: &DeviceProfile,
    policy: &ExecutionPolicy,
    baseline_kib: u64,
) -> u64 {
    let device_cap = match device.available_memory_bytes {
        Some(bytes) => (bytes / 1024) / AUTO_MEMORY_DIVISOR,
        None => baseline_kib,
    };
    let policy_cap = policy
        .max_memory_bytes
        .map(|bytes| bytes / 1024)
        .unwrap_or(u64::MAX);
    baseline_kib.min(policy_cap).min(device_cap)
}

fn hint_frame_cap(workload: &WorkloadHint) -> u32 {
    match workload.codec {
        Some(codec) => descriptor(codec).pack_frame_cap(workload.compete),
        None if workload.compete => M2_FAST_MAX_FRAME_RAW,
        None => M1_MAX_FRAME_RAW,
    }
}

fn store_brick_plain_cap_bytes() -> u64 {
    u64::from(MAX_BRICK_STORED) - 16
}

fn estimated_single_task(workload: &WorkloadHint) -> bool {
    if workload.operation == WorkloadOperation::Pack {
        if is_pure_store_pack(workload) {
            let bricks = workload.estimated_bricks.or_else(|| {
                workload
                    .input_bytes
                    .map(|bytes| bytes.div_ceil(store_brick_plain_cap_bytes()))
            });
            return bricks.is_some_and(|count| count <= 1);
        }
        let frames = workload.estimated_frames.or_else(|| {
            workload
                .input_bytes
                .map(|bytes| bytes.div_ceil(u64::from(hint_frame_cap(workload))))
        });
        frames.is_some_and(|count| count <= 1)
    } else {
        workload.estimated_bricks.is_some_and(|count| count <= 1)
    }
}

fn task_reserve_kib(workload: &WorkloadHint) -> u64 {
    if workload.operation == WorkloadOperation::Pack {
        if is_pure_store_pack(workload) {
            let max_brick_plain =
                usize::try_from(store_brick_plain_cap_bytes()).unwrap_or(usize::MAX);
            return store_seal_task_reserve_kib(max_brick_plain);
        }
        let codec = workload.codec.unwrap_or(M1Codec::Xz);
        let profile = workload.xz_profile.unwrap_or(XzProfile::Max);
        descriptor(codec).write_task_reserve_kib(
            hint_frame_cap(workload),
            profile,
            workload.compete,
            workload.has_filters,
        )
    } else {
        single_brick_limit_kib(M1_MAX_DECODER_MEM_KIB)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resources::write_task_reserve_kib_parts;

    fn pack_hint(codec: M1Codec, input_bytes: u64) -> WorkloadHint {
        let options = PackOptions {
            codec,
            ..PackOptions::default()
        };
        WorkloadHint::for_pack(&options, Some(input_bytes))
    }

    fn device(cpus: usize) -> DeviceProfile {
        DeviceProfile::new(cpus).with_available_memory(4 * 1024 * 1024 * 1024)
    }

    #[test]
    fn reserve_table_is_ordered_and_profile_aware() {
        let xz_max = write_task_reserve_kib_parts(
            M1Codec::Xz,
            M1_MAX_FRAME_RAW,
            XzProfile::Max,
            false,
            false,
        );
        let xz_balanced = write_task_reserve_kib_parts(
            M1Codec::Xz,
            M1_MAX_FRAME_RAW,
            XzProfile::Balanced,
            false,
            false,
        );
        let xz_fast = write_task_reserve_kib_parts(
            M1Codec::Xz,
            M1_MAX_FRAME_RAW,
            XzProfile::Fast,
            false,
            false,
        );
        let paktlz = write_task_reserve_kib_parts(
            M1Codec::PaktLz,
            M2_FAST_MAX_FRAME_RAW,
            XzProfile::Max,
            false,
            false,
        );
        let compete = write_task_reserve_kib_parts(
            M1Codec::PaktLz,
            M2_FAST_MAX_FRAME_RAW,
            XzProfile::Max,
            true,
            false,
        );
        assert!(xz_max > xz_balanced);
        assert_eq!(xz_max, 112_858);
        assert_eq!(xz_balanced, 80_090);
        assert_eq!(xz_balanced, xz_fast);
        assert_eq!(paktlz, 29_396);
        assert!(paktlz < xz_balanced);
        assert_eq!(
            compete,
            write_task_reserve_kib_parts(
                M1Codec::Store,
                M2_FAST_MAX_FRAME_RAW,
                XzProfile::Max,
                true,
                false,
            )
        );
        assert_eq!(compete, 61_146);
        assert_eq!(
            write_task_reserve_kib_parts(
                M1Codec::Zstd,
                M2_FAST_MAX_FRAME_RAW,
                XzProfile::Max,
                false,
                false,
            ),
            23_252
        );
        assert!(compete > paktlz);
        let filtered = write_task_reserve_kib_parts(
            M1Codec::PaktLz,
            M2_FAST_MAX_FRAME_RAW,
            XzProfile::Max,
            false,
            true,
        );
        assert_eq!(filtered, paktlz + 4097);
    }

    #[test]
    fn pure_store_pack_uses_brick_reserve_and_storage_policy() {
        let nvme = device(8).with_storage_class(StorageClass::Nvme);
        let multi_brick = plan_execution(
            &nvme,
            &pack_hint(M1Codec::Store, 64 * 1024 * 1024),
            &ExecutionPolicy::auto(),
        )
        .unwrap();
        assert_eq!(multi_brick.reason(), PlanReason::Enabled { threads: 6 });
        assert_eq!(multi_brick.write().threads(), 6);
        assert_eq!(multi_brick.write().max_inflight_mem_kib(), 262_144);
        assert_eq!(multi_brick.read(), ReadOptions::sequential());

        let single_brick = plan_execution(
            &nvme,
            &pack_hint(M1Codec::Store, 10 * 1024 * 1024),
            &ExecutionPolicy::auto(),
        )
        .unwrap();
        assert_eq!(single_brick.reason(), PlanReason::DisabledBySingleTask);

        let two_bricks = plan_execution(
            &nvme,
            &pack_hint(M1Codec::Store, 21 * 1024 * 1024),
            &ExecutionPolicy::auto(),
        )
        .unwrap();
        assert_eq!(two_bricks.reason(), PlanReason::Enabled { threads: 6 });

        for storage in [
            StorageClass::Unknown,
            StorageClass::Hdd,
            StorageClass::Removable,
            StorageClass::Network,
        ] {
            let blocked = plan_execution(
                &device(8).with_storage_class(storage),
                &pack_hint(M1Codec::Store, 64 * 1024 * 1024),
                &ExecutionPolicy::auto(),
            )
            .unwrap();
            assert_eq!(
                blocked.reason(),
                PlanReason::DisabledByStorePack,
                "storage={storage:?}"
            );
        }

        let fixed = plan_execution(
            &device(8),
            &pack_hint(M1Codec::Store, 64 * 1024 * 1024),
            &ExecutionPolicy::fixed(4),
        )
        .unwrap();
        assert_eq!(fixed.reason(), PlanReason::Enabled { threads: 4 });
        assert_eq!(fixed.write().threads(), 4);

        let too_small = plan_execution(
            &device(8),
            &pack_hint(M1Codec::Store, 64 * 1024 * 1024),
            &ExecutionPolicy::fixed_with_memory(4, 32 * 1024),
        )
        .unwrap();
        assert_eq!(too_small.reason(), PlanReason::DisabledByMemory);
    }

    #[test]
    fn auto_plan_uses_profile_aware_memory_slots() {
        let dev = device(8);
        let max = plan_execution(
            &dev,
            &pack_hint(M1Codec::Xz, 64 * 1024 * 1024),
            &ExecutionPolicy::auto(),
        )
        .unwrap();
        assert_eq!(max.reason(), PlanReason::Enabled { threads: 2 });
        assert_eq!(max.write().threads(), 2);
        assert_eq!(max.read().threads, 1);

        let balanced_opts = PackOptions {
            codec: M1Codec::Xz,
            xz_profile: XzProfile::Balanced,
            ..PackOptions::default()
        };
        let balanced = plan_execution(
            &dev,
            &WorkloadHint::for_pack(&balanced_opts, Some(64 * 1024 * 1024)),
            &ExecutionPolicy::auto(),
        )
        .unwrap();
        assert!(matches!(
            balanced.reason(),
            PlanReason::Enabled { threads } if threads >= 3
        ));
        assert!(balanced.write().threads() > max.write().threads());

        let paktlz = plan_execution(
            &dev,
            &pack_hint(M1Codec::PaktLz, 64 * 1024 * 1024),
            &ExecutionPolicy::auto(),
        )
        .unwrap();
        assert_eq!(paktlz.reason(), PlanReason::Enabled { threads: 8 });
    }
}
