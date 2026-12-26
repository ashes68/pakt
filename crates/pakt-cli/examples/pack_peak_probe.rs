//! Heap/working-set calibration probe for one multi-frame pack operation.
//!
//! Runs in a fresh process per invocation, attaches an [`ExecutionRecorder`],
//! and prints one JSON object with planned vs scheduler-accounted peak values
//! plus independently tracked Rust heap and process working-set peaks.
//! Driven by `tools/run_pack_peak_calibration.py`.

use pakt_engine::tuning::ExecutionRoute;
use pakt_engine::{
    pack_paths_with_context, verify_archive_source_with_options, Codec, ExecutionRecorder,
    FileSource, FilterSpec, OperationContext, PackOptions, ReadOptions, Secret, WriteOptions,
    XzProfile,
};
use std::alloc::{GlobalAlloc, Layout, System};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

struct TrackedAllocator;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

fn add_live(size: usize) {
    let live = LIVE.fetch_add(size, Relaxed) + size;
    PEAK.fetch_max(live, Relaxed);
}

// SAFETY: every pointer/layout is handed to `System` unchanged; only size
// accounting is added around the call.
unsafe impl GlobalAlloc for TrackedAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            add_live(layout.size());
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            add_live(layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Relaxed);
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() {
            if new_size >= layout.size() {
                add_live(new_size - layout.size());
            } else {
                LIVE.fetch_sub(layout.size() - new_size, Relaxed);
            }
        }
        new_ptr
    }
}

#[global_allocator]
static ALLOCATOR: TrackedAllocator = TrackedAllocator;

#[cfg(windows)]
fn process_memory() -> Result<(usize, usize), std::io::Error> {
    use std::ffi::c_void;
    use std::mem::size_of;

    #[repr(C)]
    #[derive(Default)]
    struct Counters {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn K32GetProcessMemoryInfo(handle: *mut c_void, counters: *mut Counters, cb: u32) -> i32;
    }

    let cb = size_of::<Counters>() as u32;
    let mut counters = Counters {
        cb,
        ..Counters::default()
    };
    // SAFETY: pseudo-handle needs no close; Counters matches the Win32 layout.
    if unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, cb) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((counters.working_set_size, counters.peak_working_set_size))
}

#[cfg(target_os = "linux")]
fn process_memory() -> Result<(usize, usize), std::io::Error> {
    let status = std::fs::read_to_string("/proc/self/status")?;
    let mut current = None;
    let mut peak = None;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            current = parse_kib(rest);
        } else if let Some(rest) = line.strip_prefix("VmHWM:") {
            peak = parse_kib(rest);
        }
    }
    match (current, peak) {
        (Some(current), Some(peak)) => Ok((current, peak)),
        _ => Err(std::io::Error::other("missing VmRSS/VmHWM")),
    }
}

#[cfg(target_os = "linux")]
fn parse_kib(text: &str) -> Option<usize> {
    let value = text.split_whitespace().next()?.parse::<usize>().ok()?;
    value.checked_mul(1024)
}

#[cfg(not(any(windows, target_os = "linux")))]
fn process_memory() -> Result<(usize, usize), std::io::Error> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "process memory probe is implemented for Windows and Linux only",
    ))
}

struct Arguments {
    inputs: Vec<PathBuf>,
    codec: Codec,
    xz_profile: XzProfile,
    compete: bool,
    filters: Vec<FilterSpec>,
    threads: usize,
    budget_kib: u64,
}

fn parse_filter(value: &str) -> Result<FilterSpec, String> {
    match value {
        "bcj-x86" => FilterSpec::new(0x10, 0).map_err(|error| error.to_string()),
        "bcj-arm64" => FilterSpec::new(0x11, 0).map_err(|error| error.to_string()),
        _ => {
            let (name, param) = value.split_once(':').ok_or_else(|| {
                format!("filter must be delta:N, shuffle:N, bcj-x86 or bcj-arm64: {value}")
            })?;
            let param: u8 = param
                .parse()
                .map_err(|_| format!("invalid filter parameter: {value}"))?;
            let id = match name {
                "delta" => 0x01,
                "shuffle" => 0x02,
                _ => return Err(format!("unknown filter: {value}")),
            };
            FilterSpec::new(id, param).map_err(|error| error.to_string())
        }
    }
}

fn filter_label(spec: FilterSpec) -> String {
    match spec.id {
        0x01 => format!("delta:{}", spec.param),
        0x02 => format!("shuffle:{}", spec.param),
        0x10 => "bcj-x86".to_owned(),
        0x11 => "bcj-arm64".to_owned(),
        other => format!("{other}:{}", spec.param),
    }
}

fn parse_args() -> Result<Arguments, Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut parsed = Arguments {
        inputs: Vec::new(),
        codec: Codec::Store,
        xz_profile: XzProfile::Max,
        compete: false,
        filters: Vec::new(),
        threads: 1,
        budget_kib: pakt_engine::DESKTOP_WRITE_WINDOW_BUDGET_KIB,
    };
    let mut index = 0;
    while index < args.len() {
        let arg = args[index].as_str();
        match arg {
            "--codec" => {
                index += 1;
                let value = args.get(index).ok_or("--codec requires a value")?;
                parsed.codec = match value.as_str() {
                    "store" => Codec::Store,
                    "paktlz" => Codec::PaktLz,
                    "paktlz-hc" => Codec::PaktLzHc,
                    "zstd" => Codec::Zstd,
                    "xz" => Codec::Xz,
                    other => return Err(format!("unknown codec: {other}").into()),
                };
            }
            "--xz-profile" => {
                index += 1;
                let value = args.get(index).ok_or("--xz-profile requires a value")?;
                parsed.xz_profile = match value.as_str() {
                    "max" => XzProfile::Max,
                    "balanced" => XzProfile::Balanced,
                    "fast" => XzProfile::Fast,
                    other => return Err(format!("unknown xz profile: {other}").into()),
                };
            }
            "--compete" => parsed.compete = true,
            "--filter" => {
                index += 1;
                let value = args.get(index).ok_or("--filter requires a value")?;
                parsed.filters.push(parse_filter(value)?);
            }
            "--threads" => {
                index += 1;
                let value = args.get(index).ok_or("--threads requires a value")?;
                parsed.threads = value.parse()?;
                if parsed.threads == 0 {
                    return Err("--threads must be at least 1".into());
                }
            }
            "--budget-kib" => {
                index += 1;
                let value = args.get(index).ok_or("--budget-kib requires a value")?;
                parsed.budget_kib = value.parse()?;
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown option: {other}").into());
            }
            path => parsed.inputs.push(PathBuf::from(path)),
        }
        index += 1;
    }
    if parsed.inputs.is_empty() {
        return Err("usage: pack_peak_probe [--codec store|paktlz|paktlz-hc|zstd|xz] [--xz-profile max|balanced|fast] [--compete] [--filter delta:N|shuffle:N|bcj-x86|bcj-arm64]... [--threads N] [--budget-kib N] INPUT...".into());
    }
    if parsed.compete && parsed.codec == Codec::PaktLzHc {
        return Err("paktlz-hc cannot be combined with --compete".into());
    }
    Ok(parsed)
}

fn route_name(route: ExecutionRoute) -> (&'static str, usize) {
    match route {
        ExecutionRoute::Sequential => ("sequential", 1),
        ExecutionRoute::FrameParallel { slots } => ("frame_parallel", slots),
        ExecutionRoute::StoreSealParallel { slots } => ("store_seal_parallel", slots),
        ExecutionRoute::ReadBrickParallel { slots } => ("read_brick_parallel", slots),
        ExecutionRoute::ReadFrameParallel { slots } => ("read_frame_parallel", slots),
        _ => ("unknown", 0),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = parse_args()?;
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let output = std::env::temp_dir().join(format!(
        "pakt-pack-peak-{}-{nanos}.pakt",
        std::process::id()
    ));
    let options = PackOptions {
        codec: args.codec,
        xz_profile: args.xz_profile,
        compete: args.compete,
        filters: args.filters.clone(),
        ..PackOptions::default()
    };
    let write_options = WriteOptions::new(args.threads, args.budget_kib);
    let recorder = ExecutionRecorder::new();
    let context = OperationContext::new().with_recorder(&recorder);

    let (baseline_rss, _) = process_memory()?;
    let heap_baseline = LIVE.load(Relaxed);
    PEAK.store(heap_baseline, Relaxed);
    let started = Instant::now();
    let summary = pack_paths_with_context(
        &output,
        &args.inputs,
        Secret::Plaintext,
        &options,
        write_options,
        context,
    )
    .map_err(|error| error.to_string())?;
    let elapsed_nanos = started.elapsed().as_nanos();
    let heap_peak = PEAK.load(Relaxed);
    let (post_rss, peak_rss) = process_memory()?;
    // Verify after peak capture so validation cannot inflate pack peak metrics.
    let verified_entries = verify_archive_source_with_options(
        &FileSource::open(&output).map_err(|error| error.to_string())?,
        std::fs::metadata(&output)
            .map_err(|error| error.to_string())?
            .len(),
        Secret::Plaintext,
        None,
        ReadOptions::default(),
    )
    .map_err(|error| error.to_string())?
    .entries
    .len();
    let _ = std::fs::remove_file(&output);

    let report = recorder
        .report()
        .ok_or("execution recorder produced no report")?;
    let (route, route_slots) = route_name(report.route());
    let filters = args
        .filters
        .iter()
        .copied()
        .map(filter_label)
        .collect::<Vec<_>>()
        .join("+");
    // Custom allocator accounting counts requested allocation bytes, including
    // worst-case capacities whose pages may never be touched. Keep it distinct
    // from working-set RSS and from scheduler reservation accounting.
    let heap_requested_delta_peak_kib = heap_peak.saturating_sub(heap_baseline) / 1024;
    let working_set_delta_peak_kib = peak_rss.saturating_sub(baseline_rss) / 1024;
    println!(
        concat!(
            "{{\"codec\":\"{}\",\"xz_profile\":\"{}\",\"compete\":{},\"filters\":\"{}\",",
            "\"threads_requested\":{},\"budget_kib\":{},",
            "\"route\":\"{}\",\"route_slots\":{},\"planned_slots\":{},",
            "\"task_reserve_kib\":{},\"planned_peak_reserved_kib\":{},",
            "\"completed_tasks\":{},\"peak_in_flight_slots\":{},",
            "\"peak_reserved_kib\":{},\"within_planned_peak\":{},",
            "\"archive_len\":{},\"total_bricks\":{},\"data_bricks\":{},",
            "\"verified\":true,\"verified_entries\":{},",
            "\"elapsed_nanos\":{},",
            "\"baseline_rss_bytes\":{},\"post_rss_bytes\":{},\"peak_rss_bytes\":{},",
            "\"working_set_delta_peak_kib\":{},",
            "\"heap_requested_baseline_bytes\":{},\"heap_requested_peak_bytes\":{},",
            "\"heap_requested_delta_peak_kib\":{}}}"
        ),
        match args.codec {
            Codec::Store => "store",
            Codec::PaktLz => "paktlz",
            Codec::PaktLzHc => "paktlz-hc",
            Codec::Zstd => "zstd",
            Codec::Xz => "xz",
        },
        match args.xz_profile {
            XzProfile::Max => "max",
            XzProfile::Balanced => "balanced",
            XzProfile::Fast => "fast",
        },
        args.compete,
        filters,
        report.requested_threads(),
        report.window_budget_kib(),
        route,
        route_slots,
        report.planned_slots(),
        report.task_reserve_kib(),
        report.planned_peak_reserved_kib(),
        report.completed_tasks(),
        report.peak_in_flight_slots(),
        report.peak_reserved_kib(),
        report.within_planned_peak(),
        summary.archive_len,
        summary.total_bricks,
        summary.data_bricks,
        verified_entries,
        elapsed_nanos,
        baseline_rss,
        post_rss,
        peak_rss,
        working_set_delta_peak_kib,
        heap_baseline,
        heap_peak,
        heap_requested_delta_peak_kib
    );
    Ok(())
}
