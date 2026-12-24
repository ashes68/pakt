//! RSS, Rust heap and slot evidence probe for one M2-S7 verify invocation.
//! One archive per new process; prints a single JSON object on stdout.

use pakt_cli::archive::Secret;
use pakt_cli::paths::open_archive_source;
use pakt_cli::pipeline::{single_brick_limit_kib, ReadOptions};
use pakt_cli::stream::verify_archive_source_with_options;
use std::alloc::{GlobalAlloc, Layout, System};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::Instant;

struct TrackedAllocator;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

fn add_live(size: usize) {
    let live = LIVE.fetch_add(size, Relaxed) + size;
    PEAK.fetch_max(live, Relaxed);
}

// SAFETY: all pointers and layouts are passed through to System unchanged.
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

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().collect();
    if args.len() != 2 && args.len() != 4 {
        return Err("usage: archive_threads_probe ARCHIVE [--threads N]".into());
    }
    let threads = if args.len() == 4 {
        if args[2] != "--threads" {
            return Err("usage: archive_threads_probe ARCHIVE [--threads N]".into());
        }
        let text = args[3].to_string_lossy();
        let value: usize = text
            .parse()
            .map_err(|_| "invalid --threads value".to_string())?;
        if value == 0 {
            return Err("--threads must be at least 1".into());
        }
        value
    } else {
        1
    };
    let options = if threads == 1 {
        ReadOptions::sequential()
    } else {
        ReadOptions::with_threads(threads)
    };
    let (baseline_rss, _) = process_memory()?;
    let heap_baseline = LIVE.load(Relaxed);
    PEAK.store(heap_baseline, Relaxed);
    let source = open_archive_source(Path::new(&args[1])).map_err(|error| error.to_string())?;
    let archive_len = source.len();
    let started = Instant::now();
    let verified =
        verify_archive_source_with_options(&source, archive_len, Secret::Plaintext, None, options)
            .map_err(|error| error.to_string())?;
    let verify_internal_nanos = started.elapsed().as_nanos();
    let heap_peak = PEAK.load(Relaxed);
    let (post_rss, peak_rss) = process_memory()?;
    let sb = &verified.superblock;
    let reserve_kib = single_brick_limit_kib(sb.max_decoder_mem_kib);
    let effective_slots = options.effective_slots(sb.total_bricks, reserve_kib);
    let worker_threads = if effective_slots > 1 {
        effective_slots
    } else {
        0
    };
    let reserved_ceiling = reserve_kib.saturating_mul(effective_slots as u64);
    let raw_bytes: u64 = verified
        .entries
        .iter()
        .filter(|entry| entry.kind == 1)
        .map(|entry| entry.size)
        .sum();
    println!(
        concat!(
            "{{\"threads_requested\":{},\"effective_slots\":{},",
            "\"single_brick_limit_kib\":{},\"window_budget_kib\":{},",
            "\"window_reserved_ceiling_kib\":{},\"total_bricks\":{},",
            "\"manifest_bricks\":{},\"entries\":{},\"raw_bytes\":{},",
            "\"worker_threads_spawned\":{},",
            "\"worker_stack_bytes\":\"platform_default_unset\",",
            "\"verify_internal_nanos\":{},\"baseline_rss_bytes\":{},",
            "\"post_rss_bytes\":{},\"peak_rss_bytes\":{},",
            "\"heap_baseline_bytes\":{},\"heap_peak_bytes\":{}}}"
        ),
        threads,
        effective_slots,
        reserve_kib,
        options.max_inflight_mem_kib,
        reserved_ceiling,
        sb.total_bricks,
        sb.manifest_brick_count,
        verified.entries.len(),
        raw_bytes,
        worker_threads,
        verify_internal_nanos,
        baseline_rss,
        post_rss,
        peak_rss,
        heap_baseline,
        heap_peak
    );
    Ok(())
}
