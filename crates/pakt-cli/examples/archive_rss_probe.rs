//! Windows working-set and Rust heap probe for one production archive verify.
//! One archive per new process; driven by `tools/measure_m2_s6_archive.py`.

#[cfg(windows)]
mod heap {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    pub struct Tracked;

    static LIVE: AtomicUsize = AtomicUsize::new(0);
    static PEAK: AtomicUsize = AtomicUsize::new(0);
    static PHASE_PEAK: AtomicUsize = AtomicUsize::new(0);

    fn add(size: usize) {
        let live = LIVE.fetch_add(size, Relaxed) + size;
        PEAK.fetch_max(live, Relaxed);
        PHASE_PEAK.fetch_max(live, Relaxed);
    }

    pub fn start() -> usize {
        let baseline = LIVE.load(Relaxed);
        PEAK.store(baseline, Relaxed);
        PHASE_PEAK.store(baseline, Relaxed);
        baseline
    }

    pub fn next_phase() -> usize {
        PHASE_PEAK.swap(LIVE.load(Relaxed), Relaxed)
    }

    pub fn peak() -> usize {
        PEAK.load(Relaxed)
    }

    // SAFETY: all pointers and layouts are passed through to System unchanged.
    unsafe impl GlobalAlloc for Tracked {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let ptr = unsafe { System.alloc(layout) };
            if !ptr.is_null() {
                add(layout.size());
            }
            ptr
        }

        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            let ptr = unsafe { System.alloc_zeroed(layout) };
            if !ptr.is_null() {
                add(layout.size());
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
                    add(new_size - layout.size());
                } else {
                    LIVE.fetch_sub(layout.size() - new_size, Relaxed);
                }
            }
            new_ptr
        }
    }
}

#[cfg(windows)]
#[global_allocator]
static ALLOCATOR: heap::Tracked = heap::Tracked;

#[cfg(windows)]
fn working_set() -> std::io::Result<(usize, usize)> {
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
    // SAFETY: the in-process pseudo-handle needs no closing; Counters matches
    // PROCESS_MEMORY_COUNTERS, and the writable pointer remains valid for cb bytes.
    if unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, cb) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((counters.working_set_size, counters.peak_working_set_size))
}

#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use pakt_cli::archive::Secret;
    use pakt_cli::layout::VerifyPhase;
    use pakt_cli::paths::open_archive_source;
    use pakt_cli::stream::verify_archive_source_observed;
    use std::path::Path;

    let args: Vec<_> = std::env::args_os().collect();
    if args.len() != 2 {
        return Err("usage: archive_rss_probe ARCHIVE".into());
    }
    let (baseline, pre_peak) = working_set()?;
    let heap_baseline = heap::start();
    let source = open_archive_source(Path::new(&args[1])).map_err(|e| e.to_string())?;
    let archive_len = source.len();
    let mut peaks = [0usize; 6];
    let mut active = VerifyPhase::Other;
    let mut advance = |next| {
        let index = match active {
            VerifyPhase::Other => 0,
            VerifyPhase::Read => 1,
            VerifyPhase::Open => 2,
            VerifyPhase::Decode => 3,
            VerifyPhase::Filter => 4,
            VerifyPhase::Aggregate => 5,
        };
        peaks[index] = peaks[index].max(heap::next_phase());
        active = next;
    };
    let verified =
        verify_archive_source_observed(&source, archive_len, Secret::Plaintext, None, &mut advance)
            .map_err(|e| e.to_string())?;
    advance(VerifyPhase::Other);
    let heap_peak = heap::peak();
    let (post, peak) = working_set()?;

    let entries = verified.entries.as_slice();
    let valid_fixture = match entries {
        [entry] => entry.path == "corpus.bin" && entry.kind == 1,
        [a, b] => {
            a.path == "part-a.bin"
                && b.path == "part-b.bin"
                && [a, b]
                    .iter()
                    .all(|entry| entry.kind == 1 && entry.size == 4 * 1024 * 1024)
        }
        _ => false,
    };
    if !valid_fixture || verified.used_mirror {
        return Err("unexpected fixture or superblock mirror".into());
    }
    let sb = &verified.superblock;
    let raw_bytes = entries.iter().map(|entry| entry.size).sum::<u64>();
    println!(
        "RSS {baseline} {pre_peak} {post} {peak} {archive_len} {raw_bytes} {} {} {} {} {heap_baseline} {heap_peak}",
        sb.max_frame_raw,
        sb.max_decoder_mem_kib,
        sb.total_bricks,
        sb.manifest_brick_count
    );
    print!("PHASES");
    for value in peaks {
        print!(" {value}");
    }
    println!();
    Ok(())
}

#[cfg(not(windows))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    Err("archive working-set probe is Windows-only".into())
}
