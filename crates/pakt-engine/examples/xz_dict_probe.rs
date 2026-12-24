//! Codec-only experiment: does not exercise Pakt framing, filters or budgets.

use lzma_rust2::{CheckType, XzOptions, XzReader, XzWriter};
use std::error::Error;
use std::fs;
use std::io::{Cursor, Read, Write};
use std::path::Path;
use std::time::Instant;

const FRAME_BYTES: usize = 8 * 1024 * 1024;
const RUNS: usize = 5;

fn encode(raw: &[u8], dict: u32) -> std::io::Result<Vec<u8>> {
    let mut options = XzOptions::with_preset(6);
    options.lzma_options.dict_size = dict;
    options.check_type = CheckType::Crc64;
    options.block_size = None;
    options.filters.clear();
    let mut writer = XzWriter::new(Vec::new(), options)?;
    writer.write_all(raw)?;
    writer.finish()
}

fn decode(body: &[u8], raw_len: usize) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut reader = XzReader::new(Cursor::new(body), false);
    let mut raw = Vec::with_capacity(raw_len);
    (&mut reader).take(raw_len as u64).read_to_end(&mut raw)?;
    if raw.len() != raw_len || reader.read(&mut [0])? != 0 {
        return Err("decoded length mismatch".into());
    }
    if reader.into_inner().position() != body.len() as u64 {
        return Err("XZ input not fully consumed".into());
    }
    Ok(raw)
}

fn bench(input: &Path, frames: &Path, dict: u32) -> Result<(), Box<dyn Error>> {
    let corpus = fs::read(input)?;
    if corpus.is_empty() {
        return Err("empty corpus".into());
    }
    let mut pairs = Vec::new();
    for (index, raw) in corpus.chunks(FRAME_BYTES).enumerate() {
        let start = Instant::now();
        let encoded = encode(raw, dict)?;
        let ns = start.elapsed().as_nanos();
        fs::write(frames.join(format!("{index}.xz")), &encoded)?;
        println!("FRAME {index} {} {} {ns}", raw.len(), encoded.len());
        pairs.push((raw, encoded));
    }
    // One unreported warm-up and five samples with in-memory inputs. Time
    // allocation and decoding, not the byte comparison or output disposal.
    for run in 0..=RUNS {
        let mut total_ns = 0;
        for (raw, encoded) in &pairs {
            let start = Instant::now();
            let decoded = decode(encoded, raw.len())?;
            total_ns += start.elapsed().as_nanos();
            if decoded != *raw {
                return Err("round-trip bytes differ".into());
            }
        }
        if run != 0 {
            println!("RUN {run} {total_ns}");
        }
    }
    Ok(())
}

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
    // SAFETY: pseudo-handle is valid in this process and does not need closing.
    // The output struct has the Win32 PROCESS_MEMORY_COUNTERS layout and size.
    if unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, cb) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((counters.working_set_size, counters.peak_working_set_size))
}

#[cfg(windows)]
fn rss(input: &Path, raw_len: usize) -> Result<(), Box<dyn Error>> {
    let encoded = fs::read(input)?;
    let (before, peak_before) = working_set()?;
    let decoded = decode(&encoded, raw_len)?;
    let (after, peak_after) = working_set()?;
    std::hint::black_box(&decoded);
    println!("RSS {before} {peak_before} {after} {peak_after}");
    Ok(())
}

#[cfg(not(windows))]
fn rss(_: &Path, _: usize) -> Result<(), Box<dyn Error>> {
    Err("working set probe is Windows-only".into())
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args_os().collect();
    match args.get(1).and_then(|a| a.to_str()) {
        Some("bench") if args.len() == 5 => {
            let mib: u32 = args[4].to_str().ok_or("invalid dictionary")?.parse()?;
            if ![8, 16, 32].contains(&mib) {
                return Err("dictionary must be 8, 16 or 32 MiB".into());
            }
            bench(Path::new(&args[2]), Path::new(&args[3]), mib * 1024 * 1024)
        }
        Some("rss") if args.len() == 4 => {
            let len = args[3].to_str().ok_or("invalid raw length")?.parse()?;
            if !(1..=FRAME_BYTES).contains(&len) {
                return Err("raw length outside frame limits".into());
            }
            rss(Path::new(&args[2]), len)
        }
        _ => Err("usage: xz_dict_probe bench INPUT FRAME_DIR DICT_MIB | rss XZ RAW_LEN".into()),
    }
}
