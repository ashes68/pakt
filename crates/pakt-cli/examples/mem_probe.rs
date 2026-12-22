//! Minimal decoder working-set probe for M1-S4 evidence (not part of the CLI).
//!
//! `gen-raw` writes a deterministic 8 MiB text-like fixture.
//! `encode` writes a Pakt-compatible codec frame body.
//! `decode` preloads the frame, prints `READY`, sleeps, decodes, prints
//! `DECODED`, then holds the output so an external sampler can read the peak
//! working set of the decode phase.

use pakt_cli::codec::{decode_frame_body, encode_frame_body, M1Codec};
use std::env;
use std::fs;
use std::io::{self, Write};
use std::thread;
use std::time::Duration;

fn parse_codec(text: &str) -> Result<M1Codec, Box<dyn std::error::Error>> {
    match text {
        "zstd" => Ok(M1Codec::Zstd),
        "xz" => Ok(M1Codec::Xz),
        "paktlz" => Ok(M1Codec::PaktLz),
        _ => Err(format!("unsupported codec: {text}").into()),
    }
}

fn fixture(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut line = 0usize;
    while out.len() < len {
        let text = format!(
            "2026-12-22 pakt m1 decoder memory probe line {line:06} codec=zstd,xz payload=0123456789abcdef\n"
        );
        let take = text.len().min(len - out.len());
        out.extend_from_slice(&text.as_bytes()[..take]);
        line += 1;
    }
    out
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("");
    match mode {
        "gen-raw" => {
            let path = args.get(2).ok_or("missing raw path")?;
            let len: usize = args.get(3).ok_or("missing raw length")?.parse()?;
            fs::write(path, fixture(len))?;
            println!("RAW bytes={len}");
        }
        "encode" => {
            let codec = parse_codec(args.get(2).ok_or("missing codec")?)?;
            let raw_path = args.get(3).ok_or("missing raw path")?;
            let frame_path = args.get(4).ok_or("missing frame path")?;
            let raw = fs::read(raw_path)?;
            let max_frame = if codec == M1Codec::PaktLz {
                4 * 1024 * 1024
            } else {
                8 * 1024 * 1024
            };
            let frame = encode_frame_body(codec, &raw, max_frame)
                .map_err(|err| format!("encode failed: {err}"))?;
            fs::write(frame_path, &frame)?;
            println!(
                "ENCODED raw_bytes={} frame_bytes={}",
                raw.len(),
                frame.len()
            );
        }
        "decode" => {
            let codec = parse_codec(args.get(2).ok_or("missing codec")?)?;
            let frame_path = args.get(3).ok_or("missing frame path")?;
            let raw_len: u64 = args.get(4).ok_or("missing raw length")?.parse()?;
            let hold_ms: u64 = args
                .get(5)
                .map(String::as_str)
                .unwrap_or("1500")
                .parse()
                .map_err(|_| "invalid hold milliseconds")?;
            let frame = fs::read(frame_path)?;
            println!("READY frame_bytes={}", frame.len());
            io::stdout().flush()?;
            thread::sleep(Duration::from_millis(hold_ms));
            let raw = decode_frame_body(codec.codec_id(), raw_len, &frame, 24_576)
                .map_err(|err| format!("decode failed: {err}"))?;
            let checksum = raw.iter().fold(0u64, |acc, byte| {
                acc.wrapping_mul(131).wrapping_add(u64::from(*byte))
            });
            println!("DECODED raw_bytes={} checksum={checksum:016x}", raw.len());
            io::stdout().flush()?;
            thread::sleep(Duration::from_millis(hold_ms));
            drop(raw);
        }
        _ => {
            return Err("usage: mem_probe <gen-raw|encode|decode> ...".into());
        }
    }
    Ok(())
}
