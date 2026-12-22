//! Deterministic mutation fuzz driver for M0 parsers.
//!
//! The local Windows GNU toolchain has no nightly/libFuzzer `cargo-fuzz`, so
//! each M0 parser entry gets an equivalent deterministic corpus mutation
//! runner with a fixed PRNG seed. Every input is checked under
//! `[profile.fuzz]` (release optimization + debug assertions + overflow checks).

#![forbid(unsafe_code)]

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::time::Instant;

pub const SEED_SUPERBLOCK_PLAIN: &[u8] = include_bytes!("../seeds/superblock_plain_tail.bin");
pub const SEED_SUPERBLOCK_PASSWORD: &[u8] = include_bytes!("../seeds/superblock_password_tail.bin");
pub const SEED_KEYSLOT_PLAIN: &[u8] = include_bytes!("../seeds/keyslot_plain.bin");
pub const SEED_KEYSLOT_PASSWORD: &[u8] = include_bytes!("../seeds/keyslot_password.bin");
pub const SEED_BRICK_V008_0: &[u8] = include_bytes!("../seeds/brick_v008_0.bin");
pub const SEED_BRICK_V008_1: &[u8] = include_bytes!("../seeds/brick_v008_1.bin");
pub const SEED_BRICK_PLAIN_0: &[u8] = include_bytes!("../seeds/brick_plain_0.bin");
pub const SEED_BRICK_PLAIN_1: &[u8] = include_bytes!("../seeds/brick_plain_1.bin");
pub const SEED_MANIFEST_MIN: &[u8] = include_bytes!("../seeds/manifest_min.bin");
pub const SEED_MANIFEST_LOOSE: &[u8] = include_bytes!("../seeds/manifest_loose.bin");
pub const SEED_DIRECTORY_TWO: &[u8] = include_bytes!("../seeds/directory_two.bin");
pub const SEED_FRAME_HELLO: &[u8] = include_bytes!("../seeds/frame_hello.bin");
pub const SEED_FRAME_MANIFEST: &[u8] = include_bytes!("../seeds/frame_manifest.bin");
pub const SEED_ARCHIVE_V100: &[u8] = include_bytes!("../seeds/archive_v100.bin");
pub const SEED_ARCHIVE_V302: &[u8] = include_bytes!("../seeds/archive_v302.bin");
pub const SEED_SUPERBLOCK_V302: &[u8] = include_bytes!("../seeds/superblock_v302.bin");
pub const SEED_MANIFEST_V300: &[u8] = include_bytes!("../seeds/manifest_v300.bin");
pub const SEED_FRAME_DICT_REF_V301: &[u8] = include_bytes!("../seeds/frame_dict_ref_v301.bin");

/// SplitMix64 PRNG: tiny, no dependency, fully reproducible across platforms.
pub struct Rng {
    state: u64,
}

impl Rng {
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            0
        } else {
            (self.next_u64() % upper as u64) as usize
        }
    }

    pub fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }
}

fn apply_mutation(rng: &mut Rng, buf: &mut Vec<u8>, max_len: usize) {
    match rng.below(10) {
        0..=2 => {
            if !buf.is_empty() {
                let pos = rng.below(buf.len());
                let bit = 1u8 << rng.below(8);
                buf[pos] ^= bit;
            }
        }
        3 => {
            if !buf.is_empty() {
                let pos = rng.below(buf.len());
                const INTERESTING: [u8; 6] = [0x00, 0x01, 0x7f, 0x80, 0xff, 0x54];
                buf[pos] = INTERESTING[rng.below(INTERESTING.len())];
            }
        }
        4 => {
            if !buf.is_empty() {
                let pos = rng.below(buf.len());
                buf[pos] = rng.next_u64() as u8;
            }
        }
        5 => {
            if buf.len() >= 2 {
                let pos = rng.below(buf.len());
                let values = [
                    0u64,
                    1,
                    u64::from(u8::MAX),
                    u64::from(u16::MAX),
                    0xffff_ffff,
                    u64::MAX,
                ];
                let raw = values[rng.below(values.len())].to_le_bytes();
                let width = [2usize, 4, 8][rng.below(3)].min(buf.len() - pos);
                buf[pos..pos + width].copy_from_slice(&raw[..width]);
            }
        }
        6 => {
            if buf.len() < max_len {
                let pos = rng.below(buf.len() + 1);
                buf.insert(pos, rng.next_u64() as u8);
            }
        }
        7 => {
            if buf.len() > 1 {
                let pos = rng.below(buf.len());
                buf.remove(pos);
            }
        }
        8 => {
            if !buf.is_empty() {
                let new_len = rng.below(buf.len() + 1);
                buf.truncate(new_len);
            }
        }
        _ => {
            if buf.len() < max_len {
                let remaining = max_len - buf.len();
                let add = 1 + rng.below(remaining.min(32));
                for _ in 0..add {
                    buf.push(rng.next_u64() as u8);
                }
            }
        }
    }
}

fn mutate(rng: &mut Rng, seeds: &[&[u8]], max_len: usize) -> Vec<u8> {
    if rng.below(100) == 0 {
        let len = rng.below(max_len + 1);
        let mut raw = vec![0u8; len];
        rng.fill(&mut raw);
        return raw;
    }
    let mut buf = seeds[rng.below(seeds.len())].to_vec();
    if buf.len() > max_len {
        buf.truncate(max_len);
    }
    let rounds = if rng.below(32) == 0 {
        0
    } else {
        1 + rng.below(12)
    };
    for _ in 0..rounds {
        apply_mutation(rng, &mut buf, max_len);
    }
    buf
}

pub fn arg_u64(args: &[String], index: usize, default: u64) -> u64 {
    let Some(text) = args.get(index) else {
        return default;
    };
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).unwrap_or_else(|_| panic!("invalid hex argument: {text}"))
    } else {
        text.parse::<u64>()
            .unwrap_or_else(|_| panic!("invalid integer argument: {text}"))
    }
}

pub fn run<F>(target: &str, iterations: u64, seed: u64, seeds: &[&[u8]], max_len: usize, mut f: F)
where
    F: FnMut(&[u8], &mut Rng),
{
    let mut rng = Rng::new(seed);
    let start = Instant::now();
    for iteration in 0..iterations {
        let input = mutate(&mut rng, seeds, max_len);
        let outcome = catch_unwind(AssertUnwindSafe(|| f(&input, &mut rng)));
        if outcome.is_err() {
            let dir = PathBuf::from("fuzz-artifacts");
            let _ = std::fs::create_dir_all(&dir);
            let path = dir.join(format!("{target}-crash-{iteration}.bin"));
            let _ = std::fs::write(&path, &input);
            eprintln!(
                "target={target} iteration={iteration} seed=0x{seed:016x} panic input saved to {}",
                path.display()
            );
            std::process::exit(101);
        }
    }
    println!(
        "target={target} iterations={iterations} seed=0x{seed:016x} elapsed_ms={} max_len={max_len} status=ok",
        start.elapsed().as_millis()
    );
}
