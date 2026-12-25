//! `pakt bench kdf [--tier <min|android|desktop|paranoid>]... [--runs N] [--json]`
//!
//! Measures the exact PAKT-1 Argon2id parameters on the current machine. The
//! output is intentionally plain (optional JSON) so benchmark evidence can be
//! captured without extra dependencies.

use crate::archive::M1_MAX_DECODER_MEM_KIB;
use crate::cmd::set_once;
use crate::error::CliError;
use crate::paktlz::{self, PAKTLZ_FAST_MAX_FRAME_RAW, PAKTLZ_FAST_WINDOW_LOG};
use pakt_crypto::kdf::argon2id;
use std::fs;
use std::time::Instant;
use zeroize::Zeroizing;

const USAGE: &str = "\
usage: pakt bench kdf [--tier <min|android|desktop|paranoid>]... [--runs N] [--json]
  tiers: min=64 MiB/t2/p1, android=64 MiB/t3/p2, desktop=256 MiB/t4/p2, paranoid=1 GiB/t4/p4
  default tiers: desktop, android, paranoid; default runs: 1 (JSON contains raw samples and median)";

const BENCH_PASSWORD: &[u8] = b"pakt-bench-kdf";
const BENCH_SALT: [u8; 32] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tier {
    Min,
    Android,
    Desktop,
    Paranoid,
}

impl Tier {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "min" => Some(Self::Min),
            "android" => Some(Self::Android),
            "desktop" => Some(Self::Desktop),
            "paranoid" => Some(Self::Paranoid),
            _ => None,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Min => "min",
            Self::Android => "android",
            Self::Desktop => "desktop",
            Self::Paranoid => "paranoid",
        }
    }

    const fn params(self) -> (u32, u32, u8) {
        match self {
            Self::Min => (65_536, 2, 1),
            Self::Android => (65_536, 3, 2),
            Self::Desktop => (262_144, 4, 2),
            Self::Paranoid => (1_048_576, 4, 4),
        }
    }
}

struct TierResult {
    tier: Tier,
    samples_ms: Vec<f64>,
    median_ms: f64,
}

fn median(samples: &[f64]) -> f64 {
    let mut sorted = samples.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        sorted[mid]
    } else {
        (sorted[mid - 1] + sorted[mid]) / 2.0
    }
}

pub fn run(args: &[String]) -> Result<(), CliError> {
    let mut tiers: Vec<Tier> = Vec::new();
    let mut runs: Option<String> = None;
    let mut json = false;
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        match arg.as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(());
            }
            "--json" => {
                if json {
                    return Err(CliError::arg("duplicate option --json"));
                }
                json = true;
            }
            "--tier" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| CliError::arg("missing value for --tier"))?;
                let tier = Tier::parse(value).ok_or_else(|| {
                    CliError::arg("invalid --tier (expected min, android, desktop or paranoid)")
                })?;
                tiers.push(tier);
            }
            "--runs" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| CliError::arg("missing value for --runs"))?;
                set_once(&mut runs, value.clone(), "--runs")?;
            }
            other if other.starts_with('-') => {
                return Err(CliError::arg(format!("unknown option {other}")));
            }
            other => {
                return Err(CliError::arg(format!(
                    "unexpected positional argument {other}"
                )))
            }
        }
        i += 1;
    }
    let runs = match runs {
        Some(value) => {
            let parsed: usize = value
                .parse()
                .map_err(|_| CliError::arg("--runs must be an integer between 1 and 100"))?;
            if !(1..=100).contains(&parsed) {
                return Err(CliError::arg("--runs must be between 1 and 100"));
            }
            parsed
        }
        None => 1,
    };
    if tiers.is_empty() {
        tiers = vec![Tier::Desktop, Tier::Android, Tier::Paranoid];
    }
    for (idx, tier) in tiers.iter().enumerate() {
        if tiers[..idx].contains(tier) {
            return Err(CliError::arg("duplicate --tier value"));
        }
    }

    let mut results: Vec<TierResult> = Vec::with_capacity(tiers.len());
    for tier in tiers {
        let (m_kib, t, p) = tier.params();
        let mut samples_ms = Vec::with_capacity(runs);
        for _ in 0..runs {
            let started = Instant::now();
            let out = Zeroizing::new(argon_out(BENCH_PASSWORD, &BENCH_SALT, m_kib, t, p)?);
            std::hint::black_box(&*out);
            samples_ms.push(started.elapsed().as_secs_f64() * 1000.0);
        }
        let median_ms = median(&samples_ms);
        results.push(TierResult {
            tier,
            samples_ms,
            median_ms,
        });
    }

    if json {
        print_json(runs, &results);
    } else {
        for result in &results {
            let (m_kib, t, p) = result.tier.params();
            let samples: Vec<String> = result
                .samples_ms
                .iter()
                .map(|ms| format!("{ms:.3}"))
                .collect();
            println!(
                "tier={} m_kib={} t={} p={} runs={} median_ms={:.3} samples_ms=[{}]",
                result.tier.name(),
                m_kib,
                t,
                p,
                runs,
                result.median_ms,
                samples.join(",")
            );
        }
    }
    Ok(())
}

fn argon_out(
    password: &[u8],
    salt: &[u8; 32],
    m_kib: u32,
    t: u32,
    p: u8,
) -> Result<[u8; 32], CliError> {
    Ok(argon2id(password, salt, m_kib, t, p)?)
}

fn print_json(runs: usize, results: &[TierResult]) {
    print!(
        "{{\"command\":\"bench kdf\",\"password\":\"pakt-bench-kdf\",\"salt\":\"00..1f\",\"runs\":{runs},\"tiers\":["
    );
    for (idx, result) in results.iter().enumerate() {
        if idx != 0 {
            print!(",");
        }
        let (m_kib, t, p) = result.tier.params();
        let samples: Vec<String> = result
            .samples_ms
            .iter()
            .map(|ms| format!("{ms:.3}"))
            .collect();
        let within_target = if result.tier == Tier::Desktop {
            result.median_ms >= 500.0 && result.median_ms <= 1000.0
        } else {
            true
        };
        print!(
            "{{\"tier\":\"{}\",\"m_kib\":{},\"t\":{},\"p\":{},\"samples_ms\":[{}],\"median_ms\":{:.3},\"target_ms\":{},\"within_target\":{}}}",
            result.tier.name(),
            m_kib,
            t,
            p,
            samples.join(","),
            result.median_ms,
            if result.tier == Tier::Desktop {
                "[500,1000]"
            } else {
                "null"
            },
            within_target
        );
    }
    println!("]}}");
}

const CODEC_USAGE: &str = "\
usage: pakt bench codec --input FILE --codec <paktlz> [--runs N] [--json]
  splits FILE into 4 MiB frames (window_log=23),
  checks every decode byte-for-byte, and reports warm-cache single-thread timings
  example: --codec paktlz (FAST)
  default runs: 1 (1..=100); MB/s is 10^6 bytes/second";

#[derive(Clone, Copy)]
struct CodecBenchProfile {
    name: &'static str,
    id: u8,
    tier: &'static str,
    window_log: u8,
    max_frame_raw: usize,
    encode: fn(&[u8]) -> Result<Vec<u8>, pakt_spec::error::PaktError>,
}

impl CodecBenchProfile {
    fn parse(value: &str) -> Option<Self> {
        use pakt_engine::Codec;
        match Codec::parse_cli(value)? {
            Codec::PaktLz => Some(Self {
                name: "paktlz",
                id: Codec::PaktLz.codec_id(),
                tier: "fast",
                window_log: PAKTLZ_FAST_WINDOW_LOG,
                max_frame_raw: PAKTLZ_FAST_MAX_FRAME_RAW,
                encode: paktlz::encode_fast,
            }),
            _ => None,
        }
    }
}

fn formatted_samples(values: &[f64], digits: usize) -> String {
    values
        .iter()
        .map(|value| format!("{value:.digits$}"))
        .collect::<Vec<_>>()
        .join(",")
}

#[allow(clippy::too_many_arguments)]
fn print_codec_json(
    profile: CodecBenchProfile,
    runs: usize,
    input_bytes: u64,
    frame_count: usize,
    compressed_bytes: usize,
    encode_ms: &[f64],
    decode_ms: &[f64],
    decode_mb_s: &[f64],
    encode_mb_s: &[f64],
    encode_median_ms: f64,
    decode_median_ms: f64,
    decode_median_mb_s: f64,
    encode_median_mb_s: f64,
) {
    let ratio = compressed_bytes as f64 / input_bytes as f64;
    println!(
        "{{\"command\":\"bench codec\",\"codec\":\"{}\",\"codec_id\":{},\"tier\":\"{}\",\"window_log\":{},\"max_frame_raw\":{},\"max_decoder_mem_kib\":{},\"runs\":{},\"threads\":1,\"cache\":\"warm\",\"speed_unit\":\"MB/s (10^6 bytes/s)\",\"input_bytes\":{},\"frame_count\":{},\"compressed_bytes\":{},\"compression_ratio\":{:.6},\"encode_samples_ms\":[{}],\"encode_median_ms\":{:.3},\"decode_samples_ms\":[{}],\"decode_median_ms\":{:.3},\"encode_mb_s_samples\":[{}],\"encode_mb_s_median\":{:.3},\"decode_mb_s_samples\":[{}],\"decode_mb_s_median\":{:.3}}}",
        profile.name,
        profile.id,
        profile.tier,
        profile.window_log,
        profile.max_frame_raw,
        M1_MAX_DECODER_MEM_KIB,
        runs,
        input_bytes,
        frame_count,
        compressed_bytes,
        ratio,
        formatted_samples(encode_ms, 3),
        encode_median_ms,
        formatted_samples(decode_ms, 3),
        decode_median_ms,
        formatted_samples(encode_mb_s, 3),
        encode_median_mb_s,
        formatted_samples(decode_mb_s, 3),
        decode_median_mb_s,
    );
}

/// `pakt bench codec --input FILE --codec paktlz [--runs N] [--json]`
pub fn run_codec(args: &[String]) -> Result<(), CliError> {
    let mut input: Option<String> = None;
    let mut codec: Option<String> = None;
    let mut runs: Option<String> = None;
    let mut json = false;
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        match arg.as_str() {
            "--help" | "-h" => {
                println!("{CODEC_USAGE}");
                return Ok(());
            }
            "--json" => {
                if json {
                    return Err(CliError::arg("duplicate option --json"));
                }
                json = true;
            }
            "--input" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| CliError::arg("missing value for --input"))?;
                set_once(&mut input, value.clone(), "--input")?;
            }
            "--codec" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| CliError::arg("missing value for --codec"))?;
                set_once(&mut codec, value.clone(), "--codec")?;
            }
            "--runs" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| CliError::arg("missing value for --runs"))?;
                set_once(&mut runs, value.clone(), "--runs")?;
            }
            other if other.starts_with('-') => {
                return Err(CliError::arg(format!("unknown option {other}")));
            }
            other => {
                return Err(CliError::arg(format!(
                    "unexpected positional argument {other}"
                )))
            }
        }
        i += 1;
    }
    let input = input.ok_or_else(|| CliError::arg("missing required option --input"))?;
    let codec = codec.ok_or_else(|| CliError::arg("missing required option --codec"))?;
    let profile = CodecBenchProfile::parse(&codec)
        .ok_or_else(|| CliError::arg("invalid --codec (expected paktlz)"))?;
    let runs = match runs {
        Some(value) => {
            let parsed: usize = value
                .parse()
                .map_err(|_| CliError::arg("--runs must be an integer between 1 and 100"))?;
            if !(1..=100).contains(&parsed) {
                return Err(CliError::arg("--runs must be between 1 and 100"));
            }
            parsed
        }
        None => 1,
    };
    let data = fs::read(&input).map_err(|e| CliError::io("read benchmark input", e))?;
    if data.is_empty() {
        return Err(CliError::arg("benchmark input must not be empty"));
    }
    let chunks: Vec<&[u8]> = data.chunks(profile.max_frame_raw).collect();
    let input_bytes = data.len() as u64;
    let mut encode_ms = Vec::with_capacity(runs);
    let mut decode_ms = Vec::with_capacity(runs);
    let mut encode_mb_s = Vec::with_capacity(runs);
    let mut decode_mb_s = Vec::with_capacity(runs);
    let mut compressed_bytes: Option<usize> = None;
    for _ in 0..runs {
        let started = Instant::now();
        let mut bodies = Vec::with_capacity(chunks.len());
        for chunk in &chunks {
            bodies.push((profile.encode)(std::hint::black_box(*chunk))?);
        }
        let elapsed_encode_ms = started.elapsed().as_secs_f64() * 1000.0;
        let total_compressed: usize = bodies.iter().map(Vec::len).sum();
        if let Some(expected) = compressed_bytes {
            if total_compressed != expected {
                return Err(CliError::pakt(pakt_spec::error::PaktError::new(
                    pakt_spec::error::ErrorCode::Codec,
                    "paktlz bench encoder is not deterministic",
                )));
            }
        } else {
            compressed_bytes = Some(total_compressed);
        }
        let started = Instant::now();
        let mut decoded = Vec::with_capacity(chunks.len());
        for (body, chunk) in bodies.iter().zip(chunks.iter()) {
            let out = paktlz::decode(body, chunk.len() as u64, None, M1_MAX_DECODER_MEM_KIB)?;
            decoded.push(std::hint::black_box(out));
        }
        let elapsed_decode_ms = started.elapsed().as_secs_f64() * 1000.0;
        for (out, chunk) in decoded.iter().zip(chunks.iter()) {
            if out.as_slice() != *chunk {
                return Err(CliError::pakt(pakt_spec::error::PaktError::new(
                    pakt_spec::error::ErrorCode::Codec,
                    "paktlz bench decode mismatch",
                )));
            }
        }
        encode_ms.push(elapsed_encode_ms);
        decode_ms.push(elapsed_decode_ms);
        encode_mb_s.push(input_bytes as f64 / elapsed_encode_ms / 1000.0);
        decode_mb_s.push(input_bytes as f64 / elapsed_decode_ms / 1000.0);
    }
    let compressed_bytes = compressed_bytes.expect("at least one run");
    let encode_median_ms = median(&encode_ms);
    let decode_median_ms = median(&decode_ms);
    let encode_median_mb_s = median(&encode_mb_s);
    let decode_median_mb_s = median(&decode_mb_s);
    if json {
        print_codec_json(
            profile,
            runs,
            input_bytes,
            chunks.len(),
            compressed_bytes,
            &encode_ms,
            &decode_ms,
            &decode_mb_s,
            &encode_mb_s,
            encode_median_ms,
            decode_median_ms,
            decode_median_mb_s,
            encode_median_mb_s,
        );
    } else {
        println!(
            "codec={} tier={} input_bytes={} frame_count={} compressed_bytes={} compression_ratio={:.6} runs={} encode_median_ms={:.3} encode_mb_s={:.3} decode_median_ms={:.3} decode_mb_s={:.3}",
            profile.name,
            profile.tier,
            input_bytes,
            chunks.len(),
            compressed_bytes,
            compressed_bytes as f64 / input_bytes as f64,
            runs,
            encode_median_ms,
            encode_median_mb_s,
            decode_median_ms,
            decode_median_mb_s,
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tier_parameters_match_spec_profiles() {
        assert_eq!(Tier::Min.params(), (65_536, 2, 1));
        assert_eq!(Tier::Android.params(), (65_536, 3, 2));
        assert_eq!(Tier::Desktop.params(), (262_144, 4, 2));
        assert_eq!(Tier::Paranoid.params(), (1_048_576, 4, 4));
        assert_eq!(Tier::parse("desktop"), Some(Tier::Desktop));
        assert_eq!(Tier::parse("unknown"), None);
    }

    #[test]
    fn median_handles_odd_and_even_samples() {
        assert_eq!(median(&[3.0, 1.0, 2.0]), 2.0);
        assert_eq!(median(&[4.0, 1.0, 3.0, 2.0]), 2.5);
        assert_eq!(median(&[7.5]), 7.5);
    }
}
