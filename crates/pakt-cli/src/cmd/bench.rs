//! `pakt bench kdf [--tier <min|android|desktop|paranoid>]... [--runs N] [--json]`
//!
//! Measures the exact PAKT-1 Argon2id parameters on the current machine. The
//! output is intentionally plain (optional JSON) so benchmark evidence can be
//! captured without extra dependencies.

use crate::cmd::set_once;
use crate::error::CliError;
use pakt_crypto::kdf::argon2id;
use std::time::Instant;
use zeroize::Zeroizing;

const USAGE: &str = "\
usage: pakt bench kdf [--tier <min|android|desktop|paranoid>]... [--runs N] [--json]
  tiers: min=64 MiB/t2/p1, android=64 MiB/t3/p2, desktop=128 MiB/t3/p2, paranoid=1 GiB/t4/p4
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
            Self::Desktop => (131_072, 3, 2),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tier_parameters_match_spec_profiles() {
        assert_eq!(Tier::Min.params(), (65_536, 2, 1));
        assert_eq!(Tier::Android.params(), (65_536, 3, 2));
        assert_eq!(Tier::Desktop.params(), (131_072, 3, 2));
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
