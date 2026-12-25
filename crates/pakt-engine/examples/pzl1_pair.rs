#![allow(
    unexpected_cfgs,
    reason = "the local baseline is enabled only by cargo rustc"
)]

#[cfg(pzl1_pair_snapshot)]
#[rustfmt::skip]
#[allow(dead_code, unused_imports)]
#[path = "../../../target/acceptance/pzl1-compat-v1/pair/src/paktlz.rs"]
mod previous_paktlz;

#[cfg(pzl1_pair_snapshot)]
use {
    pakt_engine::paktlz,
    sha2::{Digest, Sha256},
    std::{
        error::Error,
        fs::File,
        hint::black_box,
        io::{BufWriter, Read, Write},
        time::Instant,
    },
};

#[cfg(pzl1_pair_snapshot)]
const FRAME: usize = 4 * 1024 * 1024;
#[cfg(pzl1_pair_snapshot)]
const RUNS: usize = 5;
#[cfg(pzl1_pair_snapshot)]
type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[cfg(not(pzl1_pair_snapshot))]
fn main() -> std::process::ExitCode {
    eprintln!(
        "pzl1_pair requires the frozen baseline snapshot; build with \
         cargo rustc --locked --offline --release -p pakt-engine --example pzl1_pair -- --cfg pzl1_pair_snapshot"
    );
    std::process::ExitCode::FAILURE
}

#[cfg(pzl1_pair_snapshot)]
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 2 {
        return Err("usage: pzl1_pair PLAN REPORT.jsonl".into());
    }
    let plan = std::fs::read_to_string(&args[0])?;
    let report = File::options()
        .create_new(true)
        .write(true)
        .open(&args[1])?;
    let mut report = BufWriter::new(report);
    let mut bytes = [0u64; 2];
    let mut frames = 0usize;
    let mut files = 0usize;
    let mut digest: [Sha256; 2] = Default::default();
    let mut encode_ns: [Vec<u128>; 2] = std::array::from_fn(|_| vec![0; RUNS]);
    let mut decode_ns: [Vec<u128>; 2] = std::array::from_fn(|_| vec![0; RUNS]);
    let mut raw = vec![0; FRAME];

    for (file_index, line) in plan.lines().enumerate() {
        let fields: Vec<_> = line.split('\t').collect();
        let [group, path, size, expected_hash] = fields[..] else {
            return Err(format!("bad plan row {file_index}").into());
        };
        if !group
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
        {
            return Err("bad category".into());
        }
        let mut file = File::open(path)?;
        let expected_size = size.parse::<u64>()?;
        if file.metadata()?.len() != expected_size {
            return Err(format!("wrong source length: {path}").into());
        }
        let mut source_hash = Sha256::new();
        let mut remaining = expected_size;
        while remaining > 0 {
            let raw_len = remaining.min(FRAME as u64) as usize;
            let chunk = &mut raw[..raw_len];
            file.read_exact(chunk)?;
            source_hash.update(&*chunk);
            remaining -= raw_len as u64;
            let frame = frames;

            let base = previous_paktlz::encode_hc(chunk)
                .map_err(|e| format!("base warmup {path}: {e:?}"))?;
            let candidate =
                paktlz::encode_hc(chunk).map_err(|e| format!("candidate warmup {path}: {e:?}"))?;
            let bodies = [&base, &candidate];
            for (side, body) in bodies.iter().enumerate() {
                let decoded = paktlz::decode(body, raw_len as u64, None, 24_576)
                    .map_err(|e| format!("warmup decode {path}: {e:?}"))?;
                if decoded != chunk {
                    return Err(format!("warmup mismatch side={side} path={path}").into());
                }
                bytes[side] += body.len() as u64;
                digest[side].update((raw_len as u64).to_le_bytes());
                digest[side].update((body.len() as u64).to_le_bytes());
                digest[side].update(body);
            }

            for run in 0..RUNS {
                for order in 0..2 {
                    let side = (frame + run + order) & 1;
                    let start = Instant::now();
                    let measured = if side == 0 {
                        previous_paktlz::encode_hc(black_box(chunk))
                            .map_err(|e| format!("base encode {path}: {e:?}"))?
                    } else {
                        paktlz::encode_hc(black_box(chunk))
                            .map_err(|e| format!("candidate encode {path}: {e:?}"))?
                    };
                    let sample = encode_ns
                        .get_mut(side)
                        .and_then(|samples| samples.get_mut(run))
                        .ok_or("invalid encode timing slot")?;
                    *sample += start.elapsed().as_nanos();
                    if measured.as_slice() != bodies[side].as_slice() {
                        return Err(
                            format!("non-deterministic encoding side={side} path={path}").into(),
                        );
                    }
                }
            }

            for run in 0..RUNS {
                for order in 0..2 {
                    let side = (frame + run + order) & 1;
                    let start = Instant::now();
                    let decoded =
                        paktlz::decode(black_box(bodies[side]), raw_len as u64, None, 24_576)
                            .map_err(|e| format!("timed decode side={side} {path}: {e:?}"))?;
                    let sample = decode_ns
                        .get_mut(side)
                        .and_then(|samples| samples.get_mut(run))
                        .ok_or("invalid decode timing slot")?;
                    *sample += start.elapsed().as_nanos();
                    if decoded != chunk {
                        return Err(
                            format!("timed roundtrip mismatch side={side} path={path}").into()
                        );
                    }
                }
            }
            frames += 1;
        }
        if file.read(&mut [0])? != 0 || format!("{:x}", source_hash.finalize()) != expected_hash {
            return Err(format!("source hash mismatch: {path}").into());
        }
        files += 1;
    }
    if frames == 0 {
        return Err("empty fixed corpus".into());
    }
    let raw_bytes = expected_corpus_bytes(&plan)?;
    for side in 0..2 {
        let name = if side == 0 { "base" } else { "candidate" };
        let row = format!(
            "{{\"mode\":\"{name}\",\"split\":{FRAME},\"cap\":{FRAME},\"files\":{files},\"frames\":{frames},\"raw_bytes\":{raw_bytes},\"body_bytes\":{},\"framed_sha256\":\"{:x}\",\"encode_ns\":{:?},\"decode_ns\":{:?}}}",
            bytes[side], digest[side].clone().finalize(), encode_ns[side], decode_ns[side]
        );
        writeln!(report, "{row}")?;
    }
    report.flush()?;
    Ok(())
}

#[cfg(pzl1_pair_snapshot)]
fn expected_corpus_bytes(plan: &str) -> Result<u64> {
    plan.lines().try_fold(0u64, |total, line| {
        let mut fields = line.split('\t');
        fields.next();
        fields.next().ok_or("bad plan path")?;
        let size = fields.next().ok_or("bad plan size")?.parse::<u64>()?;
        total
            .checked_add(size)
            .ok_or_else(|| "corpus size overflow".into())
    })
}
