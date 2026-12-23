use pakt_fuzz::{arg_u64, run};
use pakt_spec::error::ErrorCode;
use pakt_spec::fec::{decode_erasures, encode_parity, ErasurePlan};

fn main() {
    let args: Vec<_> = std::env::args().collect();
    let iterations = arg_u64(&args, 1, 1_000_000);
    let seed = arg_u64(&args, 2, 0x5041_4B54_0000_000E);
    run(
        "fec-repair",
        iterations,
        seed,
        &[&[0; 16], &[255; 16]],
        256,
        |bytes, rng| {
            let k = 4 + rng.below(5);
            let r = 1 + rng.below(4);
            let len = 1 + rng.below(32);
            let mut data = vec![vec![0; len]; k];
            for shard in &mut data {
                rng.fill(shard);
            }
            // The driver seed and iteration reproduce both the corpus mutation and the shards.
            for (dst, &src) in data.iter_mut().flatten().zip(bytes) {
                *dst ^= src;
            }
            let parity =
                encode_parity(&data.iter().map(Vec::as_slice).collect::<Vec<_>>(), r).unwrap();
            data.extend(parity);
            let mut order: Vec<_> = (0..k + r).collect();
            for i in (1..order.len()).rev() {
                order.swap(i, rng.below(i + 1));
            }
            let missing = &order[..rng.below(r + 2)];
            let mut shards: Vec<_> = data.iter().map(|s| Some(s.as_slice())).collect();
            for &idx in missing {
                shards[idx] = None;
            }
            let decoded = decode_erasures(&shards, k, r);
            if missing.len() > r {
                assert_eq!(decoded.unwrap_err().code, ErrorCode::Format);
                return;
            }
            assert_eq!(decoded.unwrap(), data);
            if missing.is_empty() {
                shards[0] = Some(&[]);
                assert_eq!(
                    decode_erasures(&shards, k, r).unwrap_err().code,
                    ErrorCode::Format
                );
                return;
            }
            // Also exercise the chunked API used by archive repair, with varying split points.
            let mut ordered_missing = missing.to_vec();
            ordered_missing.sort_unstable();
            let plan = ErasurePlan::new(k, r, &ordered_missing).unwrap();
            let split = 1 + rng.below(len);
            for (start, end) in [(0, split), (split, len)]
                .into_iter()
                .filter(|(a, b)| a < b)
            {
                let survivors: Vec<_> = plan
                    .available_indices()
                    .iter()
                    .map(|&i| &data[i][start..end])
                    .collect();
                let mut restored = vec![vec![0; end - start]; missing.len()];
                let mut out: Vec<_> = restored.iter_mut().map(Vec::as_mut_slice).collect();
                plan.recover_chunk(&survivors, &mut out).unwrap();
                for (&idx, output) in plan.missing_indices().iter().zip(restored) {
                    assert_eq!(output, data[idx][start..end]);
                }
            }
        },
    );
}
