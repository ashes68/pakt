use pakt_engine::codec::{decode_frame_body, encode_frame_body, M1Codec};
use pakt_fuzz::{arg_u64, run};

const SEED_RAW: &[u8] = b"pakt passthrough codec seed payload for deterministic fuzzing!";

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let iterations = arg_u64(&args, 1, 1_000_000);
    let seed = arg_u64(&args, 2, 0x5041_4B54_0000_0005);

    let zstd = encode_frame_body(M1Codec::Zstd, SEED_RAW, 4096).expect("zstd seed frame");
    let xz = encode_frame_body(M1Codec::Xz, SEED_RAW, 4096).expect("xz seed frame");
    let seeds: [&[u8]; 2] = [&zstd, &xz];

    run(
        "codec-passthrough",
        iterations,
        seed,
        &seeds,
        8192,
        |input, rng| {
            let raw_len = match rng.below(6) {
                0 => 1 + (rng.next_u64() % 8192),
                1..=3 => SEED_RAW.len() as u64,
                _ => 1 + (rng.next_u64() % 4096),
            };
            let codec_id = match rng.below(6) {
                0 => 0x10,
                1 => 0x11,
                2 => 0x00,
                3 => 0x01,
                4 => 0xff,
                _ => (rng.next_u64() & 0xff) as u8,
            };
            let budget = match rng.below(4) {
                0 => 24_576,
                1 => 4_096,
                2 => 0,
                _ => u32::MAX,
            };
            let _ = decode_frame_body(codec_id, raw_len, input, budget);
        },
    );
}
