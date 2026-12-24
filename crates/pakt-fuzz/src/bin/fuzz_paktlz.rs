use pakt_engine::codec::{decode_frame_body, decode_frame_body_with_dict};
use pakt_engine::paktlz::{
    decode, encode_fast_with_dict, encode_fixture_blocks, FixtureBlock, FixtureToken,
};
use pakt_fuzz::{arg_u64, run};

fn token(literals: &[u8], match_len: u32, distance: u32) -> FixtureToken {
    FixtureToken {
        literals: literals.to_vec(),
        match_len,
        distance,
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let iterations = arg_u64(&args, 1, 1_000_000);
    let seed = arg_u64(&args, 2, 0x5041_4B54_0000_0006);

    let (literal_seed, literal_raw) = encode_fixture_blocks(
        &[FixtureBlock {
            tokens: vec![token(b"paktlz deterministic fuzz seed payload!", 0, 0)],
            literal_model: 0,
        }],
        12,
    )
    .expect("literal seed");
    let (match_seed, match_raw) = encode_fixture_blocks(
        &[FixtureBlock {
            tokens: vec![
                token(b"abc", 70, 3),
                token(&[b'x'; 40], 300, 3),
                token(b"END", 0, 0),
            ],
            literal_model: 0,
        }],
        12,
    )
    .expect("match seed");
    let (order1_seed, order1_raw) = encode_fixture_blocks(
        &[
            FixtureBlock {
                tokens: vec![
                    token(b"banana bandana", 6, 7),
                    token(b"_split_", 4, 7),
                    token(b".", 0, 0),
                ],
                literal_model: 1,
            },
            FixtureBlock {
                tokens: vec![token(b"[B2]", 3, 7), token(b"!", 0, 0)],
                literal_model: 0,
            },
        ],
        13,
    )
    .expect("order1 seed");
    let seed_bodies: Vec<Vec<u8>> = vec![literal_seed, match_seed, order1_seed];
    let seed_raw_lens = [
        literal_raw.len() as u64,
        match_raw.len() as u64,
        order1_raw.len() as u64,
    ];
    let seed_refs: Vec<&[u8]> = seed_bodies.iter().map(|body| body.as_slice()).collect();

    run(
        "paktlz",
        iterations,
        seed,
        &seed_refs,
        8192,
        |input, rng| {
            let raw_len = match rng.below(8) {
                0 => 1 + (rng.next_u64() % 8192),
                1..=3 => seed_raw_lens[rng.below(seed_raw_lens.len())],
                4 => 1 + (rng.next_u64() % 512),
                _ => 1 + (rng.next_u64() % 16_384),
            };
            let budget = match rng.below(4) {
                0 => 24_576,
                1 => 1_024,
                2 => 0,
                _ => u32::MAX,
            };
            let codec_id = match rng.below(4) {
                0 => 0x01,
                1 => 0x02,
                2 => 0x00,
                _ => (rng.next_u64() & 0xff) as u8,
            };
            let _ = decode_frame_body(codec_id, raw_len, input, budget);
            let _ = decode(input, raw_len, None, budget);
            let dict_len = rng.below(input.len().min(256) + 1);
            let dict = &input[..dict_len];
            let _ = decode_frame_body_with_dict(codec_id, raw_len, input, Some(dict), budget);
            let _ = decode(input, raw_len, Some(dict), budget);
            if !input.is_empty() && input.len() <= 512 && rng.below(16) == 0 {
                let body = encode_fast_with_dict(input, dict).expect("fast dict encode");
                let decoded = decode(&body, input.len() as u64, Some(dict), 24_576)
                    .expect("fast dict decode");
                assert_eq!(decoded, input, "paktlz dictionary roundtrip mismatch");
            }
        },
    );
}
