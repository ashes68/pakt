use pakt_crypto::brick::open_brick;
use pakt_fuzz::{
    arg_u64, run, SEED_BRICK_PLAIN_0, SEED_BRICK_PLAIN_1, SEED_BRICK_V008_0, SEED_BRICK_V008_1,
    SEED_FRAME_HELLO, SEED_FRAME_MANIFEST,
};
use pakt_spec::brick::BrickHeader;
use pakt_spec::frame::FrameHeader;

const SEEDS: &[&[u8]] = &[
    SEED_BRICK_V008_0,
    SEED_BRICK_V008_1,
    SEED_BRICK_PLAIN_0,
    SEED_BRICK_PLAIN_1,
    SEED_FRAME_HELLO,
    SEED_FRAME_MANIFEST,
];
const ZERO_DEK: [u8; 32] = [0u8; 32];

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let iterations = arg_u64(&args, 1, 1_000_000);
    let seed = arg_u64(&args, 2, 0x5041_4B54_0000_0003);

    run(
        "brick-frame",
        iterations,
        seed,
        SEEDS,
        8192,
        |input, rng| {
            let _ = FrameHeader::decode(input);
            if let Ok((header, used)) = FrameHeader::decode(input) {
                if let Ok(body_len) = usize::try_from(header.body_len) {
                    if let Some(padding_start) = used.checked_add(body_len) {
                        if padding_start <= input.len() {
                            let _ = input[padding_start..].iter().all(|&b| b == 0);
                        }
                    }
                }
            }

            if let Ok(header) = BrickHeader::decode(input) {
                let _ = header.brick_aad();
                let payload = &input[16..];
                let _ = open_brick(&ZERO_DEK, &header, payload);

                // Match stored_len to a capped slice so AEAD actually runs on
                // arbitrary mutated bytes instead of failing on length checks.
                let cap = if rng.below(16) == 0 {
                    payload.len()
                } else {
                    payload.len().min(256)
                };
                let slice = &payload[..cap];
                if let Ok(stored_len) = u32::try_from(slice.len()) {
                    let synthetic = BrickHeader {
                        brick_index: header.brick_index,
                        stored_len,
                        flags: 0,
                        reserved: 0,
                    };
                    let _ = open_brick(&ZERO_DEK, &synthetic, slice);
                }
            }
        },
    );
}
