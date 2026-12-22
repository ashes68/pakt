use pakt_filters::{apply, apply_chain, invert, invert_chain};
use pakt_fuzz::{arg_u64, run, SEED_FRAME_HELLO};
use pakt_spec::frame::{FilterChain, FilterSpec, FrameHeader};

const SEED_FILTERED_FRAME: &[u8] = &[
    0x00, 0x00, 0x02, 0x01, 0x01, 0x02, 0x02, 0x00, 0x08, 0x08, 0x01, 0x20, 0x02, 0x20, 0x0f, 0x20,
    0x1e, 0x20,
];

fn random_spec(rng: &mut pakt_fuzz::Rng) -> FilterSpec {
    let id = match rng.below(8) {
        0 => 0x00,
        1 => 0x01,
        2 => 0x02,
        3 => 0x10,
        4 => 0x11,
        5 => 0x12,
        6 => 0x20,
        _ => rng.next_u64() as u8,
    };
    let param = match rng.below(6) {
        0 => 0,
        1 => 1,
        2 => 2,
        3 => 3,
        4 => 4,
        _ => rng.next_u64() as u8,
    };
    FilterSpec { id, param }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let iterations = arg_u64(&args, 1, 1_000_000);
    let seed = arg_u64(&args, 2, 0x5041_4B54_0000_000D);
    let seeds: [&[u8]; 2] = [SEED_FRAME_HELLO, SEED_FILTERED_FRAME];

    run("filters", iterations, seed, &seeds, 2048, |input, rng| {
        let _ = FrameHeader::decode_m1(input, 16 * 1024 * 1024);
        if let Ok((header, used)) = FrameHeader::decode_m1(input, 16 * 1024 * 1024) {
            if let Ok(body_len) = usize::try_from(header.body_len) {
                if let Some(end) = used.checked_add(body_len) {
                    if end <= input.len() {
                        let mut body = input[used..end].to_vec();
                        let _ = invert_chain(&header.filters, &mut body);
                    }
                }
            }
        }

        // Single-filter random id/param validation and in-place roundtrip.
        let spec = random_spec(rng);
        let len = rng.below(257);
        let mut buf = vec![0u8; len];
        rng.fill(&mut buf);
        let original = buf.clone();
        if apply(spec, &mut buf).is_ok() && invert(spec, &mut buf).is_ok() {
            assert_eq!(buf, original, "single filter roundtrip mismatch");
        }
        assert_eq!(buf.len(), original.len());

        // Random chain construction up to and past the 8-entry boundary.
        let count = rng.below(11);
        let mut specs = Vec::with_capacity(count);
        for _ in 0..count {
            specs.push(random_spec(rng));
        }
        if let Ok(chain) = FilterChain::new(&specs) {
            let mut chained = original.clone();
            if apply_chain(&chain, &mut chained).is_ok()
                && invert_chain(&chain, &mut chained).is_ok()
            {
                assert_eq!(chained, original, "filter chain roundtrip mismatch");
            }
        }
    });
}
