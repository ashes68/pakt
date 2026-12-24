use pakt_engine::layout::{decode_single_frame_raw, parse_brick_frames};
use pakt_fuzz::{
    arg_u64, run, SEED_BRICK_PLAIN_0, SEED_BRICK_PLAIN_1, SEED_FRAME_HELLO, SEED_FRAME_MANIFEST,
    SEED_SUPERBLOCK_PLAIN,
};
use pakt_spec::consts::PAD_UNITS;
use pakt_spec::frame::FrameHeader;
use pakt_spec::superblock::Superblock;

fn store_frame(raw: &[u8]) -> Vec<u8> {
    let header = FrameHeader::store(raw.len() as u64);
    let mut hdr = [0u8; 16];
    let used = header.encode(&mut hdr).expect("encode STORE header");
    let mut out = Vec::with_capacity(used + raw.len());
    out.extend_from_slice(&hdr[..used]);
    out.extend_from_slice(raw);
    out
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let iterations = arg_u64(&args, 1, 1_000_000);
    let seed = arg_u64(&args, 2, 0x5041_4B54_0000_0006);

    let mut multi = Vec::new();
    for part in [b"alpha".as_slice(), b"beta".as_slice(), b"gamma".as_slice()] {
        multi.extend_from_slice(&store_frame(part));
    }
    multi.resize(4096, 0);
    let seeds: [&[u8]; 6] = [
        &multi,
        SEED_BRICK_PLAIN_0,
        SEED_BRICK_PLAIN_1,
        SEED_FRAME_HELLO,
        SEED_FRAME_MANIFEST,
        SEED_SUPERBLOCK_PLAIN,
    ];
    let seed_sb = Superblock::from_bytes(&SEED_SUPERBLOCK_PLAIN[..512]).expect("seed superblock");

    run(
        "multiframe",
        iterations,
        seed,
        &seeds,
        8192,
        |input, rng| {
            let mut sb = seed_sb;
            sb.pad_unit = PAD_UNITS[rng.below(PAD_UNITS.len())];
            sb.max_frame_raw = match rng.below(5) {
                0 => 64,
                1 => 256,
                2 => 4096,
                3 => 65_536,
                _ => 8 * 1024 * 1024,
            };
            sb.max_decoder_mem_kib = 24_576;
            let _ = parse_brick_frames(input, &sb);
            let _ = decode_single_frame_raw(input, &sb);
        },
    );
}
