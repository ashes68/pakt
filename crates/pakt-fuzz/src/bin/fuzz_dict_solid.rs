use pakt_engine::stream::validate_manifest_against_superblock;
use pakt_fuzz::{
    arg_u64, run, SEED_ARCHIVE_V302, SEED_FRAME_DICT_REF_V301, SEED_MANIFEST_LOOSE,
    SEED_MANIFEST_MIN, SEED_MANIFEST_V300, SEED_SUPERBLOCK_V302,
};
use pakt_spec::frame::FrameHeader;
use pakt_spec::manifest::decode_manifest;
use pakt_spec::superblock::Superblock;

const SEEDS: &[&[u8]] = &[
    SEED_MANIFEST_V300,
    SEED_MANIFEST_MIN,
    SEED_MANIFEST_LOOSE,
    SEED_FRAME_DICT_REF_V301,
    SEED_SUPERBLOCK_V302,
    SEED_ARCHIVE_V302,
];

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let iterations = arg_u64(&args, 1, 1_000_000);
    let seed = arg_u64(&args, 2, 0x5041_4B54_0000_0008);
    let sb = Superblock::from_bytes(SEED_SUPERBLOCK_V302).expect("v302 superblock seed");
    let max_raw = 1u64 << 20;

    run(
        "dict-solid",
        iterations,
        seed,
        SEEDS,
        32_768,
        |input, _rng| {
            let _ = decode_manifest(input);
            let _ = validate_manifest_against_superblock(input, &sb);
            let _ = FrameHeader::decode_m1(input, max_raw);
            let _ = FrameHeader::decode_m1_with_dict(input, max_raw);
        },
    );
}
