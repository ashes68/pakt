use pakt_cli::archive::{verify_and_open, Secret};
use pakt_cli::source::MemorySource;
use pakt_cli::stream::verify_archive_source_full;
use pakt_fuzz::{
    arg_u64, run, SEED_ARCHIVE_V100, SEED_ARCHIVE_V302, SEED_MANIFEST_LOOSE, SEED_MANIFEST_MIN,
};

const SEEDS: &[&[u8]] = &[
    SEED_ARCHIVE_V100,
    SEED_ARCHIVE_V302,
    SEED_MANIFEST_LOOSE,
    SEED_MANIFEST_MIN,
];

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let iterations = arg_u64(&args, 1, 1_000_000);
    let seed = arg_u64(&args, 2, 0x5041_4B54_0000_0007);

    run(
        "manifest-multibrick",
        iterations,
        seed,
        SEEDS,
        32_768,
        |input, _rng| {
            let _ = verify_and_open(input, Secret::Plaintext, None);
            let source = MemorySource::new(input);
            let _ =
                verify_archive_source_full(&source, input.len() as u64, Secret::Plaintext, None);
        },
    );
}
