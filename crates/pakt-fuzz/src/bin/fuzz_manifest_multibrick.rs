use pakt_engine::archive::{verify_and_open, Secret};
use pakt_engine::pipeline::{ReadOptions, DESKTOP_READ_WINDOW_BUDGET_KIB};
use pakt_engine::source::MemorySource;
use pakt_engine::stream::{verify_archive_source_full, verify_archive_source_with_options};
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
    // Optional third argument enables the bounded threaded end-to-end run
    // (S7c); the historical default 1 keeps the 10^6 regression unchanged.
    let threads = usize::try_from(arg_u64(&args, 3, 1))
        .unwrap_or(64)
        .clamp(1, 64);
    let read_options = if threads == 1 {
        ReadOptions::sequential()
    } else {
        ReadOptions::new(threads, DESKTOP_READ_WINDOW_BUDGET_KIB)
    };

    run(
        "manifest-multibrick",
        iterations,
        seed,
        SEEDS,
        32_768,
        |input, _rng| {
            let _ = verify_and_open(input, Secret::Plaintext, None);
            let source = MemorySource::new(input);
            if threads == 1 {
                let _ = verify_archive_source_full(
                    &source,
                    input.len() as u64,
                    Secret::Plaintext,
                    None,
                );
            } else {
                let _ = verify_archive_source_with_options(
                    &source,
                    input.len() as u64,
                    Secret::Plaintext,
                    None,
                    read_options,
                );
            }
        },
    );
}
