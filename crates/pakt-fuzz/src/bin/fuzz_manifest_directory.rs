use pakt_fuzz::{arg_u64, run, SEED_DIRECTORY_TWO, SEED_MANIFEST_LOOSE, SEED_MANIFEST_MIN};
use pakt_spec::directory::DirectoryEntry;
use pakt_spec::manifest::decode_manifest_min;
use pakt_spec::name_policy::{validate_path_list, NAME_POLICY_LOOSE, NAME_POLICY_PORTABLE};

const SEEDS: &[&[u8]] = &[SEED_MANIFEST_MIN, SEED_MANIFEST_LOOSE, SEED_DIRECTORY_TWO];

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let iterations = arg_u64(&args, 1, 1_000_000);
    let seed = arg_u64(&args, 2, 0x5041_4B54_0000_0004);

    run(
        "manifest-directory",
        iterations,
        seed,
        SEEDS,
        4096,
        |input, _rng| {
            if let Ok(view) = decode_manifest_min(input) {
                let mut paths: Vec<&[u8]> = Vec::new();
                for entry in view.files.iter() {
                    match entry {
                        Ok(file) => paths.push(file.path.as_bytes()),
                        Err(_) => break,
                    }
                }
                let _ = validate_path_list(&paths, NAME_POLICY_LOOSE);
                let _ = validate_path_list(&paths, NAME_POLICY_PORTABLE);
                for extent in view.extents.iter() {
                    if extent.is_err() {
                        break;
                    }
                }
            }

            for chunk in input.as_chunks::<16>().0.iter().take(16) {
                if let Ok(entry) = DirectoryEntry::decode(chunk) {
                    let mut encoded = [0u8; 16];
                    let _ = entry.encode(&mut encoded);
                }
            }
        },
    );
}
