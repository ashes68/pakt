use pakt_fuzz::{arg_u64, run, Rng, SEED_SUPERBLOCK_PASSWORD, SEED_SUPERBLOCK_PLAIN};
use pakt_spec::consts::{FILE_MAGIC, SUPERBLOCK_TRAILER_MAGIC};
use pakt_spec::crc32c::crc32c;
use pakt_spec::superblock::{select_from_tail, Superblock};

const SEEDS: &[&[u8]] = &[SEED_SUPERBLOCK_PLAIN, SEED_SUPERBLOCK_PASSWORD];

fn repair_copy(copy: &mut [u8], rng: &mut Rng) {
    if rng.below(4) != 0 {
        copy[..8].copy_from_slice(&FILE_MAGIC);
        copy[504..512].copy_from_slice(&SUPERBLOCK_TRAILER_MAGIC);
    }
    let crc = crc32c(&copy[..140]);
    copy[140..144].copy_from_slice(&crc.to_le_bytes());
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let iterations = arg_u64(&args, 1, 1_000_000);
    let seed = arg_u64(&args, 2, 0x5041_4B54_0000_0001);

    run("superblock", iterations, seed, SEEDS, 1024, |input, rng| {
        let mut tail = [0u8; 1024];
        let n = input.len().min(1024);
        tail[..n].copy_from_slice(&input[..n]);

        // Modes 1..=5 repair magic/CRC on one or both copies so the deep
        // structural validator sees arbitrary field combinations.
        match rng.below(8) {
            1 => repair_copy(&mut tail[..512], rng),
            2 => repair_copy(&mut tail[512..], rng),
            3 => {
                repair_copy(&mut tail[..512], rng);
                repair_copy(&mut tail[512..], rng);
            }
            4 => {
                repair_copy(&mut tail[..512], rng);
                tail.copy_within(..512, 512);
            }
            5 => {
                repair_copy(&mut tail[512..], rng);
                tail.copy_within(512.., 0);
            }
            _ => {}
        }

        let _ = Superblock::from_bytes(&tail[..512]);
        let _ = Superblock::from_bytes(&tail[512..]);
        if let Ok(selected) = select_from_tail(&tail) {
            let file_len = 1024u64 + (rng.next_u64() & 0x000f_ffff);
            let key_slots_bytes = rng.next_u64() & 0x0001_ffff;
            let _ = selected
                .superblock
                .validate_offsets(file_len, key_slots_bytes);
        }
        if rng.below(8) == 0 {
            let direct_len = input.len().min(512);
            let _ = Superblock::from_bytes(&input[..direct_len]);
            let tail_len = 512 + rng.below(513);
            let _ = select_from_tail(&tail[..tail_len]);
        }
    });
}
