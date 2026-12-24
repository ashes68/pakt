//! Deterministic robustness checks of the real rekey planner and writer.
//! Only synthetic, small plaintext archives are used; no filesystem is touched.

use pakt_engine::archive::Secret;
use pakt_engine::source::MemorySource;
use pakt_engine::stream::verify_archive_source_full;
use pakt_engine::{write_rekey_archive, EngineError, RekeyOptions, RekeySummary, ShredOldSlots};
use pakt_fuzz::{arg_u64, run, SEED_ARCHIVE_V100};
use pakt_spec::consts::SUPERBLOCK_TAIL_LEN;
use std::io::{self, Write};

fn rotate(input: &[u8], shred: bool, writer: &mut impl Write) -> Result<RekeySummary, EngineError> {
    write_rekey_archive(
        &MemorySource::new(input),
        input.len() as u64,
        Secret::Plaintext,
        RekeyOptions {
            new_secret: Secret::Plaintext,
            signing_key: None,
            drop_signature: false,
            shred_old_slots: if shred {
                ShredOldSlots::Shred
            } else {
                ShredOldSlots::Keep
            },
        },
        writer,
    )
}

#[derive(Default)]
struct ByteCount(u64);

impl Write for ByteCount {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 += bytes.len() as u64;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn main() {
    let args: Vec<_> = std::env::args().collect();
    let iterations = arg_u64(&args, 1, 1_000_000);
    let seed = arg_u64(&args, 2, 0x5041_4B54_0000_000F);
    let first = SEED_ARCHIVE_V100;
    let mut second = Vec::new();
    let second_sb = rotate(first, false, &mut second).unwrap().superblock;
    let mut third = Vec::new();
    let third_sb = rotate(&second, true, &mut third).unwrap().superblock;
    let mut fourth = Vec::new();
    assert_eq!(
        rotate(&third, true, &mut fourth)
            .unwrap()
            .superblock
            .generation,
        4
    );
    verify_archive_source_full(
        &MemorySource::new(&fourth),
        fourth.len() as u64,
        Secret::Plaintext,
        None,
    )
    .unwrap();
    // Target the second generation's metadata while keeping the active tail
    // intact. Mutating whole archives alone often fails before the walk starts.
    let parent_tail = (second_sb.key_slots_offset as usize)..second.len();
    assert!(parent_tail.len() > SUPERBLOCK_TAIL_LEN);
    assert_eq!(
        third_sb.prev_superblock as usize,
        second.len() - SUPERBLOCK_TAIL_LEN
    );
    let prefix_only = &third[parent_tail.clone()];
    let corpus = [first, &second, &third, prefix_only, &[]];
    let mut work = third.clone();
    let mut reached = [0u64; 2];
    let mut accepted = [0u64; 2];
    run(
        "rekey-history",
        iterations,
        seed,
        &corpus,
        third.len() + 128,
        |bytes, rng| {
            let targeted = usize::from(rng.below(2) == 0);
            let input = if targeted == 1 {
                work[parent_tail.clone()].copy_from_slice(prefix_only);
                let count = bytes.len().min(parent_tail.len());
                let start = parent_tail.start;
                work[start..start + count].copy_from_slice(&bytes[..count]);
                work.as_slice()
            } else {
                bytes
            };
            reached[targeted] += 1;
            let mut count = ByteCount::default();
            match rotate(input, true, &mut count) {
                Ok(summary) => {
                    accepted[targeted] += 1;
                    assert_eq!(summary.archive_len, count.0);
                    assert!(count.0 > input.len() as u64);
                    assert_eq!(summary.superblock.brick_dir_offset, input.len() as u64);
                    assert_eq!(
                        summary.superblock.prev_superblock + SUPERBLOCK_TAIL_LEN as u64,
                        input.len() as u64
                    );
                }
                Err(EngineError::Pakt(_)) => assert_eq!(count.0, 0),
                Err(EngineError::Arg(message)) => panic!("unexpected argument error: {message}"),
                Err(EngineError::Io { source, .. }) => {
                    panic!("unexpected in-memory I/O: {source}")
                }
                Err(EngineError::Cancelled) => panic!("unexpected cancellation"),
            }
        },
    );
    println!(
        "whole_inputs={} whole_accepted={} targeted_inputs={} targeted_accepted={}",
        reached[0], accepted[0], reached[1], accepted[1]
    );
    if iterations >= 100_000 {
        assert!(accepted
            .iter()
            .zip(reached)
            .all(|(&ok, total)| 0 < ok && ok < total));
    }
}
