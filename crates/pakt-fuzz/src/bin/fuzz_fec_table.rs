use pakt_fuzz::{arg_u64, run};
use pakt_spec::brick::BRICK_FLAG_PARITY;
use pakt_spec::directory::DirectoryEntry;
use pakt_spec::fec::{FecTable, FecTableEntry};

fn main() {
    let args: Vec<_> = std::env::args().collect();
    let iterations = arg_u64(&args, 1, 1_000_000);
    let seed = arg_u64(&args, 2, 0x5041_4B54_0000_000D);
    let entry = FecTableEntry {
        stripe_id: 0,
        data_count: 4,
        parity_count: 2,
        data_start_brick: 0,
        parity_start_brick: 4,
        block_len: 32,
        parity_mac: [0; 32],
    };
    let single = FecTable::new(vec![entry]).unwrap().encode().unwrap();
    let double = FecTable::new(vec![
        entry,
        FecTableEntry {
            stripe_id: 1,
            data_start_brick: 4,
            parity_start_brick: 10,
            ..entry
        },
    ])
    .unwrap()
    .encode()
    .unwrap();
    let directory: Vec<_> = (0..7)
        .map(|i| DirectoryEntry {
            brick_offset: i * 48,
            stored_len: 32,
            flags: if (4..6).contains(&i) {
                BRICK_FLAG_PARITY
            } else {
                0
            },
            reserved: 0,
        })
        .collect();
    FecTable::decode(&single)
        .unwrap()
        .validate_directory_layout(7, 6, 1, &directory)
        .unwrap();
    run(
        "fec-table",
        iterations,
        seed,
        &[&single, &double, &[]],
        1024,
        |bytes, _| {
            if let Ok(table) = FecTable::decode(bytes) {
                assert_eq!(table.encode().unwrap(), bytes);
                let _ = table.validate_directory_layout(7, 6, 1, &directory);
            }
        },
    );
}
