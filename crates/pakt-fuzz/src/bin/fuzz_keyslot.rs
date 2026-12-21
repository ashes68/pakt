use pakt_fuzz::{arg_u64, run, SEED_KEYSLOT_PASSWORD, SEED_KEYSLOT_PLAIN};
use pakt_spec::keyslot::KeySlot;

const SEEDS: &[&[u8]] = &[SEED_KEYSLOT_PLAIN, SEED_KEYSLOT_PASSWORD];

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let iterations = arg_u64(&args, 1, 1_000_000);
    let seed = arg_u64(&args, 2, 0x5041_4B54_0000_0002);

    run("keyslot", iterations, seed, SEEDS, 2048, |input, _rng| {
        if let Ok((slot, used)) = KeySlot::decode(input) {
            assert_eq!(used, slot.slot_len());
            let _ = slot.slot_aad();
            let mut encoded = [0u8; 2048];
            let written = slot
                .encode(&mut encoded)
                .expect("decoded KeySlot must re-encode");
            assert_eq!(written, used);
            let (decoded_again, used_again) =
                KeySlot::decode(&encoded[..written]).expect("re-encoded KeySlot must decode");
            assert_eq!(used_again, written);
            assert_eq!(decoded_again, slot);
        }
    });
}
