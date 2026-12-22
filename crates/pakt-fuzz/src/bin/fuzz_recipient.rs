use pakt_crypto::identity::{decode_public_key_bech32, Identity};
use pakt_crypto::keyslot::{
    unwrap_recipient_slot, wrap_recipient_slot_deterministic, RECIPIENT_SLOT_LABEL,
};
use pakt_fuzz::{arg_u64, run};
use pakt_spec::consts::SlotKind;
use pakt_spec::keyslot::KeySlot;

fn pattern<const N: usize>(start: u8) -> [u8; N] {
    let mut out = [0u8; N];
    for (i, b) in out.iter_mut().enumerate() {
        *b = start.wrapping_add(i as u8);
    }
    out
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let iterations = arg_u64(&args, 1, 1_000_000);
    let seed = arg_u64(&args, 2, 0x5041_4B54_0000_0008);

    let x_sk: [u8; 32] = pattern(0x10);
    let mlkem_seed: [u8; 64] = pattern(0x80);
    let identity = Identity::from_seeds(&x_sk, &mlkem_seed).expect("fixture identity");
    let key_bytes = *identity.to_file_bytes();
    let public_key = identity.public_key_bytes().expect("fixture public key");
    let bech32 = identity.public_key_bech32().expect("fixture bech32");
    let eph_sk: [u8; 32] = pattern(0x40);
    let encaps_random: [u8; 32] = pattern(0x60);
    let dek: [u8; 32] = pattern(0x00);
    let slot_bytes = wrap_recipient_slot_deterministic(
        &dek,
        &public_key,
        RECIPIENT_SLOT_LABEL,
        &eph_sk,
        &encaps_random,
    )
    .expect("fixture recipient slot");
    let seeds: [&[u8]; 3] = [&key_bytes[..], bech32.as_bytes(), &slot_bytes];

    run("recipient", iterations, seed, &seeds, 4096, |input, rng| {
        let _ = Identity::from_file_bytes(input);
        if let Ok(text) = core::str::from_utf8(input) {
            let _ = decode_public_key_bech32(text);
        }
        if let Ok((slot, used)) = KeySlot::decode(input) {
            if used == input.len() && slot.slot_kind == SlotKind::Recipient && rng.below(64) == 0 {
                let _ = unwrap_recipient_slot(&slot, &identity);
            }
        }
    });
}
