use pakt_crypto::signature::{verify_signature_block, SigningKeyPair};
use pakt_fuzz::{arg_u64, run};
use pakt_spec::signature::{SignatureBlock, SIGNATURE_BLOCK_LEN, SIGNATURE_MESSAGE_LEN};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let iterations = arg_u64(&args, 1, 1_000_000);
    let seed = arg_u64(&args, 2, 0x5041_4B54_0000_0007);

    // Deterministic seeds: a valid Ed25519 + ML-DSA-65 block and the matching
    // 80 B PAKSIGN1 file. Each iteration also feeds arbitrary mutated bytes to
    // the strict SignatureBlock / PAKSIGN1 parsers.
    let mut ed = [0u8; 32];
    let mut ml = [0u8; 32];
    for (i, b) in ed.iter_mut().enumerate() {
        *b = i as u8;
    }
    for (i, b) in ml.iter_mut().enumerate() {
        *b = (0x80 + i) as u8;
    }
    let key = SigningKeyPair::from_seeds(&ed, &ml);
    let key_file = key.to_file_bytes();
    let mut message = [0u8; SIGNATURE_MESSAGE_LEN];
    for (i, b) in message.iter_mut().enumerate() {
        *b = (i * 29 + 3) as u8;
    }
    let block = key.sign_superblock(&message).unwrap().encode();
    let zero_block = [0u8; SIGNATURE_BLOCK_LEN];
    let seeds: &[&[u8]] = &[&block, &key_file[..], &zero_block];

    run(
        "signature-block",
        iterations,
        seed,
        seeds,
        SIGNATURE_BLOCK_LEN,
        |input, rng| {
            if let Ok(parsed) = SignatureBlock::decode(input) {
                let encoded = parsed.encode();
                assert_eq!(
                    SignatureBlock::decode(&encoded).expect("re-encoded block decodes"),
                    parsed
                );
                // Cryptographic verification is comparatively expensive; sample
                // it inside the structural fuzz loop rather than every input.
                if rng.below(64) == 0 {
                    let _ = verify_signature_block(&parsed, &message);
                }
            }
            // PAKSIGN1 parsing (length/magic/version/kind/reserved then seed
            // expansion). Non-80-byte inputs fail on the length check.
            if input.len() == 80 || rng.below(32) == 0 {
                let _ = SigningKeyPair::from_file_bytes(input);
            }
        },
    );
}
