//! Byte-exact regression oracle for PaktLZ FAST encoder (`encode_fast` /
//! `encode_fast_with_dict`).
//!
//! The PZL1 bitstream is frozen; the FAST encoder's parse and coding strategy
//! may change compressed bytes (E-M2-11), but every decode must round-trip.
//! This test pins a digest over a deterministic corpus spanning
//! order-0/order-1 literal models, lazy matching, rep offsets, block
//! boundaries and dictionary history so encoder changes are reviewed and
//! reproducible, and verifies round-trip decoding for every case.

//! PaktLZ FAST encoder byte-exact regression oracle.
//!
//! PAKT-1 freezes the decoder-visible bitstream rules, while the FAST encoder's
//! exact parse/match choices determine compressed bytes. This oracle pins
//! SHA-256 of the concatenated `(name_len, name, dict_len, encoded_len,
//! encoded_bytes)` stream produced by the v3 encoder (`2026-12-27`, E-M2-11:
//! 5-byte hash chains and a shallow lazy lookahead) across ~90 deterministic
//! cases covering order-0/order-1 literal models, rep distances, lazy matching,
//! block/window boundaries and dictionary history, and also verifies round-trip
//! decoding and `encode_fast == encode_fast_with_dict(_, &[])`. The v2 digest
//! (`2026-12-24`) was `3fdf1938fa22ba8f03578c34d22d2b1dc3468b9bee540de4106939d10900abd6`.

use pakt_engine::paktlz::{decode, encode_fast, encode_fast_with_dict, PAKTLZ_FAST_WINDOW_LOG};
use sha2::{Digest, Sha256};

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_byte(&mut self) -> u8 {
        (self.next_u64() & 0xff) as u8
    }
}

fn random_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut rng = SplitMix64(seed);
    (0..len).map(|_| rng.next_byte()).collect()
}

fn skewed_bytes(seed: u64, len: usize, alphabet: u8) -> Vec<u8> {
    let mut rng = SplitMix64(seed);
    (0..len)
        .map(|_| (rng.next_u64() % u64::from(alphabet)) as u8)
        .collect()
}

fn order1_biased_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut rng = SplitMix64(seed);
    let mut out = Vec::with_capacity(len);
    let mut ctx = 0u8;
    for _ in 0..len {
        let r = (rng.next_u64() % 100) as u8;
        let next = match ctx {
            0..=63 => {
                if r < 80 {
                    10
                } else {
                    32 + (r % 26)
                }
            }
            64..=127 => {
                if r < 70 {
                    32
                } else {
                    65 + (r % 26)
                }
            }
            128..=191 => {
                if r < 85 {
                    0
                } else {
                    128 + (r % 64)
                }
            }
            _ => {
                if r < 60 {
                    ctx
                } else {
                    192 + (r % 64)
                }
            }
        };
        out.push(next);
        ctx = next;
    }
    out
}

fn log_like_bytes(seed: u64, len: usize) -> Vec<u8> {
    let phrases: [&[u8]; 10] = [
        b"2026-12-24T08:15:30.123Z INFO  worker[",
        b"] request completed status=200 latency_ms=",
        b" WARN  cache miss key=user:",
        b" ERROR connection timeout peer=10.0.",
        b" DEBUG packet rx bytes=",
        b" INFO  session opened user=alice id=",
        b" INFO  checkpoint written seq=",
        b" WARN  retry attempt=3 backoff_ms=",
        b" TRACE gc pause us=",
        b"\n",
    ];
    let mut rng = SplitMix64(seed);
    let mut out = Vec::with_capacity(len);
    let mut counter = 0u64;
    while out.len() < len {
        let idx = (rng.next_u64() as usize) % phrases.len();
        out.extend_from_slice(phrases[idx]);
        match idx {
            0 | 3 | 5 | 6 | 7 | 8 => {
                counter += 1 + rng.next_u64() % 97;
                out.extend_from_slice(counter.to_string().as_bytes());
            }
            _ => {}
        }
        if idx != 9 {
            out.push(b'\n');
        }
    }
    out.truncate(len);
    out
}

fn code_like_bytes(seed: u64, len: usize) -> Vec<u8> {
    let tokens: [&[u8]; 16] = [
        b"fn ",
        b"let mut ",
        b"pub fn ",
        b" -> Result<(), PaktError> {\n",
        b"    if ",
        b" != 0 {\n",
        b"return Err(",
        b");\n    }\n",
        b"let value = ",
        b".checked_add(",
        b")?;\n",
        b"        ",
        b"usize::from(",
        b")",
        b"self.",
        b"\n\n",
    ];
    let mut rng = SplitMix64(seed);
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        let idx = (rng.next_u64() as usize) % tokens.len();
        out.extend_from_slice(tokens[idx]);
    }
    out.truncate(len);
    out
}

fn periodic_bytes(period: usize, len: usize) -> Vec<u8> {
    let base = random_bytes(0xC0FF_EE00 + period as u64, period.max(1));
    (0..len).map(|i| base[i % base.len()]).collect()
}

fn sparse_matches_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut out = random_bytes(seed, len);
    if len > 8192 {
        let mut rng = SplitMix64(seed ^ 0x5555_AAAA);
        for _ in 0..(len / 256).max(1) {
            let dst = (rng.next_u64() as usize) % (len - 128);
            let src = (rng.next_u64() as usize) % (len - 128);
            let copy_len = 4 + (rng.next_u64() as usize) % 120;
            for k in 0..copy_len {
                if dst + k < out.len() && src + k < out.len() {
                    out[dst + k] = out[src + k];
                }
            }
        }
    }
    out
}

fn corpus() -> Vec<(String, Vec<u8>, Vec<u8>)> {
    let mut cases: Vec<(String, Vec<u8>, Vec<u8>)> = Vec::new();
    let window = 1usize << PAKTLZ_FAST_WINDOW_LOG;

    for &len in &[
        1usize, 2, 3, 4, 5, 7, 15, 63, 64, 1023, 1024, 1025, 4095, 4096,
    ] {
        cases.push((
            format!("rand-{len}"),
            random_bytes(len as u64 + 1, len),
            Vec::new(),
        ));
        cases.push((
            format!("order1-{len}"),
            order1_biased_bytes(len as u64 + 99, len),
            Vec::new(),
        ));
    }

    let medium_lens = [65535usize, 65536, 131072, 524287, 524288, 524289];
    for &len in &medium_lens {
        cases.push((
            format!("rand-{len}"),
            random_bytes(len as u64 + 7, len),
            Vec::new(),
        ));
        cases.push((
            format!("skew4-{len}"),
            skewed_bytes(len as u64 + 11, len, 4),
            Vec::new(),
        ));
        cases.push((
            format!("skew32-{len}"),
            skewed_bytes(len as u64 + 13, len, 32),
            Vec::new(),
        ));
        cases.push((
            format!("order1-{len}"),
            order1_biased_bytes(len as u64 + 17, len),
            Vec::new(),
        ));
        cases.push((
            format!("logs-{len}"),
            log_like_bytes(len as u64 + 19, len),
            Vec::new(),
        ));
        cases.push((
            format!("code-{len}"),
            code_like_bytes(len as u64 + 23, len),
            Vec::new(),
        ));
        cases.push((
            format!("sparse-{len}"),
            sparse_matches_bytes(len as u64 + 29, len),
            Vec::new(),
        ));
    }

    for &period in &[1usize, 2, 3, 7, 13, 64, 255, 256, 257, 4093] {
        cases.push((
            format!("period-{period}"),
            periodic_bytes(period, 300_000 + period),
            Vec::new(),
        ));
    }

    cases.push(("zeros-600k".to_string(), vec![0u8; 600_000], Vec::new()));
    cases.push((
        "ff-then-zeros".to_string(),
        {
            let mut v = vec![0xffu8; 300_000];
            v.extend_from_slice(&vec![0u8; 300_000]);
            v
        },
        Vec::new(),
    ));

    // 4 MiB max single frame cases (one compressible, one random).
    cases.push((
        "frame4m-logs".to_string(),
        log_like_bytes(0xA1B2_C3D4, 4 * 1024 * 1024),
        Vec::new(),
    ));
    cases.push((
        "frame4m-rand".to_string(),
        random_bytes(0x1122_3344, 4 * 1024 * 1024),
        Vec::new(),
    ));

    // Dictionary cases: short dict, shared prefix dict, max-window dict,
    // incompressible dict tail followed by matching raw.
    let raw_d = log_like_bytes(0xBEEF_0001, 400_000);
    cases.push(("dict-empty-slice".to_string(), raw_d.clone(), Vec::new()));
    cases.push((
        "dict-short-100".to_string(),
        raw_d[1234..8000].to_vec(),
        raw_d[0..100].to_vec(),
    ));
    cases.push((
        "dict-shared-64k".to_string(),
        raw_d[10_000..300_000].to_vec(),
        raw_d[0..65_536].to_vec(),
    ));
    let mut big_dict = random_bytes(0xD1C7_0001, window);
    big_dict[window - 8192..].copy_from_slice(&raw_d[50_000..58_192]);
    cases.push((
        "dict-max-window".to_string(),
        raw_d[49_000..90_000].to_vec(),
        big_dict,
    ));
    let mut self_d = random_bytes(0x7777_1111, 70_000);
    let chunk = self_d[0..20_000].to_vec();
    self_d.extend_from_slice(&chunk);
    let raw_part = self_d[50_000..85_000].to_vec();
    cases.push(("dict-self-inner".to_string(), raw_part, self_d.clone()));
    cases.push((
        "dict-self-repeat".to_string(),
        self_d,
        random_bytes(0x7777_2222, 70_000),
    ));

    cases
}

fn compute_digest() -> String {
    let mut hasher = Sha256::new();
    for (name, raw, dict) in corpus() {
        let encoded = encode_fast_with_dict(&raw, &dict).expect("encode_fast_with_dict");
        if dict.is_empty() {
            let plain = encode_fast(&raw).expect("encode_fast");
            assert_eq!(
                encoded, plain,
                "encode_fast_with_dict(raw, &[]) mismatch in {name}"
            );
        }
        let dict_ref = if dict.is_empty() {
            None
        } else {
            Some(dict.as_slice())
        };
        let decoded = decode(&encoded, raw.len() as u64, dict_ref, 65_536)
            .expect("decode FAST output for oracle roundtrip");
        assert_eq!(decoded, raw, "roundtrip mismatch in case {name}");

        hasher.update((name.len() as u64).to_le_bytes());
        hasher.update(name.as_bytes());
        hasher.update((dict.len() as u64).to_le_bytes());
        hasher.update((encoded.len() as u64).to_le_bytes());
        hasher.update(&encoded);
    }
    format!("{:x}", hasher.finalize())
}

#[test]
fn paktlz_fast_encoder_output_is_byte_exact() {
    let digest = compute_digest();
    println!("paktlz fast oracle sha256 = {digest}");
    assert_eq!(
        digest, EXPECTED_ORACLE_SHA256,
        "PaktLZ FAST encoder output changed; review the encoder strategy change (E-M2-11) and bump this digest"
    );
}

const EXPECTED_ORACLE_SHA256: &str =
    "348165ba5fd4725793cca9ea1fe7ca40bac88bc4aed85b314b7c1e79d0e30369";
