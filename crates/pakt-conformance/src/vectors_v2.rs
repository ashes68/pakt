//! Deterministic golden-vector files for `vector_set = v2` (M2-S1 PaktLZ PZL1).
//!
//! V2.00 literal-only order-0, V2.01 matches/rep/extra/multi-lane, V2.02
//! order-1 literals + multi-block history/rep persistence (codec_id 0x02 uses
//! the same decoder).

use crate::hexutil;
use crate::vectors::{manifest_text, sha256_hex, VectorFile};
use pakt_engine::paktlz::{encode_fixture_blocks, FixtureBlock, FixtureToken};
use pakt_spec::error::{ErrorCode, PaktError};

fn format_err(msg: &'static str) -> PaktError {
    PaktError::new(ErrorCode::Format, msg)
}

fn token(literals: &[u8], match_len: u32, distance: u32) -> FixtureToken {
    FixtureToken {
        literals: literals.to_vec(),
        match_len,
        distance,
    }
}

struct VectorSpec {
    id: &'static str,
    name: &'static str,
    description: &'static str,
    codec_id: u8,
    window_log: u8,
    blocks: Vec<FixtureBlock>,
}

fn build_file(spec: VectorSpec) -> Result<VectorFile, PaktError> {
    let (body, raw) = encode_fixture_blocks(&spec.blocks, spec.window_log)?;
    if raw.is_empty() || body.is_empty() {
        return Err(format_err("v2 PaktLZ vector must not be empty"));
    }
    let contents = format!(
        "{{\n  \"vector_set\": \"v2\",\n  \"id\": \"{}\",\n  \"description\": \"{}\",\n  \"codec_id\": {},\n  \"window_log\": {},\n  \"raw_len\": {},\n  \"body_len\": {},\n  \"raw_sha256\": \"{}\",\n  \"body_sha256\": \"{}\",\n  \"body_hex\": \"{}\",\n  \"raw_hex\": \"{}\"\n}}\n",
        spec.id,
        spec.description,
        spec.codec_id,
        spec.window_log,
        raw.len(),
        body.len(),
        sha256_hex(&raw),
        sha256_hex(&body),
        hexutil::encode(&body),
        hexutil::encode(&raw),
    );
    Ok(VectorFile {
        name: spec.name,
        contents,
    })
}

pub fn build_v2_vector_files() -> Result<Vec<VectorFile>, PaktError> {
    let literals = b"hello paktlz\n".to_vec();
    let v200 = build_file(VectorSpec {
        id: "V2.00",
        name: "v200_paktlz_literal_order0.json",
        description: "PaktLZ PZL1 literal-only order-0, single block, 4-lane rANS",
        codec_id: 0x01,
        window_log: 12,
        blocks: vec![FixtureBlock {
            tokens: vec![token(&literals, 0, 0)],
            literal_model: 0,
        }],
    })?;

    let v201 = build_file(VectorSpec {
        id: "V2.01",
        name: "v201_paktlz_match_rep_extra.json",
        description:
            "PaktLZ matches with rep distance, >64 literal/match lengths, extra bits, multi-lane",
        codec_id: 0x01,
        window_log: 12,
        blocks: vec![FixtureBlock {
            tokens: vec![
                token(b"abc", 70, 3),
                token(&[b'x'; 80], 300, 3),
                token(b"END", 0, 0),
            ],
            literal_model: 0,
        }],
    })?;

    let v202 = build_file(VectorSpec {
        id: "V2.02",
        name: "v202_paktlz_order1_multiblock.json",
        description: "PaktLZ order-1 sparse literal model, two blocks, history and rep cache persist (0x02 shares decoder)",
        codec_id: 0x02,
        window_log: 13,
        blocks: vec![
            FixtureBlock {
                tokens: vec![
                    token(b"banana bandana", 6, 7),
                    token(b"_split_", 4, 7),
                    token(b".", 0, 0),
                ],
                literal_model: 1,
            },
            FixtureBlock {
                tokens: vec![token(b"[B2]", 3, 7), token(b"!", 0, 0)],
                literal_model: 0,
            },
        ],
    })?;

    Ok(vec![v200, v201, v202])
}

/// `sha256sum -c` compatible manifest for the v2 vector set.
pub fn manifest_text_v2(files: &[VectorFile]) -> String {
    manifest_text(files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pakt_engine::codec::decode_frame_body;

    fn hex_field(contents: &str, key: &str) -> String {
        let marker = format!("\"{key}\": \"");
        let start = contents.find(&marker).expect("field") + marker.len();
        let rest = &contents[start..];
        rest[..rest.find('"').expect("closing quote")].to_string()
    }

    fn decode_hex(text: &str) -> Vec<u8> {
        assert_eq!(text.len() % 2, 0);
        (0..text.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&text[index..index + 2], 16).expect("hex byte"))
            .collect()
    }

    #[test]
    fn v2_vectors_are_deterministic_and_decode_through_both_codec_ids() {
        let files = build_v2_vector_files().expect("build v2 vectors");
        let second = build_v2_vector_files().expect("build v2 vectors again");
        assert_eq!(files.len(), 3);
        assert_eq!(files[0].name, "v200_paktlz_literal_order0.json");
        assert_eq!(files[1].name, "v201_paktlz_match_rep_extra.json");
        assert_eq!(files[2].name, "v202_paktlz_order1_multiblock.json");
        for (left, right) in files.iter().zip(second.iter()) {
            assert_eq!(left.name, right.name);
            assert_eq!(left.contents, right.contents);
        }
        for file in &files {
            let body_hex = hex_field(&file.contents, "body_hex");
            let raw_hex = hex_field(&file.contents, "raw_hex");
            let body = decode_hex(&body_hex);
            let raw = decode_hex(&raw_hex);
            assert_eq!(&body[..4], b"PZL1");
            for codec_id in [0x01u8, 0x02u8] {
                let decoded = decode_frame_body(codec_id, raw.len() as u64, &body, 24_576)
                    .expect("PaktLZ decode");
                assert_eq!(decoded, raw, "{} via 0x{codec_id:02x}", file.name);
            }
        }
        assert_eq!(manifest_text_v2(&files).lines().count(), 3);
    }
}
