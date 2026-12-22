//! Deterministic golden-vector files for `vector_set = v5` (M2-S3 filters).
//!
//! V5.00 five mandatory filter algorithms, V5.01 complete frame header filter
//! chains (including 8-entry maximum and empty chain), V5.02 negative filter
//! chain headers mapped to frozen error codes.

use crate::hexutil;
use crate::vectors::{manifest_text, sha256_hex, VectorFile};
use pakt_filters::{apply, apply_chain, invert, invert_chain};
use pakt_spec::consts::MAX_FRAME_RAW;
use pakt_spec::error::{ErrorCode, PaktError};
use pakt_spec::frame::{FilterChain, FilterSpec, FrameHeader};

fn format_err(msg: &'static str) -> PaktError {
    PaktError::new(ErrorCode::Format, msg)
}

fn spec(id: u8, param: u8) -> Result<FilterSpec, PaktError> {
    FilterSpec::new(id, param).map_err(|_| format_err("invalid v5 filter spec"))
}

fn lcg_bytes(len: usize, seed: u32) -> Vec<u8> {
    let mut state = seed;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        out.push((state >> 24) as u8);
    }
    out
}

fn algorithm_inputs() -> Vec<(&'static str, u8, u8, Vec<u8>)> {
    let mut cases: Vec<(&'static str, u8, u8, Vec<u8>)> = vec![
        ("none_empty", 0x00, 0, Vec::new()),
        ("none_sample", 0x00, 0, vec![0x00, 0x01, 0x02, 0x03]),
        ("delta_p0_sample", 0x01, 0, vec![0x01, 0x03, 0x06, 0x0a]),
        (
            "delta_p0_wrap",
            0x01,
            0,
            vec![0x00, 0xff, 0x00, 0x01, 0xfe, 0x03],
        ),
        (
            "delta_p1_sample",
            0x01,
            1,
            vec![0x01, 0x02, 0x05, 0x07, 0x09, 0x0b],
        ),
        (
            "delta_p2_short_than_stride",
            0x01,
            2,
            vec![0x01, 0x02, 0x03],
        ),
        (
            "delta_p2_sample",
            0x01,
            2,
            vec![
                0x10, 0x11, 0x0f, 0x10, 0x40, 0x20, 0x00, 0x80, 0xaa, 0xbb, 0xcc,
            ],
        ),
        ("delta_p3_lcg17", 0x01, 3, lcg_bytes(17, 0x0303_0303)),
        ("delta_p1_lcg128", 0x01, 1, lcg_bytes(128, 0x1111_2222)),
        (
            "shuffle_p1_sample",
            0x02,
            1,
            vec![0x01, 0x02, 0x03, 0x04, 0x05],
        ),
        ("shuffle_p1_short", 0x02, 1, vec![0x09]),
        (
            "shuffle_p2_sample",
            0x02,
            2,
            vec![0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0xaa],
        ),
        (
            "shuffle_p2_exact",
            0x02,
            2,
            vec![0x10, 0x11, 0x12, 0x13, 0x20, 0x21, 0x22, 0x23],
        ),
        ("shuffle_p3_lcg33", 0x02, 3, lcg_bytes(33, 0x4444_5555)),
        ("shuffle_p4_lcg65", 0x02, 4, lcg_bytes(65, 0x6666_7777)),
        ("shuffle_p4_short", 0x02, 4, lcg_bytes(15, 0x8888_9999)),
        ("bcj_x86_empty", 0x10, 0, Vec::new()),
        (
            "bcj_x86_sample",
            0x10,
            0,
            vec![0xe8, 0x00, 0x00, 0x00, 0x00, 0xe9, 0xfb, 0xff, 0xff, 0xff],
        ),
        (
            "bcj_x86_nonopcode_prefix",
            0x10,
            0,
            vec![0x90, 0xe8, 0x01, 0x00, 0x00, 0x00],
        ),
        (
            "bcj_x86_trailing_short",
            0x10,
            0,
            vec![0x90, 0x90, 0xe8, 0x01],
        ),
        (
            "bcj_x86_mixed",
            0x10,
            0,
            vec![
                0xe8, 0x10, 0x00, 0x00, 0x00, 0x48, 0xe9, 0xf0, 0xff, 0xff, 0xff, 0xe8, 0xff, 0xff,
                0xff, 0xff, 0x90, 0xe8, 0x01, 0x00,
            ],
        ),
        ("bcj_arm64_empty", 0x11, 0, Vec::new()),
        (
            "bcj_arm64_sample",
            0x11,
            0,
            vec![0x1f, 0x20, 0x03, 0xd5, 0x04, 0x00, 0x00, 0x94],
        ),
        (
            "bcj_arm64_branch_mix",
            0x11,
            0,
            vec![
                0x1f, 0x20, 0x03, 0xd5, 0x04, 0x00, 0x00, 0x94, 0x00, 0x00, 0x00, 0x14, 0x07, 0x00,
                0x00, 0x14, 0xaa, 0xbb, 0xcc,
            ],
        ),
        (
            "bcj_arm64_short_tail",
            0x11,
            0,
            vec![0x04, 0x00, 0x00, 0x94, 0xaa, 0xbb, 0xcc],
        ),
        ("bcj_arm64_lcg129", 0x11, 0, lcg_bytes(129, 0xaaaa_bbbb)),
    ];
    // Guarantee the first vector file is never empty even if edited later.
    if cases.is_empty() {
        cases.push(("none_empty", 0x00, 0, Vec::new()));
    }
    cases
}

fn build_v500() -> Result<VectorFile, PaktError> {
    let mut entries = Vec::new();
    for (name, id, param, input) in algorithm_inputs() {
        let sp = spec(id, param)?;
        let mut output = input.clone();
        apply(sp, &mut output)?;
        let mut recovered = output.clone();
        invert(sp, &mut recovered)?;
        if recovered != input {
            return Err(format_err("v5 algorithm inverse mismatch"));
        }
        entries.push(format!(
            "    {{\"name\":\"{name}\",\"filter_id\":{id},\"filter_param\":{param},\"input_len\":{},\"output_len\":{},\"input_sha256\":\"{}\",\"output_sha256\":\"{}\",\"input_hex\":\"{}\",\"output_hex\":\"{}\"}}",
            input.len(),
            output.len(),
            sha256_hex(&input),
            sha256_hex(&output),
            hexutil::encode(&input),
            hexutil::encode(&output),
        ));
    }
    let contents = format!(
        "{{\n  \"vector_set\": \"v5\",\n  \"id\": \"V5.00\",\n  \"description\": \"M2 mandatory filters NONE/DELTA/SHUFFLE/BCJ-X86/BCJ-ARM64 forward and inverse\",\n  \"case_count\": {},\n  \"algorithm_cases\": [\n{}\n  ]\n}}\n",
        entries.len(),
        entries.join(",\n")
    );
    Ok(VectorFile {
        name: "v500_filter_algorithms.json",
        contents,
    })
}

struct FrameCase {
    name: &'static str,
    description: &'static str,
    raw: Vec<u8>,
    filters: Vec<(u8, u8)>,
}

fn build_frame_entry(case: &FrameCase) -> Result<String, PaktError> {
    let specs: Vec<FilterSpec> = case
        .filters
        .iter()
        .map(|&(id, param)| spec(id, param))
        .collect::<Result<_, _>>()?;
    let chain = FilterChain::new(&specs).map_err(|_| format_err("v5 invalid frame chain"))?;
    let mut body = case.raw.clone();
    apply_chain(&chain, &mut body)?;
    let mut recovered = body.clone();
    invert_chain(&chain, &mut recovered)?;
    if recovered != case.raw {
        return Err(format_err("v5 frame inverse mismatch"));
    }
    let header = FrameHeader {
        codec_id: 0x00,
        filters: chain,
        dict_ref: 0,
        raw_len: case.raw.len() as u64,
        body_len: body.len() as u64,
    };
    let mut hdr_buf = [0u8; 64];
    let hdr_len = header.encode_m1(&mut hdr_buf)?;
    let header_bytes = &hdr_buf[..hdr_len];
    let mut frame = Vec::with_capacity(hdr_len + body.len());
    frame.extend_from_slice(header_bytes);
    frame.extend_from_slice(&body);

    let (decoded_header, used) = FrameHeader::decode_m1(&frame, u64::from(MAX_FRAME_RAW))?;
    if decoded_header != header || used != hdr_len {
        return Err(format_err("v5 frame header roundtrip mismatch"));
    }
    let mut decoded_body = frame[used..].to_vec();
    invert_chain(&decoded_header.filters, &mut decoded_body)?;
    if decoded_body != case.raw {
        return Err(format_err("v5 frame body roundtrip mismatch"));
    }

    let filters_json = specs
        .iter()
        .map(|sp| format!("{{\"id\":{},\"param\":{}}}", sp.id, sp.param))
        .collect::<Vec<_>>()
        .join(",");
    Ok(format!(
        "    {{\"name\":\"{}\",\"description\":\"{}\",\"filter_count\":{},\"filters\":[{}],\"raw_len\":{},\"raw_sha256\":\"{}\",\"raw_hex\":\"{}\",\"body_len\":{},\"body_sha256\":\"{}\",\"body_hex\":\"{}\",\"header_len\":{},\"header_hex\":\"{}\",\"frame_len\":{},\"frame_sha256\":\"{}\",\"frame_hex\":\"{}\"}}",
        case.name,
        case.description,
        specs.len(),
        filters_json,
        case.raw.len(),
        sha256_hex(&case.raw),
        hexutil::encode(&case.raw),
        body.len(),
        sha256_hex(&body),
        hexutil::encode(&body),
        hdr_len,
        hexutil::encode(header_bytes),
        frame.len(),
        sha256_hex(&frame),
        hexutil::encode(&frame),
    ))
}

fn build_v501() -> Result<VectorFile, PaktError> {
    let raw_all_five = vec![
        0xe8, 0x00, 0x00, 0x00, 0x00, 0xe9, 0xfb, 0xff, 0xff, 0xff, 0x1f, 0x20, 0x03, 0xd5, 0x04,
        0x00, 0x00, 0x94, 0x90, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
        0x0c, 0x0d,
    ];
    if raw_all_five.len() != 32 {
        return Err(format_err("v5 all-five fixture must be 32 bytes"));
    }
    let cases = [
        FrameCase {
            name: "chain_delta1_shuffle2",
            description: "Frozen V5.01 base chain DELTA(1) then SHUFFLE(2) on 8 bytes",
            raw: vec![0x01, 0x02, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60],
            filters: vec![(0x01, 1), (0x02, 2)],
        },
        FrameCase {
            name: "chain_all_five_filters",
            description: "All five mandatory filter IDs in one chain with BCJ and tails",
            raw: raw_all_five,
            filters: vec![(0x00, 0), (0x01, 0), (0x02, 4), (0x10, 0), (0x11, 0)],
        },
        FrameCase {
            name: "chain_eight_max",
            description: "Maximum 8-entry chain with NONE placeholders around real filters",
            raw: lcg_bytes(20, 0x5151_5151),
            filters: vec![
                (0x00, 0),
                (0x01, 0),
                (0x00, 0),
                (0x02, 1),
                (0x00, 0),
                (0x10, 0),
                (0x00, 0),
                (0x11, 0),
            ],
        },
        FrameCase {
            name: "chain_empty",
            description: "Empty filter chain keeps legacy STORE frame bytes unchanged",
            raw: b"hello".to_vec(),
            filters: Vec::new(),
        },
        FrameCase {
            name: "chain_none_only",
            description: "Single NONE(0,0) placeholder is lawful and identity",
            raw: b"abc".to_vec(),
            filters: vec![(0x00, 0)],
        },
    ];
    let mut entries = Vec::new();
    for (index, case) in cases.iter().enumerate() {
        let entry = build_frame_entry(case)?;
        if index == 0 && !entry.contains("\"header_hex\":\"00000201010202000808\"") {
            return Err(format_err("v5 base frame header changed"));
        }
        if case.name == "chain_empty" && !entry.contains("\"frame_hex\":\"00000000050568656c6c6f\"")
        {
            return Err(format_err("v5 empty chain STORE frame changed"));
        }
        entries.push(entry);
    }
    let contents = format!(
        "{{\n  \"vector_set\": \"v5\",\n  \"id\": \"V5.01\",\n  \"description\": \"M2 frame header filter chains, complete STORE frames and inverse decoding\",\n  \"frame_count\": {},\n  \"frames\": [\n{}\n  ]\n}}\n",
        entries.len(),
        entries.join(",\n")
    );
    Ok(VectorFile {
        name: "v501_frame_filter_chain.json",
        contents,
    })
}

struct NegativeCase {
    name: &'static str,
    header: Vec<u8>,
    error: ErrorCode,
}

fn one_filter_header(id: u8, param: u8) -> Vec<u8> {
    vec![0x00, 0x00, 0x01, id, param, 0x00, 0x01, 0x01]
}

fn negative_cases() -> Vec<NegativeCase> {
    let mut cases = vec![NegativeCase {
        name: "filter_count_9",
        header: vec![0x00, 0x00, 0x09, 0x00, 0x01, 0x01],
        error: ErrorCode::Frame,
    }];
    let illegal_pairs: &[(&'static str, u8, u8)] = &[
        ("none_param_1", 0x00, 1),
        ("delta_param_4", 0x01, 4),
        ("shuffle_param_0", 0x02, 0),
        ("shuffle_param_5", 0x02, 5),
        ("bcj_x86_param_1", 0x10, 1),
        ("bcj_arm64_param_1", 0x11, 1),
        ("bcj_riscv_unimplemented", 0x12, 0),
        ("unknown_id_03", 0x03, 0),
        ("unknown_id_20", 0x20, 0),
        ("unknown_id_e0", 0xe0, 0),
    ];
    for &(name, id, param) in illegal_pairs {
        cases.push(NegativeCase {
            name,
            header: one_filter_header(id, param),
            error: ErrorCode::Frame,
        });
    }
    cases.extend([
        NegativeCase {
            name: "truncated_filter_entry_count1",
            header: vec![0x00, 0x00, 0x01, 0x00],
            error: ErrorCode::Truncated,
        },
        NegativeCase {
            name: "truncated_filter_entry_count2",
            header: vec![0x00, 0x00, 0x02, 0x01, 0x01, 0x02],
            error: ErrorCode::Truncated,
        },
        NegativeCase {
            name: "truncated_header_3b",
            header: vec![0x00, 0x00, 0x00],
            error: ErrorCode::Truncated,
        },
        NegativeCase {
            name: "frame_flags_nonzero",
            header: vec![0x00, 0x01, 0x00, 0x00, 0x01, 0x01],
            error: ErrorCode::Frame,
        },
        NegativeCase {
            name: "store_param_count_nonzero_with_filter",
            header: vec![0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x01],
            error: ErrorCode::Frame,
        },
        NegativeCase {
            name: "zstd_nonzero_codec_param_with_filter",
            header: vec![0x10, 0x00, 0x01, 0x00, 0x00, 0x01, 0x01, 0x01, 0x01],
            error: ErrorCode::Codec,
        },
        NegativeCase {
            name: "paktlz_param_count_2_with_filter",
            header: vec![0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x00, 0x00, 0x01, 0x01],
            error: ErrorCode::Frame,
        },
        NegativeCase {
            name: "unknown_codec_with_filter",
            header: vec![0x7f, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x01],
            error: ErrorCode::Codec,
        },
    ]);
    cases
}

fn build_v502() -> Result<VectorFile, PaktError> {
    let mut entries = Vec::new();
    for case in negative_cases() {
        let err = FrameHeader::decode_m1(&case.header, 8)
            .err()
            .ok_or_else(|| format_err("v5 negative header unexpectedly decoded"))?;
        if err.code != case.error {
            return Err(format_err("v5 negative header error code mismatch"));
        }
        entries.push(format!(
            "    {{\"name\":\"{}\",\"header_len\":{},\"header_hex\":\"{}\",\"error\":\"{}\",\"error_code\":{}}}",
            case.name,
            case.header.len(),
            hexutil::encode(&case.header),
            case.error.name(),
            case.error.code(),
        ));
    }
    let contents = format!(
        "{{\n  \"vector_set\": \"v5\",\n  \"id\": \"V5.02\",\n  \"description\": \"M2 filter-chain header negative cases and frozen error codes\",\n  \"case_count\": {},\n  \"negative_cases\": [\n{}\n  ]\n}}\n",
        entries.len(),
        entries.join(",\n")
    );
    Ok(VectorFile {
        name: "v502_filter_negative_headers.json",
        contents,
    })
}

pub fn build_v5_vector_files() -> Result<Vec<VectorFile>, PaktError> {
    Ok(vec![build_v500()?, build_v501()?, build_v502()?])
}

/// `sha256sum -c` compatible manifest for the v5 vector set.
pub fn manifest_text_v5(files: &[VectorFile]) -> String {
    manifest_text(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v5_files_cover_algorithms_chains_and_negative_cases() {
        let files = build_v5_vector_files().expect("v5 vectors");
        assert_eq!(files.len(), 3);
        assert_eq!(files[0].name, "v500_filter_algorithms.json");
        assert_eq!(files[1].name, "v501_frame_filter_chain.json");
        assert_eq!(files[2].name, "v502_filter_negative_headers.json");
        assert!(files[0].contents.contains("\"id\": \"V5.00\""));
        assert!(files[1].contents.contains("\"id\": \"V5.01\""));
        assert!(files[2].contents.contains("\"id\": \"V5.02\""));
        assert!(files[1]
            .contents
            .contains("\"header_hex\":\"00000201010202000808\""));
        assert!(files[1]
            .contents
            .contains("\"body_hex\":\"012002200f201e20\""));
        assert!(files[1]
            .contents
            .contains("\"frame_hex\":\"00000000050568656c6c6f\""));
        assert!(files[2].contents.contains("\"error\":\"E_TRUNCATED\""));
        assert!(files[2].contents.contains("\"error\":\"E_CODEC\""));
    }

    #[test]
    fn v5_algorithm_sample_outputs_match_errata() {
        let cases = algorithm_inputs();
        let expected = [
            ("none_sample", "00010203"),
            ("delta_p0_sample", "01020304"),
            ("delta_p1_sample", "010204050404"),
            ("shuffle_p1_sample", "0103020405"),
            ("shuffle_p2_sample", "0044115522663377aa"),
            ("bcj_x86_sample", "e805000000e905000000"),
            ("bcj_x86_nonopcode_prefix", "90e807000000"),
            ("bcj_arm64_sample", "1f2003d505000094"),
        ];
        for &(name, want) in &expected {
            let (_, id, param, input) = cases
                .iter()
                .find(|(n, _, _, _)| *n == name)
                .expect("sample case");
            let sp = spec(*id, *param).expect("spec");
            let mut out = input.clone();
            apply(sp, &mut out).expect("apply");
            assert_eq!(hexutil::encode(&out), want, "case {name}");
        }
    }
}
