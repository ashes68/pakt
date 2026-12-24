//! Deterministic golden-vector files for `vector_set = v3` (M2-S5).
//!
//! V3.00 freezes the DICTS (0x06) / SOLID (0x04) manifest section bytes plus
//! cross-table rejection cases; V3.01 freezes frame `dict_ref` / codec_params
//! encoding and rejection; V3.02 is a deterministic plaintext PaktLZ archive
//! carrying one dictionary brick and one solid group of three members.

use crate::hexutil;
use crate::vectors::{manifest_text, sha256_hex, VectorFile};
use pakt_engine::archive::{M1PackOptions, Secret, M1_FILE_MODE};
use pakt_engine::codec::M1Codec;
use pakt_engine::stream::{
    validate_manifest_against_superblock, ArchiveReader, M1ArchivePlan, M1StreamEntry,
    M1StreamMeta, M1StreamingArchive,
};
use pakt_spec::consts::SUPERBLOCK_TAIL_LEN;
use pakt_spec::error::{ErrorCode, PaktError};
use pakt_spec::frame::FrameHeader;
use pakt_spec::manifest::{
    decode_dicts, decode_manifest, decode_solid, encode_dicts, encode_manifest_min,
    encode_manifest_with_extensions, encode_solid, DictEntry, Extent, FileEntry, Meta, SolidGroup,
};
use pakt_spec::superblock::{select_from_tail, Superblock};
use pakt_spec::varint;

const V3_UUID: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];
const V3_TS_NS: i64 = 1_700_000_000_000_000_000;
const V3_SALT: [u8; 32] = [0x22; 32];
const V3_DEK: [u8; 32] = [0; 32]; // plaintext archives use the fixed zero DEK
const V3_PAD_UNIT: u32 = 4096;
const V3_MAX_FRAME_RAW: u32 = 256;
const V3_MAX_DECODER_MEM_KIB: u32 = 24_576;

fn format_err(msg: &'static str) -> PaktError {
    PaktError::new(ErrorCode::Format, msg)
}

fn meta() -> Meta<'static> {
    Meta {
        archive_uuid: V3_UUID,
        created_ns: V3_TS_NS,
        generator: "pakt-m2-vector",
        tier_id: 0,
        pad_unit: V3_PAD_UNIT,
        max_decoder_mem_kib: V3_MAX_DECODER_MEM_KIB,
        cover_ratio_bp: 0,
        dedupe_id: 0,
        name_policy: 1,
    }
}

fn pair_files() -> [FileEntry<'static>; 2] {
    [
        FileEntry {
            kind: 1,
            path: "a.log",
            mode: 0o644,
            mtime_ns: V3_TS_NS,
            size: 4,
            flags: 0,
            content_hash: None,
        },
        FileEntry {
            kind: 1,
            path: "b.log",
            mode: 0o644,
            mtime_ns: V3_TS_NS,
            size: 4,
            flags: 0,
            content_hash: None,
        },
    ]
}

fn pair_extents(brick: u64) -> [Extent; 2] {
    [
        Extent {
            entry_index: 0,
            brick_index: brick,
            raw_offset: 0,
            length: 4,
        },
        Extent {
            entry_index: 1,
            brick_index: brick,
            raw_offset: 4,
            length: 4,
        },
    ]
}

fn base_manifest(files: &[FileEntry<'_>], extents: &[Extent]) -> Result<Vec<u8>, PaktError> {
    let mut out = vec![0u8; 1024];
    let n = encode_manifest_min(&meta(), files, extents, &mut out)?;
    out.truncate(n);
    Ok(out)
}

fn append_section(out: &mut Vec<u8>, id: u8, body: &[u8]) -> Result<(), PaktError> {
    out.push(id);
    let mut buf = [0u8; 10];
    let n = varint::encode(body.len() as u64, &mut buf)?;
    out.extend_from_slice(&buf[..n]);
    out.extend_from_slice(body);
    Ok(())
}

fn manifest_with_raw(
    files: &[FileEntry<'_>],
    extents: &[Extent],
    solid: Option<&[u8]>,
    dicts: Option<&[u8]>,
) -> Result<Vec<u8>, PaktError> {
    let mut out = base_manifest(files, extents)?;
    if let Some(body) = solid {
        append_section(&mut out, 0x04, body)?;
    }
    if let Some(body) = dicts {
        append_section(&mut out, 0x06, body)?;
    }
    Ok(out)
}

fn fake_superblock(total_bricks: u64, manifest_brick: u64) -> Superblock {
    Superblock {
        format_version: 1,
        suite_id: 1,
        flags: 8,
        total_bricks,
        manifest_brick,
        manifest_brick_count: 1,
        pad_unit: V3_PAD_UNIT,
        prev_superblock: 0,
        generation: 0,
        merkle_root: [0u8; 32],
        brick_dir_offset: 0,
        key_slots_offset: 0,
        key_slot_count: 1,
        max_decoder_mem_kib: V3_MAX_DECODER_MEM_KIB,
        max_frame_raw: V3_MAX_FRAME_RAW,
        fec_table_offset: 0,
        fec_table_len: 0,
        signature_offset: 0,
        signature_len: 0,
        sb_crc32c: 0,
        brick_dir_hash: [0u8; 32],
        fec_table_hash: [0u8; 32],
        key_slots_hash: [0u8; 32],
        sb_mac: [0u8; 32],
    }
}

fn json_string_array(values: &[u64]) -> String {
    values
        .iter()
        .map(|v| v.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

fn build_v300() -> Result<VectorFile, PaktError> {
    let files = pair_files();
    let extents = pair_extents(1);
    let solid_groups = [SolidGroup {
        members: vec![0, 1],
        first_brick: 1,
        brick_count: 1,
    }];
    let dicts = [DictEntry {
        codec_id: 0x01,
        brick_index: 0,
    }];
    let solid_body = solid_body_for(&[0, 1], 1, 1)?;
    let dicts_body = v3_dicts_body(0)?;

    let mut manifest = vec![0u8; 1024];
    let manifest_len = encode_manifest_with_extensions(
        &meta(),
        &files,
        &extents,
        &solid_groups,
        &dicts,
        &mut manifest,
    )?;
    manifest.truncate(manifest_len);
    let assembled = manifest_with_raw(&files, &extents, Some(&solid_body), Some(&dicts_body))?;
    if assembled != manifest {
        return Err(format_err("v3 assembled extension manifest mismatch"));
    }
    let view = decode_manifest(&manifest)?;
    if view.solid_groups.len() != 1 || view.dicts.len() != 1 {
        return Err(format_err("v3 positive manifest did not decode extensions"));
    }
    let sb = fake_superblock(3, 2);
    validate_manifest_against_superblock(&manifest, &sb)?;

    let negative_sections: Vec<(&str, &str, Vec<u8>, &str)> = vec![
        (
            "solid_members_unsorted",
            "solid",
            vec![0x01, 0x02, 0x01, 0x00, 0x01, 0x01],
            "E_CANON",
        ),
        (
            "solid_members_duplicate",
            "solid",
            vec![0x01, 0x02, 0x00, 0x00, 0x01, 0x01],
            "E_CANON",
        ),
        (
            "solid_member_count_zero",
            "solid",
            vec![0x01, 0x00, 0x01, 0x01],
            "E_FORMAT",
        ),
        (
            "solid_brick_count_zero",
            "solid",
            vec![0x01, 0x01, 0x00, 0x01, 0x00],
            "E_FORMAT",
        ),
        (
            "solid_groups_unsorted",
            "solid",
            vec![0x02, 0x01, 0x00, 0x02, 0x01, 0x01, 0x01, 0x01, 0x01],
            "E_CANON",
        ),
        (
            "dicts_bad_codec",
            "dicts",
            vec![0x01, 0x11, 0x00],
            "E_FORMAT",
        ),
        (
            "dicts_duplicate_brick",
            "dicts",
            vec![0x02, 0x01, 0x00, 0x01, 0x00],
            "E_FORMAT",
        ),
    ];
    for (_label, kind, body, expected) in &negative_sections {
        let err = if *kind == "solid" {
            decode_solid(body).expect_err("solid negative must fail")
        } else {
            decode_dicts(body).expect_err("dicts negative must fail")
        };
        if err.code.name() != *expected {
            return Err(format_err("v3 section negative error mismatch"));
        }
    }

    // Cross-table manifest negatives.
    let mut manifest_negatives: Vec<(&str, Vec<u8>, u64, u64, &str)> = Vec::new();
    let valid_solid = solid_body.clone();
    let valid_dicts = dicts_body.clone();
    let mut dict_body = v3_dicts_body(3)?;
    manifest_negatives.push((
        "dict_brick_out_of_range",
        manifest_with_raw(&files, &extents, Some(&valid_solid), Some(&dict_body))?,
        3,
        2,
        "E_FORMAT",
    ));
    dict_body = v3_dicts_body(2)?;
    manifest_negatives.push((
        "dict_brick_is_manifest",
        manifest_with_raw(&files, &extents, Some(&valid_solid), Some(&dict_body))?,
        3,
        2,
        "E_FORMAT",
    ));
    let solid_member_oob = solid_body_for(&[0, 5], 1, 1)?;
    manifest_negatives.push((
        "solid_member_out_of_range",
        manifest_with_raw(
            &files,
            &extents,
            Some(&solid_member_oob),
            Some(&valid_dicts),
        )?,
        3,
        2,
        "E_FORMAT",
    ));
    let solid_range_oob = solid_body_for(&[0, 1], 1, 3)?;
    manifest_negatives.push((
        "solid_range_out_of_range",
        manifest_with_raw(&files, &extents, Some(&solid_range_oob), Some(&valid_dicts))?,
        3,
        2,
        "E_FORMAT",
    ));
    let solid_covers_manifest = solid_body_for(&[0, 1], 2, 2)?;
    manifest_negatives.push((
        "solid_covers_manifest",
        manifest_with_raw(
            &files,
            &pair_extents(1),
            Some(&solid_covers_manifest),
            Some(&valid_dicts),
        )?,
        4,
        3,
        "E_FORMAT",
    ));
    let dict_extents = [
        Extent {
            entry_index: 0,
            brick_index: 0,
            raw_offset: 0,
            length: 4,
        },
        Extent {
            entry_index: 1,
            brick_index: 0,
            raw_offset: 4,
            length: 4,
        },
    ];
    manifest_negatives.push((
        "extent_uses_dict_brick",
        manifest_with_raw(
            &files,
            &dict_extents,
            Some(&valid_solid),
            Some(&valid_dicts),
        )?,
        3,
        2,
        "E_FORMAT",
    ));
    let outside_extents = pair_extents(2);
    manifest_negatives.push((
        "solid_extent_outside_group",
        manifest_with_raw(
            &files,
            &outside_extents,
            Some(&valid_solid),
            Some(&valid_dicts),
        )?,
        4,
        3,
        "E_FORMAT",
    ));
    let spans_extents = [
        Extent {
            entry_index: 0,
            brick_index: 1,
            raw_offset: 0,
            length: 2,
        },
        Extent {
            entry_index: 0,
            brick_index: 2,
            raw_offset: 0,
            length: 2,
        },
        Extent {
            entry_index: 1,
            brick_index: 1,
            raw_offset: 4,
            length: 4,
        },
    ];
    let solid_two_bricks = solid_body_for(&[0, 1], 1, 2)?;
    manifest_negatives.push((
        "solid_member_spans_bricks",
        manifest_with_raw(
            &files,
            &spans_extents,
            Some(&solid_two_bricks),
            Some(&valid_dicts),
        )?,
        4,
        3,
        "E_FORMAT",
    ));
    let dir_files = [
        FileEntry {
            kind: 1,
            path: "a.log",
            mode: 0o644,
            mtime_ns: V3_TS_NS,
            size: 4,
            flags: 0,
            content_hash: None,
        },
        FileEntry {
            kind: 2,
            path: "dir",
            mode: 0o755,
            mtime_ns: V3_TS_NS,
            size: 0,
            flags: 0,
            content_hash: None,
        },
    ];
    let dir_extents = [Extent {
        entry_index: 0,
        brick_index: 1,
        raw_offset: 0,
        length: 4,
    }];
    manifest_negatives.push((
        "solid_member_directory",
        manifest_with_raw(
            &dir_files,
            &dir_extents,
            Some(&valid_solid),
            Some(&valid_dicts),
        )?,
        3,
        2,
        "E_FORMAT",
    ));
    for (_, manifest_bytes, total, manifest_brick, expected) in &manifest_negatives {
        let sb = fake_superblock(*total, *manifest_brick);
        let err = validate_manifest_against_superblock(manifest_bytes, &sb)
            .expect_err("cross-table negative must fail");
        if err.code.name() != *expected {
            return Err(format_err("v3 manifest negative error mismatch"));
        }
    }

    let mut section_cases_json = String::new();
    for (i, (label, kind, body, expected)) in negative_sections.iter().enumerate() {
        if i > 0 {
            section_cases_json.push_str(",\n");
        }
        section_cases_json.push_str(&format!(
            "    {{\"label\": \"{label}\", \"kind\": \"{kind}\", \"body_hex\": \"{}\", \"expected_error\": \"{expected}\"}}",
            hexutil::encode(body)
        ));
    }
    let mut manifest_cases_json = String::new();
    for (i, (label, manifest_bytes, total, manifest_brick, expected)) in
        manifest_negatives.iter().enumerate()
    {
        if i > 0 {
            manifest_cases_json.push_str(",\n");
        }
        manifest_cases_json.push_str(&format!(
            "    {{\"label\": \"{label}\", \"manifest_hex\": \"{}\", \"total_bricks\": {total}, \"manifest_brick\": {manifest_brick}, \"manifest_brick_count\": 1, \"expected_error\": \"{expected}\"}}",
            hexutil::encode(manifest_bytes)
        ));
    }

    let contents = format!(
        "{{\n  \"vector_set\": \"v3\",\n  \"id\": \"V3.00\",\n  \"description\": \"DICTS (0x06) and SOLID (0x04) manifest sections exact bytes plus section and cross-table negatives (M2-S5)\",\n  \"meta\": {{\n    \"archive_uuid_hex\": \"{}\",\n    \"created_ns\": {V3_TS_NS},\n    \"generator\": \"{}\",\n    \"tier_id\": 0,\n    \"pad_unit\": {V3_PAD_UNIT},\n    \"max_decoder_mem_kib\": {V3_MAX_DECODER_MEM_KIB},\n    \"cover_ratio_bp\": 0,\n    \"dedupe_id\": 0,\n    \"name_policy\": 1\n  }},\n  \"files\": [\n    {{\"kind\": 1, \"path\": \"a.log\", \"mode\": 420, \"mtime_ns\": {V3_TS_NS}, \"size\": 4, \"flags\": 0}},\n    {{\"kind\": 1, \"path\": \"b.log\", \"mode\": 420, \"mtime_ns\": {V3_TS_NS}, \"size\": 4, \"flags\": 0}}\n  ],\n  \"extents\": [\n    {{\"entry_index\": 0, \"brick_index\": 1, \"raw_offset\": 0, \"length\": 4}},\n    {{\"entry_index\": 1, \"brick_index\": 1, \"raw_offset\": 4, \"length\": 4}}\n  ],\n  \"solid_groups\": [\n    {{\"members\": [{}], \"first_brick\": 1, \"brick_count\": 1}}\n  ],\n  \"dicts\": [\n    {{\"codec_id\": 1, \"brick_index\": 0}}\n  ],\n  \"section_order\": [1, 2, 3, 4, 6],\n  \"solid_section_hex\": \"{}\",\n  \"dicts_section_hex\": \"{}\",\n  \"manifest_hex\": \"{}\",\n  \"manifest_len\": {},\n  \"manifest_sha256\": \"{}\",\n  \"cross_table\": {{\"total_bricks\": 3, \"manifest_brick\": 2, \"manifest_brick_count\": 1}},\n  \"negative_sections\": [\n{}\n  ],\n  \"negative_manifests\": [\n{}\n  ]\n}}\n",
        hexutil::encode(&V3_UUID),
        meta().generator,
        json_string_array(&[0, 1]),
        hexutil::encode(&solid_body),
        hexutil::encode(&dicts_body),
        hexutil::encode(&manifest),
        manifest.len(),
        sha256_hex(&manifest),
        section_cases_json,
        manifest_cases_json,
    );
    Ok(VectorFile {
        name: "v300_dicts_solid_manifest.json",
        contents,
    })
}

fn v3_dicts_body(brick: u64) -> Result<Vec<u8>, PaktError> {
    let entries = [DictEntry {
        codec_id: 0x01,
        brick_index: brick,
    }];
    let mut out = [0u8; 32];
    let n = encode_dicts(&entries, &mut out)?;
    Ok(out[..n].to_vec())
}

fn solid_body_for(
    members: &[u64],
    first_brick: u64,
    brick_count: u64,
) -> Result<Vec<u8>, PaktError> {
    let groups = [SolidGroup {
        members: members.to_vec(),
        first_brick,
        brick_count,
    }];
    let mut out = [0u8; 64];
    let n = encode_solid(&groups, &mut out)?;
    Ok(out[..n].to_vec())
}

fn build_v301() -> Result<VectorFile, PaktError> {
    struct Pos {
        label: &'static str,
        raw: &'static [u8],
        codec_id: u8,
        dict_ref: u64,
        legacy_error: Option<&'static str>,
    }
    let positives = [
        Pos {
            label: "paktlz_no_dict",
            raw: &[0x01, 0, 0, 0, 5, 9],
            codec_id: 0x01,
            dict_ref: 0,
            legacy_error: None,
        },
        Pos {
            label: "paktlz_dict_ref_1",
            raw: &[0x01, 0, 0, 1, 1, 5, 9],
            codec_id: 0x01,
            dict_ref: 1,
            legacy_error: Some("E_CODEC"),
        },
        Pos {
            label: "paktlz_hc_dict_ref_300",
            raw: &[0x02, 0, 0, 1, 0xac, 0x02, 5, 9],
            codec_id: 0x02,
            dict_ref: 300,
            legacy_error: Some("E_CODEC"),
        },
        Pos {
            label: "zstd_no_dict",
            raw: &[0x10, 0, 0, 0, 5, 9],
            codec_id: 0x10,
            dict_ref: 0,
            legacy_error: None,
        },
        Pos {
            label: "zstd_dict_ref_1",
            raw: &[0x10, 0, 0, 1, 1, 5, 9],
            codec_id: 0x10,
            dict_ref: 1,
            legacy_error: Some("E_CODEC"),
        },
    ];
    let mut pos_json = String::new();
    for (i, p) in positives.iter().enumerate() {
        let (header, used) = FrameHeader::decode_m1_with_dict(p.raw, 8)?;
        if used != p.raw.len()
            || header.codec_id != p.codec_id
            || header.dict_ref != p.dict_ref
            || header.raw_len != 5
            || header.body_len != 9
        {
            return Err(format_err("v3 positive frame decode mismatch"));
        }
        let mut reencoded = [0u8; 32];
        let n = header.encode_m1(&mut reencoded)?;
        if &reencoded[..n] != p.raw {
            return Err(format_err("v3 positive frame reencode mismatch"));
        }
        let mut legacy = String::new();
        if let Some(expected) = p.legacy_error {
            let err = FrameHeader::decode_m1(p.raw, 8).expect_err("legacy decode must fail");
            if err.code.name() != expected {
                return Err(format_err("v3 legacy frame error mismatch"));
            }
            legacy = format!(", \"legacy_decode_m1_error\": \"{expected}\"");
        }
        if i > 0 {
            pos_json.push_str(",\n");
        }
        pos_json.push_str(&format!(
            "    {{\"label\": \"{}\", \"header_hex\": \"{}\", \"codec_id\": {}, \"filter_count\": 0, \"dict_ref\": {}, \"raw_len\": 5, \"body_len\": 9{legacy}}}",
            p.label,
            hexutil::encode(p.raw),
            p.codec_id,
            p.dict_ref,
        ));
    }

    let negatives: [(&str, &[u8], &str); 5] = [
        (
            "paktlz_param_count_2",
            &[0x01, 0, 0, 2, 1, 2, 5, 9],
            "E_FRAME",
        ),
        ("store_param_nonzero", &[0x00, 0, 0, 1, 1, 5, 5], "E_FRAME"),
        ("xz_param_nonzero", &[0x11, 0, 0, 1, 1, 5, 5], "E_FRAME"),
        (
            "paktlz_truncated_param",
            &[0x01, 0, 0, 1, 0x80],
            "E_TRUNCATED",
        ),
        ("paktlz_missing_param", &[0x01, 0, 0, 1], "E_TRUNCATED"),
    ];
    let mut neg_json = String::new();
    for (i, (label, raw, expected)) in negatives.iter().enumerate() {
        let err =
            FrameHeader::decode_m1_with_dict(raw, 8).expect_err("v3 frame negative must fail");
        if err.code.name() != *expected {
            return Err(format_err("v3 frame negative error mismatch"));
        }
        if i > 0 {
            neg_json.push_str(",\n");
        }
        neg_json.push_str(&format!(
            "    {{\"label\": \"{label}\", \"header_hex\": \"{}\", \"expected_error\": \"{expected}\"}}",
            hexutil::encode(raw)
        ));
    }

    let contents = format!(
        "{{\n  \"vector_set\": \"v3\",\n  \"id\": \"V3.01\",\n  \"description\": \"Frame codec_params[0] dict_ref encoding, legacy strict decode and negative parameter headers (M2-S5)\",\n  \"max_frame_raw\": 8,\n  \"positive\": [\n{}\n  ],\n  \"negative\": [\n{}\n  ]\n}}\n",
        pos_json, neg_json
    );
    Ok(VectorFile {
        name: "v301_frame_dict_ref_params.json",
        contents,
    })
}

fn stream_err_to_pakt(err: pakt_engine::stream::StreamError) -> PaktError {
    match err {
        pakt_engine::stream::StreamError::Pakt(e) => e,
        pakt_engine::stream::StreamError::Io(_) => format_err("v3 stream I/O failed"),
    }
}

fn build_v302() -> Result<VectorFile, PaktError> {
    let dictionary =
        b"2026-12-22T00:00:00Z INFO worker=1 service=index status=done bytes=8192\n".to_vec();
    let payloads: Vec<Vec<u8>> = vec![
        b"a.log: 2026-12-22T00:00:00Z INFO worker=1 service=index status=done bytes=8192\nA\n"
            .to_vec(),
        b"b.log: 2026-12-22T00:00:00Z INFO worker=1 service=index status=done bytes=8192\nB\n"
            .to_vec(),
        b"c.log: 2026-12-22T00:00:00Z INFO worker=1 service=index status=done bytes=8192\nC\n"
            .to_vec(),
    ];
    let paths = ["a.log", "b.log", "c.log"];
    let entries: Vec<M1StreamEntry> = paths
        .iter()
        .zip(payloads.iter())
        .map(|(path, data)| M1StreamEntry {
            path: (*path).to_string(),
            kind: 1,
            size: data.len() as u64,
            mode: M1_FILE_MODE,
            mtime_ns: V3_TS_NS,
        })
        .collect();
    let options = M1PackOptions {
        codec: M1Codec::PaktLz,
        max_frame_raw: V3_MAX_FRAME_RAW,
        max_decoder_mem_kib: V3_MAX_DECODER_MEM_KIB,
        // v3 was frozen before D-M2-09 made content hashes the default.
        content_hash: false,
        ..M1PackOptions::default()
    };
    let plan = M1ArchivePlan {
        dictionary: Some(dictionary.clone()),
        solid_members: vec![0, 1, 2],
        fec: None,
    };
    let mut writer = M1StreamingArchive::new_with_plan(
        Vec::new(),
        &entries,
        &options,
        M1StreamMeta {
            created_ns: V3_TS_NS,
            uuid: V3_UUID,
            salt: V3_SALT,
            dek: &V3_DEK,
            secret: Secret::Plaintext,
            signing_key: None,
        },
        plan,
    )?;
    for (idx, payload) in payloads.iter().enumerate() {
        writer.begin_file(idx).map_err(stream_err_to_pakt)?;
        writer
            .push_file_chunk(payload)
            .map_err(stream_err_to_pakt)?;
        writer.end_file().map_err(stream_err_to_pakt)?;
    }
    let (archive, summary) = writer.finish().map_err(stream_err_to_pakt)?;
    if summary.total_bricks != 3 || summary.manifest_brick != 2 {
        return Err(format_err("v3 archive brick layout mismatch"));
    }
    let source = pakt_engine::source::MemorySource::new(&archive);
    pakt_engine::stream::verify_archive_source_full(
        &source,
        archive.len() as u64,
        Secret::Plaintext,
        None,
    )?;
    let reader = ArchiveReader::open(&source, archive.len() as u64, Secret::Plaintext)?;
    for (idx, payload) in payloads.iter().enumerate() {
        let mut out = Vec::new();
        reader
            .stream_file(idx, &mut out)
            .map_err(stream_err_to_pakt)?;
        if &out != payload {
            return Err(format_err("v3 archive extracted member mismatch"));
        }
    }

    let sb = select_from_tail(&archive[archive.len() - SUPERBLOCK_TAIL_LEN..])?.superblock;
    let manifest_bytes = pakt_engine::layout::read_manifest_bytes(&source, &sb, &V3_DEK)?;
    let members_json = paths
        .iter()
        .zip(payloads.iter())
        .map(|(path, data)| {
            format!(
                "    {{\"path\": \"{path}\", \"size\": {}, \"data_hex\": \"{}\", \"sha256\": \"{}\"}}",
                data.len(),
                hexutil::encode(data),
                sha256_hex(data)
            )
        })
        .collect::<Vec<_>>()
        .join(",\n");
    let contents = format!(
        "{{\n  \"vector_set\": \"v3\",\n  \"id\": \"V3.02\",\n  \"description\": \"Deterministic plaintext PaktLZ archive with one dictionary brick and one solid group of three members (M2-S5)\",\n  \"uuid_hex\": \"{}\",\n  \"created_ns\": {V3_TS_NS},\n  \"salt_hex\": \"{}\",\n  \"dek_hex\": \"{}\",\n  \"secret\": \"plaintext\",\n  \"options\": {{\"codec\": \"paktlz\", \"codec_id\": 1, \"max_frame_raw\": {V3_MAX_FRAME_RAW}, \"pad_unit\": {V3_PAD_UNIT}, \"max_decoder_mem_kib\": {V3_MAX_DECODER_MEM_KIB}, \"name_policy\": 1}},\n  \"dictionary_hex\": \"{}\",\n  \"dictionary_sha256\": \"{}\",\n  \"members\": [\n{}\n  ],\n  \"expected\": {{\"total_bricks\": 3, \"manifest_brick\": 2, \"manifest_brick_count\": 1, \"dict_codec_id\": 1, \"dict_brick\": 0, \"solid_members\": [0, 1, 2], \"solid_first_brick\": 1, \"solid_brick_count\": 1}},\n  \"manifest_len\": {},\n  \"manifest_sha256\": \"{}\",\n  \"archive_len\": {},\n  \"archive_sha256\": \"{}\",\n  \"archive_hex\": \"{}\"\n}}\n",
        hexutil::encode(&V3_UUID),
        hexutil::encode(&V3_SALT),
        hexutil::encode(&V3_DEK),
        hexutil::encode(&dictionary),
        sha256_hex(&dictionary),
        members_json,
        manifest_bytes.len(),
        sha256_hex(&manifest_bytes),
        archive.len(),
        sha256_hex(&archive),
        hexutil::encode(&archive),
    );
    Ok(VectorFile {
        name: "v302_dicts_solid_paktlz_archive.json",
        contents,
    })
}

/// Build all v3 golden vector files deterministically.
pub fn build_v3_vector_files() -> Result<Vec<VectorFile>, PaktError> {
    Ok(vec![build_v300()?, build_v301()?, build_v302()?])
}

/// `sha256sum -c` compatible manifest for the v3 vector set.
pub fn manifest_text_v3(files: &[VectorFile]) -> String {
    manifest_text(files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn v3_vectors_are_deterministic_and_cover_dicts_solid_rules() {
        let files = build_v3_vector_files().expect("v3 vectors");
        let again = build_v3_vector_files().expect("v3 vectors repeat");
        assert_eq!(files.len(), 3);
        assert_eq!(files[0].name, "v300_dicts_solid_manifest.json");
        assert_eq!(files[1].name, "v301_frame_dict_ref_params.json");
        assert_eq!(files[2].name, "v302_dicts_solid_paktlz_archive.json");
        for (a, b) in files.iter().zip(again.iter()) {
            assert_eq!(a.contents, b.contents, "v3 vectors must be deterministic");
        }
        assert!(files[0].contents.contains("\"id\": \"V3.00\""));
        assert!(files[1].contents.contains("\"id\": \"V3.01\""));
        assert!(files[2].contents.contains("\"id\": \"V3.02\""));
        assert!(files[0].contents.contains("\"manifest_hex\""));
        assert!(files[1].contents.contains("paktlz_dict_ref_1"));
        assert!(files[2].contents.contains("\"dict_codec_id\": 1"));
        // No duplicate JSON field in V3.02 placeholder.
        let mut seen = BTreeMap::new();
        for key in ["manifest_sha256", "archive_sha256", "dictionary_sha256"] {
            seen.insert(
                key,
                files[2].contents.matches(&format!("\"{key}\"")).count(),
            );
        }
        assert_eq!(seen["manifest_sha256"], 1);
        assert_eq!(seen["archive_sha256"], 1);
        assert_eq!(seen["dictionary_sha256"], 1);
    }
}
