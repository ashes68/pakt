use pakt_crypto::fec::parity_mac;
use pakt_crypto::hash::blake3_hash;
use pakt_crypto::merkle::{leaf_hash, merkle_root};
use pakt_spec::brick::{BrickHeader, BRICK_FLAG_PARITY};
use pakt_spec::directory::DirectoryEntry;
use pakt_spec::fec::{encode_parity, FecTable};
use pakt_spec::superblock::{Superblock, SB_FLAG_FEC, SB_FLAG_PLAINTEXT, SB_FLAG_SIGNED};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

const ZERO_DEK: [u8; 32] = [0u8; 32];

fn pakt_bin() -> &'static str {
    env!("CARGO_BIN_EXE_pakt")
}

struct TestDir(PathBuf);

impl TestDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "pakt-fec-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(args: &[&str]) -> Output {
    let mut cmd = Command::new(pakt_bin());
    cmd.args(args);
    cmd.env_remove("PAKT_PASSWORD");
    cmd.output().expect("spawn pakt")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn assert_no_temp_files(dir: &Path) {
    for entry in fs::read_dir(dir).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with(".pakt-tmp-"),
            "temporary file left behind: {name}"
        );
    }
}

fn write_zero_files(dir: &Path, count: usize, size: usize) {
    fs::create_dir_all(dir).unwrap();
    let zeros = vec![0u8; size];
    for i in 0..count {
        fs::write(dir.join(format!("f{i:02}.bin")), &zeros).unwrap();
    }
}

fn write_incompressible_files(dir: &Path, count: usize, size: usize) {
    fs::create_dir_all(dir).unwrap();
    for i in 0..count {
        let mut state =
            0x9E37_79B9_7F4A_7C15u64 ^ ((i as u64 + 1).wrapping_mul(0xD1B5_4A32_D192_ED03));
        let mut data = Vec::with_capacity(size);
        while data.len() < size {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            data.extend_from_slice(&z.to_le_bytes());
        }
        data.truncate(size);
        fs::write(dir.join(format!("f{i:02}.bin")), &data).unwrap();
    }
}

fn write_dict_small_files(dir: &Path) {
    fs::create_dir_all(dir).unwrap();
    for i in 0..64u32 {
        let mut data = Vec::with_capacity(16 * 1024);
        while data.len() < 16 * 1024 {
            data.extend_from_slice(
                format!("2026-12-23 INFO worker={i} service=indexer status=done bytes=8192\n")
                    .as_bytes(),
            );
        }
        data.truncate(16 * 1024);
        fs::write(dir.join(format!("small{i:03}.log")), &data).unwrap();
    }
}

struct ParsedFec {
    sb: Superblock,
    directory: Vec<DirectoryEntry>,
    table: FecTable,
    data_bricks: u64,
}

fn brick_payload<'a>(bytes: &'a [u8], entry: &DirectoryEntry) -> &'a [u8] {
    let start = usize::try_from(entry.brick_offset).unwrap() + 16;
    let end = start + entry.stored_len as usize;
    &bytes[start..end]
}

fn parse_fec_archive(bytes: &[u8], dek: Option<&[u8; 32]>) -> ParsedFec {
    let file_len = bytes.len() as u64;
    assert!(bytes.len() > 1024);
    let sb_off = bytes.len() - 1024;
    let sb = Superblock::from_bytes(&bytes[sb_off..sb_off + 512]).expect("decode superblock");
    assert_ne!(sb.flags & SB_FLAG_FEC, 0, "FEC flag must be set");
    let signed = sb.flags & SB_FLAG_SIGNED != 0;
    let region_end = if signed {
        sb.signature_offset
    } else {
        bytes.len() as u64 - 1024
    };
    assert!(region_end > sb.key_slots_offset);
    let key_slots_bytes = region_end - sb.key_slots_offset;
    sb.validate_offsets(file_len, key_slots_bytes)
        .expect("validate FEC superblock offsets");
    if signed {
        assert_eq!(sb.signature_len, 5405);
        assert_eq!(sb.signature_offset + 5405, bytes.len() as u64 - 1024);
    } else {
        assert_eq!(sb.signature_offset, 0);
        assert_eq!(sb.signature_len, 0);
    }

    let dir_off = usize::try_from(sb.brick_dir_offset).unwrap();
    let dir_len = usize::try_from(sb.total_bricks).unwrap() * 16;
    let dir_bytes = &bytes[dir_off..dir_off + dir_len];
    assert_eq!(blake3_hash(dir_bytes), sb.brick_dir_hash);
    let mut directory = Vec::with_capacity(dir_len / 16);
    for i in 0..dir_len / 16 {
        directory.push(DirectoryEntry::decode(&dir_bytes[i * 16..(i + 1) * 16]).unwrap());
    }
    assert_eq!(
        sb.fec_table_offset,
        sb.brick_dir_offset + 16 * sb.total_bricks,
        "FEC table must immediately follow brick directory"
    );
    let fec_len = sb.fec_table_len as usize;
    assert!(fec_len >= 68 && (fec_len - 4).is_multiple_of(64));
    let fec_start = usize::try_from(sb.fec_table_offset).unwrap();
    let fec_bytes = &bytes[fec_start..fec_start + fec_len];
    assert_eq!(blake3_hash(fec_bytes), sb.fec_table_hash);
    assert_eq!(
        sb.key_slots_offset,
        sb.fec_table_offset + u64::from(sb.fec_table_len),
        "key slots must immediately follow FEC table"
    );
    let slot_start = usize::try_from(sb.key_slots_offset).unwrap();
    let slot_end = slot_start + usize::try_from(key_slots_bytes).unwrap();
    assert_eq!(blake3_hash(&bytes[slot_start..slot_end]), sb.key_slots_hash);
    let table = FecTable::decode(fec_bytes).expect("decode FEC table");
    table
        .validate_directory_layout(
            sb.total_bricks,
            sb.manifest_brick,
            sb.manifest_brick_count,
            &directory,
        )
        .expect("FEC table/directory static layout");

    let manifest_len = u64::from(sb.manifest_brick_count);
    assert_eq!(sb.manifest_brick + manifest_len, sb.total_bricks);
    let parity_count: u64 = table
        .entries
        .iter()
        .map(|entry| u64::from(entry.parity_count))
        .sum();
    let data_bricks = sb.manifest_brick - parity_count;
    assert!(data_bricks > 0);

    let mut leaves = Vec::new();
    let mut expected_offset = 0u64;
    for (i, entry) in directory.iter().enumerate() {
        assert_eq!(entry.brick_offset, expected_offset, "brick {i} offset");
        let start = usize::try_from(entry.brick_offset).unwrap();
        let header = BrickHeader::decode(&bytes[start..start + 16]).unwrap();
        assert_eq!(header.brick_index, i as u64);
        assert_eq!(header.stored_len, entry.stored_len);
        assert_eq!(header.flags, entry.flags);
        assert_eq!(header.reserved, entry.reserved);
        let payload = brick_payload(bytes, entry);
        leaves.push(leaf_hash(&header, payload).unwrap());
        expected_offset = entry.brick_offset + 16 + u64::from(entry.stored_len);
    }
    assert_eq!(expected_offset, sb.brick_dir_offset);
    assert_eq!(merkle_root(&leaves).unwrap(), sb.merkle_root);

    for (i, entry) in directory.iter().enumerate() {
        let index = i as u64;
        if index < data_bricks {
            assert_eq!(entry.flags, 0, "data brick {index} flags");
        } else if index < sb.manifest_brick {
            assert_eq!(
                entry.flags & BRICK_FLAG_PARITY,
                BRICK_FLAG_PARITY,
                "PARITY brick {index} flags"
            );
        } else {
            assert_eq!(entry.flags, 0, "manifest brick {index} flags");
        }
    }

    if let Some(dek) = dek {
        for entry in &table.entries {
            let k = usize::from(entry.data_count);
            let r = usize::from(entry.parity_count);
            let block_len = entry.block_len as usize;
            assert_eq!(
                entry.block_len,
                (0..k)
                    .map(|i| directory[entry.data_start_brick as usize + i].stored_len)
                    .max()
                    .unwrap()
            );
            let mut padded = Vec::with_capacity(k);
            for i in 0..k {
                let mut block =
                    brick_payload(bytes, &directory[entry.data_start_brick as usize + i]).to_vec();
                block.resize(block_len, 0);
                padded.push(block);
            }
            let refs: Vec<&[u8]> = padded.iter().map(Vec::as_slice).collect();
            let expected = encode_parity(&refs, r).unwrap();
            let mut parity_payloads = Vec::with_capacity(r);
            for p in 0..r {
                let idx = (entry.parity_start_brick + p as u64) as usize;
                assert_eq!(directory[idx].stored_len, entry.block_len);
                parity_payloads.push(brick_payload(bytes, &directory[idx]).to_vec());
            }
            assert_eq!(parity_payloads, expected, "stripe {}", entry.stripe_id);
            let parity_refs: Vec<&[u8]> = parity_payloads.iter().map(Vec::as_slice).collect();
            assert_eq!(
                parity_mac(dek, entry.stripe_id, &parity_refs).unwrap(),
                entry.parity_mac,
                "stripe {} parity_mac",
                entry.stripe_id
            );
        }
    }

    ParsedFec {
        sb,
        directory,
        table,
        data_bricks,
    }
}

#[test]
fn pack_help_lists_both_fec_forms() {
    for args in [vec!["--help"], vec!["pack", "--help"]] {
        let out = run(&args);
        assert!(out.status.success(), "stderr: {}", stderr(&out));
        let text = stdout(&out);
        assert!(text.contains("--fec"), "{text}");
        assert!(text.contains("--fec=K,R"), "{text}");
        assert!(text.contains("--fec-profile"), "{text}");
        assert!(text.contains("light"), "{text}");
        assert!(text.contains("balanced"), "{text}");
        assert!(text.contains("strong"), "{text}");
    }
}

#[test]
fn pack_fec_invalid_options_and_no_stripe_are_e_arg_without_output() {
    let dir = TestDir::new("fec-invalid");
    let input = dir.path().join("small.txt");
    fs::write(&input, b"hello fec").unwrap();
    let out_path = dir.path().join("out.pakt");
    let out_s = out_path.to_str().unwrap();
    let input_s = input.to_str().unwrap();

    let invalid_values = [
        "--fec=",
        "--fec=4",
        "--fec=3,1",
        "--fec=65,1",
        "--fec=4,0",
        "--fec=4,9",
        "--fec=4,2,0",
        "--fec=+4,2",
        "--fec=4,+2",
        "--fec= 4,2",
        "--fec=4, 2",
        "--fec=4;2",
        "--fec=04x,2",
        "--fec=65536,2",
    ];
    for bad in invalid_values {
        let out = run(&[
            "pack",
            "-o",
            out_s,
            "--plaintext",
            "--codec",
            "paktlz",
            bad,
            input_s,
        ]);
        assert_eq!(out.status.code(), Some(2), "{bad}: {}", stderr(&out));
        assert!(stderr(&out).contains("E_ARG"), "{bad}: {}", stderr(&out));
        assert!(!out_path.exists(), "{bad} left output");
        assert_no_temp_files(dir.path());
    }

    for dup in [
        vec!["--fec", "--fec"],
        vec!["--fec", "--fec=4,2"],
        vec!["--fec=4,2", "--fec"],
        vec!["--fec=4,2", "--fec=4,2"],
    ] {
        let mut args = vec!["pack", "-o", out_s, "--plaintext", "--codec", "paktlz"];
        args.extend(dup.iter().copied());
        args.push(input_s);
        let out = run(&args);
        assert_eq!(out.status.code(), Some(2), "{dup:?}: {}", stderr(&out));
        assert!(stderr(&out).contains("E_ARG"), "{dup:?}: {}", stderr(&out));
        assert!(!out_path.exists());
        assert_no_temp_files(dir.path());
    }

    // One data brick is not enough for k=4: E_ARG and no output/temp left.
    for fec_arg in ["--fec=4,2", "--fec"] {
        let out = run(&[
            "pack",
            "-o",
            out_s,
            "--plaintext",
            "--codec",
            "paktlz",
            fec_arg,
            input_s,
        ]);
        assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
        assert!(stderr(&out).contains("E_ARG"), "{}", stderr(&out));
        assert!(!out_path.exists(), "no-stripe left output");
        assert_no_temp_files(dir.path());
    }

    // Bare --fec does not consume the next independent argument: the path named
    // "8,2" is treated as INPUT and reaches the no-stripe check instead of the
    // --fec=K,R syntax error.
    let odd_dir = dir.path().join("odd");
    fs::create_dir_all(&odd_dir).unwrap();
    let odd_input = odd_dir.join("8,2");
    fs::write(&odd_input, b"not a fec value").unwrap();
    let out = run(&[
        "pack",
        "-o",
        out_s,
        "--plaintext",
        "--codec",
        "paktlz",
        "--fec",
        odd_input.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    let err = stderr(&out);
    assert!(err.contains("E_ARG"), "{err}");
    assert!(err.contains("at least one complete"), "{err}");
    assert!(!err.contains("invalid --fec=K,R"), "{err}");
    assert!(!out_path.exists());
    assert_no_temp_files(dir.path());
}

#[test]
fn pack_fec_4_2_layout_parity_mac_signature_and_password_combos() {
    let dir = TestDir::new("fec-layout");
    let input = dir.path().join("in");
    write_zero_files(&input, 4, 4 * 1024 * 1024);
    let input_s = input.to_str().unwrap();

    let unsigned = dir.path().join("unsigned.pakt");
    let out = run(&[
        "pack",
        "-o",
        unsigned.to_str().unwrap(),
        "--plaintext",
        "--codec",
        "paktlz",
        "--fec=4,2",
        input_s,
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let bytes = fs::read(&unsigned).unwrap();
    let parsed = parse_fec_archive(&bytes, Some(&ZERO_DEK));
    assert_eq!(parsed.sb.flags & SB_FLAG_PLAINTEXT, SB_FLAG_PLAINTEXT);
    assert_eq!(parsed.sb.flags & SB_FLAG_SIGNED, 0);
    assert_eq!(parsed.data_bricks, 4);
    assert_eq!(parsed.sb.total_bricks, 7);
    assert_eq!(parsed.sb.manifest_brick, 6);
    assert_eq!(parsed.sb.manifest_brick_count, 1);
    assert_eq!(parsed.table.entries.len(), 1);
    let entry = &parsed.table.entries[0];
    assert_eq!(entry.stripe_id, 0);
    assert_eq!((entry.data_count, entry.parity_count), (4, 2));
    assert_eq!(entry.data_start_brick, 0);
    assert_eq!(entry.parity_start_brick, 4);
    assert_eq!(parsed.directory[4].flags, BRICK_FLAG_PARITY);
    assert_eq!(parsed.directory[5].flags, BRICK_FLAG_PARITY);
    assert_eq!(parsed.directory[6].flags, 0);

    // Inspect is read-only superblock display and exposes the FEC fields.
    let inspect = run(&["inspect", unsigned.to_str().unwrap(), "--all-fields"]);
    assert!(inspect.status.success(), "stderr: {}", stderr(&inspect));
    let text = stdout(&inspect);
    assert!(text.contains("flags: 0xa"), "{text}");
    assert!(text.contains("fec_table_len: 68"), "{text}");
    assert!(text.contains("manifest_brick: 6"), "{text}");

    // --sign-key + FEC: flags bit0+bit1, signature block after key slots and
    // before the superblock pair, parity bytes/mac unchanged.
    let sign_secret = dir.path().join("sign.key");
    let keygen = run(&["sign-keygen", "--secret-out", sign_secret.to_str().unwrap()]);
    assert!(keygen.status.success(), "stderr: {}", stderr(&keygen));
    let signed = dir.path().join("signed.pakt");
    let out = run(&[
        "pack",
        "-o",
        signed.to_str().unwrap(),
        "--plaintext",
        "--codec",
        "paktlz",
        "--fec=4,2",
        "--sign-key",
        sign_secret.to_str().unwrap(),
        input_s,
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let signed_bytes = fs::read(&signed).unwrap();
    let parsed_signed = parse_fec_archive(&signed_bytes, Some(&ZERO_DEK));
    assert_eq!(
        parsed_signed.sb.flags & (SB_FLAG_FEC | SB_FLAG_SIGNED | SB_FLAG_PLAINTEXT),
        SB_FLAG_FEC | SB_FLAG_SIGNED | SB_FLAG_PLAINTEXT
    );
    assert_eq!(parsed_signed.table, parsed.table);
    let verify_signed = run(&[
        "verify",
        signed.to_str().unwrap(),
        "--plaintext",
        "--threads",
        "2",
    ]);
    assert!(
        verify_signed.status.success(),
        "stderr: {}",
        stderr(&verify_signed)
    );
    assert!(
        stdout(&verify_signed).contains("OK"),
        "{}",
        stdout(&verify_signed)
    );

    // Password mode uses an archive DEK; structure is identical and parity_mac
    // is verified through the S2d read path above.
    let password = dir.path().join("password.pakt");
    let out = run(&[
        "pack",
        "-o",
        password.to_str().unwrap(),
        "-p",
        "pakt-fec-password",
        "--codec",
        "paktlz",
        "--fec=4,2",
        input_s,
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let password_bytes = fs::read(&password).unwrap();
    let parsed_password = parse_fec_archive(&password_bytes, None);
    assert_eq!(parsed_password.data_bricks, 4);
    assert_eq!(parsed_password.table.entries.len(), 1);
    assert_eq!(parsed_password.sb.flags & SB_FLAG_SIGNED, 0);
    assert_eq!(parsed_password.sb.flags & SB_FLAG_PLAINTEXT, 0);
    let verify_password = run(&[
        "verify",
        password.to_str().unwrap(),
        "-p",
        "pakt-fec-password",
        "--threads",
        "2",
    ]);
    assert!(
        verify_password.status.success(),
        "stderr: {}",
        stderr(&verify_password)
    );
    let bad_password = run(&["verify", password.to_str().unwrap(), "-p", "wrong-password"]);
    assert_eq!(
        bad_password.status.code(),
        Some(9),
        "stderr: {}",
        stderr(&bad_password)
    );
    assert!(
        stderr(&bad_password).contains("E_UNLOCK_FAILED"),
        "{}",
        stderr(&bad_password)
    );

    // M3-S2d opens the FEC read path: plaintext verify succeeds.
    let verify = run(&["verify", unsigned.to_str().unwrap(), "--plaintext"]);
    assert!(verify.status.success(), "stderr: {}", stderr(&verify));
    assert!(stdout(&verify).contains("OK"), "{}", stdout(&verify));
}

#[test]
fn pack_fec_tail_uncovered_and_dict_auto_segment_boundaries() {
    let dir = TestDir::new("fec-tail-dict");

    // Tail: 5 data bricks with k=4, r=1 -> one stripe (0..4), brick 4 uncovered.
    let tail_input = dir.path().join("tail-in");
    write_zero_files(&tail_input, 5, 4 * 1024 * 1024);
    let tail_archive = dir.path().join("tail.pakt");
    let out = run(&[
        "pack",
        "-o",
        tail_archive.to_str().unwrap(),
        "--plaintext",
        "--codec",
        "paktlz",
        "--fec=4,1",
        tail_input.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let bytes = fs::read(&tail_archive).unwrap();
    let parsed = parse_fec_archive(&bytes, Some(&ZERO_DEK));
    assert_eq!(parsed.data_bricks, 5);
    assert_eq!(parsed.table.entries.len(), 1);
    let entry = &parsed.table.entries[0];
    assert_eq!((entry.data_count, entry.parity_count), (4, 1));
    assert_eq!(entry.data_start_brick, 0);
    assert_eq!(entry.parity_start_brick, 5);
    assert_eq!(parsed.sb.manifest_brick, 6);
    assert_eq!(parsed.sb.total_bricks, 7);
    assert_eq!(parsed.directory[4].flags, 0, "tail data brick stays normal");
    assert_eq!(parsed.directory[5].flags, BRICK_FLAG_PARITY);
    assert_eq!(parsed.directory[6].flags, 0, "manifest brick");

    // --dict auto: dictionary brick is a 1-brick non-solid segment before the
    // SOLID group; bare --fec defaults to k=16,r=2 and the SOLID group's 1
    // brick is also uncovered, while 16 large non-solid files form one
    // 16-brick segment after the group (stripes never cross segments).
    let dict_input = dir.path().join("dict-in");
    write_dict_small_files(&dict_input);
    let large_dir = dict_input.join("large");
    write_zero_files(&large_dir, 16, 4 * 1024 * 1024);
    let dict_archive = dir.path().join("dict.pakt");
    let out = run(&[
        "pack",
        "-o",
        dict_archive.to_str().unwrap(),
        "--plaintext",
        "--codec",
        "paktlz",
        "--dict",
        "auto",
        "--fec",
        dict_input.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(
        !stderr(&out).contains("--dict auto fallback:"),
        "{}",
        stderr(&out)
    );
    let bytes = fs::read(&dict_archive).unwrap();
    let parsed = parse_fec_archive(&bytes, Some(&ZERO_DEK));
    assert_eq!(parsed.data_bricks, 18, "dict + 1 solid + 16 large bricks");
    assert_eq!(parsed.table.entries.len(), 1);
    let entry = &parsed.table.entries[0];
    assert_eq!((entry.data_count, entry.parity_count), (16, 2));
    assert_eq!(
        entry.data_start_brick, 2,
        "dictionary and solid bricks excluded"
    );
    assert_eq!(entry.parity_start_brick, 18);
    assert_eq!(parsed.sb.manifest_brick, 20);
    assert_eq!(parsed.sb.total_bricks, 21);
    assert_eq!(parsed.directory[0].flags, 0, "dictionary brick not PARITY");
    assert_eq!(parsed.directory[1].flags, 0, "solid group brick not PARITY");
    assert_eq!(parsed.directory[18].flags, BRICK_FLAG_PARITY);
    assert_eq!(parsed.directory[19].flags, BRICK_FLAG_PARITY);
    assert_eq!(parsed.directory[20].flags, 0);
    let verify_dict = run(&[
        "verify",
        dict_archive.to_str().unwrap(),
        "--plaintext",
        "--threads",
        "2",
    ]);
    assert!(
        verify_dict.status.success(),
        "stderr: {}",
        stderr(&verify_dict)
    );
    // --fec-profile light with dict auto: dictionary (1 brick) and SOLID
    // group (1 brick) stay separate under-4-brick segments; the 16-brick
    // non-solid segment gets its own k=16 stripe.
    let profile_dict_archive = dir.path().join("dict-profile.pakt");
    let out = run(&[
        "pack",
        "-o",
        profile_dict_archive.to_str().unwrap(),
        "--plaintext",
        "--codec",
        "paktlz",
        "--dict",
        "auto",
        "--fec-profile",
        "light",
        dict_input.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(
        !stderr(&out).contains("--dict auto fallback:"),
        "{}",
        stderr(&out)
    );
    let bytes = fs::read(&profile_dict_archive).unwrap();
    let parsed_profile = parse_fec_archive(&bytes, Some(&ZERO_DEK));
    assert_eq!(parsed_profile.data_bricks, 18);
    assert_eq!(parsed_profile.table.entries.len(), 1);
    let entry = &parsed_profile.table.entries[0];
    assert_eq!((entry.data_count, entry.parity_count), (16, 1));
    assert_eq!(entry.data_start_brick, 2);
    assert_eq!(entry.parity_start_brick, 18);
    assert_eq!(parsed_profile.sb.manifest_brick, 19);
    assert_eq!(parsed_profile.sb.total_bricks, 20);
    assert_eq!(parsed_profile.directory[0].flags, 0);
    assert_eq!(parsed_profile.directory[1].flags, 0);
    assert_eq!(parsed_profile.directory[18].flags, BRICK_FLAG_PARITY);
    assert_eq!(parsed_profile.directory[19].flags, 0);
    let verify_profile = run(&[
        "verify",
        profile_dict_archive.to_str().unwrap(),
        "--plaintext",
        "--threads",
        "2",
    ]);
    assert!(
        verify_profile.status.success(),
        "stderr: {}",
        stderr(&verify_profile)
    );

    let verify_tail = run(&[
        "verify",
        tail_archive.to_str().unwrap(),
        "--plaintext",
        "--threads",
        "2",
    ]);
    assert!(
        verify_tail.status.success(),
        "stderr: {}",
        stderr(&verify_tail)
    );
}

#[test]
fn pack_fec_profile_invalid_and_conflicting_options_are_e_arg() {
    let dir = TestDir::new("fec-profile-invalid");
    let input = dir.path().join("in.bin");
    fs::write(&input, b"hello fec profile").unwrap();
    let cases: Vec<Vec<&str>> = vec![
        vec!["--fec-profile", "extreme"],
        vec!["--fec-profile", ""],
        vec!["--fec-profile"],
        vec!["--fec-profile", "light", "--fec-profile", "balanced"],
        vec!["--fec", "--fec-profile", "light"],
        vec!["--fec=4,2", "--fec-profile", "balanced"],
        vec!["--fec-profile", "light", "--fec=4,2"],
        vec!["--fec-profile", "strong", "--fec"],
    ];
    for (idx, extra) in cases.iter().enumerate() {
        let out_path = dir.path().join(format!("bad-{idx}.pakt"));
        let mut args: Vec<String> = vec![
            "pack".into(),
            "-o".into(),
            out_path.to_string_lossy().into_owned(),
            "--plaintext".into(),
            "--no-progress".into(),
        ];
        args.extend(extra.iter().map(|s| (*s).to_string()));
        args.push(input.to_string_lossy().into_owned());
        let out = Command::new(pakt_bin())
            .args(&args)
            .env_remove("PAKT_PASSWORD")
            .output()
            .expect("spawn pakt");
        assert!(!out.status.success(), "case {extra:?} unexpectedly passed");
        let err = stderr(&out);
        assert!(err.contains("E_ARG"), "case {extra:?}: {err}");
        assert!(!out_path.exists(), "case {extra:?} left output");
    }
}

#[test]
fn pack_fec_profile_auto_covers_tail_and_strong_is_fixed_16_2() {
    let dir = TestDir::new("fec-profile-layout");

    // 20 identical 4 MiB zero files with PaktLZ -> exactly 20 data bricks.
    let input = dir.path().join("profile-in");
    write_zero_files(&input, 20, 4 * 1024 * 1024);

    // Light (r=1) on 20 bricks -> one k=20 stripe covering every data brick.
    let light_archive = dir.path().join("light.pakt");
    let out = run(&[
        "pack",
        "-o",
        light_archive.to_str().unwrap(),
        "--plaintext",
        "--codec",
        "paktlz",
        "--fec-profile",
        "light",
        input.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let bytes = fs::read(&light_archive).unwrap();
    let parsed = parse_fec_archive(&bytes, Some(&ZERO_DEK));
    assert_eq!(parsed.data_bricks, 20);
    assert_eq!(parsed.table.entries.len(), 1);
    let entry = &parsed.table.entries[0];
    assert_eq!((entry.data_count, entry.parity_count), (20, 1));
    assert_eq!(entry.data_start_brick, 0);
    assert_eq!(entry.parity_start_brick, 20);
    assert_eq!(parsed.sb.manifest_brick, 21);
    assert_eq!(parsed.sb.total_bricks, 22);
    assert_eq!(parsed.directory[20].flags, BRICK_FLAG_PARITY);
    assert_eq!(parsed.directory[21].flags, 0, "manifest brick");

    // Balanced (r=2) on 20 bricks -> one k=20 stripe with two parity bricks.
    let balanced_archive = dir.path().join("balanced.pakt");
    let out = run(&[
        "pack",
        "-o",
        balanced_archive.to_str().unwrap(),
        "--plaintext",
        "--codec",
        "paktlz",
        "--fec-profile",
        "balanced",
        input.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let bytes = fs::read(&balanced_archive).unwrap();
    let parsed = parse_fec_archive(&bytes, Some(&ZERO_DEK));
    assert_eq!(parsed.data_bricks, 20);
    assert_eq!(parsed.table.entries.len(), 1);
    let entry = &parsed.table.entries[0];
    assert_eq!((entry.data_count, entry.parity_count), (20, 2));
    assert_eq!(entry.data_start_brick, 0);
    assert_eq!(entry.parity_start_brick, 20);
    assert_eq!(parsed.sb.manifest_brick, 22);
    assert_eq!(parsed.sb.total_bricks, 23);

    // Strong and bare --fec both stay fixed 16,2: one k=16 stripe, tail 4
    // bricks uncovered (legacy semantics preserved).
    let strong_archive = dir.path().join("strong.pakt");
    let out = run(&[
        "pack",
        "-o",
        strong_archive.to_str().unwrap(),
        "--plaintext",
        "--codec",
        "paktlz",
        "--fec-profile",
        "strong",
        input.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let strong_bytes = fs::read(&strong_archive).unwrap();
    let strong = parse_fec_archive(&strong_bytes, Some(&ZERO_DEK));

    let fixed_archive = dir.path().join("fixed.pakt");
    let out = run(&[
        "pack",
        "-o",
        fixed_archive.to_str().unwrap(),
        "--plaintext",
        "--codec",
        "paktlz",
        "--fec",
        input.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let fixed_bytes = fs::read(&fixed_archive).unwrap();
    let fixed = parse_fec_archive(&fixed_bytes, Some(&ZERO_DEK));

    for parsed in [&strong, &fixed] {
        assert_eq!(parsed.data_bricks, 20);
        assert_eq!(parsed.table.entries.len(), 1);
        let entry = &parsed.table.entries[0];
        assert_eq!((entry.data_count, entry.parity_count), (16, 2));
        assert_eq!(entry.data_start_brick, 0);
        assert_eq!(entry.parity_start_brick, 20);
        assert_eq!(parsed.sb.manifest_brick, 22);
        assert_eq!(parsed.sb.total_bricks, 23);
        assert_eq!(parsed.directory[20].flags, BRICK_FLAG_PARITY);
        assert_eq!(parsed.directory[21].flags, BRICK_FLAG_PARITY);
        assert_eq!(parsed.directory[4].flags, 0, "uncovered tail brick");
        assert_eq!(parsed.directory[22].flags, 0, "manifest brick");
    }
    assert_eq!(strong.table, fixed.table);

    for archive in [
        &light_archive,
        &balanced_archive,
        &strong_archive,
        &fixed_archive,
    ] {
        let verify = run(&[
            "verify",
            archive.to_str().unwrap(),
            "--plaintext",
            "--threads",
            "2",
        ]);
        assert!(verify.status.success(), "stderr: {}", stderr(&verify));
        assert!(stdout(&verify).contains("OK"), "{}", stdout(&verify));
    }
}

#[test]
fn pack_fec_profile_adaptive_uses_smaller_bricks_for_incompressible_input() {
    let dir = TestDir::new("fec-adaptive-incompressible");
    let input = dir.path().join("in");
    write_incompressible_files(&input, 4, 4 * 1024 * 1024);
    let input_s = input.to_str().unwrap();

    for (profile, parity_count) in [("light", 1u16), ("balanced", 2u16)] {
        let archive = dir.path().join(format!("{profile}.pakt"));
        let out = run(&[
            "pack",
            "-o",
            archive.to_str().unwrap(),
            "--plaintext",
            "--no-progress",
            "--codec",
            "paktlz",
            "--fec-profile",
            profile,
            input_s,
        ]);
        assert!(out.status.success(), "{profile}: {}", stderr(&out));
        let bytes = fs::read(&archive).unwrap();
        let parsed = parse_fec_archive(&bytes, Some(&ZERO_DEK));
        assert!(
            parsed.data_bricks > 4,
            "{profile}: adaptive target should split below the 4 MiB default, got {} bricks",
            parsed.data_bricks
        );
        assert_eq!(parsed.table.entries.len(), 1, "{profile}");
        let entry = &parsed.table.entries[0];
        assert_eq!(entry.parity_count, parity_count, "{profile}");
        assert_eq!(
            u64::from(entry.data_count),
            parsed.data_bricks,
            "{profile}: one stripe covers all bricks"
        );
        assert_eq!(entry.data_start_brick, 0, "{profile}");
        assert_eq!(entry.parity_start_brick, parsed.data_bricks, "{profile}");
        assert!(
            entry.block_len < 1024 * 1024,
            "{profile}: expected sub-1 MiB adaptive bricks, got {}",
            entry.block_len
        );
        assert_eq!(
            parsed.sb.manifest_brick,
            parsed.data_bricks + u64::from(parity_count),
            "{profile}"
        );
        let verify = run(&[
            "verify",
            archive.to_str().unwrap(),
            "--plaintext",
            "--threads",
            "2",
        ]);
        assert!(verify.status.success(), "{profile}: {}", stderr(&verify));
        assert!(
            stdout(&verify).contains("OK"),
            "{profile}: {}",
            stdout(&verify)
        );
    }

    // Explicit legacy --fec=K,R must remain unadapted: four 4 MiB incompressible
    // files still produce exactly four 4 MiB bricks and one 4,2 stripe.
    let fixed_archive = dir.path().join("fixed-4-2.pakt");
    let out = run(&[
        "pack",
        "-o",
        fixed_archive.to_str().unwrap(),
        "--plaintext",
        "--no-progress",
        "--codec",
        "paktlz",
        "--fec=4,2",
        input_s,
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    let fixed_bytes = fs::read(&fixed_archive).unwrap();
    let fixed = parse_fec_archive(&fixed_bytes, Some(&ZERO_DEK));
    assert_eq!(fixed.data_bricks, 4);
    assert_eq!(fixed.table.entries.len(), 1);
    let entry = &fixed.table.entries[0];
    assert_eq!((entry.data_count, entry.parity_count), (4, 2));
    assert!(entry.block_len >= 4 * 1024 * 1024, "{}", entry.block_len);
}

#[test]
fn pack_fec_profile_adaptive_keeps_default_bricks_for_compressible_input() {
    let dir = TestDir::new("fec-adaptive-compressible");
    let input = dir.path().join("in");
    write_zero_files(&input, 8, 2 * 1024 * 1024);
    let input_s = input.to_str().unwrap();

    for (profile, parity_count) in [("light", 1u16), ("balanced", 2u16)] {
        let archive = dir.path().join(format!("{profile}.pakt"));
        let out = run(&[
            "pack",
            "-o",
            archive.to_str().unwrap(),
            "--plaintext",
            "--no-progress",
            "--codec",
            "paktlz",
            "--fec-profile",
            profile,
            input_s,
        ]);
        assert!(out.status.success(), "{profile}: {}", stderr(&out));
        let bytes = fs::read(&archive).unwrap();
        let parsed = parse_fec_archive(&bytes, Some(&ZERO_DEK));
        assert_eq!(
            parsed.data_bricks, 4,
            "{profile}: compressible sample must keep the historical 4 MiB brick target"
        );
        assert_eq!(parsed.table.entries.len(), 1, "{profile}");
        let entry = &parsed.table.entries[0];
        assert_eq!(
            (entry.data_count, entry.parity_count),
            (4, parity_count),
            "{profile}"
        );
        let verify = run(&[
            "verify",
            archive.to_str().unwrap(),
            "--plaintext",
            "--threads",
            "2",
        ]);
        assert!(verify.status.success(), "{profile}: {}", stderr(&verify));
        assert!(
            stdout(&verify).contains("OK"),
            "{profile}: {}",
            stdout(&verify)
        );
    }
}
