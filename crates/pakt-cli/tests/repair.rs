use pakt_crypto::hash::blake3_hash;
use pakt_spec::directory::DirectoryEntry;
use pakt_spec::fec::FecTable;
use pakt_spec::superblock::{Superblock, SB_FLAG_SIGNED};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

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
            "pakt-repair-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn unique(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(args: &[&str]) -> Output {
    run_env(args, &[])
}

fn run_env(args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(pakt_bin());
    cmd.args(args);
    cmd.env_remove("PAKT_PASSWORD");
    for (key, value) in envs {
        cmd.env(key, value);
    }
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

struct ParsedFec {
    sb: Superblock,
    directory: Vec<DirectoryEntry>,
    fec: FecTable,
}

fn parse_archive(bytes: &[u8]) -> ParsedFec {
    let sb_off = bytes.len() - 1024;
    let sb = Superblock::from_bytes(&bytes[sb_off..sb_off + 512]).expect("decode superblock");
    let signed = sb.flags & SB_FLAG_SIGNED != 0;
    let region_end = if signed {
        sb.signature_offset
    } else {
        bytes.len() as u64 - 1024
    };
    let key_slots_bytes = region_end - sb.key_slots_offset;
    sb.validate_offsets(bytes.len() as u64, key_slots_bytes)
        .expect("validate offsets");
    let dir_off = usize::try_from(sb.brick_dir_offset).unwrap();
    let dir_len = usize::try_from(sb.total_bricks).unwrap() * 16;
    let dir_bytes = &bytes[dir_off..dir_off + dir_len];
    assert_eq!(blake3_hash(dir_bytes), sb.brick_dir_hash);
    let directory = (0..dir_len / 16)
        .map(|i| DirectoryEntry::decode(&dir_bytes[i * 16..(i + 1) * 16]).unwrap())
        .collect();
    let fec_off = usize::try_from(sb.fec_table_offset).unwrap();
    let fec_len = usize::try_from(sb.fec_table_len).unwrap();
    let fec_bytes = &bytes[fec_off..fec_off + fec_len];
    assert_eq!(blake3_hash(fec_bytes), sb.fec_table_hash);
    let fec = FecTable::decode(fec_bytes).expect("decode FEC table");
    ParsedFec { sb, directory, fec }
}

fn brick_range(parsed: &ParsedFec, index: u64) -> (usize, usize) {
    let entry = parsed.directory[usize::try_from(index).unwrap()];
    let start = usize::try_from(entry.brick_offset).unwrap();
    let end = start + 16 + entry.stored_len as usize;
    (start, end)
}

fn flip_payload(bytes: &mut [u8], parsed: &ParsedFec, index: u64) {
    let (start, end) = brick_range(parsed, index);
    bytes[end - 1] ^= 0x01;
    assert!(start + 16 < end);
}

fn flip_header(bytes: &mut [u8], parsed: &ParsedFec, index: u64) {
    let (start, _) = brick_range(parsed, index);
    bytes[start + 9] ^= 0x01;
}

fn wipe_brick(bytes: &mut [u8], parsed: &ParsedFec, index: u64) {
    let (start, end) = brick_range(parsed, index);
    bytes[start..end].fill(0xA5);
}

fn run_expect_code(args: &[&str], code: i32, error_name: &str) -> Output {
    let out = run(args);
    assert_eq!(
        out.status.code(),
        Some(code),
        "args={args:?}\nstdout={}\nstderr={}",
        stdout(&out),
        stderr(&out)
    );
    assert!(
        stderr(&out).contains(error_name),
        "args={args:?}\nstderr={}",
        stderr(&out)
    );
    out
}

fn make_archive(dir: &Path, name: &str, file_count: usize, extra_pack_args: &[&str]) -> PathBuf {
    let input = dir.join(format!("{name}-input"));
    write_zero_files(&input, file_count, 4 * 1024 * 1024);
    let archive = dir.join(format!("{name}.pakt"));
    let mut args = vec!["pack", "-o", archive.to_str().unwrap(), "--codec", "paktlz"];
    args.extend_from_slice(extra_pack_args);
    args.push(input.to_str().unwrap());
    let out = run(&args);
    assert!(
        out.status.success(),
        "pack failed: stdout={}\nstderr={}",
        stdout(&out),
        stderr(&out)
    );
    archive
}

fn sign_keygen(dir: &Path) -> PathBuf {
    let secret = dir.join("sign.key");
    let out = run(&["sign-keygen", "--secret-out", secret.to_str().unwrap()]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    secret
}

fn sign_archive(dir: &Path, archive: &Path, name: &str, secret: &Path) -> PathBuf {
    let signed = dir.join(name);
    let out = run(&[
        "sign",
        archive.to_str().unwrap(),
        "-o",
        signed.to_str().unwrap(),
        "--plaintext",
        "--sign-key",
        secret.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    signed
}

fn expect_verify_ok(args: &[&str]) {
    let out = run(args);
    assert!(
        out.status.success(),
        "verify failed: stdout={}\nstderr={}",
        stdout(&out),
        stderr(&out)
    );
    assert!(stdout(&out).contains("OK\n"), "{}", stdout(&out));
}

#[cfg(windows)]
#[allow(clippy::permissions_set_readonly_false)]
fn clear_windows_readonly(path: &Path) {
    let mut permissions = fs::metadata(path).unwrap().permissions();
    permissions.set_readonly(false);
    fs::set_permissions(path, permissions).unwrap();
}

#[test]
fn repair_no_key_structural_roundtrip_and_failure_matrix() {
    let dir = TestDir::new("no-key");
    let archive = make_archive(dir.path(), "base", 4, &["--plaintext", "--fec=4,2"]);
    let original = fs::read(&archive).unwrap();
    let parsed = parse_archive(&original);
    assert_eq!(parsed.fec.entries.len(), 1);
    let stripe = &parsed.fec.entries[0];
    let data_start = stripe.data_start_brick;
    let parity_start = stripe.parity_start_brick;
    assert_eq!(stripe.data_count, 4);
    assert_eq!(stripe.parity_count, 2);
    let archive_s = archive.to_str().unwrap().to_string();

    // 1. Data brick missing (header + payload replaced by garbage), no-key.
    let case = dir.unique("data-missing.pakt");
    let mut bytes = original.clone();
    wipe_brick(&mut bytes, &parsed, data_start);
    fs::write(&case, &bytes).unwrap();
    let out = run_env(
        &[
            "repair",
            case.to_str().unwrap(),
            "--missing",
            &data_start.to_string(),
        ],
        &[("PAKT_PASSWORD", "env-must-be-ignored")],
    );
    assert!(
        out.status.success(),
        "no-key data repair failed: stdout={}\nstderr={}",
        stdout(&out),
        stderr(&out)
    );
    assert_eq!(
        stdout(&out),
        format!(
            "repaired 1 brick(s) in {} (no-key: structural repair only; authenticity not verified)\n",
            case.display()
        )
    );
    assert_eq!(fs::read(&case).unwrap(), original);
    assert_no_temp_files(dir.path());
    expect_verify_ok(&[
        "verify",
        case.to_str().unwrap(),
        "--plaintext",
        "--threads",
        "2",
    ]);

    // 2. Parity brick missing alone.
    let case = dir.unique("parity-missing.pakt");
    let mut bytes = original.clone();
    wipe_brick(&mut bytes, &parsed, parity_start + 1);
    fs::write(&case, &bytes).unwrap();
    let out = run(&[
        "repair",
        case.to_str().unwrap(),
        "--missing",
        &(parity_start + 1).to_string(),
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(
        stdout(&out),
        format!(
            "repaired 1 brick(s) in {} (no-key: structural repair only; authenticity not verified)\n",
            case.display()
        )
    );
    assert_eq!(fs::read(&case).unwrap(), original);

    // 3. Mixed multiple missing bricks in one stripe (order in CLI arbitrary).
    let case = dir.unique("mixed-missing.pakt");
    let mut bytes = original.clone();
    wipe_brick(&mut bytes, &parsed, data_start);
    wipe_brick(&mut bytes, &parsed, parity_start);
    fs::write(&case, &bytes).unwrap();
    let out = run(&[
        "repair",
        case.to_str().unwrap(),
        "--missing",
        &parity_start.to_string(),
        "--missing",
        &data_start.to_string(),
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(
        stdout(&out),
        format!(
            "repaired 2 brick(s) in {} (no-key: structural repair only; authenticity not verified)\n",
            case.display()
        )
    );
    assert_eq!(fs::read(&case).unwrap(), original);

    // 4. Wrong --missing list leaves an unlisted damaged brick: E_MERKLE, unchanged.
    let wrong = dir.unique("wrong-missing.pakt");
    let mut bytes = original.clone();
    flip_payload(&mut bytes, &parsed, data_start);
    wipe_brick(&mut bytes, &parsed, data_start + 1);
    fs::write(&wrong, &bytes).unwrap();
    let wrong_bytes = fs::read(&wrong).unwrap();
    run_expect_code(
        &[
            "repair",
            wrong.to_str().unwrap(),
            "--missing",
            &(data_start + 1).to_string(),
        ],
        18,
        "E_MERKLE",
    );
    assert_eq!(fs::read(&wrong).unwrap(), wrong_bytes);
    assert_no_temp_files(dir.path());

    // 5. More missing bricks than r in a stripe: E_FORMAT, unchanged.
    let over = dir.unique("over-r.pakt");
    let mut bytes = original.clone();
    wipe_brick(&mut bytes, &parsed, data_start);
    wipe_brick(&mut bytes, &parsed, data_start + 1);
    wipe_brick(&mut bytes, &parsed, parity_start);
    fs::write(&over, &bytes).unwrap();
    let over_bytes = fs::read(&over).unwrap();
    run_expect_code(
        &[
            "repair",
            over.to_str().unwrap(),
            "--missing",
            &data_start.to_string(),
            "--missing",
            &(data_start + 1).to_string(),
            "--missing",
            &parity_start.to_string(),
        ],
        1,
        "E_FORMAT",
    );
    assert_eq!(fs::read(&over).unwrap(), over_bytes);

    // 5b. Unlisted brick header corruption is structural, not repaired:
    // E_BRICK_HEADER, unchanged.
    let bad_header = dir.unique("unlisted-header.pakt");
    let mut bytes = original.clone();
    flip_header(&mut bytes, &parsed, data_start);
    wipe_brick(&mut bytes, &parsed, data_start + 1);
    fs::write(&bad_header, &bytes).unwrap();
    let bad_header_bytes = fs::read(&bad_header).unwrap();
    run_expect_code(
        &[
            "repair",
            bad_header.to_str().unwrap(),
            "--missing",
            &(data_start + 1).to_string(),
        ],
        12,
        "E_BRICK_HEADER",
    );
    assert_eq!(fs::read(&bad_header).unwrap(), bad_header_bytes);

    // 6. Argument errors: manifest brick, duplicate (numeric), non-numeric,
    // out-of-range, missing list absent, unknown options, extra positional.
    let manifest = parsed.sb.manifest_brick;
    let cases: Vec<(Vec<String>, &str)> = vec![
        (
            vec![
                "repair".into(),
                archive_s.clone(),
                "--missing".into(),
                manifest.to_string(),
            ],
            "E_ARG",
        ),
        (
            vec![
                "repair".into(),
                archive_s.clone(),
                "--missing".into(),
                data_start.to_string(),
                "--missing".into(),
                format!("0{}", data_start),
            ],
            "E_ARG",
        ),
        (
            vec![
                "repair".into(),
                archive_s.clone(),
                "--missing".into(),
                "x".into(),
            ],
            "E_ARG",
        ),
        (
            vec![
                "repair".into(),
                archive_s.clone(),
                "--missing".into(),
                "999999".into(),
            ],
            "E_ARG",
        ),
        (vec!["repair".into(), archive_s.clone()], "E_ARG"),
        (
            vec![
                "repair".into(),
                archive_s.clone(),
                "--missing".into(),
                data_start.to_string(),
                "--dry-run".into(),
            ],
            "E_ARG",
        ),
        (
            vec![
                "repair".into(),
                archive_s.clone(),
                "--missing".into(),
                data_start.to_string(),
                "--threads".into(),
                "2".into(),
            ],
            "E_ARG",
        ),
        (
            vec![
                "repair".into(),
                archive_s.clone(),
                "--missing".into(),
                data_start.to_string(),
                "-o".into(),
                "out.pakt".into(),
            ],
            "E_ARG",
        ),
        (
            vec![
                "repair".into(),
                archive_s.clone(),
                "--missing".into(),
                data_start.to_string(),
                "extra".into(),
            ],
            "E_ARG",
        ),
    ];
    for (args, name) in cases {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        run_expect_code(&refs, 2, name);
    }
    assert_eq!(fs::read(&archive).unwrap(), original);

    // 7. Non-FEC archive, directory path, and --help.
    let non_fec = make_archive(dir.path(), "plain", 4, &["--plaintext"]);
    let non_fec_bytes = fs::read(&non_fec).unwrap();
    run_expect_code(
        &["repair", non_fec.to_str().unwrap(), "--missing", "0"],
        2,
        "E_ARG",
    );
    assert_eq!(fs::read(&non_fec).unwrap(), non_fec_bytes);
    run_expect_code(
        &["repair", dir.path().to_str().unwrap(), "--missing", "0"],
        2,
        "E_ARG",
    );
    let help = run(&["repair", "--help"]);
    assert!(help.status.success(), "stderr: {}", stderr(&help));
    assert!(
        stdout(&help).contains("pakt repair ARCHIVE (--missing IDX"),
        "{}",
        stdout(&help)
    );
    assert_no_temp_files(dir.path());
}

#[test]
fn repair_no_key_signed_archive_checks_signature_first() {
    let dir = TestDir::new("no-key-signed");
    let archive = make_archive(dir.path(), "base", 4, &["--plaintext", "--fec=4,2"]);
    let key = sign_keygen(dir.path());
    let signed = sign_archive(dir.path(), &archive, "signed.pakt", &key);
    let signed_bytes = fs::read(&signed).unwrap();
    let parsed = parse_archive(&signed_bytes);
    let data_start = parsed.fec.entries[0].data_start_brick;

    let good = dir.unique("good.pakt");
    let mut bytes = signed_bytes.clone();
    wipe_brick(&mut bytes, &parsed, data_start);
    fs::write(&good, &bytes).unwrap();
    let out = run(&[
        "repair",
        good.to_str().unwrap(),
        "--missing",
        &data_start.to_string(),
    ]);
    assert!(
        out.status.success(),
        "stdout={}\nstderr={}",
        stdout(&out),
        stderr(&out)
    );
    assert_eq!(
        stdout(&out),
        format!(
            "repaired 1 brick(s) in {} (no-key: structural repair only; authenticity not verified)\n",
            good.display()
        )
    );
    assert_eq!(fs::read(&good).unwrap(), signed_bytes);
    expect_verify_ok(&["verify", good.to_str().unwrap(), "--plaintext"]);

    let bad = dir.unique("bad-signature.pakt");
    let mut bytes = signed_bytes.clone();
    wipe_brick(&mut bytes, &parsed, data_start);
    let sig_off = usize::try_from(parsed.sb.signature_offset).unwrap();
    let sig_len = usize::try_from(parsed.sb.signature_len).unwrap();
    bytes[sig_off + sig_len - 1] ^= 0x01;
    fs::write(&bad, &bytes).unwrap();
    let bad_bytes = fs::read(&bad).unwrap();
    run_expect_code(
        &[
            "repair",
            bad.to_str().unwrap(),
            "--missing",
            &data_start.to_string(),
        ],
        22,
        "E_SIGNATURE",
    );
    assert_eq!(fs::read(&bad).unwrap(), bad_bytes);
    assert_no_temp_files(dir.path());
}

#[test]
fn repair_keyed_locates_and_restores_every_damage_class() {
    let dir = TestDir::new("keyed");
    let archive = make_archive(dir.path(), "base", 4, &["--plaintext", "--fec=4,2"]);
    let original = fs::read(&archive).unwrap();
    let parsed = parse_archive(&original);
    let stripe = &parsed.fec.entries[0];
    let data_start = stripe.data_start_brick;
    let parity_start = stripe.parity_start_brick;

    let mut files = Vec::new();

    // Data payload corruption.
    let p = dir.unique("data-payload.pakt");
    let mut b = original.clone();
    flip_payload(&mut b, &parsed, data_start);
    fs::write(&p, &b).unwrap();
    files.push(p);

    // Data header corruption only.
    let p = dir.unique("data-header.pakt");
    let mut b = original.clone();
    flip_header(&mut b, &parsed, data_start + 1);
    fs::write(&p, &b).unwrap();
    files.push(p);

    // Parity payload corruption.
    let p = dir.unique("parity-payload.pakt");
    let mut b = original.clone();
    flip_payload(&mut b, &parsed, parity_start);
    fs::write(&p, &b).unwrap();
    files.push(p);

    // Parity header corruption only.
    let p = dir.unique("parity-header.pakt");
    let mut b = original.clone();
    flip_header(&mut b, &parsed, parity_start + 1);
    fs::write(&p, &b).unwrap();
    files.push(p);

    // Same parity brick header + payload both damaged counts as one repaired brick.
    let p = dir.unique("parity-both.pakt");
    let mut b = original.clone();
    flip_header(&mut b, &parsed, parity_start);
    flip_payload(&mut b, &parsed, parity_start);
    fs::write(&p, &b).unwrap();
    files.push(p);

    // Mixed: two data payload erasures + one parity header corruption.
    let p = dir.unique("mixed.pakt");
    let mut b = original.clone();
    flip_payload(&mut b, &parsed, data_start);
    flip_header(&mut b, &parsed, data_start);
    flip_payload(&mut b, &parsed, data_start + 2);
    flip_header(&mut b, &parsed, parity_start);
    fs::write(&p, &b).unwrap();
    files.push(p);

    // Data header corruption + parity payload corruption: parity_mac fails
    // with e=0, parity is recomputed, data header is rebuilt.
    let p = dir.unique("header-plus-parity-payload.pakt");
    let mut b = original.clone();
    flip_header(&mut b, &parsed, data_start + 3);
    flip_payload(&mut b, &parsed, parity_start);
    fs::write(&p, &b).unwrap();
    files.push(p);

    let expected_counts = [1usize, 1, 1, 1, 1, 3, 2];
    for (expected_n, path) in expected_counts.iter().zip(files.iter()) {
        let out = run(&["repair", path.to_str().unwrap(), "--plaintext"]);
        assert!(
            out.status.success(),
            "repair failed for {}: stdout={}\nstderr={}",
            path.display(),
            stdout(&out),
            stderr(&out)
        );
        assert_eq!(
            stdout(&out),
            format!(
                "repaired {expected_n} brick(s) in {} (keyed; archive verified)\n",
                path.display()
            )
        );
        assert_eq!(
            fs::read(path).unwrap(),
            original,
            "bytes differ for {}",
            path.display()
        );
        assert_no_temp_files(dir.path());
        expect_verify_ok(&["verify", path.to_str().unwrap(), "--plaintext"]);
    }

    // Signed archive: keyed repair restores exact original signed bytes.
    let key = sign_keygen(dir.path());
    let signed = sign_archive(dir.path(), &archive, "signed.pakt", &key);
    let signed_bytes = fs::read(&signed).unwrap();
    let signed_parsed = parse_archive(&signed_bytes);
    let sd = signed_parsed.fec.entries[0].data_start_brick;
    let sp = signed_parsed.fec.entries[0].parity_start_brick;
    let signed_bad = dir.unique("signed-damaged.pakt");
    let mut bytes = signed_bytes.clone();
    flip_payload(&mut bytes, &signed_parsed, sd);
    flip_header(&mut bytes, &signed_parsed, sp);
    fs::write(&signed_bad, &bytes).unwrap();
    let out = run(&["repair", signed_bad.to_str().unwrap(), "--plaintext"]);
    assert!(
        out.status.success(),
        "stdout={}\nstderr={}",
        stdout(&out),
        stderr(&out)
    );
    assert_eq!(
        stdout(&out),
        format!(
            "repaired 2 brick(s) in {} (keyed; archive verified)\n",
            signed_bad.display()
        )
    );
    assert_eq!(fs::read(&signed_bad).unwrap(), signed_bytes);
    expect_verify_ok(&["verify", signed_bad.to_str().unwrap(), "--plaintext"]);
    assert_no_temp_files(dir.path());
}

#[test]
fn repair_keyed_failure_mapping_preserves_original() {
    let dir = TestDir::new("keyed-fail");
    let archive = make_archive(dir.path(), "base", 4, &["--plaintext", "--fec=4,2"]);
    let original = fs::read(&archive).unwrap();
    let parsed = parse_archive(&original);
    let stripe = &parsed.fec.entries[0];
    let data_start = stripe.data_start_brick;
    let parity_start = stripe.parity_start_brick;

    // More than r damaged data payloads -> E_FORMAT.
    let over = dir.unique("over.pakt");
    let mut b = original.clone();
    flip_payload(&mut b, &parsed, data_start);
    flip_payload(&mut b, &parsed, data_start + 1);
    flip_payload(&mut b, &parsed, data_start + 2);
    fs::write(&over, &b).unwrap();
    let over_bytes = fs::read(&over).unwrap();
    run_expect_code(
        &["repair", over.to_str().unwrap(), "--plaintext"],
        1,
        "E_FORMAT",
    );
    assert_eq!(fs::read(&over).unwrap(), over_bytes);
    assert_no_temp_files(dir.path());

    // Data erasure + parity_mac failure -> E_BRICK_AUTH.
    let mac_fail = dir.unique("mac-fail.pakt");
    let mut b = original.clone();
    flip_payload(&mut b, &parsed, data_start);
    flip_payload(&mut b, &parsed, parity_start);
    fs::write(&mac_fail, &b).unwrap();
    let mac_bytes = fs::read(&mac_fail).unwrap();
    run_expect_code(
        &["repair", mac_fail.to_str().unwrap(), "--plaintext"],
        13,
        "E_BRICK_AUTH",
    );
    assert_eq!(fs::read(&mac_fail).unwrap(), mac_bytes);
    assert_no_temp_files(dir.path());

    // Keyed mode forbids --missing.
    run_expect_code(
        &[
            "repair",
            over.to_str().unwrap(),
            "--plaintext",
            "--missing",
            &data_start.to_string(),
        ],
        2,
        "E_ARG",
    );
    assert_eq!(fs::read(&over).unwrap(), over_bytes);

    // PAKT_PASSWORD does not turn an argument-less invocation into keyed mode.
    let out = run_env(
        &["repair", over.to_str().unwrap()],
        &[("PAKT_PASSWORD", "pw")],
    );
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(stderr(&out).contains("E_ARG"), "{}", stderr(&out));

    // FEC table byte corruption -> hash mismatch before any write.
    let hash_bad = dir.unique("table-hash.pakt");
    let mut b = original.clone();
    let fec_off = usize::try_from(parsed.sb.fec_table_offset).unwrap();
    b[fec_off + 4] ^= 0x01;
    fs::write(&hash_bad, &b).unwrap();
    let hash_bytes = fs::read(&hash_bad).unwrap();
    run_expect_code(
        &["repair", hash_bad.to_str().unwrap(), "--plaintext"],
        10,
        "E_HASH_MISMATCH",
    );
    assert_eq!(fs::read(&hash_bad).unwrap(), hash_bytes);

    // Signed archive: corrupt signature -> E_SIGNATURE before repair.
    let key = sign_keygen(dir.path());
    let signed = sign_archive(dir.path(), &archive, "signed.pakt", &key);
    let signed_bytes = fs::read(&signed).unwrap();
    let signed_parsed = parse_archive(&signed_bytes);
    let sig_off = usize::try_from(signed_parsed.sb.signature_offset).unwrap();
    let sig_len = usize::try_from(signed_parsed.sb.signature_len).unwrap();
    let sig_bad = dir.unique("sig-bad.pakt");
    let mut b = signed_bytes.clone();
    b[sig_off + sig_len - 1] ^= 0x01;
    flip_payload(
        &mut b,
        &signed_parsed,
        signed_parsed.fec.entries[0].data_start_brick,
    );
    fs::write(&sig_bad, &b).unwrap();
    let sig_bytes = fs::read(&sig_bad).unwrap();
    run_expect_code(
        &["repair", sig_bad.to_str().unwrap(), "--plaintext"],
        22,
        "E_SIGNATURE",
    );
    assert_eq!(fs::read(&sig_bad).unwrap(), sig_bytes);

    // Read-only target: I/O exit 2, original bytes unchanged, no temp files.
    let readonly = dir.unique("readonly.pakt");
    let mut b = original.clone();
    flip_payload(&mut b, &parsed, data_start);
    fs::write(&readonly, &b).unwrap();
    let readonly_bytes = fs::read(&readonly).unwrap();
    let mut permissions = fs::metadata(&readonly).unwrap().permissions();
    permissions.set_readonly(true);
    fs::set_permissions(&readonly, permissions).unwrap();
    let out = run(&["repair", readonly.to_str().unwrap(), "--plaintext"]);
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(!stderr(&out).contains("E_"), "{}", stderr(&out));
    assert_eq!(fs::read(&readonly).unwrap(), readonly_bytes);
    assert_no_temp_files(dir.path());
    #[cfg(windows)]
    clear_windows_readonly(&readonly);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&readonly, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

#[test]
fn repair_keyed_password_and_unlock_errors() {
    let dir = TestDir::new("password");
    let archive = make_archive(dir.path(), "pw", 4, &["-p", "repair-password", "--fec=4,2"]);
    let original = fs::read(&archive).unwrap();
    let parsed = parse_archive(&original);
    let data_start = parsed.fec.entries[0].data_start_brick;
    let damaged = dir.unique("pw-damaged.pakt");
    let mut b = original.clone();
    flip_payload(&mut b, &parsed, data_start);
    fs::write(&damaged, &b).unwrap();
    let damaged_bytes = fs::read(&damaged).unwrap();

    run_expect_code(
        &["repair", damaged.to_str().unwrap(), "-p", "wrong-password"],
        9,
        "E_UNLOCK_FAILED",
    );
    assert_eq!(fs::read(&damaged).unwrap(), damaged_bytes);
    assert_no_temp_files(dir.path());

    let out = run(&["repair", damaged.to_str().unwrap(), "-p", "repair-password"]);
    assert!(
        out.status.success(),
        "stdout={}\nstderr={}",
        stdout(&out),
        stderr(&out)
    );
    assert_eq!(
        stdout(&out),
        format!(
            "repaired 1 brick(s) in {} (keyed; archive verified)\n",
            damaged.display()
        )
    );
    assert_eq!(fs::read(&damaged).unwrap(), original);
    expect_verify_ok(&["verify", damaged.to_str().unwrap(), "-p", "repair-password"]);
    assert_no_temp_files(dir.path());
}

#[test]
fn repair_multiple_stripes_and_uncovered_tail() {
    let dir = TestDir::new("multi");
    let archive = make_archive(dir.path(), "multi", 9, &["--plaintext", "--fec=4,2"]);
    let original = fs::read(&archive).unwrap();
    let parsed = parse_archive(&original);
    assert_eq!(parsed.fec.entries.len(), 2, "two stripes expected");
    let s0 = &parsed.fec.entries[0];
    let s1 = &parsed.fec.entries[1];

    // Keyed: data payload corruption in each of the two stripes.
    let keyed = dir.unique("multi-keyed.pakt");
    let mut b = original.clone();
    flip_payload(&mut b, &parsed, s0.data_start_brick + 1);
    flip_payload(&mut b, &parsed, s1.data_start_brick + 3);
    fs::write(&keyed, &b).unwrap();
    let out = run(&["repair", keyed.to_str().unwrap(), "--plaintext"]);
    assert!(
        out.status.success(),
        "stdout={}\nstderr={}",
        stdout(&out),
        stderr(&out)
    );
    assert_eq!(
        stdout(&out),
        format!(
            "repaired 2 brick(s) in {} (keyed; archive verified)\n",
            keyed.display()
        )
    );
    assert_eq!(fs::read(&keyed).unwrap(), original);
    expect_verify_ok(&["verify", keyed.to_str().unwrap(), "--plaintext"]);

    // No-key: one data missing in stripe 0 and one parity missing in stripe 1.
    let no_key = dir.unique("multi-no-key.pakt");
    let mut b = original.clone();
    wipe_brick(&mut b, &parsed, s0.data_start_brick);
    wipe_brick(&mut b, &parsed, s1.parity_start_brick + 1);
    fs::write(&no_key, &b).unwrap();
    let out = run(&[
        "repair",
        no_key.to_str().unwrap(),
        "--missing",
        &s0.data_start_brick.to_string(),
        "--missing",
        &(s1.parity_start_brick + 1).to_string(),
    ]);
    assert!(
        out.status.success(),
        "stdout={}\nstderr={}",
        stdout(&out),
        stderr(&out)
    );
    assert_eq!(
        stdout(&out),
        format!(
            "repaired 2 brick(s) in {} (no-key: structural repair only; authenticity not verified)\n",
            no_key.display()
        )
    );
    assert_eq!(fs::read(&no_key).unwrap(), original);

    // The uncovered tail data brick is not part of any FEC stripe.
    let tail_brick = s1.data_start_brick + u64::from(s1.data_count);
    assert!(tail_brick < parsed.sb.manifest_brick);
    let before = fs::read(&archive).unwrap();
    run_expect_code(
        &[
            "repair",
            archive.to_str().unwrap(),
            "--missing",
            &tail_brick.to_string(),
        ],
        2,
        "E_ARG",
    );
    run_expect_code(
        &[
            "repair",
            archive.to_str().unwrap(),
            "--missing",
            &parsed.sb.manifest_brick.to_string(),
        ],
        2,
        "E_ARG",
    );
    assert_eq!(fs::read(&archive).unwrap(), before);
    assert_no_temp_files(dir.path());
}

#[cfg(unix)]
#[test]
fn repair_keyed_preserves_unix_permissions_and_rejects_symlink_archive() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let dir = TestDir::new("unix");
    let archive = make_archive(dir.path(), "base", 4, &["--plaintext", "--fec=4,2"]);
    let original = fs::read(&archive).unwrap();
    let parsed = parse_archive(&original);
    let data_start = parsed.fec.entries[0].data_start_brick;
    let damaged = dir.unique("damaged.pakt");
    let mut b = original.clone();
    flip_payload(&mut b, &parsed, data_start);
    fs::write(&damaged, &b).unwrap();
    fs::set_permissions(&damaged, fs::Permissions::from_mode(0o640)).unwrap();
    let out = run(&["repair", damaged.to_str().unwrap(), "--plaintext"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(fs::read(&damaged).unwrap(), original);
    let mode = fs::metadata(&damaged).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o640);

    let link = dir.unique("link.pakt");
    symlink(&archive, &link).unwrap();
    run_expect_code(
        &[
            "repair",
            link.to_str().unwrap(),
            "--missing",
            &data_start.to_string(),
        ],
        2,
        "E_ARG",
    );
    assert_eq!(fs::read(&archive).unwrap(), original);
    assert_no_temp_files(dir.path());
}
