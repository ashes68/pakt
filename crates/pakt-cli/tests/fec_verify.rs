use pakt_crypto::hash::blake3_hash;
use pakt_spec::brick::BRICK_FLAG_PARITY;
use pakt_spec::directory::DirectoryEntry;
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
            "pakt-fec-verify-test-{tag}-{}-{nanos}",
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

struct ParsedFec {
    sb: Superblock,
    directory: Vec<DirectoryEntry>,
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
    ParsedFec { sb, directory }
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

fn make_archive(dir: &Path, name: &str, extra_pack_args: &[&str]) -> PathBuf {
    let input = dir.join(format!("{name}-input"));
    write_zero_files(&input, 4, 4 * 1024 * 1024);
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

fn sign_keygen(dir: &Path) -> (PathBuf, String) {
    let secret = dir.join("sign.key");
    let fp_file = dir.join("sign.fingerprint");
    let out = run(&[
        "sign-keygen",
        "--secret-out",
        secret.to_str().unwrap(),
        "--fingerprint-out",
        fp_file.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let fp = stdout(&out).trim().to_string();
    assert_eq!(fp.len(), 64, "{fp}");
    (secret, fp)
}

#[test]
fn fec_cli_read_paths_threads_signature_and_password_positive() {
    let dir = TestDir::new("positive");
    let archive = make_archive(dir.path(), "plain", &["--plaintext", "--fec=4,2"]);
    let archive_s = archive.to_str().unwrap();

    for threads in ["1", "2", "4"] {
        let verify = run(&["verify", archive_s, "--plaintext", "--threads", threads]);
        assert!(
            verify.status.success(),
            "verify --threads {threads}: {}",
            stderr(&verify)
        );
        assert!(stdout(&verify).contains("OK"), "{}", stdout(&verify));
    }

    let list = run(&["list", archive_s, "--plaintext", "--threads", "2"]);
    assert!(list.status.success(), "stderr: {}", stderr(&list));
    let listed = stdout(&list);
    for i in 0..4 {
        assert!(listed.contains(&format!("f{i:02}.bin")), "{listed}");
    }

    let extract_dir = dir.path().join("extract-all");
    let extract = run(&[
        "extract",
        archive_s,
        "-C",
        extract_dir.to_str().unwrap(),
        "--plaintext",
        "--threads",
        "2",
    ]);
    assert!(extract.status.success(), "stderr: {}", stderr(&extract));
    let all_dir = extract_dir.join("plain-input");
    for i in 0..4 {
        let data = fs::read(all_dir.join(format!("f{i:02}.bin"))).unwrap();
        assert_eq!(data.len(), 4 * 1024 * 1024);
        assert!(data.iter().all(|&b| b == 0));
    }
    assert_no_temp_files(&extract_dir);
    assert_no_temp_files(dir.path());

    let member_dir = dir.path().join("extract-member");
    let member = run(&[
        "extract",
        archive_s,
        "-C",
        member_dir.to_str().unwrap(),
        "plain-input/f01.bin",
        "--plaintext",
    ]);
    assert!(member.status.success(), "stderr: {}", stderr(&member));
    assert_eq!(
        fs::read(member_dir.join("plain-input").join("f01.bin"))
            .unwrap()
            .len(),
        4 * 1024 * 1024
    );
    assert!(!member_dir.join("plain-input").join("f00.bin").exists());

    let (key_out, fp) = sign_keygen(dir.path());
    let key_s = key_out.to_str().unwrap();

    let signed = dir.path().join("signed.pakt");
    let sign = run(&[
        "sign",
        archive_s,
        "-o",
        signed.to_str().unwrap(),
        "--plaintext",
        "--sign-key",
        key_s,
    ]);
    assert!(sign.status.success(), "stderr: {}", stderr(&sign));
    let signed_s = signed.to_str().unwrap();

    let verify_signed = run(&["verify", signed_s, "--plaintext", "--threads", "2"]);
    assert!(
        verify_signed.status.success(),
        "stderr: {}",
        stderr(&verify_signed)
    );
    let signed_out = stdout(&verify_signed);
    assert!(
        signed_out.contains(&format!("key_fingerprint: {fp}\n")),
        "{signed_out}"
    );
    assert!(signed_out.contains("signature_trusted: false\n"));

    let trusted = run(&[
        "verify",
        signed_s,
        "--plaintext",
        "--trust",
        &fp,
        "--threads",
        "2",
    ]);
    assert!(trusted.status.success(), "stderr: {}", stderr(&trusted));
    assert!(
        stdout(&trusted).contains("signature_trusted: true\n"),
        "{}",
        stdout(&trusted)
    );
    let list_signed = run(&["list", signed_s, "--plaintext", "--threads", "2"]);
    assert!(
        list_signed.status.success(),
        "stderr: {}",
        stderr(&list_signed)
    );

    let resigned = dir.path().join("resigned.pakt");
    let resign = run(&[
        "sign",
        signed_s,
        "-o",
        resigned.to_str().unwrap(),
        "--plaintext",
        "--sign-key",
        key_s,
    ]);
    assert!(resign.status.success(), "stderr: {}", stderr(&resign));
    let verify_resigned = run(&[
        "verify",
        resigned.to_str().unwrap(),
        "--plaintext",
        "--trust",
        &fp,
    ]);
    assert!(
        verify_resigned.status.success(),
        "stderr: {}",
        stderr(&verify_resigned)
    );
    assert!(
        stdout(&verify_resigned).contains("signature_trusted: true\n"),
        "{}",
        stdout(&verify_resigned)
    );
    let parsed_signed = parse_archive(&fs::read(signed).unwrap());
    let parsed_resigned = parse_archive(&fs::read(&resigned).unwrap());
    assert_eq!(
        parsed_signed.sb.fec_table_hash,
        parsed_resigned.sb.fec_table_hash
    );
    assert_eq!(
        parsed_signed.sb.fec_table_len,
        parsed_resigned.sb.fec_table_len
    );
    assert_eq!(parsed_signed.directory, parsed_resigned.directory);

    let password = make_archive(
        dir.path(),
        "password",
        &["-p", "pakt-fec-password", "--fec=4,2"],
    );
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
    run_expect_code(
        &["verify", password.to_str().unwrap(), "-p", "wrong-password"],
        9,
        "E_UNLOCK_FAILED",
    );
    let password_signed = dir.path().join("password-signed.pakt");
    let sign_password = run(&[
        "sign",
        password.to_str().unwrap(),
        "-o",
        password_signed.to_str().unwrap(),
        "-p",
        "pakt-fec-password",
        "--sign-key",
        key_s,
    ]);
    assert!(
        sign_password.status.success(),
        "stderr: {}",
        stderr(&sign_password)
    );
    let verify_password_signed = run(&[
        "verify",
        password_signed.to_str().unwrap(),
        "-p",
        "pakt-fec-password",
        "--trust",
        &fp,
        "--threads",
        "2",
    ]);
    assert!(
        verify_password_signed.status.success(),
        "stderr: {}",
        stderr(&verify_password_signed)
    );
    assert!(
        stdout(&verify_password_signed).contains("signature_trusted: true\n"),
        "{}",
        stdout(&verify_password_signed)
    );
}

#[test]
fn fec_cli_tamper_reports_frozen_error_codes_without_outputs() {
    let dir = TestDir::new("tamper");
    let archive = make_archive(dir.path(), "base", &["--plaintext", "--fec=4,2"]);
    let original = fs::read(&archive).unwrap();
    let parsed = parse_archive(&original);
    let data_index = parsed
        .directory
        .iter()
        .position(|e| e.flags & BRICK_FLAG_PARITY == 0)
        .expect("data brick");
    let parity_index = parsed
        .directory
        .iter()
        .position(|e| e.flags & BRICK_FLAG_PARITY != 0)
        .expect("parity brick");
    let data_entry = parsed.directory[data_index];
    let parity_entry = parsed.directory[parity_index];

    let (key_out, _fp) = sign_keygen(dir.path());
    let key_s = key_out.to_str().unwrap();

    let parity_payload_path = dir.path().join("parity-payload.pakt");
    let mut parity_payload = original.clone();
    let flip =
        usize::try_from(parity_entry.brick_offset).unwrap() + 16 + parity_entry.stored_len as usize
            - 1;
    parity_payload[flip] ^= 0x5A;
    fs::write(&parity_payload_path, &parity_payload).unwrap();
    let pp = parity_payload_path.to_str().unwrap();
    run_expect_code(&["verify", pp, "--plaintext"], 13, "E_BRICK_AUTH");
    run_expect_code(&["list", pp, "--plaintext"], 13, "E_BRICK_AUTH");
    let out_dir = dir.path().join("tampered-extract");
    run_expect_code(
        &[
            "extract",
            pp,
            "-C",
            out_dir.to_str().unwrap(),
            "--plaintext",
        ],
        13,
        "E_BRICK_AUTH",
    );
    assert!(!out_dir.exists(), "extract created output before failing");
    let signed_out = dir.path().join("tampered-signed.pakt");
    run_expect_code(
        &[
            "sign",
            pp,
            "-o",
            signed_out.to_str().unwrap(),
            "--plaintext",
            "--sign-key",
            key_s,
        ],
        13,
        "E_BRICK_AUTH",
    );
    assert!(!signed_out.exists(), "sign created output before failing");

    let parity_header_path = dir.path().join("parity-header.pakt");
    let mut parity_header = original.clone();
    let header_flip = usize::try_from(parity_entry.brick_offset).unwrap() + 8;
    parity_header[header_flip] ^= 0x01;
    fs::write(&parity_header_path, &parity_header).unwrap();
    run_expect_code(
        &[
            "verify",
            parity_header_path.to_str().unwrap(),
            "--plaintext",
        ],
        12,
        "E_BRICK_HEADER",
    );

    let fec_table_path = dir.path().join("fec-table.pakt");
    let mut fec_table = original.clone();
    let table_off = usize::try_from(parsed.sb.fec_table_offset).unwrap();
    fec_table[table_off + 4] ^= 0x01;
    fs::write(&fec_table_path, &fec_table).unwrap();
    run_expect_code(
        &["verify", fec_table_path.to_str().unwrap(), "--plaintext"],
        10,
        "E_HASH_MISMATCH",
    );

    let data_payload_path = dir.path().join("data-payload.pakt");
    let mut data_payload = original.clone();
    let data_flip =
        usize::try_from(data_entry.brick_offset).unwrap() + 16 + data_entry.stored_len as usize - 1;
    data_payload[data_flip] ^= 0x01;
    fs::write(&data_payload_path, &data_payload).unwrap();
    run_expect_code(
        &["verify", data_payload_path.to_str().unwrap(), "--plaintext"],
        13,
        "E_BRICK_AUTH",
    );

    run_expect_code(
        &["verify", pp, "--plaintext", "--threads", "4"],
        13,
        "E_BRICK_AUTH",
    );

    assert_no_temp_files(dir.path());
}
