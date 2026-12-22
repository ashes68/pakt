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
            "pakt-cli-test-{tag}-{}-{nanos}",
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

fn run(args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(pakt_bin());
    cmd.args(args);
    for (k, _) in env {
        cmd.env_remove(k);
    }
    // Default: clear PAKT_PASSWORD so host env cannot leak into tests.
    if !env.iter().any(|(k, _)| *k == "PAKT_PASSWORD") {
        cmd.env_remove("PAKT_PASSWORD");
    }
    for (k, v) in env {
        cmd.env(k, v);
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

#[test]
fn cli_plaintext_pack_inspect_verify_extract() {
    let dir = TestDir::new("plain");
    let input = dir.path().join("hello.txt");
    fs::write(&input, b"hello, pakt!").unwrap();
    let archive = dir.path().join("out.pakt");
    let archive_s = archive.to_str().unwrap();
    let input_s = input.to_str().unwrap();

    let out = run(&["pack", "-o", archive_s, "--plaintext", input_s], &[]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(archive.exists());

    let out = run(&["inspect", archive_s], &[]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("total_bricks: 2"), "{text}");
    assert!(text.contains("manifest_brick: 1"), "{text}");
    assert!(text.contains("used_mirror: false"), "{text}");
    assert!(text.contains("warning: unauthenticated"), "{text}");
    let root = text
        .lines()
        .find_map(|line| line.strip_prefix("merkle_root: "))
        .expect("merkle_root line")
        .to_string();
    assert_eq!(root.len(), 64);
    assert!(!text.contains("prev_superblock:"), "{text}");

    let out = run(&["inspect", archive_s, "--all-fields"], &[]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let all = stdout(&out);
    for field in [
        "magic: PAKTARCH",
        "format_version: 1",
        "suite_id: 1",
        "flags: 0x8",
        "total_bricks: 2",
        "manifest_brick: 1",
        "manifest_brick_count: 1",
        "pad_unit: 4096",
        "prev_superblock: 0",
        "generation: 1",
        "key_slot_count: 1",
        "reserved1: 0",
        "max_decoder_mem_kib: 24576",
        "max_frame_raw: 8388608",
        "fec_table_offset: 0",
        "fec_table_len: 0",
        "signature_offset: 0",
        "signature_len: 0",
        "brick_dir_hash: ",
        "fec_table_hash: 0000000000000000000000000000000000000000000000000000000000000000",
        "key_slots_hash: ",
        "sb_mac: ",
        "reserved: all_zero (232 bytes)",
        "trailer_magic: PAKTSB01",
    ] {
        assert!(all.contains(field), "missing {field} in:\n{all}");
    }
    assert_eq!(all.matches("generation: ").count(), 1, "{all}");
    assert_eq!(all.matches("merkle_root: ").count(), 1, "{all}");
    assert_eq!(all.matches("total_bricks: ").count(), 1, "{all}");

    let out = run(
        &["verify", archive_s, "--plaintext", "--expect-root", &root],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("OK"));
    assert!(stdout(&out).contains("used_mirror: false"));

    let zeros = "0".repeat(64);
    let out = run(
        &["verify", archive_s, "--plaintext", "--expect-root", &zeros],
        &[],
    );
    assert_eq!(out.status.code(), Some(18));
    assert!(stderr(&out).contains("E_MERKLE"), "{}", stderr(&out));

    let out_dir = dir.path().join("outdir");
    let out_dir_s = out_dir.to_str().unwrap();
    let out = run(&["extract", archive_s, "-C", out_dir_s, "--plaintext"], &[]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(
        fs::read(out_dir.join("hello.txt")).unwrap(),
        b"hello, pakt!"
    );
    assert_no_temp_files(&out_dir);
    assert_no_temp_files(dir.path());
}

#[test]
fn cli_empty_file_roundtrip() {
    let dir = TestDir::new("empty");
    let input = dir.path().join("empty.bin");
    fs::write(&input, b"").unwrap();
    let archive = dir.path().join("empty.pakt");
    let out = run(
        &[
            "pack",
            "-o",
            archive.to_str().unwrap(),
            "--plaintext",
            input.to_str().unwrap(),
        ],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let out = run(&["verify", archive.to_str().unwrap(), "--plaintext"], &[]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let out_dir = dir.path().join("out");
    let out = run(
        &[
            "extract",
            archive.to_str().unwrap(),
            "-C",
            out_dir.to_str().unwrap(),
            "--plaintext",
        ],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(fs::read(out_dir.join("empty.bin")).unwrap(), b"");
    assert_no_temp_files(&out_dir);
}

#[test]
fn cli_password_modes_wrong_password_and_overwrite_refusal() {
    let dir = TestDir::new("pw");
    let input = dir.path().join("secret.txt");
    fs::write(&input, b"top secret payload").unwrap();
    let archive = dir.path().join("secret.pakt");
    let archive_s = archive.to_str().unwrap();
    let input_s = input.to_str().unwrap();

    let out = run(&["pack", "-o", archive_s, "-p", "secret123", input_s], &[]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let original = fs::read(&archive).unwrap();

    let pw_file = dir.path().join("pw.txt");
    fs::write(&pw_file, b"secret123\r\n").unwrap();
    let out_dir = dir.path().join("out");
    let out = run(
        &[
            "extract",
            archive_s,
            "-C",
            out_dir.to_str().unwrap(),
            "--password-file",
            pw_file.to_str().unwrap(),
        ],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(
        fs::read(out_dir.join("secret.txt")).unwrap(),
        b"top secret payload"
    );

    let out = run(&["verify", archive_s, "-p", "wrong-password"], &[]);
    assert_eq!(out.status.code(), Some(9), "stderr: {}", stderr(&out));
    assert!(stderr(&out).contains("E_UNLOCK_FAILED"), "{}", stderr(&out));

    let out = run(&["verify", archive_s, "-p", "secret123"], &[]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));

    // Existing destination is refused with E_PATH (19) and left untouched.
    let out = run(&["pack", "-o", archive_s, "--plaintext", input_s], &[]);
    assert_eq!(out.status.code(), Some(19), "stderr: {}", stderr(&out));
    assert_eq!(fs::read(&archive).unwrap(), original);
    assert_no_temp_files(dir.path());

    // PAKT_PASSWORD fallback when no secret flag is given.
    let archive2 = dir.path().join("env.pakt");
    let out = run(
        &["pack", "-o", archive2.to_str().unwrap(), input_s],
        &[("PAKT_PASSWORD", "env-password")],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let out = run(
        &["verify", archive2.to_str().unwrap(), "-p", "env-password"],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
}

#[test]
fn cli_argument_errors_exit_two_without_writing() {
    let dir = TestDir::new("args");
    let input = dir.path().join("a.txt");
    fs::write(&input, b"x").unwrap();
    let archive = dir.path().join("a.pakt");
    let input_s = input.to_str().unwrap();
    let archive_s = archive.to_str().unwrap();

    let cases: Vec<Vec<&str>> = vec![
        vec![],
        vec!["nonsense"],
        vec!["pack", "-o", archive_s, input_s],
        vec!["pack", "-o", archive_s, "--plaintext", "-p", "x", input_s],
        vec!["pack", "-o", archive_s, "-p", "", input_s],
        vec!["inspect"],
        vec!["verify", archive_s, "--plaintext", "--expect-root", "zz"],
    ];
    for args in cases {
        let out = run(&args, &[]);
        assert_eq!(
            out.status.code(),
            Some(2),
            "args={args:?} stderr={}",
            stderr(&out)
        );
        assert!(!archive.exists());
    }
    assert_no_temp_files(dir.path());
}

#[test]
fn cli_multi_file_directory_list_verify_extract_roundtrip() {
    let dir = TestDir::new("multi");
    let top = dir.path().join("top.txt");
    fs::write(&top, b"top").unwrap();
    let tree = dir.path().join("tree");
    fs::create_dir_all(tree.join("empty_dir")).unwrap();
    fs::create_dir_all(tree.join("sub")).unwrap();
    fs::write(tree.join("a.txt"), b"hello").unwrap();
    fs::write(tree.join("b.bin"), [0u8, 1, 2, 3]).unwrap();
    fs::write(tree.join("empty.txt"), b"").unwrap();
    fs::write(tree.join("sub").join("c.bin"), vec![0xABu8; 50]).unwrap();
    let archive = dir.path().join("multi.pakt");
    let archive_s = archive.to_str().unwrap();

    let out = run(
        &[
            "pack",
            "-o",
            archive_s,
            "--plaintext",
            top.to_str().unwrap(),
            tree.to_str().unwrap(),
        ],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));

    let out = run(&["inspect", archive_s], &[]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let inspect = stdout(&out);
    assert!(inspect.contains("total_bricks: 2"), "{inspect}");
    assert!(inspect.contains("manifest_brick: 1"), "{inspect}");

    let out = run(&["list", archive_s, "--plaintext"], &[]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let expected_list = "\
f 3 top.txt
d tree
f 5 tree/a.txt
f 4 tree/b.bin
f 0 tree/empty.txt
d tree/empty_dir
d tree/sub
f 50 tree/sub/c.bin
";
    assert_eq!(stdout(&out), expected_list);

    let out = run(&["verify", archive_s, "--plaintext"], &[]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let verify_text = stdout(&out);
    assert!(verify_text.contains("OK\n"));
    assert!(
        verify_text.contains("file: top.txt (3 bytes)\n"),
        "{verify_text}"
    );
    assert!(verify_text.contains("dir: tree\n"), "{verify_text}");
    assert!(
        verify_text.contains("file: tree/empty.txt (0 bytes)\n"),
        "{verify_text}"
    );
    assert!(
        verify_text.contains("dir: tree/empty_dir\n"),
        "{verify_text}"
    );
    assert!(
        verify_text.contains("file: tree/sub/c.bin (50 bytes)\n"),
        "{verify_text}"
    );

    let out_dir = dir.path().join("out");
    let out = run(
        &[
            "extract",
            archive_s,
            "-C",
            out_dir.to_str().unwrap(),
            "--plaintext",
        ],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(fs::read(out_dir.join("top.txt")).unwrap(), b"top");
    assert_eq!(
        fs::read(out_dir.join("tree").join("a.txt")).unwrap(),
        b"hello"
    );
    assert_eq!(
        fs::read(out_dir.join("tree").join("b.bin")).unwrap(),
        [0u8, 1, 2, 3]
    );
    assert_eq!(
        fs::read(out_dir.join("tree").join("empty.txt")).unwrap(),
        b""
    );
    assert_eq!(
        fs::read(out_dir.join("tree").join("sub").join("c.bin")).unwrap(),
        vec![0xABu8; 50]
    );
    assert!(out_dir.join("tree").join("empty_dir").is_dir());
    assert_no_temp_files(&out_dir);
    assert_no_temp_files(&out_dir.join("tree"));
    assert_no_temp_files(dir.path());
}

#[test]
fn cli_empty_directory_only_archive_roundtrips() {
    let dir = TestDir::new("emptydir");
    let only = dir.path().join("only_empty");
    fs::create_dir_all(only.join("nested_empty")).unwrap();
    let archive = dir.path().join("empty_dir.pakt");
    let archive_s = archive.to_str().unwrap();
    let out = run(
        &[
            "pack",
            "-o",
            archive_s,
            "--plaintext",
            only.to_str().unwrap(),
        ],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let out = run(&["inspect", archive_s], &[]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let inspect = stdout(&out);
    assert!(inspect.contains("total_bricks: 1"), "{inspect}");
    assert!(inspect.contains("manifest_brick: 0"), "{inspect}");

    let out = run(&["list", archive_s, "--plaintext"], &[]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "d only_empty\nd only_empty/nested_empty\n");

    let out_dir = dir.path().join("out");
    let out = run(
        &[
            "extract",
            archive_s,
            "-C",
            out_dir.to_str().unwrap(),
            "--plaintext",
        ],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(out_dir.join("only_empty").is_dir());
    assert!(out_dir.join("only_empty").join("nested_empty").is_dir());
}

#[test]
fn cli_large_file_splits_into_multiple_frames_and_roundtrips() {
    let dir = TestDir::new("large");
    let input = dir.path().join("big.bin");
    let size = 8 * 1024 * 1024 + 123;
    let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
    fs::write(&input, &data).unwrap();
    let archive = dir.path().join("big.pakt");
    let archive_s = archive.to_str().unwrap();
    let out = run(
        &[
            "pack",
            "-o",
            archive_s,
            "--plaintext",
            input.to_str().unwrap(),
        ],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let out = run(&["inspect", archive_s], &[]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let inspect = stdout(&out);
    assert!(inspect.contains("total_bricks: 3"), "{inspect}");
    assert!(inspect.contains("manifest_brick: 2"), "{inspect}");

    let out_dir = dir.path().join("out");
    let out = run(
        &[
            "extract",
            archive_s,
            "-C",
            out_dir.to_str().unwrap(),
            "--plaintext",
        ],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(fs::read(out_dir.join("big.bin")).unwrap(), data);
    assert_no_temp_files(&out_dir);
}
