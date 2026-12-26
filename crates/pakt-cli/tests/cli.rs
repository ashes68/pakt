use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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

fn verbatim(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let text = path.to_str().expect("UTF-8 temp path");
        PathBuf::from(format!(r"\\?\{}", text))
    }
    #[cfg(not(windows))]
    {
        path.to_path_buf()
    }
}

fn set_path_mtime(path: &Path, time: SystemTime) {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let file = if path.is_dir() {
            fs::OpenOptions::new()
                .write(true)
                .custom_flags(0x0200_0000)
                .open(verbatim(path))
                .unwrap()
        } else {
            fs::OpenOptions::new()
                .write(true)
                .open(verbatim(path))
                .unwrap()
        };
        file.set_modified(time).unwrap();
    }
    #[cfg(unix)]
    {
        let file = fs::File::open(path).unwrap();
        file.set_modified(time).unwrap();
    }
}

fn modified_ns(path: &Path) -> i128 {
    let meta = fs::metadata(path).unwrap();
    let time = meta.modified().unwrap();
    time.duration_since(UNIX_EPOCH).unwrap().as_nanos() as i128
}

#[cfg(windows)]
#[allow(clippy::permissions_set_readonly_false)]
fn clear_windows_readonly(path: &Path) {
    let mut permissions = fs::metadata(path).unwrap().permissions();
    permissions.set_readonly(false);
    fs::set_permissions(path, permissions).unwrap();
}

#[test]
fn cli_plaintext_pack_inspect_verify_extract() {
    let dir = TestDir::new("plain");
    let input = dir.path().join("hello.txt");
    fs::write(&input, b"hello, pakt!").unwrap();
    let archive = dir.path().join("out.pakt");
    let archive_s = archive.to_str().unwrap();
    let input_s = input.to_str().unwrap();

    let out = run(
        &[
            "pack",
            "-o",
            archive_s,
            "--plaintext",
            "--codec",
            "store",
            input_s,
        ],
        &[],
    );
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
            "--codec",
            "store",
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

#[test]
fn cli_loose_names_case_collision_policy_and_windows_refusal() {
    let dir = TestDir::new("loose-case");
    let upper_dir = dir.path().join("upper");
    let lower_dir = dir.path().join("lower");
    fs::create_dir_all(&upper_dir).unwrap();
    fs::create_dir_all(&lower_dir).unwrap();
    let upper = upper_dir.join("A.txt");
    let lower = lower_dir.join("a.txt");
    fs::write(&upper, b"UPPER").unwrap();
    fs::write(&lower, b"lower").unwrap();
    let archive = dir.path().join("loose.pakt");
    let archive_s = archive.to_str().unwrap();

    let out = run(
        &[
            "pack",
            "-o",
            archive_s,
            "--plaintext",
            upper.to_str().unwrap(),
            lower.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(19), "stderr: {}", stderr(&out));
    assert!(stderr(&out).contains("E_PATH"), "{}", stderr(&out));
    assert!(!archive.exists());

    let out = run(
        &[
            "pack",
            "-o",
            archive_s,
            "--plaintext",
            "--loose-names",
            upper.to_str().unwrap(),
            lower.to_str().unwrap(),
        ],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));

    let out = run(&["verify", archive_s, "--plaintext"], &[]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let verify = stdout(&out);
    assert!(verify.contains("file: A.txt (5 bytes)\n"), "{verify}");
    assert!(verify.contains("file: a.txt (5 bytes)\n"), "{verify}");

    let out = run(&["list", archive_s, "--plaintext"], &[]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "f 5 A.txt\nf 5 a.txt\n");

    let help = run(&["pack", "--help"], &[]);
    assert!(help.status.success());
    let help_text = stdout(&help);
    assert!(help_text.contains("--loose-names"), "{help_text}");
    assert!(help_text.contains("不承诺跨平台"), "{help_text}");

    let single_archive = dir.path().join("loose-single.pakt");
    let single_s = single_archive.to_str().unwrap();
    let out = run(
        &[
            "pack",
            "-o",
            single_s,
            "--plaintext",
            "--loose-names",
            upper.to_str().unwrap(),
        ],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let out = run(&["verify", single_s, "--plaintext"], &[]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let single_out = dir.path().join("loose-single-out");
    let out = run(
        &[
            "extract",
            single_s,
            "-C",
            single_out.to_str().unwrap(),
            "--plaintext",
        ],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(fs::read(single_out.join("A.txt")).unwrap(), b"UPPER");
    assert_no_temp_files(&single_out);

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
    if cfg!(windows) {
        assert_eq!(out.status.code(), Some(19), "stderr: {}", stderr(&out));
        assert!(stderr(&out).contains("E_PATH"), "{}", stderr(&out));
        assert!(
            fs::symlink_metadata(&out_dir).is_err(),
            "loose collision must fail before writing any output"
        );
    } else {
        assert!(out.status.success(), "stderr: {}", stderr(&out));
        assert_eq!(fs::read(out_dir.join("A.txt")).unwrap(), b"UPPER");
        assert_eq!(fs::read(out_dir.join("a.txt")).unwrap(), b"lower");
        assert_no_temp_files(&out_dir);
    }
}

#[test]
fn cli_nfc_normalization_and_nfc_collision() {
    let dir = TestDir::new("nfc");
    let nfc_name = "caf\u{e9}.txt";
    let nfd_name = "cafe\u{301}.txt";
    let nfd_dir = dir.path().join("nfd-only");
    fs::create_dir_all(&nfd_dir).unwrap();
    let nfd_file = nfd_dir.join(nfd_name);
    if fs::write(&nfd_file, b"DATA").is_err() {
        return;
    }

    let archive = dir.path().join("nfd.pakt");
    let archive_s = archive.to_str().unwrap();
    let out = run(
        &[
            "pack",
            "-o",
            archive_s,
            "--plaintext",
            nfd_file.to_str().unwrap(),
        ],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let out = run(&["list", archive_s, "--plaintext"], &[]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), format!("f 4 {nfc_name}\n"));

    let nfd_out = dir.path().join("nfd-out");
    let out = run(
        &[
            "extract",
            archive_s,
            "-C",
            nfd_out.to_str().unwrap(),
            "--plaintext",
        ],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(fs::read(nfd_out.join(nfc_name)).unwrap(), b"DATA");

    let nfc_dir = dir.path().join("nfc-src");
    let nfd_dir2 = dir.path().join("nfd-src");
    fs::create_dir_all(&nfc_dir).unwrap();
    fs::create_dir_all(&nfd_dir2).unwrap();
    let nfc_file = nfc_dir.join(nfc_name);
    let nfd_file2 = nfd_dir2.join(nfd_name);
    fs::write(&nfc_file, b"NFC!").unwrap();
    if fs::write(&nfd_file2, b"NFD!").is_err() {
        return;
    }

    let collide = dir.path().join("collide.pakt");
    let collide_s = collide.to_str().unwrap();
    let out = run(
        &[
            "pack",
            "-o",
            collide_s,
            "--plaintext",
            nfc_file.to_str().unwrap(),
            nfd_file2.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(19), "stderr: {}", stderr(&out));
    assert!(stderr(&out).contains("E_PATH"), "{}", stderr(&out));
    assert!(!collide.exists());

    let out = run(
        &[
            "pack",
            "-o",
            collide_s,
            "--plaintext",
            "--loose-names",
            nfc_file.to_str().unwrap(),
            nfd_file2.to_str().unwrap(),
        ],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let out = run(&["list", collide_s, "--plaintext"], &[]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let listed = stdout(&out);
    assert!(listed.contains(&format!("f 4 {nfc_name}\n")), "{listed}");
    assert!(listed.contains(&format!("f 4 {nfd_name}\n")), "{listed}");

    let collide_out = dir.path().join("collide-out");
    let out = run(
        &[
            "extract",
            collide_s,
            "-C",
            collide_out.to_str().unwrap(),
            "--plaintext",
        ],
        &[],
    );
    if cfg!(windows) {
        assert_eq!(out.status.code(), Some(19), "stderr: {}", stderr(&out));
        assert!(stderr(&out).contains("E_PATH"), "{}", stderr(&out));
        assert!(fs::symlink_metadata(&collide_out).is_err());
    } else {
        assert!(out.status.success(), "stderr: {}", stderr(&out));
        assert_eq!(fs::read(collide_out.join(nfc_name)).unwrap(), b"NFC!");
        assert_eq!(fs::read(collide_out.join(nfd_name)).unwrap(), b"NFD!");
    }
}

#[test]
fn cli_extract_restores_file_and_postorder_directory_mtime() {
    let dir = TestDir::new("mtime");
    let tree = dir.path().join("tree");
    let sub = tree.join("sub");
    fs::create_dir_all(&sub).unwrap();
    let a_file = tree.join("a.txt");
    let b_file = sub.join("b.txt");
    fs::write(&a_file, b"alpha").unwrap();
    fs::write(&b_file, b"beta").unwrap();

    let file_time = UNIX_EPOCH + Duration::from_secs(1_650_000_000);
    let sub_time = UNIX_EPOCH + Duration::from_secs(1_640_000_000);
    let tree_time = UNIX_EPOCH + Duration::from_secs(1_630_000_000);
    set_path_mtime(&a_file, file_time);
    set_path_mtime(&sub, sub_time);
    set_path_mtime(&tree, tree_time);

    let archive = dir.path().join("mtime.pakt");
    let archive_s = archive.to_str().unwrap();
    let out = run(
        &[
            "pack",
            "-o",
            archive_s,
            "--plaintext",
            tree.to_str().unwrap(),
        ],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));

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
    let tolerance_ns = 20_000_000i128;
    let file_ns = (1_650_000_000u128 * 1_000_000_000) as i128;
    let sub_ns = (1_640_000_000u128 * 1_000_000_000) as i128;
    let tree_ns = (1_630_000_000u128 * 1_000_000_000) as i128;
    assert!((modified_ns(&out_dir.join("tree").join("a.txt")) - file_ns).abs() <= tolerance_ns);
    assert!((modified_ns(&out_dir.join("tree").join("sub")) - sub_ns).abs() <= tolerance_ns);
    assert!((modified_ns(&out_dir.join("tree")) - tree_ns).abs() <= tolerance_ns);
    assert_no_temp_files(&out_dir);
    assert_no_temp_files(&out_dir.join("tree"));
    assert_no_temp_files(&out_dir.join("tree").join("sub"));
}

#[test]
fn cli_extract_long_path_over_260_chars() {
    let dir = TestDir::new("longpath");
    let root_name = "longroot".to_string();
    let mut rel = PathBuf::from(&root_name);
    fs::create_dir_all(verbatim(&dir.path().join(&rel))).unwrap();
    for index in 0..5 {
        let component = format!("level{index}_{}", "x".repeat(43));
        rel.push(component);
        fs::create_dir_all(verbatim(&dir.path().join(&rel))).unwrap();
    }
    let file_name = format!("{}.txt", "f".repeat(46));
    let file_rel = rel.join(&file_name);
    fs::write(verbatim(&dir.path().join(&file_rel)), b"long path ok").unwrap();

    let archive = dir.path().join("long.pakt");
    let archive_s = archive.to_str().unwrap();
    let root_arg = verbatim(&dir.path().join(&root_name));
    let out = run(
        &[
            "pack",
            "-o",
            archive_s,
            "--plaintext",
            root_arg.to_str().unwrap(),
        ],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));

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
    let dest = out_dir.join(&file_rel);
    #[cfg(windows)]
    assert!(
        dest.to_string_lossy().len() > 260,
        "expected >260 char target, got {}",
        dest.display()
    );
    assert_eq!(fs::read(verbatim(&dest)).unwrap(), b"long path ok");
    let parent = dest.parent().unwrap();
    assert_no_temp_files_verbatim(parent);
    assert_no_temp_files(&out_dir);
}

fn assert_no_temp_files_verbatim(dir: &Path) {
    for entry in fs::read_dir(verbatim(dir)).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with(".pakt-tmp-"),
            "temporary file left behind: {name}"
        );
    }
}

#[test]
fn cli_codec_store_zstd_xz_roundtrip_and_argument_errors() {
    let dir = TestDir::new("codecs");
    let input_dir = dir.path().join("tree");
    fs::create_dir_all(&input_dir).unwrap();
    let payload: Vec<u8> = (0..5000usize)
        .map(|i| b"2026-12-22 pakt cli codec line\n"[i % 29])
        .collect();
    fs::write(input_dir.join("data.log"), &payload).unwrap();
    fs::write(input_dir.join("empty.bin"), b"").unwrap();

    for codec in ["store", "paktlz", "zstd", "xz"] {
        let archive = dir.path().join(format!("{codec}.pakt"));
        let archive_s = archive.to_str().unwrap();
        let out = run(
            &[
                "pack",
                "-o",
                archive_s,
                "--plaintext",
                "--codec",
                codec,
                input_dir.to_str().unwrap(),
            ],
            &[],
        );
        assert!(
            out.status.success(),
            "codec={codec} stderr={}",
            stderr(&out)
        );

        let out = run(&["verify", archive_s, "--plaintext"], &[]);
        assert!(
            out.status.success(),
            "codec={codec} stderr={}",
            stderr(&out)
        );
        let verify = stdout(&out);
        assert!(
            verify.contains("file: tree/data.log (5000 bytes)\n"),
            "{verify}"
        );

        let out = run(&["list", archive_s, "--plaintext"], &[]);
        assert!(
            out.status.success(),
            "codec={codec} stderr={}",
            stderr(&out)
        );
        assert_eq!(
            stdout(&out),
            "d tree\nf 5000 tree/data.log\nf 0 tree/empty.bin\n"
        );

        let out_dir = dir.path().join(format!("out-{codec}"));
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
        assert!(
            out.status.success(),
            "codec={codec} stderr={}",
            stderr(&out)
        );
        assert_eq!(
            fs::read(out_dir.join("tree").join("data.log")).unwrap(),
            payload
        );
        assert_eq!(
            fs::read(out_dir.join("tree").join("empty.bin")).unwrap(),
            b""
        );
        assert_no_temp_files(&out_dir);
        if codec == "paktlz" {
            let out = run(&["inspect", archive_s], &[]);
            assert!(out.status.success(), "{}", stderr(&out));
            let inspect = stdout(&out);
            assert!(inspect.contains("max_frame_raw: 4194304"), "{inspect}");
            assert!(inspect.contains("max_decoder_mem_kib: 24576"), "{inspect}");
        }
    }

    for profile in ["max", "balanced", "fast"] {
        let archive = dir.path().join(format!("xz-{profile}.pakt"));
        let archive_s = archive.to_str().unwrap();
        let out = run(
            &[
                "pack",
                "-o",
                archive_s,
                "--plaintext",
                "--codec",
                "xz",
                "--xz-profile",
                profile,
                input_dir.to_str().unwrap(),
            ],
            &[],
        );
        assert!(
            out.status.success(),
            "xz profile={profile} stderr={}",
            stderr(&out)
        );
        let out = run(&["verify", archive_s, "--plaintext"], &[]);
        assert!(
            out.status.success(),
            "xz profile={profile} stderr={}",
            stderr(&out)
        );
    }

    let help = run(&["pack", "--help"], &[]);
    assert!(help.status.success());
    assert!(stdout(&help).contains("--codec <store|paktlz|zstd|xz>"));
    assert!(stdout(&help).contains("--xz-profile <max|balanced|fast>"));
    assert!(!stdout(&help).contains("paktlz-hc"));

    let bad_archive = dir.path().join("bad.pakt");
    let bad_s = bad_archive.to_str().unwrap();
    let input_s = input_dir.join("data.log");
    let input_s = input_s.to_str().unwrap();
    for args in [
        vec![
            "pack",
            "-o",
            bad_s,
            "--plaintext",
            "--codec",
            "gzip",
            input_s,
        ],
        vec![
            "pack",
            "-o",
            bad_s,
            "--plaintext",
            "--codec",
            "zstd",
            "--codec",
            "xz",
            input_s,
        ],
        vec!["pack", "-o", bad_s, "--plaintext", input_s, "--codec"],
        vec![
            "pack",
            "-o",
            bad_s,
            "--plaintext",
            "--codec",
            "xz",
            "--xz-profile",
            "ultra",
            input_s,
        ],
        vec![
            "pack",
            "-o",
            bad_s,
            "--plaintext",
            "--xz-profile",
            "fast",
            input_s,
        ],
        vec![
            "pack",
            "-o",
            bad_s,
            "--plaintext",
            "--codec",
            "xz",
            "--xz-profile",
            "fast",
            "--xz-profile",
            "max",
            input_s,
        ],
        vec![
            "pack",
            "-o",
            bad_s,
            "--plaintext",
            "--codec",
            "xz",
            "--xz-profile",
        ],
    ] {
        let out = run(&args, &[]);
        assert_eq!(
            out.status.code(),
            Some(2),
            "args={args:?} stderr={}",
            stderr(&out)
        );
        assert!(stderr(&out).contains("E_ARG"), "{}", stderr(&out));
        assert!(!bad_archive.exists());
    }
    assert_no_temp_files(dir.path());
}

#[test]
fn cli_pack_defaults_to_paktlz_fast_and_preserves_overrides() {
    use pakt_cli::archive::Secret;
    use pakt_cli::layout::read_brick;
    use pakt_cli::source::FileSource;
    use pakt_cli::stream::ArchiveReader;
    use pakt_crypto::brick::open_brick;
    use pakt_spec::consts::{CODEC_ID_PAKTLZ, CODEC_ID_STORE};
    use pakt_spec::frame::FrameHeader;

    let dir = TestDir::new("pack-default-codec");
    let input = dir.path().join("payload.bin");
    let data = b"pakt default codec regression\n".repeat(1024);
    fs::write(&input, &data).unwrap();

    let pack = |tag: &str, flags: &[&str]| {
        let archive = dir.path().join(format!("{tag}.pakt"));
        let mut args = vec!["pack", "-o", archive.to_str().unwrap(), "--plaintext"];
        args.extend_from_slice(flags);
        args.push(input.to_str().unwrap());
        let out = run(&args, &[]);
        assert!(out.status.success(), "{tag}: {}", stderr(&out));
        (archive, stderr(&out))
    };
    let first_frame = |archive: &Path| {
        let source = FileSource::open(archive).unwrap();
        let reader = ArchiveReader::open(&source, source.len(), Secret::Plaintext).unwrap();
        let sb = reader.superblock();
        let (handle, payload) = read_brick(&source, sb, 0).unwrap();
        let opened = open_brick(&[0; 32], &handle.header, &payload).unwrap();
        let (header, header_len) =
            FrameHeader::decode_m1(&opened, sb.max_frame_raw.into()).unwrap();
        let end = header_len + usize::try_from(header.body_len).unwrap();
        (sb.max_frame_raw, header, opened[..end].to_vec())
    };

    let (default, _) = pack("default", &[]);
    let (explicit, _) = pack("explicit", &["--codec", "paktlz"]);
    let actual = first_frame(&default);
    assert_eq!(actual.0, 4 * 1024 * 1024);
    assert_eq!(actual.1.codec_id, CODEC_ID_PAKTLZ);
    assert_eq!(actual.1.raw_len, data.len() as u64);
    assert!(actual.1.body_len < actual.1.raw_len);
    // Archive timestamps/UUIDs are generated normally; compare the frame bytes.
    assert_eq!(actual, first_frame(&explicit));

    let (store, _) = pack("store", &["--codec", "store"]);
    let stored = first_frame(&store);
    assert_eq!(stored.0, 8 * 1024 * 1024);
    assert_eq!(stored.1.codec_id, CODEC_ID_STORE);
    assert_eq!(stored.1.body_len, stored.1.raw_len);

    let (compete, note) = pack("compete", &["--compete", "--dict", "auto"]);
    let (old_compete, _) = pack("compete-store", &["--compete", "--codec", "store"]);
    assert!(note.contains("--dict auto requires --codec paktlz or --codec zstd"));
    let competition = first_frame(&compete);
    assert_eq!(competition.0, 4 * 1024 * 1024);
    assert_eq!(competition, first_frame(&old_compete));

    let out = run(&["verify", default.to_str().unwrap(), "--plaintext"], &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    let dest = dir.path().join("out");
    let out = run(
        &[
            "extract",
            default.to_str().unwrap(),
            "-C",
            dest.to_str().unwrap(),
            "--plaintext",
        ],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(fs::read(dest.join("payload.bin")).unwrap(), data);

    let help = run(&["pack", "--help"], &[]);
    assert!(help.status.success());
    assert!(stdout(&help).contains("--codec defaults to paktlz FAST"));
}

#[test]
fn cli_paktlz_noncompete_auto_store_on_video_like_data() {
    use pakt_cli::layout::read_brick;
    use pakt_cli::source::FileSource;
    use pakt_crypto::brick::open_brick;
    use pakt_spec::consts::{CODEC_ID_PAKTLZ, CODEC_ID_STORE};
    use pakt_spec::frame::FrameHeader;

    let dir = TestDir::new("paktlz-auto-store");
    let video = dir.path().join("clip.mp4");
    let log = dir.path().join("app.log");
    let mut state = 0x1234_5678_9ABCu64;
    let mut vdata = Vec::with_capacity(2 * 1024 * 1024 + 4096);
    while vdata.len() < 2 * 1024 * 1024 + 4096 {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let word = state.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes();
        let take = (2 * 1024 * 1024 + 4096 - vdata.len()).min(8);
        vdata.extend_from_slice(&word[..take]);
    }
    let ldata = b"2026-12-26T12:00:00Z INFO service=video request processed ok\n".repeat(4000);
    fs::write(&video, &vdata).unwrap();
    fs::write(&log, &ldata).unwrap();

    let first_frame = |archive: &Path| {
        let source = FileSource::open(archive).unwrap();
        let reader = pakt_cli::stream::ArchiveReader::open(
            &source,
            source.len(),
            pakt_cli::archive::Secret::Plaintext,
        )
        .unwrap();
        let sb = *reader.superblock();
        let (handle, payload) = read_brick(&source, &sb, 0).unwrap();
        let opened = open_brick(&[0; 32], &handle.header, &payload).unwrap();
        let (header, header_len) =
            FrameHeader::decode_m1(&opened, sb.max_frame_raw.into()).unwrap();
        assert!(opened.len() >= header_len + header.body_len as usize);
        header
    };

    for extra in [&[][..], &["--codec", "paktlz"][..]] {
        let archive = dir.path().join(format!("video-{}.pakt", extra.len()));
        let mut args = vec!["pack", "-o", archive.to_str().unwrap(), "--plaintext"];
        args.extend_from_slice(extra);
        args.push(video.to_str().unwrap());
        let out = run(&args, &[]);
        assert!(out.status.success(), "{}", stderr(&out));

        let header = first_frame(&archive);
        assert_eq!(header.codec_id, CODEC_ID_STORE);
        assert_eq!(header.body_len, vdata.len() as u64);
        assert_eq!(header.dict_ref, 0);
        assert!(header.filters.as_slice().is_empty());

        let out = run(&["verify", archive.to_str().unwrap(), "--plaintext"], &[]);
        assert!(out.status.success(), "{}", stderr(&out));
        let dest = dir.path().join(format!("out-video-{}", extra.len()));
        let out = run(
            &[
                "extract",
                archive.to_str().unwrap(),
                "-C",
                dest.to_str().unwrap(),
                "--plaintext",
            ],
            &[],
        );
        assert!(out.status.success(), "{}", stderr(&out));
        assert_eq!(fs::read(dest.join("clip.mp4")).unwrap(), vdata);
    }

    let log_archive = dir.path().join("log.pakt");
    let out = run(
        &[
            "pack",
            "-o",
            log_archive.to_str().unwrap(),
            "--plaintext",
            log.to_str().unwrap(),
        ],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let log_header = first_frame(&log_archive);
    assert_eq!(log_header.codec_id, CODEC_ID_PAKTLZ);
    assert!(log_header.body_len < log_header.raw_len);
}

#[test]
fn cli_filter_chain_roundtrip_and_argument_errors() {
    let dir = TestDir::new("filters");
    let input_dir = dir.path().join("tree");
    fs::create_dir_all(&input_dir).unwrap();
    let pattern = b"2026-12-22 pakt cli filter line\n";
    let payload: Vec<u8> = (0..5000usize)
        .map(|i| pattern[i % pattern.len()].wrapping_add((i / pattern.len()) as u8))
        .collect();
    fs::write(input_dir.join("data.log"), &payload).unwrap();
    fs::write(input_dir.join("empty.bin"), b"").unwrap();

    for codec in ["store", "paktlz", "zstd", "xz"] {
        let archive = dir.path().join(format!("filtered-{codec}.pakt"));
        let archive_s = archive.to_str().unwrap();
        let out = run(
            &[
                "pack",
                "-o",
                archive_s,
                "--plaintext",
                "--codec",
                codec,
                "--filter",
                "delta:1",
                "--filter",
                "shuffle:2",
                "--filter",
                "bcj-x86",
                "--filter",
                "bcj-arm64",
                input_dir.to_str().unwrap(),
            ],
            &[],
        );
        assert!(
            out.status.success(),
            "codec={codec} stderr={}",
            stderr(&out)
        );
        let out = run(&["verify", archive_s, "--plaintext"], &[]);
        assert!(
            out.status.success(),
            "codec={codec} stderr={}",
            stderr(&out)
        );
        let out_dir = dir.path().join(format!("filtered-out-{codec}"));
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
        assert!(
            out.status.success(),
            "codec={codec} stderr={}",
            stderr(&out)
        );
        assert_eq!(
            fs::read(out_dir.join("tree").join("data.log")).unwrap(),
            payload
        );
        assert_eq!(
            fs::read(out_dir.join("tree").join("empty.bin")).unwrap(),
            b""
        );
        assert_no_temp_files(&out_dir);
    }

    let help = run(&["pack", "--help"], &[]);
    assert!(help.status.success());
    assert!(stdout(&help).contains("--filter <none|delta:0-3|shuffle:1-4|bcj-x86|bcj-arm64>"));

    let bad_archive = dir.path().join("filter-bad.pakt");
    let bad_s = bad_archive.to_str().unwrap();
    let input_s = input_dir.join("data.log");
    let input_s = input_s.to_str().unwrap();
    for args in [
        vec![
            "pack",
            "-o",
            bad_s,
            "--plaintext",
            "--filter",
            "nope",
            input_s,
        ],
        vec![
            "pack",
            "-o",
            bad_s,
            "--plaintext",
            "--filter",
            "delta:4",
            input_s,
        ],
        vec![
            "pack",
            "-o",
            bad_s,
            "--plaintext",
            "--filter",
            "shuffle:0",
            input_s,
        ],
        vec![
            "pack",
            "-o",
            bad_s,
            "--plaintext",
            "--filter",
            "bcj-riscv",
            input_s,
        ],
        vec![
            "pack",
            "-o",
            bad_s,
            "--plaintext",
            "--filter",
            "delta:1",
            "--filter",
            "shuffle:5",
            input_s,
        ],
        vec!["pack", "-o", bad_s, "--plaintext", input_s, "--filter"],
    ] {
        let out = run(&args, &[]);
        assert_eq!(
            out.status.code(),
            Some(2),
            "args={args:?} stderr={}",
            stderr(&out)
        );
        assert!(stderr(&out).contains("E_ARG"), "{}", stderr(&out));
        assert!(!bad_archive.exists());
    }

    let mut nine_filters = vec!["pack", "-o", bad_s, "--plaintext"];
    for _ in 0..9 {
        nine_filters.push("--filter");
        nine_filters.push("none");
    }
    nine_filters.push(input_s);
    let out = run(&nine_filters, &[]);
    assert_eq!(out.status.code(), Some(2), "stderr={}", stderr(&out));
    assert!(stderr(&out).contains("E_ARG"), "{}", stderr(&out));
    assert!(!bad_archive.exists());
    assert_no_temp_files(dir.path());
}

#[cfg(unix)]
#[test]
fn cli_unix_rejects_nonportable_names_under_both_policies_and_symlinks() {
    let dir = TestDir::new("unix-names");
    for (index, name) in [
        "CON",
        "COM\u{b9}",
        "trail.",
        "trail ",
        "ads:name",
        "back\\slash",
    ]
    .iter()
    .enumerate()
    {
        let input_dir = dir.path().join(format!("in{index}"));
        fs::create_dir_all(&input_dir).unwrap();
        let input = input_dir.join(name);
        fs::write(&input, b"x").unwrap();
        for loose in [false, true] {
            let archive = dir.path().join(format!("name{index}-{loose}.pakt"));
            let mut args = vec!["pack", "-o", archive.to_str().unwrap(), "--plaintext"];
            if loose {
                args.push("--loose-names");
            }
            args.push(input.to_str().unwrap());
            let out = run(&args, &[]);
            assert_eq!(
                out.status.code(),
                Some(19),
                "name={name:?} loose={loose} stderr={}",
                stderr(&out)
            );
            assert!(stderr(&out).contains("E_PATH"), "{}", stderr(&out));
            assert!(!archive.exists());
        }
    }

    let tree = dir.path().join("symlink-tree");
    fs::create_dir_all(&tree).unwrap();
    let target = tree.join("target.txt");
    fs::write(&target, b"target").unwrap();
    std::os::unix::fs::symlink(&target, tree.join("link.txt")).unwrap();
    let archive = dir.path().join("symlink.pakt");
    let out = run(
        &[
            "pack",
            "-o",
            archive.to_str().unwrap(),
            "--plaintext",
            tree.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(19), "stderr: {}", stderr(&out));
    assert!(stderr(&out).contains("E_PATH"), "{}", stderr(&out));
    assert!(!archive.exists());
}

#[test]
fn cli_streaming_archive_over_old_memory_caps_roundtrips() {
    let dir = TestDir::new("stream-large");
    let input = dir.path().join("big.bin");
    // Larger than both the removed M1-S2 32 MiB pack cap and the removed
    // 64 MiB whole-archive CLI read cap.
    let size = 65 * 1024 * 1024 + 123usize;
    let data: Vec<u8> = (0..size)
        .map(|i| ((i * 31 + i / 4096) & 0xff) as u8)
        .collect();
    fs::write(&input, &data).unwrap();
    let archive = dir.path().join("big.pakt");
    let archive_s = archive.to_str().unwrap();
    // Use STORE so the physical archive also exceeds the old 64 MiB cap.
    let out = run(
        &[
            "pack",
            "-o",
            archive_s,
            "--plaintext",
            "--codec",
            "store",
            input.to_str().unwrap(),
        ],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(fs::metadata(&archive).unwrap().len() > 64 * 1024 * 1024);

    let out = run(&["inspect", archive_s], &[]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(
        stdout(&out).contains("total_bricks: 10"),
        "{}",
        stdout(&out)
    );

    let out = run(&["verify", archive_s, "--plaintext"], &[]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(
        stdout(&out).contains(&format!("file: big.bin ({size} bytes)")),
        "{}",
        stdout(&out)
    );

    let out_dir = dir.path().join("out-member");
    let out = run(
        &[
            "extract",
            archive_s,
            "-C",
            out_dir.to_str().unwrap(),
            "big.bin",
            "--plaintext",
        ],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(fs::read(out_dir.join("big.bin")).unwrap(), data);
    assert_no_temp_files(&out_dir);
    assert_no_temp_files(dir.path());
}

#[test]
fn cli_extract_selected_member_isolation_and_member_errors() {
    let dir = TestDir::new("members");
    let tree = dir.path().join("tree");
    fs::create_dir_all(&tree).unwrap();
    fs::write(tree.join("one.txt"), b"one payload").unwrap();
    fs::write(tree.join("two.txt"), b"two payload").unwrap();
    let archive = dir.path().join("members.pakt");
    let archive_s = archive.to_str().unwrap();
    let out = run(
        &[
            "pack",
            "-o",
            archive_s,
            "--plaintext",
            tree.to_str().unwrap(),
        ],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));

    let out_dir = dir.path().join("out-member");
    let out = run(
        &[
            "extract",
            archive_s,
            "-C",
            out_dir.to_str().unwrap(),
            "tree/two.txt",
            "--plaintext",
        ],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(
        fs::read(out_dir.join("tree").join("two.txt")).unwrap(),
        b"two payload"
    );
    assert!(
        fs::symlink_metadata(out_dir.join("tree").join("one.txt")).is_err(),
        "unselected member must not be written"
    );
    assert_eq!(stdout(&out), "extracted tree/two.txt (11 bytes)\n");
    assert_no_temp_files(&out_dir.join("tree"));

    let missing_dir = dir.path().join("out-errors");
    for members in [
        vec!["tree/missing.txt"],
        vec!["tree"],
        vec!["tree/two.txt", "tree/two.txt"],
    ] {
        let mut args: Vec<&str> = vec!["extract", archive_s, "-C", missing_dir.to_str().unwrap()];
        args.extend(members.iter().copied());
        args.push("--plaintext");
        let out = run(&args, &[]);
        assert_eq!(
            out.status.code(),
            Some(2),
            "members={members:?} stderr={}",
            stderr(&out)
        );
        assert!(stderr(&out).contains("E_ARG"), "{}", stderr(&out));
        assert!(
            fs::symlink_metadata(&missing_dir).is_err(),
            "member validation errors must happen before creating output dir"
        );
    }
}

#[test]
fn cli_bench_kdf_json_contract_and_duplicate_tier() {
    let out = run(
        &["bench", "kdf", "--tier", "min", "--runs", "1", "--json"],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    for needle in [
        "\"command\":\"bench kdf\"",
        "\"runs\":1",
        "\"tier\":\"min\"",
        "\"m_kib\":65536",
        "\"t\":2",
        "\"p\":1",
        "\"samples_ms\":[",
        "\"median_ms\":",
        "\"target_ms\":null",
        "\"within_target\":true",
    ] {
        assert!(text.contains(needle), "missing {needle} in {text}");
    }
    let out = run(
        &[
            "bench", "kdf", "--tier", "min", "--tier", "desktop", "--tier", "min", "--runs", "1",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("duplicate --tier"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn cli_paktlz_hc_is_hidden_from_cli() {
    let dir = TestDir::new("paktlz-hc-hidden");
    let input = dir.path().join("payload.bin");
    let archive = dir.path().join("hc.pakt");
    fs::write(&input, b"PaktLZ-HC remains an internal codec\n").unwrap();
    let input_s = input.to_str().unwrap();
    let archive_s = archive.to_str().unwrap();

    let out = run(
        &[
            "pack",
            "--plaintext",
            "--codec",
            "paktlz-hc",
            "-o",
            archive_s,
            input_s,
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("E_ARG"));
    assert!(stderr(&out).contains("invalid --codec (expected store, paktlz, zstd or xz)"));
    assert!(!archive.exists());

    let help = run(&["pack", "--help"], &[]);
    assert!(help.status.success());
    assert!(!stdout(&help).contains("paktlz-hc"));
}
#[test]
fn cli_bench_codec_json_contract_and_argument_errors() {
    let dir = TestDir::new("bench-codec");
    let input = dir.path().join("bench.bin");
    let payload = b"2026-12-22 pakt bench codec line\n".repeat(300);
    fs::write(&input, &payload).unwrap();
    let input_s = input.to_str().unwrap();
    let out = run(
        &[
            "bench", "codec", "--input", input_s, "--codec", "paktlz", "--runs", "2", "--json",
        ],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    for needle in [
        "\"command\":\"bench codec\"",
        "\"codec\":\"paktlz\"",
        "\"codec_id\":1",
        "\"tier\":\"fast\"",
        "\"window_log\":23",
        "\"max_frame_raw\":4194304",
        "\"max_decoder_mem_kib\":24576",
        "\"runs\":2",
        "\"threads\":1",
        "\"cache\":\"warm\"",
        "\"frame_count\":1",
        "\"compression_ratio\":",
        "\"encode_samples_ms\":[",
        "\"encode_median_ms\":",
        "\"decode_samples_ms\":[",
        "\"decode_median_ms\":",
        "\"decode_mb_s_samples\":[",
        "\"decode_mb_s_median\":",
    ] {
        assert!(text.contains(needle), "missing {needle} in {text}");
    }
    let help = run(&["bench", "codec", "--help"], &[]);
    assert!(help.status.success());
    assert!(stdout(&help).contains("--codec paktlz"));
    assert!(!stdout(&help).contains("paktlz-hc"));

    for args in [
        vec!["bench", "codec", "--codec", "paktlz", "--json"],
        vec!["bench", "codec", "--input", input_s, "--json"],
        vec![
            "bench", "codec", "--input", input_s, "--codec", "zstd", "--json",
        ],
        vec![
            "bench",
            "codec",
            "--input",
            input_s,
            "--codec",
            "paktlz-hc",
            "--json",
        ],
        vec![
            "bench", "codec", "--input", input_s, "--codec", "paktlz", "--runs", "0",
        ],
        vec![
            "bench", "codec", "--input", input_s, "--codec", "paktlz", "--runs", "101",
        ],
        vec![
            "bench",
            "codec",
            "--input",
            input_s,
            "--codec",
            "paktlz",
            "--unknown",
        ],
    ] {
        let out = run(&args, &[]);
        assert_eq!(
            out.status.code(),
            Some(2),
            "args={args:?} stderr={}",
            stderr(&out)
        );
        assert!(stderr(&out).contains("E_ARG"), "{}", stderr(&out));
    }
    let out = run(&["bench", "unknown"], &[]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("bench requires a subcommand: kdf or codec"));
}

#[test]
fn cli_keygen_recipient_pack_verify_extract_and_wrong_key() {
    let dir = TestDir::new("recipient");
    let key1 = dir.path().join("recipient1.key");
    let pub1 = dir.path().join("recipient1.pub");
    let key2 = dir.path().join("recipient2.key");
    let pub2 = dir.path().join("recipient2.pub");
    let key1_s = key1.to_str().unwrap();
    let pub1_s = pub1.to_str().unwrap();
    let key2_s = key2.to_str().unwrap();
    let pub2_s = pub2.to_str().unwrap();

    let out = run(
        &["keygen", "--secret-out", key1_s, "--public-out", pub1_s],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let secret_bytes = fs::read(&key1).unwrap();
    assert_eq!(secret_bytes.len(), 2448);
    assert_eq!(&secret_bytes[..8], b"PAKTKEY1");
    let public1 = stdout(&out).trim().to_string();
    assert_eq!(public1.len(), 1957, "{public1}");
    assert!(public1.starts_with("pakt1"));
    assert_eq!(fs::read_to_string(&pub1).unwrap(), format!("{public1}\n"));

    let out = run(
        &["keygen", "--secret-out", key2_s, "--public-out", pub2_s],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let public2 = stdout(&out).trim().to_string();
    assert_ne!(public1, public2);
    assert_eq!(fs::read_to_string(&pub2).unwrap(), format!("{public2}\n"));

    // Existing secret output must not be overwritten.
    let out = run(
        &["keygen", "--secret-out", key1_s, "--public-out", pub1_s],
        &[],
    );
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(stderr(&out).contains("already exists"), "{}", stderr(&out));
    assert_eq!(fs::read(&key1).unwrap(), secret_bytes);

    let input = dir.path().join("hello.txt");
    fs::write(&input, b"recipient hello").unwrap();
    let input_s = input.to_str().unwrap();
    let archive = dir.path().join("rec.pakt");
    let archive_s = archive.to_str().unwrap();

    // Tampered bech32 checksum must fail with E_ARG before writing output.
    let mut bad = public1.clone().into_bytes();
    let last = bad.len() - 1;
    bad[last] = if bad[last] == b'q' { b'p' } else { b'q' };
    let bad = String::from_utf8(bad).unwrap();
    let out = run(
        &["pack", "-o", archive_s, "--recipient", &bad, input_s],
        &[],
    );
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(stderr(&out).contains("E_ARG"), "{}", stderr(&out));
    assert!(!archive.exists());

    let out = run(
        &["pack", "-o", archive_s, "--recipient", &public1, input_s],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));

    let out = run(&["inspect", archive_s, "--all-fields"], &[]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(
        stdout(&out).contains("key_slot_count: 1"),
        "{}",
        stdout(&out)
    );
    assert!(stdout(&out).contains("flags: 0x0"), "{}", stdout(&out));

    let out = run(&["verify", archive_s, "--identity", key1_s], &[]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("OK"));

    let out = run(&["list", archive_s, "--identity", key1_s], &[]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("f 15 hello.txt"), "{}", stdout(&out));

    let out_dir = dir.path().join("out");
    let out = run(
        &[
            "extract",
            archive_s,
            "-C",
            out_dir.to_str().unwrap(),
            "--identity",
            key1_s,
        ],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(
        fs::read(out_dir.join("hello.txt")).unwrap(),
        b"recipient hello"
    );

    let out = run(&["verify", archive_s, "--identity", key2_s], &[]);
    assert_eq!(out.status.code(), Some(9), "stderr: {}", stderr(&out));
    assert!(stderr(&out).contains("E_UNLOCK_FAILED"), "{}", stderr(&out));
    let out = run(&["verify", archive_s, "-p", "pakt-test-password"], &[]);
    assert_eq!(out.status.code(), Some(9), "stderr: {}", stderr(&out));

    // Argument exclusivity for recipient and password/plaintext modes.
    let out = run(
        &[
            "pack",
            "-o",
            archive_s,
            "--recipient",
            &public1,
            "--plaintext",
            input_s,
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));

    // Multiple recipients produce multiple slots; either identity unlocks.
    let multi = dir.path().join("multi.pakt");
    let multi_s = multi.to_str().unwrap();
    let out = run(
        &[
            "pack",
            "-o",
            multi_s,
            "--recipient",
            &public1,
            "--recipient",
            &public2,
            input_s,
        ],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let out = run(&["inspect", multi_s, "--all-fields"], &[]);
    assert!(
        stdout(&out).contains("key_slot_count: 2"),
        "{}",
        stdout(&out)
    );
    for key in [key1_s, key2_s] {
        let out = run(&["verify", multi_s, "--identity", key], &[]);
        assert!(out.status.success(), "key {key} stderr: {}", stderr(&out));
    }
}

#[cfg(unix)]
#[test]
fn cli_keygen_posix_permissions_and_symlink_refusal() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let dir = TestDir::new("keygen-perm");
    let key = dir.path().join("recipient.key");
    let out = run(&["keygen", "--secret-out", key.to_str().unwrap()], &[]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let mode = fs::metadata(&key).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "secret key mode {mode:o}");
    assert_eq!(fs::metadata(&key).unwrap().len(), 2448);

    let target = dir.path().join("target");
    let link = dir.path().join("link.key");
    symlink(&target, &link).unwrap();
    let out = run(&["keygen", "--secret-out", link.to_str().unwrap()], &[]);
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(stderr(&out).contains("symlink"), "{}", stderr(&out));
    assert!(!target.exists());

    let pub_target = dir.path().join("pubtarget");
    let pub_link = dir.path().join("pub.link");
    symlink(&pub_target, &pub_link).unwrap();
    let key2 = dir.path().join("recipient2.key");
    let out = run(
        &[
            "keygen",
            "--secret-out",
            key2.to_str().unwrap(),
            "--public-out",
            pub_link.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(stderr(&out).contains("symlink"), "{}", stderr(&out));
    assert!(!pub_target.exists());
    assert!(!key2.exists());
}

#[test]
fn cli_dict_auto_trigger_and_fallback_contracts() {
    let dir = TestDir::new("dict-auto");
    let inputs = dir.path().join("files");
    fs::create_dir_all(&inputs).unwrap();
    for i in 0..64u32 {
        let mut data = Vec::with_capacity(16 * 1024);
        while data.len() < 16 * 1024 {
            data.extend_from_slice(
                format!("2026-12-22 INFO worker={i} service=indexer status=done bytes=8192\n")
                    .as_bytes(),
            );
        }
        data.truncate(16 * 1024);
        let path = inputs.join(format!("f{i:03}.log"));
        fs::write(&path, &data).unwrap();
    }
    let archive = dir.path().join("auto.pakt");
    let extract = dir.path().join("out");
    let out = run(
        &[
            "pack",
            "-o",
            archive.to_str().unwrap(),
            "--plaintext",
            "--codec",
            "paktlz",
            "--dict",
            "auto",
            inputs.to_str().unwrap(),
        ],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(
        !stderr(&out).contains("--dict auto fallback:"),
        "{}",
        stderr(&out)
    );
    let out = run(&["verify", archive.to_str().unwrap(), "--plaintext"], &[]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let out = run(
        &[
            "extract",
            archive.to_str().unwrap(),
            "-C",
            extract.to_str().unwrap(),
            "--plaintext",
        ],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    for i in 0..64u32 {
        let name = format!("f{i:03}.log");
        assert_eq!(
            fs::read(inputs.join(&name)).unwrap(),
            fs::read(extract.join("files").join(&name)).unwrap()
        );
    }

    // --isolate disables dictionary/solid and reports the one-line fallback.
    let iso_archive = dir.path().join("iso.pakt");
    let out = run(
        &[
            "pack",
            "-o",
            iso_archive.to_str().unwrap(),
            "--plaintext",
            "--codec",
            "paktlz",
            "--dict",
            "auto",
            "--isolate",
            inputs.to_str().unwrap(),
        ],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("--dict auto fallback:"),
        "{}",
        stderr(&out)
    );
    let out = run(
        &["verify", iso_archive.to_str().unwrap(), "--plaintext"],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));

    // --isolate --dedupe is an argument error (exit 2, E_ARG).
    let conflict = dir.path().join("conflict.pakt");
    let out = run(
        &[
            "pack",
            "-o",
            conflict.to_str().unwrap(),
            "--plaintext",
            "--codec",
            "paktlz",
            "--isolate",
            "--dedupe",
            inputs.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(stderr(&out).contains("E_ARG"), "{}", stderr(&out));
    assert!(!conflict.exists());
    assert_no_temp_files(dir.path());

    // --dedupe alone is accepted as an M2 no-op.
    let dedupe = dir.path().join("dedupe.pakt");
    let out = run(
        &[
            "pack",
            "-o",
            dedupe.to_str().unwrap(),
            "--plaintext",
            "--codec",
            "paktlz",
            "--dedupe",
            inputs.to_str().unwrap(),
        ],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let out = run(&["verify", dedupe.to_str().unwrap(), "--plaintext"], &[]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));

    // Store codec and too-small sets fall back without dictionary/solid.
    let small = dir.path().join("small");
    fs::create_dir_all(&small).unwrap();
    fs::write(small.join("a.txt"), b"small a").unwrap();
    let fallback = dir.path().join("fallback.pakt");
    let out = run(
        &[
            "pack",
            "-o",
            fallback.to_str().unwrap(),
            "--plaintext",
            "--codec",
            "paktlz",
            "--dict",
            "auto",
            small.to_str().unwrap(),
        ],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("--dict auto fallback:"),
        "{}",
        stderr(&out)
    );

    let bad = run(
        &[
            "pack",
            "-o",
            dir.path().join("bad.pakt").to_str().unwrap(),
            "--plaintext",
            "--dict",
            "manual",
            small.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(bad.status.code(), Some(2));
}

#[test]
fn cli_compete_with_shared_dictionary_roundtrip() {
    let dir = TestDir::new("compete-dict");
    let inputs = dir.path().join("files");
    fs::create_dir(&inputs).unwrap();
    for index in 0..64 {
        let mut content = format!("process={index} status=success ").into_bytes();
        content.extend_from_slice(&vec![b'a' + (index % 26) as u8; 16 * 1024]);
        fs::write(inputs.join(format!("f{index:03}")), content).unwrap();
    }
    let archive = dir.path().join("competitive.pakt");
    let archive_s = archive.to_str().unwrap();
    let args = [
        "pack",
        "-o",
        archive_s,
        "--plaintext",
        "--compete",
        "--content-hash",
        "--codec",
        "zstd",
        "--dict",
        "auto",
        "--filter",
        "delta:0",
        inputs.to_str().unwrap(),
    ];
    let out = run(&args, &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(!stderr(&out).contains("--dict auto fallback:"));
    let out = run(&["verify", archive_s, "--plaintext"], &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    let out = run(&["inspect", archive_s, "--all-fields"], &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stdout(&out).contains("max_frame_raw: 4194304"),
        "compete must use 4 MiB frames:\n{}",
        stdout(&out)
    );
    let target = dir.path().join("target");
    let out = run(
        &[
            "extract",
            archive_s,
            "-C",
            target.to_str().unwrap(),
            "--plaintext",
            "files/f031",
        ],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(
        fs::read(target.join("files/f031")).unwrap(),
        fs::read(inputs.join("f031")).unwrap()
    );
    let source = pakt_cli::source::FileSource::open(&archive).unwrap();
    let reader = pakt_cli::stream::ArchiveReader::open(
        &source,
        source.len(),
        pakt_cli::archive::Secret::Plaintext,
    )
    .unwrap();
    assert!(reader
        .entries()
        .iter()
        .all(|entry| entry.content_hash.is_some() == (entry.kind == 1)));
}

#[test]
fn cli_content_hash_defaults_on_with_explicit_opt_out() {
    let dir = TestDir::new("content-hash-default");
    let inputs = dir.path().join("files");
    fs::create_dir_all(inputs.join("nested")).unwrap();
    fs::write(inputs.join("a.txt"), b"default hash").unwrap();
    fs::write(inputs.join("empty.bin"), b"").unwrap();
    fs::write(inputs.join("nested/b.bin"), vec![0x5a; 6000]).unwrap();
    let root = inputs.to_str().unwrap();

    let open_hashes = |archive: &Path| -> Vec<(String, bool, bool)> {
        let source = pakt_cli::source::FileSource::open(archive).unwrap();
        let reader = pakt_cli::stream::ArchiveReader::open(
            &source,
            source.len(),
            pakt_cli::archive::Secret::Plaintext,
        )
        .unwrap();
        reader
            .entries()
            .iter()
            .map(|entry| {
                (
                    entry.path.clone(),
                    entry.kind == 1,
                    entry.content_hash.is_some(),
                )
            })
            .collect()
    };

    let default_archive = dir.path().join("default.pakt");
    let out = run(
        &[
            "pack",
            "-o",
            default_archive.to_str().unwrap(),
            "--plaintext",
            "--codec",
            "store",
            root,
        ],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let out = run(
        &["verify", default_archive.to_str().unwrap(), "--plaintext"],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let default_hashes = open_hashes(&default_archive);
    assert!(default_hashes
        .iter()
        .all(|(_, file, hashed)| *hashed == *file));

    let opt_out_archive = dir.path().join("opt-out.pakt");
    let out = run(
        &[
            "pack",
            "-o",
            opt_out_archive.to_str().unwrap(),
            "--plaintext",
            "--codec",
            "store",
            "--no-content-hash",
            root,
        ],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let out = run(
        &["verify", opt_out_archive.to_str().unwrap(), "--plaintext"],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(open_hashes(&opt_out_archive)
        .iter()
        .all(|(_, _, hashed)| !hashed));

    let explicit_archive = dir.path().join("explicit.pakt");
    let out = run(
        &[
            "pack",
            "-o",
            explicit_archive.to_str().unwrap(),
            "--plaintext",
            "--codec",
            "store",
            "--content-hash",
            root,
        ],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(open_hashes(&explicit_archive)
        .iter()
        .all(|(_, file, hashed)| *hashed == *file));

    let bad_archive = dir.path().join("bad.pakt");
    let bad_archive_s = bad_archive.to_str().unwrap();
    for flags in [
        vec!["--content-hash", "--no-content-hash"],
        vec!["--no-content-hash", "--content-hash"],
        vec!["--no-content-hash", "--no-content-hash"],
    ] {
        let mut args = vec!["pack", "-o", bad_archive_s, "--plaintext"];
        args.extend(flags.iter());
        args.push(root);
        let out = run(&args, &[]);
        assert_eq!(out.status.code(), Some(2), "flags={flags:?}");
    }
}

#[test]
fn cli_zstd_large_incompressible_file_stays_within_budget() {
    let dir = TestDir::new("zstd-budget");
    let input = dir.path().join("big.bin");
    let mut state = 0x1234_5678u32;
    let mut data = vec![0u8; 8 * 1024 * 1024];
    for byte in &mut data {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        *byte = state as u8;
    }
    fs::write(&input, &data).unwrap();
    let archive = dir.path().join("zstd-budget.pakt");
    let archive_s = archive.to_str().unwrap();
    let out = run(
        &[
            "pack",
            "-o",
            archive_s,
            "--plaintext",
            "--codec",
            "zstd",
            input.to_str().unwrap(),
        ],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let out = run(&["verify", archive_s, "--plaintext"], &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    let source = pakt_cli::source::FileSource::open(&archive).unwrap();
    let info = pakt_cli::stream::inspect_archive_source(&source, source.len()).unwrap();
    assert!(
        info.superblock.total_bricks >= 2,
        "large incompressible zstd input must split into budgeted bricks"
    );
}

#[test]
fn cli_threads_validate_and_match_single_thread_outputs() {
    let dir = TestDir::new("threads");
    let input = dir.path().join("big.bin");
    let size = 12 * 1024 * 1024 + 123usize;
    let data: Vec<u8> = (0..size)
        .map(|i| ((i * 31 + i / 251) & 0xff) as u8)
        .collect();
    fs::write(&input, &data).unwrap();
    let archive = dir.path().join("multi.pakt");
    let archive_s = archive.to_str().unwrap();
    let out = run(
        &[
            "pack",
            "-o",
            archive_s,
            "--plaintext",
            "--codec",
            "store",
            input.to_str().unwrap(),
        ],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let source = pakt_cli::source::FileSource::open(&archive).unwrap();
    let info = pakt_cli::stream::inspect_archive_source(&source, source.len()).unwrap();
    assert!(
        info.superblock.total_bricks >= 3,
        "fixture must have multiple bricks, got {}",
        info.superblock.total_bricks
    );

    let seq = run(&["verify", archive_s, "--plaintext"], &[]);
    let par = run(&["verify", archive_s, "--plaintext", "--threads", "4"], &[]);
    assert!(seq.status.success(), "{}", stderr(&seq));
    assert!(par.status.success(), "{}", stderr(&par));
    assert_eq!(stdout(&seq), stdout(&par));

    let seq = run(&["list", archive_s, "--plaintext"], &[]);
    let par = run(&["list", archive_s, "--plaintext", "--threads", "4"], &[]);
    assert!(seq.status.success(), "{}", stderr(&seq));
    assert!(par.status.success(), "{}", stderr(&par));
    assert_eq!(stdout(&seq), stdout(&par));

    let out_seq = dir.path().join("out-seq");
    let out_par = dir.path().join("out-par");
    let out_member = dir.path().join("out-member");
    for (target, threads) in [
        (out_seq.to_str().unwrap(), None),
        (out_par.to_str().unwrap(), Some("4")),
    ] {
        let mut args = vec!["extract", archive_s, "-C", target, "--plaintext"];
        if let Some(threads) = threads {
            args.extend(["--threads", threads]);
        }
        let out = run(&args, &[]);
        assert!(out.status.success(), "{}", stderr(&out));
        assert_eq!(fs::read(Path::new(target).join("big.bin")).unwrap(), data);
        assert_no_temp_files(Path::new(target));
    }
    let out = run(
        &[
            "extract",
            archive_s,
            "-C",
            out_member.to_str().unwrap(),
            "big.bin",
            "--plaintext",
            "--threads",
            "2",
        ],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(fs::read(out_member.join("big.bin")).unwrap(), data);

    for args in [
        vec!["verify", archive_s, "--plaintext", "--threads", "0"],
        vec!["verify", archive_s, "--plaintext", "--threads"],
        vec!["verify", archive_s, "--plaintext", "--threads", "abc"],
        vec![
            "verify",
            archive_s,
            "--plaintext",
            "--threads",
            "4",
            "--threads",
            "8",
        ],
        vec!["list", archive_s, "--plaintext", "--threads", "0"],
        vec!["list", archive_s, "--plaintext", "--threads=4"],
    ] {
        let out = run(&args, &[]);
        assert_eq!(out.status.code(), Some(2), "args={args:?}");
        assert!(stderr(&out).contains("E_ARG"), "{}", stderr(&out));
    }
    let bad_dir = dir.path().join("bad-out");
    let out = run(
        &[
            "extract",
            archive_s,
            "-C",
            bad_dir.to_str().unwrap(),
            "--plaintext",
            "--threads",
            "0",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("E_ARG"));
    assert!(!bad_dir.exists());
    let par_archive = dir.path().join("par.pakt");
    let out = run(
        &[
            "pack",
            "-o",
            par_archive.to_str().unwrap(),
            "--threads",
            "2",
            "--codec",
            "paktlz",
            "--plaintext",
            input.to_str().unwrap(),
        ],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let out = run(
        &["verify", par_archive.to_str().unwrap(), "--plaintext"],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));

    for (idx, bad_args) in [
        vec!["--threads", "0"],
        vec!["--threads", "abc"],
        vec!["--threads", "2", "--threads", "3"],
        vec!["--threads"],
    ]
    .into_iter()
    .enumerate()
    {
        let bad_archive = dir.path().join(format!("bad-{idx}.pakt"));
        let mut args = vec!["pack", "-o", bad_archive.to_str().unwrap(), "--plaintext"];
        args.extend(bad_args);
        args.push(input.to_str().unwrap());
        let out = run(&args, &[]);
        assert_eq!(out.status.code(), Some(2), "args={args:?}");
        assert!(stderr(&out).contains("E_ARG"), "{}", stderr(&out));
        assert!(!bad_archive.exists());
    }

    let out = run(&["pack", "--help"], &[]);
    assert!(out.status.success());
    assert!(stdout(&out).contains("[--threads N]"), "{}", stdout(&out));

    let out = run(&["verify", "--help"], &[]);
    assert!(out.status.success());
    assert!(stdout(&out).contains("[--threads N]"), "{}", stdout(&out));

    let mut tampered = fs::read(&archive).unwrap();
    tampered[1000] ^= 0x01;
    let tampered_path = dir.path().join("tampered.pakt");
    fs::write(&tampered_path, &tampered).unwrap();
    let tampered_s = tampered_path.to_str().unwrap();
    let seq = run(&["verify", tampered_s, "--plaintext"], &[]);
    let par = run(
        &["verify", tampered_s, "--plaintext", "--threads", "4"],
        &[],
    );
    assert!(!seq.status.success());
    assert!(!par.status.success());
    assert_eq!(seq.status.code(), par.status.code());
    assert_eq!(stderr(&seq), stderr(&par));
}

#[test]
fn cli_version_matches_package_and_help_lists_filter() {
    let out = run(&["--version"], &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(
        stdout(&out).trim(),
        format!("pakt {} (PAKT-1)", env!("CARGO_PKG_VERSION"))
    );
    let out = run(&["--help"], &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("--filter"), "{}", stdout(&out));
}

#[test]
fn cli_extract_restores_archived_file_and_directory_modes() {
    use pakt_cli::archive::{
        build_m1_archive, M1PackEntry, M1PackInput, Secret, M1_DIR_MODE, M1_FILE_MODE,
    };

    let dir = TestDir::new("modes");
    let ts = 1_700_000_000_000_000_000i64;
    let entries = [
        M1PackEntry {
            path: "dir",
            kind: 2,
            data: b"",
            mode: 0o750,
            mtime_ns: ts,
        },
        M1PackEntry {
            path: "dir/nested.txt",
            kind: 1,
            data: b"nested",
            mode: 0o640,
            mtime_ns: ts,
        },
        M1PackEntry {
            path: "readonly.txt",
            kind: 1,
            data: b"read only",
            mode: 0o444,
            mtime_ns: ts,
        },
        M1PackEntry {
            path: "run.sh",
            kind: 1,
            data: b"#!/bin/sh\necho ok\n",
            mode: 0o755,
            mtime_ns: ts,
        },
    ];
    let zero_dek = [0u8; 32];
    let input = M1PackInput {
        entries: &entries,
        created_ns: ts,
        uuid: [0x11; 16],
        salt: [0x22; 32],
        dek: &zero_dek,
        secret: Secret::Plaintext,
    };
    let archive = dir.path().join("modes.pakt");
    fs::write(&archive, build_m1_archive(&input).unwrap()).unwrap();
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
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(
        fs::read(out_dir.join("run.sh")).unwrap(),
        b"#!/bin/sh\necho ok\n"
    );
    assert_eq!(
        fs::read(out_dir.join("dir").join("nested.txt")).unwrap(),
        b"nested"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&out_dir.join("run.sh")), 0o755);
        assert_eq!(mode(&out_dir.join("readonly.txt")), 0o444);
        assert_eq!(mode(&out_dir.join("dir").join("nested.txt")), 0o640);
        assert_eq!(mode(&out_dir.join("dir")), 0o750);
    }
    #[cfg(windows)]
    {
        assert!(!fs::metadata(out_dir.join("run.sh"))
            .unwrap()
            .permissions()
            .readonly());
        assert!(fs::metadata(out_dir.join("readonly.txt"))
            .unwrap()
            .permissions()
            .readonly());
        assert!(!fs::metadata(out_dir.join("dir").join("nested.txt"))
            .unwrap()
            .permissions()
            .readonly());
        assert!(!fs::metadata(out_dir.join("dir"))
            .unwrap()
            .permissions()
            .readonly());
        // Clear the read-only attribute so TestDir cleanup can unlink it.
        clear_windows_readonly(&out_dir.join("readonly.txt"));
    }

    // Keep the canonical writer constants covered: the CLI packer continues
    // to emit fixed deterministic modes rather than snapshotting source bits.
    assert_eq!(M1_FILE_MODE, 0o644);
    assert_eq!(M1_DIR_MODE, 0o755);
}
