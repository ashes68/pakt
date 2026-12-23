use pakt_spec::superblock::{Superblock, SB_FLAG_SIGNED};
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let id = pakt_cli::hexutil::encode(&pakt_cli::fsutil::random_bytes::<8>().unwrap());
        let path = std::env::temp_dir().join(format!("pakt-rekey-{id}"));
        fs::create_dir(&path).unwrap();
        fs::write(path.join("data.txt"), b"rekey fixture").unwrap();
        Self(path)
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_pakt"))
            .args(args)
            .current_dir(&self.0)
            .env("PAKT_PASSWORD", "test-env-fixture")
            .output()
            .unwrap()
    }

    fn read(&self, name: &str) -> Vec<u8> {
        fs::read(self.0.join(name)).unwrap()
    }

    fn no_temp(&self) {
        assert!(fs::read_dir(&self.0).unwrap().all(|entry| !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".pakt-tmp-")));
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn success(out: Output) -> Output {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn failure(out: Output, exit: i32, code: &str) -> String {
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert_eq!(out.status.code(), Some(exit), "{stderr}");
    assert!(stderr.contains(code), "{stderr}");
    stderr
}

fn superblock(bytes: &[u8]) -> Superblock {
    Superblock::from_bytes(&bytes[bytes.len() - 1024..bytes.len() - 512]).unwrap()
}

#[test]
fn cli_rekey_validates_options_without_argv_password_or_env_fallback() {
    let dir = TestDir::new();
    for tail in [
        &[][..],
        &["--old-plaintext"][..],
        &["--new-plaintext"][..],
        &[
            "--old-plaintext",
            "--old-identity",
            "key",
            "--new-plaintext",
        ],
        &[
            "--old-plaintext",
            "--new-plaintext",
            "--new-recipient",
            "bad",
        ],
        &["--old-plaintext", "--new-plaintext", "--new-plaintext"],
        &[
            "--old-plaintext",
            "--new-plaintext",
            "--sign-key",
            "key",
            "--drop-signature",
        ],
        &[
            "--old-plaintext",
            "--new-plaintext",
            "--sign-key",
            "--drop-signature",
        ],
        &["--old-plaintext", "--new-plaintext", "--shred-old-slot"],
        &[
            "--old-plaintext",
            "--new-plaintext",
            "--confirm-shred-old-slot",
        ],
        &[
            "--old-plaintext",
            "--new-plaintext",
            "--shred-old-slot",
            "--confirm-shred-old-slot",
            "--shred-old-slot",
        ],
        &[
            "--old-plaintext",
            "--new-plaintext",
            "--shred-old-slot",
            "--confirm-shred-old-slot",
            "--confirm-shred-old-slot",
        ],
        &["--old-plaintext", "--new-recipient", "bad"],
    ] {
        let mut args = vec!["rekey", "input.pakt", "-o", "out.pakt"];
        args.extend_from_slice(tail);
        failure(dir.run(&args), 2, "E_ARG");
    }
    let stderr = failure(
        dir.run(&[
            "rekey",
            "input.pakt",
            "-o",
            "out.pakt",
            "--old-password=test-secret-marker",
            "--new-plaintext",
        ]),
        2,
        "E_ARG",
    );
    assert!(!stderr.contains("test-secret-marker"));
    assert!(!dir.0.join("out.pakt").exists());
    dir.no_temp();
}

#[test]
fn cli_rekey_rejects_existing_targets_aliases_and_invalid_source() {
    let dir = TestDir::new();
    success(dir.run(&["pack", "-o", "input.pakt", "--plaintext", "data.txt"]));
    let before = dir.read("input.pakt");
    fs::hard_link(dir.0.join("input.pakt"), dir.0.join("alias.pakt")).unwrap();
    fs::write(dir.0.join("existing.pakt"), b"keep me").unwrap();
    for out in ["input.pakt", "./input.pakt", "alias.pakt", "existing.pakt"] {
        failure(
            dir.run(&[
                "rekey",
                "input.pakt",
                "-o",
                out,
                "--old-plaintext",
                "--new-plaintext",
            ]),
            2,
            "E_ARG",
        );
    }
    assert_eq!(dir.read("input.pakt"), before);
    assert_eq!(dir.read("alias.pakt"), before);
    assert_eq!(dir.read("existing.pakt"), b"keep me");
    fs::write(dir.0.join("short.pakt"), b"not an archive").unwrap();
    failure(
        dir.run(&[
            "rekey",
            "short.pakt",
            "-o",
            "out.pakt",
            "--old-plaintext",
            "--new-plaintext",
        ]),
        2,
        "E_TRUNCATED",
    );
    assert_eq!(dir.read("short.pakt"), b"not an archive");
    assert!(!dir.0.join("out.pakt").exists());
    dir.no_temp();
}

#[test]
fn cli_rekey_requires_explicit_signature_decision_and_preserves_fec() {
    let dir = TestDir::new();
    for index in 0..4 {
        fs::write(
            dir.0.join(format!("f{index}.bin")),
            vec![index; 4 * 1024 * 1024],
        )
        .unwrap();
    }
    success(dir.run(&["sign-keygen", "--secret-out", "sign-a.key"]));
    let key = success(dir.run(&["sign-keygen", "--secret-out", "sign-b.key"]));
    let fingerprint = std::str::from_utf8(&key.stdout).unwrap().trim();
    success(dir.run(&[
        "pack",
        "-o",
        "input.pakt",
        "--plaintext",
        "--fec=4,2",
        "--codec",
        "paktlz",
        "--sign-key",
        "sign-a.key",
        "f0.bin",
        "f1.bin",
        "f2.bin",
        "f3.bin",
    ]));
    let before = dir.read("input.pakt");
    let old_sb = superblock(&before);
    let common = [
        "rekey",
        "input.pakt",
        "-o",
        "out.pakt",
        "--old-plaintext",
        "--new-plaintext",
    ];
    failure(dir.run(&common), 2, "E_ARG");
    assert!(!dir.0.join("out.pakt").exists());
    let mut resign = common.to_vec();
    resign.extend(["--sign-key", "sign-b.key"]);
    success(dir.run(&resign));
    success(dir.run(&["verify", "out.pakt", "--plaintext", "--trust", fingerprint]));
    let after = dir.read("out.pakt");
    let new_sb = superblock(&after);
    assert_eq!(new_sb.generation, 2);
    assert_eq!(new_sb.fec_table_len, old_sb.fec_table_len);
    assert!(new_sb.fec_table_len > 0);
    let (a, b, n) = (
        old_sb.fec_table_offset as usize,
        new_sb.fec_table_offset as usize,
        new_sb.fec_table_len as usize,
    );
    assert_eq!(before[a..a + n], after[b..b + n]);
    assert!(after.starts_with(&before));
    let dropped = success(dir.run(&[
        "rekey",
        "out.pakt",
        "-o",
        "unsigned.pakt",
        "--old-plaintext",
        "--new-plaintext",
        "--drop-signature",
    ]));
    assert!(String::from_utf8_lossy(&dropped.stderr).contains("signature dropped"));
    let unsigned = dir.read("unsigned.pakt");
    assert!(unsigned.starts_with(&after));
    assert_eq!(superblock(&unsigned).flags & SB_FLAG_SIGNED, 0);
    success(dir.run(&["verify", "unsigned.pakt", "--plaintext"]));
    assert_eq!(dir.read("input.pakt"), before);
    dir.no_temp();
}

#[test]
fn cli_rekey_rotates_between_password_and_multiple_recipients() {
    let dir = TestDir::new();
    fs::write(dir.0.join("pw.txt"), b"test-file-fixture\r\n").unwrap();
    fs::write(dir.0.join("wrong.txt"), b"wrong-fixture\n").unwrap();
    let a = success(dir.run(&["keygen", "--secret-out", "a.key"]));
    let b = success(dir.run(&["keygen", "--secret-out", "b.key"]));
    let a = std::str::from_utf8(&a.stdout).unwrap().trim();
    let b = std::str::from_utf8(&b.stdout).unwrap().trim();
    success(dir.run(&["pack", "-o", "input.pakt", "--recipient", a, "data.txt"]));
    let before = dir.read("input.pakt");
    failure(
        dir.run(&[
            "rekey",
            "input.pakt",
            "-o",
            "pw.pakt",
            "--old-identity",
            "b.key",
            "--new-password-file",
            "pw.txt",
        ]),
        9,
        "E_UNLOCK_FAILED",
    );
    assert!(!dir.0.join("pw.pakt").exists());
    failure(
        dir.run(&[
            "rekey",
            "input.pakt",
            "-o",
            "pw.pakt",
            "--old-identity",
            "a.key",
            "--new-plaintext",
        ]),
        2,
        "E_ARG",
    );
    assert!(!dir.0.join("pw.pakt").exists());
    success(dir.run(&[
        "rekey",
        "input.pakt",
        "-o",
        "pw.pakt",
        "--old-identity",
        "a.key",
        "--new-password-file",
        "pw.txt",
    ]));
    success(dir.run(&["verify", "pw.pakt", "--password-file", "pw.txt"]));
    failure(
        dir.run(&[
            "rekey",
            "pw.pakt",
            "-o",
            "two.pakt",
            "--old-password-file",
            "wrong.txt",
            "--new-recipient",
            a,
        ]),
        9,
        "E_UNLOCK_FAILED",
    );
    assert!(!dir.0.join("two.pakt").exists());
    success(dir.run(&[
        "rekey",
        "pw.pakt",
        "-o",
        "two.pakt",
        "--old-password-file",
        "pw.txt",
        "--new-recipient",
        a,
        "--new-recipient",
        b,
    ]));
    for key in ["a.key", "b.key"] {
        success(dir.run(&["verify", "two.pakt", "--identity", key]));
    }
    let after = dir.read("two.pakt");
    assert!(after.starts_with(&dir.read("pw.pakt")));
    assert!(after.starts_with(&before));
    assert_eq!(superblock(&after).key_slot_count, 2);
    assert_eq!(dir.read("input.pakt"), before);
    dir.no_temp();
}

#[test]
fn cli_shred_changes_only_output_slots_and_warns_about_rollback() {
    let dir = TestDir::new();
    for args in [&["--help"][..], &["rekey", "--help"][..]] {
        let output = success(dir.run(args));
        let help = std::str::from_utf8(&output.stdout).unwrap();
        assert!(help.contains("[--shred-old-slot --confirm-shred-old-slot]"));
    }
    success(dir.run(&["pack", "-o", "input.pakt", "--plaintext", "data.txt"]));
    let before = dir.read("input.pakt");
    let run = success(dir.run(&[
        "rekey",
        "input.pakt",
        "-o",
        "out.pakt",
        "--old-plaintext",
        "--new-plaintext",
        "--shred-old-slot",
        "--confirm-shred-old-slot",
    ]));
    let warning = std::str::from_utf8(&run.stderr).unwrap();
    for phrase in [
        "irreversible in OUT",
        "backups, snapshots",
        "SSD/COW",
        "not physical erasure",
        "rollback",
    ] {
        assert!(warning.contains(phrase), "{warning}");
    }
    let after = dir.read("out.pakt");
    let mut expected = before.clone();
    let tail = expected.len() - 1024;
    expected[superblock(&before).key_slots_offset as usize..tail].fill(0);
    assert_eq!(&after[..before.len()], expected);
    assert_eq!(superblock(&after).generation, 2);
    success(dir.run(&["verify", "out.pakt", "--plaintext"]));
    assert_eq!(dir.read("input.pakt"), before);
    dir.no_temp();
}

#[test]
fn cli_shred_rejects_a_broken_deep_ancestor_without_publishing() {
    let dir = TestDir::new();
    success(dir.run(&["pack", "-o", "first.pakt", "--plaintext", "data.txt"]));
    let first_len = dir.read("first.pakt").len();
    success(dir.run(&[
        "rekey",
        "first.pakt",
        "-o",
        "second.pakt",
        "--old-plaintext",
        "--new-plaintext",
    ]));
    success(dir.run(&[
        "rekey",
        "second.pakt",
        "-o",
        "third.pakt",
        "--old-plaintext",
        "--new-plaintext",
    ]));
    let mut before = dir.read("third.pakt");
    before[first_len - 1024 + 504] ^= 1;
    before[first_len - 512 + 504] ^= 1;
    fs::write(dir.0.join("third.pakt"), &before).unwrap();
    success(dir.run(&["verify", "third.pakt", "--plaintext"]));
    failure(
        dir.run(&[
            "rekey",
            "third.pakt",
            "-o",
            "blocked.pakt",
            "--old-plaintext",
            "--new-plaintext",
            "--shred-old-slot",
            "--confirm-shred-old-slot",
        ]),
        3,
        "E_MAGIC",
    );
    assert!(!dir.0.join("blocked.pakt").exists());
    assert_eq!(dir.read("third.pakt"), before);
    dir.no_temp();
}
