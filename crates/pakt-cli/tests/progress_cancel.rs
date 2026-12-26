use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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
            "pakt-progress-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(args: &[&str]) -> Output {
    let mut cmd = Command::new(pakt_bin());
    cmd.args(args).env_remove("PAKT_PASSWORD");
    cmd.output().expect("spawn pakt")
}

fn ok(args: &[&str]) -> Output {
    let out = run(args);
    assert!(
        out.status.success(),
        "args={args:?} stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn assert_no_temp_files(dir: &Path) {
    if !dir.exists() {
        return;
    }
    for entry in fs::read_dir(dir).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with(".pakt-tmp-"),
            "temporary file left behind: {name} in {}",
            dir.display()
        );
    }
}

fn s(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn fixture_archive(tag: &str) -> (TestDir, PathBuf, PathBuf) {
    let dir = TestDir::new(tag);
    let input_dir = dir.join("input");
    fs::create_dir_all(input_dir.join("sub")).unwrap();
    fs::write(input_dir.join("a.bin"), vec![7u8; 2 * 1024 * 1024]).unwrap();
    fs::write(
        input_dir.join("sub").join("b.txt"),
        b"second payload".repeat(4096),
    )
    .unwrap();
    let archive = dir.join("fixture.pakt");
    ok(&[
        "pack",
        "-o",
        s(&archive),
        "--plaintext",
        s(&input_dir.join("a.bin")),
        s(&input_dir.join("sub")),
    ]);
    (dir, input_dir, archive)
}

#[test]
fn progress_is_tty_auto_for_pipes_and_progress_flag_draws_on_stderr_only() {
    let (dir, input_dir, archive) = fixture_archive("modes");

    // Non-TTY default must not emit progress noise.
    let plain_verify = ok(&["verify", s(&archive), "--plaintext"]);
    assert!(plain_verify.stderr.is_empty(), "{:?}", plain_verify.stderr);
    let progress_verify = ok(&["verify", s(&archive), "--plaintext", "--progress"]);
    assert_eq!(progress_verify.stdout, plain_verify.stdout);
    let verify_stderr = String::from_utf8_lossy(&progress_verify.stderr);
    assert!(verify_stderr.contains("verify ["), "{verify_stderr}");
    assert!(verify_stderr.contains("100.0%"), "{verify_stderr}");
    assert!(verify_stderr.contains("bricks"), "{verify_stderr}");
    assert!(verify_stderr.contains("rate "), "{verify_stderr}");
    assert!(verify_stderr.contains("elapsed "), "{verify_stderr}");
    assert!(verify_stderr.contains("eta "), "{verify_stderr}");
    assert!(!verify_stderr.contains("StreamFile"), "{verify_stderr}");

    // --no-progress keeps piped stderr empty and stdout unchanged.
    let no_progress_verify = ok(&["verify", s(&archive), "--plaintext", "--no-progress"]);
    assert!(no_progress_verify.stderr.is_empty());
    assert_eq!(no_progress_verify.stdout, plain_verify.stdout);

    let plain_list = ok(&["list", s(&archive), "--plaintext"]);
    let progress_list = ok(&["list", s(&archive), "--plaintext", "--progress"]);
    assert_eq!(progress_list.stdout, plain_list.stdout);
    assert!(String::from_utf8_lossy(&progress_list.stderr).contains("verify ["));

    // pack --progress must leave exact stdout string and archive format intact.
    let out_default = dir.join("default.pakt");
    let out_progress = dir.join("progress.pakt");
    let packed_default = ok(&[
        "pack",
        "-o",
        s(&out_default),
        "--plaintext",
        "--no-progress",
        s(&input_dir.join("a.bin")),
    ]);
    let packed_progress = ok(&[
        "pack",
        "-o",
        s(&out_progress),
        "--plaintext",
        "--progress",
        s(&input_dir.join("a.bin")),
    ]);
    assert!(String::from_utf8_lossy(&packed_progress.stderr).contains("pack ["));
    assert!(String::from_utf8_lossy(&packed_progress.stderr).contains("100.0%"));
    assert_eq!(
        fs::metadata(&out_default).unwrap().len(),
        fs::metadata(&out_progress).unwrap().len()
    );
    ok(&["verify", s(&out_default), "--plaintext"]);
    ok(&["verify", s(&out_progress), "--plaintext"]);
    assert_eq!(
        String::from_utf8_lossy(&packed_default.stdout).replace("default.pakt", "X"),
        String::from_utf8_lossy(&packed_progress.stdout).replace("progress.pakt", "X")
    );

    let extract_default_dir = dir.join("out-default");
    let extract_progress_dir = dir.join("out-progress");
    let ex_default = ok(&[
        "extract",
        s(&archive),
        "-C",
        s(&extract_default_dir),
        "--plaintext",
    ]);
    let ex_progress = ok(&[
        "extract",
        s(&archive),
        "-C",
        s(&extract_progress_dir),
        "--plaintext",
        "--progress",
    ]);
    assert!(ex_progress.status.success());
    assert_eq!(ex_default.stdout, ex_progress.stdout);
    let ex_stderr = String::from_utf8_lossy(&ex_progress.stderr);
    assert!(ex_stderr.contains("100.0%"), "{ex_stderr}");
    assert!(ex_stderr.contains("elapsed "), "{ex_stderr}");
    assert!(ex_stderr.contains("eta "), "{ex_stderr}");

    // Parameter conflicts and duplicates fail with E_ARG exit 2 before writing.
    let bad_out = dir.join("bad.pakt");
    let input_a = input_dir.join("a.bin");
    for flags in [
        &["--progress", "--no-progress"][..],
        &["--progress", "--progress"][..],
        &["--no-progress", "--no-progress"][..],
    ] {
        let mut args = vec!["pack", "-o", s(&bad_out), "--plaintext"];
        args.extend_from_slice(flags);
        args.push(s(&input_a));
        let bad = run(&args);
        assert_eq!(bad.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&bad.stderr).contains("E_ARG"));
        assert!(!bad_out.exists());
    }

    for cmd in [
        "pack", "extract", "verify", "list", "sign", "rekey", "repair",
    ] {
        let help = ok(&[cmd, "--help"]);
        assert!(
            String::from_utf8_lossy(&help.stdout).contains("--progress"),
            "{cmd} help missing --progress"
        );
    }
}

#[test]
fn sign_and_rekey_progress_preserve_stdout_and_output_bytes() {
    let (dir, _input, archive) = fixture_archive("sign-rekey");
    let key_file = dir.join("sign.key");
    pakt_engine::keygen_signing_key(&key_file, None).unwrap();

    let signed_a = dir.join("signed-a.pakt");
    let signed_b = dir.join("signed-b.pakt");
    ok(&[
        "sign",
        s(&archive),
        "-o",
        s(&signed_a),
        "--plaintext",
        "--sign-key",
        s(&key_file),
    ]);
    let signed_progress = ok(&[
        "sign",
        s(&archive),
        "-o",
        s(&signed_b),
        "--plaintext",
        "--sign-key",
        s(&key_file),
        "--progress",
    ]);
    assert!(String::from_utf8_lossy(&signed_progress.stderr).contains("sign ["));
    assert!(String::from_utf8_lossy(&signed_progress.stderr).contains("100.0%"));
    assert_eq!(fs::read(&signed_a).unwrap(), fs::read(&signed_b).unwrap());

    let rekey_a = dir.join("rekey-a.pakt");
    let rekey_b = dir.join("rekey-b.pakt");
    let rk_plain = ok(&[
        "rekey",
        s(&signed_a),
        "-o",
        s(&rekey_a),
        "--old-plaintext",
        "--new-plaintext",
        "--drop-signature",
    ]);
    assert!(!String::from_utf8_lossy(&rk_plain.stderr).contains("rekey ["));
    let rk_prog = ok(&[
        "rekey",
        s(&signed_a),
        "-o",
        s(&rekey_b),
        "--old-plaintext",
        "--new-plaintext",
        "--drop-signature",
        "--progress",
    ]);
    assert!(String::from_utf8_lossy(&rk_prog.stderr).contains("rekey ["));
    assert!(String::from_utf8_lossy(&rk_prog.stderr).contains("100.0%"));
    ok(&["verify", s(&rekey_a), "--plaintext"]);
    ok(&["verify", s(&rekey_b), "--plaintext"]);
    assert_eq!(
        fs::metadata(&rekey_a).unwrap().len(),
        fs::metadata(&rekey_b).unwrap().len()
    );
}

#[test]
fn pre_cancelled_token_maps_to_130_and_cleans_uncommitted_outputs() {
    use pakt_engine::CancelToken;
    let (dir, input_dir, archive) = fixture_archive("pre-cancel");
    let cancel = CancelToken::new();
    cancel.cancel();
    let original_bytes = fs::read(&archive).unwrap();
    let key_file = dir.join("sign.key");
    pakt_engine::keygen_signing_key(&key_file, None).unwrap();

    let pack_out = dir.join("pack-cancelled.pakt");
    let args: Vec<String> = [
        "pack",
        "-o",
        s(&pack_out),
        "--plaintext",
        s(&input_dir.join("a.bin")),
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect();
    let err = pakt_cli::cli::run_with_cancel(&args, &cancel).unwrap_err();
    assert_eq!(err.exit_code, 130);
    assert_eq!(err.message, "cancelled");
    assert!(!pack_out.exists());

    let extract_dir = dir.join("extract-cancelled");
    let args: Vec<String> = ["extract", s(&archive), "-C", s(&extract_dir), "--plaintext"]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let err = pakt_cli::cli::run_with_cancel(&args, &cancel).unwrap_err();
    assert_eq!(err.exit_code, 130);
    assert!(!extract_dir.exists());

    let sign_out = dir.join("sign-cancelled.pakt");
    let args: Vec<String> = [
        "sign",
        s(&archive),
        "-o",
        s(&sign_out),
        "--plaintext",
        "--sign-key",
        s(&key_file),
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect();
    let err = pakt_cli::cli::run_with_cancel(&args, &cancel).unwrap_err();
    assert_eq!(err.exit_code, 130);
    assert!(!sign_out.exists());

    let rekey_out = dir.join("rekey-cancelled.pakt");
    let args: Vec<String> = [
        "rekey",
        s(&archive),
        "-o",
        s(&rekey_out),
        "--old-plaintext",
        "--new-plaintext",
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect();
    let err = pakt_cli::cli::run_with_cancel(&args, &cancel).unwrap_err();
    assert_eq!(err.exit_code, 130);
    assert!(!rekey_out.exists());

    for repair_args in [
        vec!["repair", s(&archive), "--plaintext"],
        vec!["repair", s(&archive), "--missing", "0"],
    ] {
        let args: Vec<String> = repair_args.into_iter().map(str::to_string).collect();
        let err = pakt_cli::cli::run_with_cancel(&args, &cancel).unwrap_err();
        assert_eq!(err.exit_code, 130);
        assert_eq!(err.message, "cancelled");
        assert_eq!(fs::read(&archive).unwrap(), original_bytes);
    }

    assert_no_temp_files(&dir.0);
}

#[cfg(unix)]
#[test]
fn sigint_during_pack_cooperatively_cancels_and_cleans_temp_files() {
    let dir = TestDir::new("sigint-unix");
    let input = dir.join("large.bin");
    // Deterministic pseudo-random bytes make xz slow enough to cancel mid-pack.
    let mut data = vec![0u8; 64 * 1024 * 1024];
    let mut state = 0x1234_5678_9abc_def0u64;
    for chunk in data.chunks_mut(8) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let bytes = state.to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    fs::write(&input, &data).unwrap();
    drop(data);
    let out = dir.join("out.pakt");

    let mut child = Command::new(pakt_bin())
        .args([
            "pack",
            "-o",
            s(&out),
            "--plaintext",
            "--codec",
            "xz",
            "--progress",
            s(&input),
        ])
        .env_remove("PAKT_PASSWORD")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stderr = child.stderr.take().unwrap();
    let mut reader = BufReader::new(stderr);
    let mut first_line = String::new();
    let deadline = Instant::now() + Duration::from_secs(30);
    while first_line.is_empty() && Instant::now() < deadline {
        first_line.clear();
        reader.read_line(&mut first_line).unwrap();
        if first_line.is_empty() {
            break; // EOF before progress
        }
    }
    assert!(
        first_line.contains("pack ["),
        "first progress line: {first_line:?}"
    );

    let status = Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(status.success(), "kill -INT failed: {status}");

    let rest = read_until_exit(&mut child, &mut reader);
    assert_eq!(rest.0, Some(130), "stdout/stderr={:?}", rest);
    let combined_stderr = format!("{first_line}{}", String::from_utf8_lossy(&rest.1));
    assert!(
        combined_stderr.contains("pakt: cancelled"),
        "{combined_stderr}"
    );
    assert!(!out.exists(), "cancelled pack published output");
    assert_no_temp_files(&dir.0);
}

fn read_until_exit(
    child: &mut std::process::Child,
    stderr: &mut impl Read,
) -> (Option<i32>, Vec<u8>) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            let mut buf = Vec::new();
            stderr.read_to_end(&mut buf).unwrap();
            return (status.code(), buf);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("child did not exit within cancellation deadline");
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[cfg(windows)]
#[test]
fn ctrl_c_during_pack_cooperatively_cancels_when_console_group_available() {
    use std::os::windows::process::CommandExt;

    extern "system" {
        fn GenerateConsoleCtrlEvent(dwCtrlEvent: u32, dwProcessGroupId: u32) -> i32;
    }

    // CREATE_NEW_PROCESS_GROUP disables CTRL_C_EVENT by Windows convention;
    // CTRL_BREAK_EVENT (SIGBREAK) is enabled and follows the same cancel path.
    const CTRL_BREAK_EVENT: u32 = 1;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

    let dir = TestDir::new("ctrl-c-win");
    let input = dir.join("large.bin");
    let mut data = vec![0u8; 48 * 1024 * 1024];
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    for chunk in data.chunks_mut(8) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let bytes = state.to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    fs::write(&input, &data).unwrap();
    drop(data);
    let out = dir.join("out.pakt");

    let mut child = Command::new(pakt_bin())
        .args([
            "pack",
            "-o",
            s(&out),
            "--plaintext",
            "--codec",
            "xz",
            "--progress",
            s(&input),
        ])
        .env_remove("PAKT_PASSWORD")
        .creation_flags(CREATE_NEW_PROCESS_GROUP)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stderr = child.stderr.take().unwrap();
    let mut reader = BufReader::new(stderr);
    let mut first_line = String::new();
    reader.read_line(&mut first_line).unwrap();
    assert!(first_line.contains("pack ["), "{first_line}");

    let sent = unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, child.id()) };
    if sent == 0 {
        // CI hosts without a shared console cannot deliver console Ctrl events.
        let _ = child.kill();
        let _ = child.wait();
        eprintln!(
            "skipping console delivery: GenerateConsoleCtrlEvent unavailable in headless session"
        );
        assert_no_temp_files(&dir.0);
        return;
    }

    let (code, rest) = read_until_exit(&mut child, &mut reader);
    assert_eq!(code, Some(130));
    let combined = format!("{first_line}{}", String::from_utf8_lossy(&rest));
    assert!(combined.contains("pakt: cancelled"), "{combined}");
    assert!(!out.exists());
    assert_no_temp_files(&dir.0);
}

#[test]
fn inspect_keygen_and_bench_reject_progress_flags() {
    for args in [
        &["inspect", "x", "--progress"][..],
        &["keygen", "--secret-out", "x", "--progress"][..],
        &["bench", "kdf", "--no-progress"][..],
    ] {
        let out = run(args);
        assert_eq!(out.status.code(), Some(2), "args={args:?}");
    }
}
