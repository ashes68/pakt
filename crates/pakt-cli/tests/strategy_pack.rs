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
            "pakt-cli-strategy-{tag}-{}-{nanos}",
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
    Command::new(pakt_bin())
        .args(args)
        .output()
        .expect("run pakt binary")
}

#[test]
fn cli_coalesce_auto_filter_zstd_profile_roundtrip_and_conflicts() {
    let dir = TestDir::new("roundtrip");
    let src = dir.path().join("input");
    fs::create_dir_all(&src).unwrap();
    for i in 0..25usize {
        let body = format!(
            "message {}: {}\n",
            i,
            "shared cross-file context ".repeat(400)
        );
        fs::write(src.join(format!("log_{i:02}.txt")), body.as_bytes()).unwrap();
    }

    let arc = dir.path().join("coalesced.pakt");
    let out_str = arc.to_str().unwrap();
    let src_str = src.to_str().unwrap();
    let pack = run(&[
        "pack",
        "-o",
        out_str,
        "--plaintext",
        "--codec",
        "zstd",
        "--coalesce",
        "--auto-filter",
        "--zstd-profile",
        "balanced",
        "--threads",
        "4",
        src_str,
    ]);
    assert!(pack.status.success(), "pack failed: {:?}", pack.stderr);

    let verify = run(&["verify", out_str, "--plaintext"]);
    assert!(
        verify.status.success(),
        "verify failed: {:?}",
        verify.stderr
    );

    let dest = dir.path().join("dest");
    let dest_str = dest.to_str().unwrap();
    let extract = run(&["extract", out_str, "-C", dest_str, "--plaintext"]);
    assert!(
        extract.status.success(),
        "extract failed: {:?}",
        extract.stderr
    );
    for i in 0..25usize {
        let rel = format!("input/log_{i:02}.txt");
        assert_eq!(
            fs::read(dest.join(&rel)).unwrap(),
            fs::read(src.join(format!("log_{i:02}.txt"))).unwrap(),
        );
    }

    // Mutual-exclusion and duplicate-flag rejections must not create an output.
    let bad1 = dir.path().join("bad1.pakt");
    let bad2 = dir.path().join("bad2.pakt");
    let bad3 = dir.path().join("bad3.pakt");
    let bad4 = dir.path().join("bad4.pakt");
    for (out, extra) in [
        (bad1.as_path(), vec!["--coalesce", "--compete"]),
        (bad2.as_path(), vec!["--auto-filter", "--filter", "bcj-x86"]),
        (
            bad3.as_path(),
            vec!["--codec", "paktlz", "--zstd-profile", "max"],
        ),
        (bad4.as_path(), vec!["--coalesce", "--coalesce"]),
    ] {
        let mut args = vec!["pack", "-o", out.to_str().unwrap(), "--plaintext"];
        args.extend(extra.iter().copied());
        args.push(src_str);
        let result = run(&args);
        assert!(!result.status.success(), "unexpected success for {extra:?}");
        assert!(!out.exists(), "conflicting flags must not write {out:?}");
    }
}
