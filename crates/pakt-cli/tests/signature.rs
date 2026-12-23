use pakt_crypto::signature::SigningKeyPair;
use pakt_spec::crc32c::crc32c;
use pakt_spec::superblock::Superblock;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

const SIG_LEN: usize = 5405;
const SB_TAIL_LEN: usize = 1024;
const SB_LEN: usize = 512;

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
            "pakt-sign-test-{tag}-{}-{nanos}",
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

fn sign_keygen(dir: &Path, tag: &str) -> (PathBuf, String) {
    let secret = dir.join(format!("{tag}.signkey"));
    let fp_file = dir.join(format!("{tag}.fingerprint"));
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
    assert!(fp.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    assert_eq!(fs::read_to_string(&fp_file).unwrap(), format!("{fp}\n"));
    (secret, fp)
}

fn write_sb_pair(raw: &mut [u8], sb: &[u8]) {
    let n = raw.len();
    raw[n - SB_TAIL_LEN..n - SB_LEN].copy_from_slice(sb);
    raw[n - SB_LEN..].copy_from_slice(sb);
}

fn refresh_sb_crc(sb: &mut [u8]) {
    let crc = crc32c(&sb[..140]);
    sb[140..144].copy_from_slice(&crc.to_le_bytes());
}

fn superblock_primary(raw: &[u8]) -> &[u8] {
    let off = raw.len() - SB_TAIL_LEN;
    &raw[off..off + SB_LEN]
}

fn signature_offset(raw: &[u8]) -> usize {
    let sb = superblock_primary(raw);
    u64::from_le_bytes(sb[128..136].try_into().unwrap()) as usize
}

#[test]
fn cli_sign_keygen_contract_no_overwrite_and_rejects_same_path() {
    let dir = TestDir::new("signkeygen");
    let secret = dir.path().join("key.bin");
    let fp_file = dir.path().join("key.fp");
    let secret_s = secret.to_str().unwrap();
    let fp_s = fp_file.to_str().unwrap();

    let out = run(&[
        "sign-keygen",
        "--secret-out",
        secret_s,
        "--fingerprint-out",
        fp_s,
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let printed = stdout(&out);
    assert_eq!(printed.len(), 65, "{printed:?}");
    assert!(printed.ends_with('\n'));
    let fp = printed.trim();
    assert_eq!(fp.len(), 64);
    assert!(fp.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));

    let secret_bytes = fs::read(&secret).unwrap();
    assert_eq!(secret_bytes.len(), 80);
    assert_eq!(&secret_bytes[..8], b"PAKSIGN1");
    assert_eq!(&secret_bytes[8..10], &[1, 0]);
    assert_eq!(&secret_bytes[10..12], &[1, 0]);
    assert_eq!(&secret_bytes[12..16], &[0, 0, 0, 0]);
    assert_eq!(fs::read_to_string(&fp_file).unwrap(), format!("{fp}\n"));
    let parsed = SigningKeyPair::from_file_bytes(&secret_bytes).unwrap();
    let mut hex = String::new();
    for byte in parsed.fingerprint() {
        hex.push_str(&format!("{byte:02x}"));
    }
    assert_eq!(hex, fp);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&secret).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&fp_file).unwrap().permissions().mode() & 0o777,
            0o644
        );
    }

    // Existing outputs must never be overwritten.
    let out = run(&[
        "sign-keygen",
        "--secret-out",
        secret_s,
        "--fingerprint-out",
        fp_s,
    ]);
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(stderr(&out).contains("already exists"), "{}", stderr(&out));
    assert_eq!(fs::read(&secret).unwrap(), secret_bytes);
    assert_eq!(fs::read_to_string(&fp_file).unwrap(), format!("{fp}\n"));

    let out = run(&["sign-keygen", "--secret-out", secret_s]);
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert_eq!(fs::read(&secret).unwrap(), secret_bytes);

    // Two paths must differ.
    let same = dir.path().join("same.out");
    let same_s = same.to_str().unwrap();
    let out = run(&[
        "sign-keygen",
        "--secret-out",
        same_s,
        "--fingerprint-out",
        same_s,
    ]);
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(stderr(&out).contains("E_ARG"), "{}", stderr(&out));
    assert!(!same.exists());

    // Existing fingerprint output fails before creating the secret output.
    let existing = dir.path().join("existing.fp");
    fs::write(&existing, b"keep").unwrap();
    let fresh_secret = dir.path().join("fresh.key");
    let out = run(&[
        "sign-keygen",
        "--secret-out",
        fresh_secret.to_str().unwrap(),
        "--fingerprint-out",
        existing.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(!fresh_secret.exists());
    assert_eq!(fs::read(&existing).unwrap(), b"keep");

    // Missing required argument.
    let out = run(&["sign-keygen"]);
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(stderr(&out).contains("E_ARG"), "{}", stderr(&out));
}

#[cfg(unix)]
#[test]
fn cli_sign_keygen_and_sign_input_reject_symlinks() {
    use std::os::unix::fs::symlink;

    let dir = TestDir::new("signsymlink");
    let target = dir.path().join("target");
    fs::write(&target, b"x").unwrap();
    let link = dir.path().join("link.key");
    symlink(&target, &link).unwrap();
    let out = run(&["sign-keygen", "--secret-out", link.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(stderr(&out).contains("symlink"), "{}", stderr(&out));
    assert_eq!(fs::read(&target).unwrap(), b"x");

    let (key, _fp) = sign_keygen(dir.path(), "real");
    let key_link = dir.path().join("key-link");
    symlink(&key, &key_link).unwrap();
    let input = dir.path().join("in.txt");
    fs::write(&input, b"hello").unwrap();
    let archive = dir.path().join("out.pakt");
    let out = run(&[
        "pack",
        "-o",
        archive.to_str().unwrap(),
        "--plaintext",
        "--sign-key",
        key_link.to_str().unwrap(),
        input.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(stderr(&out).contains("symlink"), "{}", stderr(&out));
    assert!(!archive.exists());

    let fp_link = dir.path().join("fp-link");
    let fp_target = dir.path().join("real.fingerprint");
    symlink(&fp_target, &fp_link).unwrap();
    let out = run(&[
        "sign-keygen",
        "--secret-out",
        dir.path().join("new.key").to_str().unwrap(),
        "--fingerprint-out",
        fp_link.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(stderr(&out).contains("symlink"), "{}", stderr(&out));
    assert!(!dir.path().join("new.key").exists());
}

#[test]
fn cli_pack_sign_key_verify_trust_list_extract_inspect() {
    let dir = TestDir::new("packsign");
    let (key, fp) = sign_keygen(dir.path(), "sign");
    let input = dir.path().join("hello.txt");
    fs::write(&input, b"signed hello, pakt!").unwrap();
    let input_s = input.to_str().unwrap();
    let key_s = key.to_str().unwrap();

    let unsigned = dir.path().join("unsigned.pakt");
    let signed = dir.path().join("signed.pakt");
    let out = run(&[
        "pack",
        "-o",
        unsigned.to_str().unwrap(),
        "--plaintext",
        input_s,
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let out = run(&[
        "pack",
        "-o",
        signed.to_str().unwrap(),
        "--plaintext",
        "--sign-key",
        key_s,
        input_s,
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let unsigned_bytes = fs::read(&unsigned).unwrap();
    let signed_bytes = fs::read(&signed).unwrap();
    assert_eq!(signed_bytes.len(), unsigned_bytes.len() + SIG_LEN);

    let sig_off = signature_offset(&signed_bytes);
    assert_eq!(sig_off + SIG_LEN, signed_bytes.len() - SB_TAIL_LEN);
    let sb = superblock_primary(&signed_bytes);
    assert_eq!(u32::from_le_bytes(sb[12..16].try_into().unwrap()) & 1, 1);
    assert_eq!(u32::from_le_bytes(sb[136..140].try_into().unwrap()), 5405);

    let unsigned_list = run(&["list", unsigned.to_str().unwrap(), "--plaintext"]);
    assert!(unsigned_list.status.success());
    let unsigned_verify = run(&["verify", unsigned.to_str().unwrap(), "--plaintext"]);
    assert!(unsigned_verify.status.success());
    assert!(!stdout(&unsigned_verify).contains("key_fingerprint"));

    let signed_verify = run(&["verify", signed.to_str().unwrap(), "--plaintext"]);
    assert!(
        signed_verify.status.success(),
        "stderr: {}",
        stderr(&signed_verify)
    );
    let text = stdout(&signed_verify);
    let lines: Vec<&str> = text.lines().collect();
    let mirror_idx = lines
        .iter()
        .position(|l| *l == "used_mirror: false")
        .unwrap();
    assert_eq!(lines[mirror_idx + 1], format!("key_fingerprint: {fp}"));
    assert_eq!(lines[mirror_idx + 2], "signature_trusted: false");
    assert_eq!(lines[mirror_idx + 3], "file: hello.txt (19 bytes)");
    assert_eq!(lines[0], "OK");

    let trusted = run(&[
        "verify",
        signed.to_str().unwrap(),
        "--plaintext",
        "--trust",
        &fp,
    ]);
    assert!(trusted.status.success(), "stderr: {}", stderr(&trusted));
    assert!(stdout(&trusted).contains("signature_trusted: true\n"));

    let upper = fp.to_uppercase();
    let trusted_upper = run(&[
        "verify",
        signed.to_str().unwrap(),
        "--plaintext",
        "--trust",
        &upper,
    ]);
    assert!(
        trusted_upper.status.success(),
        "stderr: {}",
        stderr(&trusted_upper)
    );
    assert!(stdout(&trusted_upper).contains("signature_trusted: true\n"));

    let wrong_fp = format!(
        "{}{}",
        if fp.starts_with('0') { "1" } else { "0" },
        &fp[1..]
    );
    let mismatch = run(&[
        "verify",
        signed.to_str().unwrap(),
        "--plaintext",
        "--trust",
        &wrong_fp,
    ]);
    assert_eq!(
        mismatch.status.code(),
        Some(22),
        "stderr: {}",
        stderr(&mismatch)
    );
    assert!(
        stderr(&mismatch).contains("E_SIGNATURE"),
        "{}",
        stderr(&mismatch)
    );

    let bad_hex = run(&[
        "verify",
        signed.to_str().unwrap(),
        "--plaintext",
        "--trust",
        &"z".repeat(64),
    ]);
    assert_eq!(
        bad_hex.status.code(),
        Some(2),
        "stderr: {}",
        stderr(&bad_hex)
    );
    assert!(stderr(&bad_hex).contains("E_ARG"), "{}", stderr(&bad_hex));

    let short_hex = run(&[
        "verify",
        signed.to_str().unwrap(),
        "--plaintext",
        "--trust",
        "abcd",
    ]);
    assert_eq!(
        short_hex.status.code(),
        Some(2),
        "stderr: {}",
        stderr(&short_hex)
    );
    assert!(
        stderr(&short_hex).contains("E_ARG"),
        "{}",
        stderr(&short_hex)
    );

    let unsigned_trust = run(&[
        "verify",
        unsigned.to_str().unwrap(),
        "--plaintext",
        "--trust",
        &fp,
    ]);
    assert_eq!(
        unsigned_trust.status.code(),
        Some(22),
        "stderr: {}",
        stderr(&unsigned_trust)
    );
    assert!(stderr(&unsigned_trust).contains("E_SIGNATURE"));
    assert!(unsigned_verify.status.success());

    let signed_list = run(&["list", signed.to_str().unwrap(), "--plaintext"]);
    assert!(
        signed_list.status.success(),
        "stderr: {}",
        stderr(&signed_list)
    );
    assert_eq!(stdout(&signed_list), stdout(&unsigned_list));

    let extract_dir = dir.path().join("extract");
    let out = run(&[
        "extract",
        signed.to_str().unwrap(),
        "-C",
        extract_dir.to_str().unwrap(),
        "--plaintext",
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(
        fs::read(extract_dir.join("hello.txt")).unwrap(),
        b"signed hello, pakt!"
    );

    let inspect = run(&["inspect", signed.to_str().unwrap(), "--all-fields"]);
    assert!(inspect.status.success(), "stderr: {}", stderr(&inspect));
    let inspect_text = stdout(&inspect);
    assert!(inspect_text.contains("flags: 0x9"), "{inspect_text}");
    assert!(
        inspect_text.contains("signature_len: 5405"),
        "{inspect_text}"
    );
    assert!(inspect_text.contains(&format!("signature_offset: {sig_off}")));
}

#[test]
fn cli_sign_preserves_fields_is_deterministic_and_validates_input() {
    let dir = TestDir::new("signarchive");
    let (key, fp) = sign_keygen(dir.path(), "sign");
    let (other_key, other_fp) = sign_keygen(dir.path(), "other");
    let key_s = key.to_str().unwrap();
    let other_s = other_key.to_str().unwrap();
    let input = dir.path().join("note.txt");
    fs::write(&input, b"password signed archive").unwrap();

    let unsigned = dir.path().join("unsigned.pakt");
    let out = run(&[
        "pack",
        "-o",
        unsigned.to_str().unwrap(),
        "-p",
        "correct horse",
        input.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let unsigned_bytes = fs::read(&unsigned).unwrap();
    let old_sb = superblock_primary(&unsigned_bytes).to_vec();

    let signed = dir.path().join("signed.pakt");
    let out = run(&[
        "sign",
        unsigned.to_str().unwrap(),
        "-o",
        signed.to_str().unwrap(),
        "-p",
        "correct horse",
        "--sign-key",
        key_s,
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains(&fp), "{}", stdout(&out));
    let signed_bytes = fs::read(&signed).unwrap();
    assert_eq!(signed_bytes.len(), unsigned_bytes.len() + SIG_LEN);
    assert_eq!(fs::read(&unsigned).unwrap(), unsigned_bytes);

    let new_sb = superblock_primary(&signed_bytes);
    assert_eq!(
        u32::from_le_bytes(new_sb[12..16].try_into().unwrap()),
        u32::from_le_bytes(old_sb[12..16].try_into().unwrap()) | 1
    );
    assert_eq!(&new_sb[16..128], &old_sb[16..128]);
    assert_eq!(&new_sb[144..240], &old_sb[144..240]);
    assert_eq!(&new_sb[272..504], &old_sb[272..504]);
    assert_eq!(&new_sb[504..512], b"PAKTSB01");
    let old_sig_off = signature_offset(&signed_bytes);
    assert_eq!(old_sig_off + SIG_LEN, signed_bytes.len() - SB_TAIL_LEN);

    let verify = run(&[
        "verify",
        signed.to_str().unwrap(),
        "-p",
        "correct horse",
        "--trust",
        &fp,
    ]);
    assert!(verify.status.success(), "stderr: {}", stderr(&verify));
    assert!(stdout(&verify).contains(&format!("key_fingerprint: {fp}\n")));
    assert!(stdout(&verify).contains("signature_trusted: true\n"));

    // Same archive + same key is byte-identical across repeated sign runs.
    let resigned = dir.path().join("resigned.pakt");
    let out = run(&[
        "sign",
        signed.to_str().unwrap(),
        "-o",
        resigned.to_str().unwrap(),
        "-p",
        "correct horse",
        "--sign-key",
        key_s,
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(fs::read(&resigned).unwrap(), signed_bytes);

    // Re-signing with another key keeps the archive length and replaces only
    // the signature/superblock pair; the original signed file is untouched.
    let other_signed = dir.path().join("other-signed.pakt");
    let out = run(&[
        "sign",
        signed.to_str().unwrap(),
        "-o",
        other_signed.to_str().unwrap(),
        "-p",
        "correct horse",
        "--sign-key",
        other_s,
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let other_bytes = fs::read(&other_signed).unwrap();
    assert_eq!(other_bytes.len(), signed_bytes.len());
    assert_eq!(signature_offset(&other_bytes), old_sig_off);
    assert_ne!(other_bytes, signed_bytes);
    assert_eq!(&fs::read(&signed).unwrap(), &signed_bytes);
    let verify = run(&[
        "verify",
        other_signed.to_str().unwrap(),
        "-p",
        "correct horse",
        "--trust",
        &other_fp,
    ]);
    assert!(verify.status.success(), "stderr: {}", stderr(&verify));
    assert!(stdout(&verify).contains("signature_trusted: true\n"));

    // Same input and output path is rejected before changing anything.
    let same = dir.path().join("same.pakt");
    fs::write(&same, &signed_bytes).unwrap();
    let out = run(&[
        "sign",
        same.to_str().unwrap(),
        "-o",
        same.to_str().unwrap(),
        "-p",
        "correct horse",
        "--sign-key",
        key_s,
    ]);
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(stderr(&out).contains("E_ARG"), "{}", stderr(&out));
    assert_eq!(fs::read(&same).unwrap(), signed_bytes);
    assert_no_temp_files(dir.path());

    // Wrong password fails during full input verification; no output written.
    let no_out = dir.path().join("wrong-pass.pakt");
    let out = run(&[
        "sign",
        unsigned.to_str().unwrap(),
        "-o",
        no_out.to_str().unwrap(),
        "-p",
        "wrong pass",
        "--sign-key",
        key_s,
    ]);
    assert_eq!(out.status.code(), Some(9), "stderr: {}", stderr(&out));
    assert!(stderr(&out).contains("E_UNLOCK_FAILED"), "{}", stderr(&out));
    assert!(!no_out.exists());

    // Tampered signed input fails verification; no output written.
    let mut tampered = signed_bytes.clone();
    tampered[old_sig_off + 42] ^= 1;
    let tampered_path = dir.path().join("tampered.pakt");
    fs::write(&tampered_path, &tampered).unwrap();
    let no_out2 = dir.path().join("tampered-sign.pakt");
    let out = run(&[
        "sign",
        tampered_path.to_str().unwrap(),
        "-o",
        no_out2.to_str().unwrap(),
        "-p",
        "correct horse",
        "--sign-key",
        key_s,
    ]);
    assert_eq!(out.status.code(), Some(22), "stderr: {}", stderr(&out));
    assert!(stderr(&out).contains("E_SIGNATURE"), "{}", stderr(&out));
    assert!(!no_out2.exists());
    assert_no_temp_files(dir.path());
}

#[test]
fn cli_signed_tamper_and_error_order() {
    let dir = TestDir::new("signtamper");
    let (key, _fp) = sign_keygen(dir.path(), "sign");
    let input = dir.path().join("data.bin");
    fs::write(&input, vec![0x5Au8; 4096]).unwrap();
    let unsigned = dir.path().join("unsigned.pakt");
    let out = run(&[
        "pack",
        "-o",
        unsigned.to_str().unwrap(),
        "--plaintext",
        input.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let unsigned_bytes = fs::read(&unsigned).unwrap();
    let signed = dir.path().join("signed.pakt");
    let out = run(&[
        "sign",
        unsigned.to_str().unwrap(),
        "-o",
        signed.to_str().unwrap(),
        "--plaintext",
        "--sign-key",
        key.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let signed_bytes = fs::read(&signed).unwrap();
    let sig_off = signature_offset(&signed_bytes);

    // Single-signature and fingerprint tampering: E_SIGNATURE on verify/list/
    // extract; inspect does not verify signatures and still succeeds.
    for (name, block_offset) in [
        ("ed25519", 42usize),
        ("mldsa65", 2064usize),
        ("fingerprint", 5373usize),
    ] {
        let mut raw = signed_bytes.clone();
        raw[sig_off + block_offset] ^= 1;
        let path = dir.path().join(format!("bad-{name}.pakt"));
        fs::write(&path, &raw).unwrap();
        let out = run(&["verify", path.to_str().unwrap(), "--plaintext"]);
        assert_eq!(
            out.status.code(),
            Some(22),
            "{name} verify stderr: {}",
            stderr(&out)
        );
        assert!(stderr(&out).contains("E_SIGNATURE"), "{}", stderr(&out));
        let out = run(&["list", path.to_str().unwrap(), "--plaintext"]);
        assert_eq!(
            out.status.code(),
            Some(22),
            "{name} list stderr: {}",
            stderr(&out)
        );
        assert!(stderr(&out).contains("E_SIGNATURE"), "{}", stderr(&out));
        let extract_dir = dir.path().join(format!("extract-{name}"));
        let out = run(&[
            "extract",
            path.to_str().unwrap(),
            "-C",
            extract_dir.to_str().unwrap(),
            "--plaintext",
        ]);
        assert_eq!(
            out.status.code(),
            Some(22),
            "{name} extract stderr: {}",
            stderr(&out)
        );
        assert!(stderr(&out).contains("E_SIGNATURE"), "{}", stderr(&out));
        let out = run(&["inspect", path.to_str().unwrap()]);
        assert!(
            out.status.success(),
            "{name} inspect stderr: {}",
            stderr(&out)
        );
    }

    // SignatureBlock structural error: E_FORMAT.
    let mut raw = signed_bytes.clone();
    raw[sig_off] = 3; // alg_count
    let path = dir.path().join("bad-struct.pakt");
    fs::write(&path, &raw).unwrap();
    let out = run(&["verify", path.to_str().unwrap(), "--plaintext"]);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    assert!(stderr(&out).contains("E_FORMAT"), "{}", stderr(&out));

    // T22 signed: sb_mac flipped in both copies with refreshed CRC32C must
    // report E_SIGNATURE because signature verification precedes sb_mac.
    let mut raw = signed_bytes.clone();
    for base in [raw.len() - SB_TAIL_LEN, raw.len() - SB_LEN] {
        raw[base + 240] ^= 1;
        let mut copy = raw[base..base + SB_LEN].to_vec();
        refresh_sb_crc(&mut copy);
        raw[base..base + SB_LEN].copy_from_slice(&copy);
    }
    let path = dir.path().join("t22-signed.pakt");
    fs::write(&path, &raw).unwrap();
    let out = run(&["verify", path.to_str().unwrap(), "--plaintext"]);
    assert_eq!(out.status.code(), Some(22), "stderr: {}", stderr(&out));
    assert!(stderr(&out).contains("E_SIGNATURE"), "{}", stderr(&out));

    // T22 unsigned keeps E_SB_MAC.
    let mut raw = unsigned_bytes.clone();
    for base in [raw.len() - SB_TAIL_LEN, raw.len() - SB_LEN] {
        raw[base + 240] ^= 1;
        let mut copy = raw[base..base + SB_LEN].to_vec();
        refresh_sb_crc(&mut copy);
        raw[base..base + SB_LEN].copy_from_slice(&copy);
    }
    let path = dir.path().join("t22-unsigned.pakt");
    fs::write(&path, &raw).unwrap();
    let out = run(&["verify", path.to_str().unwrap(), "--plaintext"]);
    assert_eq!(out.status.code(), Some(11), "stderr: {}", stderr(&out));
    assert!(stderr(&out).contains("E_SB_MAC"), "{}", stderr(&out));

    // Valid signature but wrong sb_mac (signed without knowing the DEK):
    // attacker recomputes sb_mac field, refreshes CRC and re-signs the modified
    // superblock with the signing key only -> E_SB_MAC.
    let mut raw = signed_bytes.clone();
    let mut sb = superblock_primary(&raw).to_vec();
    sb[240] ^= 1;
    refresh_sb_crc(&mut sb);
    write_sb_pair(&mut raw, &sb);
    let parsed_key = SigningKeyPair::from_file_bytes(&fs::read(&key).unwrap()).unwrap();
    let message: [u8; 272] = sb[..272].try_into().unwrap();
    let block = parsed_key.sign_superblock(&message).unwrap().encode();
    raw[sig_off..sig_off + SIG_LEN].copy_from_slice(&block);
    let path = dir.path().join("valid-sig-bad-mac.pakt");
    fs::write(&path, &raw).unwrap();
    let out = run(&["verify", path.to_str().unwrap(), "--plaintext"]);
    assert_eq!(out.status.code(), Some(11), "stderr: {}", stderr(&out));
    assert!(stderr(&out).contains("E_SB_MAC"), "{}", stderr(&out));

    // FEC archives remain rejected before M3-S2 for verify/sign.
    // Use a structurally valid 4+64N table length (68) so the historical
    // E_SUITE_UNSUPPORTED placeholder still wins over format rejection.
    let mut raw = unsigned_bytes.clone();
    let mut sb = superblock_primary(&raw).to_vec();
    let old_flags = u32::from_le_bytes(sb[12..16].try_into().unwrap());
    sb[12..16].copy_from_slice(&(old_flags | 2).to_le_bytes());
    sb[116..124].copy_from_slice(&1u64.to_le_bytes());
    sb[124..128].copy_from_slice(&68u32.to_le_bytes());
    refresh_sb_crc(&mut sb);
    write_sb_pair(&mut raw, &sb);
    let fec = dir.path().join("fec.pakt");
    fs::write(&fec, &raw).unwrap();
    let out = run(&["verify", fec.to_str().unwrap(), "--plaintext"]);
    assert_eq!(out.status.code(), Some(7), "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("E_SUITE_UNSUPPORTED"),
        "{}",
        stderr(&out)
    );
    let fec_out = dir.path().join("fec-signed.pakt");
    let out = run(&[
        "sign",
        fec.to_str().unwrap(),
        "-o",
        fec_out.to_str().unwrap(),
        "--plaintext",
        "--sign-key",
        key.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(7), "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("E_SUITE_UNSUPPORTED"),
        "{}",
        stderr(&out)
    );
    assert!(!fec_out.exists());
    assert_no_temp_files(dir.path());

    // Unlock happens before signature checks: wrong password on a signed
    // password archive reports E_UNLOCK_FAILED even when its signature is bad.
    let p_unsigned = dir.path().join("p-unsigned.pakt");
    let out = run(&[
        "pack",
        "-o",
        p_unsigned.to_str().unwrap(),
        "-p",
        "pw1",
        input.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let p_signed = dir.path().join("p-signed.pakt");
    let out = run(&[
        "sign",
        p_unsigned.to_str().unwrap(),
        "-o",
        p_signed.to_str().unwrap(),
        "-p",
        "pw1",
        "--sign-key",
        key.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let mut raw = fs::read(&p_signed).unwrap();
    let off = signature_offset(&raw);
    raw[off + 900] ^= 1;
    let bad = dir.path().join("p-signed-bad.pakt");
    fs::write(&bad, &raw).unwrap();
    let out = run(&["verify", bad.to_str().unwrap(), "-p", "wrong"]);
    assert_eq!(out.status.code(), Some(9), "stderr: {}", stderr(&out));
    assert!(stderr(&out).contains("E_UNLOCK_FAILED"), "{}", stderr(&out));
    let out = run(&["verify", bad.to_str().unwrap(), "-p", "pw1"]);
    assert_eq!(out.status.code(), Some(22), "stderr: {}", stderr(&out));
    assert!(stderr(&out).contains("E_SIGNATURE"), "{}", stderr(&out));
}

#[test]
fn cli_invalid_sign_key_maps_errors_and_writes_nothing() {
    let dir = TestDir::new("badkey");
    let (key, _fp) = sign_keygen(dir.path(), "good");
    let good = fs::read(&key).unwrap();
    let input = dir.path().join("in.txt");
    fs::write(&input, b"hello key errors").unwrap();
    let cases: [(&str, Vec<u8>, i32, &str); 5] = [
        (
            "magic",
            {
                let mut v = good.clone();
                v[0] = b'X';
                v
            },
            3,
            "E_MAGIC",
        ),
        (
            "version",
            {
                let mut v = good.clone();
                v[8] = 2;
                v
            },
            4,
            "E_VERSION",
        ),
        (
            "kind",
            {
                let mut v = good.clone();
                v[10] = 2;
                v
            },
            1,
            "E_FORMAT",
        ),
        (
            "reserved",
            {
                let mut v = good.clone();
                v[12] = 1;
                v
            },
            1,
            "E_FORMAT",
        ),
        ("short", good[..79].to_vec(), 1, "E_FORMAT"),
    ];
    for (name, bytes, code, error) in cases {
        let key_path = dir.path().join(format!("bad-{name}.key"));
        fs::write(&key_path, &bytes).unwrap();
        let archive = dir.path().join(format!("bad-{name}.pakt"));
        let out = run(&[
            "pack",
            "-o",
            archive.to_str().unwrap(),
            "--plaintext",
            "--sign-key",
            key_path.to_str().unwrap(),
            input.to_str().unwrap(),
        ]);
        assert_eq!(
            out.status.code(),
            Some(code),
            "{name} stderr: {}",
            stderr(&out)
        );
        assert!(
            stderr(&out).contains(error),
            "{name} stderr: {}",
            stderr(&out)
        );
        assert!(!archive.exists(), "{name} wrote partial archive");
    }
    assert_no_temp_files(dir.path());
}

#[test]
fn cli_signed_recipient_and_generation_two_sign() {
    let dir = TestDir::new("signgen2");
    let (sign_key, fp) = sign_keygen(dir.path(), "sign");
    let sign_key_s = sign_key.to_str().unwrap();

    // Recipient mode pack --sign-key and verify/list/extract.
    let rec_key = dir.path().join("rec.key");
    let rec_pub = dir.path().join("rec.pub");
    let out = run(&[
        "keygen",
        "--secret-out",
        rec_key.to_str().unwrap(),
        "--public-out",
        rec_pub.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let public = stdout(&out).trim().to_string();
    let input = dir.path().join("hello.txt");
    fs::write(&input, b"recipient signed").unwrap();
    let rec_archive = dir.path().join("rec-signed.pakt");
    let out = run(&[
        "pack",
        "-o",
        rec_archive.to_str().unwrap(),
        "--recipient",
        &public,
        "--sign-key",
        sign_key_s,
        input.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let out = run(&[
        "verify",
        rec_archive.to_str().unwrap(),
        "--identity",
        rec_key.to_str().unwrap(),
        "--trust",
        &fp,
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("signature_trusted: true\n"));
    let out = run(&[
        "list",
        rec_archive.to_str().unwrap(),
        "--identity",
        rec_key.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("hello.txt"));
    let out = run(&[
        "verify",
        rec_archive.to_str().unwrap(),
        "--plaintext",
        "--trust",
        &fp,
    ]);
    assert_eq!(out.status.code(), Some(9), "stderr: {}", stderr(&out));

    // Build a valid generation=2 unsigned plaintext archive by appending a new
    // metadata-only generation (layout only; no brick payload changes), then
    // verify that `sign` supports generation >= 1 and preserves the chain.
    let input2 = dir.path().join("gen.txt");
    fs::write(&input2, b"generation two payload").unwrap();
    let gen1 = dir.path().join("gen1.pakt");
    let out = run(&[
        "pack",
        "-o",
        gen1.to_str().unwrap(),
        "--plaintext",
        input2.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let raw = fs::read(&gen1).unwrap();
    let old_len = raw.len();
    let old_sb = Superblock::from_bytes(superblock_primary(&raw)).unwrap();
    let old_primary = (old_len - SB_TAIL_LEN) as u64;
    let dir_len = old_sb.total_bricks as usize * pakt_spec::consts::BRICK_DIR_ENTRY_LEN;
    let old_dir =
        raw[old_sb.brick_dir_offset as usize..old_sb.brick_dir_offset as usize + dir_len].to_vec();
    let old_slots = raw[old_sb.key_slots_offset as usize..old_len - SB_TAIL_LEN].to_vec();
    let mut gen2 = raw.clone();
    gen2.extend_from_slice(&old_dir);
    let new_slots_offset = gen2.len() as u64;
    gen2.extend_from_slice(&old_slots);
    let mut sb = old_sb;
    sb.generation = 2;
    sb.prev_superblock = old_primary;
    sb.brick_dir_offset = old_len as u64;
    sb.key_slots_offset = new_slots_offset;
    sb.flags &= !1;
    sb.signature_offset = 0;
    sb.signature_len = 0;
    sb.sb_mac = [0u8; 32];
    let mut sb_bytes = sb.to_bytes().unwrap();
    let mac = pakt_crypto::hash::sb_mac(&[0u8; 32], &sb_bytes[..240]).unwrap();
    sb.sb_mac = mac;
    sb_bytes = sb.to_bytes().unwrap();
    gen2.extend_from_slice(&sb_bytes);
    gen2.extend_from_slice(&sb_bytes);
    let gen2_path = dir.path().join("gen2.pakt");
    fs::write(&gen2_path, &gen2).unwrap();
    let out = run(&["verify", gen2_path.to_str().unwrap(), "--plaintext"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let inspect = run(&["inspect", gen2_path.to_str().unwrap()]);
    assert!(inspect.status.success(), "stderr: {}", stderr(&inspect));
    assert!(
        stdout(&inspect).contains("generation: 2"),
        "{}",
        stdout(&inspect)
    );

    let gen2_signed = dir.path().join("gen2-signed.pakt");
    let out = run(&[
        "sign",
        gen2_path.to_str().unwrap(),
        "-o",
        gen2_signed.to_str().unwrap(),
        "--plaintext",
        "--sign-key",
        sign_key_s,
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let signed_bytes = fs::read(&gen2_signed).unwrap();
    assert_eq!(signed_bytes.len(), gen2.len() + SIG_LEN);
    let out = run(&[
        "verify",
        gen2_signed.to_str().unwrap(),
        "--plaintext",
        "--trust",
        &fp,
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("signature_trusted: true\n"));
    let inspect = run(&["inspect", gen2_signed.to_str().unwrap(), "--all-fields"]);
    assert!(inspect.status.success(), "stderr: {}", stderr(&inspect));
    let text = stdout(&inspect);
    assert!(text.contains("generation: 2"), "{text}");
    assert!(text.contains("flags: 0x9"), "{text}");

    let gen2_resigned = dir.path().join("gen2-resigned.pakt");
    let out = run(&[
        "sign",
        gen2_signed.to_str().unwrap(),
        "-o",
        gen2_resigned.to_str().unwrap(),
        "--plaintext",
        "--sign-key",
        sign_key_s,
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(fs::read(&gen2_resigned).unwrap(), signed_bytes);
    assert_no_temp_files(dir.path());
}
