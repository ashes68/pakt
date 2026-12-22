//! Portable file-name policy (`name_policy`, M0 v0.4 V0.13 + M1 E06).
//!
//! All policies enforce UTF-8, path shape/limits, no dot components, no
//! trailing space/dot, Windows-hostile characters/controls, and Windows
//! reserved device names (with extensions and superscript variants).
//!
//! `name_policy = 1` additionally requires each component to be NFC, rejects
//! case-fold/NFC path collisions via `K(c) = NFC(default_case_fold(NFC(c)))`,
//! and rejects any file entry whose key is an ancestor of another entry.
//! `name_policy = 0` allows case/NFC collisions (the target filesystem
//! decides at extraction time) but still rejects exact duplicate paths.

use crate::error::{ErrorCode, PaktError};
use alloc::string::String;
use alloc::vec::Vec;
use caseless::Caseless;
use unicode_normalization::UnicodeNormalization;

pub const NAME_POLICY_LOOSE: u8 = 0;
pub const NAME_POLICY_PORTABLE: u8 = 1;

const MAX_PATH_LEN: usize = 4096;
const MAX_COMPONENT_LEN: usize = 255;
const MAX_DEPTH: usize = 256;

const RESERVED_DEVICE_NAMES: [&str; 30] = [
    "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "COM1", "COM2", "COM3", "COM4", "COM5",
    "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8",
    "LPT9", "COM¹", "COM²", "COM³", "LPT¹", "LPT²", "LPT³",
];

fn path_err(msg: &'static str) -> PaktError {
    PaktError::new(ErrorCode::Path, msg)
}

fn format_err(msg: &'static str) -> PaktError {
    PaktError::new(ErrorCode::Format, msg)
}

fn is_reserved_device_name(component: &str) -> bool {
    let stem = component.split('.').next().unwrap_or("");
    RESERVED_DEVICE_NAMES
        .iter()
        .any(|name| stem.eq_ignore_ascii_case(name))
}

/// True when `component` is already in Unicode Normalization Form C.
pub fn is_nfc_component(component: &str) -> bool {
    let mut normalized = component.chars().nfc();
    let mut original = component.chars();
    loop {
        match (normalized.next(), original.next()) {
            (Some(left), Some(right)) if left == right => {}
            (None, None) => return true,
            _ => return false,
        }
    }
}

/// Normalize one path component to NFC.
pub fn normalize_component_nfc(component: &str) -> String {
    component.chars().nfc().collect()
}

/// Normalize every component of a `/`-separated archive path to NFC.
pub fn normalize_path_nfc(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for (index, component) in path.split('/').enumerate() {
        if index > 0 {
            out.push('/');
        }
        out.extend(component.chars().nfc());
    }
    out
}

/// Portable key component: `K(c) = NFC(default_case_fold(NFC(c)))`.
pub fn fold_key_component(component: &str) -> String {
    component.chars().nfc().default_case_fold().nfc().collect()
}

/// Portable key for a whole archive path: component keys joined by `/`.
pub fn path_key(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for (index, component) in path.split('/').enumerate() {
        if index > 0 {
            out.push('/');
        }
        out.push_str(&fold_key_component(component));
    }
    out
}

fn validate_single(path: &[u8], name_policy: u8) -> Result<&str, PaktError> {
    if path.is_empty() || path.len() > MAX_PATH_LEN {
        return Err(path_err("path length out of range"));
    }
    let text = core::str::from_utf8(path).map_err(|_| path_err("path is not valid UTF-8"))?;
    if text.starts_with('/') || text.ends_with('/') {
        return Err(path_err("path has leading or trailing slash"));
    }
    let mut depth = 0usize;
    for component in text.split('/') {
        depth += 1;
        if depth > MAX_DEPTH {
            return Err(path_err("path depth exceeds 256"));
        }
        if component.is_empty() {
            return Err(path_err("path contains an empty component"));
        }
        if component.len() > MAX_COMPONENT_LEN {
            return Err(path_err("path component exceeds 255 bytes"));
        }
        if component == "." || component == ".." {
            return Err(path_err("path contains dot component"));
        }
        if component.ends_with(' ') || component.ends_with('.') {
            return Err(path_err("path component has trailing space or dot"));
        }
        for ch in component.chars() {
            if ch <= '\u{1f}'
                || ch == '\u{7f}'
                || matches!(ch, '<' | '>' | ':' | '"' | '\\' | '|' | '?' | '*')
            {
                return Err(path_err("path contains illegal character"));
            }
        }
        if is_reserved_device_name(component) {
            return Err(path_err("path uses a Windows reserved device name"));
        }
        if name_policy == NAME_POLICY_PORTABLE && !is_nfc_component(component) {
            return Err(path_err("path component is not NFC"));
        }
    }
    Ok(text)
}

/// Validate a list of archive paths under `name_policy` (0 or 1).
pub fn validate_path_list(paths: &[&[u8]], name_policy: u8) -> Result<(), PaktError> {
    if name_policy > NAME_POLICY_PORTABLE {
        return Err(format_err("name_policy must be 0 or 1"));
    }
    let mut texts: Vec<&str> = Vec::with_capacity(paths.len());
    for path in paths {
        texts.push(validate_single(path, name_policy)?);
    }

    let mut exact: Vec<&str> = texts.clone();
    exact.sort_unstable();
    for pair in exact.windows(2) {
        if pair[0] == pair[1] {
            return Err(path_err("duplicate archive path"));
        }
    }

    if name_policy == NAME_POLICY_PORTABLE {
        let mut keys: Vec<String> = texts.iter().map(|path| path_key(path)).collect();
        keys.sort_unstable();
        for pair in keys.windows(2) {
            if pair[0] == pair[1] {
                return Err(path_err(
                    "path collision under portable name policy (case-fold/NFC)",
                ));
            }
        }
    }
    Ok(())
}

/// Validate paths, kind count, and file-vs-ancestor conflicts. Under
/// `name_policy = 1` ancestor comparison uses portable keys; under policy 0
/// raw components are compared (case-sensitive, Linux-style semantics).
pub fn validate_tree_paths(
    paths: &[&[u8]],
    kinds: &[u8],
    name_policy: u8,
) -> Result<(), PaktError> {
    validate_path_list(paths, name_policy)?;
    if paths.len() != kinds.len() {
        return Err(format_err("path and kind count mismatch"));
    }
    let keys: Vec<Vec<String>> = paths
        .iter()
        .map(|path| {
            let text = core::str::from_utf8(path).map_err(|_| path_err("invalid UTF-8"))?;
            Ok(text
                .split('/')
                .map(|component| {
                    if name_policy == NAME_POLICY_PORTABLE {
                        fold_key_component(component)
                    } else {
                        String::from(component)
                    }
                })
                .collect())
        })
        .collect::<Result<Vec<Vec<String>>, PaktError>>()?;
    for (i, file_key) in keys.iter().enumerate() {
        if kinds[i] != 1 {
            continue;
        }
        for (j, other_key) in keys.iter().enumerate() {
            if i != j
                && other_key.len() > file_key.len()
                && other_key[..file_key.len()] == file_key[..]
            {
                return Err(path_err("file entry path is an ancestor of another entry"));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v013_portable_policy_rejects_required_cases() {
        let cases: [&[&[u8]]; 4] = [
            &[b"CON.txt"],
            &[b"COM\xc2\xb9"],
            &[b"A.txt", b"a.txt"],
            &[&[0xff, b'.', b't', b'x', b't']],
        ];
        for paths in cases {
            assert_eq!(
                validate_path_list(paths, NAME_POLICY_PORTABLE)
                    .unwrap_err()
                    .code,
                ErrorCode::Path
            );
        }
        assert!(validate_path_list(&[b"a.txt"], NAME_POLICY_PORTABLE).is_ok());
    }

    #[test]
    fn v013_loose_policy_allows_case_collision_only() {
        assert!(validate_path_list(&[b"A.txt", b"a.txt"], NAME_POLICY_LOOSE).is_ok());
        assert_eq!(
            validate_path_list(&[b"A.txt", b"a.txt"], NAME_POLICY_PORTABLE)
                .unwrap_err()
                .code,
            ErrorCode::Path
        );
        assert_eq!(
            validate_path_list(&[b"a/../b"], NAME_POLICY_LOOSE)
                .unwrap_err()
                .code,
            ErrorCode::Path
        );
        assert_eq!(
            validate_path_list(&[&[0xff]], NAME_POLICY_LOOSE)
                .unwrap_err()
                .code,
            ErrorCode::Path
        );
    }

    #[test]
    fn reserved_names_and_shape_checks() {
        for bad in [
            &b"CON"[..],
            b"con",
            b"CON.txt",
            b"NUL.tar.gz",
            b"COM1",
            b"com9.log",
            b"LPT1",
            b"CONIN$",
            b"CONOUT$.txt",
            b"COM\xc2\xb9",
            b"LPT\xc2\xb3.txt",
        ] {
            assert_eq!(
                validate_path_list(&[bad], NAME_POLICY_PORTABLE)
                    .unwrap_err()
                    .code,
                ErrorCode::Path
            );
        }
        for bad in [
            &b""[..],
            b"/a.txt",
            b"a.txt/",
            b"a//b.txt",
            b"./a",
            b"a/../b",
            b"a.",
            b"a ",
            b"a:b",
            b"a\\b",
            b"a\x01b",
        ] {
            assert_eq!(
                validate_path_list(&[bad], NAME_POLICY_LOOSE)
                    .unwrap_err()
                    .code,
                ErrorCode::Path
            );
        }
        assert!(validate_path_list(&[b"dir/sub/a.txt"], NAME_POLICY_PORTABLE).is_ok());
    }

    #[test]
    fn m1_nfc_normalization_and_collisions() {
        let nfc = "caf\u{e9}.txt";
        let nfd = "cafe\u{301}.txt";
        assert!(is_nfc_component(nfc));
        assert!(!is_nfc_component(nfd));
        assert_eq!(normalize_component_nfc(nfd), nfc);
        assert_eq!(
            normalize_path_nfc("dir/cafe\u{301}.txt"),
            "dir/caf\u{e9}.txt"
        );
        assert!(validate_path_list(&[nfd.as_bytes()], NAME_POLICY_LOOSE).is_ok());
        assert_eq!(
            validate_path_list(&[nfd.as_bytes()], NAME_POLICY_PORTABLE)
                .unwrap_err()
                .code,
            ErrorCode::Path
        );
    }

    #[test]
    fn m1_full_case_fold_and_nfc_collisions() {
        for (left, right) in [
            ("A.txt", "a.txt"),
            ("stra\u{df}e", "STRASSE"),
            ("\u{fb03}le", "ffile"),
            ("\u{3a3}", "\u{3c2}"),
        ] {
            assert_eq!(
                validate_path_list(&[left.as_bytes(), right.as_bytes()], NAME_POLICY_PORTABLE)
                    .unwrap_err()
                    .code,
                ErrorCode::Path,
                "{left:?} / {right:?}"
            );
        }
        let nfc = "caf\u{e9}.txt";
        let nfd = "cafe\u{301}.txt";
        assert!(validate_path_list(&[nfd.as_bytes()], NAME_POLICY_PORTABLE).is_err());
        assert!(validate_path_list(&[nfd.as_bytes()], NAME_POLICY_LOOSE).is_ok());
        assert!(validate_path_list(&[nfc.as_bytes(), nfd.as_bytes()], NAME_POLICY_LOOSE).is_ok());
        assert_eq!(path_key("A/B.txt"), path_key("a/b.TXT"));
        assert_eq!(
            path_key("stra\u{df}e"),
            path_key("STRASSE"),
            "full case folding handles sharp s expansion"
        );
    }

    #[test]
    fn m1_tree_file_ancestor_conflicts() {
        assert_eq!(
            validate_tree_paths(&[b"Dir", b"dir/file"], &[1, 1], NAME_POLICY_PORTABLE)
                .unwrap_err()
                .code,
            ErrorCode::Path
        );
        assert!(validate_tree_paths(&[b"Dir", b"dir/file"], &[1, 1], NAME_POLICY_LOOSE).is_ok());
        assert!(
            validate_tree_paths(&[b"Dir", b"dir/file"], &[2, 1], NAME_POLICY_PORTABLE).is_ok(),
            "directory ancestor is not a file conflict"
        );
        assert_eq!(
            validate_tree_paths(&[b"a", b"a/b"], &[1, 2], NAME_POLICY_LOOSE)
                .unwrap_err()
                .code,
            ErrorCode::Path
        );
        assert_eq!(
            validate_path_list(&[b"a.txt", b"a.txt"], NAME_POLICY_LOOSE)
                .unwrap_err()
                .code,
            ErrorCode::Path
        );
    }
}
