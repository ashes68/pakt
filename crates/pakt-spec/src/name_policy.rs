//! Portable file-name policy (`name_policy`, M0 v0.4 V0.13).
//!
//! M0 covers the V0.13 vector: UTF-8, path shape/limits, no dot components,
//! no trailing space/dot, no control characters or Windows-hostile
//! characters, Windows reserved device names (with extensions and
//! superscript variants), and for `name_policy = 1` case-insensitive
//! collisions via Unicode simple lowercase mapping.
//!
//! Boundary: full Unicode NFC normalization and full case folding are
//! deferred to M1; this M0 function covers the frozen V0.13 cases only.

use crate::error::{ErrorCode, PaktError};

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

fn validate_single(path: &[u8]) -> Result<&str, PaktError> {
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
            if ch.is_control() || matches!(ch, '<' | '>' | ':' | '"' | '\\' | '|' | '?' | '*') {
                return Err(path_err("path contains illegal character"));
            }
        }
        if is_reserved_device_name(component) {
            return Err(path_err("path uses a Windows reserved device name"));
        }
    }
    Ok(text)
}

fn lower_eq(a: &str, b: &str) -> bool {
    let mut ai = a.chars().flat_map(char::to_lowercase);
    let mut bi = b.chars().flat_map(char::to_lowercase);
    loop {
        match (ai.next(), bi.next()) {
            (Some(x), Some(y)) if x == y => continue,
            (None, None) => return true,
            _ => return false,
        }
    }
}

/// Validate a list of archive paths under the M0 subset of `name_policy`.
pub fn validate_path_list(paths: &[&[u8]], name_policy: u8) -> Result<(), PaktError> {
    if name_policy > NAME_POLICY_PORTABLE {
        return Err(format_err("name_policy must be 0 or 1"));
    }
    for path in paths {
        validate_single(path)?;
    }
    if name_policy == NAME_POLICY_PORTABLE {
        for (i, left_path) in paths.iter().enumerate() {
            let left = core::str::from_utf8(left_path).map_err(|_| path_err("invalid UTF-8"))?;
            for right_path in paths.iter().skip(i + 1) {
                let right =
                    core::str::from_utf8(right_path).map_err(|_| path_err("invalid UTF-8"))?;
                if lower_eq(left, right) {
                    return Err(path_err("case-insensitive path collision"));
                }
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
}
