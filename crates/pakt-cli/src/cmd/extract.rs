//! `pakt extract ARCHIVE -C DIR [MEMBER]... (--plaintext | -p PASS | --password-file F) [--threads N]`
//!
//! CLI thin shell: argument parsing, report formatting and exit-code mapping
//! only. Archive verification, safe path joining, atomic file publication and
//! metadata restoration live in `pakt_engine::extract_archive`.

use crate::cmd::{parse_read_options, resolve_secret, set_once};
use crate::error::CliError;
use crate::progress::{set_progress_mode, ProgressMode, ProgressReporter};
use pakt_engine::{
    extract_archive_with_control, CancelToken, ExtractOptions, ExtractReport, ExtractWarning,
    ExtractWarningKind, ExtractedKind,
};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

const USAGE: &str =
    "usage: pakt extract ARCHIVE -C DIR [MEMBER]... (--plaintext | -p PASS | --password-file F | --identity KEYFILE) [--threads N] [--progress | --no-progress]";

pub fn run(args: &[String]) -> Result<(), CliError> {
    run_with_cancel(args, &CancelToken::new())
}

pub fn run_with_cancel(args: &[String], cancel: &CancelToken) -> Result<(), CliError> {
    let mut progress_mode = ProgressMode::Auto;
    let mut progress_seen = false;
    let mut directory: Option<String> = None;
    let mut plaintext = false;
    let mut password: Option<String> = None;
    let mut password_file: Option<String> = None;
    let mut identity: Option<String> = None;
    let mut threads: Option<String> = None;
    let mut positionals: Vec<String> = Vec::new();
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        match arg.as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(());
            }
            "-C" | "--directory" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| CliError::arg("missing value for -C/--directory"))?;
                set_once(&mut directory, value.clone(), "--directory")?;
            }
            "--plaintext" => {
                if plaintext {
                    return Err(CliError::arg("duplicate option --plaintext"));
                }
                plaintext = true;
            }
            "-p" | "--password" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| CliError::arg("missing value for --password"))?;
                set_once(&mut password, value.clone(), "--password")?;
            }
            "--password-file" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| CliError::arg("missing value for --password-file"))?;
                set_once(&mut password_file, value.clone(), "--password-file")?;
            }
            "--identity" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| CliError::arg("missing value for --identity"))?;
                set_once(&mut identity, value.clone(), "--identity")?;
            }
            "--threads" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| CliError::arg("missing value for --threads"))?;
                set_once(&mut threads, value.clone(), "--threads")?;
            }
            "--progress" => {
                set_progress_mode(&mut progress_mode, &mut progress_seen, ProgressMode::Always)?;
            }
            "--no-progress" => {
                set_progress_mode(&mut progress_mode, &mut progress_seen, ProgressMode::Never)?;
            }
            other if other.starts_with('-') => {
                return Err(CliError::arg(format!("unknown option {other}")));
            }
            other => positionals.push(other.to_string()),
        }
        i += 1;
    }
    if positionals.is_empty() {
        return Err(CliError::arg(USAGE));
    }
    let read_options = parse_read_options(threads)?;
    let directory = directory.ok_or_else(|| CliError::arg("missing -C/--directory"))?;
    let secret = resolve_secret(plaintext, password, password_file, identity, &[])?;
    let archive_path = Path::new(&positionals[0]);
    let requested_members = &positionals[1..];
    let options = ExtractOptions { read: read_options };
    let progress = ProgressReporter::new(progress_mode);
    let result = extract_archive_with_control(
        archive_path,
        Path::new(&directory),
        secret.as_secret(),
        requested_members,
        &options,
        progress.control(cancel),
    );
    progress.finish(result.is_ok());
    match result {
        Ok(report) => {
            print_report(&report, Path::new(&directory));
            Ok(())
        }
        Err(failure) => {
            print_report(&failure.report, Path::new(&directory));
            Err(CliError::from(failure.error))
        }
    }
}

fn print_report(report: &ExtractReport, dest_root: &Path) {
    {
        let stdout = std::io::stdout();
        let mut out = BufWriter::new(stdout.lock());
        for entry in &report.extracted {
            match entry.kind {
                ExtractedKind::Directory => {
                    let _ = writeln!(out, "extracted {}/ (directory)", entry.path);
                }
                ExtractedKind::File => {
                    let _ = writeln!(out, "extracted {} ({} bytes)", entry.path, entry.bytes);
                }
            }
        }
        let _ = out.flush();
    }
    {
        let stderr = std::io::stderr();
        let mut err = BufWriter::new(stderr.lock());
        for warning in &report.warnings {
            let _ = writeln!(err, "{}", format_warning(warning, dest_root));
        }
        let _ = err.flush();
    }
}

/// Keep the CLI's historical warning wording and paths; `ExtractWarning`
/// itself carries archive-relative paths for library consumers.
fn format_warning(warning: &ExtractWarning, dest_root: &Path) -> String {
    match warning.kind {
        ExtractWarningKind::FileMtime => {
            format!("warning: failed to restore file mtime: {}", warning.detail)
        }
        ExtractWarningKind::FileMode => format!(
            "warning: failed to restore file mode for {}: {}",
            warning.path, warning.detail
        ),
        ExtractWarningKind::DirectoryMtime => format!(
            "warning: failed to restore directory mtime for {}: {}",
            warning_dest(dest_root, &warning.path).display(),
            warning.detail
        ),
        ExtractWarningKind::DirectoryMode => format!(
            "warning: failed to restore directory mode for {}: {}",
            warning_dest(dest_root, &warning.path).display(),
            warning.detail
        ),
    }
}

fn warning_dest(dest_root: &Path, archive_path: &str) -> PathBuf {
    let mut path = dest_root.to_path_buf();
    for component in archive_path.split('/') {
        path.push(component);
    }
    path
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_warning_text_matches_legacy_format() {
        let root = Path::new("out");
        let warning = |path: &str, kind: ExtractWarningKind| ExtractWarning {
            path: path.to_string(),
            kind,
            detail: "denied".to_string(),
        };
        assert_eq!(
            format_warning(&warning("dir/a.txt", ExtractWarningKind::FileMtime), root),
            "warning: failed to restore file mtime: denied"
        );
        assert_eq!(
            format_warning(&warning("dir/a.txt", ExtractWarningKind::FileMode), root),
            "warning: failed to restore file mode for dir/a.txt: denied"
        );
        let expected_dir = root.join("dir").join("sub").display().to_string();
        assert_eq!(
            format_warning(
                &warning("dir/sub", ExtractWarningKind::DirectoryMtime),
                root
            ),
            format!("warning: failed to restore directory mtime for {expected_dir}: denied")
        );
        assert_eq!(
            format_warning(&warning("dir/sub", ExtractWarningKind::DirectoryMode), root),
            format!("warning: failed to restore directory mode for {expected_dir}: denied")
        );
    }
}
