//! CLI-side archive path opening that keeps the historical error mapping.

use crate::error::CliError;
use pakt_engine::source::FileSource;
use std::fs;
use std::path::Path;

/// Open a CLI archive path with the historical metadata checks: missing or
/// non-regular paths map to CLI I/O/argument errors rather than protocol codes.
pub fn open_archive_source(path: &Path) -> Result<FileSource, CliError> {
    let meta = fs::metadata(path).map_err(|e| CliError::io("read archive metadata", e))?;
    if !meta.is_file() {
        return Err(CliError::arg("archive path is not a regular file"));
    }
    FileSource::open(path)
        .map_err(|err| CliError::io("open archive", std::io::Error::other(err.to_string())))
}
