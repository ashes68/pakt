//! CLI compatibility facade over `pakt-engine::host`.

use crate::error::CliError;
use pakt_engine::host;
use pakt_spec::error::{ErrorCode, PaktError};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;

pub use pakt_engine::host::{
    apply_archive_mode, archive_mode_readonly, archive_unix_mode, now_ns, ns_to_system_time,
    random_bytes, system_time_to_ns,
};

/// Historical CLI cap for whole-archive reads (kept for API compatibility).
pub const MAX_ARCHIVE_READ: u64 = 64 * 1024 * 1024;

pub fn read_archive_file(path: &Path) -> Result<Vec<u8>, CliError> {
    let meta = fs::metadata(path).map_err(|e| CliError::io("read archive metadata", e))?;
    if !meta.is_file() {
        return Err(CliError::arg("archive path is not a regular file"));
    }
    if meta.len() > MAX_ARCHIVE_READ {
        return Err(CliError::from(PaktError::new(
            ErrorCode::Quota,
            "archive exceeds 64 MiB CLI read cap",
        )));
    }
    let mut file = File::open(path).map_err(|e| CliError::io("open archive", e))?;
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.read_to_end(&mut bytes)
        .map_err(|e| CliError::io("read archive", e))?;
    Ok(bytes)
}

/// Write `data` to a new file `dest` via the engine two-phase publisher.
pub fn write_new_atomic(dest: &Path, data: &[u8]) -> Result<(), CliError> {
    write_new_atomic_with_mtime(dest, data, None)
}

/// Two-phase write with best-effort mtime restoration before the atomic rename.
pub fn write_new_atomic_with_mtime(
    dest: &Path,
    data: &[u8],
    mtime_ns: Option<i64>,
) -> Result<(), CliError> {
    write_new_atomic_stream(dest, mtime_ns, |file| {
        file.write_all(data)
            .map_err(|e| CliError::io("write temporary file", e))?;
        Ok(())
    })
}

/// CLI adapter over [`host::AtomicFile`]: keeps `CliError` in the writer
/// closure and prints the historical mtime warning when applicable.
pub fn write_new_atomic_stream<T, F>(
    dest: &Path,
    mtime_ns: Option<i64>,
    write_fn: F,
) -> Result<T, CliError>
where
    F: FnOnce(&mut File) -> Result<T, CliError>,
{
    let mut atomic = host::AtomicFile::create(dest).map_err(CliError::from)?;
    let value = write_fn(atomic.file_mut())?;
    let mtime_warning = atomic.commit(dest, mtime_ns).map_err(CliError::from)?;
    if let Some(err) = mtime_warning {
        eprintln!("warning: failed to restore file mtime: {err}");
    }
    Ok(value)
}
