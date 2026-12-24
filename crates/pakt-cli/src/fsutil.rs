//! CLI compatibility facade over `pakt-engine::host` plus CLI-only publish
//! helpers (no-replace publication used by `rekey` until S3).

use crate::error::CliError;
use pakt_engine::host;
use pakt_spec::error::{ErrorCode, PaktError};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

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

pub(crate) fn ensure_new_output(dest: &Path) -> Result<(), CliError> {
    match fs::symlink_metadata(dest) {
        Ok(_) => Err(CliError::arg("rekey output already exists")),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(CliError::io("stat rekey output", err)),
    }
}

fn create_unique_temp_sibling(dest: &Path) -> Result<(File, PathBuf, host::TempGuard), CliError> {
    let parent = match dest.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let pid = std::process::id();
    for _ in 0..8 {
        let rnd: [u8; 8] = random_bytes()?;
        let name = format!(".pakt-tmp-{pid}-{}", crate::hexutil::encode(&rnd));
        let tmp_path = parent.join(name);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
        {
            Ok(file) => {
                let guard = host::TempGuard::new(tmp_path.clone());
                return Ok((file, tmp_path, guard));
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(CliError::io("create temporary file", err)),
        }
    }
    Err(CliError::message(
        2,
        "could not allocate a unique temporary file",
    ))
}

/// Publish a complete, synced file with a single create-if-absent operation.
/// Unlike rename, a hard link cannot replace an existing directory entry.
/// A filesystem without hard-link support fails closed; no rename fallback.
pub(crate) fn write_no_replace_stream<T>(
    dest: &Path,
    write: impl FnOnce(&mut File) -> Result<T, CliError>,
) -> Result<T, CliError> {
    ensure_new_output(dest)?;
    let (file, tmp_path, mut guard) = create_unique_temp_sibling(dest)?;
    // Drop the file before the guard on every return path, including Windows.
    let mut file = file;
    let result = write(&mut file)?;
    file.sync_all()
        .map_err(|err| CliError::io("sync rekey output", err))?;
    drop(file);
    if let Err(err) = fs::hard_link(&tmp_path, dest) {
        if err.kind() == std::io::ErrorKind::AlreadyExists || fs::symlink_metadata(dest).is_ok() {
            return Err(CliError::arg("rekey output already exists"));
        }
        return Err(CliError::io("publish rekey output without replacing", err));
    }
    // Publication has committed. A failed unlink must not turn it into a
    // reported failure or remove OUT; the guard retries cleanup on drop.
    match fs::remove_file(&tmp_path) {
        Ok(()) => guard.disarm(),
        Err(err) => eprintln!("warning: could not remove temporary rekey file: {err}"),
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_output_dir() -> PathBuf {
        let id = crate::hexutil::encode(&random_bytes::<8>().unwrap());
        let dir = std::env::temp_dir().join(format!("pakt-publish-{id}"));
        fs::create_dir(&dir).unwrap();
        dir
    }

    #[test]
    fn no_replace_publish_refuses_a_target_created_after_precheck() {
        let dir = test_output_dir();
        let output = dir.join("archive.pakt");
        let result = write_no_replace_stream(&output, |file| {
            file.write_all(b"new archive").unwrap();
            fs::write(&output, b"concurrent winner").unwrap();
            Ok(())
        });
        assert_eq!(fs::read(&output).unwrap(), b"concurrent winner");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        let err = result.unwrap_err();
        assert_eq!(err.exit_code, 2);
        assert!(err.message.starts_with("E_ARG:"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn no_replace_publish_discards_partial_temp_on_writer_failure() {
        let dir = test_output_dir();
        let output = dir.join("archive.pakt");
        let result = write_no_replace_stream::<()>(&output, |file| {
            file.write_all(b"partial archive").unwrap();
            Err(CliError::io(
                "write output",
                std::io::Error::other("injected failure"),
            ))
        });
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        let err = result.unwrap_err();
        assert_eq!(err.exit_code, 2);
        assert!(err.message.starts_with("write output:"));
        fs::remove_dir_all(dir).unwrap();
    }
}
