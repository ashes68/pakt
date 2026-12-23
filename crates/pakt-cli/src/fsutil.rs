//! Filesystem helpers: bounded reads, timestamps, atomic two-phase writes.

use crate::error::CliError;
use pakt_spec::error::{ErrorCode, PaktError};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// M0 CLI reads the whole archive into memory; cap it well above the largest
/// two-brick M0 archive (~16.4 MiB) to reject hostile sizes early.
pub const MAX_ARCHIVE_READ: u64 = 64 * 1024 * 1024;

pub fn system_time_to_ns(time: SystemTime) -> i64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(dur) => i64::try_from(dur.as_nanos()).unwrap_or(0),
        Err(err) => {
            let dur = err.duration();
            let nanos = i128::from(dur.as_secs()) * 1_000_000_000 + i128::from(dur.subsec_nanos());
            if nanos > i128::from(i64::MAX) {
                0
            } else {
                -(nanos as i64)
            }
        }
    }
}

pub fn now_ns() -> i64 {
    system_time_to_ns(SystemTime::now())
}

pub fn ns_to_system_time(ns: i64) -> Option<SystemTime> {
    if ns >= 0 {
        UNIX_EPOCH.checked_add(Duration::from_nanos(ns as u64))
    } else {
        UNIX_EPOCH.checked_sub(Duration::from_nanos(ns.unsigned_abs()))
    }
}

/// Permission bits stored in the manifest that are meaningful on Unix.
pub fn archive_unix_mode(mode: u16) -> u32 {
    u32::from(mode) & 0o777
}

/// Windows has no POSIX mode bits; archive entries without owner-write map
/// to the read-only attribute, matching PAKT-1 §7.2.
pub fn archive_mode_readonly(mode: u16) -> bool {
    (mode & 0o200) == 0
}

/// Best-effort metadata restoration after extraction. On Unix this applies the
/// stored `mode & 0o777` directly (the project has no libc/umask dependency);
/// on Windows only the read-only bit is mapped. Directories must be applied
/// post-order by the caller.
pub fn apply_archive_mode(path: &Path, mode: u16) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(archive_unix_mode(mode)))
    }
    #[cfg(windows)]
    {
        let mut permissions = fs::metadata(path)?.permissions();
        permissions.set_readonly(archive_mode_readonly(mode));
        fs::set_permissions(path, permissions)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, mode);
        Ok(())
    }
}

pub fn random_bytes<const N: usize>() -> Result<[u8; N], CliError> {
    let mut buf = [0u8; N];
    getrandom::getrandom(&mut buf)
        .map_err(|e| CliError::message(2, format!("OS CSPRNG unavailable: {e}")))?;
    Ok(buf)
}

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

struct TempGuard {
    path: PathBuf,
    armed: bool,
}

impl Drop for TempGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn create_temp_sibling(dest: &Path) -> Result<(File, PathBuf, TempGuard), CliError> {
    match fs::symlink_metadata(dest) {
        Ok(_) => {
            return Err(CliError::from(PaktError::new(
                ErrorCode::Path,
                "destination already exists",
            )));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(CliError::io("stat destination", err)),
    }
    create_unique_temp_sibling(dest)
}

fn create_unique_temp_sibling(dest: &Path) -> Result<(File, PathBuf, TempGuard), CliError> {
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
                let guard = TempGuard {
                    path: tmp_path.clone(),
                    armed: true,
                };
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

fn commit_temp(
    file: File,
    tmp_path: &Path,
    guard: &mut TempGuard,
    dest: &Path,
    mtime_ns: Option<i64>,
) -> Result<(), CliError> {
    if let Some(ns) = mtime_ns {
        match ns_to_system_time(ns) {
            Some(time) => {
                if let Err(err) = file.set_modified(time) {
                    eprintln!("warning: failed to restore file mtime: {err}");
                }
            }
            None => eprintln!("warning: archive mtime is out of range"),
        }
    }
    file.sync_all()
        .map_err(|e| CliError::io("sync temporary file", e))?;
    drop(file);
    fs::rename(tmp_path, dest).map_err(|e| CliError::io("rename temporary file into place", e))?;
    guard.armed = false;
    Ok(())
}

/// Write `data` to a new file `dest` in two phases: create a unique temp file
/// in the same directory, write/sync it, then rename into place. Existing
/// destinations are refused (no silent overwrite).
pub fn write_new_atomic(dest: &Path, data: &[u8]) -> Result<(), CliError> {
    write_new_atomic_with_mtime(dest, data, None)
}

/// Two-phase write with best-effort mtime restoration on the temp file before
/// the atomic rename. A timestamp failure is a non-fatal warning.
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

/// Two-phase write whose content is produced incrementally by `write_fn` into
/// a same-directory temporary file. The destination is replaced atomically
/// only after `write_fn` returns, mtime is applied (best effort), and fsync
/// completes; any failure removes the temporary file.
pub fn write_new_atomic_stream<T, F>(
    dest: &Path,
    mtime_ns: Option<i64>,
    write_fn: F,
) -> Result<T, CliError>
where
    F: FnOnce(&mut File) -> Result<T, CliError>,
{
    let (mut file, tmp_path, mut guard) = create_temp_sibling(dest)?;
    let value = match write_fn(&mut file) {
        Ok(value) => value,
        Err(err) => {
            drop(file);
            let _ = fs::remove_file(&tmp_path);
            guard.armed = false;
            return Err(err);
        }
    };
    commit_temp(file, &tmp_path, &mut guard, dest, mtime_ns)?;
    Ok(value)
}

pub(crate) fn ensure_new_output(dest: &Path) -> Result<(), CliError> {
    match fs::symlink_metadata(dest) {
        Ok(_) => Err(CliError::arg("rekey output already exists")),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(CliError::io("stat rekey output", err)),
    }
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
        Ok(()) => guard.armed = false,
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

    #[test]
    fn archive_mode_masks_to_posix_permission_bits() {
        assert_eq!(archive_unix_mode(0o104755), 0o755);
        assert_eq!(archive_unix_mode(0o4644), 0o644);
        assert_eq!(archive_unix_mode(0), 0);
    }

    #[test]
    fn archive_readonly_mapping_uses_owner_write_bit() {
        assert!(archive_mode_readonly(0o444));
        assert!(archive_mode_readonly(0o555));
        assert!(!archive_mode_readonly(0o644));
        assert!(!archive_mode_readonly(0o755));
    }
}
