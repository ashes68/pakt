//! Host filesystem helpers shared by the engine and the CLI.
//!
//! This module owns timestamp conversion, archive permission mapping, OS
//! CSPRNG bytes, and the two-phase "write temp sibling then rename" file
//! publisher. It never prints to stdout/stderr; callers receive warnings as
//! return values and format their own messages.

use crate::error::EngineError;
use pakt_spec::error::{ErrorCode, PaktError};
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Convert a `SystemTime` to nanoseconds since the Unix epoch (0 if out of range).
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

/// Current wall-clock time in nanoseconds since the Unix epoch.
pub fn now_ns() -> i64 {
    system_time_to_ns(SystemTime::now())
}

/// Convert nanoseconds since the Unix epoch back to `SystemTime`.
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

/// Mode restoration for a regular file just created and published by this
/// process (`AtomicFile` refuses pre-existing destinations). On Windows a
/// newly created temp file is writable by construction, so only the read-only
/// attribute (`mode & 0o200 == 0`) needs a metadata round-trip; skipping the
/// no-op `metadata` + `set_permissions` saves syscalls and AV filter callbacks.
pub fn apply_new_file_archive_mode(path: &Path, mode: u16) -> std::io::Result<()> {
    #[cfg(windows)]
    if !archive_mode_readonly(mode) {
        return Ok(());
    }
    apply_archive_mode(path, mode)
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

/// Fill `N` bytes from the OS CSPRNG.
pub fn random_bytes<const N: usize>() -> Result<[u8; N], EngineError> {
    let mut buf = [0u8; N];
    getrandom::getrandom(&mut buf).map_err(|err| {
        EngineError::io(
            "OS CSPRNG unavailable",
            std::io::Error::other(err.to_string()),
        )
    })?;
    Ok(buf)
}

/// Armed deletion guard for a temporary file path.
///
/// The caller owns creating the file; the guard only removes `path` on drop
/// while armed. Call [`TempGuard::disarm`] after a successful rename/publish.
pub struct TempGuard {
    path: PathBuf,
    armed: bool,
}

impl TempGuard {
    /// Arm a guard for `path`.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            armed: true,
        }
    }

    /// Path watched by this guard.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Stop watching the path (after a successful publish/rename).
    pub fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Create a unique same-directory temporary sibling for `dest`.
///
/// `read_write` opens the temp file read+write (used by in-place repair);
/// otherwise it is write-only. The returned guard removes the file on drop
/// unless disarmed after publication.
pub(crate) fn create_temp_sibling(
    dest: &Path,
    read_write: bool,
    context: &'static str,
) -> Result<(File, TempGuard), EngineError> {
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
            .read(read_write)
            .write(true)
            .create_new(true)
            .open(&tmp_path)
        {
            Ok(file) => return Ok((file, TempGuard::new(tmp_path))),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(EngineError::io(context, err)),
        }
    }
    Err(EngineError::io(
        context,
        std::io::Error::new(std::io::ErrorKind::AlreadyExists, "8 name collisions"),
    ))
}

/// A same-directory temporary file that is atomically renamed into place.
///
/// Creation refuses an existing destination (`E_PATH`). The temporary file is
/// removed automatically unless publication succeeds. Dropping the value
/// without publishing discards the temporary file.
pub struct AtomicFile {
    file: Option<File>,
    guard: TempGuard,
}

impl AtomicFile {
    /// Create a unique sibling temp file for `dest`; fails with `E_PATH` if
    /// `dest` already exists.
    pub fn create(dest: &Path) -> Result<Self, EngineError> {
        match fs::symlink_metadata(dest) {
            Ok(_) => {
                return Err(EngineError::Pakt(PaktError::new(
                    ErrorCode::Path,
                    "destination already exists",
                )));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(EngineError::io("stat destination", err)),
        }
        Self::create_unique(dest)
    }

    /// Create a unique sibling temp file for `dest` without checking
    /// destination occupancy first. Used by the fused full-extraction path
    /// while verifying; destination occupancy is rechecked in
    /// [`AtomicFile::publish`] immediately before the rename.
    pub(crate) fn create_pending(dest: &Path) -> Result<Self, EngineError> {
        Self::create_unique(dest)
    }

    fn create_unique(dest: &Path) -> Result<Self, EngineError> {
        let (file, guard) = create_temp_sibling(dest, false, "create temporary file")?;
        Ok(Self {
            file: Some(file),
            guard,
        })
    }

    /// Mutable handle to the open temporary file.
    pub fn file_mut(&mut self) -> &mut File {
        self.file.as_mut().expect("atomic temp file is open")
    }

    /// Path of the temporary sibling.
    pub fn path(&self) -> &Path {
        self.guard.path()
    }

    /// Apply optional mtime (best effort), fsync, then rename over `dest`.
    ///
    /// Returns the best-effort mtime restoration error when applying `mtime_ns`
    /// failed or was out of range; the rename has still committed. Any earlier
    /// error leaves `dest` untouched and removes the temporary file.
    pub fn commit(
        mut self,
        dest: &Path,
        mtime_ns: Option<i64>,
    ) -> Result<Option<std::io::Error>, EngineError> {
        let mtime_warning = self.seal(mtime_ns)?;
        self.publish(dest)?;
        Ok(mtime_warning)
    }

    /// Apply optional mtime (best effort), fsync and close the temporary file
    /// while keeping its cleanup guard armed for a later [`Self::publish`].
    ///
    /// Returns the best-effort mtime restoration error when applying `mtime_ns`
    /// failed or was out of range. On failure the temporary file is removed
    /// when the value is dropped. After sealing, [`Self::file_mut`] must not be
    /// called again.
    pub(crate) fn seal(
        &mut self,
        mtime_ns: Option<i64>,
    ) -> Result<Option<std::io::Error>, EngineError> {
        let file = self.file.take().expect("atomic temp file is open");
        let mut mtime_warning = None;
        if let Some(ns) = mtime_ns {
            match ns_to_system_time(ns) {
                Some(time) => {
                    if let Err(err) = file.set_modified(time) {
                        mtime_warning = Some(err);
                    }
                }
                None => {
                    mtime_warning = Some(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "mtime out of range",
                    ));
                }
            }
        }
        file.sync_all()
            .map_err(|err| EngineError::io("sync temporary file", err))?;
        drop(file);
        Ok(mtime_warning)
    }

    /// Rename a sealed temporary file to `dest`.
    ///
    /// The destination is checked again immediately before the rename so a
    /// destination created while the temporary file was open is never
    /// replaced (`E_PATH`); the temporary file is removed on failure.
    pub(crate) fn publish(mut self, dest: &Path) -> Result<(), EngineError> {
        match fs::symlink_metadata(dest) {
            Ok(_) => {
                return Err(EngineError::Pakt(PaktError::new(
                    ErrorCode::Path,
                    "destination already exists",
                )));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(EngineError::io("stat destination", err)),
        }
        fs::rename(self.guard.path(), dest)
            .map_err(|err| EngineError::io("rename temporary file into place", err))?;
        self.guard.disarm();
        Ok(())
    }
}

/// Write `data` to a new file `dest` in two phases (see [`AtomicFile`]).
pub fn write_new_atomic(dest: &Path, data: &[u8]) -> Result<(), EngineError> {
    write_new_atomic_with_mtime(dest, data, None)
}

/// Publish a complete, synced file with a single create-if-absent operation.
///
/// Unlike rename, a hard link cannot replace an existing directory entry.
/// A filesystem without hard-link support fails closed; there is no rename
/// fallback. The destination is pre-checked and an `E_ARG` is returned when it
/// already exists (including a concurrent winner). Temporary cleanup is
/// best-effort; a failed unlink after publication leaves the guard to retry on
/// drop and never reports the committed publication as failed.
pub(crate) fn write_new_no_replace_stream<T, F>(dest: &Path, write: F) -> Result<T, EngineError>
where
    F: FnOnce(&mut File) -> Result<T, EngineError>,
{
    match fs::symlink_metadata(dest) {
        Ok(_) => return Err(EngineError::arg("rekey output already exists")),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(EngineError::io("stat rekey output", err)),
    }
    let (file, mut guard) = create_temp_sibling(dest, false, "create temporary file")?;
    let tmp_path = guard.path();
    let mut file = file;
    let result = write(&mut file)?;
    file.sync_all()
        .map_err(|err| EngineError::io("sync rekey output", err))?;
    drop(file);
    if let Err(err) = fs::hard_link(tmp_path, dest) {
        if err.kind() == std::io::ErrorKind::AlreadyExists || fs::symlink_metadata(dest).is_ok() {
            return Err(EngineError::arg("rekey output already exists"));
        }
        return Err(EngineError::io(
            "publish rekey output without replacing",
            err,
        ));
    }
    // Publication has committed. A failed unlink must not turn it into a
    // reported failure or remove OUT; the guard retries cleanup on drop.
    if fs::remove_file(tmp_path).is_ok() {
        guard.disarm();
    }
    Ok(result)
}

/// Two-phase write with best-effort mtime restoration before the atomic rename.
pub fn write_new_atomic_with_mtime(
    dest: &Path,
    data: &[u8],
    mtime_ns: Option<i64>,
) -> Result<(), EngineError> {
    write_new_atomic_stream(dest, mtime_ns, |file| {
        use std::io::Write;
        file.write_all(data)
            .map_err(|err| EngineError::io("write temporary file", err))
    })
}

/// Two-phase write whose content is produced incrementally by `write_fn`.
///
/// `dest` must not exist. On any failure the temporary file is removed.
pub fn write_new_atomic_stream<T, F>(
    dest: &Path,
    mtime_ns: Option<i64>,
    write_fn: F,
) -> Result<T, EngineError>
where
    F: FnOnce(&mut File) -> Result<T, EngineError>,
{
    let mut atomic = AtomicFile::create(dest)?;
    let value = write_fn(atomic.file_mut())?;
    let _ = atomic.commit(dest, mtime_ns)?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn timestamps_round_trip_through_nanoseconds() {
        assert_eq!(ns_to_system_time(0), Some(UNIX_EPOCH));
        // Windows SystemTime resolution is 100 ns; use a value representable
        // on both Unix (1 ns) and Windows.
        let ns = 1_700_000_000_123_456_700_i64;
        let time = ns_to_system_time(ns).unwrap();
        assert_eq!(system_time_to_ns(time), ns);
    }

    #[test]
    fn atomic_file_refuses_existing_and_cleans_up_on_failure() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("pakt-host-atomic-{}-{stamp}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();

        let dest = dir.join("out.bin");
        fs::write(&dest, b"keep").unwrap();
        let err = write_new_atomic(&dest, b"new").unwrap_err();
        assert_eq!(err.code(), Some(ErrorCode::Path));
        assert_eq!(fs::read(&dest).unwrap(), b"keep");

        let fresh = dir.join("fresh.bin");
        let err = write_new_atomic_stream::<(), _>(&fresh, None, |file| {
            use std::io::Write;
            file.write_all(b"partial").unwrap();
            Err(EngineError::arg("injected failure"))
        })
        .unwrap_err();
        assert_eq!(err.to_string(), "E_ARG: injected failure");
        assert!(!fresh.exists());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);

        write_new_atomic(&fresh, b"complete").unwrap();
        assert_eq!(fs::read(&fresh).unwrap(), b"complete");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
        fs::remove_dir_all(&dir).unwrap();
    }

    fn test_output_dir() -> PathBuf {
        let id = crate::hexutil::encode(&random_bytes::<8>().unwrap());
        let dir = std::env::temp_dir().join(format!("pakt-publish-{id}"));
        fs::create_dir(&dir).unwrap();
        dir
    }

    #[test]
    fn no_replace_publish_refuses_a_target_created_after_precheck() {
        use std::io::Write;
        let dir = test_output_dir();
        let output = dir.join("archive.pakt");
        let result = write_new_no_replace_stream(&output, |file| {
            file.write_all(b"new archive").unwrap();
            fs::write(&output, b"concurrent winner").unwrap();
            Ok(())
        });
        assert_eq!(fs::read(&output).unwrap(), b"concurrent winner");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        let err = result.unwrap_err();
        assert_eq!(err.code(), Some(ErrorCode::Arg));
        assert!(err.to_string().starts_with("E_ARG:"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn no_replace_publish_discards_partial_temp_on_writer_failure() {
        use std::io::Write;
        let dir = test_output_dir();
        let output = dir.join("archive.pakt");
        let result = write_new_no_replace_stream::<(), _>(&output, |file| {
            file.write_all(b"partial archive").unwrap();
            Err(EngineError::io(
                "write output",
                std::io::Error::other("injected failure"),
            ))
        });
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        let err = result.unwrap_err();
        assert!(err.is_io());
        assert!(!err.to_string().starts_with("E_"));
        assert!(err.to_string().starts_with("write output:"));
        fs::remove_dir_all(dir).unwrap();
    }
}
