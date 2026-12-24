//! Position-based brick I/O (`M1-E02`).
//!
//! `BrickSource` exposes `&self` reads without a shared file cursor so callers
//! can fetch directory entries, brick headers and payloads at arbitrary offsets
//! and share a source across threads.

use pakt_spec::error::{ErrorCode, PaktError};
use std::fs::File;
use std::path::Path;

const SOURCE_IO_OPEN_CONTEXT: &str = "failed to open brick source";
const SOURCE_IO_STAT_CONTEXT: &str = "failed to stat brick source";
const SOURCE_IO_READ_CONTEXT: &str = "source positional read failed";

fn source_err(code: ErrorCode, context: &'static str) -> PaktError {
    PaktError::new(code, context)
}

/// Whether `error` is an I/O failure surfaced by [`FileSource`] (mapped to
/// CLI exit code 2 rather than a protocol error code).
///
/// Transitional seam for `pakt-cli`'s error mapping (not part of the v0 public
/// surface).
#[doc(hidden)]
pub fn is_source_io_error(error: &PaktError) -> bool {
    matches!(
        error.context,
        SOURCE_IO_OPEN_CONTEXT | SOURCE_IO_STAT_CONTEXT | SOURCE_IO_READ_CONTEXT
    )
}

/// Thread-safe positional reader used by the M1 archive layout code.
pub trait BrickSource: Sync {
    /// Fill `buf` starting at absolute `offset`; never mutate a shared cursor.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), PaktError>;
}

impl<T: BrickSource + ?Sized> BrickSource for &T {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), PaktError> {
        (**self).read_at(offset, buf)
    }
}

/// In-memory source used for byte-slice APIs and deterministic tests.
pub struct MemorySource<'a> {
    bytes: &'a [u8],
}

impl<'a> MemorySource<'a> {
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }
}

impl BrickSource for MemorySource<'_> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), PaktError> {
        let start = usize::try_from(offset)
            .map_err(|_| source_err(ErrorCode::Format, "source offset overflow"))?;
        let end = start
            .checked_add(buf.len())
            .ok_or_else(|| source_err(ErrorCode::Format, "source read range overflow"))?;
        let slice = self
            .bytes
            .get(start..end)
            .ok_or_else(|| source_err(ErrorCode::Format, "source read out of range"))?;
        buf.copy_from_slice(slice);
        Ok(())
    }
}

/// File-backed source using positional reads (`pread` / `seek_read`).
pub struct FileSource {
    file: File,
    len: u64,
}

impl FileSource {
    pub fn open(path: &Path) -> Result<Self, PaktError> {
        let file = File::open(path)
            .map_err(|_| source_err(ErrorCode::Truncated, SOURCE_IO_OPEN_CONTEXT))?;
        let len = file
            .metadata()
            .map_err(|_| source_err(ErrorCode::Truncated, SOURCE_IO_STAT_CONTEXT))?
            .len();
        Ok(Self { file, len })
    }

    pub const fn len(&self) -> u64 {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

#[cfg(unix)]
fn file_read_at(file: &File, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
    use std::os::unix::fs::FileExt;
    file.read_at(buf, offset)
}

#[cfg(windows)]
fn file_read_at(file: &File, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
    use std::os::windows::fs::FileExt;
    file.seek_read(buf, offset)
}

#[cfg(not(any(unix, windows)))]
fn file_read_at(_file: &File, _offset: u64, _buf: &mut [u8]) -> std::io::Result<usize> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "positional file reads are unsupported on this target",
    ))
}

impl BrickSource for FileSource {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), PaktError> {
        let mut done = 0usize;
        while done < buf.len() {
            let current = offset
                .checked_add(done as u64)
                .ok_or_else(|| source_err(ErrorCode::Format, "source offset overflow"))?;
            let remaining = buf
                .get_mut(done..)
                .ok_or_else(|| source_err(ErrorCode::Format, "source buffer out of range"))?;
            let n = file_read_at(&self.file, current, remaining)
                .map_err(|_| source_err(ErrorCode::Truncated, SOURCE_IO_READ_CONTEXT))?;
            if n == 0 {
                return Err(source_err(
                    ErrorCode::Truncated,
                    "source positional read hit EOF",
                ));
            }
            done = done
                .checked_add(n)
                .ok_or_else(|| source_err(ErrorCode::Format, "source read progress overflow"))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn memory_source_reads_arbitrary_offsets() {
        let source = MemorySource::new(b"0123456789");
        let mut buf = [0u8; 4];
        source.read_at(3, &mut buf).expect("read middle");
        assert_eq!(&buf, b"3456");
        source.read_at(10, &mut []).expect("empty read at EOF");
        assert_eq!(
            source.read_at(9, &mut buf).unwrap_err().code,
            ErrorCode::Format
        );
        assert_eq!(
            source.read_at(u64::MAX, &mut buf).unwrap_err().code,
            ErrorCode::Format
        );
    }

    #[test]
    fn file_source_position_reads_are_shareable_across_threads() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<FileSource>();
        assert_send_sync::<MemorySource<'_>>();

        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("pakt-source-{}-{stamp}.bin", std::process::id()));
        fs::write(&path, b"abcdefghijklmnop").expect("write temp source");
        let source = FileSource::open(&path).expect("open file source");
        let mut a = [0u8; 4];
        let mut b = [0u8; 4];
        source.read_at(1, &mut a).expect("first read");
        source.read_at(12, &mut b).expect("second read");
        assert_eq!(&a, b"bcde");
        assert_eq!(&b, b"mnop");
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..4)
                .map(|i| {
                    let src = &source;
                    scope.spawn(move || {
                        let mut out = [0u8; 4];
                        src.read_at(i * 4, &mut out).expect("thread read");
                        out
                    })
                })
                .collect();
            let results: Vec<[u8; 4]> = handles
                .into_iter()
                .map(|h| h.join().expect("join reader"))
                .collect();
            assert_eq!(results[0], *b"abcd");
            assert_eq!(results[1], *b"efgh");
            assert_eq!(results[2], *b"ijkl");
            assert_eq!(results[3], *b"mnop");
        });
        let mut short = [0u8; 8];
        assert_eq!(
            source.read_at(12, &mut short).unwrap_err().code,
            ErrorCode::Truncated
        );
        fs::remove_file(&path).expect("remove temp source");
    }
}
