//! Host CSPRNG helper for engine-internal temporary file names.

use std::io;

/// Fill `N` bytes from the OS CSPRNG, mapping platform failures to `io::Error`.
pub(crate) fn random_bytes<const N: usize>() -> io::Result<[u8; N]> {
    let mut buf = [0u8; N];
    getrandom::getrandom(&mut buf)
        .map_err(|err| io::Error::other(format!("OS CSPRNG unavailable: {err}")))?;
    Ok(buf)
}
