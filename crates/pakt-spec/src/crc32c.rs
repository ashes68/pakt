//! CRC32C (Castagnoli) for PAKT-1 superblock checksums.
//!
//! Reflected polynomial 0x82F63B78, init 0xFFFFFFFF, xorout 0xFFFFFFFF.

const POLY: u32 = 0x82F6_3B78;

const fn make_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ POLY
            } else {
                crc >> 1
            };
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

static TABLE: [u32; 256] = make_table();

/// Compute CRC32C over `data`.
pub fn crc32c(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        let index = ((crc as u8) ^ byte) as usize;
        crc = TABLE[index] ^ (crc >> 8);
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v002_known_vectors() {
        assert_eq!(crc32c(b""), 0x0000_0000);
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(b"hello"), 0x9A71_BB4C);
    }

    #[test]
    fn incremental_matches_single_shot() {
        let full = crc32c(b"pakt-format");
        let mut running = 0xFFFF_FFFFu32;
        for &byte in b"pakt-format" {
            let index = ((running as u8) ^ byte) as usize;
            running = TABLE[index] ^ (running >> 8);
        }
        assert_eq!(!running, full);
    }
}
