#![no_std]
#![forbid(unsafe_code)]

//! PAKT-1 byte-level specification primitives.
//!
//! M0 scope: frozen constants, error codes, canonical varint, CRC32C,
//! and minimal frame/brick/directory/manifest byte codecs.
//! Cryptographic primitives live in `pakt-crypto` and are not pulled in here.

#[cfg(not(target_pointer_width = "64"))]
compile_error!(
    "Pakt (PAKT-1) supports 64-bit targets only; 32-bit targets including wasm32 are unsupported"
);

extern crate alloc;

#[cfg(test)]
extern crate std;

pub mod brick;
pub mod consts;
pub mod crc32c;
pub mod directory;
pub mod error;
pub mod fec;
pub mod frame;
pub mod keyslot;
pub mod manifest;
pub mod name_policy;
pub mod signature;
pub mod superblock;
pub mod varint;

pub use crc32c::crc32c;
pub use error::{ErrorCode, PaktError};
