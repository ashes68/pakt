#![no_std]
#![forbid(unsafe_code)]

//! PAKT-1 byte-level specification primitives.
//!
//! M0 scope only: frozen constants, error codes, canonical varint.
//! Cryptographic primitives live in `pakt-crypto` and are not pulled in here.

#[cfg(test)]
extern crate std;

pub mod consts;
pub mod crc32c;
pub mod error;
pub mod varint;

pub use crc32c::crc32c;
pub use error::{ErrorCode, PaktError};
