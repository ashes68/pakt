//! Pakt M0 CLI core: single-file STORE archives with plaintext or password slots.
//!
//! Pure archive functions operate on byte slices and return `PaktError`;
//! command modules handle filesystem I/O, atomic writes and exit codes.

#![forbid(unsafe_code)]

pub mod archive;
pub mod cli;
pub mod cmd;
pub mod codec;
pub mod error;
pub mod fec_writer;
pub mod fsutil;
pub mod hexutil;
pub mod layout;
pub mod paktlz;
pub mod pipeline;
pub mod rekey;
pub mod repair;
pub mod signature;
pub mod source;
pub mod stream;

#[cfg(test)]
pub mod testutil;
