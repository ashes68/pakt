//! `pakt` CLI front end.
//!
//! Archive logic lives in `pakt-engine`; this crate keeps argument parsing,
//! defaults, terminal output and exit codes.
//!
//! The `pakt_cli::{archive, codec, ...}` module paths below are re-exports
//! kept for compatibility with existing tests, `pakt-conformance` and
//! `pakt-fuzz`; new code should depend on `pakt-engine` directly.

#![forbid(unsafe_code)]

pub mod cli;
pub mod cmd;
pub mod error;
pub mod fsutil;
pub mod paths;
pub(crate) mod progress;

pub use pakt_engine::{
    archive, codec, fec_writer, hexutil, layout, paktlz, pipeline, signature, source, stream,
};
