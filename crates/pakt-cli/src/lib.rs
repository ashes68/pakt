//! `pakt` CLI front end.
//!
//! Archive logic lives in `pakt-engine`; this crate keeps argument parsing,
//! defaults, terminal output, exit codes and the host-side helpers that have
//! not moved into the engine yet (`fsutil`, `repair`, `rekey`).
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
pub mod rekey;
pub mod repair;

pub use pakt_engine::{
    archive, codec, fec_writer, hexutil, layout, paktlz, pipeline, signature, source, stream,
};

#[cfg(test)]
pub use pakt_engine::testutil;
