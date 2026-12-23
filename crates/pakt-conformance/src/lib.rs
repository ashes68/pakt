//! Fixed M0/M1 golden-vector inputs and archive generators.
//!
//! All outputs are deterministic for `vector_set = v0`; do not use these
//! fixed seeds or fixed salts in production.

#![forbid(unsafe_code)]

pub mod archive;
pub mod hexutil;
pub mod rs;
pub mod vectors;
pub mod vectors_v1;
pub mod vectors_v2;
pub mod vectors_v3;
pub mod vectors_v4;
pub mod vectors_v5;
pub mod vectors_v6;
pub mod vectors_v7;
pub mod vectors_v8;
pub mod vectors_v9;
