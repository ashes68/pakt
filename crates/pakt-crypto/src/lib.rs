//! PAKT-1 M0 cryptographic primitives (XChaCha20-Poly1305, Argon2id, HKDF-SHA-256, BLAKE3).
//!
//! This crate deliberately exposes narrow, fixed-parameter helpers matching
//! the frozen PAKT-1 byte rules. It never panics on malformed inputs; callers
//! translate authentication failures into protocol-specific error codes.

#![forbid(unsafe_code)]

pub mod aead;
pub mod brick;
pub mod derive;
pub mod fec;
pub mod hash;
pub mod identity;
pub mod kdf;
pub mod keyslot;
pub mod merkle;
pub mod signature;
