//! PAKT-1 archive engine: read, verify, pack and extract Pakt archives.
//!
//! `pakt-engine` is the shared Rust library behind the `pakt` CLI and the
//! Opakt front end. It owns archive-level behavior: superblock and key-slot
//! handling, directory/manifest validation, filters and codecs, brick
//! authentication, Merkle verification, FEC repair, rekeying, signing,
//! path-based packing and extraction.
//! The CLI keeps argument parsing, CLI-specific defaults, terminal output and
//! exit codes.
//!
//! # Public surface (crate-root re-exports)
//!
//! **Read/verify v0 promise (unchanged since S1):**
//!
//! * errors: [`PaktError`], [`ErrorCode`], [`StreamError`]
//! * sources and credentials: [`Secret`], [`BrickSource`], [`MemorySource`],
//!   [`FileSource`]
//! * read options: [`ReadOptions`], [`DEFAULT_READ_THREADS`],
//!   [`DESKTOP_READ_WINDOW_BUDGET_KIB`]
//! * unauthenticated metadata: [`InspectInfo`], [`inspect_archive_source`]
//! * full verification: [`VerifiedSummary`], [`VerifiedSummaryEntry`],
//!   [`verify_archive_source_with_options`], [`verify_archive_source_full`]
//! * random-access reading: [`ManifestFileMeta`], [`ArchiveReader`]
//!
//! **Write/extract operations (S2):**
//!
//! * unified operation error: [`EngineError`] (`Pakt`, `Io`, `Arg`)
//! * packing: [`PackOptions`], [`PackSummary`], [`pack_paths`]
//! * extraction: [`ExtractOptions`], [`ExtractReport`], [`ExtractedEntry`],
//!   [`ExtractedKind`], [`ExtractWarning`], [`ExtractWarningKind`],
//!   [`ExtractFailure`], [`extract_archive`]
//! * option value types: [`Codec`], [`FecParams`], [`FEC_DEFAULT_K`],
//!   [`FEC_DEFAULT_R`], [`FilterSpec`], [`NAME_POLICY_LOOSE`],
//!   [`NAME_POLICY_PORTABLE`], [`SigningKeyPair`]
//! * host helpers: the [`host`] module (`AtomicFile`, `TempGuard`, atomic
//!   writers, CSPRNG bytes, timestamp/permission mapping)
//!
//! Everything else in this crate — other module paths, the legacy in-memory
//! builders in [`archive`], the internal streaming writer in [`stream`],
//! test helpers and `#[doc(hidden)]` transition seams — is implementation
//! detail shared with `pakt-cli` for now and is **not** an API promise.
//! See `docs/pakt-engine-开发指南-v1.md` for the contract and the extension
//! rules.
//!
//! # Security and behavior semantics
//!
//! * [`inspect_archive_source`] reads unauthenticated metadata; it proves
//!   nothing about authenticity or integrity.
//! * [`ArchiveReader::open`] unlocks and validates structure, directory and
//!   manifest, but does **not** verify the whole archive.
//!   [`ArchiveReader::stream_file_with_options`] verifies only the selected
//!   member (brick AEAD, size, and `content_hash` when the manifest records
//!   one).
//! * [`verify_archive_source_with_options`] performs full verification (every
//!   brick, Merkle root, FEC parity MAC, signature block) and returns a summary
//!   only on success.
//! * Signature trust is the caller's decision: `signature_fingerprint` is a
//!   fingerprint, not a trust verdict.
//! * `PackOptions::default()` uses [`Codec::Store`] (the CLI applies its own
//!   PaktLz FAST default); [`pack_paths`] writes to a same-directory temporary
//!   file and atomically publishes only a complete archive, refusing an
//!   existing destination (`E_PATH`).
//! * [`extract_archive`] with no selected members verifies the whole archive
//!   (including the Merkle root) before touching the destination; selected
//!   member extraction verifies only the selected regular files. Existing
//!   destination entries are never overwritten, archive paths are validated
//!   component-by-component, and mtime/mode restoration failures are reported
//!   as warnings in [`ExtractReport`] rather than failing the extraction.
//! * S2 pack/extract operations report source and destination I/O through
//!   [`EngineError::Io`]. The v0 read APIs keep their original `PaktError` /
//!   `StreamError` signatures; the legacy `FileSource` I/O mapping remains a
//!   documented v0 compatibility constraint.

#![forbid(unsafe_code)]

pub mod archive;
pub mod codec;
pub mod error;
pub mod extract;
pub mod fec_writer;
pub mod hexutil;
pub mod host;
pub mod layout;
pub mod pack;
pub mod paktlz;
pub mod pipeline;
pub mod signature;
pub mod source;
pub mod stream;

mod rand;

#[cfg(any(test, feature = "testutil"))]
#[doc(hidden)]
pub mod testutil;

pub use archive::{InspectInfo, Secret};
pub use codec::M1Codec as Codec;
pub use error::EngineError;
pub use extract::{
    extract_archive, ExtractFailure, ExtractOptions, ExtractReport, ExtractWarning,
    ExtractWarningKind, ExtractedEntry, ExtractedKind,
};
pub use fec_writer::{FecParams, FEC_DEFAULT_K, FEC_DEFAULT_R};
pub use pack::{pack_paths, PackOptions, PackSummary};
pub use pakt_crypto::signature::SigningKeyPair;
pub use pakt_spec::error::{ErrorCode, PaktError};
pub use pakt_spec::frame::FilterSpec;
pub use pakt_spec::name_policy::{NAME_POLICY_LOOSE, NAME_POLICY_PORTABLE};
pub use pipeline::{ReadOptions, DEFAULT_READ_THREADS, DESKTOP_READ_WINDOW_BUDGET_KIB};
pub use source::{BrickSource, FileSource, MemorySource};
pub use stream::{
    inspect_archive_source, verify_archive_source_full, verify_archive_source_with_options,
    ArchiveReader, ManifestFileMeta, StreamError, VerifiedSummary, VerifiedSummaryEntry,
};
