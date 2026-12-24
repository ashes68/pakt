//! PAKT-1 archive engine: read, verify and (in progress) write Pakt archives.
//!
//! `pakt-engine` is the shared Rust library behind the `pakt` CLI and the
//! Opakt front end. It owns archive-level behavior: superblock and key-slot
//! handling, directory/manifest validation, filters and codecs, brick
//! authentication, Merkle verification, FEC repair, rekeying and signing.
//! The CLI keeps argument parsing, defaults, terminal output and exit codes.
//!
//! # v0 public surface
//!
//! The items re-exported at the crate root are the **v0 API promise**:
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
//! Everything else in this crate — module paths, the write-side packing API,
//! the legacy in-memory builders in [`archive`], test helpers and
//! `#[doc(hidden)]` items — is implementation detail shared with `pakt-cli`
//! for now and is **not** an API promise. See
//! `docs/pakt-engine-开发指南-v1.md` for the contract and the extension rules.
//!
//! # Security semantics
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

#![forbid(unsafe_code)]

pub mod archive;
pub mod codec;
pub mod fec_writer;
pub mod hexutil;
pub mod layout;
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
pub use pakt_spec::error::{ErrorCode, PaktError};
pub use pipeline::{ReadOptions, DEFAULT_READ_THREADS, DESKTOP_READ_WINDOW_BUDGET_KIB};
pub use source::{BrickSource, FileSource, MemorySource};
pub use stream::{
    inspect_archive_source, verify_archive_source_full, verify_archive_source_with_options,
    ArchiveReader, ManifestFileMeta, StreamError, VerifiedSummary, VerifiedSummaryEntry,
};
