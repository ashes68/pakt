//! PAKT-1 archive engine: read, verify, pack, extract, sign, repair and rekey
//! Pakt archives.
//!
//! `pakt-engine` is the shared Rust library behind the `pakt` CLI and the
//! Opakt front end. It owns archive-level behavior: superblock and key-slot
//! handling, directory/manifest validation, filters and codecs, brick
//! authentication, Merkle verification, FEC repair, rekeying, signing,
//! path-based packing, extraction, and key-file generation/loading.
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
//! * option value types: [`Codec`], [`FecParams`], [`FecProfile`],
//!   [`FEC_DEFAULT_K`], [`FEC_DEFAULT_R`], [`FilterSpec`], [`NAME_POLICY_LOOSE`],
//!   [`NAME_POLICY_PORTABLE`], [`SigningKeyPair`]
//! * host helpers: the [`host`] module (`AtomicFile`, `TempGuard`, atomic
//!   writers, CSPRNG bytes, timestamp/permission mapping)
//!
//! **Signing, repair and rekey (S3):**
//!
//! * signed copy: [`SignOptions`], [`SignSummary`], [`sign_archive`]
//! * in-place FEC repair: [`RepairMode`], [`RepairOutcome`], [`repair_no_key`],
//!   [`repair_keyed`]
//! * credential rotation: [`RekeyOptions`], [`RekeySummary`], [`ShredOldSlots`],
//!   [`rekey_archive`] (path API), [`write_rekey_archive`] (caller-supplied
//!   writer)
//!
//! **Key generation and key files (API gap-fill):**
//!
//! * recipient identities: [`Identity`], [`IdentityKeySummary`],
//!   [`keygen_identity`], [`read_identity_key`]
//! * signing keys: [`SigningKeyPair`], [`SigningKeySummary`],
//!   [`keygen_signing_key`], [`read_signing_key`]
//!
//! Everything else in this crate — other module paths, the legacy in-memory
//! builders in [`archive`], the internal streaming writer in [`stream`],
//! `#[doc(hidden)]` test/probe helpers — is implementation detail and is
//! **not** an API promise. See `docs/pakt-engine-开发指南-v1.md` for the
//! contract and the extension rules.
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
//! * Non-competing [`Codec::PaktLz`] archive writing (`compete == false`) stores
//!   data frames larger than 64 KiB as `STORE` when a 64 KiB sample probe does
//!   not shrink it or the full PaktLZ frame is not strictly smaller than
//!   `STORE`; frames of at most 64 KiB and the pure `paktlz` encoder functions
//!   are unchanged. The PaktLZ FAST encoder (v3) uses a 5-byte hash chain with
//!   a shallow lazy pass; the PZL1 bitstream and decoder are unchanged, while
//!   default encoded bytes differ from v2.
//! * Competing archive writing (`compete == true`) uses 4 MiB frames so PaktLZ
//!   FAST is eligible for every frame alongside ZSTD, XZ and STORE. Frames
//!   larger than 64 KiB rank candidates on a 64 KiB sample first; when no
//!   non-STORE candidate beats the STORE sample frame, the frame is written as
//!   `STORE` without any whole-frame candidate encode.
//! * [`Codec::PaktLzHc`] is an experimental `0x02` codec retained for decoding
//!   existing frames and internal experiments. [`Codec::parse_cli`] rejects
//!   `paktlz-hc`, the CLI does not expose it, and it is excluded from the
//!   public stability promise; new archives should use [`Codec::PaktLz`],
//!   [`Codec::Zstd`], or [`Codec::Xz`].
//! * [`extract_archive`] with no selected members verifies the whole archive
//!   (including the Merkle root, FEC parity MAC and per-file content hashes)
//!   while writing same-directory temporary files inside the destination
//!   (creation, writing, mtime, fsync and close run on an internal
//!   per-entry-sharded writer pool of up to 16 I/O helper threads with a global
//!   32 MiB queued-byte budget, independent of `ReadOptions::threads`, and
//!   archive directories are pre-created in parallel before the scan);
//!   final files are published by rename in manifest order only after every
//!   check passes, and a failure or cancellation before publication removes
//!   the temporary files and directories created by the call. Archives whose
//!   per-file extents are not ordered by brick index fall back to verifying
//!   the whole archive before touching the destination. Selected member
//!   extraction verifies only the selected regular files. Existing
//!   destination entries are never overwritten (occupancy is rechecked before
//!   each publish rename), archive paths are validated component-by-component,
//!   and mtime/mode restoration failures are reported as warnings in
//!   [`ExtractReport`] rather than failing the extraction.
//! * [`sign_archive`] fully verifies the input with the supplied secret
//!   before creating `out`; `out` must differ from the input and must not
//!   exist (`E_ARG` for the same file, `E_PATH` for an existing destination).
//!   Re-signing replaces the signature block without changing archive length.
//! * [`repair_no_key`] trusts an explicit missing-brick list and verifies only
//!   keyless structure/hashes/Merkle root; [`RepairMode::NoKeyStructuralOnly`]
//!   makes that authenticity limitation explicit. [`repair_keyed`] locates
//!   damaged bricks through AEAD/`parity_mac`, reconstructs FEC stripes, and
//!   fully re-verifies the temporary copy before atomic replacement; a
//!   successful result reports `RepairMode::Keyed { verified: true }`.
//!   Failed repairs leave the archive byte-identical and remove temporary
//!   files.
//! * [`rekey_archive`] fully verifies the input before writing and publishes
//!   a new generation without replacing an existing destination (hard-link
//!   create-if-absent; filesystems without hard links fail closed). Shredding
//!   only zeroes historical key slots in the output; it is not physical
//!   erasure and does not prevent rollback to an unshredded copy.
//! * S2/S3/key-file operations report source and destination I/O through
//!   [`EngineError::Io`] (including legacy `FileSource` positional-read I/O);
//!   protocol/authentication failures stay in [`EngineError::Pakt`], and
//!   dynamic caller-argument failures use [`EngineError::Arg`]. The v0 read
//!   APIs keep their original `PaktError` / `StreamError` signatures.
//! * [`keygen_identity`] and [`keygen_signing_key`] never overwrite existing
//!   paths or follow symlink outputs; the secret file is created exclusively
//!   with POSIX `0600` (no Windows ACL claim), synced, and removed if writing
//!   the optional sidecar fails. [`read_identity_key`] and
//!   [`read_signing_key`] reject symlinks and non-regular files before reading.
//! * [`PushArchiveWriter`] / [`PackEntry`] stream a declared manifest from any
//!   caller-supplied `Read` or chunk source without input paths; `dict_auto`
//!   is rejected (`E_ARG`) because dictionary training needs a second pass.
//!   Cancellation is caller-driven (stop pushing and discard the writer/sink).
//! * S4 control APIs ([`OperationControl`], [`CancelToken`],
//!   [`ProgressObserver`]) are opt-in `*_with_control` entry points; existing
//!   signatures and archive bytes are unchanged. Cancellation is checked only
//!   at brick/stripe/entry/64 KiB boundaries, returns [`EngineError::Cancelled`],
//!   removes uncommitted temporary files, and never publishes a partial
//!   archive. Full extraction cancelled before publication removes every
//!   temporary file and directory it created; once publication has started,
//!   entries already renamed into place are kept and returned in
//!   [`ExtractFailure::report`]. Directory extraction keeps members already
//!   renamed into place; `ArchiveReader::stream_file_with_control` may leave
//!   bytes already written to `out`.
//! * Opt-in execution accounting ([`OperationContext`], [`ExecutionRecorder`],
//!   [`ExecutionReport`]) is available through `pack_paths_with_context`,
//!   `PushArchiveWriter::new_with_context` and
//!   `verify_archive_source_with_context`. The report compares planned
//!   route/slots/reserve/budget with the observed peak in-flight accounted
//!   work units; the peak is a scheduler reservation accounting figure, not
//!   OS RSS. Without a recorder no accounting atomics are touched.
//! * Write-side frame concurrency is opt-in via [`WriteOptions`] and the
//!   `*_with_write_options` / [`PushArchiveWriter::new_with_write_options`]
//!   entry points (`pakt pack --threads N` is a thin wrapper). A bounded
//!   ordered window (`frame_window.rs`) runs complete pure frame encodes on
//!   `pakt-pack-worker` threads while the coordinator remains the only writer
//!   of archive state; results and errors are consumed strictly in submission
//!   order. The default and `threads = 1` keep the original synchronous path.
//!   Pure STORE (`codec == Store && !compete`) with `threads > 1` does not use
//!   the frame encoder window; it uses a bounded ordered seal pipeline that
//!   runs brick sealing/authentication and leaf hashing on the same worker
//!   threads while the coordinator remains the only archive state writer.
//!   FEC observes data bricks in submission order. For fixed metadata/manifest,
//!   `threads > 1` produces byte-identical archives to `threads = 1`. The
//!   shared ordered-window core and slot clamp live in the internal `scheduler`
//!   module; Pakt-specific route selection lives in `schedule.rs`.
//!   The desktop write-window budget (256 MiB) and per-task reservations follow
//!   the P0 record in `frame_window.rs`; the pure STORE seal task reserve is
//!   `store_seal_task_reserve_kib`. This layer does not change codecs,
//!   profiles, filters, encryption, frozen format/vectors, or error codes.

#![forbid(unsafe_code)]

pub mod archive;
pub mod codec;
mod codec_policy;
pub mod control;
pub mod error;
pub mod extract;
pub mod fec_writer;
#[cfg(feature = "async")]
pub mod future;
pub mod hexutil;
pub mod host;
pub mod keys;
pub mod layout;
pub mod pack;
pub mod paktlz;
pub mod pipeline;
pub mod push;
pub mod rekey;
pub mod repair;
pub mod report;
pub mod sign;
pub mod signature;
pub mod source;
pub mod stream;
pub mod tuning;

mod frame_window;
mod rand;
mod resources;
mod schedule;
mod scheduler;
mod seal_window;

#[cfg(any(test, feature = "testutil"))]
#[doc(hidden)]
pub mod testutil;

pub use archive::{InspectInfo, Secret};
pub use codec::{M1Codec as Codec, XzProfile, ZstdProfile};
pub use codec_policy::FrameStrategy;
pub use control::{
    CancelToken, OperationContext, OperationControl, ProgressEvent, ProgressObserver, ProgressPhase,
};
pub use error::EngineError;
pub use extract::{
    extract_archive, extract_archive_with_control, ExtractFailure, ExtractOptions, ExtractReport,
    ExtractWarning, ExtractWarningKind, ExtractedEntry, ExtractedKind,
};
pub use fec_writer::{FecParams, FecProfile, FEC_DEFAULT_K, FEC_DEFAULT_R};
#[cfg(feature = "async")]
pub use future::{
    extract_archive_async, pack_paths_async, pack_paths_with_strategy_async, spawn_blocking,
    verify_archive_file_async, AsyncError, AsyncOperationControl, BlockingTask, JoinError,
    OwnedSecret,
};
pub use keys::{
    keygen_identity, keygen_signing_key, read_identity_key, read_signing_key, IdentityKeySummary,
    SigningKeySummary,
};
pub use pack::{
    pack_paths, pack_paths_with_context, pack_paths_with_context_and_fec_profile,
    pack_paths_with_context_and_strategy, pack_paths_with_control,
    pack_paths_with_control_and_write_options, pack_paths_with_fec_profile,
    pack_paths_with_strategy, pack_paths_with_write_options, PackOptions, PackStrategy,
    PackSummary,
};
pub use pakt_crypto::identity::Identity;
pub use pakt_crypto::signature::SigningKeyPair;
pub use pakt_spec::error::{ErrorCode, PaktError};
pub use pakt_spec::frame::FilterSpec;
pub use pakt_spec::name_policy::{NAME_POLICY_LOOSE, NAME_POLICY_PORTABLE};
pub use pipeline::{
    ReadOptions, WriteOptions, DEFAULT_READ_THREADS, DEFAULT_WRITE_THREADS,
    DESKTOP_READ_WINDOW_BUDGET_KIB, DESKTOP_WRITE_WINDOW_BUDGET_KIB, MAX_WRITE_SLOTS,
};
pub use push::{PackEntry, PushArchiveWriter};
pub use rekey::{
    rekey_archive, rekey_archive_with_control, write_rekey_archive,
    write_rekey_archive_with_control, RekeyOptions, RekeySummary, ShredOldSlots,
};
pub use repair::{
    repair_keyed, repair_keyed_with_control, repair_no_key, repair_no_key_with_control, RepairMode,
    RepairOutcome,
};
pub use report::{ExecutionRecorder, ExecutionReport};
pub use sign::{sign_archive, sign_archive_with_control, SignOptions, SignSummary};
pub use source::{BrickSource, FileSource, MemorySource};
pub use stream::{
    inspect_archive_source, verify_archive_source_full, verify_archive_source_with_context,
    verify_archive_source_with_control, verify_archive_source_with_options, ArchiveReader,
    ManifestFileMeta, StreamError, VerifiedSummary, VerifiedSummaryEntry,
};
pub use tuning::{
    plan_execution, ConcurrencyMode, DeviceProfile, ExecutionPlan, ExecutionPolicy, ExecutionRoute,
    PlanReason, StorageClass, WorkloadHint, WorkloadOperation,
};
