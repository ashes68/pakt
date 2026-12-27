//! Opt-in, runtime-agnostic async facade (feature `async`).
//!
//! The engine core stays synchronous: compression, encryption, verification
//! and filesystem I/O are CPU- or blocking-I/O-bound work, so this module does
//! not add an async runtime dependency, async traits, or a global thread pool.
//! Instead it provides a tiny std-only offload primitive ([`spawn_blocking`])
//! plus typed wrappers for the three common archive operations.
//!
//! # Semantics
//!
//! * Every call spawns one named OS thread (`pakt-async`) that runs the
//!   existing synchronous entry point; the returned future resolves on any
//!   executor (Tokio, smol, async-std, `futures::executor`, or a hand-written
//!   `block_on`). Internal parallel workers remain governed by
//!   [`ReadOptions`](crate::ReadOptions) /
//!   [`WriteOptions`](crate::WriteOptions) and the scheduler planner.
//! * Concurrency is caller-controlled: each in-flight future owns one
//!   coordinator thread. Bound concurrent archive operations at the caller
//!   (for example with an async semaphore) instead of relying on a hidden
//!   global pool.
//! * Dropping a polled future does **not** stop or join the blocking thread.
//!   The operation keeps running in the background and finishes normally;
//!   use a [`CancelToken`](crate::CancelToken) in [`AsyncOperationControl`] for
//!   cooperative cancellation, then await the future (or let it finish) before
//!   treating output as final. Uncommitted temporary files are still cleaned
//!   up by the synchronous operation.
//! * A panic inside the blocking operation is caught and surfaced as
//!   [`JoinError::Panicked`] (the panic hook still runs). Thread creation
//!   failure is [`JoinError::Spawn`]. Neither poisons the caller's executor.
//! * [`OwnedSecret`] makes credentials `'static` so they can move into the
//!   worker thread; password material is stored in `Zeroizing<String>`.
//! * Execution recording via [`ExecutionRecorder`](crate::ExecutionRecorder)
//!   is forwarded for [`pack_paths_async`] and
//!   [`verify_archive_file_async`]. [`extract_archive_async`] forwards progress
//!   and cancellation only, because extraction does not yet emit a single
//!   aggregated [`ExecutionReport`](crate::ExecutionReport); a recorder placed
//!   on its control is ignored.
//! * The archive bytes, frozen format, error codes, existing public signatures
//!   and default single-thread behavior are unchanged. For custom sources,
//!   push writing, signing, repair or rekey, call [`spawn_blocking`] directly
//!   with the corresponding synchronous API.
//!
//! ```no_run
//! # #[cfg(feature = "async")] {
//! use pakt_engine::{
//!     pack_paths_async, AsyncOperationControl, OwnedSecret, PackOptions, WriteOptions,
//! };
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let summary = pack_paths_async(
//!     "out.pakt".into(),
//!     vec!["input.bin".into()],
//!     OwnedSecret::plaintext(),
//!     PackOptions::default(),
//!     WriteOptions::default(),
//!     AsyncOperationControl::new(),
//! )
//! .await?;
//! println!("entries: {}", summary.entry_count);
//! # Ok(())
//! # }
//! # }
//! ```

use crate::archive::Secret;
use crate::control::{OperationContext, OperationControl, ProgressEvent, ProgressObserver};
use crate::error::EngineError;
use crate::extract::{extract_archive_with_control, ExtractFailure, ExtractOptions, ExtractReport};
use crate::pack::{
    pack_paths_with_context, pack_paths_with_context_and_strategy, PackOptions, PackStrategy,
    PackSummary,
};
use crate::pipeline::{ReadOptions, WriteOptions};
use crate::report::ExecutionRecorder;
use crate::source::FileSource;
use crate::stream::{verify_archive_source_with_context, VerifiedSummary};
use crate::{CancelToken, Identity};
use pakt_crypto::identity::PUBLIC_KEY_LEN;
use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::thread;
use zeroize::Zeroizing;

/// Error returned when a blocking task cannot be started, panics, or fails
/// before producing a result.
#[non_exhaustive]
#[derive(Debug)]
pub enum JoinError {
    /// The OS thread for the blocking task could not be created.
    Spawn(io::Error),
    /// The blocking task panicked; the panic payload was discarded.
    Panicked,
}

impl fmt::Display for JoinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Spawn(source) => write!(f, "failed to spawn blocking task thread: {source}"),
            Self::Panicked => f.write_str("blocking task panicked"),
        }
    }
}

impl std::error::Error for JoinError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Spawn(source) => Some(source),
            Self::Panicked => None,
        }
    }
}

/// Failure of a typed async engine wrapper.
#[non_exhaustive]
#[derive(Debug)]
pub enum AsyncError<E> {
    /// The synchronous engine operation failed with its normal error type.
    Operation(E),
    /// The blocking task failed to start or panicked.
    Join(JoinError),
}

impl<E: fmt::Display> fmt::Display for AsyncError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Operation(error) => error.fmt(f),
            Self::Join(error) => error.fmt(f),
        }
    }
}

impl<E> std::error::Error for AsyncError<E>
where
    E: std::error::Error + 'static,
{
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Operation(error) => Some(error),
            Self::Join(error) => Some(error),
        }
    }
}

impl<E> From<JoinError> for AsyncError<E> {
    fn from(error: JoinError) -> Self {
        Self::Join(error)
    }
}

/// A `'static` owned credential for moving into an async blocking task.
///
/// Construct it with [`OwnedSecret::plaintext`], [`OwnedSecret::password`],
/// [`OwnedSecret::recipient_public_keys`] or [`OwnedSecret::identity`].
/// Password material is zeroized on drop; `Debug` never prints key material.
pub struct OwnedSecret {
    inner: OwnedSecretInner,
}

enum OwnedSecretInner {
    Plaintext,
    Password(Zeroizing<String>),
    RecipientPublicKeys(Vec<[u8; PUBLIC_KEY_LEN]>),
    Identity(Box<Identity>),
}

impl OwnedSecret {
    /// Unencrypted archive secret.
    pub const fn plaintext() -> Self {
        Self {
            inner: OwnedSecretInner::Plaintext,
        }
    }

    /// Password secret; the string is moved into zeroizing storage.
    pub fn password(password: impl Into<String>) -> Self {
        Self {
            inner: OwnedSecretInner::Password(Zeroizing::new(password.into())),
        }
    }

    /// Recipient public-key secret for key-slot unlocking.
    pub fn recipient_public_keys(keys: Vec<[u8; PUBLIC_KEY_LEN]>) -> Self {
        Self {
            inner: OwnedSecretInner::RecipientPublicKeys(keys),
        }
    }

    /// Alive recipient identity secret.
    pub fn identity(identity: Identity) -> Self {
        Self {
            inner: OwnedSecretInner::Identity(Box::new(identity)),
        }
    }

    /// Borrow as the synchronous [`Secret`] view.
    ///
    /// This is useful when the same owned credential is passed to sync and
    /// async entry points.
    pub fn as_secret(&self) -> Secret<'_> {
        match &self.inner {
            OwnedSecretInner::Plaintext => Secret::Plaintext,
            OwnedSecretInner::Password(password) => Secret::Password(password.as_str()),
            OwnedSecretInner::RecipientPublicKeys(keys) => Secret::RecipientPublicKeys(keys),
            OwnedSecretInner::Identity(identity) => Secret::Identity(identity.as_ref()),
        }
    }
}

impl fmt::Debug for OwnedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.inner {
            OwnedSecretInner::Plaintext => f.write_str("OwnedSecret::Plaintext"),
            OwnedSecretInner::Password(_) => f.write_str("OwnedSecret::Password(<redacted>)"),
            OwnedSecretInner::RecipientPublicKeys(keys) => f
                .debug_tuple("OwnedSecret::RecipientPublicKeys")
                .field(&keys.len())
                .finish(),
            OwnedSecretInner::Identity(_) => f.write_str("OwnedSecret::Identity(<redacted>)"),
        }
    }
}

/// Owned progress/cancellation/recording configuration for async wrappers.
///
/// Cloning shares the same [`CancelToken`], observer, and
/// [`ExecutionRecorder`] (each is internally reference-counted or shared).
#[derive(Clone, Default)]
pub struct AsyncOperationControl {
    progress: Option<Arc<dyn ProgressObserver>>,
    cancel: Option<CancelToken>,
    recorder: Option<ExecutionRecorder>,
}

impl AsyncOperationControl {
    /// Empty control (no observer, no cancellation, no recorder).
    pub fn new() -> Self {
        Self::default()
    }

    /// Install a progress observer closure.
    pub fn with_progress<F>(mut self, observer: F) -> Self
    where
        F: Fn(ProgressEvent) + Send + Sync + 'static,
    {
        let observer: Arc<dyn ProgressObserver> = Arc::new(observer);
        self.progress = Some(observer);
        self
    }

    /// Install an already shared progress observer.
    pub fn with_progress_arc(mut self, observer: Arc<dyn ProgressObserver>) -> Self {
        self.progress = Some(observer);
        self
    }

    /// Attach a cancellation token; clone it before awaiting to request
    /// cancellation later.
    pub fn with_cancel_token(mut self, token: CancelToken) -> Self {
        self.cancel = Some(token);
        self
    }

    /// Attach an execution recorder (honored by pack and verify wrappers only;
    /// see the module docs about extraction).
    pub fn with_recorder(mut self, recorder: ExecutionRecorder) -> Self {
        self.recorder = Some(recorder);
        self
    }

    fn control(&self) -> OperationControl<'_> {
        OperationControl {
            progress: self.progress.as_deref(),
            cancel: self.cancel.as_ref(),
        }
    }

    fn context(&self) -> OperationContext<'_> {
        let mut context = OperationContext::from_control(self.control());
        if let Some(recorder) = &self.recorder {
            context = context.with_recorder(recorder);
        }
        context
    }
}

impl fmt::Debug for AsyncOperationControl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsyncOperationControl")
            .field("has_progress", &self.progress.is_some())
            .field("cancel", &self.cancel)
            .field("has_recorder", &self.recorder.is_some())
            .finish()
    }
}

struct TaskState<T> {
    result: Option<Result<T, JoinError>>,
    waker: Option<Waker>,
}

struct TaskShared<T> {
    state: Mutex<TaskState<T>>,
}

/// Future returned by [`spawn_blocking`].
///
/// The future can be awaited on any executor and is `Send` when the task
/// output is `Send`. Await it once; the result is delivered on the first
/// `Ready` poll.
pub struct BlockingTask<T> {
    shared: Arc<TaskShared<T>>,
}

impl<T> fmt::Debug for BlockingTask<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlockingTask").finish_non_exhaustive()
    }
}

impl<T> Future for BlockingTask<T> {
    type Output = Result<T, JoinError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(result) = state.result.take() {
            return Poll::Ready(result);
        }
        let replace = match &state.waker {
            Some(existing) => !existing.will_wake(cx.waker()),
            None => true,
        };
        if replace {
            state.waker = Some(cx.waker().clone());
        }
        Poll::Pending
    }
}

/// Run a blocking closure on a dedicated OS thread and return a future for its
/// result.
///
/// This is the escape hatch for synchronous engine APIs that do not have a
/// typed async wrapper (custom `BrickSource`, `PushArchiveWriter`, signing,
/// repair, rekey, key-file I/O, and caller-side work). It uses only the
/// standard library; no runtime or global pool is created.
///
/// The thread is named `pakt-async`. A panic in `f` is caught and returned as
/// [`JoinError::Panicked`]. Calling this function spawns the thread
/// immediately (unlike an `async fn`, which starts on first poll); dropping
/// the returned future detaches the thread instead of cancelling it.
///
/// # Errors
///
/// Returns [`JoinError::Spawn`] when the OS rejects thread creation.
pub fn spawn_blocking<F, T>(f: F) -> Result<BlockingTask<T>, JoinError>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    let shared = Arc::new(TaskShared {
        state: Mutex::new(TaskState {
            result: None,
            waker: None,
        }),
    });
    let thread_shared = Arc::clone(&shared);
    let _thread = thread::Builder::new()
        .name("pakt-async".to_owned())
        .spawn(move || {
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f))
                .map_err(|_| JoinError::Panicked);
            let waker = {
                let mut state = thread_shared
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                state.result = Some(outcome);
                state.waker.take()
            };
            if let Some(waker) = waker {
                waker.wake();
            }
        })
        .map_err(JoinError::Spawn)?;
    Ok(BlockingTask { shared })
}

/// Pack input paths into a new archive on a blocking thread.
///
/// Owned-input async equivalent of
/// [`pack_paths_with_context`](crate::pack_paths_with_context). All arguments
/// move into the blocking task. The same atomic publish, no-overwrite, cancel,
/// progress and execution-reporting semantics apply; see the module docs for
/// future-drop behavior.
///
/// # Errors
///
/// Returns [`AsyncError::Operation`] for pack/path/cancellation failures and
/// [`AsyncError::Join`] when the task cannot start or panics.
pub async fn pack_paths_async(
    out_path: std::path::PathBuf,
    inputs: Vec<std::path::PathBuf>,
    secret: OwnedSecret,
    options: PackOptions,
    write_options: WriteOptions,
    control: AsyncOperationControl,
) -> Result<PackSummary, AsyncError<EngineError>> {
    let task = spawn_blocking(move || {
        let context = control.context();
        pack_paths_with_context(
            &out_path,
            &inputs,
            secret.as_secret(),
            &options,
            write_options,
            context,
        )
    })?;
    let result = task.await?;
    result.map_err(AsyncError::Operation)
}

/// Owned-input async equivalent of
/// [`pack_paths_with_context_and_strategy`](crate::pack_paths_with_context_and_strategy)
/// with an explicit opt-in [`PackStrategy`]. Progress, cancellation, and
/// execution recording are forwarded like [`pack_paths_async`].
///
/// # Errors
///
/// Returns [`AsyncError::Operation`] for pack/argument/cancellation failures
/// and [`AsyncError::Join`] when the task cannot start or panics.
pub async fn pack_paths_with_strategy_async(
    out_path: std::path::PathBuf,
    inputs: Vec<std::path::PathBuf>,
    secret: OwnedSecret,
    options: PackOptions,
    strategy: PackStrategy,
    write_options: WriteOptions,
    control: AsyncOperationControl,
) -> Result<PackSummary, AsyncError<EngineError>> {
    let task = spawn_blocking(move || {
        let context = control.context();
        pack_paths_with_context_and_strategy(
            &out_path,
            &inputs,
            secret.as_secret(),
            &options,
            &strategy,
            write_options,
            context,
        )
    })?;
    let result = task.await?;
    result.map_err(AsyncError::Operation)
}

/// Fully verify an archive file on a blocking thread.
///
/// Owned-input async equivalent of opening a [`FileSource`] and calling
/// [`verify_archive_source_with_context`](crate::verify_archive_source_with_context).
/// Progress, cancellation, and execution recording are forwarded.
///
/// # Errors
///
/// Returns [`AsyncError::Operation`] for I/O, authentication, format or
/// cancellation failures and [`AsyncError::Join`] when the task cannot start
/// or panics.
pub async fn verify_archive_file_async(
    archive_path: std::path::PathBuf,
    secret: OwnedSecret,
    expect_root: Option<[u8; 32]>,
    options: ReadOptions,
    control: AsyncOperationControl,
) -> Result<VerifiedSummary, AsyncError<EngineError>> {
    let task = spawn_blocking(move || -> Result<VerifiedSummary, EngineError> {
        let source = FileSource::open(&archive_path)?;
        let file_len = source.len();
        let context = control.context();
        verify_archive_source_with_context(
            &source,
            file_len,
            secret.as_secret(),
            expect_root,
            options,
            context,
        )
    })?;
    let result = task.await?;
    result.map_err(AsyncError::Operation)
}

/// Extract an archive to a directory on a blocking thread.
///
/// Owned-input async equivalent of
/// [`extract_archive_with_control`](crate::extract_archive_with_control).
/// Progress and cancellation are forwarded; the execution recorder is not
/// forwarded because extraction does not yet produce an aggregated
/// [`ExecutionReport`](crate::ExecutionReport). Successful extractions and
/// partial extractions cancelled mid-way follow the synchronous rules in
/// [`ExtractReport`] and [`ExtractFailure::report`].
///
/// # Errors
///
/// Returns [`AsyncError::Operation`] carrying [`ExtractFailure`] for
/// extraction failures (including cancellation with a partial report) and
/// [`AsyncError::Join`] when the task cannot start or panics.
pub async fn extract_archive_async(
    archive_path: std::path::PathBuf,
    dest_dir: std::path::PathBuf,
    secret: OwnedSecret,
    members: Vec<String>,
    options: ExtractOptions,
    control: AsyncOperationControl,
) -> Result<ExtractReport, AsyncError<ExtractFailure>> {
    let task = spawn_blocking(move || {
        let operation_control = control.control();
        extract_archive_with_control(
            &archive_path,
            &dest_dir,
            secret.as_secret(),
            &members,
            &options,
            operation_control,
        )
    })?;
    let result = task.await?;
    result.map_err(AsyncError::Operation)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owned_secret_debug_redacts_password_and_borrows_as_secret() {
        let secret = OwnedSecret::password("correct horse battery staple");
        let debug = format!("{secret:?}");
        assert!(!debug.contains("correct horse"), "debug output: {debug}");
        assert!(matches!(secret.as_secret(), Secret::Password(_)));
        assert!(matches!(
            OwnedSecret::plaintext().as_secret(),
            Secret::Plaintext
        ));
    }

    #[test]
    fn async_control_debug_reports_installed_parts_without_leaking() {
        let token = CancelToken::new();
        let recorder = ExecutionRecorder::new();
        let control = AsyncOperationControl::new()
            .with_progress(|_event: ProgressEvent| {})
            .with_cancel_token(token)
            .with_recorder(recorder);
        let debug = format!("{control:?}");
        assert!(debug.contains("has_progress: true"), "debug: {debug}");
        assert!(debug.contains("has_recorder: true"), "debug: {debug}");
    }
}
