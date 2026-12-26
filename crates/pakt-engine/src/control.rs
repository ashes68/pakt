//! Cooperative cancellation and progress observation (S4).
//!
//! Cancellation is checked only at coarse operation boundaries (bricks,
//! stripes, entries, or 64 KiB/stream chunks). It never interrupts an
//! in-progress brick decode or filesystem syscall. A cancelled operation stops
//! dispatching new work, cleans up uncommitted temporary files, and returns
//! [`crate::EngineError::Cancelled`]. Already committed output stays committed:
//! directory extraction returns its partial report, while archive-producing
//! operations never publish a partial archive.

use crate::error::EngineError;
use crate::stream::StreamError;
use pakt_spec::error::{ErrorCode, PaktError};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Stage or operation reported in [`ProgressEvent::phase`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgressPhase {
    /// Full archive verification.
    Verify,
    /// Single-member streaming read.
    StreamFile,
    /// Directory extraction.
    Extract,
    /// Path-based packing or push streaming.
    Pack,
    /// Signed-copy creation.
    Sign,
    /// In-place FEC repair.
    Repair,
    /// Credential rotation.
    Rekey,
}

/// Progress snapshot delivered to a [`ProgressObserver`].
///
/// `completed_bricks`/`total_bricks` count bricks for verify, stream and pack;
/// extract reports bytes only (`completed_bricks == 0`, `total_bricks == None`);
/// repair reports stripes (`completed_bricks == completed_stripes`,
/// `total_bricks == Some(total_stripes)`); sign/rekey leave both brick fields
/// at `0`/`None`. `processed_bytes` counts the phase's logical work bytes
/// (decoded logical bytes for verify, bytes written for streaming/extraction,
/// input bytes fed for pack, copied bytes for sign/rekey/repair). The final
/// event of a successful operation has `total_bytes == Some(processed_bytes)`
/// when a total is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgressEvent {
    pub phase: ProgressPhase,
    pub completed_bricks: u64,
    pub total_bricks: Option<u64>,
    pub processed_bytes: u64,
    pub total_bytes: Option<u64>,
}

/// Callback interface for progress snapshots.
///
/// Implementations are invoked synchronously on the coordinating (calling)
/// thread and must be cheap and non-blocking; panics propagate to the caller.
pub trait ProgressObserver: Send + Sync {
    fn on_progress(&self, event: ProgressEvent);
}

impl<F> ProgressObserver for F
where
    F: Fn(ProgressEvent) + Send + Sync,
{
    fn on_progress(&self, event: ProgressEvent) {
        self(event);
    }
}

/// Cooperative cancellation token shared with an operation.
///
/// Cloning shares the same flag. Cancellation is sticky and never reset.
#[derive(Clone, Default)]
pub struct CancelToken {
    cancelled: Arc<AtomicBool>,
}

impl CancelToken {
    /// Create a fresh, uncancelled token.
    pub fn new() -> Self {
        Self::default()
    }

    /// Request cancellation.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    /// True once [`CancelToken::cancel`] has been called.
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }
}

impl fmt::Debug for CancelToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CancelToken")
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}

/// Optional progress callback and cancellation token for an operation.
///
/// `OperationControl::default()` keeps the historical no-observer, no-cancel
/// behavior and is what the un-suffixed entry points use.
#[derive(Clone, Copy, Default)]
pub struct OperationControl<'a> {
    /// Progress observer, if any.
    pub progress: Option<&'a dyn ProgressObserver>,
    /// Cancellation token, if any.
    pub cancel: Option<&'a CancelToken>,
}

impl fmt::Debug for OperationControl<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OperationControl")
            .field("has_progress", &self.progress.is_some())
            .field("cancel", &self.cancel)
            .finish()
    }
}

impl<'a> OperationControl<'a> {
    /// Empty control.
    pub const fn new() -> Self {
        Self {
            progress: None,
            cancel: None,
        }
    }

    /// True when cancellation was requested.
    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_some_and(CancelToken::is_cancelled)
    }

    /// Return [`EngineError::Cancelled`] when cancellation was requested.
    pub fn check(&self) -> Result<(), EngineError> {
        if self.is_cancelled() {
            Err(EngineError::Cancelled)
        } else {
            Ok(())
        }
    }

    /// Internal helper for `PaktError`-returning cores.
    pub(crate) fn check_pakt(&self) -> Result<(), PaktError> {
        if self.is_cancelled() {
            Err(cancelled_pakt())
        } else {
            Ok(())
        }
    }

    /// Emit one progress snapshot when an observer is installed.
    pub fn emit(
        &self,
        phase: ProgressPhase,
        completed_bricks: u64,
        total_bricks: Option<u64>,
        processed_bytes: u64,
        total_bytes: Option<u64>,
    ) {
        if let Some(observer) = self.progress {
            observer.on_progress(ProgressEvent {
                phase,
                completed_bricks,
                total_bricks,
                processed_bytes,
                total_bytes,
            });
        }
    }
}

/// Operation context bundling progress/cancellation control with an optional
/// [`crate::ExecutionRecorder`].
///
/// Existing `*_with_control` entry points stay unchanged; the context-taking
/// entry points are the single extension point for future per-operation
/// observers instead of adding more `_with_*` combinator functions.
#[non_exhaustive]
#[derive(Clone, Copy, Default)]
pub struct OperationContext<'a> {
    control: OperationControl<'a>,
    recorder: Option<&'a crate::report::ExecutionRecorder>,
}

impl fmt::Debug for OperationContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OperationContext")
            .field("control", &self.control)
            .field("has_recorder", &self.recorder.is_some())
            .finish()
    }
}

impl<'a> OperationContext<'a> {
    /// Empty context without progress, cancellation, or recording.
    pub const fn new() -> Self {
        Self {
            control: OperationControl::new(),
            recorder: None,
        }
    }

    /// Start from existing progress/cancellation control.
    pub const fn from_control(control: OperationControl<'a>) -> Self {
        Self {
            control,
            recorder: None,
        }
    }

    /// Replace the progress/cancellation control.
    pub const fn with_control(mut self, control: OperationControl<'a>) -> Self {
        self.control = control;
        self
    }

    /// Attach an opt-in execution recorder shared with the operation.
    pub const fn with_recorder(mut self, recorder: &'a crate::report::ExecutionRecorder) -> Self {
        self.recorder = Some(recorder);
        self
    }

    /// Borrowed progress/cancellation control.
    pub const fn control(&self) -> OperationControl<'a> {
        self.control
    }

    /// Attached execution recorder, if any.
    pub const fn recorder(&self) -> Option<&'a crate::report::ExecutionRecorder> {
        self.recorder
    }
}

pub(crate) const CANCELLED_CONTEXT: &str = "operation cancelled";

pub(crate) fn cancelled_pakt() -> PaktError {
    PaktError::new(ErrorCode::Arg, CANCELLED_CONTEXT)
}

pub(crate) fn is_cancelled_pakt(err: &PaktError) -> bool {
    err.code == ErrorCode::Arg && err.context == CANCELLED_CONTEXT
}

/// Map an internal streaming error to the public engine error, translating
/// the internal cancellation sentinel into [`EngineError::Cancelled`].
pub(crate) fn engine_from_pakt(err: PaktError) -> EngineError {
    if is_cancelled_pakt(&err) {
        EngineError::Cancelled
    } else {
        EngineError::from_source_pakt(err)
    }
}

/// Map an internal streaming error, translating cancellation.
pub(crate) fn engine_from_stream(err: StreamError) -> EngineError {
    match err {
        StreamError::Pakt(err) => engine_from_pakt(err),
        StreamError::Io(source) => EngineError::Io {
            context: "archive I/O failed",
            source,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancel_token_is_sticky_and_shared_across_clones() {
        let token = CancelToken::new();
        let clone = token.clone();
        assert!(!token.is_cancelled());
        clone.cancel();
        assert!(token.is_cancelled());
        assert!(clone.is_cancelled());
    }

    #[test]
    fn control_reports_cancelled_error() {
        let token = CancelToken::new();
        let control = OperationControl {
            progress: None,
            cancel: Some(&token),
        };
        assert!(control.check().is_ok());
        token.cancel();
        assert!(matches!(control.check(), Err(EngineError::Cancelled)));
    }
}
