//! Binary-only SIGINT/SIGBREAK handler (first signal = cooperative cancel, second = exit).
//!
//! Kept out of the `pakt-cli` library so `lib.rs` keeps `forbid(unsafe_code)` and
//! embedding callers / tests retain their own signal disposition.

use pakt_engine::CancelToken;
use std::ffi::c_int;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

const SIGINT: c_int = 2;
#[cfg(windows)]
const SIGBREAK: c_int = 21;
const EXIT_SIGINT: c_int = 130;
const SIGNAL_ERROR: usize = usize::MAX;

static TOKEN: OnceLock<CancelToken> = OnceLock::new();
static INTERRUPTS: InterruptTracker = InterruptTracker::new();

struct InterruptTracker {
    count: AtomicUsize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InterruptAction {
    Cancel,
    ForceExit,
}

impl InterruptTracker {
    const fn new() -> Self {
        Self {
            count: AtomicUsize::new(0),
        }
    }

    fn record(&self) -> InterruptAction {
        if self.count.fetch_add(1, Ordering::SeqCst) == 0 {
            InterruptAction::Cancel
        } else {
            InterruptAction::ForceExit
        }
    }
}

extern "C" {
    fn signal(signum: c_int, handler: usize) -> usize;
    fn _exit(status: c_int) -> !;
}

extern "C" fn on_sigint(sig: c_int) {
    // Some C runtimes reset signal() handlers on delivery; re-arm for the
    // second-Ctrl+C escape hatch. Signal-handler-safe work only follows:
    // AtomicUsize fetch_add, OnceLock get of an already-set token, atomic store.
    unsafe {
        let _ = signal(sig, on_sigint as *const () as usize);
    }
    if INTERRUPTS.record() == InterruptAction::Cancel {
        if let Some(token) = TOKEN.get() {
            token.cancel();
        }
    } else {
        unsafe { _exit(EXIT_SIGINT) };
    }
}

/// Install the cooperative Ctrl+C handler for the process CLI entry point.
/// If installation fails, return false and leave the token unused (caller may
/// still pass it to `run_with_cancel`; default OS SIGINT disposition remains).
#[cfg(windows)]
fn install_break_signal() -> bool {
    (unsafe { signal(SIGBREAK, on_sigint as *const () as usize) }) != SIGNAL_ERROR
}

#[cfg(not(windows))]
fn install_break_signal() -> bool {
    true
}

pub fn install(token: CancelToken) -> bool {
    if TOKEN.set(token).is_err() {
        return true;
    }
    let previous = unsafe { signal(SIGINT, on_sigint as *const () as usize) };
    previous != SIGNAL_ERROR && install_break_signal()
}

/// Restore default SIGINT disposition (used by tests only).
#[cfg(test)]
pub fn restore_default() {
    unsafe {
        let _ = signal(SIGINT, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_interrupt_is_cooperative_and_second_forces_exit() {
        let tracker = InterruptTracker::new();
        assert_eq!(tracker.record(), InterruptAction::Cancel);
        assert_eq!(tracker.record(), InterruptAction::ForceExit);
        assert_eq!(tracker.record(), InterruptAction::ForceExit);
    }

    #[test]
    fn signal_install_and_restore_roundtrip_on_sigint() {
        // Uses a private static slot test-safe to set; do not depend on global
        // OnceLock being empty across other tests.
        let installed = unsafe { signal(SIGINT, on_sigint as *const () as usize) };
        assert_ne!(installed, SIGNAL_ERROR);
        restore_default();
        let restored = unsafe { signal(SIGINT, 0) };
        assert_ne!(restored, SIGNAL_ERROR);
        restore_default();
    }
}
