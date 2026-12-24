//! Terminal progress display for long-running CLI commands.
//!
//! Progress is written to stderr only and never changes stdout. `Auto` draws
//! only when stderr is a terminal; `Always` (`--progress`) also draws when
//! piped, using bounded newline-delimited snapshots. No third-party UI crate.

use crate::error::CliError;
use pakt_engine::{OperationControl, ProgressEvent, ProgressObserver, ProgressPhase};
use std::io::{self, IsTerminal, Write};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

const BAR_WIDTH: usize = 24;
const TTY_MIN_INTERVAL: Duration = Duration::from_millis(100);
const PIPE_MIN_INTERVAL: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum ProgressMode {
    #[default]
    Auto,
    Always,
    Never,
}

pub(crate) fn set_progress_mode(
    slot: &mut ProgressMode,
    seen: &mut bool,
    next: ProgressMode,
) -> Result<(), CliError> {
    if *seen {
        return Err(CliError::arg(
            "duplicate or conflicting --progress/--no-progress",
        ));
    }
    *seen = true;
    *slot = next;
    Ok(())
}

pub(crate) struct ProgressReporter {
    inner: Mutex<RenderState>,
}

struct RenderState {
    enabled: bool,
    tty: bool,
    started: bool,
    last_draw: Option<Instant>,
    last_width: usize,
    last_event: Option<ProgressEvent>,
    last_printed_line: Option<String>,
}

impl ProgressReporter {
    pub(crate) fn new(mode: ProgressMode) -> Self {
        let stderr_tty = io::stderr().is_terminal();
        let (enabled, tty) = match mode {
            ProgressMode::Auto => (stderr_tty, stderr_tty),
            ProgressMode::Always => (true, stderr_tty),
            ProgressMode::Never => (false, stderr_tty),
        };
        Self {
            inner: Mutex::new(RenderState {
                enabled,
                tty,
                started: false,
                last_draw: None,
                last_width: 0,
                last_event: None,
                last_printed_line: None,
            }),
        }
    }

    pub(crate) fn control<'a>(
        &'a self,
        cancel: &'a pakt_engine::CancelToken,
    ) -> OperationControl<'a> {
        OperationControl {
            progress: Some(self),
            cancel: Some(cancel),
        }
    }

    /// End a TTY line cleanly (or flush the final snapshot on success).
    pub(crate) fn finish(&self, completed: bool) {
        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if !state.enabled {
            return;
        }
        if completed {
            if let Some(event) = state.last_event {
                let line = format_progress_line(&event);
                let unchanged = state.last_printed_line.as_deref() == Some(line.as_str());
                if state.tty || !unchanged {
                    write_rendered(&mut state, &line, true);
                }
            } else if state.tty {
                write_raw(b"\n");
            }
        } else if state.tty && state.started {
            write_raw(b"\n");
        }
        state.enabled = false;
    }
}

impl Drop for ProgressReporter {
    fn drop(&mut self) {
        self.finish(false);
    }
}

impl ProgressObserver for ProgressReporter {
    fn on_progress(&self, event: ProgressEvent) {
        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if !state.enabled {
            return;
        }
        let now = Instant::now();
        let first = !state.started;
        state.started = true;
        state.last_event = Some(event);
        let interval = if state.tty {
            TTY_MIN_INTERVAL
        } else {
            PIPE_MIN_INTERVAL
        };
        let due = match state.last_draw {
            Some(last) => now.saturating_duration_since(last) >= interval,
            None => true,
        };
        if first || due {
            let line = format_progress_line(&event);
            write_rendered(&mut state, &line, false);
        }
    }
}

fn write_rendered(state: &mut RenderState, line: &str, final_line: bool) {
    if state.tty {
        let mut padded = String::with_capacity(line.len().max(state.last_width));
        padded.push_str(line);
        if state.last_width > line.len() {
            for _ in line.len()..state.last_width {
                padded.push(' ');
            }
        }
        state.last_width = line.len();
        let mut bytes = Vec::with_capacity(padded.len() + 3);
        bytes.push(b'\r');
        bytes.extend_from_slice(padded.as_bytes());
        if final_line {
            bytes.push(b'\n');
        }
        write_raw(&bytes);
    } else {
        let mut bytes = Vec::with_capacity(line.len() + 1);
        bytes.extend_from_slice(line.as_bytes());
        bytes.push(b'\n');
        write_raw(&bytes);
    }
    state.last_draw = Some(Instant::now());
    state.last_printed_line = Some(line.to_string());
}

fn write_raw(bytes: &[u8]) {
    let mut stderr = io::stderr().lock();
    let _ = stderr.write_all(bytes);
    let _ = stderr.flush();
}

pub(crate) fn format_progress_line(event: &ProgressEvent) -> String {
    let label = match event.phase {
        ProgressPhase::Verify => "verify",
        ProgressPhase::StreamFile => "stream",
        ProgressPhase::Extract => "extract",
        ProgressPhase::Pack => "pack",
        ProgressPhase::Sign => "sign",
        ProgressPhase::Repair => "repair",
        ProgressPhase::Rekey => "rekey",
    };
    let ratio = progress_ratio(event);
    let filled = match ratio {
        Some(value) => (value * BAR_WIDTH as f64).round() as usize,
        None => 0,
    };
    let bar: String = std::iter::repeat_n('#', filled)
        .chain(std::iter::repeat_n('-', BAR_WIDTH - filled))
        .collect();
    let percent = match ratio {
        Some(value) => format!("{:>5.1}%", value * 100.0),
        None => "  --.-%".to_string(),
    };
    let detail = match event.phase {
        // Verify processed_bytes is decoded logical bytes while total_bytes is
        // archive file size; display brick progress so compressed inputs do
        // not appear to exceed 100%.
        ProgressPhase::Verify => match event.total_bricks {
            Some(total) => format!("{} / {total} bricks", event.completed_bricks.min(total)),
            None => format!("{} bricks", event.completed_bricks),
        },
        ProgressPhase::Repair => match event.total_bricks {
            Some(total) if total > 0 => {
                format!("stripes {} / {total}", event.completed_bricks.min(total))
            }
            _ => byte_detail(event.processed_bytes, event.total_bytes),
        },
        _ => byte_detail(event.processed_bytes, event.total_bytes),
    };
    format!("{label} [{bar}] {percent} {detail}")
}

fn progress_ratio(event: &ProgressEvent) -> Option<f64> {
    match event.phase {
        ProgressPhase::Verify => match event.total_bricks {
            Some(total) if total > 0 => Some(ratio(event.completed_bricks, total)),
            Some(_) => Some(1.0),
            None => None,
        },
        ProgressPhase::Repair => {
            if let Some(total) = event.total_bricks.filter(|&t| t > 0) {
                return Some(ratio(event.completed_bricks, total));
            }
            byte_ratio(event.processed_bytes, event.total_bytes)
        }
        _ => byte_ratio(event.processed_bytes, event.total_bytes),
    }
}

fn byte_ratio(processed: u64, total: Option<u64>) -> Option<f64> {
    match total {
        Some(0) => Some(1.0),
        Some(total) => Some(ratio(processed, total)),
        None => None,
    }
}

fn ratio(part: u64, whole: u64) -> f64 {
    (part as f64 / whole as f64).clamp(0.0, 1.0)
}

fn byte_detail(processed: u64, total: Option<u64>) -> String {
    match total {
        Some(total) => format!("{} / {}", human_bytes(processed), human_bytes(total)),
        None => human_bytes(processed),
    }
}

fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(phase: ProgressPhase) -> ProgressEvent {
        ProgressEvent {
            phase,
            completed_bricks: 0,
            total_bricks: None,
            processed_bytes: 0,
            total_bytes: None,
        }
    }

    #[test]
    fn verify_uses_bricks_not_logical_over_compressed_bytes() {
        let line = format_progress_line(&ProgressEvent {
            phase: ProgressPhase::Verify,
            completed_bricks: 1,
            total_bricks: Some(4),
            processed_bytes: 16 * 1024 * 1024,
            total_bytes: Some(2 * 1024 * 1024),
        });
        assert!(line.contains("25.0%"), "{line}");
        assert!(line.contains("1 / 4 bricks"), "{line}");
        assert!(!line.contains("400.0%"), "{line}");
    }

    #[test]
    fn pack_and_extract_bytes_and_indeterminate_progress_format() {
        let mut pack = event(ProgressPhase::Pack);
        pack.processed_bytes = 3 * 1024 * 1024;
        pack.total_bytes = Some(12 * 1024 * 1024);
        let line = format_progress_line(&pack);
        assert!(line.starts_with("pack [######"), "{line}");
        assert!(line.contains(" 25.0% 3.0 MiB / 12.0 MiB"), "{line}");

        let unknown = format_progress_line(&event(ProgressPhase::Pack));
        assert!(unknown.contains("  --.-%"), "{unknown}");

        let clamped = format_progress_line(&ProgressEvent {
            processed_bytes: 20,
            total_bytes: Some(10),
            ..event(ProgressPhase::Pack)
        });
        assert!(clamped.contains("100.0%"), "{clamped}");
    }

    #[test]
    fn repair_uses_stripe_counts_when_present_and_bytes_during_copy() {
        let copy = format_progress_line(&ProgressEvent {
            processed_bytes: 1024 * 1024,
            total_bytes: Some(4 * 1024 * 1024),
            ..event(ProgressPhase::Repair)
        });
        assert!(copy.contains("25.0%"), "{copy}");
        let stripe = format_progress_line(&ProgressEvent {
            completed_bricks: 2,
            total_bricks: Some(4),
            processed_bytes: 64 * 1024 * 1024,
            total_bytes: Some(64 * 1024 * 1024),
            ..event(ProgressPhase::Repair)
        });
        assert!(stripe.contains("50.0% stripes 2 / 4"), "{stripe}");
    }

    #[test]
    fn human_bytes_boundaries_are_binary() {
        assert_eq!(human_bytes(1023), "1023 B");
        assert_eq!(human_bytes(1024), "1.0 KiB");
        assert_eq!(human_bytes(5 * 1024 * 1024), "5.0 MiB");
        assert_eq!(human_bytes(3 * 1024 * 1024 * 1024), "3.0 GiB");
    }

    #[test]
    fn progress_flag_parser_rejects_duplicates_and_conflicts() {
        let mut mode = ProgressMode::Auto;
        let mut seen = false;
        set_progress_mode(&mut mode, &mut seen, ProgressMode::Always).unwrap();
        assert_eq!(mode, ProgressMode::Always);
        assert!(set_progress_mode(&mut mode, &mut seen, ProgressMode::Always).is_err());
        let mut mode2 = ProgressMode::Auto;
        let mut seen2 = false;
        set_progress_mode(&mut mode2, &mut seen2, ProgressMode::Always).unwrap();
        assert!(set_progress_mode(&mut mode2, &mut seen2, ProgressMode::Never).is_err());
    }
}
