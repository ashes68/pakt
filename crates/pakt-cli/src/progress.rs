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
const RATE_SAMPLE_INTERVAL: Duration = Duration::from_millis(100);
const RATE_SMOOTHING: f64 = 0.4;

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
    tracker: ProgressTracker,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProgressUnitKind {
    Bytes,
    Bricks,
    Stripes,
}

#[derive(Debug, Clone, Copy)]
struct ProgressMetrics {
    elapsed: Duration,
    rate: Option<f64>,
    eta: Option<Duration>,
}

struct ProgressTracker {
    started_at: Instant,
    phase_started_at: Instant,
    phase: Option<ProgressPhase>,
    kind: Option<ProgressUnitKind>,
    last_done: u64,
    last_sample_at: Instant,
    rate: Option<f64>,
}

impl ProgressTracker {
    fn new(now: Instant) -> Self {
        Self {
            started_at: now,
            phase_started_at: now,
            phase: None,
            kind: None,
            last_done: 0,
            last_sample_at: now,
            rate: None,
        }
    }

    fn observe(&mut self, now: Instant, event: &ProgressEvent, force: bool) -> ProgressMetrics {
        let (kind, done, total) = progress_measure(event);
        let reset = match (self.phase, self.kind) {
            (Some(phase), Some(previous_kind)) => {
                phase != event.phase || previous_kind != kind || done < self.last_done
            }
            _ => true,
        };
        if reset {
            let first_phase = self.phase.is_none();
            self.phase = Some(event.phase);
            self.kind = Some(kind);
            self.last_done = done;
            self.last_sample_at = now;
            self.rate = None;
            self.phase_started_at = if first_phase { self.started_at } else { now };
        } else {
            let dt = now.saturating_duration_since(self.last_sample_at);
            let delta = done.saturating_sub(self.last_done);
            let due = dt >= RATE_SAMPLE_INTERVAL
                || (force && delta > 0 && dt >= Duration::from_millis(1));
            if due && dt > Duration::ZERO {
                let instant = delta as f64 / dt.as_secs_f64();
                self.rate = Some(match self.rate {
                    Some(previous) => previous * (1.0 - RATE_SMOOTHING) + instant * RATE_SMOOTHING,
                    None => instant,
                });
                self.last_sample_at = now;
                self.last_done = done;
            }
        }

        if self.rate.is_none() && done > 0 {
            let elapsed = now.saturating_duration_since(self.phase_started_at);
            if elapsed >= Duration::from_millis(1) {
                self.rate = Some(done as f64 / elapsed.as_secs_f64());
            }
        }

        ProgressMetrics {
            elapsed: now.saturating_duration_since(self.started_at),
            rate: self.rate,
            eta: eta_from(self.rate, done, total),
        }
    }
}

impl ProgressReporter {
    pub(crate) fn new(mode: ProgressMode) -> Self {
        let now = Instant::now();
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
                tracker: ProgressTracker::new(now),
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
                let metrics = state.tracker.observe(Instant::now(), &event, true);
                let line = format_progress_line_with_metrics(&event, Some(&metrics));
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
        let metrics = state.tracker.observe(now, &event, false);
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
            let line = format_progress_line_with_metrics(&event, Some(&metrics));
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

#[cfg(test)]
pub(crate) fn format_progress_line(event: &ProgressEvent) -> String {
    format_progress_line_with_metrics(event, None)
}

fn format_progress_line_with_metrics(
    event: &ProgressEvent,
    metrics: Option<&ProgressMetrics>,
) -> String {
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
    let mut line = format!("{label} [{bar}] {percent} {detail}");
    if let Some(metrics) = metrics {
        let (kind, _, _) = progress_measure(event);
        let eta = metrics
            .eta
            .map(format_eta)
            .unwrap_or_else(|| "--:--".to_string());
        line.push_str(&format!(
            " | {} | elapsed {} | eta {eta}",
            format_rate(metrics.rate, kind),
            format_elapsed(metrics.elapsed),
        ));
    }
    line
}

fn progress_measure(event: &ProgressEvent) -> (ProgressUnitKind, u64, Option<u64>) {
    match event.phase {
        ProgressPhase::Verify => (
            ProgressUnitKind::Bricks,
            event.completed_bricks,
            event.total_bricks,
        ),
        ProgressPhase::Repair => match event.total_bricks.filter(|&total| total > 0) {
            Some(total) => (
                ProgressUnitKind::Stripes,
                event.completed_bricks,
                Some(total),
            ),
            None => (
                ProgressUnitKind::Bytes,
                event.processed_bytes,
                event.total_bytes,
            ),
        },
        _ => (
            ProgressUnitKind::Bytes,
            event.processed_bytes,
            event.total_bytes,
        ),
    }
}

fn eta_from(rate: Option<f64>, done: u64, total: Option<u64>) -> Option<Duration> {
    let total = total?;
    let remaining = total.saturating_sub(done);
    if remaining == 0 {
        return Some(Duration::ZERO);
    }
    let rate = rate?;
    if !rate.is_finite() || rate <= 0.0 {
        return None;
    }
    let seconds = (remaining as f64 / rate).clamp(0.0, 365.0 * 24.0 * 3600.0);
    Some(Duration::from_secs_f64(seconds))
}

fn format_rate(rate: Option<f64>, kind: ProgressUnitKind) -> String {
    let Some(value) = rate.filter(|value| value.is_finite() && *value >= 0.0) else {
        return "rate --".to_string();
    };
    match kind {
        ProgressUnitKind::Bytes => format!("rate {}", human_rate(value)),
        ProgressUnitKind::Bricks => format!("rate {value:.1} bricks/s"),
        ProgressUnitKind::Stripes => format!("rate {value:.1} stripes/s"),
    }
}

fn human_rate(bytes_per_sec: f64) -> String {
    const UNITS: [&str; 5] = ["B/s", "KiB/s", "MiB/s", "GiB/s", "TiB/s"];
    if bytes_per_sec < 1024.0 {
        return format!("{bytes_per_sec:.0} B/s");
    }
    let mut value = bytes_per_sec;
    let mut unit = 0usize;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

fn format_elapsed(duration: Duration) -> String {
    format_clock(duration.as_secs())
}

fn format_eta(duration: Duration) -> String {
    let seconds = duration.as_secs() + u64::from(duration.subsec_nanos() > 0);
    format_clock(seconds)
}

fn format_clock(total_seconds: u64) -> String {
    let hours = total_seconds / 3600;
    let minutes = (total_seconds % 3600) / 60;
    let seconds = total_seconds % 60;
    if hours > 0 {
        format!("{hours}:{minutes:02}:{seconds:02}")
    } else {
        format!("{minutes:02}:{seconds:02}")
    }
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

    #[test]
    fn rate_elapsed_eta_suffix_formats_for_bytes_bricks_and_missing_values() {
        let mut pack = event(ProgressPhase::Pack);
        pack.processed_bytes = 2 * 1024 * 1024;
        pack.total_bytes = Some(8 * 1024 * 1024);
        let metrics = ProgressMetrics {
            elapsed: Duration::from_secs(62),
            rate: Some(2.0 * 1024.0 * 1024.0),
            eta: Some(Duration::from_secs(9)),
        };
        let line = format_progress_line_with_metrics(&pack, Some(&metrics));
        assert!(line.contains("rate 2.0 MiB/s"), "{line}");
        assert!(line.contains("elapsed 01:02"), "{line}");
        assert!(line.contains("eta 00:09"), "{line}");

        let mut verify = event(ProgressPhase::Verify);
        verify.completed_bricks = 1;
        verify.total_bricks = Some(4);
        let line = format_progress_line_with_metrics(
            &verify,
            Some(&ProgressMetrics {
                elapsed: Duration::from_secs(3661),
                rate: Some(1.5),
                eta: None,
            }),
        );
        assert!(line.contains("rate 1.5 bricks/s"), "{line}");
        assert!(line.contains("elapsed 1:01:01"), "{line}");
        assert!(line.contains("eta --:--"), "{line}");

        let line = format_progress_line_with_metrics(
            &pack,
            Some(&ProgressMetrics {
                elapsed: Duration::ZERO,
                rate: None,
                eta: None,
            }),
        );
        assert!(line.contains("rate --"), "{line}");
        assert!(line.contains("elapsed 00:00"), "{line}");
        assert!(line.contains("eta --:--"), "{line}");
    }

    #[test]
    fn progress_tracker_smooths_rate_eta_and_resets_rate_on_phase_change() {
        let t0 = Instant::now();
        let mut tracker = ProgressTracker::new(t0);
        let mib = (1024 * 1024) as f64;
        let mut pack = event(ProgressPhase::Pack);
        pack.total_bytes = Some(4 * 1024 * 1024);

        let first = tracker.observe(t0, &pack, false);
        assert!(first.rate.is_none());
        assert_eq!(first.elapsed, Duration::ZERO);
        assert!(first.eta.is_none());

        pack.processed_bytes = 1024 * 1024;
        let one_second = tracker.observe(t0 + Duration::from_secs(1), &pack, false);
        let rate = one_second.rate.unwrap();
        assert!((rate - mib).abs() < 1024.0, "{rate}");
        assert_eq!(one_second.elapsed, Duration::from_secs(1));
        let eta = one_second.eta.unwrap().as_secs_f64();
        assert!((eta - 3.0).abs() < 0.05, "{eta}");

        pack.processed_bytes = 2 * 1024 * 1024;
        let two_seconds = tracker.observe(t0 + Duration::from_secs(2), &pack, false);
        let rate = two_seconds.rate.unwrap();
        assert!((rate - mib).abs() < 1024.0, "{rate}");
        let eta = two_seconds.eta.unwrap().as_secs_f64();
        assert!((eta - 2.0).abs() < 0.05, "{eta}");

        let mut verify = event(ProgressPhase::Verify);
        verify.completed_bricks = 1;
        verify.total_bricks = Some(4);
        let switched = tracker.observe(t0 + Duration::from_secs(3), &verify, false);
        assert!(switched.rate.is_none());
        assert_eq!(switched.elapsed, Duration::from_secs(3));
        assert!(switched.eta.is_none());
    }

    #[test]
    fn progress_tracker_uses_single_observation_elapsed_for_fast_finish() {
        let t0 = Instant::now();
        let mut tracker = ProgressTracker::new(t0);
        let mut verify = event(ProgressPhase::Verify);
        verify.completed_bricks = 4;
        verify.total_bricks = Some(4);
        let metrics = tracker.observe(t0 + Duration::from_secs(2), &verify, true);
        let rate = metrics.rate.unwrap();
        assert!((rate - 2.0).abs() < 0.01, "{rate}");
        assert_eq!(metrics.eta, Some(Duration::ZERO));
    }
}
