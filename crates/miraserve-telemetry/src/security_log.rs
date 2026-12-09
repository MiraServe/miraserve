//! Dedicated nonblocking security event log (`--security-log <path>`): JSON-line encoding,
//! UTF-8-boundary string truncation, 8 KiB line cap, bounded queue (4,096 records / 1 MiB),
//! 1 MiB retry buffer with 100 ms–5 s backoff, and dedicated background writer thread.

use std::borrow::Cow;
use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError, TryLockError, mpsc};
use std::thread::{self, JoinHandle, Thread};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::metrics::{
    SecurityEventAction, SecurityEventKind, SecurityLogDropReason, TelemetryRegistry,
};
use crate::redact::redact_request_target_cow;

/// Default rotation threshold for `--security-log` when `--log-max-bytes` is `0` (`64 MiB`).
pub const DEFAULT_SECURITY_LOG_MAX_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum encoded JSON line length in bytes (including trailing `\n`) before enqueue (`8 KiB`).
pub const MAX_SECURITY_LOG_LINE_BYTES: usize = 8 * 1024;

/// Maximum queued records held in the dedicated security-log queue.
pub const SECURITY_LOG_QUEUE_MAX_RECORDS: usize = 4_096;

/// Maximum queued bytes held in the dedicated security-log queue (`1 MiB`).
pub const SECURITY_LOG_QUEUE_MAX_BYTES: usize = 1024 * 1024;

/// Maximum buffered bytes retained for failed writes in the retry buffer (`1 MiB`).
pub const SECURITY_LOG_RETRY_MAX_BYTES: usize = 1024 * 1024;

/// Initial backoff delay after a failed write (`100 ms`).
pub const SECURITY_LOG_RETRY_INITIAL_BACKOFF: Duration = Duration::from_millis(100);

/// Maximum backoff delay for repeated write failures (`5 s`).
pub const SECURITY_LOG_RETRY_MAX_BACKOFF: Duration = Duration::from_secs(5);

/// Maximum byte length of the `rule` field.
pub const MAX_SECURITY_EVENT_RULE_BYTES: usize = 96;

/// Maximum byte length of the `variable` field.
pub const MAX_SECURITY_EVENT_VARIABLE_BYTES: usize = 64;

/// Maximum byte length of the `site` field.
pub const MAX_SECURITY_EVENT_SITE_BYTES: usize = 253;

/// Maximum byte length of the `method` field.
pub const MAX_SECURITY_EVENT_METHOD_BYTES: usize = 16;

/// Maximum byte length of the redacted `path` field.
pub const MAX_SECURITY_EVENT_PATH_BYTES: usize = 512;

/// Structured input for one security event line.
#[derive(Debug, Clone)]
pub struct SecurityEvent<'a> {
    /// Event timestamp in UTC.
    pub ts: SystemTime,
    /// Server-generated 26-character ULID request identifier.
    pub request_id: &'a str,
    /// Closed security event kind.
    pub kind: SecurityEventKind,
    /// Whether the event blocked or detected the request.
    pub action: SecurityEventAction,
    /// Rule label (`deny`/`detect` value, or `basic-auth:bad-credentials`).
    pub rule: &'a str,
    /// Matched variable name only (`client-ip`, `path`, `query`, `host`, `method`, or
    /// `header:<lower-case name>`). Never carries a value or matched content.
    pub variable: &'a str,
    /// Matched site name, or `""` on the redirect or Welcome branch.
    pub site: &'a str,
    /// Optional per-site `log-tag` value.
    pub log_tag: Option<&'a str>,
    /// Policy client address, or `""` when unknown.
    pub client: &'a str,
    /// Transport peer address, or `""` when unavailable.
    pub peer: &'a str,
    /// HTTP request method.
    pub method: &'a str,
    /// Raw request target (redacted like the access-log target and truncated to 512 bytes).
    pub raw_path: &'a str,
    /// Status code answered, or for `detected` the status that would have been answered.
    pub status: u16,
}

#[derive(Serialize)]
struct WireSecurityEvent<'a> {
    ts: String,
    request_id: &'a str,
    kind: &'static str,
    action: &'static str,
    rule: &'a str,
    variable: Cow<'a, str>,
    site: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    log_tag: Option<&'a str>,
    client: &'a str,
    peer: &'a str,
    method: &'a str,
    path: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    path_truncated: Option<bool>,
    status: u16,
}

/// Truncates `input` on a valid UTF-8 character boundary so its byte length is at most
/// `max_bytes`. Returns `(slice, was_truncated)`.
#[must_use]
pub fn truncate_utf8_bytes(input: &str, max_bytes: usize) -> (&str, bool) {
    if input.len() <= max_bytes {
        return (input, false);
    }
    let mut cut = max_bytes;
    while cut > 0 && !input.is_char_boundary(cut) {
        cut = cut.saturating_sub(1);
    }
    (input.get(..cut).unwrap_or(""), true)
}

/// Normalizes a security event `variable` field to a bounded variable name:
/// `header:<name>` has `<name>` ASCII-lowercased, and the total byte length is capped at
/// [`MAX_SECURITY_EVENT_VARIABLE_BYTES`] on a UTF-8 boundary.
#[must_use]
pub fn normalize_security_variable(raw: &str) -> Cow<'_, str> {
    if let Some(rest) = raw.strip_prefix("header:")
        && rest.bytes().any(|b| b.is_ascii_uppercase())
    {
        let lowered = format!("header:{}", rest.to_ascii_lowercase());
        let (cut, _) = truncate_utf8_bytes(&lowered, MAX_SECURITY_EVENT_VARIABLE_BYTES);
        return Cow::Owned(cut.to_owned());
    }
    let (cut, _) = truncate_utf8_bytes(raw, MAX_SECURITY_EVENT_VARIABLE_BYTES);
    Cow::Borrowed(cut)
}

/// Formats a `header:<lower-case name>` variable string bounded to
/// [`MAX_SECURITY_EVENT_VARIABLE_BYTES`] bytes on a UTF-8 boundary.
#[must_use]
pub fn format_header_variable(header_name: &str) -> String {
    let raw = format!("header:{}", header_name.to_ascii_lowercase());
    let (cut, _) = truncate_utf8_bytes(&raw, MAX_SECURITY_EVENT_VARIABLE_BYTES);
    cut.to_owned()
}

/// Formats `time` as an RFC 3339 UTC timestamp with 6-digit microsecond precision
/// (for example `"2026-12-20T10:00:00.000000Z"`).
#[must_use]
pub fn format_rfc3339_utc_micros(time: SystemTime) -> String {
    let dur = time.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
    let total_secs = dur.as_secs();
    let micros = dur.subsec_micros();
    let days = i64::try_from(total_secs / 86_400).unwrap_or(0);
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{micros:06}Z")
}

/// Converts days since `1970-01-01` to `(year, month, day)` in the proleptic Gregorian calendar.
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch.saturating_add(719_468);
    let era = if z >= 0 { z } else { z.saturating_sub(146_096) } / 146_097;
    let doe = u64::try_from(z - era * 146_097).unwrap_or(0);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    let month = u32::try_from(m).unwrap_or(1);
    let day = u32::try_from(d).unwrap_or(1);
    (year, month, day)
}

/// Encodes one [`SecurityEvent`] as a single UTF-8 JSON line terminated by `\n`.
///
/// Applies field-level UTF-8-boundary truncation and request-target redaction, then checks the
/// encoded line length against `max_line_bytes` (normally [`MAX_SECURITY_LOG_LINE_BYTES`]).
/// Returns `None` if the encoded line exceeds `max_line_bytes` or cannot be serialized.
#[must_use]
pub fn encode_security_event_line(
    event: &SecurityEvent<'_>,
    max_line_bytes: usize,
) -> Option<Vec<u8>> {
    let (rule, _) = truncate_utf8_bytes(event.rule, MAX_SECURITY_EVENT_RULE_BYTES);
    let variable = normalize_security_variable(event.variable);
    let (site, _) = truncate_utf8_bytes(event.site, MAX_SECURITY_EVENT_SITE_BYTES);
    let (method, _) = truncate_utf8_bytes(event.method, MAX_SECURITY_EVENT_METHOD_BYTES);
    let redacted_path = redact_request_target_cow(event.raw_path);
    let (path, was_cut) =
        truncate_utf8_bytes(redacted_path.as_ref(), MAX_SECURITY_EVENT_PATH_BYTES);

    let wire = WireSecurityEvent {
        ts: format_rfc3339_utc_micros(event.ts),
        request_id: event.request_id,
        kind: event.kind.as_str(),
        action: event.action.as_str(),
        rule,
        variable,
        site,
        log_tag: event.log_tag,
        client: event.client,
        peer: event.peer,
        method,
        path,
        path_truncated: was_cut.then_some(true),
        status: event.status,
    };

    let mut bytes = serde_json::to_vec(&wire).ok()?;
    bytes.push(b'\n');
    if bytes.len() > max_line_bytes {
        return None;
    }
    Some(bytes)
}

/// Result of writing one complete encoded JSON line to a [`SecurityLogTarget`].
#[derive(Debug)]
pub enum SecurityLogWriteOutcome {
    /// Complete record written cleanly (after rotating first if needed).
    Written,
    /// Writing this record would exceed the configured cap and rotation or post-rotation
    /// permission validation failed. The record is dropped and counted under `reason="rotation"`.
    RotationFailed(io::Error),
    /// A write I/O error occurred; the record is retained in the retry buffer with backoff.
    WriteFailed {
        /// Number of prefix bytes written before failure (0 if none).
        bytes_written: usize,
        /// Underlying I/O error.
        error: io::Error,
    },
}

/// Destination sink driven exclusively by the dedicated security-log background thread.
pub trait SecurityLogTarget: Send + 'static {
    /// Writes one complete JSON line (terminated by `\n`).
    fn write_record(&mut self, line: &[u8]) -> SecurityLogWriteOutcome;

    /// Finishes writing the unwritten tail of a record whose prefix was already written to the
    /// active destination, without rotating or inserting a line break.
    fn write_continuation(&mut self, remaining: &[u8]) -> SecurityLogWriteOutcome {
        self.write_record(remaining)
    }

    /// Invoked when a partially written record cannot be retried and is abandoned, allowing the
    /// target to roll back the partial prefix or ensure the next record starts on a fresh line.
    fn abandon_partial_record(&mut self) {}

    /// Flushes buffered data on shutdown or idle transitions.
    fn flush(&mut self) {}
}

/// Startup failure returned by [`SecurityLogHandle::start_with_thread_hook`].
#[derive(Debug)]
pub enum SecurityLogStartError {
    /// Spawning the background writer thread failed.
    Spawn(io::Error),
    /// The writer thread's startup hook (for example, OS confinement) returned an error.
    ThreadInit(String),
}

impl fmt::Display for SecurityLogStartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Spawn(err) => write!(f, "failed to spawn security-log writer thread: {err}"),
            Self::ThreadInit(reason) => write!(f, "{reason}"),
        }
    }
}

impl std::error::Error for SecurityLogStartError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Spawn(err) => Some(err),
            Self::ThreadInit(_) => None,
        }
    }
}

/// Error returned by [`SecurityLogHandle::bind_telemetry`] when the handle is already bound to a
/// different [`TelemetryRegistry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecurityLogBindError;

impl fmt::Display for SecurityLogBindError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("security-log handle is already bound to a different telemetry registry")
    }
}

impl std::error::Error for SecurityLogBindError {}

/// Outcome of [`SecurityLogHandle::shutdown_and_flush`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecurityLogShutdownReport {
    /// `true` when the writer thread exited with zero dropped or in-flight records left.
    pub drained: bool,
    /// Number of accepted records confirmed discarded (and counted under `reason="queue"`)
    /// at shutdown.
    pub dropped: usize,
    /// Number of records whose write was still blocked in the target past the shutdown grace
    /// period (`0` or `1`); not counted as dropped because the write may still succeed.
    pub in_flight: usize,
}

/// Tuning bounds for [`SecurityLogHandle`]. Production code uses [`SecurityLogQueueConfig::default`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecurityLogQueueConfig {
    /// Maximum encoded line length in bytes (`8 KiB` default).
    pub max_line_bytes: usize,
    /// Maximum queued records (`4,096` default).
    pub queue_max_records: usize,
    /// Maximum queued bytes (`1 MiB` default).
    pub queue_max_bytes: usize,
    /// Maximum retry-buffer bytes (`1 MiB` default).
    pub retry_max_bytes: usize,
    /// Initial write-failure retry backoff (`100 ms` default).
    pub retry_initial_backoff: Duration,
    /// Maximum write-failure retry backoff (`5 s` default).
    pub retry_max_backoff: Duration,
}

impl Default for SecurityLogQueueConfig {
    fn default() -> Self {
        Self {
            max_line_bytes: MAX_SECURITY_LOG_LINE_BYTES,
            queue_max_records: SECURITY_LOG_QUEUE_MAX_RECORDS,
            queue_max_bytes: SECURITY_LOG_QUEUE_MAX_BYTES,
            retry_max_bytes: SECURITY_LOG_RETRY_MAX_BYTES,
            retry_initial_backoff: SECURITY_LOG_RETRY_INITIAL_BACKOFF,
            retry_max_backoff: SECURITY_LOG_RETRY_MAX_BACKOFF,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WorkerLifecycle {
    Running,
    ShuttingDown,
    ForceStop,
    Exited,
}

struct Inbox {
    queue: VecDeque<Vec<u8>>,
    accepting: bool,
}

struct WorkerStatus {
    in_flight_count: usize,
    local_queue_len: usize,
    retry_len: usize,
    lifecycle: WorkerLifecycle,
    shutdown_deadline: Option<Instant>,
    shutdown_dropped: usize,
}

#[cfg(test)]
struct PauseGate {
    state: Mutex<(bool, usize)>,
    cv: Condvar,
}

#[cfg(test)]
impl PauseGate {
    fn new_paused() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new((true, 0)),
            cv: Condvar::new(),
        })
    }

    fn pause_if_armed(&self) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.0 {
            guard.1 = guard.1.saturating_add(1);
            self.cv.notify_all();
        }
        while guard.0 {
            guard = self.cv.wait(guard).unwrap_or_else(PoisonError::into_inner);
        }
    }

    fn wait_entered(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        while guard.1 == 0 {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let (g, _) = self
                .cv
                .wait_timeout(guard, deadline.saturating_duration_since(now))
                .unwrap_or_else(PoisonError::into_inner);
            guard = g;
        }
        true
    }

    fn resume(&self) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.0 = false;
        self.cv.notify_all();
    }
}

#[cfg(test)]
type BeforeHandleCleanupHook = Box<dyn FnOnce(&Mutex<Option<JoinHandle<()>>>) + Send>;

struct SharedState {
    config: SecurityLogQueueConfig,
    queue: Mutex<Inbox>,
    status: Mutex<WorkerStatus>,
    inbox_len: AtomicUsize,
    /// Total accepted records currently holding a reservation (from admission until written or
    /// dropped and counted).
    reserved_records: AtomicUsize,
    /// Total bytes of accepted records currently holding a reservation (from admission until
    /// written or dropped and counted).
    reserved_bytes: AtomicUsize,
    worker_thread: OnceLock<Thread>,
    drained_cv: Condvar,
    telemetry: OnceLock<Arc<TelemetryRegistry>>,
    local_drops: [AtomicU64; 4],
    #[cfg(test)]
    after_take_pause: Mutex<Option<Arc<PauseGate>>>,
    #[cfg(test)]
    shutdown_cv_waits: AtomicUsize,
    #[cfg(test)]
    before_handle_cleanup: Mutex<Option<BeforeHandleCleanupHook>>,
}

impl SharedState {
    fn unpark_worker(&self) {
        if let Some(t) = self.worker_thread.get() {
            t.unpark();
        }
    }

    fn release_reservation(&self, records: usize, bytes: usize) {
        if records > 0 {
            self.reserved_records.fetch_sub(records, Ordering::AcqRel);
        }
        if bytes > 0 {
            self.reserved_bytes.fetch_sub(bytes, Ordering::AcqRel);
        }
    }

    #[cfg(test)]
    fn maybe_pause_after_take(&self) {
        let gate = self
            .after_take_pause
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(gate) = gate {
            gate.pause_if_armed();
        }
    }

    fn record_drop(&self, reason: SecurityLogDropReason) {
        self.record_drops(reason, 1);
    }

    fn record_drops(&self, reason: SecurityLogDropReason, count: u64) {
        if count == 0 {
            return;
        }
        if let Some(ctr) = self.local_drops.get(reason.index()) {
            ctr.fetch_add(count, Ordering::Relaxed);
        }
        if let Some(tel) = self.telemetry.get() {
            tel.record_security_log_dropped_n(reason, count);
        }
    }

    fn record_event_metric(&self, kind: SecurityEventKind, action: SecurityEventAction) {
        if let Some(tel) = self.telemetry.get() {
            tel.record_security_event(kind, action);
        }
    }
}

/// Nonblocking handle to the dedicated security-log queue and background writer thread.
pub struct SecurityLogHandle {
    shared: Arc<SharedState>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for SecurityLogHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecurityLogHandle")
            .field("config", &self.shared.config)
            .finish_non_exhaustive()
    }
}

impl SecurityLogHandle {
    /// Spawns the dedicated security-log background writer thread using default queue, retry,
    /// and line-cap bounds.
    ///
    /// # Errors
    /// Returns an I/O error if the OS refuses to spawn the background writer thread.
    pub fn start(
        target: Box<dyn SecurityLogTarget>,
        telemetry: Option<Arc<TelemetryRegistry>>,
    ) -> io::Result<Self> {
        Self::start_with_config_and_hook(target, telemetry, SecurityLogQueueConfig::default(), None)
            .map_err(|err| match err {
                SecurityLogStartError::Spawn(io_err) => io_err,
                SecurityLogStartError::ThreadInit(reason) => io::Error::other(reason),
            })
    }

    /// Spawns the dedicated security-log background writer thread with an optional thread-start
    /// hook (used on Linux to install Landlock confinement on the background writer thread).
    ///
    /// Waits for the thread-start hook to report its result before returning, so confinement
    /// failures fail startup cleanly rather than terminating the process asynchronously.
    ///
    /// # Errors
    /// Returns [`SecurityLogStartError::Spawn`] if the OS refuses to spawn the thread or
    /// [`SecurityLogStartError::ThreadInit`] if the thread-start hook returns an error.
    pub fn start_with_thread_hook(
        target: Box<dyn SecurityLogTarget>,
        telemetry: Option<Arc<TelemetryRegistry>>,
        on_thread_start: Option<Box<dyn FnOnce() -> Result<(), String> + Send>>,
    ) -> Result<Self, SecurityLogStartError> {
        Self::start_with_config_and_hook(
            target,
            telemetry,
            SecurityLogQueueConfig::default(),
            on_thread_start,
        )
    }

    /// Spawns the dedicated security-log background writer thread with explicit bounds.
    ///
    /// # Errors
    /// Returns an I/O error if the OS refuses to spawn the background writer thread.
    pub fn start_with_config(
        target: Box<dyn SecurityLogTarget>,
        telemetry: Option<Arc<TelemetryRegistry>>,
        config: SecurityLogQueueConfig,
    ) -> io::Result<Self> {
        Self::start_with_config_and_hook(target, telemetry, config, None).map_err(|err| match err {
            SecurityLogStartError::Spawn(io_err) => io_err,
            SecurityLogStartError::ThreadInit(reason) => io::Error::other(reason),
        })
    }

    fn start_with_config_and_hook(
        target: Box<dyn SecurityLogTarget>,
        telemetry: Option<Arc<TelemetryRegistry>>,
        config: SecurityLogQueueConfig,
        on_thread_start: Option<Box<dyn FnOnce() -> Result<(), String> + Send>>,
    ) -> Result<Self, SecurityLogStartError> {
        let shared = Arc::new(SharedState {
            config,
            queue: Mutex::new(Inbox {
                queue: VecDeque::new(),
                accepting: true,
            }),
            status: Mutex::new(WorkerStatus {
                in_flight_count: 0,
                local_queue_len: 0,
                retry_len: 0,
                lifecycle: WorkerLifecycle::Running,
                shutdown_deadline: None,
                shutdown_dropped: 0,
            }),
            inbox_len: AtomicUsize::new(0),
            reserved_records: AtomicUsize::new(0),
            reserved_bytes: AtomicUsize::new(0),
            worker_thread: OnceLock::new(),
            drained_cv: Condvar::new(),
            telemetry: OnceLock::new(),
            local_drops: std::array::from_fn(|_| AtomicU64::new(0)),
            #[cfg(test)]
            after_take_pause: Mutex::new(None),
            #[cfg(test)]
            shutdown_cv_waits: AtomicUsize::new(0),
            #[cfg(test)]
            before_handle_cleanup: Mutex::new(None),
        });

        let (init_tx, init_rx) = mpsc::sync_channel::<Result<(), String>>(1);
        let worker_shared = Arc::clone(&shared);
        let handle = thread::Builder::new()
            .name("miraserve-security-log".to_owned())
            .spawn(move || {
                let _ = worker_shared.worker_thread.set(thread::current());
                if let Some(hook) = on_thread_start
                    && let Err(reason) = hook()
                {
                    let mut inbox = worker_shared
                        .queue
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    inbox.accepting = false;
                    drop(inbox);
                    let mut status = worker_shared
                        .status
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    status.lifecycle = WorkerLifecycle::Exited;
                    drop(status);
                    worker_shared.drained_cv.notify_all();
                    let _ = init_tx.send(Err(reason));
                    return;
                }
                let _ = init_tx.send(Ok(()));
                run_worker(&worker_shared, target);
            })
            .map_err(SecurityLogStartError::Spawn)?;

        match init_rx.recv() {
            Ok(Ok(())) => {
                // Enable Prometheus exposition only after the worker thread has started and
                // initialized successfully and the registry binding has succeeded.
                if let Some(tel) = telemetry
                    && shared.telemetry.set(tel).is_ok()
                    && let Some(bound) = shared.telemetry.get()
                {
                    bound.enable_security_log_metrics();
                }
                Ok(Self {
                    shared,
                    worker: Mutex::new(Some(handle)),
                })
            }
            Ok(Err(reason)) => {
                let _ = handle.join();
                Err(SecurityLogStartError::ThreadInit(reason))
            }
            Err(_) => {
                let _ = handle.join();
                Err(SecurityLogStartError::ThreadInit(
                    "security-log writer thread exited before completing initialization".to_owned(),
                ))
            }
        }
    }

    /// Binds a [`TelemetryRegistry`] if none was attached at construction time and enables
    /// Prometheus exposition of the security-log metric families on that registry once binding
    /// succeeds.
    ///
    /// Re-binding the exact same [`TelemetryRegistry`] instance succeeds without modifying state.
    ///
    /// # Errors
    /// Returns [`SecurityLogBindError`] if this handle is already bound to a different
    /// [`TelemetryRegistry`], leaving both registries unchanged.
    pub fn bind_telemetry(
        &self,
        telemetry: Arc<TelemetryRegistry>,
    ) -> Result<(), SecurityLogBindError> {
        match self.shared.telemetry.set(telemetry) {
            Ok(()) => {
                if let Some(bound) = self.shared.telemetry.get() {
                    bound.enable_security_log_metrics();
                }
                Ok(())
            }
            Err(passed) => {
                if let Some(existing) = self.shared.telemetry.get()
                    && Arc::ptr_eq(existing, &passed)
                {
                    existing.enable_security_log_metrics();
                    Ok(())
                } else {
                    Err(SecurityLogBindError)
                }
            }
        }
    }

    /// Records a security event metric, encodes the JSON line, and enqueues it without blocking
    /// on I/O, mutex contention, or draining on the calling thread.
    pub fn record_event(&self, event: &SecurityEvent<'_>) {
        self.shared.record_event_metric(event.kind, event.action);
        let Some(line) = encode_security_event_line(event, self.shared.config.max_line_bytes)
        else {
            self.shared.record_drop(SecurityLogDropReason::Oversized);
            return;
        };
        self.enqueue_encoded_line(line);
    }

    /// Acquires the producer inbox mutex without blocking, retrying briefly on transient
    /// single-swap contention before returning `None`.
    fn try_lock_inbox(&self) -> Option<MutexGuard<'_, Inbox>> {
        const MAX_SPIN_ATTEMPTS: usize = 64;
        for attempt in 0..MAX_SPIN_ATTEMPTS {
            match self.shared.queue.try_lock() {
                Ok(guard) => return Some(guard),
                Err(TryLockError::Poisoned(poisoned)) => return Some(poisoned.into_inner()),
                Err(TryLockError::WouldBlock) => {
                    if attempt + 1 < MAX_SPIN_ATTEMPTS {
                        std::hint::spin_loop();
                    }
                }
            }
        }
        None
    }

    /// Enqueues an already-encoded line without blocking the calling thread.
    ///
    /// Admission checks the reservation totals (`reserved_records` and `reserved_bytes`) held
    /// from admission until a record reaches a terminal outcome (written, or dropped and counted),
    /// so queue bounds hold across inbox swaps, retry buffering, and in-flight writes.
    fn enqueue_encoded_line(&self, line: Vec<u8>) {
        let cfg = self.shared.config;
        let mut wake_worker = false;
        let dropped = if let Some(mut inbox) = self.try_lock_inbox() {
            let line_len = line.len();
            let cur_records = self.shared.reserved_records.load(Ordering::Acquire);
            let cur_bytes = self.shared.reserved_bytes.load(Ordering::Acquire);
            if !inbox.accepting
                || cur_records >= cfg.queue_max_records
                || cur_bytes.saturating_add(line_len) > cfg.queue_max_bytes
            {
                true
            } else {
                self.shared.reserved_records.fetch_add(1, Ordering::AcqRel);
                self.shared
                    .reserved_bytes
                    .fetch_add(line_len, Ordering::AcqRel);
                inbox.queue.push_back(line);
                self.shared.inbox_len.fetch_add(1, Ordering::SeqCst);
                wake_worker = true;
                false
            }
        } else {
            true
        };
        if wake_worker {
            self.shared.unpark_worker();
        }
        if dropped {
            self.shared.record_drop(SecurityLogDropReason::Queue);
        }
    }

    /// Returns the total records dropped on this handle for `reason`.
    #[must_use]
    pub fn dropped_count(&self, reason: SecurityLogDropReason) -> u64 {
        self.shared
            .local_drops
            .get(reason.index())
            .map_or(0, |ctr| ctr.load(Ordering::Relaxed))
    }

    /// Waits up to `timeout` until all queued and retry-buffered records have been written (or
    /// dropped). Returns `true` if completely drained before `timeout`.
    #[must_use]
    pub fn flush(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut status = self
            .shared
            .status
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        loop {
            let inbox_empty = self.shared.inbox_len.load(Ordering::SeqCst) == 0;
            if inbox_empty
                && status.in_flight_count == 0
                && status.local_queue_len == 0
                && status.retry_len == 0
            {
                return true;
            }
            if status.lifecycle == WorkerLifecycle::Exited {
                return status.shutdown_dropped == 0
                    && inbox_empty
                    && status.local_queue_len == 0
                    && status.retry_len == 0;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let wait = deadline.saturating_duration_since(now);
            let (guard, _) = self
                .shared
                .drained_cv
                .wait_timeout(status, wait)
                .unwrap_or_else(PoisonError::into_inner);
            status = guard;
        }
    }

    /// Waits up to `timeout` until the main queue is empty and no transfer/write is in flight
    /// (records may still be sitting in the retry buffer during write-failure backoff).
    #[must_use]
    pub fn wait_queue_drained(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut status = self
            .shared
            .status
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        loop {
            let inbox_empty = self.shared.inbox_len.load(Ordering::SeqCst) == 0;
            if inbox_empty && status.in_flight_count == 0 && status.local_queue_len == 0 {
                return true;
            }
            if status.lifecycle == WorkerLifecycle::Exited {
                return inbox_empty && status.local_queue_len == 0;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let wait = deadline.saturating_duration_since(now);
            let (guard, _) = self
                .shared
                .drained_cv
                .wait_timeout(status, wait)
                .unwrap_or_else(PoisonError::into_inner);
            status = guard;
        }
    }

    /// Signals the background writer thread to flush pending records up to `timeout` and exit.
    ///
    /// The worker thread is the sole terminal accountant: `shutdown_and_flush` never removes
    /// records from the inbox and never counts drops itself. It signals stop, waits until
    /// `timeout`, and returns the worker's last published snapshot (`{drained, dropped, in_flight}`)
    /// at the deadline with no extra grace wait beyond it. When the worker sees stop, it discards
    /// whatever it still owns (inbox, local queue, and retry buffer), counts those drops once
    /// under [`SecurityLogDropReason::Queue`], and publishes the final snapshot. A blocked write
    /// at the deadline appears as `in_flight`.
    #[must_use]
    pub fn shutdown_and_flush(&self, timeout: Duration) -> SecurityLogShutdownReport {
        let deadline = Instant::now() + timeout;
        {
            let mut inbox = self
                .shared
                .queue
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            inbox.accepting = false;
        }
        let (exited, report) = {
            let mut status = self
                .shared
                .status
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if status.lifecycle == WorkerLifecycle::Running {
                status.lifecycle = WorkerLifecycle::ShuttingDown;
            }
            if status.lifecycle != WorkerLifecycle::Exited {
                status.shutdown_deadline = Some(
                    status
                        .shutdown_deadline
                        .map_or(deadline, |existing| existing.min(deadline)),
                );
                self.shared.unpark_worker();
                status = self.wait_worker_exit_until(status, deadline);
                if status.lifecycle != WorkerLifecycle::Exited {
                    status.lifecycle = WorkerLifecycle::ForceStop;
                    self.shared.unpark_worker();
                }
            }
            let exited = status.lifecycle == WorkerLifecycle::Exited;
            let report = SecurityLogShutdownReport {
                drained: exited && status.shutdown_dropped == 0,
                dropped: status.shutdown_dropped,
                in_flight: if exited { 0 } else { status.in_flight_count },
            };
            (exited, report)
        };
        if exited {
            #[cfg(test)]
            self.run_before_handle_cleanup();
            // Drop the `JoinHandle` unconditionally rather than calling `join()`: even once
            // `is_finished()` is true, `join()` waits for any thread-local destructors on the
            // worker thread. The published `Exited` snapshot already holds the final result.
            let _ = self
                .worker
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
        }
        report
    }

    #[cfg(test)]
    fn run_before_handle_cleanup(&self) {
        let hook = self
            .shared
            .before_handle_cleanup
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(hook) = hook {
            hook(&self.worker);
        }
    }

    fn wait_worker_exit_until<'a>(
        &self,
        mut status: MutexGuard<'a, WorkerStatus>,
        deadline: Instant,
    ) -> MutexGuard<'a, WorkerStatus> {
        while status.lifecycle != WorkerLifecycle::Exited {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            #[cfg(test)]
            self.shared
                .shutdown_cv_waits
                .fetch_add(1, Ordering::Relaxed);
            let (guard, _) = self
                .shared
                .drained_cv
                .wait_timeout(status, deadline.saturating_duration_since(now))
                .unwrap_or_else(PoisonError::into_inner);
            status = guard;
        }
        status
    }
}

impl Drop for SecurityLogHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_and_flush(Duration::from_secs(2));
    }
}

struct PendingRecord {
    bytes: Vec<u8>,
    offset: usize,
}

fn push_into_retry_buffer(
    shared: &SharedState,
    retry_buf: &mut VecDeque<PendingRecord>,
    retry_bytes: &mut usize,
    rec: Vec<u8>,
) {
    let rec_len = rec.len();
    if retry_bytes.saturating_add(rec_len) <= shared.config.retry_max_bytes {
        *retry_bytes = retry_bytes.saturating_add(rec_len);
        retry_buf.push_back(PendingRecord {
            bytes: rec,
            offset: 0,
        });
    } else {
        shared.record_drop(SecurityLogDropReason::Retry);
        shared.release_reservation(1, rec_len);
    }
}

/// Swaps the producer inbox out in O(1) under the short-lived `shared.queue` lock.
fn take_inbox(shared: &SharedState) -> VecDeque<Vec<u8>> {
    let mut inbox = shared.queue.lock().unwrap_or_else(PoisonError::into_inner);
    std::mem::take(&mut inbox.queue)
}

fn should_stop_now(status: &WorkerStatus, now: Instant) -> bool {
    status.lifecycle == WorkerLifecycle::ForceStop
        || (status.lifecycle == WorkerLifecycle::ShuttingDown
            && status.shutdown_deadline.is_some_and(|d| now >= d))
}

#[allow(clippy::too_many_lines)]
fn run_worker(shared: &SharedState, mut target: Box<dyn SecurityLogTarget>) {
    let cfg = shared.config;
    let mut local_queue: VecDeque<Vec<u8>> = VecDeque::new();
    let mut retry_buf: VecDeque<PendingRecord> = VecDeque::new();
    let mut retry_bytes: usize = 0;
    let mut backoff = cfg.retry_initial_backoff;
    let mut next_retry_at: Option<Instant> = None;

    loop {
        let now = Instant::now();
        let in_backoff = next_retry_at.is_some_and(|t| now < t);

        let (lifecycle, shutdown_deadline, stop_now) = {
            let mut status = shared.status.lock().unwrap_or_else(PoisonError::into_inner);
            status.local_queue_len = local_queue.len();
            status.retry_len = retry_buf.len();
            let stop = should_stop_now(&status, now);
            (status.lifecycle, status.shutdown_deadline, stop)
        };
        if stop_now {
            break;
        }

        if in_backoff {
            let has_inbox = shared.inbox_len.load(Ordering::SeqCst) > 0;
            if has_inbox || !local_queue.is_empty() {
                let swapped = if has_inbox {
                    let q = take_inbox(shared);
                    #[cfg(test)]
                    if !q.is_empty() {
                        shared.maybe_pause_after_take();
                    }
                    q
                } else {
                    VecDeque::new()
                };
                let swapped_len = swapped.len();
                let stop_after_take = {
                    let mut status = shared.status.lock().unwrap_or_else(PoisonError::into_inner);
                    if swapped_len > 0 {
                        shared.inbox_len.fetch_sub(swapped_len, Ordering::SeqCst);
                    }
                    status.local_queue_len = local_queue.len().saturating_add(swapped_len);
                    should_stop_now(&status, Instant::now())
                };
                if stop_after_take {
                    local_queue.extend(swapped);
                    break;
                }
                while let Some(rec) = local_queue.pop_front() {
                    push_into_retry_buffer(shared, &mut retry_buf, &mut retry_bytes, rec);
                }
                for rec in swapped {
                    push_into_retry_buffer(shared, &mut retry_buf, &mut retry_bytes, rec);
                }
                let notify_drained = {
                    let mut status = shared.status.lock().unwrap_or_else(PoisonError::into_inner);
                    status.local_queue_len = 0;
                    status.retry_len = retry_buf.len();
                    shared.inbox_len.load(Ordering::SeqCst) == 0
                };
                if notify_drained {
                    shared.drained_cv.notify_all();
                }
                continue;
            }
            if lifecycle == WorkerLifecycle::ShuttingDown {
                if retry_buf.is_empty() {
                    break;
                }
                if let (Some(r), Some(d)) = (next_retry_at, shutdown_deadline)
                    && r >= d
                {
                    break;
                }
                let target_wake = match (next_retry_at, shutdown_deadline) {
                    (Some(r), Some(d)) => r.min(d),
                    (Some(r), None) => r,
                    (None, Some(d)) => d,
                    (None, None) => now,
                };
                if now >= target_wake {
                    if shutdown_deadline.is_some_and(|d| now >= d) {
                        break;
                    }
                } else {
                    thread::park_timeout(target_wake.saturating_duration_since(now));
                }
            } else {
                let wait =
                    next_retry_at.map_or(Duration::ZERO, |t| t.saturating_duration_since(now));
                if !wait.is_zero() {
                    thread::park_timeout(wait);
                }
            }
            continue;
        }

        let next_write = if let Some(rec) = retry_buf.pop_front() {
            let mut status = shared.status.lock().unwrap_or_else(PoisonError::into_inner);
            if should_stop_now(&status, Instant::now()) {
                retry_buf.push_front(rec);
                break;
            }
            retry_bytes = retry_bytes.saturating_sub(rec.bytes.len());
            status.retry_len = retry_buf.len();
            status.in_flight_count = 1;
            Some(rec)
        } else {
            if local_queue.is_empty() && shared.inbox_len.load(Ordering::SeqCst) > 0 {
                let taken = take_inbox(shared);
                #[cfg(test)]
                if !taken.is_empty() {
                    shared.maybe_pause_after_take();
                }
                let taken_len = taken.len();
                local_queue = taken;
                if taken_len > 0 {
                    let mut status = shared.status.lock().unwrap_or_else(PoisonError::into_inner);
                    status.local_queue_len = local_queue.len();
                    shared.inbox_len.fetch_sub(taken_len, Ordering::SeqCst);
                }
            }
            if let Some(rec) = local_queue.pop_front() {
                let mut status = shared.status.lock().unwrap_or_else(PoisonError::into_inner);
                if should_stop_now(&status, Instant::now()) {
                    local_queue.push_front(rec);
                    break;
                }
                status.local_queue_len = local_queue.len();
                status.in_flight_count = 1;
                Some(PendingRecord {
                    bytes: rec,
                    offset: 0,
                })
            } else {
                None
            }
        };

        let Some(mut rec) = next_write else {
            if shared.inbox_len.load(Ordering::SeqCst) > 0 {
                continue;
            }
            let cur_lifecycle = {
                let status = shared.status.lock().unwrap_or_else(PoisonError::into_inner);
                status.lifecycle
            };
            if cur_lifecycle != WorkerLifecycle::Running {
                if shared.inbox_len.load(Ordering::SeqCst) > 0
                    && cur_lifecycle == WorkerLifecycle::ShuttingDown
                {
                    continue;
                }
                break;
            }
            shared.drained_cv.notify_all();
            thread::park();
            continue;
        };

        let outcome = if rec.offset == 0 {
            target.write_record(&rec.bytes)
        } else {
            target.write_continuation(rec.bytes.get(rec.offset..).unwrap_or(&[]))
        };
        match outcome {
            SecurityLogWriteOutcome::Written => {
                shared.release_reservation(1, rec.bytes.len());
                backoff = cfg.retry_initial_backoff;
                next_retry_at = None;
            }
            SecurityLogWriteOutcome::RotationFailed(_err) => {
                if rec.offset > 0 {
                    target.abandon_partial_record();
                }
                shared.record_drop(SecurityLogDropReason::Rotation);
                shared.release_reservation(1, rec.bytes.len());
            }
            SecurityLogWriteOutcome::WriteFailed { bytes_written, .. } => {
                let new_offset = rec.offset.saturating_add(bytes_written);
                if new_offset >= rec.bytes.len() {
                    shared.release_reservation(1, rec.bytes.len());
                    backoff = cfg.retry_initial_backoff;
                    next_retry_at = None;
                } else {
                    rec.offset = new_offset;
                    let rec_len = rec.bytes.len();
                    if retry_bytes.saturating_add(rec_len) <= cfg.retry_max_bytes {
                        retry_bytes = retry_bytes.saturating_add(rec_len);
                        retry_buf.push_front(rec);
                    } else {
                        if rec.offset > 0 {
                            target.abandon_partial_record();
                        }
                        shared.record_drop(SecurityLogDropReason::Retry);
                        shared.release_reservation(1, rec_len);
                    }
                    while let Some(queued_rec) = local_queue.pop_front() {
                        push_into_retry_buffer(
                            shared,
                            &mut retry_buf,
                            &mut retry_bytes,
                            queued_rec,
                        );
                    }
                    let wait = backoff;
                    next_retry_at = Some(Instant::now() + wait);
                    backoff = backoff.saturating_mul(2).min(cfg.retry_max_backoff);
                }
            }
        }
        let notify_drained = {
            let mut status = shared.status.lock().unwrap_or_else(PoisonError::into_inner);
            status.in_flight_count = 0;
            status.local_queue_len = local_queue.len();
            status.retry_len = retry_buf.len();
            local_queue.is_empty() && shared.inbox_len.load(Ordering::SeqCst) == 0
        };
        if notify_drained {
            shared.drained_cv.notify_all();
        }
    }

    if retry_buf.front().is_some_and(|r| r.offset > 0) {
        target.abandon_partial_record();
    }
    target.flush();
    let tail_queue = {
        let mut inbox = shared.queue.lock().unwrap_or_else(PoisonError::into_inner);
        inbox.accepting = false;
        std::mem::take(&mut inbox.queue)
    };
    let tail_len = tail_queue.len();
    let tail_bytes: usize = tail_queue.iter().map(Vec::len).sum();
    let local_bytes: usize = local_queue.iter().map(Vec::len).sum();
    let retry_total_bytes: usize = retry_buf.iter().map(|r| r.bytes.len()).sum();
    let discarded_count = tail_len
        .saturating_add(local_queue.len())
        .saturating_add(retry_buf.len());
    let discarded_bytes = tail_bytes
        .saturating_add(local_bytes)
        .saturating_add(retry_total_bytes);
    {
        let mut status = shared.status.lock().unwrap_or_else(PoisonError::into_inner);
        if tail_len > 0 {
            shared.inbox_len.fetch_sub(tail_len, Ordering::SeqCst);
        }
        if discarded_count > 0 {
            shared.release_reservation(discarded_count, discarded_bytes);
            shared.record_drops(
                SecurityLogDropReason::Queue,
                u64::try_from(discarded_count).unwrap_or(u64::MAX),
            );
            status.shutdown_dropped = status.shutdown_dropped.saturating_add(discarded_count);
        }
        status.in_flight_count = 0;
        status.local_queue_len = 0;
        status.retry_len = 0;
        status.lifecycle = WorkerLifecycle::Exited;
    }
    shared.drained_cv.notify_all();
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    struct NoopTarget;
    impl SecurityLogTarget for NoopTarget {
        fn write_record(&mut self, _line: &[u8]) -> SecurityLogWriteOutcome {
            SecurityLogWriteOutcome::Written
        }
    }

    #[test]
    fn enqueue_returns_without_waiting_when_queue_lock_is_held()
    -> Result<(), Box<dyn std::error::Error>> {
        let tel = Arc::new(TelemetryRegistry::new());
        let handle = Arc::new(SecurityLogHandle::start(
            Box::new(NoopTarget),
            Some(Arc::clone(&tel)),
        )?);

        // Deliberately hold the queue lock while a producer thread attempts to enqueue.
        let guard = handle
            .shared
            .queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        let producer_handle = Arc::clone(&handle);
        let (done_tx, done_rx) = mpsc::sync_channel::<()>(1);
        let producer = thread::spawn(move || {
            let ev = SecurityEvent {
                ts: UNIX_EPOCH,
                request_id: "01JF0Z8Q3W6V7N2K4M5P8R9T0A",
                kind: SecurityEventKind::Rewrite,
                action: SecurityEventAction::Blocked,
                rule: "rewrite:lock-contention",
                variable: "path",
                site: "example.test",
                log_tag: None,
                client: "203.0.113.10",
                peer: "203.0.113.10",
                method: "GET",
                raw_path: "/locked",
                status: 403,
            };
            producer_handle.record_event(&ev);
            let _ = done_tx.send(());
        });

        // Producer MUST finish before the lock guard is released.
        done_rx
            .recv_timeout(Duration::from_secs(2))
            .map_err(|_| "producer blocked waiting on held queue lock")?;
        drop(guard);
        let _ = producer.join();

        assert_eq!(handle.dropped_count(SecurityLogDropReason::Queue), 1);
        assert_eq!(
            tel.security_log_dropped_count(SecurityLogDropReason::Queue),
            1
        );
        let report = handle.shutdown_and_flush(Duration::from_secs(2));
        assert_eq!(
            report,
            SecurityLogShutdownReport {
                drained: true,
                dropped: 0,
                in_flight: 0,
            }
        );
        Ok(())
    }

    struct RecordingTarget(Arc<Mutex<Vec<Vec<u8>>>>);
    impl SecurityLogTarget for RecordingTarget {
        fn write_record(&mut self, line: &[u8]) -> SecurityLogWriteOutcome {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(line.to_vec());
            SecurityLogWriteOutcome::Written
        }
    }

    fn unit_event<'a>(rule: &'a str, log_tag: Option<&'a str>) -> SecurityEvent<'a> {
        SecurityEvent {
            ts: UNIX_EPOCH,
            request_id: "01JF0Z8Q3W6V7N2K4M5P8R9T0A",
            kind: SecurityEventKind::Rewrite,
            action: SecurityEventAction::Blocked,
            rule,
            variable: "path",
            site: "example.test",
            log_tag,
            client: "203.0.113.10",
            peer: "203.0.113.10",
            method: "GET",
            raw_path: "/bounded",
            status: 403,
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn queue_reservation_enforces_4096_records_and_1_mib_across_inbox_swap()
    -> Result<(), Box<dyn std::error::Error>> {
        // 1. Default 4,096-record bound across the inbox swap (compact <=256 B records so the
        //    4,096-record bound is reached before the 1 MiB byte bound).
        let compact_ev = SecurityEvent {
            ts: UNIX_EPOCH,
            request_id: "01JF0Z8Q3W6V7N2K4M5P8R9T0A",
            kind: SecurityEventKind::Access,
            action: SecurityEventAction::Blocked,
            rule: "access",
            variable: "client-ip",
            site: "",
            log_tag: None,
            client: "",
            peer: "",
            method: "GET",
            raw_path: "/",
            status: 403,
        };
        let compact_len = encode_security_event_line(&compact_ev, MAX_SECURITY_LOG_LINE_BYTES)
            .ok_or("expected compact encoded line")?
            .len();
        assert!(
            compact_len * SECURITY_LOG_QUEUE_MAX_RECORDS <= SECURITY_LOG_QUEUE_MAX_BYTES,
            "compact event ({compact_len} B) must let 4,096 records fit within 1 MiB"
        );
        let written_recs = Arc::new(Mutex::new(Vec::new()));
        let tel_recs = Arc::new(TelemetryRegistry::new());
        let handle_recs = SecurityLogHandle::start(
            Box::new(RecordingTarget(Arc::clone(&written_recs))),
            Some(Arc::clone(&tel_recs)),
        )?;
        let gate_recs = PauseGate::new_paused();
        *handle_recs
            .shared
            .after_take_pause
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(&gate_recs));

        // Enqueue an initial seed record so the worker wakes, swaps the inbox out, and pauses
        // immediately after `take_inbox` while the inbox itself is empty.
        handle_recs.record_event(&compact_ev);
        assert!(
            gate_recs.wait_entered(Duration::from_secs(2)),
            "worker did not reach post-swap pause gate"
        );
        // Submit 4,200 more records while the worker is paused right after the swap.
        // Total admitted across the swapped batch + inbox MUST NOT exceed 4,096.
        let extra = 4_200_usize;
        for _ in 0..extra {
            handle_recs.record_event(&compact_ev);
        }
        assert_eq!(
            handle_recs.shared.reserved_records.load(Ordering::Acquire),
            SECURITY_LOG_QUEUE_MAX_RECORDS,
            "reservation total must stop at 4,096 records across the inbox swap"
        );
        let expected_drops = (1 + extra).saturating_sub(SECURITY_LOG_QUEUE_MAX_RECORDS) as u64;
        assert_eq!(
            handle_recs.dropped_count(SecurityLogDropReason::Queue),
            expected_drops
        );

        gate_recs.resume();
        assert!(handle_recs.flush(Duration::from_secs(5)));
        assert_eq!(
            written_recs
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .len(),
            SECURITY_LOG_QUEUE_MAX_RECORDS
        );
        assert_eq!(
            handle_recs.shared.reserved_records.load(Ordering::Acquire),
            0
        );
        assert_eq!(handle_recs.shared.reserved_bytes.load(Ordering::Acquire), 0);
        assert_eq!(
            handle_recs.shutdown_and_flush(Duration::from_secs(2)),
            SecurityLogShutdownReport {
                drained: true,
                dropped: 0,
                in_flight: 0,
            }
        );

        // 2. Default 1 MiB byte bound across the inbox swap using ~4 KiB encoded records.
        let big_tag = "t".repeat(3_900);
        let sample_line = encode_security_event_line(
            &unit_event("rewrite:byte-0000", Some(&big_tag)),
            MAX_SECURITY_LOG_LINE_BYTES,
        )
        .ok_or("expected encoded ~4 KiB line")?;
        let line_len = sample_line.len();
        assert!(line_len > 4_000 && line_len <= MAX_SECURITY_LOG_LINE_BYTES);
        let max_by_bytes = SECURITY_LOG_QUEUE_MAX_BYTES / line_len;
        assert!(max_by_bytes < SECURITY_LOG_QUEUE_MAX_RECORDS);

        let written_bytes = Arc::new(Mutex::new(Vec::new()));
        let tel_bytes = Arc::new(TelemetryRegistry::new());
        let handle_bytes = SecurityLogHandle::start(
            Box::new(RecordingTarget(Arc::clone(&written_bytes))),
            Some(Arc::clone(&tel_bytes)),
        )?;
        let gate_bytes = PauseGate::new_paused();
        *handle_bytes
            .shared
            .after_take_pause
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(&gate_bytes));

        handle_bytes.record_event(&unit_event("rewrite:byte-0000", Some(&big_tag)));
        assert!(
            gate_bytes.wait_entered(Duration::from_secs(2)),
            "worker did not reach post-swap pause gate for byte bound"
        );
        let total_to_send = max_by_bytes + 40;
        for idx in 1..total_to_send {
            let rule = format!("rewrite:byte-{idx:04}");
            handle_bytes.record_event(&unit_event(&rule, Some(&big_tag)));
        }
        let reserved_b = handle_bytes.shared.reserved_bytes.load(Ordering::Acquire);
        assert!(
            reserved_b <= SECURITY_LOG_QUEUE_MAX_BYTES,
            "reserved bytes {reserved_b} exceeded 1 MiB"
        );
        assert!(
            reserved_b.saturating_add(line_len) > SECURITY_LOG_QUEUE_MAX_BYTES,
            "expected byte reservation to saturate 1 MiB (reserved={reserved_b}, line_len={line_len})"
        );
        assert_eq!(
            handle_bytes.shared.reserved_records.load(Ordering::Acquire),
            max_by_bytes
        );

        gate_bytes.resume();
        assert!(handle_bytes.flush(Duration::from_secs(5)));
        assert_eq!(
            written_bytes
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .len(),
            max_by_bytes
        );
        assert_eq!(
            handle_bytes.dropped_count(SecurityLogDropReason::Queue),
            (total_to_send - max_by_bytes) as u64
        );
        assert_eq!(
            handle_bytes.shared.reserved_records.load(Ordering::Acquire),
            0
        );
        assert_eq!(
            handle_bytes.shared.reserved_bytes.load(Ordering::Acquire),
            0
        );
        assert_eq!(
            handle_bytes.shutdown_and_flush(Duration::from_secs(2)),
            SecurityLogShutdownReport {
                drained: true,
                dropped: 0,
                in_flight: 0,
            }
        );
        Ok(())
    }

    #[test]
    fn shutdown_pause_after_take_leaves_all_accounting_to_worker()
    -> Result<(), Box<dyn std::error::Error>> {
        // Worker pauses after taking 3 records while 2 newer records sit in the inbox.
        // `shutdown_and_flush` must never take from the inbox or count drops itself; the worker
        // discards and accounts all 5 records once upon seeing stop.
        let written = Arc::new(Mutex::new(Vec::new()));
        let tel = Arc::new(TelemetryRegistry::new());
        let handle = SecurityLogHandle::start(
            Box::new(RecordingTarget(Arc::clone(&written))),
            Some(Arc::clone(&tel)),
        )?;
        let gate = PauseGate::new_paused();
        *handle
            .shared
            .after_take_pause
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(&gate));

        {
            let mut inbox = handle
                .shared
                .queue
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for idx in 0..3 {
                let rule = format!("rewrite:taken-{idx}");
                let line = encode_security_event_line(
                    &unit_event(&rule, None),
                    MAX_SECURITY_LOG_LINE_BYTES,
                )
                .ok_or("expected encoded line")?;
                handle
                    .shared
                    .reserved_records
                    .fetch_add(1, Ordering::AcqRel);
                handle
                    .shared
                    .reserved_bytes
                    .fetch_add(line.len(), Ordering::AcqRel);
                inbox.queue.push_back(line);
                handle.shared.inbox_len.fetch_add(1, Ordering::SeqCst);
            }
        }
        handle.shared.unpark_worker();
        assert!(
            gate.wait_entered(Duration::from_secs(2)),
            "worker did not pause right after take_inbox"
        );

        // Enqueue 2 more records into the inbox while the worker is paused after take_inbox.
        handle.record_event(&unit_event("rewrite:inbox-0", None));
        handle.record_event(&unit_event("rewrite:inbox-1", None));

        // While the worker is still paused, shutdown returns the last published snapshot without
        // taking from the inbox or counting any drops itself.
        let first = handle.shutdown_and_flush(Duration::from_millis(20));
        assert_eq!(
            first,
            SecurityLogShutdownReport {
                drained: false,
                dropped: 0,
                in_flight: 0,
            }
        );
        assert_eq!(handle.dropped_count(SecurityLogDropReason::Queue), 0);
        assert_eq!(
            tel.security_log_dropped_count(SecurityLogDropReason::Queue),
            0
        );

        // Once the worker resumes, it sees stop, discards inbox + local once (5 total), and
        // publishes the final snapshot.
        gate.resume();
        let second = handle.shutdown_and_flush(Duration::from_secs(2));
        assert_eq!(
            second,
            SecurityLogShutdownReport {
                drained: false,
                dropped: 5,
                in_flight: 0,
            }
        );
        assert_eq!(handle.dropped_count(SecurityLogDropReason::Queue), 5);
        assert_eq!(
            tel.security_log_dropped_count(SecurityLogDropReason::Queue),
            5
        );
        assert!(
            written
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty()
        );
        assert_eq!(handle.shared.reserved_records.load(Ordering::Acquire), 0);
        assert_eq!(handle.shared.reserved_bytes.load(Ordering::Acquire), 0);
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn concurrent_shutdown_callers_at_stop_boundary_get_consistent_counts_once()
    -> Result<(), Box<dyn std::error::Error>> {
        // Run several iterations with two concurrent callers racing at the stop boundary while
        // records live in both the worker's taken batch (3) and the shared inbox (2).
        for _ in 0..8 {
            let written = Arc::new(Mutex::new(Vec::new()));
            let tel = Arc::new(TelemetryRegistry::new());
            let handle = Arc::new(SecurityLogHandle::start(
                Box::new(RecordingTarget(Arc::clone(&written))),
                Some(Arc::clone(&tel)),
            )?);
            let gate = PauseGate::new_paused();
            *handle
                .shared
                .after_take_pause
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(&gate));

            {
                let mut inbox = handle
                    .shared
                    .queue
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                for idx in 0..3 {
                    let rule = format!("rewrite:race-taken-{idx}");
                    let line = encode_security_event_line(
                        &unit_event(&rule, None),
                        MAX_SECURITY_LOG_LINE_BYTES,
                    )
                    .ok_or("expected encoded line")?;
                    handle
                        .shared
                        .reserved_records
                        .fetch_add(1, Ordering::AcqRel);
                    handle
                        .shared
                        .reserved_bytes
                        .fetch_add(line.len(), Ordering::AcqRel);
                    inbox.queue.push_back(line);
                    handle.shared.inbox_len.fetch_add(1, Ordering::SeqCst);
                }
            }
            handle.shared.unpark_worker();
            assert!(gate.wait_entered(Duration::from_secs(2)));

            // Place 2 more records in the inbox while the worker is paused after take_inbox.
            handle.record_event(&unit_event("rewrite:race-inbox-0", None));
            handle.record_event(&unit_event("rewrite:race-inbox-1", None));

            let start_barrier = Arc::new(std::sync::Barrier::new(3));
            let h_a = Arc::clone(&handle);
            let b_a = Arc::clone(&start_barrier);
            let caller_a = thread::spawn(move || {
                b_a.wait();
                h_a.shutdown_and_flush(Duration::from_millis(10))
            });
            let h_b = Arc::clone(&handle);
            let b_b = Arc::clone(&start_barrier);
            let caller_b = thread::spawn(move || {
                b_b.wait();
                h_b.shutdown_and_flush(Duration::from_secs(2))
            });

            start_barrier.wait();
            // Wait until the short-timeout caller escalates to `ForceStop`, then release the
            // worker right at the stop boundary so both callers wake from the worker's single
            // terminal snapshot publication.
            let wait_deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < wait_deadline {
                let lifecycle = handle
                    .shared
                    .status
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .lifecycle;
                if lifecycle == WorkerLifecycle::ForceStop {
                    break;
                }
                thread::sleep(Duration::from_millis(1));
            }
            gate.resume();

            let rep_a = caller_a.join().map_err(|_| "caller_a panicked")?;
            let rep_b = caller_b.join().map_err(|_| "caller_b panicked")?;
            let expected = SecurityLogShutdownReport {
                drained: false,
                dropped: 5,
                in_flight: 0,
            };
            // Neither caller may ever observe `drained: true` or a partial/double count.
            assert!(!rep_a.drained, "caller A must not report drained=true");
            assert!(!rep_b.drained, "caller B must not report drained=true");
            assert_eq!(rep_b, expected);
            assert!(
                rep_a == expected
                    || rep_a
                        == SecurityLogShutdownReport {
                            drained: false,
                            dropped: 0,
                            in_flight: 0,
                        },
                "caller A observed inconsistent snapshot: {rep_a:?}"
            );
            assert_eq!(handle.shutdown_and_flush(Duration::from_secs(2)), expected);
            assert_eq!(handle.dropped_count(SecurityLogDropReason::Queue), 5);
            assert_eq!(
                tel.security_log_dropped_count(SecurityLogDropReason::Queue),
                5
            );
            assert_eq!(handle.shared.reserved_records.load(Ordering::Acquire), 0);
            assert_eq!(handle.shared.reserved_bytes.load(Ordering::Acquire), 0);
        }
        Ok(())
    }

    #[test]
    fn zero_deadline_shutdown_with_blocked_write_does_not_wait_on_condvar()
    -> Result<(), Box<dyn std::error::Error>> {
        struct GatedWriteTarget {
            gate: Arc<PauseGate>,
            written: Arc<Mutex<Vec<Vec<u8>>>>,
        }

        impl SecurityLogTarget for GatedWriteTarget {
            fn write_record(&mut self, line: &[u8]) -> SecurityLogWriteOutcome {
                self.gate.pause_if_armed();
                self.written
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(line.to_vec());
                SecurityLogWriteOutcome::Written
            }
        }

        let gate = PauseGate::new_paused();
        let written = Arc::new(Mutex::new(Vec::new()));
        let tel = Arc::new(TelemetryRegistry::new());
        let handle = SecurityLogHandle::start(
            Box::new(GatedWriteTarget {
                gate: Arc::clone(&gate),
                written: Arc::clone(&written),
            }),
            Some(Arc::clone(&tel)),
        )?;

        handle.record_event(&unit_event("rewrite:zero-deadline-blocked", None));
        assert!(
            gate.wait_entered(Duration::from_secs(2)),
            "worker did not enter blocked write"
        );

        let report = handle.shutdown_and_flush(Duration::ZERO);
        assert_eq!(
            handle.shared.shutdown_cv_waits.load(Ordering::Relaxed),
            0,
            "zero-deadline shutdown must not enter any condvar wait"
        );
        assert_eq!(
            report,
            SecurityLogShutdownReport {
                drained: false,
                dropped: 0,
                in_flight: 1,
            }
        );
        assert_eq!(handle.dropped_count(SecurityLogDropReason::Queue), 0);
        assert_eq!(
            tel.security_log_dropped_count(SecurityLogDropReason::Queue),
            0
        );

        gate.resume();
        let final_report = handle.shutdown_and_flush(Duration::from_secs(2));
        assert_eq!(
            final_report,
            SecurityLogShutdownReport {
                drained: true,
                dropped: 0,
                in_flight: 0,
            }
        );
        assert_eq!(
            written.lock().unwrap_or_else(PoisonError::into_inner).len(),
            1
        );
        Ok(())
    }

    #[test]
    fn shutdown_returns_within_deadline_when_worker_tls_destructor_blocks()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::sync::atomic::AtomicBool;

        struct BlockingTlsDrop {
            entered_tx: Option<mpsc::SyncSender<()>>,
            release_rx: Option<mpsc::Receiver<()>>,
        }

        impl Drop for BlockingTlsDrop {
            fn drop(&mut self) {
                if let Some(tx) = self.entered_tx.take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = self.release_rx.take() {
                    let _ = rx.recv_timeout(Duration::from_secs(5));
                }
            }
        }

        thread_local! {
            static WORKER_TLS_GUARD: std::cell::RefCell<Option<BlockingTlsDrop>> =
                const { std::cell::RefCell::new(None) };
        }

        struct TlsInstallingTarget {
            entered_tx: Option<mpsc::SyncSender<()>>,
            release_rx: Option<mpsc::Receiver<()>>,
        }

        impl SecurityLogTarget for TlsInstallingTarget {
            fn write_record(&mut self, _line: &[u8]) -> SecurityLogWriteOutcome {
                if let (Some(tx), Some(rx)) = (self.entered_tx.take(), self.release_rx.take()) {
                    WORKER_TLS_GUARD.with(|cell| {
                        *cell.borrow_mut() = Some(BlockingTlsDrop {
                            entered_tx: Some(tx),
                            release_rx: Some(rx),
                        });
                    });
                }
                SecurityLogWriteOutcome::Written
            }
        }

        let (tls_entered_tx, tls_entered_rx) = mpsc::sync_channel::<()>(1);
        let (tls_release_tx, tls_release_rx) = mpsc::sync_channel::<()>(1);
        let handle = SecurityLogHandle::start(
            Box::new(TlsInstallingTarget {
                entered_tx: Some(tls_entered_tx),
                release_rx: Some(tls_release_rx),
            }),
            None,
        )?;

        handle.record_event(&unit_event("rewrite:tls-dtor", None));
        assert!(handle.flush(Duration::from_secs(2)));

        // Synchronize `shutdown_and_flush` right before it examines `self.worker`: wait until the
        // worker has exited its closure (`JoinHandle::is_finished() == true`) and is actively
        // blocked inside `BlockingTlsDrop::drop`. A conditional-join implementation
        // (`if handle.is_finished() { handle.join() }`) deterministically calls `join()` here and
        // blocks for the full 5 s TLS-destructor timeout, failing the deadline assertion below.
        let entered_before_cleanup = Arc::new(AtomicBool::new(false));
        let finished_before_cleanup = Arc::new(AtomicBool::new(false));
        let entered_flag = Arc::clone(&entered_before_cleanup);
        let finished_flag = Arc::clone(&finished_before_cleanup);
        *handle
            .shared
            .before_handle_cleanup
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Box::new(move |worker_mutex| {
            if tls_entered_rx.recv_timeout(Duration::from_secs(2)).is_ok() {
                entered_flag.store(true, Ordering::Release);
            }
            let finished = worker_mutex
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .as_ref()
                .is_some_and(JoinHandle::is_finished);
            finished_flag.store(finished, Ordering::Release);
        }));

        let timeout = Duration::from_millis(100);
        let start = Instant::now();
        let report = handle.shutdown_and_flush(timeout);
        let elapsed = start.elapsed();

        assert!(
            entered_before_cleanup.load(Ordering::Acquire),
            "worker must be inside the blocked TLS destructor before shutdown_and_flush examines the handle"
        );
        assert!(
            finished_before_cleanup.load(Ordering::Acquire),
            "JoinHandle::is_finished() must be true while the worker is blocked in the TLS destructor"
        );
        assert_eq!(
            report,
            SecurityLogShutdownReport {
                drained: true,
                dropped: 0,
                in_flight: 0,
            }
        );
        assert!(
            elapsed < timeout + Duration::from_millis(250),
            "shutdown_and_flush blocked past deadline on worker TLS destructor (elapsed={elapsed:?}, timeout={timeout:?})"
        );

        let _ = tls_release_tx.send(());
        Ok(())
    }
}
