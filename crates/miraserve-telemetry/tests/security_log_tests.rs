//! Unit tests for the dedicated security event log, JSON encoding, bounds, retry backoff,
//! rotation-failure handling, and Prometheus metrics.

use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, ThreadId};
use std::time::{Duration, UNIX_EPOCH};

use miraserve_telemetry::{
    DEFAULT_SECURITY_LOG_MAX_BYTES, MAX_SECURITY_EVENT_METHOD_BYTES, MAX_SECURITY_EVENT_PATH_BYTES,
    MAX_SECURITY_EVENT_RULE_BYTES, MAX_SECURITY_EVENT_SITE_BYTES,
    MAX_SECURITY_EVENT_VARIABLE_BYTES, MAX_SECURITY_LOG_LINE_BYTES, SECURITY_LOG_QUEUE_MAX_BYTES,
    SECURITY_LOG_QUEUE_MAX_RECORDS, SECURITY_LOG_RETRY_INITIAL_BACKOFF,
    SECURITY_LOG_RETRY_MAX_BACKOFF, SECURITY_LOG_RETRY_MAX_BYTES, SecurityEvent,
    SecurityEventAction, SecurityEventKind, SecurityLogBindError, SecurityLogDropReason,
    SecurityLogHandle, SecurityLogQueueConfig, SecurityLogShutdownReport, SecurityLogStartError,
    SecurityLogTarget, SecurityLogWriteOutcome, TelemetryRegistry, encode_security_event_line,
    format_header_variable, format_rfc3339_utc_micros, truncate_utf8_bytes,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn sample_event<'a>() -> SecurityEvent<'a> {
    SecurityEvent {
        ts: UNIX_EPOCH + Duration::from_secs(1_797_760_800), // 2026-12-20T10:00:00.000000Z
        request_id: "01JF0Z8Q3W6V7N2K4M5P8R9T0A",
        kind: SecurityEventKind::Rewrite,
        action: SecurityEventAction::Blocked,
        rule: "rewrite:badbot",
        variable: "header:User-Agent",
        site: "example.com",
        log_tag: Some("site42"),
        client: "203.0.113.7",
        peer: "203.0.113.7",
        method: "GET",
        raw_path: "/wp-login.php",
        status: 403,
    }
}

#[test]
fn default_constants_match_design() {
    assert_eq!(DEFAULT_SECURITY_LOG_MAX_BYTES, 64 * 1024 * 1024);
    assert_eq!(MAX_SECURITY_LOG_LINE_BYTES, 8 * 1024);
    assert_eq!(SECURITY_LOG_QUEUE_MAX_RECORDS, 4_096);
    assert_eq!(SECURITY_LOG_QUEUE_MAX_BYTES, 1024 * 1024);
    assert_eq!(SECURITY_LOG_RETRY_MAX_BYTES, 1024 * 1024);
    assert_eq!(
        SECURITY_LOG_RETRY_INITIAL_BACKOFF,
        Duration::from_millis(100)
    );
    assert_eq!(SECURITY_LOG_RETRY_MAX_BACKOFF, Duration::from_secs(5));
}

#[test]
fn rfc3339_utc_micros_formatting_covers_epoch_leap_days_and_micros() {
    assert_eq!(
        format_rfc3339_utc_micros(UNIX_EPOCH),
        "1970-01-01T00:00:00.000000Z"
    );
    // 2000-02-29T12:34:56.000789Z = 951827696s + 789us
    assert_eq!(
        format_rfc3339_utc_micros(UNIX_EPOCH + Duration::new(951_827_696, 789_000)),
        "2000-02-29T12:34:56.000789Z"
    );
    // 2024-02-29T23:59:59.999999Z = 1709251199s + 999999us
    assert_eq!(
        format_rfc3339_utc_micros(UNIX_EPOCH + Duration::new(1_709_251_199, 999_999_000)),
        "2024-02-29T23:59:59.999999Z"
    );
    // 2026-12-20T10:00:00.000000Z = 1797760800s
    assert_eq!(
        format_rfc3339_utc_micros(UNIX_EPOCH + Duration::from_secs(1_797_760_800)),
        "2026-12-20T10:00:00.000000Z"
    );
}

#[test]
fn encodes_json_fields_optional_log_tag_escaping_and_redaction() -> TestResult {
    let ev = sample_event();
    let line = encode_security_event_line(&ev, MAX_SECURITY_LOG_LINE_BYTES)
        .ok_or("expected encoded line")?;
    assert!(line.ends_with(b"\n"));
    let text = std::str::from_utf8(&line)?;
    assert_eq!(text.matches('\n').count(), 1);
    let val: serde_json::Value = serde_json::from_str(text)?;
    assert_eq!(
        val.get("ts").and_then(serde_json::Value::as_str),
        Some("2026-12-20T10:00:00.000000Z")
    );
    assert_eq!(
        val.get("request_id").and_then(serde_json::Value::as_str),
        Some("01JF0Z8Q3W6V7N2K4M5P8R9T0A")
    );
    assert_eq!(
        val.get("kind").and_then(serde_json::Value::as_str),
        Some("rewrite")
    );
    assert_eq!(
        val.get("action").and_then(serde_json::Value::as_str),
        Some("blocked")
    );
    assert_eq!(
        val.get("rule").and_then(serde_json::Value::as_str),
        Some("rewrite:badbot")
    );
    assert_eq!(
        val.get("variable").and_then(serde_json::Value::as_str),
        Some("header:user-agent")
    );
    assert_eq!(
        val.get("site").and_then(serde_json::Value::as_str),
        Some("example.com")
    );
    assert_eq!(
        val.get("log_tag").and_then(serde_json::Value::as_str),
        Some("site42")
    );
    assert_eq!(
        val.get("client").and_then(serde_json::Value::as_str),
        Some("203.0.113.7")
    );
    assert_eq!(
        val.get("peer").and_then(serde_json::Value::as_str),
        Some("203.0.113.7")
    );
    assert_eq!(
        val.get("method").and_then(serde_json::Value::as_str),
        Some("GET")
    );
    assert_eq!(
        val.get("path").and_then(serde_json::Value::as_str),
        Some("/wp-login.php")
    );
    assert!(val.get("path_truncated").is_none());
    assert_eq!(
        val.get("status").and_then(serde_json::Value::as_u64),
        Some(403)
    );

    // Omitted log_tag, empty site, escaped characters, and query secret redaction.
    let mut ev2 = sample_event();
    ev2.log_tag = None;
    ev2.site = "";
    ev2.client = "";
    ev2.action = SecurityEventAction::Detected;
    ev2.kind = SecurityEventKind::Preset;
    ev2.rule = "preset:dotfile\"\\\n";
    ev2.raw_path = "/a\"b\\c\r\n?token=secret123&ok=1";
    let line2 = encode_security_event_line(&ev2, MAX_SECURITY_LOG_LINE_BYTES)
        .ok_or("expected encoded line")?;
    let text2 = std::str::from_utf8(&line2)?;
    assert_eq!(text2.matches('\n').count(), 1);
    let val2: serde_json::Value = serde_json::from_str(text2)?;
    assert!(val2.get("log_tag").is_none());
    assert_eq!(
        val2.get("site").and_then(serde_json::Value::as_str),
        Some("")
    );
    assert_eq!(
        val2.get("client").and_then(serde_json::Value::as_str),
        Some("")
    );
    assert_eq!(
        val2.get("action").and_then(serde_json::Value::as_str),
        Some("detected")
    );
    assert_eq!(
        val2.get("rule").and_then(serde_json::Value::as_str),
        Some("preset:dotfile\"\\\n")
    );
    let path_str = val2
        .get("path")
        .and_then(serde_json::Value::as_str)
        .ok_or("path must be string")?;
    assert!(!path_str.contains("secret123"), "secret leaked: {path_str}");
    assert!(path_str.contains("token=[REDACTED]"));
    assert!(path_str.contains("ok=1"));
    assert!(!path_str.contains('\n'));
    Ok(())
}

#[test]
fn truncates_fields_on_utf8_boundaries_and_sets_path_truncated() -> TestResult {
    // Multibyte UTF-8 characters ('é' = 2 bytes, '€' = 3 bytes, '🦀' = 4 bytes) straddling caps.
    let (cut, was_cut) = truncate_utf8_bytes("aé", 2);
    assert_eq!(cut, "a");
    assert!(was_cut);
    let (exact, exact_cut) = truncate_utf8_bytes("aé", 3);
    assert_eq!(exact, "aé");
    assert!(!exact_cut);

    let long_rule = format!("{}{}", "r".repeat(MAX_SECURITY_EVENT_RULE_BYTES - 1), "é");
    let long_var = format!(
        "header:{}{}",
        "X".repeat(MAX_SECURITY_EVENT_VARIABLE_BYTES - 8),
        "€"
    );
    let long_site = format!("{}{}", "s".repeat(MAX_SECURITY_EVENT_SITE_BYTES - 1), "é");
    let long_method = format!("{}{}", "M".repeat(MAX_SECURITY_EVENT_METHOD_BYTES - 1), "é");
    let long_path = format!("/{}{}", "p".repeat(MAX_SECURITY_EVENT_PATH_BYTES - 2), "🦀");

    let ev = SecurityEvent {
        rule: &long_rule,
        variable: &long_var,
        site: &long_site,
        method: &long_method,
        raw_path: &long_path,
        ..sample_event()
    };
    let line = encode_security_event_line(&ev, MAX_SECURITY_LOG_LINE_BYTES)
        .ok_or("expected encoded line")?;
    let val: serde_json::Value = serde_json::from_slice(&line)?;
    assert_eq!(
        val.get("rule")
            .and_then(serde_json::Value::as_str)
            .map(str::len),
        Some(MAX_SECURITY_EVENT_RULE_BYTES - 1)
    );
    let var_s = val
        .get("variable")
        .and_then(serde_json::Value::as_str)
        .ok_or("missing variable")?;
    assert!(var_s.starts_with("header:xxx"));
    assert!(var_s.len() <= MAX_SECURITY_EVENT_VARIABLE_BYTES);
    assert_eq!(var_s.len(), MAX_SECURITY_EVENT_VARIABLE_BYTES - 1);
    assert_eq!(
        val.get("site")
            .and_then(serde_json::Value::as_str)
            .map(str::len),
        Some(MAX_SECURITY_EVENT_SITE_BYTES - 1)
    );
    assert_eq!(
        val.get("method")
            .and_then(serde_json::Value::as_str)
            .map(str::len),
        Some(MAX_SECURITY_EVENT_METHOD_BYTES - 1)
    );
    assert_eq!(
        val.get("path")
            .and_then(serde_json::Value::as_str)
            .map(str::len),
        Some(MAX_SECURITY_EVENT_PATH_BYTES - 1)
    );
    assert_eq!(
        val.get("path_truncated")
            .and_then(serde_json::Value::as_bool),
        Some(true)
    );

    // Exact 512-byte path must NOT set path_truncated.
    let exact_path = format!("/{}", "a".repeat(MAX_SECURITY_EVENT_PATH_BYTES - 1));
    assert_eq!(exact_path.len(), MAX_SECURITY_EVENT_PATH_BYTES);
    let ev_exact = SecurityEvent {
        raw_path: &exact_path,
        ..sample_event()
    };
    let line_exact = encode_security_event_line(&ev_exact, MAX_SECURITY_LOG_LINE_BYTES)
        .ok_or("expected encoded line")?;
    let val_exact: serde_json::Value = serde_json::from_slice(&line_exact)?;
    assert!(val_exact.get("path_truncated").is_none());
    assert_eq!(
        val_exact
            .get("path")
            .and_then(serde_json::Value::as_str)
            .map(str::len),
        Some(MAX_SECURITY_EVENT_PATH_BYTES)
    );

    // Header variable helper lowercases and truncates to 64 bytes.
    let hdr = format_header_variable(&"X".repeat(80));
    assert_eq!(hdr.len(), MAX_SECURITY_EVENT_VARIABLE_BYTES);
    assert!(hdr.starts_with("header:xxx"));
    Ok(())
}

struct MockTargetState {
    written: Mutex<Vec<Vec<u8>>>,
    writer_threads: Mutex<Vec<ThreadId>>,
    fail_writes: AtomicBool,
    fail_rotation: AtomicBool,
    write_attempts: AtomicUsize,
    block_gate: Mutex<(bool, usize)>,
    block_cv: Condvar,
}

impl MockTargetState {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            written: Mutex::new(Vec::new()),
            writer_threads: Mutex::new(Vec::new()),
            fail_writes: AtomicBool::new(false),
            fail_rotation: AtomicBool::new(false),
            write_attempts: AtomicUsize::new(0),
            block_gate: Mutex::new((false, 0)),
            block_cv: Condvar::new(),
        })
    }

    fn pause_writes(&self) {
        let mut g = self
            .block_gate
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        g.0 = true;
    }

    fn wait_until_paused(&self) {
        let mut g = self
            .block_gate
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        while g.1 == 0 {
            g = self
                .block_cv
                .wait(g)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    fn resume_writes(&self) {
        let mut g = self
            .block_gate
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        g.0 = false;
        self.block_cv.notify_all();
    }
}

struct MockTarget {
    state: Arc<MockTargetState>,
}

impl SecurityLogTarget for MockTarget {
    fn write_record(&mut self, line: &[u8]) -> SecurityLogWriteOutcome {
        {
            let mut g = self
                .state
                .block_gate
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if g.0 {
                g.1 = g.1.saturating_add(1);
                self.state.block_cv.notify_all();
            }
            while g.0 {
                g = self
                    .state
                    .block_cv
                    .wait(g)
                    .unwrap_or_else(PoisonError::into_inner);
            }
        }
        self.state.write_attempts.fetch_add(1, Ordering::SeqCst);
        self.state
            .writer_threads
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(thread::current().id());
        if self.state.fail_rotation.load(Ordering::SeqCst) {
            return SecurityLogWriteOutcome::RotationFailed(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "simulated rotation failure",
            ));
        }
        if self.state.fail_writes.load(Ordering::SeqCst) {
            return SecurityLogWriteOutcome::WriteFailed {
                bytes_written: 0,
                error: io::Error::other("simulated disk write failure"),
            };
        }
        self.state
            .written
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(line.to_vec());
        SecurityLogWriteOutcome::Written
    }
}

#[test]
fn oversized_record_is_dropped_and_counted_and_worker_runs_off_request_thread() -> TestResult {
    let tel = Arc::new(TelemetryRegistry::new());
    let state = MockTargetState::new();
    let handle = SecurityLogHandle::start(
        Box::new(MockTarget {
            state: Arc::clone(&state),
        }),
        Some(Arc::clone(&tel)),
    )?;

    let caller_tid = thread::current().id();
    let normal = sample_event();
    handle.record_event(&normal);

    // Construct an event whose encoded JSON exceeds the 8 KiB cap after field truncation.
    let huge_tag = "t".repeat(MAX_SECURITY_LOG_LINE_BYTES);
    let oversized = SecurityEvent {
        log_tag: Some(&huge_tag),
        ..sample_event()
    };
    handle.record_event(&oversized);

    assert!(handle.flush(Duration::from_secs(2)));
    assert_eq!(handle.dropped_count(SecurityLogDropReason::Oversized), 1);
    assert_eq!(
        tel.security_log_dropped_count(SecurityLogDropReason::Oversized),
        1
    );
    assert_eq!(
        tel.security_event_count(SecurityEventKind::Rewrite, SecurityEventAction::Blocked),
        2
    );

    let written = state.written.lock().unwrap_or_else(PoisonError::into_inner);
    assert_eq!(written.len(), 1);
    let tids = state
        .writer_threads
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    assert_eq!(tids.len(), 1);
    assert_ne!(
        tids.first().copied(),
        Some(caller_tid),
        "security log must never drain on request thread"
    );

    let prom = tel.render_prometheus();
    assert!(prom.contains(r#"miraserve_security_events_total{kind="rewrite",action="blocked"} 2"#));
    assert!(prom.contains(r#"miraserve_security_log_dropped_total{reason="oversized"} 1"#));
    assert!(prom.contains(r#"miraserve_security_log_dropped_total{reason="queue"} 0"#));
    assert!(prom.contains(r#"miraserve_security_log_dropped_total{reason="retry"} 0"#));
    assert!(prom.contains(r#"miraserve_security_log_dropped_total{reason="rotation"} 0"#));
    Ok(())
}

#[test]
fn queue_bounds_drop_newest_by_record_count_and_byte_limit() -> TestResult {
    let tel = Arc::new(TelemetryRegistry::new());
    let state = MockTargetState::new();
    state.pause_writes();
    let cfg = SecurityLogQueueConfig {
        queue_max_records: 3,
        queue_max_bytes: 1024 * 1024,
        ..SecurityLogQueueConfig::default()
    };
    let handle = SecurityLogHandle::start_with_config(
        Box::new(MockTarget {
            state: Arc::clone(&state),
        }),
        Some(Arc::clone(&tel)),
        cfg,
    )?;

    // Record 0 is in flight on `block_gate` and holds 1 of the 3 reservations, leaving room for 2
    // more records (1, 2); records 3, 4, and 5 exceed `queue_max_records = 3` and are dropped.
    let mut ev0 = sample_event();
    ev0.rule = "rewrite:r0";
    handle.record_event(&ev0);
    state.wait_until_paused();

    for idx in 1..=5 {
        let rule = format!("rewrite:r{idx}");
        let ev = SecurityEvent {
            rule: &rule,
            ..sample_event()
        };
        handle.record_event(&ev);
    }

    state.resume_writes();
    assert!(handle.flush(Duration::from_secs(2)));

    let written = state.written.lock().unwrap_or_else(PoisonError::into_inner);
    let rules: Vec<String> = written
        .iter()
        .filter_map(|line| serde_json::from_slice::<serde_json::Value>(line).ok())
        .filter_map(|v| {
            v.get("rule")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        })
        .collect();
    assert_eq!(rules, vec!["rewrite:r0", "rewrite:r1", "rewrite:r2"]);
    assert_eq!(
        tel.security_log_dropped_count(SecurityLogDropReason::Queue),
        3
    );

    // Also verify byte-limit drop-newest enforcement (in-flight record still holds its bytes).
    let one_line = encode_security_event_line(&sample_event(), MAX_SECURITY_LOG_LINE_BYTES)
        .ok_or("expected encoded line")?;
    let tel_bytes = Arc::new(TelemetryRegistry::new());
    let state_bytes = MockTargetState::new();
    state_bytes.pause_writes();
    let cfg_bytes = SecurityLogQueueConfig {
        queue_max_records: 100,
        queue_max_bytes: one_line.len() * 2 + 10,
        ..SecurityLogQueueConfig::default()
    };
    let handle_bytes = SecurityLogHandle::start_with_config(
        Box::new(MockTarget {
            state: Arc::clone(&state_bytes),
        }),
        Some(Arc::clone(&tel_bytes)),
        cfg_bytes,
    )?;
    let mut b0 = sample_event();
    b0.rule = "rewrite:b0";
    handle_bytes.record_event(&b0);
    state_bytes.wait_until_paused();
    for idx in 1..=4 {
        let rule = format!("rewrite:b{idx}");
        let ev = SecurityEvent {
            rule: &rule,
            ..sample_event()
        };
        handle_bytes.record_event(&ev);
    }
    state_bytes.resume_writes();
    assert!(handle_bytes.flush(Duration::from_secs(2)));
    assert_eq!(
        tel_bytes.security_log_dropped_count(SecurityLogDropReason::Queue),
        3
    );
    let rules_bytes: Vec<String> = state_bytes
        .written
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .filter_map(|line| serde_json::from_slice::<serde_json::Value>(line).ok())
        .filter_map(|v| {
            v.get("rule")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        })
        .collect();
    assert_eq!(rules_bytes, vec!["rewrite:b0", "rewrite:b1"]);
    Ok(())
}

#[test]
fn retry_buffer_drops_newest_when_full_and_recovers_after_backoff() -> TestResult {
    let tel = Arc::new(TelemetryRegistry::new());
    let state = MockTargetState::new();
    state.fail_writes.store(true, Ordering::SeqCst);

    // Measure encoded size of one sample event so we size retry_max_bytes for exactly 2 records.
    let one_line = encode_security_event_line(&sample_event(), MAX_SECURITY_LOG_LINE_BYTES)
        .ok_or("expected encoded line")?;
    let cfg = SecurityLogQueueConfig {
        retry_max_bytes: one_line.len() * 2 + 10,
        retry_initial_backoff: Duration::from_millis(30),
        retry_max_backoff: Duration::from_millis(120),
        ..SecurityLogQueueConfig::default()
    };
    let handle = SecurityLogHandle::start_with_config(
        Box::new(MockTarget {
            state: Arc::clone(&state),
        }),
        Some(Arc::clone(&tel)),
        cfg,
    )?;

    // Send 4 records while writes are failing: r0 fails write and enters retry_buf; r1 fits in
    // retry_buf; r2 and r3 overflow retry_buf and are dropped newest under reason="retry".
    for idx in 0..4 {
        let rule = format!("rewrite:m{idx}");
        let ev = SecurityEvent {
            rule: &rule,
            ..sample_event()
        };
        handle.record_event(&ev);
    }

    // Wait for main queue to drain into retry_buf.
    assert!(handle.wait_queue_drained(Duration::from_secs(2)));
    assert_eq!(
        tel.security_log_dropped_count(SecurityLogDropReason::Retry),
        2
    );

    // Allow writes to succeed again; backoff timer fires and flushes r0 and r1 in FIFO order.
    state.fail_writes.store(false, Ordering::SeqCst);
    assert!(handle.flush(Duration::from_secs(2)));

    let written = state.written.lock().unwrap_or_else(PoisonError::into_inner);
    let rules: Vec<String> = written
        .iter()
        .filter_map(|line| serde_json::from_slice::<serde_json::Value>(line).ok())
        .filter_map(|v| {
            v.get("rule")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        })
        .collect();
    assert_eq!(rules, vec!["rewrite:m0", "rewrite:m1"]);
    Ok(())
}

#[test]
fn rotation_failure_drops_records_and_resumes_when_rotation_succeeds() -> TestResult {
    let tel = Arc::new(TelemetryRegistry::new());
    let state = MockTargetState::new();
    state.fail_rotation.store(true, Ordering::SeqCst);

    let handle = SecurityLogHandle::start(
        Box::new(MockTarget {
            state: Arc::clone(&state),
        }),
        Some(Arc::clone(&tel)),
    )?;

    for idx in 0..3 {
        let rule = format!("rewrite:drop{idx}");
        let ev = SecurityEvent {
            rule: &rule,
            ..sample_event()
        };
        handle.record_event(&ev);
    }
    assert!(handle.flush(Duration::from_secs(2)));
    assert_eq!(
        tel.security_log_dropped_count(SecurityLogDropReason::Rotation),
        3
    );
    assert_eq!(
        state
            .written
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len(),
        0
    );

    // Rotation recovers -> subsequent records are written cleanly.
    state.fail_rotation.store(false, Ordering::SeqCst);
    let recovered = SecurityEvent {
        rule: "rewrite:after",
        ..sample_event()
    };
    handle.record_event(&recovered);
    assert!(handle.flush(Duration::from_secs(2)));
    assert_eq!(
        tel.security_log_dropped_count(SecurityLogDropReason::Rotation),
        3
    );
    let written = state.written.lock().unwrap_or_else(PoisonError::into_inner);
    assert_eq!(written.len(), 1);
    let val: serde_json::Value = serde_json::from_slice(written.first().ok_or("missing record")?)?;
    assert_eq!(
        val.get("rule").and_then(serde_json::Value::as_str),
        Some("rewrite:after")
    );
    Ok(())
}

#[test]
fn prometheus_security_log_metrics_are_absent_until_handle_attached() -> TestResult {
    let tel = Arc::new(TelemetryRegistry::new());
    let before = tel.render_prometheus();
    assert!(!tel.security_log_metrics_enabled());
    assert!(
        !before.contains("miraserve_security_events_total"),
        "miraserve_security_events_total must be absent without --security-log:\n{before}"
    );
    assert!(
        !before.contains("miraserve_security_log_dropped_total"),
        "miraserve_security_log_dropped_total must be absent without --security-log:\n{before}"
    );

    // Attaching a security-log handle enables both metric families with zero-valued series.
    let state = MockTargetState::new();
    let handle = SecurityLogHandle::start(
        Box::new(MockTarget {
            state: Arc::clone(&state),
        }),
        None,
    )?;
    handle.bind_telemetry(Arc::clone(&tel))?;
    assert!(tel.security_log_metrics_enabled());

    let after = tel.render_prometheus();
    assert!(after.contains("# TYPE miraserve_security_events_total counter"));
    assert!(after.contains("# TYPE miraserve_security_log_dropped_total counter"));
    for kind in SecurityEventKind::ALL {
        for action in SecurityEventAction::ALL {
            let expected = format!(
                "miraserve_security_events_total{{kind=\"{}\",action=\"{}\"}} 0",
                kind.as_str(),
                action.as_str()
            );
            assert!(
                after.contains(&expected),
                "missing zero-valued series {expected}:\n{after}"
            );
        }
    }
    for reason in SecurityLogDropReason::ALL {
        let expected = format!(
            "miraserve_security_log_dropped_total{{reason=\"{}\"}} 0",
            reason.as_str()
        );
        assert!(
            after.contains(&expected),
            "missing zero-valued series {expected}:\n{after}"
        );
    }
    assert_eq!(
        handle.shutdown_and_flush(Duration::from_secs(2)),
        SecurityLogShutdownReport {
            drained: true,
            dropped: 0,
            in_flight: 0,
        }
    );
    Ok(())
}

struct PartialStreamTarget {
    stream: Arc<Mutex<Vec<u8>>>,
    partial_once: bool,
    fail_continuations_remaining: usize,
    abandoned: Arc<AtomicUsize>,
    continuations_called: Arc<AtomicUsize>,
}

impl SecurityLogTarget for PartialStreamTarget {
    fn write_record(&mut self, line: &[u8]) -> SecurityLogWriteOutcome {
        if self.partial_once {
            self.partial_once = false;
            let prefix_len = 24.min(line.len().saturating_sub(1));
            self.stream
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(line.get(..prefix_len).unwrap_or(&[]));
            return SecurityLogWriteOutcome::WriteFailed {
                bytes_written: prefix_len,
                error: io::Error::other("simulated partial write error"),
            };
        }
        self.stream
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(line);
        SecurityLogWriteOutcome::Written
    }

    fn write_continuation(&mut self, remaining: &[u8]) -> SecurityLogWriteOutcome {
        self.continuations_called.fetch_add(1, Ordering::SeqCst);
        if self.fail_continuations_remaining > 0 {
            self.fail_continuations_remaining -= 1;
            let chunk = 16.min(remaining.len().saturating_sub(1));
            self.stream
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(remaining.get(..chunk).unwrap_or(&[]));
            return SecurityLogWriteOutcome::WriteFailed {
                bytes_written: chunk,
                error: io::Error::other("simulated second partial write error"),
            };
        }
        self.stream
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(remaining);
        SecurityLogWriteOutcome::Written
    }

    fn abandon_partial_record(&mut self) {
        self.abandoned.fetch_add(1, Ordering::SeqCst);
        let mut buf = self.stream.lock().unwrap_or_else(PoisonError::into_inner);
        let repaired = buf
            .iter()
            .rposition(|&b| b == b'\n')
            .map_or(0, |idx| idx.saturating_add(1));
        buf.truncate(repaired);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn partial_write_resumes_from_offset_without_truncation_and_abandons_when_unretainable()
-> TestResult {
    // 1. Normal partial write (including a second partial continuation) completes the exact JSON
    //    line before subsequent records are written.
    let stream = Arc::new(Mutex::new(Vec::new()));
    let abandoned = Arc::new(AtomicUsize::new(0));
    let continuations = Arc::new(AtomicUsize::new(0));
    let cfg = SecurityLogQueueConfig {
        retry_initial_backoff: Duration::from_millis(15),
        retry_max_backoff: Duration::from_millis(60),
        ..SecurityLogQueueConfig::default()
    };
    let handle = SecurityLogHandle::start_with_config(
        Box::new(PartialStreamTarget {
            stream: Arc::clone(&stream),
            partial_once: true,
            fail_continuations_remaining: 1,
            abandoned: Arc::clone(&abandoned),
            continuations_called: Arc::clone(&continuations),
        }),
        None,
        cfg,
    )?;

    let ev1 = SecurityEvent {
        rule: "rewrite:partial-one",
        ..sample_event()
    };
    let ev2 = SecurityEvent {
        rule: "rewrite:partial-two",
        ..sample_event()
    };
    handle.record_event(&ev1);
    handle.record_event(&ev2);
    assert!(handle.flush(Duration::from_secs(2)));
    assert_eq!(
        handle.shutdown_and_flush(Duration::from_secs(2)),
        SecurityLogShutdownReport {
            drained: true,
            dropped: 0,
            in_flight: 0,
        }
    );
    assert!(continuations.load(Ordering::SeqCst) >= 2);
    assert_eq!(abandoned.load(Ordering::SeqCst), 0);

    let text = String::from_utf8(
        stream
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone(),
    )?;
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "expected 2 complete JSON lines:\n{text}");
    let parsed: Vec<serde_json::Value> = lines
        .iter()
        .map(|l| serde_json::from_str(l))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(
        parsed
            .first()
            .and_then(|v| v.get("rule"))
            .and_then(serde_json::Value::as_str),
        Some("rewrite:partial-one")
    );
    assert_eq!(
        parsed
            .get(1)
            .and_then(|v| v.get("rule"))
            .and_then(serde_json::Value::as_str),
        Some("rewrite:partial-two")
    );

    // 2. When the retry buffer cannot hold the partially written record at all, it is dropped
    //    under reason="retry", `abandon_partial_record` truncates the partial prefix away, and the
    //    next record leaves only valid JSON lines.
    let stream2 = Arc::new(Mutex::new(Vec::new()));
    let abandoned2 = Arc::new(AtomicUsize::new(0));
    let continuations2 = Arc::new(AtomicUsize::new(0));
    let tel2 = Arc::new(TelemetryRegistry::new());
    let tiny_retry_cfg = SecurityLogQueueConfig {
        retry_max_bytes: 16,
        retry_initial_backoff: Duration::from_millis(15),
        retry_max_backoff: Duration::from_millis(60),
        ..SecurityLogQueueConfig::default()
    };
    let handle2 = SecurityLogHandle::start_with_config(
        Box::new(PartialStreamTarget {
            stream: Arc::clone(&stream2),
            partial_once: true,
            fail_continuations_remaining: 0,
            abandoned: Arc::clone(&abandoned2),
            continuations_called: Arc::clone(&continuations2),
        }),
        Some(Arc::clone(&tel2)),
        tiny_retry_cfg,
    )?;
    handle2.record_event(&ev1);
    assert!(handle2.wait_queue_drained(Duration::from_secs(2)));
    assert_eq!(abandoned2.load(Ordering::SeqCst), 1);
    assert_eq!(
        tel2.security_log_dropped_count(SecurityLogDropReason::Retry),
        1
    );
    // Wait for backoff to expire, then send ev2 and assert EVERY line parses as valid JSON.
    thread::sleep(Duration::from_millis(40));
    handle2.record_event(&ev2);
    assert!(handle2.flush(Duration::from_secs(2)));
    let text2 = String::from_utf8(
        stream2
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone(),
    )?;
    let lines2: Vec<&str> = text2.lines().collect();
    assert_eq!(lines2.len(), 1, "expected only valid JSON line:\n{text2}");
    let parsed_last: serde_json::Value =
        serde_json::from_str(lines2.first().ok_or("missing recovered line")?)?;
    assert_eq!(
        parsed_last.get("rule").and_then(serde_json::Value::as_str),
        Some("rewrite:partial-two")
    );
    Ok(())
}

#[test]
fn shutdown_with_persistently_failing_target_counts_and_reports_undrained_records() -> TestResult {
    let tel = Arc::new(TelemetryRegistry::new());
    let state = MockTargetState::new();
    state.fail_writes.store(true, Ordering::SeqCst);

    let cfg = SecurityLogQueueConfig {
        retry_initial_backoff: Duration::from_millis(40),
        retry_max_backoff: Duration::from_millis(80),
        ..SecurityLogQueueConfig::default()
    };
    let handle = SecurityLogHandle::start_with_config(
        Box::new(MockTarget {
            state: Arc::clone(&state),
        }),
        Some(Arc::clone(&tel)),
        cfg,
    )?;

    for idx in 0..4 {
        let rule = format!("rewrite:stuck-{idx}");
        let ev = SecurityEvent {
            rule: &rule,
            ..sample_event()
        };
        handle.record_event(&ev);
    }
    assert!(handle.wait_queue_drained(Duration::from_secs(2)));

    let report = handle.shutdown_and_flush(Duration::from_millis(180));
    assert_eq!(
        report,
        SecurityLogShutdownReport {
            drained: false,
            dropped: 4,
            in_flight: 0,
        }
    );
    assert_eq!(handle.dropped_count(SecurityLogDropReason::Queue), 4);
    assert_eq!(
        tel.security_log_dropped_count(SecurityLogDropReason::Queue),
        4
    );
    // Repeated shutdown call returns the same report without double-counting.
    let second = handle.shutdown_and_flush(Duration::from_millis(50));
    assert_eq!(second, report);
    assert_eq!(handle.dropped_count(SecurityLogDropReason::Queue), 4);
    Ok(())
}

#[test]
fn shutdown_with_in_flight_write_past_deadline_returns_without_extra_grace() -> TestResult {
    let tel = Arc::new(TelemetryRegistry::new());
    let state = MockTargetState::new();
    state.pause_writes();

    let handle = SecurityLogHandle::start(
        Box::new(MockTarget {
            state: Arc::clone(&state),
        }),
        Some(Arc::clone(&tel)),
    )?;

    let ev = SecurityEvent {
        rule: "rewrite:slow-write",
        ..sample_event()
    };
    handle.record_event(&ev);
    state.wait_until_paused();

    // Zero-timeout deadline returns the published snapshot with the blocked write reported as
    // `in_flight` and no drops counted by `shutdown_and_flush`.
    let report = handle.shutdown_and_flush(Duration::ZERO);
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

    // The blocked write now completes successfully; the worker finishes cleanly with 0 drops.
    state.resume_writes();
    let final_report = handle.shutdown_and_flush(Duration::from_secs(2));
    assert_eq!(
        final_report,
        SecurityLogShutdownReport {
            drained: true,
            dropped: 0,
            in_flight: 0,
        }
    );
    assert_eq!(handle.dropped_count(SecurityLogDropReason::Queue), 0);
    assert_eq!(
        tel.security_log_dropped_count(SecurityLogDropReason::Queue),
        0
    );
    let written = state.written.lock().unwrap_or_else(PoisonError::into_inner);
    assert_eq!(written.len(), 1);
    let parsed: serde_json::Value =
        serde_json::from_slice(written.first().ok_or("missing record")?)?;
    assert_eq!(
        parsed.get("rule").and_then(serde_json::Value::as_str),
        Some("rewrite:slow-write")
    );
    Ok(())
}

#[test]
fn shutdown_returns_within_deadline_when_target_drop_blocks() -> TestResult {
    struct BlockingDropTarget {
        drop_entered_tx: Option<std::sync::mpsc::SyncSender<()>>,
        drop_release_rx: Option<std::sync::mpsc::Receiver<()>>,
    }

    impl SecurityLogTarget for BlockingDropTarget {
        fn write_record(&mut self, _line: &[u8]) -> SecurityLogWriteOutcome {
            SecurityLogWriteOutcome::Written
        }
    }

    impl Drop for BlockingDropTarget {
        fn drop(&mut self) {
            if let Some(tx) = self.drop_entered_tx.take() {
                let _ = tx.send(());
            }
            if let Some(rx) = self.drop_release_rx.take() {
                let _ = rx.recv_timeout(Duration::from_secs(10));
            }
        }
    }

    let (drop_entered_tx, drop_entered_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let (drop_release_tx, drop_release_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let handle = SecurityLogHandle::start(
        Box::new(BlockingDropTarget {
            drop_entered_tx: Some(drop_entered_tx),
            drop_release_rx: Some(drop_release_rx),
        }),
        None,
    )?;

    handle.record_event(&sample_event());
    assert!(handle.flush(Duration::from_secs(2)));

    let timeout = Duration::from_millis(100);
    let start = std::time::Instant::now();
    let report = handle.shutdown_and_flush(timeout);
    let elapsed = start.elapsed();

    // Confirm the worker reached `BlockingDropTarget::drop` and stayed blocked there while
    // `shutdown_and_flush` returned the published `Exited` snapshot without blocking on `join()`.
    drop_entered_rx
        .recv_timeout(Duration::from_secs(2))
        .map_err(|err| format!("worker never entered target Drop: {err}"))?;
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
        "shutdown_and_flush blocked past deadline on target Drop (elapsed={elapsed:?}, timeout={timeout:?})"
    );

    let _ = drop_release_tx.send(());
    Ok(())
}

#[test]
fn telemetry_metrics_stay_disabled_on_start_failure_and_second_registry_bind_errors() -> TestResult
{
    // 1. Worker init failure must NOT enable security-log metric families on the passed registry.
    let failed_tel = Arc::new(TelemetryRegistry::new());
    let state = MockTargetState::new();
    let err = SecurityLogHandle::start_with_thread_hook(
        Box::new(MockTarget {
            state: Arc::clone(&state),
        }),
        Some(Arc::clone(&failed_tel)),
        Some(Box::new(|| Err("simulated init failure".to_owned()))),
    )
    .err()
    .ok_or("failing thread-start hook must return error")?;
    assert!(matches!(err, SecurityLogStartError::ThreadInit(_)));
    assert!(
        !failed_tel.security_log_metrics_enabled(),
        "failed worker startup must not enable security-log metrics"
    );
    let failed_prom = failed_tel.render_prometheus();
    assert!(!failed_prom.contains("miraserve_security_events_total"));
    assert!(!failed_prom.contains("miraserve_security_log_dropped_total"));

    // 2. Binding to registry A succeeds and enables A; binding to a second different registry B
    //    returns an error and leaves both registries unchanged (B stays disabled; A keeps events).
    let tel_a = Arc::new(TelemetryRegistry::new());
    let tel_b = Arc::new(TelemetryRegistry::new());
    let handle = SecurityLogHandle::start(
        Box::new(MockTarget {
            state: Arc::clone(&state),
        }),
        None,
    )?;
    assert!(!tel_a.security_log_metrics_enabled());
    assert!(!tel_b.security_log_metrics_enabled());

    assert_eq!(handle.bind_telemetry(Arc::clone(&tel_a)), Ok(()));
    assert!(tel_a.security_log_metrics_enabled());
    // Re-binding the exact same registry is idempotent.
    assert_eq!(handle.bind_telemetry(Arc::clone(&tel_a)), Ok(()));

    // Binding a different registry returns an error and does not expose metrics on B.
    assert_eq!(
        handle.bind_telemetry(Arc::clone(&tel_b)),
        Err(SecurityLogBindError)
    );
    assert!(
        !tel_b.security_log_metrics_enabled(),
        "rejected second registry must remain disabled"
    );
    let prom_b = tel_b.render_prometheus();
    assert!(!prom_b.contains("miraserve_security_events_total"));
    assert!(!prom_b.contains("miraserve_security_log_dropped_total"));

    // Events still increment registry A and never touch registry B.
    handle.record_event(&sample_event());
    assert!(handle.flush(Duration::from_secs(2)));
    assert_eq!(
        tel_a.security_event_count(SecurityEventKind::Rewrite, SecurityEventAction::Blocked),
        1
    );
    assert_eq!(
        tel_b.security_event_count(SecurityEventKind::Rewrite, SecurityEventAction::Blocked),
        0
    );
    assert_eq!(
        handle.shutdown_and_flush(Duration::from_secs(2)),
        SecurityLogShutdownReport {
            drained: true,
            dropped: 0,
            in_flight: 0,
        }
    );
    Ok(())
}

#[test]
fn thread_start_hook_reports_result_synchronously_without_aborting() -> TestResult {
    let state = MockTargetState::new();
    let err = SecurityLogHandle::start_with_thread_hook(
        Box::new(MockTarget {
            state: Arc::clone(&state),
        }),
        None,
        Some(Box::new(|| {
            Err("simulated Landlock failure on writer thread".to_owned())
        })),
    )
    .err()
    .ok_or("failing thread-start hook must fail startup")?;
    assert!(
        matches!(err, SecurityLogStartError::ThreadInit(ref msg) if msg.contains("simulated Landlock failure")),
        "unexpected error: {err:?}"
    );

    let hook_ran = Arc::new(AtomicBool::new(false));
    let hook_ran_bg = Arc::clone(&hook_ran);
    let handle = SecurityLogHandle::start_with_thread_hook(
        Box::new(MockTarget {
            state: Arc::clone(&state),
        }),
        None,
        Some(Box::new(move || {
            hook_ran_bg.store(true, Ordering::SeqCst);
            Ok(())
        })),
    )?;
    assert!(
        hook_ran.load(Ordering::SeqCst),
        "start_with_thread_hook must wait for hook completion before returning"
    );
    assert_eq!(
        handle.shutdown_and_flush(Duration::from_secs(2)),
        SecurityLogShutdownReport {
            drained: true,
            dropped: 0,
            in_flight: 0,
        }
    );
    Ok(())
}
