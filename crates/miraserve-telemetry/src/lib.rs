#![forbid(unsafe_code)]
//! Observability, Prometheus metrics, OTLP/HTTP JSON export, and configurable
//! access-log redaction for MiraServe.

pub mod metrics;
pub mod otlp;
pub mod redact;
pub mod security_log;

use thiserror::Error;

pub use metrics::{
    FileCacheOutcome, SecurityBlockReason, SecurityEventAction, SecurityEventKind,
    SecurityLogDropReason, TelemetryRegistry,
};
pub use otlp::{MetricsServer, OtlpExporter, PROMETHEUS_CONTENT_TYPE, RunningMetricsServer};
pub use redact::{
    AccessLogRecord, redact_header_value, redact_request_target, redact_uri_query,
    sanitize_headers_for_log,
};
pub use security_log::{
    DEFAULT_SECURITY_LOG_MAX_BYTES, MAX_SECURITY_EVENT_METHOD_BYTES, MAX_SECURITY_EVENT_PATH_BYTES,
    MAX_SECURITY_EVENT_RULE_BYTES, MAX_SECURITY_EVENT_SITE_BYTES,
    MAX_SECURITY_EVENT_VARIABLE_BYTES, MAX_SECURITY_LOG_LINE_BYTES, SECURITY_LOG_QUEUE_MAX_BYTES,
    SECURITY_LOG_QUEUE_MAX_RECORDS, SECURITY_LOG_RETRY_INITIAL_BACKOFF,
    SECURITY_LOG_RETRY_MAX_BACKOFF, SECURITY_LOG_RETRY_MAX_BYTES, SecurityEvent,
    SecurityLogBindError, SecurityLogHandle, SecurityLogQueueConfig, SecurityLogShutdownReport,
    SecurityLogStartError, SecurityLogTarget, SecurityLogWriteOutcome, encode_security_event_line,
    format_header_variable, format_rfc3339_utc_micros, normalize_security_variable,
    truncate_utf8_bytes,
};

/// Errors produced by `miraserve-telemetry`.
#[derive(Debug, Error)]
pub enum TelemetryError {
    /// Network or socket binding I/O error.
    #[error("telemetry I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// TLS setup error for OTLP exporter.
    #[error("telemetry TLS error: {0}")]
    Tls(String),
    /// OTLP/HTTP collector export failure.
    #[error("OTLP export failed: {0}")]
    Export(String),
}
