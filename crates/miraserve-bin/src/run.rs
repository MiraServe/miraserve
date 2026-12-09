//! Implementation of `miraserve run` and `miraserve reload`.

use std::borrow::Cow;
use std::cell::Cell;
#[cfg(test)]
use std::cell::RefCell;
use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use clap::Args;
use miraserve_config::{Config, ConfigStore, load_file_detailed};
use miraserve_core::{
    DEFAULT_SECURITY_LOG_MAX_BYTES, LogDirBinding, MiraServeServer, PinnedEntryIdentity,
    PinnedLogDir, PinnedWritableDir, SandboxPolicy, SecurityLogHandle, SecurityLogStartError,
    SecurityLogTarget, SecurityLogWriteOutcome, ServerOptions, apply_landlock_current_thread,
    bind_log_file_dir, file_identity, log_path_platform_rejection, path_identity,
};
use miraserve_tls::load_keyd_auth_secret_file;
use serde::Serialize;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

use crate::check::{OutputFormat, QuarantinedSiteReport};

/// Maximum accepted PID-file length in bytes.
const MAX_PID_FILE_BYTES: usize = 64;

/// Maximum PID accepted from the PID file.
const MAX_SAFE_PID: u32 = 2_147_483_647;

/// CLI arguments for `miraserve run`.
#[derive(Debug, Args)]
pub(crate) struct RunArgs {
    /// Path to the MiraServe KDL configuration file.
    #[arg(value_name = "CONFIG", default_value = "miraserve.kdl")]
    pub(crate) config: PathBuf,

    /// Auto-generate an in-memory self-signed ECDSA P-256 development TLS certificate
    /// when no manual cert/key or ACME certificates are configured.
    #[arg(long)]
    pub(crate) dev_tls: bool,

    /// Optional PID file path written on startup and cleared on clean shutdown.
    #[arg(long)]
    pub(crate) pid_file: Option<PathBuf>,

    /// Directory for storing ACME v2 account credentials and issued certificates.
    #[arg(long)]
    pub(crate) acme_dir: Option<PathBuf>,

    /// Log level filter (e.g. `"info"`, `"debug"`, `"warn"`, or `RUST_LOG` expression).
    #[arg(long, default_value = "info")]
    pub(crate) log_level: String,

    /// Optional log file path to append structured runtime logs to (useful for Windows
    /// Scheduled Tasks and daemonized deployments where stdout/stderr are detached).
    #[arg(long)]
    pub(crate) log_file: Option<PathBuf>,

    /// Optional dedicated file path for `miraserve::access` HTTP access log lines, keeping
    /// access logs separate from runtime/error logs.
    #[arg(long)]
    pub(crate) access_log: Option<PathBuf>,

    /// Optional dedicated file path for JSON-lines security events (rotates at `--log-max-bytes`
    /// or 64 MiB when `--log-max-bytes` is `0`).
    #[arg(long)]
    pub(crate) security_log: Option<PathBuf>,

    /// Optional maximum size in bytes for `--log-file` and `--access-log` before size-based
    /// rotation (`0` disables built-in rotation for those logs; `--security-log` defaults to 64 MiB).
    #[arg(long, default_value_t = 0)]
    pub(crate) log_max_bytes: u64,

    /// Number of rotated log backups (`.1` .. `.N`) to keep when `--log-max-bytes` > 0.
    #[arg(long, default_value_t = 5)]
    pub(crate) log_keep: u32,

    /// Skip OS worker sandboxing (`Landlock` / `seccomp-bpf`) at startup (debugging only).
    #[arg(long)]
    pub(crate) no_sandbox: bool,

    /// Optional path to a 32-byte (Base64 or 64-hex) shared HMAC-SHA256 secret file for
    /// authenticating with `miraserve-keyd` over `LoopbackTcp`.
    #[arg(long)]
    pub(crate) keyd_auth_secret_file: Option<PathBuf>,
}

/// CLI arguments for `miraserve reload`.
#[derive(Debug, Args)]
pub(crate) struct ReloadArgs {
    /// Path to the running server's PID file.
    #[arg(long, default_value = "miraserve.pid")]
    pub(crate) pid_file: PathBuf,

    /// Optional KDL configuration file to pre-validate (including `--fs` checks) before signaling reload.
    #[arg(long)]
    pub(crate) config: Option<PathBuf>,

    /// Optional ACME state directory used during `--config` filesystem preflight checks.
    #[arg(long)]
    pub(crate) acme_dir: Option<PathBuf>,

    /// Optional 32-byte HMAC-SHA256 secret file used when probing `miraserve-keyd` over TCP.
    #[arg(long)]
    pub(crate) keyd_auth_secret_file: Option<PathBuf>,

    /// Output format (`text` or `json`).
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    pub(crate) format: OutputFormat,

    /// Run preflight checks and quarantine classification without signaling the running server
    /// (for hosting panels and tests).
    #[arg(long)]
    pub(crate) dry_run: bool,
}

#[derive(Debug, Serialize)]
struct ReloadJsonReport {
    /// `true` committed, `false` refused, `null` signal sent but not acknowledged in time (the
    /// server may still commit it: check its status or logs), or a dry run.
    reloaded: Option<bool>,
    /// What happened, without reading error text: `committed`, `committed_running_config` (the
    /// server committed its own configuration file, whose content differs from `--config`),
    /// `refused`, `unknown` (no acknowledgement in time), `dry_run_passed`, `dry_run_refused`.
    outcome: ReloadOutcome,
    /// Where `quarantined` comes from: `server` (the sites the committed configuration actually
    /// serves as a 503) or `preflight` (a prediction from `--config`).
    quarantined_source: &'static str,
    /// Whether this is a preflight prediction (`--dry-run`) rather than a reload outcome.
    dry_run: bool,
    /// Every per-site warning of the preflight (W024 users file, W026 isolated site, ...): each
    /// can make that site answer 503 although the reload succeeds.
    warnings: Vec<ReloadWarning>,
    quarantined: Vec<QuarantinedSiteReport>,
    /// Settings of the committed configuration (`server.listen`, `server.sandbox`, ...) that
    /// the running process applies only after a restart: restart MiraServe when non-empty.
    restart_required: Vec<String>,
    errors: Vec<String>,
}

/// The outcome of `miraserve reload`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ReloadOutcome {
    Committed,
    CommittedRunningConfig,
    Refused,
    Unknown,
    DryRunPassed,
    DryRunRefused,
}

/// A reload the server acknowledged as committed (Unix only: Windows has no reload signal).
#[derive(Debug)]
#[cfg_attr(not(unix), allow(dead_code))]
struct ReloadAck {
    message: String,
    /// The server committed its own configuration file, whose content differs from `--config`.
    running_config: bool,
    /// The sites the committed configuration serves as a 503, as reported by the server.
    offline: Vec<QuarantinedSiteReport>,
    /// `server` (complete list), `server_incomplete` (fewer lines than announced), or `None`
    /// when the server is too old to report its sites.
    offline_source: Option<&'static str>,
    /// Settings of the committed configuration that need a process restart to take effect.
    restart_required: Vec<String>,
}

/// A reload that was refused, or whose outcome is not known.
#[derive(Debug)]
struct ReloadFailure {
    message: String,
    unknown: bool,
}

impl ReloadFailure {
    fn refused(message: String) -> Self {
        Self {
            message,
            unknown: false,
        }
    }
}

/// One preflight warning in the JSON report.
#[derive(Debug, Serialize)]
struct ReloadWarning {
    code: String,
    /// The configuration key it refers to (`site[3].basic-auth`, ...), when known.
    path: Option<String>,
    message: String,
}

fn write_reload_json_report(report: &ReloadJsonReport) {
    let mut stdout = io::stdout().lock();
    if let Ok(json) = serde_json::to_string_pretty(report) {
        let _ = writeln!(stdout, "{json}");
    }
}

/// Runs the MiraServe server until `SIGINT` / `SIGTERM`, handling `SIGHUP` hot reload.
#[allow(clippy::too_many_lines)]
pub(crate) fn run_server(args: &RunArgs) -> ExitCode {
    // Load and validate config + docroot/log-path overlaps BEFORE opening `--log-file` or
    // `--access-log` so an overlapping log path is rejected without creating a file inside a
    // served document root. Probe whether `stdout`/`stderr` alias `--security-log` (or its
    // backups/`.lock`) BEFORE writing any startup diagnostic so an aliased stream is never
    // written to.
    let mut stdio_alias_mask = args
        .security_log
        .as_deref()
        .map_or_else(StdioAliasMask::all_cleared, |sec_path| {
            probe_security_log_stdio_aliases(sec_path, args.log_keep)
        });
    let mut loaded = match load_file_detailed(&args.config) {
        Ok(loaded) => loaded,
        Err(err) => {
            let diag = stdio_alias_mask.diag_stream();
            diag.write_line(&format!("error: {err}"));
            for issue in err.validation_errors() {
                diag.write_line(&format!("  - {issue}"));
            }
            return ExitCode::FAILURE;
        }
    };

    let check_stdio_aliases = args.security_log.is_some();
    let inputs = StartupPolicyInputs {
        config_path: Some(args.config.as_path()),
        acme_dir: args.acme_dir.as_deref(),
        log_file: args.log_file.as_deref(),
        access_log: args.access_log.as_deref(),
        security_log: args.security_log.as_deref(),
        pid_file: args.pid_file.as_deref(),
        check_stdio_aliases,
        log_max_bytes: args.log_max_bytes,
        log_keep: args.log_keep,
        keyd_auth_secret_file: args.keyd_auth_secret_file.as_deref(),
        no_sandbox: args.no_sandbox,
    };
    let prepared =
        match prepare_runtime_startup_policy(&mut loaded.config, &inputs, &mut stdio_alias_mask) {
            Ok(prepared) => prepared,
            Err(violations) => {
                let diag = stdio_alias_mask.diag_stream();
                for violation in violations {
                    diag.write_line(&format!("error: refusing to start: {violation}"));
                }
                return ExitCode::FAILURE;
            }
        };
    let mut worker_sandbox_policy = prepared.policy;
    let prebound = prepared.prebound;
    let log_specs = prepared.log_specs;
    let log_file_paths = prepared.log_file_paths;
    let log_rotation_paths = prepared.log_rotation_paths;
    let secret_file_paths = prepared.secret_file_paths;
    let acme_path_ref = prepared.effective_acme_dir.as_deref();
    let bind_ctx = LogBindContext {
        config: &loaded.config,
        config_path: Some(args.config.as_path()),
        acme_dir: acme_path_ref,
        secret_files: &secret_file_paths,
        aliases: SecurityLogAliasInputs::for_runtime(args.pid_file.as_deref(), check_stdio_aliases),
    };

    // Pre-create all configured read-write state directories (including the
    // validated canonical rotating-log directories) and missing non-rotating log parents.
    let mut uncreatable_tenant_dirs: Vec<PathBuf> = Vec::new();
    let security_prebound_parent = log_specs
        .iter()
        .zip(&prebound)
        .find(|(s, _)| s.role == CliLogRole::Security)
        .map(|(s, b)| (s.path.clone(), b.validated.real_parent.clone()));
    for rw_dir in &worker_sandbox_policy.read_write_paths {
        let create_res = if acme_path_ref.is_some_and(|p| p == rw_dir.as_path()) {
            miraserve_tls::create_private_dir_all(rw_dir)
                .map_err(|err| io::Error::other(err.to_string()))
        } else {
            fs::create_dir_all(rw_dir)
        };
        if let Err(err) = create_res {
            // A directory only tenant sites need (a tenant publish store) that cannot be
            // created is left out of the sandbox: that tenant's feature fails on its own.
            if worker_sandbox_policy.tenant_only_paths.contains(rw_dir) {
                stdio_alias_mask.diag_stream().write_line(&format!(
                    "warning: cannot create tenant writable directory '{}': {err}; left out of the sandbox",
                    rw_dir.display()
                ));
                uncreatable_tenant_dirs.push(rw_dir.clone());
                continue;
            }
            let diag = stdio_alias_mask.diag_stream();
            if let Some((sec_path, sec_parent)) = &security_prebound_parent
                && sec_parent == rw_dir
            {
                diag.write_line(&format!(
                    "error: {}",
                    format_security_log_error(
                        "prepare",
                        sec_path,
                        &format!("failed to create directory '{}': {err}", rw_dir.display()),
                    )
                ));
            } else {
                diag.write_line(&format!(
                    "error: failed to create required writable directory '{}': {err}",
                    rw_dir.display()
                ));
            }
            return ExitCode::FAILURE;
        }
    }
    for (spec, binding) in log_specs.iter().zip(&prebound) {
        if binding.pinned.is_none()
            && let Err(err) = fs::create_dir_all(&binding.validated.real_parent)
        {
            let diag = stdio_alias_mask.diag_stream();
            if spec.role == CliLogRole::Security {
                diag.write_line(&format!(
                    "error: {}",
                    format_security_log_error(
                        "prepare",
                        &spec.path,
                        &format!(
                            "failed to create directory '{}': {err}",
                            binding.validated.real_parent.display()
                        ),
                    )
                ));
            } else {
                diag.write_line(&format!(
                    "error: failed to create log directory '{}': {err}",
                    binding.validated.real_parent.display()
                ));
            }
            return ExitCode::FAILURE;
        }
    }
    worker_sandbox_policy
        .read_write_paths
        .retain(|dir| !uncreatable_tenant_dirs.contains(dir));

    // Bind every log to its validated handle. A log whose directory existed
    // at validation keeps that handle; any destination change since then fails startup here,
    // before the writer creates or opens any file.
    let pinned_log_dirs = match finalize_cli_logs(
        &mut worker_sandbox_policy,
        &log_specs,
        prebound,
        &bind_ctx,
        args.log_keep,
    ) {
        Ok(bound) => {
            if check_stdio_aliases {
                stdio_alias_mask = stdio_alias_mask.merge(bind_ctx.aliases.alias_mask.get());
            }
            bound
        }
        Err(reason) => {
            if check_stdio_aliases {
                stdio_alias_mask = stdio_alias_mask.merge(bind_ctx.aliases.alias_mask.get());
            }
            stdio_alias_mask
                .diag_stream()
                .write_line(&format!("error: refusing to start: {reason}"));
            return ExitCode::FAILURE;
        }
    };

    // Finalize grant descriptors once, after startup created the writable
    // directories and log binding added its grants, and before the policy is shared with any
    // thread. Already validated descriptors (read-trees, socket-trees) are kept; trees that
    // first appear now are validated on the opened object; any non-absence failure stops
    // startup instead of silently omitting a grant.
    if let Err(err) = worker_sandbox_policy.finalize_grants() {
        stdio_alias_mask
            .diag_stream()
            .write_line(&format!("error: refusing to start: {err}"));
        return ExitCode::FAILURE;
    }
    let find_bound_role = |role: CliLogRole| {
        log_specs
            .iter()
            .zip(&pinned_log_dirs)
            .find(|(spec, _)| spec.role == role)
            .map(|(_, pl)| pl.clone())
    };
    let pinned_runtime_log = find_bound_role(CliLogRole::Runtime);
    let pinned_access_log = find_bound_role(CliLogRole::Access);
    let pinned_security_log = find_bound_role(CliLogRole::Security);

    let mut opened_cli_logs = match open_active_cli_logs(
        pinned_runtime_log,
        pinned_access_log,
        args.log_max_bytes,
        args.log_keep,
    ) {
        Ok(opened) => opened,
        Err(err) => {
            stdio_alias_mask
                .diag_stream()
                .write_line(&format!("error: failed to initialize logging: {err}"));
            return ExitCode::FAILURE;
        }
    };

    let opened_security_log = if let Some(sec_target) = pinned_security_log {
        let sec_max_bytes = effective_security_log_max_bytes(args.log_max_bytes);
        match open_security_log_file(sec_target, sec_max_bytes, args.log_keep) {
            Ok(opened) => Some(opened),
            Err(msg) => {
                if let Some(sec_path) = args.security_log.as_deref() {
                    stdio_alias_mask = stdio_alias_mask
                        .merge(probe_security_log_stdio_aliases(sec_path, args.log_keep));
                }
                stdio_alias_mask
                    .diag_stream()
                    .write_line(&format!("error: {msg}"));
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };

    // After the lock and active log files are open and BEFORE any repair or writer starts,
    // re-check destination identities (security active file, backups, and lock file) against
    // `--access-log`, `--log-file`, `--pid-file`, `<pid-file>.reload`, and Unix regular-file
    // stdout/stderr, then verify Unix security-log permissions.
    if let Some(ref sec_opened) = opened_security_log {
        if let Err(msg) = recheck_opened_security_log_overlaps(
            &opened_cli_logs,
            sec_opened,
            args.log_keep,
            &bind_ctx.aliases,
        ) {
            if check_stdio_aliases {
                stdio_alias_mask = stdio_alias_mask.merge(bind_ctx.aliases.alias_mask.get());
            }
            stdio_alias_mask
                .diag_stream()
                .write_line(&format!("error: {msg}"));
            return ExitCode::FAILURE;
        }
        if check_stdio_aliases {
            stdio_alias_mask = stdio_alias_mask.merge(bind_ctx.aliases.alias_mask.get());
        }
        if let Err(err) = sec_opened
            .active_file()
            .and_then(verify_security_log_permissions)
        {
            stdio_alias_mask.diag_stream().write_line(&format!(
                "error: {}",
                format_security_log_error("permissions", &sec_opened.path, &err.to_string())
            ));
            return ExitCode::FAILURE;
        }
    }

    let policy_arc = Arc::new(worker_sandbox_policy);
    let worker_landlock_failed = Arc::new(AtomicBool::new(false));
    let abort_signal = Arc::new(tokio::sync::Notify::new());

    // Declared BEFORE `rt` (and `pid_guard`) so Rust's reverse local drop order keeps
    // `<security-log>.lock` held until AFTER the Tokio runtime `rt` is completely torn down
    // (as well as after security-log shutdown, final access-log flush, and explicit PID cleanup).
    let (security_log_handle, _security_log_lock_guard) =
        if let Some(sec_opened) = opened_security_log {
            let thread_hook = if !args.no_sandbox && policy_arc.landlock {
                let hook_policy = Arc::clone(&policy_arc);
                Some(Box::new(move || {
                    apply_landlock_current_thread(&hook_policy)
                        .map(|_| ())
                        .map_err(|err| err.to_string())
                })
                    as Box<dyn FnOnce() -> Result<(), String> + Send>)
            } else {
                None
            };
            match start_security_log_writer(sec_opened, thread_hook) {
                Ok((handle, lock_guard)) => (Some(Arc::new(handle)), Some(lock_guard)),
                Err(msg) => {
                    stdio_alias_mask
                        .diag_stream()
                        .write_line(&format!("error: {msg}"));
                    return ExitCode::FAILURE;
                }
            }
        } else {
            (None, None)
        };

    if let Some(ref mut acc) = opened_cli_logs.access {
        acc.finish_unterminated_line();
    }
    install_tracing(&args.log_level, opened_cli_logs);

    for warn_issue in &loaded.report.warnings {
        if args.dev_tls && warn_issue.code == "W015" {
            continue;
        }
        warn!(code = %warn_issue.code, "{}", warn_issue.message);
    }

    let keyd_auth_secret = match &args.keyd_auth_secret_file {
        Some(path) => match load_keyd_auth_secret_file(path) {
            Ok(secret) => Some(*secret),
            Err(err) => {
                let mut stderr = io::stderr().lock();
                let _ = writeln!(
                    stderr,
                    "error: failed to load --keyd-auth-secret-file '{}': {err}",
                    path.display()
                );
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };

    // Acquire an OS-backed exclusive lock on `--pid-file` BEFORE spawning worker threads
    // or binding ports so a duplicate instance fails without overwriting or deleting a
    // live server's PID file!
    let pid_guard = match args.pid_file.as_ref() {
        Some(path) => match PidFileGuard::create(path) {
            Ok(guard) => Some(guard),
            Err(err) => {
                error!(path = %path.display(), error = %err, "failed to acquire PID file lock");
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };

    let store = Arc::new(ConfigStore::new(loaded.config));
    let reload_status_file = pid_guard
        .as_ref()
        .and_then(|g| g.clone_reload_status_file().ok());

    let options = ServerOptions {
        dev_tls: args.dev_tls,
        config_path: Some(args.config.clone()),
        acme_state_dir: args.acme_dir.clone(),
        apply_sandbox: !args.no_sandbox,
        keyd_auth_secret,
        secret_file_paths,
        reload_status_file,
        abort_signal: Some(Arc::clone(&abort_signal)),
        log_file_paths,
        log_rotation_paths,
        startup_sandbox_policy: Some(Arc::clone(&policy_arc)),
        pinned_log_dirs,
        security_log: security_log_handle.clone(),
    };

    // Enforce Linux Landlock LSM on EVERY Tokio worker thread at thread start (in addition to
    // main-thread Landlock + process-wide seccomp-bpf TSYNC installed in `MiraServeServer::start`).
    // Abort unconditionally if ANY worker or blocking thread fails Landlock confinement.
    let mut rt_builder = tokio::runtime::Builder::new_multi_thread();
    rt_builder.enable_all();
    if !args.no_sandbox && policy_arc.landlock {
        let worker_policy = Arc::clone(&policy_arc);
        let failed_flag = Arc::clone(&worker_landlock_failed);
        let notify = Arc::clone(&abort_signal);
        rt_builder.on_thread_start(move || {
            if let Err(err) = apply_landlock_current_thread(&worker_policy) {
                error!(error = %err, "terminating immediately: worker thread failed Landlock LSM confinement");
                failed_flag.store(true, Ordering::Release);
                notify.notify_waiters();
                std::process::abort();
            }
        });
    }

    let rt = match rt_builder.build() {
        Ok(rt) => rt,
        Err(err) => {
            error!(error = %err, "failed to create Tokio runtime");
            return ExitCode::FAILURE;
        }
    };

    let exit_code = rt.block_on(async move {
        if worker_landlock_failed.load(Ordering::Acquire) {
            error!("aborting startup because worker-thread Landlock LSM enforcement failed");
            return ExitCode::FAILURE;
        }

        match MiraServeServer::start(store, options).await {
            Ok(running) => {
                if worker_landlock_failed.load(Ordering::Acquire) {
                    error!("aborting because worker-thread Landlock LSM failed during startup");
                    running.shutdown().await;
                    return ExitCode::FAILURE;
                }
                if let Some(report) = running.sandbox_report() {
                    info!(
                        platform = report.platform,
                        landlock = ?report.landlock,
                        seccomp = ?report.seccomp,
                        read_only_paths = report.read_only_path_count,
                        read_write_paths = report.read_write_path_count,
                        socket_paths = report.socket_path_count,
                        "OS worker sandbox status"
                    );
                    for note in &report.notes {
                        warn!(sandbox_note = %note, "sandbox advisory");
                    }
                } else {
                    warn!(
                        "OS worker sandboxing skipped via --no-sandbox (Landlock and seccomp-bpf, including MiraServe's in-process set-ID protection, are disabled)"
                    );
                }
                for bound in running.bound_listeners() {
                    info!(kind = ?bound.kind, addr = %bound.local_addr, "MiraServe listening");
                }
                // The access log is written in batches; this keeps a quiet server's last
                // lines from waiting in memory.
                let access_flusher = tokio::spawn(async {
                    let mut tick = tokio::time::interval(ACCESS_LOG_FLUSH_INTERVAL);
                    loop {
                        tick.tick().await;
                        flush_access_log();
                    }
                });
                running.run_until_signal().await;
                access_flusher.abort();
                if worker_landlock_failed.load(Ordering::Acquire) {
                    ExitCode::FAILURE
                } else {
                    ExitCode::SUCCESS
                }
            }
            Err(err) => {
                error!(error = %err, "failed to start MiraServe");
                ExitCode::FAILURE
            }
        }
    });
    // `shutdown_with_report` already drained both offloaded queues under one 2 s deadline and
    // emitted the warning with any remaining counts or force-closed connection notice. Exit
    // status is decided solely by the final access-log flush, matching v0.1.4 (so `SIGTERM`
    // under load does not trigger `Restart=on-failure`).
    if let Some(sec_log) = security_log_handle {
        let report = sec_log.shutdown_and_flush(Duration::from_secs(5));
        if !report.drained {
            warn!(
                dropped = report.dropped,
                in_flight = report.in_flight,
                "security log did not drain before shutdown deadline"
            );
        }
    }
    let exit_code = if final_access_log_flush() {
        exit_code
    } else {
        ExitCode::FAILURE
    };

    drop(pid_guard);
    // `_security_log_lock_guard` was declared before `rt` and is intentionally NOT dropped here:
    // reverse declaration order drops `rt` first and releases the OS lock only after `rt` is gone.
    exit_code
}

/// Validates an optional config file (syntax, schema, and `--fs` filesystem checks) and signals
/// a running MiraServe process to reload.
#[allow(clippy::too_many_lines)]
pub(crate) fn run_reload(args: &ReloadArgs) -> ExitCode {
    let mut quarantined: Vec<QuarantinedSiteReport> = Vec::new();
    let mut warnings: Vec<ReloadWarning> = Vec::new();
    // The digest of the very bytes that were validated (not of a second read of the file).
    let mut expected_config_sha256: Option<String> = None;
    if args.dry_run && args.config.is_none() {
        let message = "--dry-run needs --config <file> to check";
        match args.format {
            OutputFormat::Text => {
                let mut stderr = io::stderr().lock();
                let _ = writeln!(stderr, "error: {message}");
            }
            OutputFormat::Json => write_reload_json_report(&ReloadJsonReport {
                reloaded: None,
                outcome: ReloadOutcome::DryRunRefused,
                quarantined_source: "preflight",
                dry_run: true,
                warnings: Vec::new(),
                quarantined: Vec::new(),
                restart_required: Vec::new(),
                errors: vec![message.to_owned()],
            }),
        }
        return ExitCode::FAILURE;
    }

    if let Some(cfg_path) = &args.config {
        let loaded = match load_file_detailed(cfg_path) {
            Ok(loaded) => loaded,
            Err(err) => {
                match args.format {
                    OutputFormat::Text => {
                        let mut stderr = io::stderr().lock();
                        let _ = writeln!(
                            stderr,
                            "error: refusing to signal reload because '{}' is invalid: {err}",
                            cfg_path.display()
                        );
                        for issue in err.validation_errors() {
                            let _ = writeln!(stderr, "  - {issue}");
                        }
                    }
                    OutputFormat::Json => {
                        let mut errors = vec![format!(
                            "refusing to signal reload because '{}' is invalid: {err}",
                            cfg_path.display()
                        )];
                        for issue in err.validation_errors() {
                            errors.push(issue.to_string());
                        }
                        write_reload_json_report(&ReloadJsonReport {
                            reloaded: (!args.dry_run).then_some(false),
                            outcome: if args.dry_run {
                                ReloadOutcome::DryRunRefused
                            } else {
                                ReloadOutcome::Refused
                            },
                            quarantined_source: "preflight",
                            dry_run: args.dry_run,
                            warnings: std::mem::take(&mut warnings),
                            quarantined,
                            restart_required: Vec::new(),
                            errors,
                        });
                    }
                }
                return ExitCode::FAILURE;
            }
        };

        // Run the exact same `--fs` checks and quarantine classification as
        // `miraserve check --fs` before signaling SIGHUP so missing certs/keys, bad keyd sockets,
        // or unsafe docroots fail upfront with clear site-identifying diagnostics.
        expected_config_sha256 = Some(miraserve_tls::sha256_hex(loaded.source_text.as_bytes()));
        let (fs_issues, site_quarantines) = crate::check::collect_filesystem_issues_and_quarantined(
            &loaded,
            Some(cfg_path.as_path()),
            args.acme_dir.as_deref(),
            args.keyd_auth_secret_file.as_deref(),
        );
        quarantined = site_quarantines;
        let (fs_errors, fs_warnings): (Vec<_>, Vec<_>) = fs_issues
            .into_iter()
            .partition(|i| i.severity == miraserve_config::Severity::Error);
        // The same warnings `check --fs` shows: configuration validation, sandbox policy, and
        // filesystem checks.
        // From the configuration with unusable tenant roots isolated, as `check` and the
        // server build it.
        let mut policy_config = loaded.config.clone();
        miraserve_core::quarantine_inaccessible_tenant_roots(&mut policy_config);
        let sandbox_warnings = miraserve_core::SandboxPolicy::from_config_with_file(
            &policy_config,
            Some(cfg_path.as_path()),
            args.acme_dir.as_deref(),
        )
        .warnings;
        warnings = loaded
            .report
            .warnings
            .iter()
            .chain(fs_warnings.iter())
            .map(|w| ReloadWarning {
                code: w.code.clone(),
                path: w.path.clone(),
                message: w.message.clone(),
            })
            .chain(sandbox_warnings.into_iter().map(|message| ReloadWarning {
                code: "W017".to_owned(),
                path: None,
                message,
            }))
            .collect();
        // Sites the later checks (certificates, dependencies) predict as offline are reported
        // too, not only those the root classification found.
        let mut listed: std::collections::HashSet<usize> =
            quarantined.iter().map(|q| q.index).collect();
        // W026 (isolated site) and W024 (users file that cannot be loaded) both make the whole
        // site answer 503, as the server will report them after the reload.
        for w in fs_warnings
            .iter()
            .filter(|w| matches!(w.code.as_str(), "W026" | "W024"))
        {
            let Some(index) = w
                .path
                .as_deref()
                .and_then(|key| key.strip_prefix("site["))
                .and_then(|rest| rest.split(']').next())
                .and_then(|index| index.parse::<usize>().ok())
            else {
                continue;
            };
            if !listed.insert(index) {
                continue;
            }
            let site = loaded
                .config
                .sites
                .get(index)
                .and_then(|site| site.hosts.first())
                .cloned()
                .unwrap_or_default();
            quarantined.push(QuarantinedSiteReport {
                site,
                index,
                code: w.code.clone(),
                reason: w.message.clone(),
            });
        }

        if args.format == OutputFormat::Text {
            let mut stderr = io::stderr().lock();
            // Every warning is printed (W026 also covers tenant dependency problems that are not
            // in the quarantine list below).
            for w in &fs_warnings {
                let _ = writeln!(stderr, "warning[{}]: {}", w.code, w.message);
            }
            for q in &quarantined {
                let _ = writeln!(
                    stderr,
                    "quarantined: site '{}' (site[{}]): {}",
                    q.site, q.index, q.reason
                );
            }
        }
        if !fs_errors.is_empty() {
            match args.format {
                OutputFormat::Text => {
                    let mut stderr = io::stderr().lock();
                    for e in &fs_errors {
                        let _ = writeln!(stderr, "error[{}]: {}", e.code, e.message);
                    }
                    let _ = writeln!(
                        stderr,
                        "error: refusing to signal reload because '{}' failed --fs check with {} error(s)",
                        cfg_path.display(),
                        fs_errors.len()
                    );
                }
                OutputFormat::Json => {
                    let mut errors: Vec<String> = fs_errors
                        .iter()
                        .map(|e| format!("error[{}]: {}", e.code, e.message))
                        .collect();
                    errors.push(format!(
                        "refusing to signal reload because '{}' failed --fs check with {} error(s)",
                        cfg_path.display(),
                        fs_errors.len()
                    ));
                    write_reload_json_report(&ReloadJsonReport {
                        reloaded: (!args.dry_run).then_some(false),
                        outcome: if args.dry_run {
                            ReloadOutcome::DryRunRefused
                        } else {
                            ReloadOutcome::Refused
                        },
                        quarantined_source: "preflight",
                        dry_run: args.dry_run,
                        warnings: std::mem::take(&mut warnings),
                        quarantined,
                        restart_required: Vec::new(),
                        errors,
                    });
                }
            }
            return ExitCode::FAILURE;
        }
    }

    if args.dry_run {
        match args.format {
            OutputFormat::Text => {
                let mut stdout = io::stdout().lock();
                let _ = writeln!(stdout, "OK: dry run passed (no signal sent)");
            }
            OutputFormat::Json => {
                write_reload_json_report(&ReloadJsonReport {
                    reloaded: None,
                    outcome: ReloadOutcome::DryRunPassed,
                    quarantined_source: "preflight",
                    dry_run: true,
                    warnings: std::mem::take(&mut warnings),
                    quarantined,
                    restart_required: Vec::new(),
                    errors: Vec::new(),
                });
            }
        }
        return ExitCode::SUCCESS;
    }

    // During a restart the old process has released the PID file and the new one has not taken
    // it yet: for a moment the file is missing, empty or unlocked. That is a server about to
    // start, not a stopped one, so wait briefly before reporting it.
    let pid_deadline = Instant::now() + Duration::from_secs(5);
    let pid = loop {
        match read_validated_pid_file(&args.pid_file) {
            Ok(pid) => break pid,
            Err(msg) if Instant::now() >= pid_deadline => {
                let err_msg = format!("{msg} (waited 5 s for a server to start)");
                match args.format {
                    OutputFormat::Text => {
                        let mut stderr = io::stderr().lock();
                        let _ = writeln!(stderr, "error: {err_msg}");
                    }
                    OutputFormat::Json => {
                        write_reload_json_report(&ReloadJsonReport {
                            reloaded: (!args.dry_run).then_some(false),
                            outcome: if args.dry_run {
                                ReloadOutcome::DryRunRefused
                            } else {
                                ReloadOutcome::Refused
                            },
                            quarantined_source: "preflight",
                            dry_run: args.dry_run,
                            warnings: std::mem::take(&mut warnings),
                            quarantined,
                            restart_required: Vec::new(),
                            errors: vec![err_msg],
                        });
                    }
                }
                return ExitCode::FAILURE;
            }
            Err(_) => std::thread::sleep(Duration::from_millis(25)),
        }
    };

    match send_reload_signal(pid, &args.pid_file, expected_config_sha256.as_deref()) {
        Ok(ack) => {
            match args.format {
                OutputFormat::Text => {
                    let mut stdout = io::stdout().lock();
                    let _ = writeln!(stdout, "{}", ack.message);
                    for site in &ack.offline {
                        let _ = writeln!(
                            stdout,
                            "offline: site[{}] '{}' answers 503: {}",
                            site.index, site.site, site.reason
                        );
                    }
                    if !ack.restart_required.is_empty() {
                        let _ = writeln!(
                            stdout,
                            "restart required: {} changed; the running server keeps the previous \
                             value until MiraServe restarts",
                            ack.restart_required.join(", ")
                        );
                    }
                }
                OutputFormat::Json => {
                    // What the server did when it says so; an older server reports no sites,
                    // and then the preflight prediction is all there is.
                    let (quarantined_source, quarantined) = match ack.offline_source {
                        Some(source) => (source, ack.offline),
                        None if args.config.is_some() => ("preflight", quarantined),
                        None => ("unknown", Vec::new()),
                    };
                    write_reload_json_report(&ReloadJsonReport {
                        reloaded: Some(true),
                        outcome: if ack.running_config {
                            ReloadOutcome::CommittedRunningConfig
                        } else {
                            ReloadOutcome::Committed
                        },
                        quarantined_source,
                        dry_run: false,
                        warnings: std::mem::take(&mut warnings),
                        quarantined,
                        restart_required: ack.restart_required,
                        errors: if ack.running_config {
                            vec![ack.message]
                        } else {
                            Vec::new()
                        },
                    });
                }
            }
            // Committing another file than the one given is not the requested change.
            if ack.running_config {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(failure) => {
            match args.format {
                OutputFormat::Text => {
                    let mut stderr = io::stderr().lock();
                    let _ = writeln!(stderr, "error: {}", failure.message);
                }
                OutputFormat::Json => {
                    write_reload_json_report(&ReloadJsonReport {
                        reloaded: (!failure.unknown).then_some(false),
                        outcome: if failure.unknown {
                            ReloadOutcome::Unknown
                        } else {
                            ReloadOutcome::Refused
                        },
                        quarantined_source: "preflight",
                        dry_run: false,
                        warnings,
                        quarantined,
                        restart_required: Vec::new(),
                        errors: vec![failure.message],
                    });
                }
            }
            ExitCode::FAILURE
        }
    }
}

fn read_validated_pid_file(path: &Path) -> Result<u32, String> {
    let link_meta = fs::symlink_metadata(path)
        .map_err(|err| format!("failed to stat PID file '{}': {err}", path.display()))?;
    if link_meta.file_type().is_symlink() {
        return Err(format!(
            "refusing to follow symlink PID file '{}'",
            path.display()
        ));
    }
    if !link_meta.file_type().is_file() {
        return Err(format!(
            "PID file '{}' is not a regular file",
            path.display()
        ));
    }

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .or_else(|_| File::open(path))
        .map_err(|err| format!("failed to open PID file '{}': {err}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|err| format!("failed to inspect PID file '{}': {err}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "PID file '{}' is not a regular file",
            path.display()
        ));
    }

    // Reject the PID file if this process can acquire its lock.
    if file.try_lock().is_ok() {
        let _ = file.unlock();
        return Err(format!(
            "PID file '{}' is not locked by a running MiraServe server (stale PID after crash/SIGKILL); refusing to send SIGHUP",
            path.display()
        ));
    }

    let mut buf = Vec::with_capacity(MAX_PID_FILE_BYTES);
    file.take((MAX_PID_FILE_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|err| format!("failed to read PID file '{}': {err}", path.display()))?;
    if buf.len() > MAX_PID_FILE_BYTES {
        return Err(format!(
            "PID file '{}' exceeds maximum allowed size ({MAX_PID_FILE_BYTES} bytes)",
            path.display()
        ));
    }

    let raw_pid = String::from_utf8(buf)
        .map_err(|_| format!("PID file '{}' is not valid UTF-8", path.display()))?;
    let pid = raw_pid.trim().parse::<u32>().map_err(|_| {
        format!(
            "PID file '{}' does not contain a valid numeric PID",
            path.display()
        )
    })?;

    if !(2..=MAX_SAFE_PID).contains(&pid) {
        return Err(format!(
            "PID {pid} in '{}' is out of safe range (must be 2..={MAX_SAFE_PID})",
            path.display()
        ));
    }

    #[cfg(target_os = "linux")]
    verify_linux_miraserve_process(pid)?;

    Ok(pid)
}

#[cfg(target_os = "linux")]
fn verify_linux_miraserve_process(pid: u32) -> Result<(), String> {
    let comm_path = PathBuf::from(format!("/proc/{pid}/comm"));
    if let Ok(file) = File::open(&comm_path) {
        let mut buf = Vec::with_capacity(64);
        if file.take(64).read_to_end(&mut buf).is_ok()
            && let Ok(comm) = String::from_utf8(buf)
        {
            let name = comm.trim();
            if !name.is_empty() && !name.starts_with("miraserve") {
                return Err(format!(
                    "refusing to signal PID {pid}: process comm is '{name}', expected 'miraserve'"
                ));
            }
        }
    }
    // Also verify `/proc/{pid}/cmdline` is `miraserve run` (never `miraserve keyd`,
    // which has no SIGHUP handler and would terminate on SIGHUP!).
    let cmdline_path = PathBuf::from(format!("/proc/{pid}/cmdline"));
    if let Ok(file) = File::open(&cmdline_path) {
        let mut buf = Vec::with_capacity(512);
        if file.take(512).read_to_end(&mut buf).is_ok() && !buf.is_empty() {
            let args: Vec<&str> = buf
                .split(|&b| b == 0)
                .filter_map(|s| std::str::from_utf8(s).ok())
                .filter(|s| !s.is_empty())
                .collect();
            if args.contains(&"keyd") || !args.contains(&"run") {
                return Err(format!(
                    "refusing to signal PID {pid}: process command line is not 'miraserve run'"
                ));
            }
        }
    }
    Ok(())
}

fn reload_status_path_for(pid_file: &Path) -> PathBuf {
    let mut os = pid_file.as_os_str().to_os_string();
    os.push(".reload");
    PathBuf::from(os)
}

#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq)]
struct ReloadStatus {
    /// PID of the server that wrote the status; absent in files written by older servers.
    pid: Option<u32>,
    seq: u64,
    status: String,
    generation: Option<u64>,
    config_sha256: Option<String>,
    error: Option<String>,
    /// `offline=<index>\t<code>\t<host>\t<reason>` lines: sites the committed configuration
    /// serves as a 503.
    offline: Vec<QuarantinedSiteReport>,
    /// `ack=` version: 2 and later report `offline_count` and the offline sites.
    ack: Option<u32>,
    /// How many `offline=` lines the server wrote.
    offline_count: Option<usize>,
    /// `restart_required=` settings: valid but not applied until the process restarts.
    restart_required: Vec<String>,
}

/// The offline-site records of a reload acknowledgement, by layout version.
#[cfg(unix)]
fn parse_offline_records(
    ack: Option<u32>,
    raw_offline: &[&str],
    codes: Vec<(usize, String)>,
) -> Vec<QuarantinedSiteReport> {
    let mut offline = Vec::new();
    // `ack=2`: `<index>\t<code>\t<host>\t<reason>`. Otherwise (no `ack`, or `ack=3`):
    // `<index>\t<host>\t<reason>`, with codes on `offline_code=` lines.
    for &record in raw_offline {
        // Two development builds wrote `ack=2`: one with the code as the second field, one with
        // the three-field record and `offline_code=` lines. A warning code (`W` + 3 digits) in
        // the second field tells them apart.
        let four_fields = ack == Some(2)
            && record.split('\t').nth(1).is_some_and(|field| {
                field.len() == 4
                    && field.starts_with('W')
                    && field.bytes().skip(1).all(|b| b.is_ascii_digit())
            });
        let parsed = if four_fields {
            let mut parts = record.splitn(4, '\t');
            match (parts.next(), parts.next(), parts.next(), parts.next()) {
                (Some(index), Some(code), Some(host), Some(reason)) => index
                    .parse::<usize>()
                    .ok()
                    .map(|index| (index, code, host, reason)),
                _ => None,
            }
        } else {
            let mut parts = record.splitn(3, '\t');
            match (parts.next(), parts.next(), parts.next()) {
                (Some(index), Some(host), Some(reason)) => index
                    .parse::<usize>()
                    .ok()
                    .map(|index| (index, "W026", host, reason)),
                _ => None,
            }
        };
        if let Some((index, code, host, reason)) = parsed {
            offline.push(QuarantinedSiteReport {
                site: host.to_owned(),
                index,
                code: code.to_owned(),
                reason: reason.to_owned(),
            });
        }
    }
    let mut codes: std::collections::HashMap<usize, String> = codes.into_iter().collect();
    for site in &mut offline {
        if let Some(code) = codes.remove(&site.index) {
            site.code = code;
        }
    }
    offline
}

/// Largest reload status file read (sites beyond it are reported as incomplete).
#[cfg(unix)]
const MAX_STATUS_BYTES: u64 = 16 * 1024 * 1024;

/// The status file as it is when two readings in a row agree: the server rewrites it in place,
/// so one reading can hold the beginning of one record and the end of the next.
#[cfg(unix)]
fn read_reload_status(path: &Path) -> Option<ReloadStatus> {
    let first = read_status_bytes(path)?;
    let again = read_status_bytes(path)?;
    (first == again)
        .then(|| parse_reload_status(first))
        .flatten()
}

#[cfg(unix)]
fn read_status_bytes(path: &Path) -> Option<Vec<u8>> {
    let md = fs::symlink_metadata(path).ok()?;
    if md.file_type().is_symlink() || !md.file_type().is_file() {
        return None;
    }
    let file = File::open(path).ok()?;
    let mut buf = Vec::with_capacity(1024);
    file.take(MAX_STATUS_BYTES + 1).read_to_end(&mut buf).ok()?;
    Some(buf)
}

#[cfg(unix)]
#[allow(clippy::too_many_lines)]
fn parse_reload_status(mut buf: Vec<u8>) -> Option<ReloadStatus> {
    // Only complete lines are read; a file cut at the limit still yields its complete records
    // (and is then reported as incomplete).
    let truncated = buf.len() as u64 > MAX_STATUS_BYTES;
    if truncated {
        let end = buf.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
        buf.truncate(end);
    }
    let text = String::from_utf8_lossy(&buf).into_owned();
    let mut pid = None;
    let mut seq = None;
    let mut status = None;
    let mut generation = None;
    let mut config_sha256 = None;
    let mut error = None;
    let mut ack = None;
    let mut format = None;
    let mut complete = false;
    let mut offline_count = None;
    let mut codes: Vec<(usize, String)> = Vec::new();
    let mut raw_offline: Vec<&str> = Vec::new();
    let mut restart_required: Vec<String> = Vec::new();
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("offline=") {
            // Parsed once the acknowledgement version is known (the layout depends on it).
            raw_offline.push(v);
            continue;
        }
        if let Some(v) = line.strip_prefix("offline_code=") {
            if let Some((index, code)) = v.split_once('\t')
                && let Ok(index) = index.parse::<usize>()
            {
                codes.push((index, code.trim().to_owned()));
            }
            continue;
        }
        if let Some(v) = line.strip_prefix("restart_required=") {
            restart_required.push(v.trim().to_owned());
            continue;
        }
        if let Some(v) = line.strip_prefix("ack=") {
            ack = v.trim().parse::<u32>().ok();
            continue;
        }
        if let Some(v) = line.strip_prefix("format=") {
            format = v.trim().parse::<u32>().ok();
            continue;
        }
        if line == "end=1" {
            complete = true;
            continue;
        }
        if let Some(v) = line.strip_prefix("offline_count=") {
            offline_count = v.trim().parse::<usize>().ok();
            continue;
        }
        if let Some(v) = line.strip_prefix("pid=") {
            pid = v.trim().parse::<u32>().ok();
        } else if let Some(v) = line.strip_prefix("seq=") {
            seq = v.trim().parse::<u64>().ok();
        } else if let Some(v) = line.strip_prefix("status=") {
            status = Some(v.trim().to_owned());
        } else if let Some(v) = line.strip_prefix("generation=") {
            generation = v.trim().parse::<u64>().ok();
        } else if let Some(v) = line.strip_prefix("config_sha256=") {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                config_sha256 = Some(trimmed.to_owned());
            }
        } else if let Some(v) = line.strip_prefix("error=") {
            error = Some(v.trim().to_owned());
        }
    }
    // The server rewrites the file in place: a record of the current format is only used
    // whole (its last line is there). Older servers wrote no such line.
    if format.is_some_and(|format| format >= 2) && !complete {
        return None;
    }
    Some(ReloadStatus {
        pid,
        seq: seq?,
        status: status?,
        generation,
        config_sha256,
        error,
        offline: parse_offline_records(ack, &raw_offline, codes),
        ack,
        restart_required,
        // A cut-off file cannot be complete.
        offline_count: offline_count
            .map(|n: usize| if truncated { n.saturating_add(1) } else { n }),
    })
}

/// Decides whether SIGHUP may be sent to `pid`, and returns the reload sequence number to
/// wait past. `None` means: not yet. The status must be complete, written by `pid` itself, and
/// say that start-up is over ("ready", or the outcome of an earlier reload).
#[cfg(unix)]
fn reload_baseline(status: Option<&ReloadStatus>, pid: u32) -> Option<u64> {
    let status = status?;
    if status.pid != Some(pid) {
        return None;
    }
    matches!(status.status.as_str(), "ready" | "ok" | "err").then_some(status.seq)
}

/// Why no matching acknowledgement arrived.
#[cfg(unix)]
#[derive(Debug)]
enum ReloadWaitError {
    /// No acknowledgement in time: the reload may still complete.
    Timeout(String),
    /// The server committed its own file, whose content differs from `--config`.
    OtherConfigCommitted(Box<ReloadStatus>, String),
    /// The server refused its own file.
    Refused(String),
}

#[cfg(unix)]
impl std::fmt::Display for ReloadWaitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Timeout(msg) | Self::OtherConfigCommitted(_, msg) | Self::Refused(msg) => {
                f.write_str(msg)
            }
        }
    }
}

#[cfg(unix)]
const RUNNING_CONFIG_COMMITTED: &str = "the server reloaded successfully, but from its own configuration file, whose content differs from the file given with --config (superseded or unknown digest). The server always reloads the file it was started with; --config only pre-validates a file. Put the new content at the running path and reload again";

#[cfg(unix)]
fn wait_for_reload_status(
    status_path: &Path,
    pid: u32,
    prev_seq: u64,
    expected_config_sha256: Option<&str>,
    timeout: Duration,
) -> Result<ReloadStatus, ReloadWaitError> {
    let deadline = Instant::now() + timeout;
    let mut mismatched_reload: Option<ReloadStatus> = None;
    loop {
        if let Some(cur) = read_reload_status(status_path)
            && cur.seq > prev_seq
            // Written by the process that was signalled (a server started meanwhile writes
            // its own records to the same file).
            && cur.pid.is_none_or(|writer| writer == pid)
        {
            let digest_matches = match (expected_config_sha256, cur.config_sha256.as_deref()) {
                (Some(exp), Some(got)) => exp == got,
                (Some(_), None) => false,
                (None, _) => true,
            };
            if digest_matches {
                return Ok(cur);
            }
            // If the live server reported an explicit reload ERROR (e.g. its own on-disk config is
            // broken while `reload --config other.kdl` pre-validated another file), surface that
            // error on this poll.
            if cur.status != "ok" {
                return Err(ReloadWaitError::Refused(format!(
                    "server reload failed on its own on-disk config (differs from --config): {}",
                    cur.error.unwrap_or(cur.status)
                )));
            }
            if Instant::now() >= deadline {
                return Err(ReloadWaitError::OtherConfigCommitted(
                    Box::new(cur),
                    RUNNING_CONFIG_COMMITTED.to_owned(),
                ));
            }
            mismatched_reload = Some(cur);
            std::thread::sleep(Duration::from_millis(25));
            continue;
        }
        if Instant::now() >= deadline {
            if let Some(cur) = mismatched_reload {
                return Err(ReloadWaitError::OtherConfigCommitted(
                    Box::new(cur),
                    RUNNING_CONFIG_COMMITTED.to_owned(),
                ));
            }
            return Err(ReloadWaitError::Timeout(
                "timed out after 20 s waiting for the server to report the reload; the signal was sent, so the reload may still complete (check server logs and run `miraserve reload` again to confirm)"
                    .to_owned(),
            ));
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Whether an acknowledgement carries the server's complete list of offline sites.
#[cfg(unix)]
fn offline_source(status: &ReloadStatus) -> Option<&'static str> {
    match (status.ack, status.offline_count) {
        (Some(version), Some(count)) if version >= 2 => Some(if count == status.offline.len() {
            "server"
        } else {
            "server_incomplete"
        }),
        // A server that lists sites without the acknowledgement version knows only some of the
        // ways a site goes offline.
        _ if !status.offline.is_empty() => Some("server_incomplete"),
        _ => None,
    }
}

#[allow(clippy::too_many_lines)]
fn send_reload_signal(
    pid: u32,
    pid_file: &Path,
    expected_config_sha256: Option<&str>,
) -> Result<ReloadAck, ReloadFailure> {
    #[cfg(unix)]
    {
        let status_path = reload_status_path_for(pid_file);
        // SIGHUP terminates a process that has not installed a handler for it, so the signal
        // is sent only on affirmative evidence that THIS process has: a complete status file,
        // written by the PID about to be signalled, that says it is past start-up. A missing,
        // partial or stale file, or one from another process, means wait; if it stays that
        // way nothing is sent.
        let startup_deadline = Instant::now() + Duration::from_secs(30);
        let before_seq = loop {
            let status = read_reload_status(&status_path);
            if let Some(seq) = reload_baseline(status.as_ref(), pid) {
                break seq;
            }
            // A complete status without a writer PID comes from a server started by an older
            // MiraServe. It will never add the PID, so say what to do instead of waiting.
            if status.as_ref().is_some_and(|s| {
                s.pid.is_none() && matches!(s.status.as_str(), "ready" | "ok" | "err")
            }) {
                return Err(ReloadFailure::refused(format!(
                    "the running server (PID {pid}) was started by an older MiraServe and cannot be reloaded by this version; restart it (for example: systemctl restart miraserve). No signal was sent"
                )));
            }
            if Instant::now() >= startup_deadline {
                return Err(ReloadFailure::refused(format!(
                    "MiraServe PID {pid} has not reported that it is ready to reload (status file '{}'); no signal was sent, try again",
                    status_path.display()
                )));
            }
            std::thread::sleep(Duration::from_millis(25));
        };

        // Use an absolute-path POSIX `kill` binary (never PATH-resolved) to remain `#![forbid(unsafe_code)]`.
        let kill_bin = ["/bin/kill", "/usr/bin/kill"]
            .into_iter()
            .find(|p| Path::new(p).is_file())
            .unwrap_or("/bin/kill");

        match std::process::Command::new(kill_bin)
            .args(["-HUP", &pid.to_string()])
            .status()
        {
            Ok(status) if status.success() => {
                // Wait up to 20s for the server's SIGHUP handler
                // to report the outcome matching `expected_config_sha256`; NEVER print another
                // reload's `"OK"` if the deadline expires with a mismatched digest!
                match wait_for_reload_status(
                    &status_path,
                    pid,
                    before_seq,
                    expected_config_sha256,
                    Duration::from_secs(20),
                ) {
                    Ok(cur) if cur.status == "ok" => {
                        let gen_note = cur
                            .generation
                            .map(|g| format!(" (generation {g})"))
                            .unwrap_or_default();
                        let offline_source = offline_source(&cur);
                        Ok(ReloadAck {
                            message: format!(
                                "OK: MiraServe PID {pid} reloaded successfully{gen_note}"
                            ),
                            running_config: false,
                            offline: cur.offline,
                            offline_source,
                            restart_required: cur.restart_required,
                        })
                    }
                    Ok(cur) => {
                        let err_msg = cur
                            .error
                            .as_deref()
                            .unwrap_or("unknown reload error (check server logs)");
                        Err(ReloadFailure::refused(format!(
                            "MiraServe PID {pid} reload failed: {err_msg}"
                        )))
                    }
                    Err(ReloadWaitError::Timeout(err_msg)) => Err(ReloadFailure {
                        message: format!("MiraServe PID {pid}: outcome unknown: {err_msg}"),
                        unknown: true,
                    }),
                    Err(ReloadWaitError::OtherConfigCommitted(cur, err_msg)) => {
                        let offline_source = offline_source(&cur);
                        Ok(ReloadAck {
                            message: format!("MiraServe PID {pid}: {err_msg}"),
                            running_config: true,
                            offline: cur.offline,
                            offline_source,
                            restart_required: cur.restart_required,
                        })
                    }
                    Err(ReloadWaitError::Refused(err_msg)) => Err(ReloadFailure::refused(format!(
                        "MiraServe PID {pid}: {err_msg}"
                    ))),
                }
            }
            Ok(status) => Err(ReloadFailure::refused(format!(
                "failed to signal PID {pid} ({kill_bin} exited with {status})"
            ))),
            Err(err) => Err(ReloadFailure::refused(format!(
                "failed to invoke {kill_bin} for PID {pid}: {err}"
            ))),
        }
    }

    #[cfg(not(unix))]
    {
        let _ = (pid_file, expected_config_sha256);
        Err(ReloadFailure::refused(format!(
            "POSIX SIGHUP reload signaling for PID {pid} is only supported on Unix; restart the service on Windows"
        )))
    }
}

/// Inputs that determine startup quarantine, `SandboxPolicy` grants, and CLI log bindings for
/// both `miraserve run` and `miraserve check --writable-set`.
pub(crate) struct StartupPolicyInputs<'a> {
    pub(crate) config_path: Option<&'a Path>,
    pub(crate) acme_dir: Option<&'a Path>,
    pub(crate) log_file: Option<&'a Path>,
    pub(crate) access_log: Option<&'a Path>,
    pub(crate) security_log: Option<&'a Path>,
    pub(crate) pid_file: Option<&'a Path>,
    pub(crate) check_stdio_aliases: bool,
    pub(crate) log_max_bytes: u64,
    pub(crate) log_keep: u32,
    pub(crate) keyd_auth_secret_file: Option<&'a Path>,
    pub(crate) no_sandbox: bool,
}

/// Returns the effective rotation cap in bytes for `--security-log` (64 MiB default when
/// `--log-max-bytes` is `0`).
pub(crate) const fn effective_security_log_max_bytes(log_max_bytes: u64) -> u64 {
    if log_max_bytes == 0 {
        DEFAULT_SECURITY_LOG_MAX_BYTES
    } else {
        log_max_bytes
    }
}

fn format_security_log_error(stage: &str, path: &Path, reason: &str) -> String {
    format!(
        "security-log startup failed at stage '{stage}' for '{}': {reason}",
        path.display()
    )
}

fn build_cli_log_specs(inputs: &StartupPolicyInputs<'_>) -> Vec<CliLogSpec> {
    let mut specs = Vec::new();
    if let Some(p) = inputs.log_file {
        specs.push(CliLogSpec {
            role: CliLogRole::Runtime,
            path: p.to_path_buf(),
            rotating: inputs.log_max_bytes > 0,
        });
    }
    if let Some(p) = inputs.access_log {
        specs.push(CliLogSpec {
            role: CliLogRole::Access,
            path: p.to_path_buf(),
            rotating: inputs.log_max_bytes > 0,
        });
    }
    if let Some(p) = inputs.security_log {
        // `--security-log` always rotates using its effective cap (64 MiB when `--log-max-bytes=0`).
        specs.push(CliLogSpec {
            role: CliLogRole::Security,
            path: p.to_path_buf(),
            rotating: true,
        });
    }
    specs
}

fn classify_bind_error_stage(reason: &str) -> &'static str {
    if reason.contains("failed to pin")
        || reason.contains("changed identity")
        || reason.contains("changed destination")
    {
        "pin"
    } else {
        "prepare"
    }
}

/// Output of the side-effect-free startup quarantine, policy derivation, and CLI log pre-binding
/// pass shared by `miraserve run` and `miraserve check --writable-set`.
pub(crate) struct PreparedStartupPolicy {
    pub(crate) policy: SandboxPolicy,
    pub(crate) prebound: Vec<PreboundLog>,
    pub(crate) log_specs: Vec<CliLogSpec>,
    pub(crate) log_file_paths: Vec<PathBuf>,
    pub(crate) log_rotation_paths: Vec<PathBuf>,
    pub(crate) secret_file_paths: Vec<PathBuf>,
    pub(crate) effective_acme_dir: Option<PathBuf>,
}

fn wrap_security_log_docroot_violations(security_log: Option<&Path>, violations: &mut [String]) {
    let Some(sec_path) = security_log else {
        return;
    };
    let sec_str = sec_path.display().to_string();
    let sec_parent = sec_path
        .parent()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    for v in violations {
        if v.contains(&sec_str) || (!sec_parent.is_empty() && v.contains(&sec_parent)) {
            *v = format_security_log_error("prepare", sec_path, v);
        }
    }
}

/// Executes the exact side-effect-free startup classification and sandbox policy preparation used
/// by `miraserve run`:
/// 1. Isolates inaccessible/escaping tenant roots and runs full docroot/ACME/secret/log overlap
///    checks (quarantining sole tenant offenders and refusing non-tenant violations).
/// 2. Builds the startup [`SandboxPolicy`] via [`miraserve_core::prepare_startup_policy`].
/// 3. Validates and pre-binds `--log-file` and `--access-log` (adding and pinning rotating log
///    directories when `log_max_bytes > 0`) without creating directories or opening log files.
///
/// Shared directly by `miraserve run` and `miraserve check --writable-set` so both commands always
/// derive the exact same policy from the same CLI flags.
fn prepare_runtime_startup_policy(
    config: &mut Config,
    inputs: &StartupPolicyInputs<'_>,
    stdio_alias_mask: &mut StdioAliasMask,
) -> Result<PreparedStartupPolicy, Vec<String>> {
    let effective_acme_dir: Option<PathBuf> =
        inputs.acme_dir.map(Path::to_path_buf).or_else(|| {
            config
                .server
                .tls
                .acme
                .as_ref()
                .map(|_| PathBuf::from(".miraserve-acme"))
        });
    let acme_path_ref = effective_acme_dir.as_deref();
    let secret_file_paths: Vec<PathBuf> = inputs
        .keyd_auth_secret_file
        .map(Path::to_path_buf)
        .into_iter()
        .collect();
    let log_specs = build_cli_log_specs(inputs);
    let log_file_paths: Vec<PathBuf> = log_specs.iter().map(|s| s.path.clone()).collect();
    let log_rotation_paths: Vec<PathBuf> = log_specs
        .iter()
        .filter(|s| s.rotating)
        .map(|s| s.path.clone())
        .collect();

    // Refuse startup if any HTTP document root resolves
    // via symlink into a forbidden directory or overlaps the effective ACME dir, config dir,
    // TLS private keys, publish stores, or active CLI log files/rotation directories.
    let startup_checks = |cfg: &Config| {
        let mut violations = miraserve_core::find_unsafe_docroots_with_secret_files(
            cfg,
            inputs.config_path,
            acme_path_ref,
            &secret_file_paths,
        );
        violations.extend(miraserve_core::find_docroot_log_overlaps(
            cfg,
            &log_file_paths,
            &log_rotation_paths,
        ));
        violations
    };
    miraserve_core::quarantine_inaccessible_tenant_roots(config);
    let mut docroot_violations = miraserve_core::lexical_log_overlaps(config, &log_file_paths);
    if docroot_violations.is_empty() {
        docroot_violations = miraserve_core::quarantine_unsafe_sites(config, startup_checks);
    }
    if !docroot_violations.is_empty() {
        wrap_security_log_docroot_violations(inputs.security_log, &mut docroot_violations);
        return Err(docroot_violations);
    }

    // A1 / finding #15: count distinct deny-list path keys (cap 4,096, E319) BEFORE building
    // any list grant at startup.
    if let Some(e319) = miraserve_config::format_deny_list_distinct_file_overflow_e319(config) {
        return Err(vec![e319]);
    }

    let config_path_opt = inputs.config_path;
    let acme_arg_opt = inputs.acme_dir;
    let extra_writable_dirs = miraserve_core::rotating_log_parent_dirs(&log_rotation_paths);
    let mut worker_sandbox_policy =
        miraserve_core::prepare_startup_policy(config, &|cfg: &Config| {
            SandboxPolicy::from_config_with_file_and_extra_paths(
                cfg,
                config_path_opt,
                acme_arg_opt,
                &secret_file_paths,
                &extra_writable_dirs,
            )
        });
    if inputs.no_sandbox {
        worker_sandbox_policy.landlock = false;
    }
    if worker_sandbox_policy.landlock
        && let Some(fail) = worker_sandbox_policy.deny_list_grant_failures().first()
    {
        return Err(vec![fail.format_e320()]);
    }

    let check_stdio_aliases = inputs.check_stdio_aliases && inputs.security_log.is_some();
    let bind_ctx = LogBindContext {
        config,
        config_path: inputs.config_path,
        acme_dir: acme_path_ref,
        secret_files: &secret_file_paths,
        aliases: SecurityLogAliasInputs::for_runtime(inputs.pid_file, check_stdio_aliases),
    };
    let prebound_res = prebind_cli_logs(
        &mut worker_sandbox_policy,
        &log_specs,
        &bind_ctx,
        inputs.log_keep,
    );
    if check_stdio_aliases {
        *stdio_alias_mask = stdio_alias_mask.merge(bind_ctx.aliases.alias_mask.get());
    }
    let prebound = prebound_res.map_err(|reason| vec![reason])?;

    Ok(PreparedStartupPolicy {
        policy: worker_sandbox_policy,
        prebound,
        log_specs,
        log_file_paths,
        log_rotation_paths,
        secret_file_paths,
        effective_acme_dir,
    })
}

/// Inspection-only counterpart to [`prepare_runtime_startup_policy`] used by
/// `miraserve check --writable-set`: runs the identical startup classification, quarantine,
/// policy derivation, and CLI log pre-binding sequence while failing immediately on any OS
/// resource exhaustion (`EMFILE`, `ENFILE`, `ENOMEM`) during classification or any policy build
/// pass (including before tenant quarantine could discard the failing grant).
#[allow(clippy::too_many_lines)]
pub(crate) fn prepare_runtime_startup_policy_for_inspection(
    config: &mut Config,
    inputs: &StartupPolicyInputs<'_>,
) -> Result<PreparedStartupPolicy, Vec<String>> {
    let effective_acme_dir: Option<PathBuf> =
        inputs.acme_dir.map(Path::to_path_buf).or_else(|| {
            config
                .server
                .tls
                .acme
                .as_ref()
                .map(|_| PathBuf::from(".miraserve-acme"))
        });
    let acme_path_ref = effective_acme_dir.as_deref();
    let secret_file_paths: Vec<PathBuf> = inputs
        .keyd_auth_secret_file
        .map(Path::to_path_buf)
        .into_iter()
        .collect();
    let log_specs = build_cli_log_specs(inputs);
    let log_file_paths: Vec<PathBuf> = log_specs.iter().map(|s| s.path.clone()).collect();
    let log_rotation_paths: Vec<PathBuf> = log_specs
        .iter()
        .filter(|s| s.rotating)
        .map(|s| s.path.clone())
        .collect();

    miraserve_core::quarantine_inaccessible_tenant_roots_for_inspection(config)
        .map_err(|err| vec![err])?;
    miraserve_core::check_docroot_classification_resources(
        config,
        inputs.config_path,
        acme_path_ref,
        &log_file_paths,
        &secret_file_paths,
    )
    .map_err(|err| vec![err.to_string()])?;

    let startup_checks = |cfg: &Config| {
        let mut violations = miraserve_core::find_unsafe_docroots_with_secret_files(
            cfg,
            inputs.config_path,
            acme_path_ref,
            &secret_file_paths,
        );
        violations.extend(miraserve_core::find_docroot_log_overlaps(
            cfg,
            &log_file_paths,
            &log_rotation_paths,
        ));
        violations
    };
    let mut docroot_violations = miraserve_core::lexical_log_overlaps(config, &log_file_paths);
    if docroot_violations.is_empty() {
        docroot_violations = miraserve_core::quarantine_unsafe_sites(config, startup_checks);
    }
    if !docroot_violations.is_empty() {
        wrap_security_log_docroot_violations(inputs.security_log, &mut docroot_violations);
        return Err(docroot_violations);
    }

    let config_path_opt = inputs.config_path;
    let acme_arg_opt = inputs.acme_dir;
    let extra_writable_dirs = miraserve_core::rotating_log_parent_dirs(&log_rotation_paths);
    let resource_err: std::cell::RefCell<Option<String>> = std::cell::RefCell::new(None);
    let mut worker_sandbox_policy =
        miraserve_core::prepare_startup_policy(config, &|cfg: &Config| {
            let policy = SandboxPolicy::from_config_with_file_and_extra_paths(
                cfg,
                config_path_opt,
                acme_arg_opt,
                &secret_file_paths,
                &extra_writable_dirs,
            );
            if resource_err.borrow().is_none()
                && let Some(first) = policy.resource_failure_grants().into_iter().next()
            {
                *resource_err.borrow_mut() = Some(first);
            }
            policy
        });
    if let Some(err) = resource_err.into_inner() {
        return Err(vec![format!(
            "sandbox policy inspection hit OS resource limit: {err}"
        )]);
    }
    if inputs.no_sandbox {
        worker_sandbox_policy.landlock = false;
    }

    let check_stdio_aliases = inputs.check_stdio_aliases && inputs.security_log.is_some();
    let bind_ctx = LogBindContext {
        config,
        config_path: inputs.config_path,
        acme_dir: acme_path_ref,
        secret_files: &secret_file_paths,
        aliases: SecurityLogAliasInputs::for_runtime(inputs.pid_file, check_stdio_aliases),
    };
    let prebound = prebind_cli_logs(
        &mut worker_sandbox_policy,
        &log_specs,
        &bind_ctx,
        inputs.log_keep,
    )
    .map_err(|reason| vec![reason])?;

    Ok(PreparedStartupPolicy {
        policy: worker_sandbox_policy,
        prebound,
        log_specs,
        log_file_paths,
        log_rotation_paths,
        secret_file_paths,
        effective_acme_dir,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CliLogRole {
    Runtime,
    Access,
    Security,
}

impl CliLogRole {
    const fn flag_name(self) -> &'static str {
        match self {
            Self::Runtime => "--log-file",
            Self::Access => "--access-log",
            Self::Security => "--security-log",
        }
    }
}

/// One configured CLI log destination (`--log-file` / `--access-log` / `--security-log`).
pub(crate) struct CliLogSpec {
    role: CliLogRole,
    path: PathBuf,
    rotating: bool,
}

/// Classification of one standard output stream (`stdout` or `stderr`) before comparing against
/// `--security-log` destinations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(unix), allow(dead_code))]
enum StdioStreamProbe {
    /// Positively known not to be a regular file (e.g., pipe, TTY, socket, `/dev/null`, or
    /// non-Unix platform): always cleared for startup diagnostics.
    NonRegular,
    /// Open Unix regular file with OS identity `(st_dev, st_ino)`.
    Regular((u64, u64)),
    /// Stream metadata could not be inspected (`fstat` failed): never cleared.
    Unknown,
}

/// Diagnostic clearance state for one standard output stream (`stdout` or `stderr`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StdioStreamClearance {
    /// Positively cleared: either not a regular file, or a regular file proven disjoint from
    /// every inspected security-log destination set.
    Cleared,
    /// Not cleared: stream metadata failed or inspecting a destination set failed, so this
    /// regular-file stream was not positively proven disjoint.
    Uncleared,
    /// Known to alias `--security-log`, one of its backups, or `<security-log>.lock`.
    Aliased,
}

impl StdioStreamClearance {
    const fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Self::Aliased, _) | (_, Self::Aliased) => Self::Aliased,
            (Self::Uncleared, _) | (_, Self::Uncleared) => Self::Uncleared,
            (Self::Cleared, Self::Cleared) => Self::Cleared,
        }
    }

    const fn is_cleared(self) -> bool {
        matches!(self, Self::Cleared)
    }

    const fn is_aliased(self) -> bool {
        matches!(self, Self::Aliased)
    }
}

/// Tracks diagnostic clearance for `stdout` and `stderr` with respect to `--security-log`,
/// its `.1..=log_keep` backups, and `<security-log>.lock`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StdioAliasMask {
    stdout: StdioStreamClearance,
    stderr: StdioStreamClearance,
}

impl Default for StdioAliasMask {
    fn default() -> Self {
        Self::all_cleared()
    }
}

impl StdioAliasMask {
    const fn all_cleared() -> Self {
        Self {
            stdout: StdioStreamClearance::Cleared,
            stderr: StdioStreamClearance::Cleared,
        }
    }

    fn merge(self, other: Self) -> Self {
        #[cfg(test)]
        TEST_CLEARANCE_MERGES.with(|c| c.set(c.get().saturating_add(1)));
        Self {
            stdout: self.stdout.merge(other.stdout),
            stderr: self.stderr.merge(other.stderr),
        }
    }

    /// Chooses the startup diagnostic stream using only streams that are positively cleared
    /// (not a regular file, or a regular file proven disjoint from the full destination set).
    const fn diag_stream(self) -> StartupDiagStream {
        if self.stderr.is_cleared() {
            StartupDiagStream::Stderr
        } else if self.stdout.is_cleared() {
            StartupDiagStream::Stdout
        } else {
            StartupDiagStream::Suppress
        }
    }
}

/// Safe startup diagnostic destination chosen BEFORE writing any refusal output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StartupDiagStream {
    Stderr,
    Stdout,
    Suppress,
}

impl StartupDiagStream {
    fn write_line(self, line: &str) {
        #[cfg(all(test, unix))]
        if TEST_STDIO_OVERRIDE.with(|cell| {
            let mut borrow = cell.borrow_mut();
            let Some(ov) = borrow.as_mut() else {
                return false;
            };
            match self {
                Self::Stderr => {
                    if let Some(file) = ov.stderr.as_mut() {
                        let _ = writeln!(file, "{line}");
                    }
                }
                Self::Stdout => {
                    if let Some(file) = ov.stdout.as_mut() {
                        let _ = writeln!(file, "{line}");
                    }
                }
                Self::Suppress => {}
            }
            true
        }) {
            return;
        }
        match self {
            Self::Stderr => {
                let mut stderr = io::stderr().lock();
                let _ = writeln!(stderr, "{line}");
            }
            Self::Stdout => {
                let mut stdout = io::stdout().lock();
                let _ = writeln!(stdout, "{line}");
            }
            Self::Suppress => {}
        }
    }
}

/// Additional non-log files whose identities (and parent+name for not-yet-existing PID/reload
/// companions) must never alias `--security-log`, its backups, or its `.lock` file.
struct SecurityLogAliasInputs<'a> {
    pid_file: Option<&'a Path>,
    /// `true` only when security-log stdio inspection is active (`--security-log` is set).
    /// When `false`, every clearance merge callback is a no-op.
    stdio_inspection_active: bool,
    stdout_probe: StdioStreamProbe,
    stderr_probe: StdioStreamProbe,
    alias_mask: Cell<StdioAliasMask>,
}

impl Default for SecurityLogAliasInputs<'_> {
    fn default() -> Self {
        Self {
            pid_file: None,
            stdio_inspection_active: false,
            stdout_probe: StdioStreamProbe::NonRegular,
            stderr_probe: StdioStreamProbe::NonRegular,
            alias_mask: Cell::new(StdioAliasMask::all_cleared()),
        }
    }
}

impl<'a> SecurityLogAliasInputs<'a> {
    fn for_runtime(pid_file: Option<&'a Path>, check_stdio_aliases: bool) -> Self {
        let (stdout_probe, stderr_probe) = if check_stdio_aliases {
            probe_stdio_streams()
        } else {
            (StdioStreamProbe::NonRegular, StdioStreamProbe::NonRegular)
        };
        let initial_mask = StdioAliasMask {
            stdout: match stdout_probe {
                StdioStreamProbe::Unknown => StdioStreamClearance::Uncleared,
                StdioStreamProbe::NonRegular | StdioStreamProbe::Regular(_) => {
                    StdioStreamClearance::Cleared
                }
            },
            stderr: match stderr_probe {
                StdioStreamProbe::Unknown => StdioStreamClearance::Uncleared,
                StdioStreamProbe::NonRegular | StdioStreamProbe::Regular(_) => {
                    StdioStreamClearance::Cleared
                }
            },
        };
        Self {
            pid_file,
            stdio_inspection_active: check_stdio_aliases,
            stdout_probe,
            stderr_probe,
            alias_mask: Cell::new(initial_mask),
        }
    }

    fn is_empty(&self) -> bool {
        self.pid_file.is_none()
            && self.stdout_probe == StdioStreamProbe::NonRegular
            && self.stderr_probe == StdioStreamProbe::NonRegular
    }

    /// Marks every regular-file (or uninspectable) `stdout`/`stderr` stream as not cleared when
    /// inspecting any destination set fails, preventing refusal diagnostics from reaching an
    /// uncleared regular file. No-op unless security-log stdio inspection is active.
    fn mark_inspection_failed(&self) {
        if !self.stdio_inspection_active {
            return;
        }
        let failed = StdioAliasMask {
            stdout: match self.stdout_probe {
                StdioStreamProbe::NonRegular => StdioStreamClearance::Cleared,
                StdioStreamProbe::Regular(_) | StdioStreamProbe::Unknown => {
                    StdioStreamClearance::Uncleared
                }
            },
            stderr: match self.stderr_probe {
                StdioStreamProbe::NonRegular => StdioStreamClearance::Cleared,
                StdioStreamProbe::Regular(_) | StdioStreamProbe::Unknown => {
                    StdioStreamClearance::Uncleared
                }
            },
        };
        self.alias_mask.set(self.alias_mask.get().merge(failed));
    }

    fn record_sec_ids(&self, sec_ids: &HashSet<(u64, u64)>) -> StdioAliasMask {
        if !self.stdio_inspection_active {
            return StdioAliasMask::all_cleared();
        }
        let classify = |probe: StdioStreamProbe| match probe {
            StdioStreamProbe::NonRegular => StdioStreamClearance::Cleared,
            StdioStreamProbe::Unknown => StdioStreamClearance::Uncleared,
            StdioStreamProbe::Regular(sid) => {
                if sec_ids.contains(&sid) {
                    StdioStreamClearance::Aliased
                } else {
                    StdioStreamClearance::Cleared
                }
            }
        };
        let detected = StdioAliasMask {
            stdout: classify(self.stdout_probe),
            stderr: classify(self.stderr_probe),
        };
        let merged = self.alias_mask.get().merge(detected);
        self.alias_mask.set(merged);
        detected
    }

    fn record_optional_ids(&self, ids: &[Option<(u64, u64)>]) -> StdioAliasMask {
        if !self.stdio_inspection_active {
            return StdioAliasMask::all_cleared();
        }
        let classify = |probe: StdioStreamProbe| match probe {
            StdioStreamProbe::NonRegular => StdioStreamClearance::Cleared,
            StdioStreamProbe::Unknown => StdioStreamClearance::Uncleared,
            StdioStreamProbe::Regular(sid) => {
                if ids.contains(&Some(sid)) {
                    StdioStreamClearance::Aliased
                } else {
                    StdioStreamClearance::Cleared
                }
            }
        };
        let detected = StdioAliasMask {
            stdout: classify(self.stdout_probe),
            stderr: classify(self.stderr_probe),
        };
        let merged = self.alias_mask.get().merge(detected);
        self.alias_mask.set(merged);
        detected
    }
}

/// Probes whether Unix regular-file `stdout` or `stderr` currently points to `--security-log`,
/// any of its `.1..=log_keep` backups, or `<security-log>.lock`, using the same streaming pinned
/// scan (`collect_identities_once_per_directory`) and destination verification
/// (`PinnedLogDir::verify_configured_destination`) as the overlap checks.
///
/// Clearance is all-or-nothing: a regular-file stream returns `Cleared` only if every step
/// completes without error (parent resolution/open, `verify_configured_destination`, every
/// directory iterator item, and every entry identity lookup) and no scanned security entry
/// (active file, backup, or `.lock` sidecar) is a symbolic link. `NotFound` of the parent
/// directory alone counts as "no destination files exist" (`Cleared`); `NotFound` of an
/// individual entry is ignored. Any other error — including a mid-scan iterator error, a changed
/// pin, or a symbolic link at a scanned backup or sidecar name — leaves every regular-file stream
/// `Uncleared`.
fn probe_security_log_stdio_aliases(sec_path: &Path, log_keep: u32) -> StdioAliasMask {
    let (stdout_probe, stderr_probe) = probe_stdio_streams();
    probe_security_log_stdio_aliases_with_streams(sec_path, log_keep, stdout_probe, stderr_probe)
}

fn probe_security_log_stdio_aliases_with_streams(
    sec_path: &Path,
    log_keep: u32,
    stdout_probe: StdioStreamProbe,
    stderr_probe: StdioStreamProbe,
) -> StdioAliasMask {
    let uncleared = StdioAliasMask {
        stdout: match stdout_probe {
            StdioStreamProbe::NonRegular => StdioStreamClearance::Cleared,
            StdioStreamProbe::Regular(_) | StdioStreamProbe::Unknown => {
                StdioStreamClearance::Uncleared
            }
        },
        stderr: match stderr_probe {
            StdioStreamProbe::NonRegular => StdioStreamClearance::Cleared,
            StdioStreamProbe::Regular(_) | StdioStreamProbe::Unknown => {
                StdioStreamClearance::Uncleared
            }
        },
    };
    let cleared = StdioAliasMask {
        stdout: match stdout_probe {
            StdioStreamProbe::Unknown => StdioStreamClearance::Uncleared,
            StdioStreamProbe::NonRegular | StdioStreamProbe::Regular(_) => {
                StdioStreamClearance::Cleared
            }
        },
        stderr: match stderr_probe {
            StdioStreamProbe::Unknown => StdioStreamClearance::Uncleared,
            StdioStreamProbe::NonRegular | StdioStreamProbe::Regular(_) => {
                StdioStreamClearance::Cleared
            }
        },
    };
    if !matches!(stdout_probe, StdioStreamProbe::Regular(_))
        && !matches!(stderr_probe, StdioStreamProbe::Regular(_))
    {
        return cleared;
    }

    let Ok(base) = extract_log_file_name(sec_path) else {
        return uncleared;
    };
    let abs_sec = if sec_path.is_absolute() {
        sec_path.to_path_buf()
    } else {
        let Ok(cwd) = std::env::current_dir() else {
            return uncleared;
        };
        cwd.join(sec_path)
    };
    let Some(parent) = abs_sec.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return uncleared;
    };
    let real_parent = match fs::canonicalize(parent) {
        Ok(canon) => canon,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return cleared,
        Err(_) => return uncleared,
    };
    let Ok(pinned_dir) = PinnedWritableDir::open_validated(&real_parent) else {
        return uncleared;
    };
    let Ok(pinned_log) = PinnedLogDir::new(sec_path, pinned_dir, true) else {
        return uncleared;
    };
    if pinned_log.verify_configured_destination().is_err() {
        return uncleared;
    }
    let spec = DirScanSpec {
        dir: &pinned_log.dir,
        base: &base,
        rotating: true,
        extra_identity_name: Some(security_log_lock_file_name(&base)),
    };
    let Ok(identity_sets) = collect_identities_once_per_directory(&[spec], log_keep, sec_path)
    else {
        return uncleared;
    };
    if pinned_log.verify_configured_destination().is_err() {
        return uncleared;
    }

    let Some(sec_scan) = identity_sets.first() else {
        return uncleared;
    };
    if sec_scan.saw_symlink {
        return uncleared;
    }
    let sec_ids = &sec_scan.ids;
    let classify = |probe: StdioStreamProbe| match probe {
        StdioStreamProbe::NonRegular => StdioStreamClearance::Cleared,
        StdioStreamProbe::Unknown => StdioStreamClearance::Uncleared,
        StdioStreamProbe::Regular(sid) => {
            if sec_ids.contains(&sid) {
                StdioStreamClearance::Aliased
            } else {
                StdioStreamClearance::Cleared
            }
        }
    };
    StdioAliasMask {
        stdout: classify(stdout_probe),
        stderr: classify(stderr_probe),
    }
}

#[cfg(unix)]
fn probe_fd_stream<Fd: std::os::fd::AsFd>(fd: Fd) -> StdioStreamProbe {
    use rustix::fs::{FileType, fstat};

    match fstat(fd) {
        Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::RegularFile => {
            #[allow(clippy::cast_sign_loss, clippy::unnecessary_cast)]
            let dev = st.st_dev as u64;
            #[allow(clippy::cast_sign_loss, clippy::unnecessary_cast)]
            let ino = st.st_ino as u64;
            StdioStreamProbe::Regular((dev, ino))
        }
        Ok(_) => StdioStreamProbe::NonRegular,
        Err(_) => StdioStreamProbe::Unknown,
    }
}

#[cfg(unix)]
fn probe_stdio_streams() -> (StdioStreamProbe, StdioStreamProbe) {
    #[cfg(test)]
    if let Some(res) = TEST_STDIO_OVERRIDE.with(|cell| {
        cell.borrow_mut().as_mut().map(|ov| {
            ov.probe_calls = ov.probe_calls.saturating_add(1);
            let stdout = if ov.stdout_fstat_fails {
                StdioStreamProbe::Unknown
            } else {
                ov.stdout
                    .as_ref()
                    .map_or(StdioStreamProbe::NonRegular, probe_fd_stream)
            };
            let stderr = if ov.stderr_fstat_fails {
                StdioStreamProbe::Unknown
            } else {
                ov.stderr
                    .as_ref()
                    .map_or(StdioStreamProbe::NonRegular, probe_fd_stream)
            };
            (stdout, stderr)
        })
    }) {
        return res;
    }
    (probe_fd_stream(io::stdout()), probe_fd_stream(io::stderr()))
}

#[cfg(not(unix))]
const fn probe_stdio_streams() -> (StdioStreamProbe, StdioStreamProbe) {
    (StdioStreamProbe::NonRegular, StdioStreamProbe::NonRegular)
}

/// Inputs shared by every log destination check.
struct LogBindContext<'a> {
    config: &'a Config,
    config_path: Option<&'a Path>,
    acme_dir: Option<&'a Path>,
    secret_files: &'a [PathBuf],
    aliases: SecurityLogAliasInputs<'a>,
}

/// Result of the pre-creation validation pass for one configured log.
pub(crate) struct PreboundLog {
    validated: LogDirBinding,
    pinned: Option<PinnedLogDir>,
}

fn bind_cli_log(
    policy: &mut SandboxPolicy,
    spec: &CliLogSpec,
    ctx: &LogBindContext<'_>,
) -> Result<LogDirBinding, String> {
    let res = if spec.rotating {
        policy.bind_log_rotation_dir(
            &spec.path,
            ctx.config,
            ctx.config_path,
            ctx.acme_dir,
            ctx.secret_files,
        )
    } else {
        bind_log_file_dir(&spec.path, ctx.config)
    };
    res.map_err(|reason| {
        if spec.role == CliLogRole::Security {
            format_security_log_error(classify_bind_error_stage(&reason), &spec.path, &reason)
        } else {
            reason
        }
    })
}

fn bytes_match_file_name(a: &[u8], b: &[u8]) -> bool {
    #[cfg(any(windows, target_os = "macos"))]
    {
        a.eq_ignore_ascii_case(b)
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        a == b
    }
}

fn file_names_match(a: &OsStr, b: &OsStr) -> bool {
    bytes_match_file_name(a.as_encoded_bytes(), b.as_encoded_bytes())
}

/// Lexical check: returns `true` when `candidate` equals `<base>.<k>` for some integer
/// `1 <= k <= keep` (ASCII case-folding on macOS/Windows, exact bytes elsewhere).
fn is_rotated_name_of(candidate: &OsStr, base: &OsStr, keep: u32) -> bool {
    let cand = candidate.as_encoded_bytes();
    let base_b = base.as_encoded_bytes();
    if cand.len() <= base_b.len().saturating_add(1) {
        return false;
    }
    let Some((head, tail)) = cand.split_at_checked(base_b.len()) else {
        return false;
    };
    if !bytes_match_file_name(head, base_b) {
        return false;
    }
    let Some(suffix) = tail.strip_prefix(b".") else {
        return false;
    };
    if suffix.is_empty() || suffix.first() == Some(&b'0') || !suffix.iter().all(u8::is_ascii_digit)
    {
        return false;
    }
    std::str::from_utf8(suffix)
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .is_some_and(|n| n >= 1 && n <= keep)
}

/// Parses a trailing `.N` backup index (`1 <= N <= keep`, no leading zero) from any directory
/// entry name without filtering the prefix so the filesystem resolves case and Unicode
/// normalization when the configured spelling `base.N` is looked up.
fn parse_trailing_backup_index(name: &OsStr, keep: u32) -> Option<u32> {
    let bytes = name.as_encoded_bytes();
    let dot_pos = bytes.iter().rposition(|&b| b == b'.')?;
    if dot_pos == 0 {
        return None;
    }
    let suffix = bytes.get(dot_pos + 1..)?;
    if suffix.is_empty() || suffix.first() == Some(&b'0') || !suffix.iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    std::str::from_utf8(suffix)
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&n| n >= 1 && n <= keep)
}

fn security_log_lock_file_name(base: &OsStr) -> OsString {
    let mut os = base.to_os_string();
    os.push(".lock");
    os
}

fn security_log_lock_path(sec_path: &Path) -> PathBuf {
    let mut os = sec_path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

/// Checks in O(1) whether `{a_base} U {a_base.1..=keep}` (if `a_rotating`) intersects
/// `{b_base} U {b_base.1..=keep}` (if `b_rotating`). The `.lock` file is intentionally excluded
/// from lexical overlap names and checked by OS file identity instead.
fn rotating_destination_names_overlap(
    a_base: &OsStr,
    a_rotating: bool,
    b_base: &OsStr,
    b_rotating: bool,
    log_keep: u32,
) -> Option<(OsString, OsString)> {
    let keep = log_keep.max(1);
    if file_names_match(a_base, b_base) {
        return Some((a_base.to_os_string(), b_base.to_os_string()));
    }
    if a_rotating && is_rotated_name_of(b_base, a_base, keep) {
        return Some((b_base.to_os_string(), b_base.to_os_string()));
    }
    if b_rotating && is_rotated_name_of(a_base, b_base, keep) {
        return Some((a_base.to_os_string(), a_base.to_os_string()));
    }
    None
}

fn extract_log_file_name(path: &Path) -> Result<OsString, String> {
    path.file_name()
        .filter(|n| !n.is_empty())
        .map(OsStr::to_os_string)
        .ok_or_else(|| format!("log path '{}' has no file name", path.display()))
}

struct DirScanSpec<'a> {
    dir: &'a PinnedWritableDir,
    base: &'a OsStr,
    rotating: bool,
    /// Additional exact entry name in `dir` included in identity checks (such as
    /// `<security-log>.lock`).
    extra_identity_name: Option<OsString>,
}

#[cfg(all(test, unix))]
struct TestStdioOverride {
    stdout: Option<File>,
    stderr: Option<File>,
    stdout_fstat_fails: bool,
    stderr_fstat_fails: bool,
    probe_calls: usize,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TestEnumerationFault {
    None,
    OnOpen,
    MidScan {
        after_entries: usize,
        kind: io::ErrorKind,
    },
}

#[cfg(test)]
thread_local! {
    static TEST_OVERLAP_DIR_ENUMERATIONS: Cell<usize> = const { Cell::new(0) };
    static TEST_SECURITY_LOG_STARTUP_EVENTS: RefCell<Vec<&'static str>> =
        const { RefCell::new(Vec::new()) };
    static TEST_QUERY_FILE_LEN_CALLS: Cell<usize> = const { Cell::new(0) };
    static TEST_ENUMERATION_FAULT: Cell<TestEnumerationFault> =
        const { Cell::new(TestEnumerationFault::None) };
    static TEST_LOOKUP_FAULT: Cell<bool> = const { Cell::new(false) };
    static TEST_CLEARANCE_MERGES: Cell<usize> = const { Cell::new(0) };
    #[cfg(unix)]
    static TEST_STDIO_OVERRIDE: RefCell<Option<TestStdioOverride>> = const { RefCell::new(None) };
}

#[cfg(test)]
fn reset_clearance_merges() {
    TEST_CLEARANCE_MERGES.with(|c| c.set(0));
}

#[cfg(test)]
fn clearance_merges() -> usize {
    TEST_CLEARANCE_MERGES.with(Cell::get)
}

#[cfg(test)]
fn reset_query_file_len_calls() {
    TEST_QUERY_FILE_LEN_CALLS.with(|c| c.set(0));
}

#[cfg(test)]
fn query_file_len_calls() -> usize {
    TEST_QUERY_FILE_LEN_CALLS.with(Cell::get)
}

#[cfg(test)]
fn reset_overlap_dir_enumerations() {
    TEST_OVERLAP_DIR_ENUMERATIONS.with(|c| c.set(0));
}

#[cfg(test)]
fn overlap_dir_enumerations() -> usize {
    TEST_OVERLAP_DIR_ENUMERATIONS.with(Cell::get)
}

#[cfg(test)]
fn reset_security_log_startup_events() {
    TEST_SECURITY_LOG_STARTUP_EVENTS.with(|v| v.borrow_mut().clear());
}

#[cfg(test)]
fn take_security_log_startup_events() -> Vec<&'static str> {
    TEST_SECURITY_LOG_STARTUP_EVENTS.with(|v| std::mem::take(&mut *v.borrow_mut()))
}

#[cfg(test)]
fn record_security_log_startup_event(stage: &'static str) {
    TEST_SECURITY_LOG_STARTUP_EVENTS.with(|v| v.borrow_mut().push(stage));
}

#[derive(Default, Clone)]
struct ScannedTargetIdentities {
    ids: HashSet<(u64, u64)>,
    saw_symlink: bool,
}

fn inspect_entry_identity_prepare(
    dir: &PinnedWritableDir,
    name: &OsStr,
    sec_path: &Path,
) -> Result<Option<PinnedEntryIdentity>, String> {
    #[cfg(test)]
    if TEST_LOOKUP_FAULT.with(Cell::get) {
        return Err(format_security_log_error(
            "prepare",
            sec_path,
            &format!(
                "failed to inspect entry '{}' in '{}': injected path lookup error",
                name.to_string_lossy(),
                dir.path.display()
            ),
        ));
    }
    dir.entry_identity_info(name).map_err(|err| {
        format_security_log_error(
            "prepare",
            sec_path,
            &format!(
                "failed to inspect entry '{}' in '{}': {err}",
                name.to_string_lossy(),
                dir.path.display()
            ),
        )
    })
}

fn inspect_path_identity_prepare(
    path: &Path,
    label: &str,
    sec_path: &Path,
) -> Result<Option<(u64, u64)>, String> {
    path_identity(path).map_err(|err| {
        format_security_log_error(
            "prepare",
            sec_path,
            &format!("failed to inspect {label} '{}': {err}", path.display()),
        )
    })
}

fn for_each_pinned_entry_name<F>(dir: &PinnedWritableDir, visit: F) -> io::Result<()>
where
    F: FnMut(&OsStr) -> io::Result<()>,
{
    #[cfg(test)]
    {
        let mut visit = visit;
        TEST_OVERLAP_DIR_ENUMERATIONS.with(|c| c.set(c.get().saturating_add(1)));
        let fault = TEST_ENUMERATION_FAULT.with(Cell::get);
        if matches!(fault, TestEnumerationFault::OnOpen) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "injected directory enumeration error",
            ));
        }
        let mut seen_entries = 0_usize;
        dir.for_each_entry_name(|entry_name| {
            if let TestEnumerationFault::MidScan {
                after_entries,
                kind,
            } = fault
            {
                if seen_entries >= after_entries {
                    return Err(io::Error::new(
                        kind,
                        "injected mid-scan directory iterator error",
                    ));
                }
                seen_entries = seen_entries.saturating_add(1);
            }
            visit(entry_name)
        })
    }
    #[cfg(not(test))]
    {
        dir.for_each_entry_name(visit)
    }
}

/// Collects OS file identities for every target in `targets`:
/// - Every target checks its configured basename (and any `extra_identity_name`, such as
///   `<security-log>.lock`) with a direct pinned lookup.
/// - Non-rotating targets are never enumerated.
/// - Distinct pinned directories containing at least one rotating target are enumerated ONCE:
///   every entry ending in `.N` (`1 <= N <= keep`) contributes a deduplicated `N`, and each
///   rotating target in that directory looks up its configured `base.N` spelling through the
///   pinned directory so the filesystem decides case and Unicode normalization.
fn collect_identities_once_per_directory(
    targets: &[DirScanSpec<'_>],
    log_keep: u32,
    sec_path: &Path,
) -> Result<Vec<ScannedTargetIdentities>, String> {
    let keep = log_keep.max(1);
    let mut results: Vec<ScannedTargetIdentities> =
        vec![ScannedTargetIdentities::default(); targets.len()];

    for (idx, spec) in targets.iter().enumerate() {
        if let Some(info) = inspect_entry_identity_prepare(spec.dir, spec.base, sec_path)?
            && let Some(scan) = results.get_mut(idx)
        {
            scan.ids.insert(info.id);
            if info.is_symlink {
                scan.saw_symlink = true;
            }
        }
        if let Some(extra) = spec.extra_identity_name.as_deref()
            && let Some(info) = inspect_entry_identity_prepare(spec.dir, extra, sec_path)?
            && let Some(scan) = results.get_mut(idx)
        {
            scan.ids.insert(info.id);
            if info.is_symlink {
                scan.saw_symlink = true;
            }
        }
    }

    // Group only rotating targets by distinct pinned directory identity so non-rotating logs are
    // never enumerated and each participating directory is enumerated at most once per stage.
    let mut groups: Vec<(&PinnedWritableDir, Vec<usize>)> = Vec::new();
    for (idx, spec) in targets.iter().enumerate() {
        if !spec.rotating {
            continue;
        }
        if let Some((_, members)) = groups
            .iter_mut()
            .find(|(dir, _)| dir.same_directory(spec.dir))
        {
            members.push(idx);
        } else {
            groups.push((spec.dir, vec![idx]));
        }
    }

    for (dir, member_indices) in groups {
        let mut seen_indices: HashSet<u32> = HashSet::new();
        let mut inspect_err: Option<String> = None;
        let enum_res = for_each_pinned_entry_name(dir, |entry_name| {
            let Some(n) = parse_trailing_backup_index(entry_name, keep) else {
                return Ok(());
            };
            if !seen_indices.insert(n) {
                return Ok(());
            }
            for &idx in &member_indices {
                let Some(spec) = targets.get(idx) else {
                    continue;
                };
                let configured = rotated_file_name(spec.base, n);
                match inspect_entry_identity_prepare(dir, &configured, sec_path) {
                    Ok(Some(info)) => {
                        if let Some(scan) = results.get_mut(idx) {
                            scan.ids.insert(info.id);
                            if info.is_symlink {
                                scan.saw_symlink = true;
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(msg) => {
                        inspect_err = Some(msg);
                        return Err(io::Error::other("destination inspection failed"));
                    }
                }
            }
            Ok(())
        });
        if let Some(msg) = inspect_err {
            return Err(msg);
        }
        enum_res.map_err(|err| {
            format_security_log_error(
                "prepare",
                sec_path,
                &format!(
                    "failed to inspect log directory '{}': {err}",
                    dir.path.display()
                ),
            )
        })?;
    }
    Ok(results)
}

/// Checks `--pid-file`, `<pid-file>.reload`, and (on Unix) regular-file `stdout`/`stderr` against
/// the security log's active file, backups (`1..=keep`), and `.lock` file.
fn check_security_log_alias_overlaps(
    sec_path: &Path,
    sec_base: &OsStr,
    sec_real_parent: &Path,
    sec_pin: Option<&PinnedWritableDir>,
    sec_ids: &HashSet<(u64, u64)>,
    log_keep: u32,
    aliases: &SecurityLogAliasInputs<'_>,
) -> Result<(), String> {
    // Record aliased stdout/stderr BEFORE any early return so diagnostics never target an aliased
    // stream even if `--pid-file` or another check also fails.
    let stdio_mask = aliases.record_sec_ids(sec_ids);
    if let Some(pid_path) = aliases.pid_file {
        let reload_path = reload_status_path_for(pid_path);
        for (label, alias_path) in [
            ("--pid-file", pid_path),
            ("--pid-file (.reload)", reload_path.as_path()),
        ] {
            let abs_alias = if alias_path.is_absolute() {
                Cow::Borrowed(alias_path)
            } else {
                Cow::Owned(
                    std::env::current_dir()
                        .map_or_else(|_| alias_path.to_path_buf(), |cwd| cwd.join(alias_path)),
                )
            };
            if let (Some(alias_parent), Some(alias_base)) = (
                abs_alias.parent().filter(|p| !p.as_os_str().is_empty()),
                abs_alias.file_name().filter(|n| !n.is_empty()),
            ) {
                let alias_parent_id = inspect_path_identity_prepare(alias_parent, label, sec_path)
                    .inspect_err(|_| aliases.mark_inspection_failed())?;
                let same_parent = match (
                    sec_pin.and_then(PinnedWritableDir::directory_identity),
                    alias_parent_id,
                ) {
                    (Some(sec_dir_id), Some(ap_id)) => sec_dir_id == ap_id,
                    _ => file_names_match(sec_real_parent.as_os_str(), alias_parent.as_os_str()),
                };
                if same_parent
                    && let Some((sn, on)) = rotating_destination_names_overlap(
                        sec_base, true, alias_base, false, log_keep,
                    )
                {
                    return Err(format_security_log_error(
                        "prepare",
                        sec_path,
                        &format!(
                            "destination '{}' overlaps {label} destination '{}'",
                            sn.to_string_lossy(),
                            on.to_string_lossy(),
                        ),
                    ));
                }
            }
            if let Some(alias_id) = inspect_path_identity_prepare(alias_path, label, sec_path)
                .inspect_err(|_| aliases.mark_inspection_failed())?
                && sec_ids.contains(&alias_id)
            {
                return Err(format_security_log_error(
                    "prepare",
                    sec_path,
                    &format!("destination shares file identity with {label}"),
                ));
            }
        }
    }
    match (
        stdio_mask.stdout.is_aliased(),
        stdio_mask.stderr.is_aliased(),
    ) {
        (true, true) => {
            return Err(format_security_log_error(
                "prepare",
                sec_path,
                "destination shares file identity with stdout and stderr",
            ));
        }
        (true, false) => {
            return Err(format_security_log_error(
                "prepare",
                sec_path,
                "destination shares file identity with stdout",
            ));
        }
        (false, true) => {
            return Err(format_security_log_error(
                "prepare",
                sec_path,
                "destination shares file identity with stderr",
            ));
        }
        (false, false) => {}
    }
    Ok(())
}

struct OtherLogIdentitySpec<'a> {
    flag: &'static str,
    dir: &'a PinnedWritableDir,
    base: &'a OsStr,
    rotating: bool,
    opened_id: Option<(u64, u64)>,
}

/// Scans the security log's pinned directory (active + backups + `.lock`) alongside each pinned
/// other log destination, rejects any shared OS file identity, and returns the security log's
/// full identity set for alias checks.
fn scan_and_check_log_identities(
    sec_dir: &PinnedWritableDir,
    sec_base: &OsStr,
    sec_path: &Path,
    extra_sec_ids: &[Option<(u64, u64)>],
    others: &[OtherLogIdentitySpec<'_>],
    log_keep: u32,
    aliases: &SecurityLogAliasInputs<'_>,
) -> Result<HashSet<(u64, u64)>, String> {
    let mut scan_specs = Vec::with_capacity(1 + others.len());
    scan_specs.push(DirScanSpec {
        dir: sec_dir,
        base: sec_base,
        rotating: true,
        extra_identity_name: Some(security_log_lock_file_name(sec_base)),
    });
    for other in others {
        scan_specs.push(DirScanSpec {
            dir: other.dir,
            base: other.base,
            rotating: other.rotating,
            extra_identity_name: None,
        });
    }
    let mut identity_sets = collect_identities_once_per_directory(&scan_specs, log_keep, sec_path)
        .inspect_err(|_| aliases.mark_inspection_failed())?;
    if let Some(sec_scan) = identity_sets.first_mut() {
        if sec_scan.saw_symlink {
            aliases.mark_inspection_failed();
        }
        for &extra_id in extra_sec_ids {
            if let Some(id) = extra_id {
                sec_scan.ids.insert(id);
            }
        }
    }
    for (idx, other) in others.iter().enumerate() {
        if let (Some(oid), Some(other_scan)) = (other.opened_id, identity_sets.get_mut(idx + 1)) {
            other_scan.ids.insert(oid);
        }
    }
    let sec_ids = identity_sets
        .first()
        .map(|s| s.ids.clone())
        .unwrap_or_default();
    let _ = aliases.record_sec_ids(&sec_ids);
    for (other, other_scan) in others.iter().zip(identity_sets.iter().skip(1)) {
        if !sec_ids.is_disjoint(&other_scan.ids) {
            return Err(format_security_log_error(
                "prepare",
                sec_path,
                &format!("destination shares file identity with {}", other.flag),
            ));
        }
    }
    Ok(sec_ids)
}

/// Rejects any overlap between `--security-log` (active + `.1..=keep` backups + `.lock` identity)
/// and `--access-log`, `--log-file`, `--pid-file`, `<pid-file>.reload`, or regular-file
/// `stdout`/`stderr`, comparing BOTH pinned parent directory identity + filename (for absent
/// destinations) AND OS file identity (for existing destinations).
fn check_security_log_overlaps_prebound(
    specs: &[CliLogSpec],
    prebound: &[PreboundLog],
    log_keep: u32,
    aliases: &SecurityLogAliasInputs<'_>,
) -> Result<(), String> {
    let Some((sec_spec, sec_pre)) = specs
        .iter()
        .zip(prebound)
        .find(|(s, _)| s.role == CliLogRole::Security)
    else {
        return Ok(());
    };
    let others: Vec<(&CliLogSpec, &PreboundLog, OsString)> = specs
        .iter()
        .zip(prebound)
        .filter(|(s, _)| s.role != CliLogRole::Security)
        .map(|(s, p)| {
            let base = extract_log_file_name(&s.path)
                .map_err(|r| format_security_log_error("prepare", &sec_spec.path, &r))
                .inspect_err(|_| aliases.mark_inspection_failed())?;
            Ok((s, p, base))
        })
        .collect::<Result<Vec<_>, String>>()?;
    if others.is_empty() && aliases.is_empty() {
        return Ok(());
    }

    let sec_base = extract_log_file_name(&sec_spec.path)
        .map_err(|r| format_security_log_error("prepare", &sec_spec.path, &r))
        .inspect_err(|_| aliases.mark_inspection_failed())?;

    for (other_spec, other_pre, other_base) in &others {
        let same_parent = match (&sec_pre.pinned, &other_pre.pinned) {
            (Some(sp), Some(op)) => sp.dir.same_directory(&op.dir),
            _ => file_names_match(
                sec_pre.validated.real_parent.as_os_str(),
                other_pre.validated.real_parent.as_os_str(),
            ),
        };
        if same_parent
            && let Some((sn, on)) = rotating_destination_names_overlap(
                &sec_base,
                true,
                other_base,
                other_spec.rotating,
                log_keep,
            )
        {
            return Err(format_security_log_error(
                "prepare",
                &sec_spec.path,
                &format!(
                    "destination '{}' overlaps {} destination '{}'",
                    sn.to_string_lossy(),
                    other_spec.role.flag_name(),
                    on.to_string_lossy(),
                ),
            ));
        }
    }

    let Some(sec_pin) = &sec_pre.pinned else {
        let empty = HashSet::new();
        return check_security_log_alias_overlaps(
            &sec_spec.path,
            &sec_base,
            &sec_pre.validated.real_parent,
            None,
            &empty,
            log_keep,
            aliases,
        );
    };
    let pinned_others: Vec<OtherLogIdentitySpec<'_>> = others
        .iter()
        .filter_map(|(s, p, base)| {
            p.pinned.as_ref().map(|pin| OtherLogIdentitySpec {
                flag: s.role.flag_name(),
                dir: &pin.dir,
                base: base.as_os_str(),
                rotating: s.rotating,
                opened_id: None,
            })
        })
        .collect();
    if pinned_others.is_empty() && aliases.is_empty() {
        return Ok(());
    }

    let sec_ids = scan_and_check_log_identities(
        &sec_pin.dir,
        &sec_base,
        &sec_spec.path,
        &[],
        &pinned_others,
        log_keep,
        aliases,
    )?;
    check_security_log_alias_overlaps(
        &sec_spec.path,
        &sec_base,
        &sec_pre.validated.real_parent,
        Some(&sec_pin.dir),
        &sec_ids,
        log_keep,
        aliases,
    )
}

/// Post-pin overlap check once all log directories exist and are pinned.
fn check_security_log_overlaps_pinned(
    specs: &[CliLogSpec],
    pinned: &[PinnedLogDir],
    log_keep: u32,
    aliases: &SecurityLogAliasInputs<'_>,
) -> Result<(), String> {
    let Some((sec_spec, sec_pin)) = specs
        .iter()
        .zip(pinned)
        .find(|(s, _)| s.role == CliLogRole::Security)
    else {
        return Ok(());
    };
    let others: Vec<(&CliLogSpec, &PinnedLogDir)> = specs
        .iter()
        .zip(pinned)
        .filter(|(s, _)| s.role != CliLogRole::Security)
        .collect();
    if others.is_empty() && aliases.is_empty() {
        return Ok(());
    }

    for &(other_spec, other_pin) in &others {
        if sec_pin.dir.same_directory(&other_pin.dir)
            && let Some((sn, on)) = rotating_destination_names_overlap(
                &sec_pin.file_name,
                true,
                &other_pin.file_name,
                other_spec.rotating,
                log_keep,
            )
        {
            return Err(format_security_log_error(
                "prepare",
                &sec_spec.path,
                &format!(
                    "destination '{}' overlaps {} destination '{}'",
                    sn.to_string_lossy(),
                    other_spec.role.flag_name(),
                    on.to_string_lossy(),
                ),
            ));
        }
    }

    let other_specs: Vec<OtherLogIdentitySpec<'_>> = others
        .iter()
        .map(|&(other_spec, other_pin)| OtherLogIdentitySpec {
            flag: other_spec.role.flag_name(),
            dir: &other_pin.dir,
            base: &other_pin.file_name,
            rotating: other_spec.rotating,
            opened_id: None,
        })
        .collect();
    let sec_ids = scan_and_check_log_identities(
        &sec_pin.dir,
        &sec_pin.file_name,
        &sec_spec.path,
        &[],
        &other_specs,
        log_keep,
        aliases,
    )?;
    check_security_log_alias_overlaps(
        &sec_spec.path,
        &sec_pin.file_name,
        &sec_pin.dir.path,
        Some(&sec_pin.dir),
        &sec_ids,
        log_keep,
        aliases,
    )
}

/// Final post-open overlap recheck run after the ownership lock and all active log files are open
/// and BEFORE any repair or writer starts. Checks the security log's active file, backups, and
/// `.lock` file against `--access-log`, `--log-file`, `--pid-file`, `<pid-file>.reload`, and
/// (on Unix) regular-file `stdout`/`stderr`.
struct OpenedSecurityHandleIds {
    active: Option<(u64, u64)>,
    lock: Option<(u64, u64)>,
}

fn inspect_opened_security_handles(
    opened_sec: &SecurityLogFileTarget,
    aliases: &SecurityLogAliasInputs<'_>,
) -> Result<OpenedSecurityHandleIds, String> {
    let sec_path = &opened_sec.path;
    let lock_path = security_log_lock_path(sec_path);
    let active_file = opened_sec
        .active_file()
        .inspect_err(|_| aliases.mark_inspection_failed())
        .map_err(|err| {
            format_security_log_error(
                "prepare",
                sec_path,
                &format!("failed to inspect opened security log identity: {err}"),
            )
        })?;
    let active = file_identity(active_file)
        .inspect_err(|_| aliases.mark_inspection_failed())
        .map_err(|err| {
            format_security_log_error(
                "prepare",
                sec_path,
                &format!("failed to inspect opened security log identity: {err}"),
            )
        })?;
    let lock = file_identity(&opened_sec.lock_file)
        .inspect_err(|_| aliases.mark_inspection_failed())
        .map_err(|err| {
            format_security_log_error(
                "prepare",
                sec_path,
                &format!("failed to inspect security log lock identity: {err}"),
            )
        })?;
    let _ = aliases.record_optional_ids(&[active, lock]);
    verify_security_log_single_link(active_file, "active security log")
        .map_err(|err| format_security_log_error("prepare", sec_path, &err.to_string()))?;
    verify_security_log_single_link(&opened_sec.lock_file, "lock file")
        .map_err(|err| format_security_log_error("prepare", &lock_path, &err.to_string()))?;
    if let (Some(sid), Some(lid)) = (active, lock)
        && sid == lid
    {
        return Err(format_security_log_error(
            "prepare",
            sec_path,
            "opened file shares file identity with its lock file",
        ));
    }
    Ok(OpenedSecurityHandleIds { active, lock })
}

fn recheck_opened_security_log_overlaps(
    opened_cli: &OpenedCliLogs,
    opened_sec: &SecurityLogFileTarget,
    log_keep: u32,
    aliases: &SecurityLogAliasInputs<'_>,
) -> Result<(), String> {
    let sec_path = &opened_sec.path;
    let OpenedSecurityHandleIds {
        active: sec_handle_id,
        lock: sec_lock_id,
    } = inspect_opened_security_handles(opened_sec, aliases)?;

    let others: Vec<(&'static str, &RotatingLogInner)> = [
        ("--access-log", opened_cli.access.as_ref()),
        ("--log-file", opened_cli.runtime.as_ref()),
    ]
    .into_iter()
    .filter_map(|(flag, opt)| opt.map(|inner| (flag, inner)))
    .collect();
    if others.is_empty() && aliases.is_empty() {
        return Ok(());
    }

    let mut other_specs = Vec::with_capacity(others.len());
    for &(flag, other) in &others {
        if opened_sec.dir.same_directory(&other.dir)
            && let Some((sn, on)) = rotating_destination_names_overlap(
                &opened_sec.file_name,
                true,
                &other.file_name,
                other.max_bytes > 0,
                log_keep,
            )
        {
            return Err(format_security_log_error(
                "prepare",
                sec_path,
                &format!(
                    "destination '{}' overlaps {flag} destination '{}'",
                    sn.to_string_lossy(),
                    on.to_string_lossy(),
                ),
            ));
        }
        let other_id = file_identity(&other.file)
            .inspect_err(|_| aliases.mark_inspection_failed())
            .map_err(|err| {
                format_security_log_error(
                    "prepare",
                    sec_path,
                    &format!("failed to inspect opened {flag} identity: {err}"),
                )
            })?;
        if let Some(oid) = other_id
            && (sec_handle_id == Some(oid) || sec_lock_id == Some(oid))
        {
            return Err(format_security_log_error(
                "prepare",
                sec_path,
                &format!("opened file shares file identity with {flag}"),
            ));
        }
        other_specs.push(OtherLogIdentitySpec {
            flag,
            dir: &other.dir,
            base: &other.file_name,
            rotating: other.max_bytes > 0,
            opened_id: other_id,
        });
    }

    let sec_ids = scan_and_check_log_identities(
        &opened_sec.dir,
        &opened_sec.file_name,
        sec_path,
        &[sec_handle_id, sec_lock_id],
        &other_specs,
        log_keep,
        aliases,
    )?;
    check_security_log_alias_overlaps(
        sec_path,
        &opened_sec.file_name,
        &opened_sec.dir.path,
        Some(&opened_sec.dir),
        &sec_ids,
        log_keep,
        aliases,
    )
}

/// Validates every configured log destination BEFORE any directory is created or file opened,
/// pinning each destination directory that already exists.
fn prebind_cli_logs(
    policy: &mut SandboxPolicy,
    specs: &[CliLogSpec],
    ctx: &LogBindContext<'_>,
    log_keep: u32,
) -> Result<Vec<PreboundLog>, String> {
    let prebound: Vec<PreboundLog> = specs
        .iter()
        .map(|spec| {
            let on_err = |err: String| {
                if spec.role == CliLogRole::Security && ctx.aliases.stdio_inspection_active {
                    ctx.aliases.mark_inspection_failed();
                }
                err
            };
            if let Some(reason) = log_path_platform_rejection(&spec.path) {
                return Err(on_err(if spec.role == CliLogRole::Security {
                    format_security_log_error("prepare", &spec.path, &reason)
                } else {
                    reason
                }));
            }
            let validated = bind_cli_log(policy, spec, ctx).map_err(on_err)?;
            let pinned = validated
                .pinned
                .clone()
                .map(|dir| {
                    PinnedLogDir::new(&spec.path, dir, spec.rotating).map_err(|reason| {
                        on_err(if spec.role == CliLogRole::Security {
                            format_security_log_error("pin", &spec.path, &reason)
                        } else {
                            reason
                        })
                    })
                })
                .transpose()?;
            Ok(PreboundLog { validated, pinned })
        })
        .collect::<Result<Vec<_>, String>>()?;
    check_security_log_overlaps_prebound(specs, &prebound, log_keep, &ctx.aliases)?;
    Ok(prebound)
}

/// Produces the final configured-log -> validated-handle association used by the writer and by
/// every reload. A destination pinned during [`prebind_cli_logs`] keeps that handle and must
/// still be what its configured path resolves to; a destination created since must re-validate
/// to the SAME canonical directory. Any change fails before a log file is created or opened.
fn finalize_cli_logs(
    policy: &mut SandboxPolicy,
    specs: &[CliLogSpec],
    prebound: Vec<PreboundLog>,
    ctx: &LogBindContext<'_>,
    log_keep: u32,
) -> Result<Vec<PinnedLogDir>, String> {
    let gate_stdio_failure =
        ctx.aliases.stdio_inspection_active && specs.iter().any(|s| s.role == CliLogRole::Security);
    let mut bound = Vec::with_capacity(specs.len());
    for (spec, pre) in specs.iter().zip(prebound) {
        let wrap_pin = |reason: String| {
            if gate_stdio_failure {
                ctx.aliases.mark_inspection_failed();
            }
            if spec.role == CliLogRole::Security {
                format_security_log_error("pin", &spec.path, &reason)
            } else {
                reason
            }
        };
        let pinned_log = if let Some(existing) = pre.pinned {
            existing
        } else {
            let rebound = bind_cli_log(policy, spec, ctx).inspect_err(|_| {
                if gate_stdio_failure {
                    ctx.aliases.mark_inspection_failed();
                }
            })?;
            let dir = rebound.pinned.ok_or_else(|| {
                wrap_pin(format!(
                    "log directory '{}' for '{}' does not exist",
                    rebound.real_parent.display(),
                    spec.path.display()
                ))
            })?;
            if dir.path != pre.validated.real_parent {
                return Err(wrap_pin(format!(
                    "log path '{}' changed destination during startup (validated '{}', now '{}')",
                    spec.path.display(),
                    pre.validated.real_parent.display(),
                    dir.path.display()
                )));
            }
            PinnedLogDir::new(&spec.path, dir, spec.rotating).map_err(wrap_pin)?
        };
        pinned_log
            .verify_configured_destination()
            .map_err(wrap_pin)?;
        bound.push(pinned_log);
    }
    policy.verify_pinned_writable_dirs().map_err(|err| {
        if gate_stdio_failure {
            ctx.aliases.mark_inspection_failed();
        }
        format!("pinned writable directory changed identity: {err}")
    })?;
    check_security_log_overlaps_pinned(specs, &bound, log_keep, &ctx.aliases)?;
    Ok(bound)
}

#[cfg(unix)]
fn verify_security_log_permissions(file: &File) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt as _;

    let mode = file.metadata()?.mode() & 0o7777;
    if mode == 0o600 || mode == 0o640 {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("file permissions {mode:04o} are not allowed (expected 0600 or 0640)"),
        ))
    }
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn verify_security_log_permissions(_file: &File) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn verify_security_log_single_link(file: &File, kind: &str) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt as _;

    let nlink = file.metadata()?.nlink();
    if nlink > 1 {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{kind} has link count {nlink} (expected at most 1)"),
        ))
    } else {
        Ok(())
    }
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn verify_security_log_single_link(_file: &File, _kind: &str) -> io::Result<()> {
    Ok(())
}

fn open_security_log_regular(dir: &PinnedWritableDir, file_name: &OsStr) -> io::Result<File> {
    let file = dir.open_read_write_regular(file_name)?;
    verify_security_log_single_link(&file, "active security log")?;
    verify_security_log_permissions(&file)?;
    Ok(file)
}

fn query_file_len(file: &File) -> io::Result<u64> {
    #[cfg(test)]
    TEST_QUERY_FILE_LEN_CALLS.with(|c| c.set(c.get().saturating_add(1)));
    Ok(file.metadata()?.len())
}

/// Scans backwards from `len` to find the byte offset immediately after the last `'\n'` in
/// `file`, or `0` if the file contains no `'\n'`.
fn find_last_newline_end(file: &mut File, len: u64) -> io::Result<u64> {
    const CHUNK_SIZE: usize = 8192;
    let mut buf = [0_u8; CHUNK_SIZE];
    let mut pos = len;
    while pos > 0 {
        let chunk_len = usize::try_from(pos.min(CHUNK_SIZE as u64)).unwrap_or(CHUNK_SIZE);
        let start = pos.saturating_sub(u64::try_from(chunk_len).unwrap_or(u64::MAX));
        file.seek(SeekFrom::Start(start))?;
        let slice = buf.get_mut(..chunk_len).unwrap_or(&mut []);
        file.read_exact(slice)?;
        if let Some(rel_idx) = slice.iter().rposition(|&b| b == b'\n') {
            return Ok(start
                .saturating_add(u64::try_from(rel_idx).unwrap_or(u64::MAX))
                .saturating_add(1));
        }
        pos = start;
    }
    Ok(0)
}

#[cfg(test)]
type RenameFaultHook = Box<dyn FnMut(&OsStr, &OsStr) -> Option<io::Result<()>> + Send>;

#[cfg(test)]
type OpenFaultHook = Box<dyn FnMut(&OsStr) -> Option<io::Result<File>> + Send>;

#[cfg(test)]
type SizeFaultHook = Box<dyn FnMut(&File) -> Option<io::Result<u64>> + Send>;

#[cfg(test)]
type TruncateFaultHook = Box<dyn FnMut(&mut File, u64) -> Option<io::Result<()>> + Send>;

#[cfg(test)]
type SeekFaultHook = Box<dyn FnMut(&mut File, u64) -> Option<io::Result<u64>> + Send>;

#[cfg(all(test, unix))]
type NlinkFaultHook = Box<dyn FnMut(&File) -> Option<io::Result<u64>> + Send>;

#[cfg(test)]
struct NotifyOnDrop(std::sync::mpsc::SyncSender<()>);

#[cfg(test)]
impl Drop for NotifyOnDrop {
    fn drop(&mut self) {
        let _ = self.0.send(());
    }
}

/// Process-lifetime guard holding a cloned handle to `<security-log>.lock`.
///
/// Because [`File::try_clone`] shares the same underlying OS lock, declaring this guard in the CLI
/// before the Tokio runtime `rt` ensures reverse drop order releases the lock only after
/// security-log shutdown, final access-log flush, PID cleanup, and `rt` teardown have finished.
struct SecurityLogLockGuard {
    _lock_file: File,
}

/// Acquires the exclusive non-blocking process-lifetime ownership lock on `<security-log>.lock`
/// inside the pinned parent directory before any security-log open, repair, or write occurs.
fn acquire_security_log_lock(
    dir: &PinnedWritableDir,
    file_name: &OsStr,
    sec_path: &Path,
) -> Result<File, String> {
    let lock_name = security_log_lock_file_name(file_name);
    let lock_path = security_log_lock_path(sec_path);
    let lock_file = dir
        .open_lock_file_regular(&lock_name)
        .map_err(|err| format_security_log_error("lock", &lock_path, &err.to_string()))?;
    verify_security_log_single_link(&lock_file, "lock file")
        .map_err(|err| format_security_log_error("prepare", &lock_path, &err.to_string()))?;
    verify_security_log_permissions(&lock_file)
        .map_err(|err| format_security_log_error("permissions", &lock_path, &err.to_string()))?;
    match lock_file.try_lock() {
        Ok(()) => {
            #[cfg(test)]
            record_security_log_startup_event("lock");
            Ok(lock_file)
        }
        Err(fs::TryLockError::WouldBlock) => Err(format_security_log_error(
            "lock",
            &lock_path,
            "security-log lock is already held by another process",
        )),
        Err(fs::TryLockError::Error(err)) => Err(format_security_log_error(
            "lock",
            &lock_path,
            &err.to_string(),
        )),
    }
}

/// Dedicated security-log file sink driven exclusively by the security-log writer thread.
///
/// Exclusive single-writer ownership is guaranteed by holding the process-lifetime OS lock on
/// `<security-log>.lock` (acquired before opening or repairing the log and kept across rotation),
/// startup alias checks against other log, PID/reload-status, and regular-file stdout/stderr
/// destinations, and Windows `FILE_SHARE_READ | FILE_SHARE_DELETE` (no `FILE_SHARE_WRITE`) on the
/// active handle. Truncating back to just after the last `'\n'` (or `0` when none is present)
/// therefore removes only a trailing partial record written by this writer or left from an
/// interrupted prior run.
struct SecurityLogFileTarget {
    dir: PinnedWritableDir,
    file_name: OsString,
    path: PathBuf,
    /// Validated open active security-log descriptor, or `None` after an `active -> .1` rename
    /// succeeded and reopening/validating the replacement active file has not yet succeeded (or on
    /// Unix after `fstat` detected `nlink() == 0`).
    active: Option<File>,
    written: u64,
    max_bytes: u64,
    keep: u32,
    rotation_error_reported: bool,
    /// Exclusive OS lock held on `<security-log>.lock` for the lifetime of this writer.
    lock_file: File,
    /// `true` while a trailing partial fragment may exist on disk and must be truncated before
    /// any further record is written or rotated.
    repair_pending: bool,
    #[cfg(test)]
    write_fault: Option<WriteFaultHook>,
    #[cfg(test)]
    rename_fault: Option<RenameFaultHook>,
    #[cfg(test)]
    open_fault: Option<OpenFaultHook>,
    #[cfg(test)]
    size_fault: Option<SizeFaultHook>,
    #[cfg(test)]
    truncate_fault: Option<TruncateFaultHook>,
    #[cfg(test)]
    seek_fault: Option<SeekFaultHook>,
    #[cfg(all(test, unix))]
    nlink_fault: Option<NlinkFaultHook>,
    /// Test-only drop signal declared AFTER `lock_file` so Rust's field drop order guarantees
    /// `lock_file` is closed before the notification fires.
    #[cfg(test)]
    on_drop: Option<NotifyOnDrop>,
}

impl SecurityLogFileTarget {
    fn active_file(&self) -> io::Result<&File> {
        self.active
            .as_ref()
            .ok_or_else(|| io::Error::other("security log has no open active file"))
    }

    fn write_raw_security(&mut self, bytes: &[u8]) -> Result<(), (usize, io::Error)> {
        let mut done = 0_usize;
        let Some(file) = self.active.as_mut() else {
            return Err((0, io::Error::other("security log has no open active file")));
        };
        while let Some(rest) = bytes.get(done..).filter(|r| !r.is_empty()) {
            #[cfg(test)]
            let write_res = if let Some(fault) = self.write_fault.as_mut() {
                fault(file, rest).unwrap_or_else(|| file.write(rest))
            } else {
                file.write(rest)
            };
            #[cfg(not(test))]
            let write_res = file.write(rest);
            match write_res {
                Ok(0) => {
                    return Err((
                        done,
                        io::Error::new(io::ErrorKind::WriteZero, "log file accepted no bytes"),
                    ));
                }
                Ok(n) => {
                    done = done.saturating_add(n);
                    self.written = self.written.saturating_add(n as u64);
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(err) => return Err((done, err)),
            }
        }
        Ok(())
    }

    fn open_and_validate_fresh_active(&mut self) -> io::Result<(File, u64)> {
        if self.dir.is_symlink_entry(&self.file_name)? {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing to recover log to symbolic link '{}'",
                    self.path.display()
                ),
            ));
        }
        #[cfg(test)]
        let mut file = if let Some(fault) = self.open_fault.as_mut()
            && let Some(res) = fault(&self.file_name)
        {
            res?
        } else {
            open_security_log_regular(&self.dir, &self.file_name)?
        };
        #[cfg(not(test))]
        let mut file = open_security_log_regular(&self.dir, &self.file_name)?;
        #[cfg(test)]
        let len = if let Some(fault) = self.size_fault.as_mut()
            && let Some(res) = fault(&file)
        {
            res?
        } else {
            query_file_len(&file)?
        };
        #[cfg(not(test))]
        let len = query_file_len(&file)?;
        file.seek(SeekFrom::Start(len))?;
        Ok((file, len))
    }

    fn rename_security_entry(&mut self, old_name: &OsStr, new_name: &OsStr) -> io::Result<()> {
        #[cfg(test)]
        if let Some(fault) = self.rename_fault.as_mut()
            && let Some(res) = fault(old_name, new_name)
        {
            return res;
        }
        self.dir.rename_entry(old_name, new_name)
    }

    /// Checks on Unix via `fstat` (`file.metadata()`, no directory access) whether the open active
    /// descriptor still has a directory link; clears `self.active` when `nlink() == 0` so the
    /// existing reopen path runs before writing the record.
    #[cfg(unix)]
    fn clear_unlinked_active(&mut self) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt as _;

        let Some(file) = self.active.as_ref() else {
            return Ok(());
        };
        #[cfg(test)]
        let nlink = if let Some(fault) = self.nlink_fault.as_mut()
            && let Some(res) = fault(file)
        {
            res?
        } else {
            file.metadata()?.nlink()
        };
        #[cfg(not(test))]
        let nlink = file.metadata()?.nlink();
        if nlink == 0 {
            self.active = None;
            self.written = 0;
            self.repair_pending = false;
        }
        Ok(())
    }

    /// Stateless disk-driven security-log rotation safe across retries and process restarts.
    ///
    /// Normal appends when `self.active` is `Some` and the record fits under the cap return
    /// immediately without touching the directory. The directory is consulted only when either
    /// `self.active` is `None` (an earlier `active -> .1` rename succeeded and reopening failed,
    /// or on Unix `fstat` detected `nlink() == 0`) or the cap would be exceeded:
    /// (a) If `self.active` is `None`, or if the active entry on disk does not exist or no longer
    ///     matches the open handle, only create, open, and validate the active file.
    /// (b) Otherwise, find `m` = the smallest index in `1..=keep` whose backup `<base>.<m>` does
    ///     not exist via pinned lookups of the configured spelling, or `keep` if all exist. Only
    ///     this pre-check defines the gap.
    /// (c) For `i = m - 1` down to `1`: rename `<base>.<i>` -> `<base>.<i + 1>`. Any rename error
    ///     (including `NotFound`) fails the attempt and drops the record under `reason="rotation"`
    ///     so the next attempt rediscovers the gap from disk.
    /// (d) Rename `<base>` -> `<base>.1`, then set `self.active = None` before attempting reopen.
    /// (e) Create, open, and validate the new active file.
    fn rotate_security_log_if_needed(&mut self, incoming: u64) -> io::Result<bool> {
        let Some(ref open_file) = self.active else {
            // (a) No open active descriptor (an earlier `active -> .1` rename succeeded and
            // reopening/validating the replacement failed): retry only opening and validating the
            // active file without shifting backups.
            let (fresh, fresh_len) = self.open_and_validate_fresh_active()?;
            self.active = Some(fresh);
            self.written = fresh_len;
            return Ok(true);
        };
        if self.max_bytes == 0
            || self.written == 0
            || self.written.saturating_add(incoming) <= self.max_bytes
        {
            return Ok(false);
        }

        // Only when the cap would be exceeded do we touch the directory.
        // (a) If the active entry does not exist (or no longer matches the open descriptor),
        // only create, open, and validate a new active file without shifting backups.
        let active_matches_open = match (
            self.dir.entry_identity(&self.file_name)?,
            file_identity(open_file)?,
        ) {
            (Some(entry_id), Some(open_id)) => entry_id == open_id,
            (None, Some(_)) => false,
            (_, None) => self.dir.entry_exists(&self.file_name)?,
        };
        if !active_matches_open {
            let (fresh, fresh_len) = self.open_and_validate_fresh_active()?;
            self.active = Some(fresh);
            self.written = fresh_len;
            return Ok(true);
        }

        if let Some(ref mut file) = self.active {
            let _ = file.flush();
        }

        // (b) Find the smallest `m` in `1..=keep` whose backup `<base>.<m>` does not exist,
        // or `keep` when all backups `1..=keep` exist. Only this pre-check defines the gap.
        let keep = self.keep.max(1);
        let mut target_slot = keep;
        for idx in 1..=keep {
            let candidate = rotated_file_name(&self.file_name, idx);
            if !self.dir.entry_exists(&candidate)? {
                target_slot = idx;
                break;
            }
        }

        // (c) Shift `<base>.<i>` -> `<base>.<i + 1>` for `i = m - 1` down to `1`.
        // Every rename error (including `NotFound`) is propagated as a failure so no existing slot
        // is overwritten and the next attempt rediscovers the gap from disk.
        for idx in (1..target_slot).rev() {
            let src = rotated_file_name(&self.file_name, idx);
            let dst = rotated_file_name(&self.file_name, idx + 1);
            if self.dir.is_symlink_entry(&src)? || self.dir.is_symlink_entry(&dst)? {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing to rotate through symbolic link backup '{}' -> '{}'",
                        src.to_string_lossy(),
                        dst.to_string_lossy()
                    ),
                ));
            }
            self.rename_security_entry(&src, &dst)?;
        }

        // (d) Rename `<base>` -> `<base>.1`, then clear `self.active` BEFORE attempting reopen so
        // a failed reopen leaves `active = None` and the next record (of any size) retries open.
        if self.dir.is_symlink_entry(&self.file_name)? {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing to rotate symbolic link '{}'", self.path.display()),
            ));
        }
        let first_backup = rotated_file_name(&self.file_name, 1);
        if self.dir.is_symlink_entry(&first_backup)? {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing to overwrite symbolic link backup '{}'",
                    first_backup.to_string_lossy()
                ),
            ));
        }
        let active_name = self.file_name.clone();
        self.rename_security_entry(&active_name, &first_backup)?;
        self.active = None;
        self.written = 0;

        // (e) Create, open, and validate the new active file.
        let (fresh, fresh_len) = self.open_and_validate_fresh_active()?;
        self.active = Some(fresh);
        self.written = fresh_len;
        Ok(true)
    }

    fn truncate_active_file(&mut self, new_len: u64) -> io::Result<()> {
        let Some(file) = self.active.as_mut() else {
            return Err(io::Error::other("security log has no open active file"));
        };
        #[cfg(test)]
        if let Some(fault) = self.truncate_fault.as_mut()
            && let Some(res) = fault(file, new_len)
        {
            return res;
        }
        file.set_len(new_len)
    }

    fn seek_active_file(&mut self, pos: u64) -> io::Result<u64> {
        let Some(file) = self.active.as_mut() else {
            return Err(io::Error::other("security log has no open active file"));
        };
        #[cfg(test)]
        if let Some(fault) = self.seek_fault.as_mut()
            && let Some(res) = fault(file, pos)
        {
            return res;
        }
        file.seek(SeekFrom::Start(pos))
    }

    /// Truncates the active file back to just after the last `'\n'` within `len` bytes (or `0`
    /// if no `'\n'` exists), immediately updates `written` after a successful truncation,
    /// repositions the writer cursor to the repaired end of file, and clears `repair_pending`
    /// only once positioning succeeds.
    fn repair_trailing_fragment_from_len(&mut self, len: u64) -> io::Result<()> {
        #[cfg(test)]
        record_security_log_startup_event("repair");
        let repaired_len = {
            let Some(file) = self.active.as_mut() else {
                return Err(io::Error::other("security log has no open active file"));
            };
            find_last_newline_end(file, len)?
        };
        if repaired_len < len {
            self.truncate_active_file(repaired_len)?;
            self.written = repaired_len;
        }
        self.seek_active_file(repaired_len)?;
        self.written = repaired_len;
        self.repair_pending = false;
        Ok(())
    }

    /// Repairs any trailing partial fragment using the tracked end-of-file length (`written`)
    /// without re-querying file metadata.
    fn repair_trailing_fragment(&mut self) -> io::Result<()> {
        self.repair_trailing_fragment_from_len(self.written)
    }
}

impl SecurityLogTarget for SecurityLogFileTarget {
    fn write_record(&mut self, line: &[u8]) -> SecurityLogWriteOutcome {
        let incoming = u64::try_from(line.len()).unwrap_or(u64::MAX);
        if self.max_bytes > 0 && incoming > self.max_bytes {
            return SecurityLogWriteOutcome::RotationFailed(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "security-log record ({incoming} bytes) exceeds configured cap ({} bytes)",
                    self.max_bytes
                ),
            ));
        }
        #[cfg(unix)]
        if let Err(err) = self.clear_unlinked_active() {
            return SecurityLogWriteOutcome::WriteFailed {
                bytes_written: 0,
                error: err,
            };
        }
        #[cfg(not(unix))]
        {
            // Windows: no link-count check (an open file with delete sharing keeps its name until the handle closes in classic delete semantics).
        }
        // Retry any pending tail repair before rotating or appending so we never write after a
        // fragment or rotate an unrepaired fragment into a backup.
        if self.repair_pending
            && self.active.is_some()
            && let Err(err) = self.repair_trailing_fragment()
        {
            return SecurityLogWriteOutcome::RotationFailed(err);
        }

        let rotated_res = self.rotate_security_log_if_needed(incoming);
        match rotated_res {
            Ok(rotated) => {
                if rotated {
                    self.rotation_error_reported = false;
                    self.repair_pending = true;
                    if let Err(err) = self.repair_trailing_fragment_from_len(self.written) {
                        return SecurityLogWriteOutcome::RotationFailed(err);
                    }
                }
            }
            Err(err) => {
                if !self.rotation_error_reported {
                    self.rotation_error_reported = true;
                    let _ = writeln!(
                        io::stderr(),
                        "miraserve: security-log rotation failed for '{}': {err}",
                        self.path.display()
                    );
                }
                return SecurityLogWriteOutcome::RotationFailed(err);
            }
        }
        if self.max_bytes > 0 && self.written.saturating_add(incoming) > self.max_bytes {
            return SecurityLogWriteOutcome::RotationFailed(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "security-log append ({incoming} bytes) would exceed cap ({} bytes)",
                    self.max_bytes
                ),
            ));
        }
        let seek_res = match self.active.as_mut() {
            Some(file) => file.seek(SeekFrom::Start(self.written)),
            None => Err(io::Error::other("security log has no open active file")),
        };
        if let Err(err) = seek_res {
            return SecurityLogWriteOutcome::WriteFailed {
                bytes_written: 0,
                error: err,
            };
        }
        match self.write_raw_security(line) {
            Ok(()) => SecurityLogWriteOutcome::Written,
            Err((done, err)) => SecurityLogWriteOutcome::WriteFailed {
                bytes_written: done,
                error: err,
            },
        }
    }

    fn write_continuation(&mut self, remaining: &[u8]) -> SecurityLogWriteOutcome {
        let seek_res = match self.active.as_mut() {
            Some(file) => file.seek(SeekFrom::Start(self.written)),
            None => Err(io::Error::other("security log has no open active file")),
        };
        if let Err(err) = seek_res {
            return SecurityLogWriteOutcome::WriteFailed {
                bytes_written: 0,
                error: err,
            };
        }
        match self.write_raw_security(remaining) {
            Ok(()) => SecurityLogWriteOutcome::Written,
            Err((done, err)) => SecurityLogWriteOutcome::WriteFailed {
                bytes_written: done,
                error: err,
            },
        }
    }

    fn abandon_partial_record(&mut self) {
        if self.active.is_some() {
            self.repair_pending = true;
            let _ = self.repair_trailing_fragment();
        }
    }

    fn flush(&mut self) {
        if let Some(ref mut file) = self.active {
            let _ = file.flush();
        }
    }
}

fn open_security_log_file(
    target: PinnedLogDir,
    max_bytes: u64,
    keep: u32,
) -> Result<SecurityLogFileTarget, String> {
    open_security_log_file_with_size_query(target, max_bytes, keep, query_file_len)
}

fn open_security_log_file_with_size_query<F>(
    target: PinnedLogDir,
    max_bytes: u64,
    keep: u32,
    size_query: F,
) -> Result<SecurityLogFileTarget, String>
where
    F: FnOnce(&File) -> io::Result<u64>,
{
    let sec_path = target.configured_path.clone();
    // Acquire the exclusive `<security-log>.lock` BEFORE opening, inspecting, or repairing the
    // active log file so a second instance fails at stage "lock" without touching the log.
    let lock_file = acquire_security_log_lock(&target.dir, &target.file_name, &sec_path)?;
    let mut file = target
        .dir
        .open_read_write_regular(&target.file_name)
        .map_err(|err| format_security_log_error("open", &sec_path, &err.to_string()))?;
    verify_security_log_single_link(&file, "active security log")
        .map_err(|err| format_security_log_error("prepare", &sec_path, &err.to_string()))?;
    let written = size_query(&file).map_err(|err| {
        format_security_log_error(
            "open",
            &sec_path,
            &format!("failed to query security-log file length: {err}"),
        )
    })?;
    file.seek(SeekFrom::Start(written))
        .map_err(|err| format_security_log_error("open", &sec_path, &err.to_string()))?;
    Ok(SecurityLogFileTarget {
        dir: target.dir,
        file_name: target.file_name,
        path: target.configured_path,
        active: Some(file),
        written,
        max_bytes,
        keep: keep.max(1),
        rotation_error_reported: false,
        lock_file,
        repair_pending: true,
        #[cfg(test)]
        write_fault: None,
        #[cfg(test)]
        rename_fault: None,
        #[cfg(test)]
        open_fault: None,
        #[cfg(test)]
        size_fault: None,
        #[cfg(test)]
        truncate_fault: None,
        #[cfg(test)]
        seek_fault: None,
        #[cfg(all(test, unix))]
        nlink_fault: None,
        #[cfg(test)]
        on_drop: None,
    })
}

fn start_security_log_writer(
    mut log_target: SecurityLogFileTarget,
    thread_hook: Option<Box<dyn FnOnce() -> Result<(), String> + Send>>,
) -> Result<(SecurityLogHandle, SecurityLogLockGuard), String> {
    let sec_path = log_target.path.clone();
    let lock_guard = SecurityLogLockGuard {
        _lock_file: log_target.lock_file.try_clone().map_err(|err| {
            format_security_log_error(
                "lock",
                &security_log_lock_path(&sec_path),
                &format!("failed to duplicate lock handle: {err}"),
            )
        })?,
    };
    // Ownership lock, alias, link-count, and permission checks have already passed, so this writer
    // is the sole writer of its active file. Repair any trailing partial fragment using the length
    // already queried at stage "open" (no second size query). If truncation fails,
    // `repair_pending` remains `true` and is retried before every later write.
    let _ = log_target.repair_trailing_fragment_from_len(log_target.written);
    let handle = SecurityLogHandle::start_with_thread_hook(Box::new(log_target), None, thread_hook)
        .map_err(|err| match err {
            SecurityLogStartError::Spawn(io_err) => {
                format_security_log_error("open", &sec_path, &io_err.to_string())
            }
            SecurityLogStartError::ThreadInit(reason) => {
                format_security_log_error("confinement", &sec_path, &reason)
            }
        })?;
    Ok((handle, lock_guard))
}

#[cfg(test)]
fn open_and_start_security_log(
    target: PinnedLogDir,
    max_bytes: u64,
    keep: u32,
    opened_other_identities: &[(&'static str, (u64, u64))],
    thread_hook: Option<Box<dyn FnOnce() -> Result<(), String> + Send>>,
) -> Result<(SecurityLogHandle, SecurityLogLockGuard), String> {
    let sec_path = target.configured_path.clone();
    let opened = open_security_log_file(target, max_bytes, keep)?;
    if !opened_other_identities.is_empty() {
        let sets = collect_identities_once_per_directory(
            &[DirScanSpec {
                dir: &opened.dir,
                base: &opened.file_name,
                rotating: true,
                extra_identity_name: Some(security_log_lock_file_name(&opened.file_name)),
            }],
            keep,
            &sec_path,
        )?;
        let opened_file = opened.active_file().map_err(|err| {
            format_security_log_error(
                "prepare",
                &sec_path,
                &format!("failed to inspect opened security log identity: {err}"),
            )
        })?;
        let opened_id = file_identity(opened_file).map_err(|err| {
            format_security_log_error(
                "prepare",
                &sec_path,
                &format!("failed to inspect opened security log identity: {err}"),
            )
        })?;
        let lock_id = file_identity(&opened.lock_file).map_err(|err| {
            format_security_log_error(
                "prepare",
                &sec_path,
                &format!("failed to inspect security log lock identity: {err}"),
            )
        })?;
        for &(other_flag, oid) in opened_other_identities {
            if sets.first().is_some_and(|s| s.ids.contains(&oid))
                || opened_id == Some(oid)
                || lock_id == Some(oid)
            {
                return Err(format_security_log_error(
                    "prepare",
                    &sec_path,
                    &format!("destination shares file identity with {other_flag}"),
                ));
            }
        }
    }
    let opened_file = opened
        .active_file()
        .map_err(|err| format_security_log_error("permissions", &sec_path, &err.to_string()))?;
    verify_security_log_permissions(opened_file)
        .map_err(|err| format_security_log_error("permissions", &sec_path, &err.to_string()))?;
    start_security_log_writer(opened, thread_hook)
}

#[cfg(test)]
type WriteFaultHook = Box<dyn FnMut(&mut File, &[u8]) -> Option<io::Result<usize>> + Send>;

struct RotatingLogInner {
    dir: PinnedWritableDir,
    file_name: OsString,
    path: PathBuf,
    file: File,
    written: u64,
    max_bytes: u64,
    keep: u32,
    rotation_error_reported: bool,
    /// Set when a previous rotation moved `self.file_name` away and both reopening and rolling it
    /// back failed; subsequent retries recreate `self.file_name` directly without double-shifting.
    active_file_detached: bool,
    /// `Some` for the access log: lines are collected here and written in batches (see
    /// [`ACCESS_LOG_FLUSH_BYTES`] and [`flush_access_log`]) instead of one `write` per request.
    buffer: Option<Vec<u8>>,
    /// Access-log lines dropped because the file could not be written (see
    /// [`MAX_UNWRITTEN_ACCESS_LOG_BYTES`]), not yet reported.
    dropped_lines: u64,
    /// When a failed write was last reported on stderr.
    last_failure_report: Option<std::time::Instant>,
    /// Bytes at the front of the buffer that finish a line already partly written to the
    /// current file. They go to that same file, before anything else, without rotation, and
    /// are never dropped.
    partial_tail: usize,
    /// While the file cannot be written: no new attempt before this time (see
    /// [`RotatingLogInner::flush_buffer`]).
    retry_at: Option<std::time::Instant>,
    /// Wait before the next attempt after another failure (doubles up to 5 s).
    retry_delay: Duration,
}

/// First wait after a failed access-log write; it doubles with each further failure.
const LOG_RETRY_INITIAL: Duration = Duration::from_millis(100);

/// Longest wait between two attempts to write a failing access log.
const LOG_RETRY_MAX: Duration = Duration::from_secs(5);

/// What the access log keeps in memory while its file cannot be written (a full disk, a
/// quota). Beyond this the oldest lines are dropped and counted.
const MAX_UNWRITTEN_ACCESS_LOG_BYTES: usize = 1024 * 1024;

/// A failing log file is reported on stderr at most this often.
const LOG_FAILURE_REPORT_INTERVAL: Duration = Duration::from_secs(60);

/// The access log's buffer is written out when it reaches this size...
const ACCESS_LOG_FLUSH_BYTES: usize = 64 * 1024;

/// Flush interval for buffered access-log lines below the byte threshold.
const ACCESS_LOG_FLUSH_INTERVAL: Duration = Duration::from_millis(100);

/// The access log writer, for [`flush_access_log`].
static ACCESS_LOG_WRITER: std::sync::OnceLock<std::sync::Arc<std::sync::Mutex<RotatingLogInner>>> =
    std::sync::OnceLock::new();

/// Writes out whatever the access log has buffered, unless the file is failing and the next
/// attempt is not due yet. Called by the timer.
pub(crate) fn flush_access_log() {
    if let Some(writer) = ACCESS_LOG_WRITER.get()
        && let Ok(mut inner) = writer.lock()
    {
        let _ = inner.flush_buffer(false);
    }
}

/// The last write of the access log before the process exits: one attempt whatever the retry
/// schedule says. Returns `false`, after saying on stderr exactly what is lost, when buffered
/// lines could not be written; the caller then exits with a failure status.
pub(crate) fn final_access_log_flush() -> bool {
    let Some(writer) = ACCESS_LOG_WRITER.get() else {
        return true;
    };
    let Ok(mut inner) = writer.lock() else {
        let _ = writeln!(
            io::stderr(),
            "miraserve: access log writer is unusable at exit; buffered lines are lost"
        );
        return false;
    };
    let (bytes, lines) = inner.flush_buffer(true);
    if bytes == 0 {
        return true;
    }
    let _ = writeln!(
        io::stderr(),
        "miraserve: stopping with {bytes} bytes ({lines} line(s), the first possibly incomplete) of the access log '{}' not written; they are lost ({} older line(s) were dropped during the outage)",
        inner.path.display(),
        inner.dropped_lines
    );
    false
}

/// The last byte of an open log file, `None` when it is empty. Reads through the handle the
/// server appends to, so a rename of the file in between cannot select another file. Fails on a
/// handle opened write-only.
fn last_byte_of(file: &File) -> io::Result<Option<u8>> {
    let len = file.metadata()?.len();
    if len == 0 {
        return Ok(None);
    }
    let mut byte = [0_u8; 1];
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt as _;
        file.read_exact_at(&mut byte, len - 1)?;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt as _;
        if file.seek_read(&mut byte, len - 1)? != 1 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        return Err(io::Error::from(io::ErrorKind::Unsupported));
    }
    Ok(Some(byte[0]))
}

/// Number of complete lines in `bytes` (a final line without a newline counts too).
fn count_lines(bytes: &[u8]) -> usize {
    let newlines = bytes.split(|&b| b == b'\n').count().saturating_sub(1);
    if bytes.last().is_some_and(|&b| b != b'\n') {
        newlines.saturating_add(1)
    } else {
        newlines
    }
}

impl RotatingLogInner {
    /// Rotates if needed, then writes `bytes` to the file. Rotation failures are reported once
    /// on stderr (never through `tracing`, which may be the caller) and the bytes are still
    /// written to the current file. On a write error, returns how many bytes were written.
    fn write_through(&mut self, bytes: &[u8]) -> Result<(), (usize, io::Error)> {
        self.rotate_reporting_errors(bytes.len() as u64);
        self.write_raw(bytes)
    }

    fn rotate_reporting_errors(&mut self, incoming: u64) {
        match self.rotate_if_needed(incoming) {
            Ok(true) => self.rotation_error_reported = false,
            Ok(false) => {}
            Err(err) => {
                if !self.rotation_error_reported {
                    self.rotation_error_reported = true;
                    let _ = writeln!(
                        io::stderr(),
                        "miraserve: log rotation failed for '{}': {err} (check directory permissions and sandbox policy)",
                        self.path.display()
                    );
                }
            }
        }
    }

    /// Writes `bytes` to the current file without rotating. On an error, returns how many bytes
    /// were written.
    fn write_raw(&mut self, bytes: &[u8]) -> Result<(), (usize, io::Error)> {
        let mut done = 0_usize;
        while let Some(rest) = bytes.get(done..).filter(|r| !r.is_empty()) {
            match self.file.write(rest) {
                Ok(0) => {
                    return Err((
                        done,
                        io::Error::new(io::ErrorKind::WriteZero, "log file accepted no bytes"),
                    ));
                }
                Ok(n) => {
                    done = done.saturating_add(n);
                    self.written = self.written.saturating_add(n as u64);
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(err) => return Err((done, err)),
            }
        }
        Ok(())
    }

    /// A previous run can have stopped in the middle of a line (the file system was full at
    /// exit). The first new line would then be glued to it, so the old line is terminated
    /// first. A file that ends with a newline, or is empty, is left as it is.
    fn finish_unterminated_line(&mut self) {
        let needs_separator = match last_byte_of(&self.file) {
            Ok(last) => last.is_some_and(|b| b != b'\n'),
            // The file cannot be read (a write-only log): when it is not empty, assume the worst
            // and start on a new line. A complete log then gets one blank line.
            Err(_) => self.file.metadata().is_ok_and(|m| m.len() > 0),
        };
        if !needs_separator {
            return;
        }
        if let Some(pending) = self.buffer.as_mut() {
            pending.insert(0, b'\n');
            self.partial_tail = self.partial_tail.saturating_add(1);
        } else {
            let _ = self.write_raw(b"\n");
        }
    }

    /// Writes the buffered access-log lines; returns the bytes and lines still buffered.
    ///
    /// Lines are written in groups that fit the current file, so rotation happens between
    /// complete lines and the file stays within `max_bytes` (a single line longer than that is
    /// written alone into a fresh file). If a write stops inside a line, the rest of that line
    /// is written first next time, to the same file and without rotation, so no line is split
    /// across files or joined to another.
    ///
    /// While the file cannot be written, attempts are spaced out (100 ms doubling to 5 s) unless
    /// `force` is set, so requests never pay for retries; the unwritten lines are kept up to
    /// [`MAX_UNWRITTEN_ACCESS_LOG_BYTES`], older whole lines beyond that are dropped and counted,
    /// and the failure is reported on stderr.
    fn flush_buffer(&mut self, force: bool) -> (usize, usize) {
        let Some(mut pending) = self.buffer.take() else {
            return (0, 0);
        };
        let due = force
            || self
                .retry_at
                .is_none_or(|at| std::time::Instant::now() >= at);
        if pending.is_empty() || !due {
            let left = (pending.len(), count_lines(&pending));
            self.buffer = Some(pending);
            return left;
        }
        let mut start = 0_usize;
        let mut failure = None;
        if self.partial_tail > 0 {
            let tail_end = self.partial_tail.min(pending.len());
            match self.write_raw(pending.get(..tail_end).unwrap_or(&[])) {
                Ok(()) => {
                    start = tail_end;
                    self.partial_tail = 0;
                }
                Err((done, err)) => {
                    start = done;
                    self.partial_tail = self.partial_tail.saturating_sub(done);
                    failure = Some(err);
                }
            }
        }
        while failure.is_none() && start < pending.len() {
            let chunk_end = self.next_chunk_end(&pending, start);
            match self.write_through(pending.get(start..chunk_end).unwrap_or(&[])) {
                Ok(()) => start = chunk_end,
                Err((done, err)) => {
                    let stop = start.saturating_add(done);
                    if done > 0 && pending.get(stop.saturating_sub(1)) != Some(&b'\n') {
                        let line_end = pending
                            .get(stop..)
                            .and_then(|rest| rest.iter().position(|&b| b == b'\n'))
                            .map_or(pending.len(), |i| stop.saturating_add(i).saturating_add(1));
                        self.partial_tail = line_end.saturating_sub(stop);
                    }
                    start = stop;
                    failure = Some(err);
                }
            }
        }
        pending.drain(..start.min(pending.len()));
        if let Some(err) = failure {
            self.drop_oldest_lines(&mut pending);
            self.retry_at = Some(std::time::Instant::now() + self.retry_delay);
            self.retry_delay = self.retry_delay.saturating_mul(2).min(LOG_RETRY_MAX);
            self.report_failure(&err, pending.len());
        } else {
            self.retry_at = None;
            self.retry_delay = LOG_RETRY_INITIAL;
            self.report_recovery();
        }
        let left = (pending.len(), count_lines(&pending));
        self.buffer = Some(pending);
        left
    }

    /// End of the next group of complete lines from `start` that fits the current file.
    fn next_chunk_end(&self, pending: &[u8], start: usize) -> usize {
        if self.max_bytes == 0 {
            // No rotation: everything goes in one write, no scan needed.
            return pending.len();
        }
        let room = self.max_bytes.saturating_sub(self.written);
        let mut end = start;
        let mut pos = start;
        while pos < pending.len() {
            let line_end = pending
                .get(pos..)
                .and_then(|rest| rest.iter().position(|&b| b == b'\n'))
                .map_or(pending.len(), |i| pos.saturating_add(i).saturating_add(1));
            let size = u64::try_from(line_end.saturating_sub(start)).unwrap_or(u64::MAX);
            if size > room && end > start {
                break;
            }
            end = line_end;
            pos = line_end;
            if size > room {
                // One line that does not fit even an empty file: it goes alone.
                break;
            }
        }
        end
    }

    /// Keeps the buffer within [`MAX_UNWRITTEN_ACCESS_LOG_BYTES`] by dropping the oldest whole
    /// lines that have not been started. When it acts it brings the buffer down to three
    /// quarters of the limit, so a long outage does not shift the buffer on every new line.
    fn drop_oldest_lines(&mut self, pending: &mut Vec<u8>) {
        if pending.len() <= MAX_UNWRITTEN_ACCESS_LOG_BYTES {
            return;
        }
        let keep = MAX_UNWRITTEN_ACCESS_LOG_BYTES / 4 * 3;
        let from = self.partial_tail.min(pending.len());
        let excess = pending.len().saturating_sub(keep);
        let search_from = from.saturating_add(excess);
        let cut = pending
            .get(search_from..)
            .and_then(|rest| rest.iter().position(|&b| b == b'\n'))
            .map_or(pending.len(), |i| {
                search_from.saturating_add(i).saturating_add(1)
            });
        if cut <= from {
            return;
        }
        let dropped = pending.get(from..cut).map_or(0, count_lines);
        self.dropped_lines = self
            .dropped_lines
            .saturating_add(u64::try_from(dropped).unwrap_or(u64::MAX));
        pending.drain(from..cut);
    }

    fn report_failure(&mut self, err: &io::Error, kept: usize) {
        let due = self
            .last_failure_report
            .is_none_or(|at| at.elapsed() >= LOG_FAILURE_REPORT_INTERVAL);
        if due {
            self.last_failure_report = Some(std::time::Instant::now());
            let _ = writeln!(
                io::stderr(),
                "miraserve: cannot write access log '{}': {err}; {kept} bytes kept for retry, {} line(s) dropped so far",
                self.path.display(),
                self.dropped_lines
            );
        }
    }

    fn report_recovery(&mut self) {
        if self.last_failure_report.take().is_some() {
            let _ = writeln!(
                io::stderr(),
                "miraserve: access log '{}' is writable again; {} line(s) were dropped while it was not",
                self.path.display(),
                self.dropped_lines
            );
            self.dropped_lines = 0;
        }
    }

    /// Opens a log file directly relative to its validated [`PinnedLogDir`] handle (no-follow
    /// leaf, regular-file check on the opened handle).
    fn open_pinned(target: PinnedLogDir, max_bytes: u64, keep: u32) -> io::Result<Self> {
        let file = target.dir.open_append_regular(&target.file_name)?;
        let written = file.metadata().map_or(0, |m| m.len());
        Ok(Self {
            dir: target.dir,
            file_name: target.file_name,
            path: target.configured_path,
            file,
            written,
            max_bytes,
            keep: keep.max(1),
            rotation_error_reported: false,
            active_file_detached: false,
            buffer: None,
            dropped_lines: 0,
            last_failure_report: None,
            partial_tail: 0,
            retry_at: None,
            retry_delay: LOG_RETRY_INITIAL,
        })
    }

    #[cfg(test)]
    fn open(path: &Path, max_bytes: u64, keep: u32) -> io::Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "log path has no parent"))?;
        let canon_parent = fs::canonicalize(parent)?;
        let dir = PinnedWritableDir::open_validated(&canon_parent)
            .map_err(|err| io::Error::new(io::ErrorKind::PermissionDenied, err.to_string()))?;
        let target = PinnedLogDir::new(path, dir, max_bytes > 0)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
        Self::open_pinned(target, max_bytes, keep)
    }

    /// Rotates the active log file relative to the pinned directory handle once
    /// `written + incoming > max_bytes`, propagating any symlink refusal, rename failure, or
    /// reopen failure so rotation errors are never silently discarded.
    fn rotate_if_needed(&mut self, incoming: u64) -> io::Result<bool> {
        self.rotate_with_opener(incoming, |dir, file_name| {
            dir.open_append_regular(file_name)
        })
    }

    fn rotate_with_opener<F>(&mut self, incoming: u64, open_fresh: F) -> io::Result<bool>
    where
        F: FnOnce(&PinnedWritableDir, &OsStr) -> io::Result<File>,
    {
        if self.max_bytes == 0 {
            return Ok(false);
        }
        if self.active_file_detached {
            // Previous rotation detached `self.file_name`; recover cleanly by reopening
            // relative to `self.dir` without shifting backups `.1 -> .2` again.
            if self.dir.is_symlink_entry(&self.file_name)? {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing to recover log to symbolic link '{}'",
                        self.path.display()
                    ),
                ));
            }
            let _ = self.file.flush();
            let fresh = open_fresh(&self.dir, &self.file_name)?;
            self.file = fresh;
            self.written = 0;
            self.active_file_detached = false;
            return Ok(true);
        }
        // An empty file is never rotated away: that would only leave an empty backup.
        if self.written == 0 || self.written.saturating_add(incoming) <= self.max_bytes {
            return Ok(false);
        }
        let _ = self.file.flush();
        if self.dir.is_symlink_entry(&self.file_name)? {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing to rotate symbolic link '{}'", self.path.display()),
            ));
        }
        for idx in (1..self.keep).rev() {
            let src = rotated_file_name(&self.file_name, idx);
            let dst = rotated_file_name(&self.file_name, idx + 1);
            if self.dir.is_symlink_entry(&src)? || self.dir.is_symlink_entry(&dst)? {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing to rotate through symbolic link backup '{}' -> '{}'",
                        src.to_string_lossy(),
                        dst.to_string_lossy()
                    ),
                ));
            }
            if self.dir.entry_exists(&src)? {
                self.dir.rename_entry(&src, &dst)?;
            }
        }
        let first_backup = rotated_file_name(&self.file_name, 1);
        if self.dir.is_symlink_entry(&first_backup)? {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing to overwrite symbolic link backup '{}'",
                    first_backup.to_string_lossy()
                ),
            ));
        }
        self.dir.rename_entry(&self.file_name, &first_backup)?;
        match open_fresh(&self.dir, &self.file_name) {
            Ok(fresh) => {
                self.file = fresh;
                self.written = 0;
                self.active_file_detached = false;
                Ok(true)
            }
            Err(err) => {
                // Restore `first_backup -> self.file_name` inside the pinned directory
                // so the active name stays recoverable; if rollback fails, mark detached so the
                // next retry reopens directly without shifting backups again.
                if self
                    .dir
                    .rename_entry(&first_backup, &self.file_name)
                    .is_err()
                {
                    self.active_file_detached = true;
                }
                Err(err)
            }
        }
    }
}

fn rotated_file_name(base: &OsStr, idx: u32) -> OsString {
    let mut os = base.to_os_string();
    os.push(format!(".{idx}"));
    os
}

#[cfg(test)]
fn rotated_log_path(base: &Path, idx: u32) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(format!(".{idx}"));
    PathBuf::from(os)
}

#[derive(Clone)]
struct RotatingMakeWriter {
    inner: std::sync::Arc<std::sync::Mutex<RotatingLogInner>>,
}

struct RotatingWriterGuard<'a> {
    inner: &'a std::sync::Mutex<RotatingLogInner>,
}

impl io::Write for RotatingWriterGuard<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let Ok(mut guard) = self.inner.lock() else {
            return Err(io::Error::other("log writer lock poisoned"));
        };
        if let Some(mut pending) = guard.buffer.take() {
            pending.extend_from_slice(buf);
            // Bounded and cheap while the file is failing: trim, and leave retries to the timer.
            guard.drop_oldest_lines(&mut pending);
            let size_due = pending.len() >= ACCESS_LOG_FLUSH_BYTES && guard.retry_at.is_none();
            guard.buffer = Some(pending);
            if size_due {
                let _ = guard.flush_buffer(false);
            }
            return Ok(buf.len());
        }
        guard.write_through(buf).map_err(|(_, err)| err)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        let Ok(mut guard) = self.inner.lock() else {
            return Err(io::Error::other("log writer lock poisoned"));
        };
        // A buffered log is flushed by size and by the runtime's timer, not per event: the
        // formatter calls `flush` after every line.
        if guard.buffer.is_some() {
            return Ok(());
        }
        guard.file.flush()
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for RotatingMakeWriter {
    type Writer = RotatingWriterGuard<'a>;

    fn make_writer(&'a self) -> Self::Writer {
        RotatingWriterGuard { inner: &self.inner }
    }
}

/// Wraps any runtime tracing [`tracing_subscriber::fmt::MakeWriter`] (`--log-file` rotating
/// writer, `stderr`, or `stdout`) so events emitted inside a non-blocking context (in-task
/// HTTP/2 stream poll/drop or dedicated worker event loops, where
/// [`miraserve_core::inline_work_must_not_block`] is `true`) are buffered per event and enqueued
/// onto the bounded diagnostic queue. When the marker is false, the writer delegates
/// synchronously to W.
#[derive(Clone)]
struct NonBlockingRuntimeMakeWriter<W> {
    inner: Arc<W>,
    sink: miraserve_core::DiagnosticLogSink,
}

impl<W> NonBlockingRuntimeMakeWriter<W>
where
    W: for<'a> tracing_subscriber::fmt::MakeWriter<'a> + Send + Sync + 'static,
{
    fn new(inner: W) -> Self {
        let inner = Arc::new(inner);
        let sink_inner = Arc::clone(&inner);
        let sink: miraserve_core::DiagnosticLogSink = Arc::new(move |bytes: &[u8]| {
            let mut w = sink_inner.make_writer();
            let _ = io::Write::write_all(&mut w, bytes);
            let _ = io::Write::flush(&mut w);
        });
        Self { inner, sink }
    }
}

enum NonBlockingRuntimeWriter<W> {
    Sync(W),
    Offload {
        buf: Vec<u8>,
        sink: miraserve_core::DiagnosticLogSink,
    },
}

impl<W: io::Write> io::Write for NonBlockingRuntimeWriter<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        match self {
            Self::Sync(w) => w.write(data),
            Self::Offload { buf, .. } => {
                buf.extend_from_slice(data);
                Ok(data.len())
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Sync(w) => w.flush(),
            Self::Offload { .. } => Ok(()),
        }
    }
}

impl<W> Drop for NonBlockingRuntimeWriter<W> {
    fn drop(&mut self) {
        if let Self::Offload { buf, sink } = self
            && !buf.is_empty()
        {
            miraserve_core::enqueue_offloaded_diagnostic_log(std::mem::take(buf), Arc::clone(sink));
        }
    }
}

impl<'a, W> tracing_subscriber::fmt::MakeWriter<'a> for NonBlockingRuntimeMakeWriter<W>
where
    W: for<'b> tracing_subscriber::fmt::MakeWriter<'b> + Send + Sync + 'static,
{
    type Writer = NonBlockingRuntimeWriter<<W as tracing_subscriber::fmt::MakeWriter<'a>>::Writer>;

    fn make_writer(&'a self) -> Self::Writer {
        if miraserve_core::inline_work_must_not_block() {
            NonBlockingRuntimeWriter::Offload {
                buf: Vec::with_capacity(256),
                sink: Arc::clone(&self.sink),
            }
        } else {
            NonBlockingRuntimeWriter::Sync(self.inner.make_writer())
        }
    }

    fn make_writer_for(&'a self, meta: &tracing::Metadata<'_>) -> Self::Writer {
        if miraserve_core::inline_work_must_not_block() {
            NonBlockingRuntimeWriter::Offload {
                buf: Vec::with_capacity(256),
                sink: Arc::clone(&self.sink),
            }
        } else {
            NonBlockingRuntimeWriter::Sync(self.inner.make_writer_for(meta))
        }
    }
}

struct OpenedCliLogs {
    runtime: Option<RotatingLogInner>,
    access: Option<RotatingLogInner>,
}

fn open_active_cli_logs(
    log_file: Option<PinnedLogDir>,
    access_log: Option<PinnedLogDir>,
    log_max_bytes: u64,
    log_keep: u32,
) -> io::Result<OpenedCliLogs> {
    let access = match access_log {
        Some(target) => {
            let mut inner = RotatingLogInner::open_pinned(target, log_max_bytes, log_keep)?;
            inner.buffer = Some(Vec::with_capacity(ACCESS_LOG_FLUSH_BYTES));
            Some(inner)
        }
        None => None,
    };
    let runtime = match log_file {
        Some(target) => Some(RotatingLogInner::open_pinned(
            target,
            log_max_bytes,
            log_keep,
        )?),
        None => None,
    };
    Ok(OpenedCliLogs { runtime, access })
}

fn install_tracing(default_level: &str, opened: OpenedCliLogs) {
    use std::io::IsTerminal as _;
    use tracing_subscriber::Layer as _;
    use tracing_subscriber::filter::filter_fn;
    use tracing_subscriber::layer::SubscriberExt as _;
    use tracing_subscriber::util::SubscriberInitExt as _;

    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_level));
    let use_ansi = io::stderr().is_terminal() && std::env::var_os("NO_COLOR").is_none();

    if let Some(access_inner) = opened.access {
        let access_writer = RotatingMakeWriter {
            inner: std::sync::Arc::new(std::sync::Mutex::new(access_inner)),
        };
        let _ = ACCESS_LOG_WRITER.set(std::sync::Arc::clone(&access_writer.inner));
        // Access lines are formatted by the HTTP engine itself (same text) and appended here,
        // bypassing the general log formatter.
        let sink_target = std::sync::Arc::clone(&access_writer.inner);
        let _ = miraserve_core::set_access_log_sink(Box::new(move |line: &[u8]| {
            let mut guard = RotatingWriterGuard {
                inner: &sink_target,
            };
            let _ = io::Write::write_all(&mut guard, line);
        }));

        if let Some(runtime_inner) = opened.runtime {
            let runtime_writer = NonBlockingRuntimeMakeWriter::new(RotatingMakeWriter {
                inner: std::sync::Arc::new(std::sync::Mutex::new(runtime_inner)),
            });
            let runtime_layer = tracing_subscriber::fmt::layer()
                .with_target(false)
                .with_ansi(false)
                .with_writer(runtime_writer)
                .with_filter(filter_fn(|meta| meta.target() != "miraserve::access"));
            let access_layer = tracing_subscriber::fmt::layer()
                .with_target(false)
                .with_ansi(false)
                .with_writer(access_writer)
                .with_filter(filter_fn(|meta| meta.target() == "miraserve::access"));
            let _ = tracing_subscriber::registry()
                .with(filter)
                .with(runtime_layer)
                .with(access_layer)
                .try_init();
        } else {
            let runtime_layer = tracing_subscriber::fmt::layer()
                .with_target(false)
                .with_ansi(use_ansi)
                .with_writer(NonBlockingRuntimeMakeWriter::new(io::stderr))
                .with_filter(filter_fn(|meta| meta.target() != "miraserve::access"));
            let access_layer = tracing_subscriber::fmt::layer()
                .with_target(false)
                .with_ansi(false)
                .with_writer(access_writer)
                .with_filter(filter_fn(|meta| meta.target() == "miraserve::access"));
            let _ = tracing_subscriber::registry()
                .with(filter)
                .with(runtime_layer)
                .with(access_layer)
                .try_init();
        }
    } else if let Some(runtime_inner) = opened.runtime {
        let writer = NonBlockingRuntimeMakeWriter::new(RotatingMakeWriter {
            inner: std::sync::Arc::new(std::sync::Mutex::new(runtime_inner)),
        });
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_target(false)
            .with_ansi(false)
            .with_writer(writer)
            .try_init();
    } else {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_target(false)
            .with_ansi(use_ansi)
            .with_writer(NonBlockingRuntimeMakeWriter::new(io::stdout))
            .try_init();
    }
}

struct PidFileGuard {
    /// OS kernel-backed exclusive lock held on the open file descriptor for the entire server
    /// lifetime. Never unlinked on shutdown (truncated to 0 bytes while locked, then unlocked),
    /// avoiding Landlock RW grants on the PID parent directory.
    lock_file: File,
    /// Pre-opened companion `<pid-file>.reload` handle so SIGHUP reload results can
    /// be written without needing directory write access under Landlock.
    reload_status: File,
}

impl PidFileGuard {
    fn create(path: &Path) -> io::Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        if let Ok(md) = fs::symlink_metadata(path) {
            if md.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "refusing to open symlink PID file",
                ));
            }
            if !md.file_type().is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "refusing to open non-regular PID file",
                ));
            }
        }

        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o644);
        }

        let mut lock_file = opts.open(path)?;
        match lock_file.try_lock() {
            Ok(()) => {}
            Err(fs::TryLockError::WouldBlock) => {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    format!(
                        "PID file '{}' is already locked by another running MiraServe instance",
                        path.display()
                    ),
                ));
            }
            Err(fs::TryLockError::Error(err)) => return Err(err),
        }

        // The status file is initialised BEFORE the PID is published: once `miraserve reload`
        // can read this process's PID, it must also find this process's "starting" status,
        // never a missing file or the status a previous process left behind.
        let pid = std::process::id();
        let status_path = reload_status_path_for(path);
        if let Ok(md) = fs::symlink_metadata(&status_path)
            && (md.file_type().is_symlink() || !md.file_type().is_file())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to open symlink or non-regular reload status file",
            ));
        }
        let mut status_opts = OpenOptions::new();
        status_opts
            .read(true)
            .write(true)
            .create(true)
            .truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            status_opts.mode(0o644);
        }
        let mut reload_status = status_opts.open(&status_path)?;
        reload_status.set_len(0)?;
        reload_status.seek(SeekFrom::Start(0))?;
        // "starting" until the server has installed its signal handlers and writes "ready":
        // `miraserve reload` must not send SIGHUP before that, the default action of SIGHUP
        // is to terminate the process.
        writeln!(reload_status, "pid={pid}\nseq=0\nstatus=starting")?;
        reload_status.sync_data()?;

        lock_file.set_len(0)?;
        lock_file.seek(SeekFrom::Start(0))?;
        writeln!(lock_file, "{pid}")?;
        lock_file.sync_all()?;

        Ok(Self {
            lock_file,
            reload_status,
        })
    }

    fn clone_reload_status_file(&self) -> io::Result<Arc<Mutex<File>>> {
        Ok(Arc::new(Mutex::new(self.reload_status.try_clone()?)))
    }
}

impl Drop for PidFileGuard {
    fn drop(&mut self) {
        // Truncate the open PID file while holding its lock so the pathname keeps the same inode
        // across daemon lifetimes.
        let _ = self.reload_status.set_len(0);
        let _ = self.reload_status.sync_data();
        let _ = self.lock_file.set_len(0);
        let _ = self.lock_file.sync_all();
        let _ = self.lock_file.unlock();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The PID the reload was sent to in these tests.
    #[cfg(unix)]
    const TEST_PID: u32 = 4242;

    /// A status record being rewritten is not read as a result; one from another process is
    /// not this reload's.
    #[cfg(unix)]
    #[test]
    fn a_partial_or_foreign_status_record_is_not_an_acknowledgement()
    -> Result<(), Box<dyn std::error::Error>> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "miraserve-status-{}-{nanos}.reload-status",
            std::process::id()
        ));
        let whole = format!(
            "format=2\npid={TEST_PID}\nseq=2\nstatus=ok\ngeneration=2\nconfig_sha256=aa\nack=3\noffline_count=1\noffline=0\ta.test\tgone\noffline_code=0\tW026\nend=1\n"
        );
        // Every beginning of the record (what a reader sees while it is written) is no record.
        for cut in 0..whole.len() - 1 {
            if !whole.is_char_boundary(cut) {
                continue;
            }
            fs::write(&path, &whole[..cut])?;
            assert!(read_reload_status(&path).is_none(), "cut at {cut}");
        }
        fs::write(&path, &whole)?;
        let read = read_reload_status(&path).ok_or("a whole record")?;
        assert_eq!((read.seq, read.offline.len()), (2, 1));
        let wait =
            |pid| wait_for_reload_status(&path, pid, 1, Some("aa"), Duration::from_millis(80));
        assert!(wait(TEST_PID).is_ok());
        assert!(matches!(
            wait(TEST_PID + 1),
            Err(ReloadWaitError::Timeout(_))
        ));
        // A record of an older server (no format line) is read as before.
        fs::write(&path, "pid=7\nseq=3\nstatus=ok\n")?;
        assert!(read_reload_status(&path).is_some());
        let _ = fs::remove_file(&path);
        Ok(())
    }

    /// Ensures `send_reload_signal` keeps one cross-platform 3-parameter signature
    /// across Unix and non-Unix (Windows) targets so platform stubs cannot drift out of sync.
    #[test]
    fn send_reload_signal_has_unified_cross_platform_signature() {
        let sig_pin: fn(u32, &Path, Option<&str>) -> Result<ReloadAck, ReloadFailure> =
            send_reload_signal;
        let _ = sig_pin;
    }

    /// When another reload completes with a different `config_sha256`,
    /// `wait_for_reload_status` MUST fail with "superseded or unknown" after the deadline rather
    /// than falling through and printing another reload's `"OK"`.
    #[cfg(unix)]
    #[test]
    fn wait_for_reload_status_fails_when_superseded_by_different_digest()
    -> Result<(), Box<dyn std::error::Error>> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let status_path = std::env::temp_dir().join(format!(
            "miraserve-reload-digest-{}-{nanos}.reload-status",
            std::process::id()
        ));

        // Another reload finished (`seq=2`, `status=ok`), but its config digest does NOT match!
        fs::write(
            &status_path,
            "seq=2\nstatus=ok\ngeneration=2\nconfig_sha256=bbbbbbbbbbbbbbbb\n",
        )?;
        let res = wait_for_reload_status(
            &status_path,
            TEST_PID,
            1,
            Some("aaaaaaaaaaaaaaaa"),
            Duration::from_millis(80),
        );
        let err = res
            .err()
            .ok_or("mismatched digest MUST NOT succeed after deadline")?;
        // Committed, but from the server's own file: reported as such, never as this reload.
        assert!(
            matches!(
                &err,
                ReloadWaitError::OtherConfigCommitted(_, msg) if msg.contains("superseded or unknown")
            ),
            "expected 'superseded or unknown' diagnostic, got: {err:?}"
        );

        // Matching digest succeeds!
        fs::write(
            &status_path,
            "seq=3\nstatus=ok\ngeneration=3\nconfig_sha256=aaaaaaaaaaaaaaaa\n",
        )?;
        let ok = wait_for_reload_status(
            &status_path,
            TEST_PID,
            2,
            Some("aaaaaaaaaaaaaaaa"),
            Duration::from_millis(200),
        )
        .map_err(|e| format!("expected matching digest to succeed, got: {e}"))?;
        assert_eq!(ok.status, "ok");
        assert_eq!(ok.generation, Some(3));

        // Check an error status whose configuration digest differs from the expected digest.
        fs::write(
            &status_path,
            "seq=4\nstatus=error\nconfig_sha256=cccccccccccccccc\nerror=broken on-disk KDL\n",
        )?;
        let started = Instant::now();
        let broken_res = wait_for_reload_status(
            &status_path,
            TEST_PID,
            3,
            Some("aaaaaaaaaaaaaaaa"),
            Duration::from_secs(5),
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "reload error check reached or exceeded one second"
        );
        let broken_err = broken_res
            .err()
            .ok_or("expected an error on server status=error")?;
        assert!(
            broken_err.to_string().contains("broken on-disk KDL"),
            "expected server validation error message, got: {broken_err}"
        );

        let _ = fs::remove_file(&status_path);
        Ok(())
    }

    /// A batched access log rotates between complete lines, keeps each
    /// file within the limit, and never leaves an empty backup.
    #[test]
    fn batched_access_log_rotates_on_line_boundaries_within_the_limit()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::io::Write as _;

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "miraserve-log-batch-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;
        let log_path = dir.join("access.log");
        let mut inner = RotatingLogInner::open(&log_path, 2_048, 3)?;
        inner.buffer = Some(Vec::new());
        let writer = RotatingMakeWriter {
            inner: std::sync::Arc::new(std::sync::Mutex::new(inner)),
        };
        // 21 lines of 337 bytes: 7,077 bytes, written as one batch.
        let line = format!("{}\n", "x".repeat(336));
        for _ in 0..21 {
            let mut guard = RotatingWriterGuard {
                inner: &writer.inner,
            };
            guard.write_all(line.as_bytes())?;
        }
        if let Ok(mut inner) = writer.inner.lock() {
            let _ = inner.flush_buffer(true);
        }
        let mut total = 0_usize;
        // 6 lines fit a file: backups .3, .2, .1 hold 6 each, the active file the last 3.
        for path in [
            log_path.clone(),
            rotated_log_path(&log_path, 1),
            rotated_log_path(&log_path, 2),
            rotated_log_path(&log_path, 3),
        ] {
            let content = fs::read(&path)?;
            assert!(!content.is_empty(), "{} must not be empty", path.display());
            assert!(
                content.len() <= 2_048,
                "{} has {} bytes, over the 2,048 limit",
                path.display(),
                content.len()
            );
            assert!(
                content.len() % line.len() == 0,
                "{} must hold complete lines",
                path.display()
            );
            total += content.len();
        }
        assert_eq!(total, 21 * line.len(), "no line lost");
        assert_eq!(fs::read(&log_path)?.len(), 3 * line.len());
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    /// While the access log cannot be written, the unwritten lines are
    /// kept up to a bound and the oldest whole lines beyond it are dropped and counted.
    #[test]
    fn unwritable_access_log_keeps_a_bounded_tail_of_whole_lines()
    -> Result<(), Box<dyn std::error::Error>> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("miraserve-log-keep-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir)?;
        let mut inner = RotatingLogInner::open(&dir.join("access.log"), 0, 1)?;
        let line = format!("{}\n", "z".repeat(99));
        let count = MAX_UNWRITTEN_ACCESS_LOG_BYTES / line.len() + 500;
        let mut pending = line.repeat(count).into_bytes();
        inner.drop_oldest_lines(&mut pending);
        assert!(pending.len() <= MAX_UNWRITTEN_ACCESS_LOG_BYTES);
        assert_eq!(pending.len() % line.len(), 0, "only whole lines are kept");
        assert_eq!(
            inner.dropped_lines,
            u64::try_from(count - pending.len() / line.len())?
        );
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    /// The rest of a line a failed write left half on disk goes to the
    /// same file first, without rotation, and is never dropped to make room.
    #[test]
    fn interrupted_access_log_line_is_finished_in_the_same_file()
    -> Result<(), Box<dyn std::error::Error>> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("miraserve-log-tail-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir)?;
        let log_path = dir.join("access.log");
        let mut inner = RotatingLogInner::open(&log_path, 100, 2)?;
        // 95 bytes on disk, the last line unfinished ("head-" of "head-tail\n").
        let mut on_disk = "a".repeat(89);
        on_disk.push('\n');
        on_disk.push_str("head-");
        inner
            .write_through(on_disk.as_bytes())
            .map_err(|(_, err)| err)?;
        inner.partial_tail = 5;
        let mut pending = b"tail\n".to_vec();
        // A huge backlog behind it: trimming must not touch the unfinished line.
        let filler = format!("{}\n", "f".repeat(99));
        pending.extend(
            filler
                .repeat(MAX_UNWRITTEN_ACCESS_LOG_BYTES / 100 + 50)
                .bytes(),
        );
        inner.drop_oldest_lines(&mut pending);
        assert!(
            pending.starts_with(b"tail\n"),
            "the unfinished line survives trimming"
        );
        assert!(pending.len() <= MAX_UNWRITTEN_ACCESS_LOG_BYTES);
        pending.truncate(5);
        pending.extend_from_slice(b"next line\n");
        inner.buffer = Some(pending);

        let (left, _) = inner.flush_buffer(true);
        assert_eq!(left, 0);
        // The tail went into the first file although it is now over the limit by 0 bytes, and
        // the next line started a new one.
        let first = fs::read_to_string(rotated_log_path(&log_path, 1))?;
        assert!(first.ends_with("head-tail\n"), "got {first:?}");
        assert_eq!(fs::read_to_string(&log_path)?, "next line\n");
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    /// While the file cannot be written, attempts wait for the retry time
    /// (requests do not retry), a forced attempt still happens, and lines are not lost.
    #[test]
    fn failing_access_log_retries_on_a_schedule_and_recovers()
    -> Result<(), Box<dyn std::error::Error>> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "miraserve-log-retry-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;
        let log_path = dir.join("access.log");
        let mut inner = RotatingLogInner::open(&log_path, 0, 1)?;
        let writable = std::mem::replace(&mut inner.file, File::open(&log_path)?);
        inner.buffer = Some(b"one\ntwo\n".to_vec());

        assert_eq!(
            inner.flush_buffer(false),
            (8, 2),
            "read-only handle: nothing written"
        );
        assert!(inner.retry_at.is_some());
        if let Some(buffer) = inner.buffer.as_mut() {
            buffer.extend_from_slice(b"three\n");
        }
        assert_eq!(
            inner.flush_buffer(false),
            (14, 3),
            "not due yet: no attempt, nothing lost"
        );
        inner.file = writable;
        assert_eq!(
            inner.flush_buffer(true),
            (0, 0),
            "a forced attempt writes everything"
        );
        assert!(inner.retry_at.is_none());
        assert_eq!(fs::read_to_string(&log_path)?, "one\ntwo\nthree\n");
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    /// After a run that stopped mid-line, the first new line starts on a
    /// line of its own; a complete log is left untouched.
    #[test]
    fn restart_after_an_unfinished_line_starts_a_new_line() -> Result<(), Box<dyn std::error::Error>>
    {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "miraserve-log-restart-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;
        let broken = dir.join("broken.log");
        fs::write(&broken, b"complete\nhalf a li")?;
        let mut inner = RotatingLogInner::open(&broken, 0, 1)?;
        inner.buffer = Some(Vec::new());
        inner.finish_unterminated_line();
        if let Some(buffer) = inner.buffer.as_mut() {
            buffer.extend_from_slice(b"new\n");
        }
        let _ = inner.flush_buffer(true);
        assert_eq!(fs::read(&broken)?, b"complete\nhalf a li\nnew\n");

        // A write-only log cannot be read: a separator is written to be safe.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let write_only = dir.join("write-only.log");
            fs::write(&write_only, b"half a li")?;
            fs::set_permissions(&write_only, fs::Permissions::from_mode(0o200))?;
            let mut inner = RotatingLogInner::open(&write_only, 0, 1)?;
            inner.buffer = Some(Vec::new());
            inner.finish_unterminated_line();
            if let Some(buffer) = inner.buffer.as_mut() {
                buffer.extend_from_slice(b"new\n");
            }
            let _ = inner.flush_buffer(true);
            fs::set_permissions(&write_only, fs::Permissions::from_mode(0o600))?;
            assert_eq!(fs::read(&write_only)?, b"half a li\nnew\n");
        }

        let whole = dir.join("whole.log");
        fs::write(&whole, b"complete\n")?;
        let mut inner = RotatingLogInner::open(&whole, 0, 1)?;
        inner.buffer = Some(Vec::new());
        inner.finish_unterminated_line();
        if let Some(buffer) = inner.buffer.as_mut() {
            buffer.extend_from_slice(b"new\n");
        }
        let _ = inner.flush_buffer(true);
        assert_eq!(fs::read(&whole)?, b"complete\nnew\n");
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    /// A line longer than the limit goes alone into a fresh file.
    #[test]
    fn oversized_access_log_line_is_written_alone() -> Result<(), Box<dyn std::error::Error>> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("miraserve-log-big-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir)?;
        let log_path = dir.join("access.log");
        let mut inner = RotatingLogInner::open(&log_path, 100, 2)?;
        let mut batch = b"short\n".to_vec();
        batch.extend(std::iter::repeat_n(b'y', 300));
        batch.push(b'\n');
        batch.extend_from_slice(b"after\n");
        inner.buffer = Some(batch);
        let _ = inner.flush_buffer(true);
        assert_eq!(fs::read(rotated_log_path(&log_path, 1))?.len(), 301);
        assert_eq!(fs::read(&log_path)?, b"after\n");
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn rotating_log_writer_rotates_on_size_limit_and_refuses_symlinks()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::io::Write as _;

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "miraserve-log-rotate-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;
        let log_path = dir.join("access.log");

        let writer = RotatingMakeWriter {
            inner: std::sync::Arc::new(std::sync::Mutex::new(RotatingLogInner::open(
                &log_path, 32, 2,
            )?)),
        };
        for idx in 0..4 {
            let mut guard = RotatingWriterGuard {
                inner: &writer.inner,
            };
            writeln!(guard, "line-{idx}-0123456789abcdef")?;
        }
        assert!(log_path.is_file(), "active log file must exist");
        assert!(
            rotated_log_path(&log_path, 1).is_file(),
            "rotated .1 backup must exist"
        );
        assert!(
            rotated_log_path(&log_path, 2).is_file(),
            "rotated .2 backup must exist"
        );
        assert!(
            !rotated_log_path(&log_path, 3).exists(),
            "backups beyond keep=2 must not be created"
        );

        #[cfg(unix)]
        {
            let target = dir.join("real.txt");
            fs::write(&target, b"keep")?;
            let link = dir.join("sym.log");
            std::os::unix::fs::symlink(&target, &link)?;
            assert!(
                RotatingLogInner::open(&link, 0, 1).is_err(),
                "rotating log writer must refuse symlink targets"
            );

            // Rotation failure (e.g. symlinked `.1` backup) MUST return an explicit
            // `Err` from `rotate_if_needed` rather than silently discarding the failure.
            let fail_log = dir.join("fail-rotate.log");
            let mut inner = RotatingLogInner::open(&fail_log, 16, 2)?;
            // Something to rotate: an empty file is never rotated.
            inner.write_through(b"0123456789").map_err(|(_, err)| err)?;
            let sym_backup = rotated_log_path(&fail_log, 1);
            std::os::unix::fs::symlink(&target, &sym_backup)?;
            let rot_err = inner
                .rotate_if_needed(32)
                .err()
                .ok_or("expected symlinked backup to fail rotation")?;
            assert_eq!(rot_err.kind(), io::ErrorKind::PermissionDenied);
        }

        // Temporary reopen failure after `rename(active -> .1)` rolls back cleanly so
        // the active file stays recoverable once the temporary error clears (without double-
        // shifting backups), AND detached recovery recreates the missing active file cleanly!
        let rec_log = dir.join("recover.log");
        let mut rec = RotatingLogInner::open(&rec_log, 16, 2)?;
        rec.file.write_all(b"initial-20-bytes-log")?;
        rec.written = 20;
        let temp_err = rec
            .rotate_with_opener(10, |_, _| {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "temporary EMFILE/EACCES",
                ))
            })
            .err()
            .ok_or("expected temporary reopen error")?;
        assert_eq!(temp_err.kind(), io::ErrorKind::PermissionDenied);
        assert!(
            rec_log.is_file(),
            "rollback must restore active log file after reopen failure"
        );
        assert!(
            !rotated_log_path(&rec_log, 1).exists(),
            "rollback must move .1 back to active so backup slots are not double-shifted"
        );
        // Once the temporary error clears, rotation succeeds normally!
        assert!(rec.rotate_if_needed(10)?);
        assert!(rec_log.is_file());
        assert!(rotated_log_path(&rec_log, 1).is_file());
        assert!(
            !rotated_log_path(&rec_log, 2).exists(),
            "only one backup should exist after clean recovery"
        );

        // Also test detached recovery path (e.g. active path removed while backup `.1` exists).
        fs::remove_file(&rec_log)?;
        rec.active_file_detached = true;
        assert!(rec.rotate_if_needed(4)?);
        assert!(
            rec_log.is_file(),
            "detached recovery must recreate active file"
        );
        assert!(
            !rotated_log_path(&rec_log, 2).exists(),
            "detached recovery must not shift .1 into .2 again"
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    /// `RotatingLogInner::open_pinned` and rotation operate
    /// strictly relative to the validated pinned directory descriptor. If an alias symlink in the
    /// configured log path is swapped to another directory (e.g. a served docroot) between
    /// validation and open (or before rotation), all writes and rotated backups MUST stay strictly
    /// inside the originally validated directory and ZERO files may be created in the swapped
    /// target.
    #[cfg(unix)]
    #[test]
    fn pinned_log_writer_ignores_alias_swap_between_validation_and_open()
    -> Result<(), Box<dyn std::error::Error>> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let base = std::env::temp_dir().join(format!(
            "miraserve-pinned-writer-{}-{nanos}",
            std::process::id()
        ));
        let orig_logs = base.join("orig-logs");
        let docroot = base.join("docroot");
        let alias = base.join("log-alias");
        fs::create_dir_all(&orig_logs)?;
        fs::create_dir_all(&docroot)?;
        std::os::unix::fs::symlink(&orig_logs, &alias)?;

        // 1. Validate & pin the directory via the alias at startup validation time.
        let alias_log_path = alias.join("access.log");
        let canon_orig = fs::canonicalize(&orig_logs)?;
        let pinned = PinnedWritableDir::open_validated(&canon_orig)?;

        // 2. Swap the alias symlink to point into the served `docroot` BEFORE the log
        //    writer opens or rotates the file!
        fs::remove_file(&alias)?;
        std::os::unix::fs::symlink(&docroot, &alias)?;

        // 3. Open and write/rotate through the pinned handle.
        let mut inner = RotatingLogInner::open_pinned(
            PinnedLogDir::new(&alias_log_path, pinned, true)?,
            24,
            2,
        )?;
        inner.file.write_all(b"secret-log-entry-00000001\n")?;
        inner.written = 26;
        assert!(inner.rotate_if_needed(16)?);
        inner.file.write_all(b"secret-log-entry-00000002\n")?;
        inner.file.flush()?;

        // 4. All active & rotated files MUST live in `orig_logs`; `docroot` MUST remain untouched!
        assert!(orig_logs.join("access.log").is_file());
        assert!(orig_logs.join("access.log.1").is_file());
        assert!(
            !docroot.join("access.log").exists() && !docroot.join("access.log.1").exists(),
            "swapping alias between validation and open MUST NOT redirect log writes into docroot"
        );

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    struct CliLogFixture {
        base: PathBuf,
        #[cfg_attr(not(unix), allow(dead_code))]
        www: PathBuf,
        orig_logs: PathBuf,
        cfg_dir: PathBuf,
        cfg: Config,
    }

    mod kdl_test_util {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../miraserve-config/tests/common/mod.rs"
        ));
    }

    #[cfg(not(windows))]
    use kdl_test_util::kdl_escape_path;
    #[cfg(windows)]
    use kdl_test_util::kdl_escape_str;

    fn kdl_log_fixture_path(path: &Path) -> String {
        #[cfg(not(windows))]
        {
            kdl_escape_path(path)
        }
        #[cfg(windows)]
        {
            let raw = path.to_string_lossy();
            let stripped = if let Some(rest) = raw.strip_prefix(r"\\?\") {
                if rest
                    .get(..4)
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case(r"UNC\"))
                {
                    format!("//{}", rest.get(4..).unwrap_or("").replace('\\', "/"))
                } else {
                    rest.to_owned()
                }
            } else if let Some(unc) = raw.strip_prefix(r"\\").filter(|s| !s.starts_with(r".\")) {
                format!("//{}", unc.replace('\\', "/"))
            } else {
                raw.into_owned()
            };
            kdl_escape_str(&stripped)
        }
    }

    #[cfg(windows)]
    #[test]
    fn kdl_log_fixture_path_renders_windows_unc_and_drive_paths()
    -> Result<(), Box<dyn std::error::Error>> {
        for (input, expected_rendered, expected_decoded) in [
            (
                r"\\?\UNC\server\share\tmp\site",
                "//server/share/tmp/site",
                "//server/share/tmp/site",
            ),
            (
                r"\\?\unc\server\share\tmp\site",
                "//server/share/tmp/site",
                "//server/share/tmp/site",
            ),
            (
                r"\\server\share\tmp\site",
                "//server/share/tmp/site",
                "//server/share/tmp/site",
            ),
            (r"\\?\C:\tmp\site", r"C:\\tmp\\site", r"C:\tmp\site"),
            (r"C:\tmp\site", r"C:\\tmp\\site", r"C:\tmp\site"),
        ] {
            let rendered = kdl_log_fixture_path(Path::new(input));
            assert_eq!(rendered, expected_rendered, "input={input}");
            let kdl = format!(
                "server {{\n    listen \"127.0.0.1:8443\"\n}}\nsite \"app.example.test\" {{\n    root \"{rendered}\"\n}}\n"
            );
            let (cfg, _) = miraserve_config::parse_kdl("cli-log.kdl", &kdl)?;
            assert_eq!(
                cfg.sites.first().and_then(|s| s.root.as_deref()),
                Some(expected_decoded),
                "input={input}"
            );
        }
        Ok(())
    }

    fn cli_log_fixture(tag: &str) -> Result<CliLogFixture, Box<dyn std::error::Error>> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let base = fs::canonicalize(std::env::temp_dir())?.join(format!(
            "miraserve-cli-log-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let www = base.join("www");
        let orig_logs = base.join("orig-logs");
        let cfg_dir = base.join("cfg");
        fs::create_dir_all(&www)?;
        fs::create_dir_all(&orig_logs)?;
        fs::create_dir_all(&cfg_dir)?;
        let kdl = format!(
            r#"
server {{
    listen "127.0.0.1:8443"
}}
site "app.example.test" {{
    root "{}"
}}
"#,
            kdl_log_fixture_path(&www)
        );
        let (cfg, _) = miraserve_config::parse_kdl("cli-log.kdl", &kdl)?;
        Ok(CliLogFixture {
            base,
            www,
            orig_logs,
            cfg_dir,
            cfg,
        })
    }

    /// The CLI binds each configured log to the handle produced by
    /// validation. If a configured alias moves after validation (here: into the served
    /// document root), startup must fail in the CLI binding step itself — before the writer
    /// creates or opens any file in the new destination — for both rotating and non-rotating
    /// logs.
    #[cfg(unix)]
    #[test]
    fn cli_binding_fails_when_alias_moves_after_validation()
    -> Result<(), Box<dyn std::error::Error>> {
        for rotating in [true, false] {
            let CliLogFixture {
                base,
                www,
                orig_logs,
                cfg_dir,
                cfg,
            } = cli_log_fixture(if rotating { "rot" } else { "plain" })?;
            if rotating
                && let Some(reason) =
                    miraserve_config::sandbox_tree_rejection(&base.to_string_lossy())
            {
                eprintln!(
                    "skipping cli_binding_fails_when_alias_moves_after_validation (rotating=true): temp path '{}' rejected by rotating-log dir validator ({reason})",
                    base.display()
                );
                let _ = fs::remove_dir_all(&base);
                continue;
            }
            let alias = base.join("log-alias");
            std::os::unix::fs::symlink(&orig_logs, &alias)?;
            let cfg_path = cfg_dir.join("miraserve.kdl");
            let ctx = LogBindContext {
                config: &cfg,
                config_path: Some(&cfg_path),
                acme_dir: None,
                secret_files: &[],
                aliases: SecurityLogAliasInputs::default(),
            };
            let specs = vec![CliLogSpec {
                role: CliLogRole::Access,
                path: alias.join("access.log"),
                rotating,
            }];
            let mut policy = SandboxPolicy::from_config_with_file(&cfg, Some(&cfg_path), None);
            reset_clearance_merges();
            let prebound = prebind_cli_logs(&mut policy, &specs, &ctx, 5)?;
            assert!(
                prebound.first().is_some_and(|p| p.pinned.is_some()),
                "existing validated log directory must be pinned during validation"
            );

            // The alias moves into the served document root after validation.
            fs::remove_file(&alias)?;
            std::os::unix::fs::symlink(&www, &alias)?;

            let err = finalize_cli_logs(&mut policy, &specs, prebound, &ctx, 5)
                .err()
                .ok_or("alias moved after validation: CLI binding must fail")?;
            assert!(
                err.contains("changed directory"),
                "expected a destination-change refusal, got: {err}"
            );
            assert_eq!(
                clearance_merges(),
                0,
                "prebinding and finalization without --security-log must perform zero clearance merges (rotating={rotating})"
            );
            assert!(
                fs::read_dir(&www)?.next().is_none(),
                "no file may be created in the new destination (rotating={rotating})"
            );
            assert!(
                !orig_logs.join("access.log").exists(),
                "binding must fail before the writer opens any log file (rotating={rotating})"
            );
            let _ = fs::remove_dir_all(&base);
        }
        Ok(())
    }

    /// A log directory created between validation and binding must
    /// re-validate to the SAME canonical directory; an alias redirected in that window fails.
    #[cfg(unix)]
    #[test]
    fn cli_binding_fails_when_new_directory_alias_is_redirected()
    -> Result<(), Box<dyn std::error::Error>> {
        let CliLogFixture {
            base,
            orig_logs,
            cfg_dir,
            cfg,
            ..
        } = cli_log_fixture("created")?;
        if let Some(reason) = miraserve_config::sandbox_tree_rejection(&base.to_string_lossy()) {
            eprintln!(
                "skipping cli_binding_fails_when_new_directory_alias_is_redirected: temp path '{}' rejected by rotating-log dir validator ({reason})",
                base.display()
            );
            let _ = fs::remove_dir_all(&base);
            return Ok(());
        }
        let elsewhere = base.join("elsewhere");
        fs::create_dir_all(&elsewhere)?;
        let alias = base.join("log-alias");
        let not_yet = orig_logs.join("new-sub");
        std::os::unix::fs::symlink(&not_yet, &alias)?;
        let cfg_path = cfg_dir.join("miraserve.kdl");
        let ctx = LogBindContext {
            config: &cfg,
            config_path: Some(&cfg_path),
            acme_dir: None,
            secret_files: &[],
            aliases: SecurityLogAliasInputs::default(),
        };
        let specs = vec![CliLogSpec {
            role: CliLogRole::Access,
            path: alias.join("access.log"),
            rotating: true,
        }];
        let mut policy = SandboxPolicy::from_config_with_file(&cfg, Some(&cfg_path), None);
        let prebound = prebind_cli_logs(&mut policy, &specs, &ctx, 5)?;
        assert!(prebound.first().is_some_and(|p| p.pinned.is_none()));

        // Directory gets created (as startup does) but the alias is redirected meanwhile.
        fs::create_dir_all(&not_yet)?;
        fs::remove_file(&alias)?;
        std::os::unix::fs::symlink(&elsewhere, &alias)?;

        let err = finalize_cli_logs(&mut policy, &specs, prebound, &ctx, 5)
            .err()
            .ok_or("redirected alias for a newly created log directory must fail")?;
        assert!(
            err.contains("changed destination during startup"),
            "expected destination-change refusal, got: {err}"
        );
        assert!(fs::read_dir(&elsewhere)?.next().is_none());
        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    /// A NON-rotating log beside (not inside) the site root is accepted by the
    /// CLI binding, while the same layout with rotation (directory-wide write grant) is refused.
    #[test]
    fn non_rotating_log_beside_docroot_binds_but_rotating_is_refused()
    -> Result<(), Box<dyn std::error::Error>> {
        let CliLogFixture {
            base, cfg_dir, cfg, ..
        } = cli_log_fixture("beside")?;
        let cfg_path = cfg_dir.join("miraserve.kdl");
        let ctx = LogBindContext {
            config: &cfg,
            config_path: Some(&cfg_path),
            acme_dir: None,
            secret_files: &[],
            aliases: SecurityLogAliasInputs::default(),
        };
        let log = base.join("access.log");

        let plain = vec![CliLogSpec {
            role: CliLogRole::Access,
            path: log.clone(),
            rotating: false,
        }];
        let mut policy = SandboxPolicy::from_config_with_file(&cfg, Some(&cfg_path), None);
        let prebound = prebind_cli_logs(&mut policy, &plain, &ctx, 5)?;
        let bound = finalize_cli_logs(&mut policy, &plain, prebound, &ctx, 5)?;
        assert_eq!(bound.len(), 1);
        assert!(
            miraserve_core::find_docroot_pinned_log_overlaps(&cfg, &bound).is_empty(),
            "a private non-rotating log beside www/ must not conflict with the site root"
        );

        let rotating = vec![CliLogSpec {
            role: CliLogRole::Access,
            path: log,
            rotating: true,
        }];
        let mut policy = SandboxPolicy::from_config_with_file(&cfg, Some(&cfg_path), None);
        assert!(
            prebind_cli_logs(&mut policy, &rotating, &ctx, 5).is_err(),
            "a rotating log whose directory contains the site root must be refused"
        );
        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    /// On Windows, CLI binding pins the log directory and its ancestors with a
    /// share-participating access right without `FILE_SHARE_DELETE` and NTFS file IDs, so:
    /// 1. real writer rotation creates `.1`/`.2` backups cleanly inside the pinned directory,
    /// 2. renaming the pinned directory or its ancestor is rejected by NTFS while bound, and
    /// 3. unchanged reload verification (`find_docroot_pinned_log_overlaps`) succeeds.
    #[cfg(windows)]
    #[test]
    fn windows_pinned_writer_rotates_locks_ancestors_and_verifies_reload()
    -> Result<(), Box<dyn std::error::Error>> {
        let CliLogFixture {
            base,
            orig_logs,
            cfg_dir,
            cfg,
            ..
        } = cli_log_fixture("win-rot")?;
        let nested = orig_logs.join("sub");
        fs::create_dir_all(&nested)?;
        let log_path = nested.join("access.log");
        let cfg_path = cfg_dir.join("miraserve.kdl");
        let ctx = LogBindContext {
            config: &cfg,
            config_path: Some(&cfg_path),
            acme_dir: None,
            secret_files: &[],
            aliases: SecurityLogAliasInputs::default(),
        };
        let specs = vec![CliLogSpec {
            role: CliLogRole::Access,
            path: log_path.clone(),
            rotating: true,
        }];
        let mut policy = SandboxPolicy::from_config_with_file(&cfg, Some(&cfg_path), None);
        let prebound = prebind_cli_logs(&mut policy, &specs, &ctx, 5)?;
        let bound = finalize_cli_logs(&mut policy, &specs, prebound, &ctx, 5)?;
        let pinned_log = bound
            .first()
            .cloned()
            .ok_or("expected one bound rotating log")?;

        let mut writer = RotatingLogInner::open_pinned(pinned_log, 24, 2)?;
        for idx in 0..3 {
            writer
                .file
                .write_all(format!("win-log-entry-{idx:02}-0123456789\n").as_bytes())?;
            writer.written = 32;
            assert!(writer.rotate_if_needed(16)?);
        }
        assert!(log_path.is_file());
        assert!(rotated_log_path(&log_path, 1).is_file());
        assert!(rotated_log_path(&log_path, 2).is_file());

        // Ancestor and leaf renames MUST fail while the pinned handle is open.
        assert!(
            fs::rename(&orig_logs, base.join("orig-logs-moved")).is_err(),
            "NTFS must block renaming a locked ancestor of the pinned log directory"
        );
        assert!(
            fs::rename(&nested, orig_logs.join("sub-moved")).is_err(),
            "NTFS must block renaming the pinned log directory itself"
        );

        // Unchanged reload check passes (file IDs match).
        assert!(
            miraserve_core::find_docroot_pinned_log_overlaps(&cfg, &bound).is_empty(),
            "unchanged reload must succeed when pinned NTFS file IDs still match"
        );

        drop(writer);
        drop(bound);
        drop(policy);
        let _ = fs::remove_dir_all(&base);
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod reload_gate_tests {
    use super::{ReloadStatus, reload_baseline};

    fn status(pid: Option<u32>, seq: u64, state: &str) -> ReloadStatus {
        ReloadStatus {
            pid,
            seq,
            status: state.to_owned(),
            generation: None,
            config_sha256: None,
            error: None,
            offline: Vec::new(),
            ack: None,
            offline_count: None,
            restart_required: Vec::new(),
        }
    }

    /// SIGHUP is sent only to a process that has itself reported that it is past
    /// start-up. Every other state means "not yet".
    #[test]
    fn signal_needs_a_ready_status_from_the_same_process() {
        assert_eq!(reload_baseline(None, 100), None, "no status file");
        assert_eq!(
            reload_baseline(Some(&status(Some(100), 0, "starting")), 100),
            None
        );
        assert_eq!(
            reload_baseline(Some(&status(Some(99), 4, "ok")), 100),
            None,
            "a status left behind by a previous process"
        );
        assert_eq!(
            reload_baseline(Some(&status(None, 0, "ready")), 100),
            None,
            "a status that does not say which process wrote it"
        );
        assert_eq!(
            reload_baseline(Some(&status(Some(100), 0, "unknown")), 100),
            None
        );
        assert_eq!(
            reload_baseline(Some(&status(Some(100), 0, "ready")), 100),
            Some(0)
        );
        assert_eq!(
            reload_baseline(Some(&status(Some(100), 7, "ok")), 100),
            Some(7)
        );
        assert_eq!(
            reload_baseline(Some(&status(Some(100), 8, "err")), 100),
            Some(8)
        );
    }
}

#[cfg(all(test, unix))]
mod ack_layout_tests {
    use super::parse_offline_records;

    /// `ack=2` daemons wrote four-field records, `ack=3` (and pre-`ack`) daemons
    /// write three-field records with codes on `offline_code=` lines; each is read by its own
    /// layout, never one as the other.
    #[test]
    fn offline_records_are_parsed_by_acknowledgement_version() {
        let fields =
            |records: Vec<super::QuarantinedSiteReport>| -> Vec<(usize, String, String, String)> {
                records
                    .into_iter()
                    .map(|r| (r.index, r.code, r.site, r.reason))
                    .collect()
            };
        let site = |index: usize, code: &str, host: &str, reason: &str| {
            (index, code.to_owned(), host.to_owned(), reason.to_owned())
        };
        assert_eq!(
            fields(parse_offline_records(
                Some(2),
                &["3\tW024\tshop.test\tusers file broken"],
                vec![]
            )),
            vec![site(3, "W024", "shop.test", "users file broken")]
        );
        assert_eq!(
            fields(parse_offline_records(
                Some(3),
                &["4\tblog.test\troot missing"],
                vec![(4, "W024".to_owned())]
            )),
            vec![site(4, "W024", "blog.test", "root missing")]
        );
        assert_eq!(
            fields(parse_offline_records(None, &["5\told.test\twhy"], vec![])),
            vec![site(5, "W026", "old.test", "why")]
        );
        // The other `ack=2` writer: three fields plus `offline_code=`.
        assert_eq!(
            fields(parse_offline_records(
                Some(2),
                &["6\tnew.test\tusers file broken"],
                vec![(6, "W024".to_owned())]
            )),
            vec![site(6, "W024", "new.test", "users file broken")]
        );
    }
}

#[cfg(test)]
mod nonblocking_runtime_writer_tests {
    use std::io;
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::{Duration, Instant};

    use tracing_subscriber::layer::SubscriberExt as _;

    use super::NonBlockingRuntimeMakeWriter;

    #[derive(Clone)]
    struct BlockingTestMakeWriter {
        lines: Arc<Mutex<Vec<String>>>,
        block_substring: &'static str,
        entered: Arc<Mutex<Option<std::sync::mpsc::Sender<()>>>>,
        release: Arc<Mutex<Option<std::sync::mpsc::Receiver<()>>>>,
    }

    struct BlockingTestWriter<'a>(&'a BlockingTestMakeWriter);

    impl io::Write for BlockingTestWriter<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let text = String::from_utf8_lossy(buf).into_owned();
            if text.contains(self.0.block_substring) {
                if let Some(tx) = self
                    .0
                    .entered
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take()
                {
                    let _ = tx.send(());
                }
                if let Some(rx) = self
                    .0
                    .release
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take()
                {
                    let _ = rx.recv_timeout(Duration::from_secs(10));
                }
            }
            self.0
                .lines
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(text);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for BlockingTestMakeWriter {
        type Writer = BlockingTestWriter<'a>;

        fn make_writer(&'a self) -> Self::Writer {
            BlockingTestWriter(self)
        }
    }

    /// `NonBlockingRuntimeMakeWriter` offloads formatted tracing events when
    /// `inline_work_must_not_block()` is true (both in-task HTTP/2 context AND dedicated worker
    /// loops), while writing synchronously when false.
    #[test]
    fn nonblocking_runtime_make_writer_offloads_in_context_and_syncs_outside()
    -> Result<(), Box<dyn std::error::Error>> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;

        let lines: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let raw_writer = BlockingTestMakeWriter {
            lines: Arc::clone(&lines),
            block_substring: "blocked-in-h2-stream",
            entered: Arc::new(Mutex::new(Some(entered_tx))),
            release: Arc::new(Mutex::new(Some(release_rx))),
        };
        let nb_writer = NonBlockingRuntimeMakeWriter::new(raw_writer);
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .with_target(false)
                .with_ansi(false)
                .with_writer(nb_writer),
        );

        rt.block_on(async {
            tracing::subscriber::with_default(
                subscriber,
                || -> Result<(), Box<dyn std::error::Error>> {
                    // Measure diagnostic emission with the in-task HTTP/2 marker set.
                    let t0 = Instant::now();
                    miraserve_core::with_nonblocking_inline_context(|| {
                        tracing::warn!("blocked-in-h2-stream");
                    });
                    assert!(
                        t0.elapsed() < Duration::from_secs(1),
                        "in-task diagnostic emission reached or exceeded one second"
                    );
                    entered_rx
                        .recv_timeout(Duration::from_secs(5))
                        .map_err(|_| "offloaded diagnostic drainer did not enter blocked sink")?;

                    // Measure diagnostic emission with the worker-loop marker set.
                    {
                        let _worker = miraserve_core::enter_worker_loop_thread();
                        let t1 = Instant::now();
                        tracing::warn!("queued-from-worker-loop");
                        assert!(
                            t1.elapsed() < Duration::from_secs(1),
                            "worker-loop diagnostic emission reached or exceeded the test threshold"
                        );
                    }

                    // 3. Outside non-blocking context: writes synchronously BEFORE warn! returns.
                    tracing::warn!("sync-outside-context");
                    assert!(
                        lines
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .iter()
                            .any(|l| l.contains("sync-outside-context")),
                        "outside nonblocking context, diagnostic line must write synchronously"
                    );

                    // Check the drain snapshot before sending the release signal.
                    let mid = miraserve_core::flush_offloaded_diagnostic_logs_blocking(
                        Duration::from_millis(25),
                    );
                    assert!(!mid.drained);
                    assert!(
                        mid.remaining >= 2,
                        "expected at least two outstanding diagnostic records, got {}",
                        mid.remaining
                    );
                    Ok(())
                },
            )?;

            // Signal release, drain the queue, and check for both diagnostic messages.
            let _ = release_tx.send(());
            let done =
                miraserve_core::flush_offloaded_diagnostic_logs(Duration::from_secs(5)).await;
            assert!(done.drained && done.remaining == 0);
            let got = lines.lock().unwrap_or_else(PoisonError::into_inner).clone();
            assert!(
                got.iter().any(|l| l.contains("blocked-in-h2-stream")),
                "expected offloaded H2 diagnostic line, got: {got:?}"
            );
            assert!(
                got.iter().any(|l| l.contains("queued-from-worker-loop")),
                "expected offloaded worker-loop diagnostic line, got: {got:?}"
            );
            Ok::<_, Box<dyn std::error::Error>>(())
        })
    }
}

#[cfg(test)]
mod security_log_unit_tests {
    use super::{
        CliLogRole, CliLogSpec, DEFAULT_SECURITY_LOG_MAX_BYTES, LogBindContext, NotifyOnDrop,
        RotatingLogInner, SecurityLogAliasInputs, StartupDiagStream, StdioStreamClearance,
        StdioStreamProbe, TEST_ENUMERATION_FAULT, TEST_LOOKUP_FAULT, TestEnumerationFault,
        acquire_security_log_lock, clearance_merges, effective_security_log_max_bytes,
        finalize_cli_logs, open_active_cli_logs, open_and_start_security_log,
        open_security_log_file, open_security_log_file_with_size_query, overlap_dir_enumerations,
        prebind_cli_logs, probe_security_log_stdio_aliases_with_streams, query_file_len_calls,
        recheck_opened_security_log_overlaps, reset_clearance_merges,
        reset_overlap_dir_enumerations, reset_query_file_len_calls,
        reset_security_log_startup_events, rotating_destination_names_overlap,
        start_security_log_writer, take_security_log_startup_events,
        verify_security_log_permissions,
    };
    #[cfg(unix)]
    use super::{
        RunArgs, SecurityLogFileTarget, TEST_STDIO_OVERRIDE, TestStdioOverride, run_server,
    };
    use std::ffi::{OsStr, OsString};
    use std::fs;
    use std::io::{self, Seek as _, SeekFrom, Write as _};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use miraserve_config::parse_kdl;
    use miraserve_core::{
        PinnedLogDir, PinnedWritableDir, SandboxPolicy, SecurityEvent, SecurityEventAction,
        SecurityEventKind, SecurityLogDropReason, SecurityLogHandle, SecurityLogQueueConfig,
        TelemetryRegistry, file_identity, platform_log_dir_rejection,
    };

    fn unique_dir(tag: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
        static SEQ: AtomicUsize = AtomicUsize::new(1);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        #[cfg(unix)]
        let base = fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| std::env::temp_dir());
        #[cfg(not(unix))]
        let base = std::env::temp_dir();
        let dir = base.join(format!(
            "miraserve-seclog-unit-{tag}-{}-{}-{nanos}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    fn has_e_code(msg: &str) -> bool {
        let bytes = msg.as_bytes();
        bytes.windows(4).any(|w| {
            w.first() == Some(&b'E')
                && w.get(1).is_some_and(u8::is_ascii_digit)
                && w.get(2).is_some_and(u8::is_ascii_digit)
                && w.get(3).is_some_and(u8::is_ascii_digit)
        })
    }

    fn unit_sample_event(rule: &str) -> SecurityEvent<'_> {
        SecurityEvent {
            ts: UNIX_EPOCH + Duration::from_secs(1_797_760_800),
            request_id: "01JF0Z8Q3W6V7N2K4M5P8R9T0A",
            kind: SecurityEventKind::Rewrite,
            action: SecurityEventAction::Blocked,
            rule,
            variable: "path",
            site: "example.test",
            log_tag: None,
            client: "203.0.113.10",
            peer: "203.0.113.10",
            method: "GET",
            raw_path: "/blocked",
            status: 403,
        }
    }

    fn dir_is_case_insensitive(dir: &std::path::Path) -> io::Result<bool> {
        let lower = dir.join("case-probe-check.tmp");
        let upper = dir.join("CASE-PROBE-CHECK.TMP");
        fs::write(&lower, b"probe")?;
        let res = match (fs::File::open(&lower), fs::File::open(&upper)) {
            (Ok(fa), Ok(fb)) => match (file_identity(&fa)?, file_identity(&fb)?) {
                (Some(a), Some(b)) => a == b,
                _ => false,
            },
            _ => false,
        };
        let _ = fs::remove_file(&lower);
        Ok(res)
    }

    #[test]
    fn default_security_log_cap_is_64_mib_and_explicit_override_applies() {
        assert_eq!(effective_security_log_max_bytes(0), 64 * 1024 * 1024);
        assert_eq!(
            effective_security_log_max_bytes(0),
            DEFAULT_SECURITY_LOG_MAX_BYTES
        );
        assert_eq!(effective_security_log_max_bytes(16 * 1024), 16 * 1024);
    }

    #[test]
    fn analytical_destination_overlap_handles_backup_ranges_and_large_keep() {
        assert!(
            rotating_destination_names_overlap(
                OsStr::new("sec.log"),
                true,
                OsStr::new("sec.log"),
                false,
                5
            )
            .is_some()
        );
        assert!(
            rotating_destination_names_overlap(
                OsStr::new("sec.log"),
                true,
                OsStr::new("sec.log.3"),
                false,
                5
            )
            .is_some()
        );
        assert!(
            rotating_destination_names_overlap(
                OsStr::new("sec.log"),
                true,
                OsStr::new("sec.log.6"),
                false,
                5
            )
            .is_none()
        );
        assert!(
            rotating_destination_names_overlap(
                OsStr::new("access.log.2"),
                true,
                OsStr::new("access.log"),
                true,
                5
            )
            .is_some()
        );
        assert!(
            rotating_destination_names_overlap(
                OsStr::new("access.log.2"),
                true,
                OsStr::new("access.log"),
                false,
                5
            )
            .is_none()
        );
        assert!(
            rotating_destination_names_overlap(
                OsStr::new("sec.log"),
                true,
                OsStr::new("sec.log.4294967295"),
                false,
                u32::MAX
            )
            .is_some()
        );
    }

    #[test]
    fn hard_link_overlap_above_1024_rejected_at_prepare_stage()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = unique_dir("hl-over-1024")?;
        if let Some(reason) = platform_log_dir_rejection(&base) {
            eprintln!("skipping hard-link >1024 test under restricted temp path: {reason}");
            let _ = fs::remove_dir_all(&base);
            return Ok(());
        }
        let www = base.join("www");
        let cfg_dir = base.join("cfg");
        let logs = base.join("logs");
        let other_dir = base.join("other");
        fs::create_dir_all(&www)?;
        fs::create_dir_all(&cfg_dir)?;
        fs::create_dir_all(&logs)?;
        fs::create_dir_all(&other_dir)?;
        let cfg_path = cfg_dir.join("miraserve.kdl");
        let kdl = format!(
            "server {{ listen \"127.0.0.1:8443\" }}\nsite \"s.test\" {{ root \"{}\" }}\n",
            www.display().to_string().replace('\\', "/")
        );
        let (cfg, _) = parse_kdl("test.kdl", &kdl)?;
        let ctx = LogBindContext {
            config: &cfg,
            config_path: Some(&cfg_path),
            acme_dir: None,
            secret_files: &[],
            aliases: SecurityLogAliasInputs::default(),
        };

        // Case 1: rotating access backup `.1025` hard-linked to active security log in another dir.
        let access_base = other_dir.join("access.log");
        let access_bak_1025 = other_dir.join("access.log.1025");
        let sec_active = logs.join("events.log");
        fs::write(&access_bak_1025, b"")?;
        fs::hard_link(&access_bak_1025, &sec_active)?;

        let specs = vec![
            CliLogSpec {
                role: CliLogRole::Access,
                path: access_base.clone(),
                rotating: true,
            },
            CliLogSpec {
                role: CliLogRole::Security,
                path: sec_active.clone(),
                rotating: true,
            },
        ];
        let mut policy = SandboxPolicy::from_config_with_file(&cfg, Some(&cfg_path), None);
        let err = prebind_cli_logs(&mut policy, &specs, &ctx, 1025)
            .err()
            .ok_or("hard link at backup index 1025 must fail with log_keep=1025")?;
        assert!(err.contains("stage 'prepare'"), "got: {err}");
        assert!(
            err.contains(&sec_active.display().to_string()),
            "got: {err}"
        );
        assert!(!has_e_code(&err), "must not contain E-code: {err}");

        // With log_keep=1024, `.1025` is outside the configured retention range so it is accepted.
        let mut policy_1024 = SandboxPolicy::from_config_with_file(&cfg, Some(&cfg_path), None);
        assert!(prebind_cli_logs(&mut policy_1024, &specs, &ctx, 1024).is_ok());

        let _ = fs::remove_file(&sec_active);
        let _ = fs::remove_file(&access_bak_1025);

        // Case 2: security backup `.1025` hard-linked to non-rotating access log in another dir.
        let sec_bak_1025 = logs.join("events.log.1025");
        fs::write(&access_base, b"")?;
        fs::hard_link(&access_base, &sec_bak_1025)?;
        let specs2 = vec![
            CliLogSpec {
                role: CliLogRole::Access,
                path: access_base,
                rotating: false,
            },
            CliLogSpec {
                role: CliLogRole::Security,
                path: sec_active.clone(),
                rotating: true,
            },
        ];
        let mut policy2 = SandboxPolicy::from_config_with_file(&cfg, Some(&cfg_path), None);
        let err2 = prebind_cli_logs(&mut policy2, &specs2, &ctx, 1025)
            .err()
            .ok_or("security backup .1025 hard link must fail with log_keep=1025")?;
        assert!(err2.contains("stage 'prepare'"), "got: {err2}");
        assert!(!has_e_code(&err2), "must not contain E-code: {err2}");

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn case_insensitive_volume_rejects_case_variant_overlaps_in_both_directions()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = unique_dir("case-overlap")?;
        if !dir_is_case_insensitive(&base)? {
            eprintln!("skipping case-variant overlap test on case-sensitive filesystem");
            let _ = fs::remove_dir_all(&base);
            return Ok(());
        }
        if let Some(reason) = platform_log_dir_rejection(&base) {
            eprintln!("skipping case-variant overlap test under restricted temp path: {reason}");
            let _ = fs::remove_dir_all(&base);
            return Ok(());
        }
        let www = base.join("www");
        let cfg_dir = base.join("cfg");
        let logs = base.join("logs");
        fs::create_dir_all(&www)?;
        fs::create_dir_all(&cfg_dir)?;
        fs::create_dir_all(&logs)?;
        let cfg_path = cfg_dir.join("miraserve.kdl");
        let kdl = format!(
            "server {{ listen \"127.0.0.1:8443\" }}\nsite \"s.test\" {{ root \"{}\" }}\n",
            www.display().to_string().replace('\\', "/")
        );
        let (cfg, _) = parse_kdl("test.kdl", &kdl)?;
        let ctx = LogBindContext {
            config: &cfg,
            config_path: Some(&cfg_path),
            acme_dir: None,
            secret_files: &[],
            aliases: SecurityLogAliasInputs::default(),
        };

        // Direction 1: rotating access log `Access.log` + initially absent security log `access.log.1`.
        let specs_a = vec![
            CliLogSpec {
                role: CliLogRole::Access,
                path: logs.join("Access.log"),
                rotating: true,
            },
            CliLogSpec {
                role: CliLogRole::Security,
                path: logs.join("access.log.1"),
                rotating: true,
            },
        ];
        let mut policy_a = SandboxPolicy::from_config_with_file(&cfg, Some(&cfg_path), None);
        let err_a = prebind_cli_logs(&mut policy_a, &specs_a, &ctx, 5)
            .err()
            .ok_or("case-variant Access.log / access.log.1 must be rejected")?;
        assert!(err_a.contains("stage 'prepare'"), "got: {err_a}");
        assert!(!has_e_code(&err_a), "must not contain E-code: {err_a}");

        // Direction 2: security log `Security.log` + initially absent access log `security.log.1`.
        let specs_b = vec![
            CliLogSpec {
                role: CliLogRole::Access,
                path: logs.join("security.log.1"),
                rotating: false,
            },
            CliLogSpec {
                role: CliLogRole::Security,
                path: logs.join("Security.log"),
                rotating: true,
            },
        ];
        let mut policy_b = SandboxPolicy::from_config_with_file(&cfg, Some(&cfg_path), None);
        let err_b = prebind_cli_logs(&mut policy_b, &specs_b, &ctx, 5)
            .err()
            .ok_or("case-variant Security.log / security.log.1 must be rejected")?;
        assert!(err_b.contains("stage 'prepare'"), "got: {err_b}");
        assert!(!has_e_code(&err_b), "must not contain E-code: {err_b}");

        // Post-open recheck before writers start catches active-file identity collision directly
        // on Unix; on Windows, opening without FILE_SHARE_WRITE MUST reject the second writable
        // open at stage "open" (and must never succeed).
        let dir_pin_acc = PinnedWritableDir::open_validated(&logs)?;
        let dir_pin_sec = PinnedWritableDir::open_validated(&logs)?;
        let pin_acc = PinnedLogDir::new(&logs.join("SameCase.log"), dir_pin_acc, false)?;
        let pin_sec = PinnedLogDir::new(&logs.join("samecase.log"), dir_pin_sec, true)?;
        let opened_cli = open_active_cli_logs(None, Some(pin_acc), 0, 5)?;
        #[cfg(windows)]
        {
            let err_open = open_security_log_file(pin_sec, 4096, 5).err().ok_or(
                "Windows active security log open must fail when already open for writing",
            )?;
            assert!(err_open.contains("stage 'open'"), "got: {err_open}");
        }
        #[cfg(not(windows))]
        {
            let opened_sec = open_security_log_file(pin_sec, 4096, 5)?;
            let err_c = recheck_opened_security_log_overlaps(
                &opened_cli,
                &opened_sec,
                5,
                &SecurityLogAliasInputs::default(),
            )
            .err()
            .ok_or("post-open case-variant active file collision must be rejected")?;
            assert!(err_c.contains("stage 'prepare'"), "got: {err_c}");
            drop(opened_sec);
        }
        drop(opened_cli);

        // Post-open recheck also rejects rotating-backup case-variant collision after both active
        // files exist and before any writer starts.
        let dir_pin_acc2 = PinnedWritableDir::open_validated(&logs)?;
        let dir_pin_sec2 = PinnedWritableDir::open_validated(&logs)?;
        let pin_acc2 = PinnedLogDir::new(&logs.join("RotCase.log"), dir_pin_acc2, true)?;
        let pin_sec2 = PinnedLogDir::new(&logs.join("rotcase.log.1"), dir_pin_sec2, true)?;
        let opened_cli2 = open_active_cli_logs(None, Some(pin_acc2), 4096, 5)?;
        let opened_sec2 = open_security_log_file(pin_sec2, 4096, 5)?;
        let err_d = recheck_opened_security_log_overlaps(
            &opened_cli2,
            &opened_sec2,
            5,
            &SecurityLogAliasInputs::default(),
        )
        .err()
        .ok_or("post-open case-variant backup collision must be rejected")?;
        assert!(err_d.contains("stage 'prepare'"), "got: {err_d}");
        drop(opened_cli2);
        drop(opened_sec2);

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn security_log_cap_rejects_oversized_record_and_handles_64_mib_unterminated_file()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = unique_dir("cap-bounds")?;

        // 1. Small explicit cap (128 bytes): a valid ~250-byte event cannot fit even in an empty
        //    file, so it is dropped under reason="rotation" and the file stays 0 bytes.
        let small_path = base.join("small.log");
        let dir_small = PinnedWritableDir::open_validated(&base)?;
        let pin_small = PinnedLogDir::new(&small_path, dir_small, true)?;
        let tel_small = Arc::new(TelemetryRegistry::new());
        let target_small = open_security_log_file(pin_small, 128, 3)?;
        let handle_small =
            SecurityLogHandle::start(Box::new(target_small), Some(Arc::clone(&tel_small)))?;
        handle_small.record_event(&unit_sample_event("rewrite:too-big-for-cap"));
        assert!(handle_small.flush(Duration::from_secs(2)));
        assert_eq!(
            handle_small.dropped_count(SecurityLogDropReason::Rotation),
            1
        );
        assert_eq!(
            tel_small.security_log_dropped_count(SecurityLogDropReason::Rotation),
            1
        );
        assert_eq!(fs::metadata(&small_path)?.len(), 0);
        assert!(
            handle_small
                .shutdown_and_flush(Duration::from_secs(2))
                .drained
        );

        // 2. Pre-sized file at the exact 64 MiB default cap ending cleanly with `\n`:
        //    startup keeps it at exact 64 MiB, and the first event rotates the 64 MiB file away
        //    to `.1` before writing valid JSON to the fresh file.
        let boundary_path = base.join("default-cap.log");
        {
            let mut f = fs::File::create(&boundary_path)?;
            f.seek(SeekFrom::Start(DEFAULT_SECURITY_LOG_MAX_BYTES - 1))?;
            f.write_all(b"\n")?;
            f.flush()?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&boundary_path, fs::Permissions::from_mode(0o640))?;
        }
        assert_eq!(
            fs::metadata(&boundary_path)?.len(),
            DEFAULT_SECURITY_LOG_MAX_BYTES
        );
        let dir_64 = PinnedWritableDir::open_validated(&base)?;
        let pin_64 = PinnedLogDir::new(&boundary_path, dir_64, true)?;
        let cap_default = effective_security_log_max_bytes(0);
        assert_eq!(cap_default, DEFAULT_SECURITY_LOG_MAX_BYTES);
        let mut target_64 = open_security_log_file(pin_64, cap_default, 2)?;
        target_64.repair_trailing_fragment()?;
        // Immediately after startup open + repair, file MUST still be exact 64 MiB.
        assert_eq!(
            fs::metadata(&boundary_path)?.len(),
            DEFAULT_SECURITY_LOG_MAX_BYTES
        );
        let handle_64 = SecurityLogHandle::start(Box::new(target_64), None)?;
        handle_64.record_event(&unit_sample_event("rewrite:after-64mib"));
        assert!(handle_64.flush(Duration::from_secs(2)));
        assert!(handle_64.shutdown_and_flush(Duration::from_secs(2)).drained);

        let bak_64 = base.join("default-cap.log.1");
        assert_eq!(
            fs::metadata(&bak_64)?.len(),
            DEFAULT_SECURITY_LOG_MAX_BYTES,
            "rotated 64 MiB backup must not exceed 64 MiB"
        );
        let fresh_text = fs::read_to_string(&boundary_path)?;
        let lines: Vec<&str> = fresh_text.lines().collect();
        assert_eq!(lines.len(), 1);
        let parsed: serde_json::Value = serde_json::from_str(lines.first().ok_or("missing line")?)?;
        assert_eq!(
            parsed.get("rule").and_then(serde_json::Value::as_str),
            Some("rewrite:after-64mib")
        );

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn partial_write_followed_by_error_leaves_only_valid_json_lines_across_rotation()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = unique_dir("partial-file")?;
        let log_path = base.join("security.log");
        let dir = PinnedWritableDir::open_validated(&base)?;
        let pin = PinnedLogDir::new(&log_path, dir, true)?;

        // Size the cap to hold 2 encoded records (~275 bytes each) so record 3 forces rotation.
        let mut target = open_security_log_file(pin, 650, 3)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&log_path, fs::Permissions::from_mode(0o640))?;
        }

        // Fault injector:
        // - write #1 (record 1): succeeds normally.
        // - write #2 (record 2 first chunk): writes only 25 bytes to the real file, returns Ok(25).
        // - write #3 (record 2 remainder in same write_raw loop): returns ENOSPC error!
        // - write #4+ (continuation retry & record 3 after rotation): succeeds normally!
        let call_num = Arc::new(AtomicUsize::new(0));
        let call_num_bg = Arc::clone(&call_num);
        target.write_fault = Some(Box::new(move |file, rest| {
            let n = call_num_bg.fetch_add(1, Ordering::SeqCst);
            match n {
                1 => {
                    let cut = 25.min(rest.len().saturating_sub(1));
                    let slice = rest.get(..cut).unwrap_or(&[]);
                    match file.write_all(slice) {
                        Ok(()) => Some(Ok(slice.len())),
                        Err(err) => Some(Err(err)),
                    }
                }
                2 => Some(Err(io::Error::other(
                    "simulated ENOSPC after partial write",
                ))),
                _ => None,
            }
        }));

        let cfg = SecurityLogQueueConfig {
            retry_initial_backoff: Duration::from_millis(20),
            retry_max_backoff: Duration::from_millis(80),
            ..SecurityLogQueueConfig::default()
        };
        let handle = SecurityLogHandle::start_with_config(Box::new(target), None, cfg)?;

        handle.record_event(&unit_sample_event("rewrite:rec-1"));
        handle.record_event(&unit_sample_event("rewrite:rec-2"));
        handle.record_event(&unit_sample_event("rewrite:rec-3"));
        assert!(handle.flush(Duration::from_secs(3)));
        assert!(handle.shutdown_and_flush(Duration::from_secs(2)).drained);

        // Parse EVERY line of BOTH the rotated backup(s) and the active file as JSON.
        let mut all_rules = Vec::new();
        for name in [
            "security.log.3",
            "security.log.2",
            "security.log.1",
            "security.log",
        ] {
            let p = base.join(name);
            if p.is_file() {
                let contents = fs::read_to_string(&p)?;
                assert!(
                    contents.ends_with('\n'),
                    "file {name} must end cleanly with newline: {contents:?}"
                );
                for line in contents.lines() {
                    let parsed: serde_json::Value = serde_json::from_str(line).map_err(|err| {
                        format!("invalid JSON line in {name}: {err}\nline={line:?}")
                    })?;
                    if let Some(r) = parsed.get("rule").and_then(serde_json::Value::as_str) {
                        all_rules.push(r.to_owned());
                    }
                }
            }
        }
        assert!(
            base.join("security.log.1").is_file(),
            "expected rotation backup security.log.1"
        );
        assert_eq!(
            all_rules,
            vec!["rewrite:rec-1", "rewrite:rec-2", "rewrite:rec-3"],
            "every record must appear complete and once across backup and active files"
        );

        // Also verify unretainable partial-write rollback on the real file target: when the retry
        // buffer cannot retain the partial record, it is dropped/counted and rolled back so every
        // remaining line in the file still parses as valid JSON.
        let abandon_path = base.join("abandon.log");
        let dir2 = PinnedWritableDir::open_validated(&base)?;
        let pin2 = PinnedLogDir::new(&abandon_path, dir2, true)?;
        let mut target2 = open_security_log_file(pin2, 4096, 2)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&abandon_path, fs::Permissions::from_mode(0o640))?;
        }
        let abandon_calls = Arc::new(AtomicUsize::new(0));
        let abandon_calls_bg = Arc::clone(&abandon_calls);
        target2.write_fault = Some(Box::new(move |file, rest| {
            let n = abandon_calls_bg.fetch_add(1, Ordering::SeqCst);
            match n {
                1 => {
                    let cut = 20.min(rest.len().saturating_sub(1));
                    let slice = rest.get(..cut).unwrap_or(&[]);
                    match file.write_all(slice) {
                        Ok(()) => Some(Ok(slice.len())),
                        Err(err) => Some(Err(err)),
                    }
                }
                2 => Some(Err(io::Error::other(
                    "simulated disk-full on unretainable partial",
                ))),
                _ => None,
            }
        }));
        let tel2 = Arc::new(TelemetryRegistry::new());
        let tiny_retry = SecurityLogQueueConfig {
            retry_max_bytes: 16,
            retry_initial_backoff: Duration::from_millis(20),
            retry_max_backoff: Duration::from_millis(60),
            ..SecurityLogQueueConfig::default()
        };
        let handle2 = SecurityLogHandle::start_with_config(
            Box::new(target2),
            Some(Arc::clone(&tel2)),
            tiny_retry,
        )?;
        handle2.record_event(&unit_sample_event("rewrite:keep-1"));
        handle2.record_event(&unit_sample_event("rewrite:drop-partial"));
        assert!(handle2.wait_queue_drained(Duration::from_secs(2)));
        assert_eq!(handle2.dropped_count(SecurityLogDropReason::Retry), 1);
        assert_eq!(
            tel2.security_log_dropped_count(SecurityLogDropReason::Retry),
            1
        );
        std::thread::sleep(Duration::from_millis(40));
        handle2.record_event(&unit_sample_event("rewrite:keep-after-drop"));
        assert!(handle2.flush(Duration::from_secs(2)));
        assert!(handle2.shutdown_and_flush(Duration::from_secs(2)).drained);

        let abandon_text = fs::read_to_string(&abandon_path)?;
        let mut abandon_rules = Vec::new();
        for line in abandon_text.lines() {
            let parsed: serde_json::Value = serde_json::from_str(line).map_err(|err| {
                format!("invalid JSON line after partial rollback: {err}\nline={line:?}")
            })?;
            if let Some(r) = parsed.get("rule").and_then(serde_json::Value::as_str) {
                abandon_rules.push(r.to_owned());
            }
        }
        assert_eq!(
            abandon_rules,
            vec!["rewrite:keep-1", "rewrite:keep-after-drop"]
        );

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn confinement_hook_failure_reports_stage_and_path_without_aborting()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = unique_dir("confinement-hook")?;
        let log_path = base.join("security.log");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::write(&log_path, b"")?;
            fs::set_permissions(&log_path, fs::Permissions::from_mode(0o640))?;
        }
        let dir = PinnedWritableDir::open_validated(&base)?;
        let pin = PinnedLogDir::new(&log_path, dir, true)?;
        let err = open_and_start_security_log(
            pin,
            64 * 1024,
            5,
            &[],
            Some(Box::new(|| {
                Err("simulated Landlock confinement failure".to_owned())
            })),
        )
        .err()
        .ok_or("failing confinement hook must fail startup")?;
        assert!(err.contains("security-log"), "got: {err}");
        assert!(err.contains("stage 'confinement'"), "got: {err}");
        assert!(err.contains(&log_path.display().to_string()), "got: {err}");
        assert!(
            err.contains("simulated Landlock confinement failure"),
            "got: {err}"
        );
        assert!(!has_e_code(&err), "must not contain E-code: {err}");

        let ran = Arc::new(AtomicBool::new(false));
        let ran_bg = Arc::clone(&ran);
        let dir2 = PinnedWritableDir::open_validated(&base)?;
        let pin2 = PinnedLogDir::new(&log_path, dir2, true)?;
        let (handle, _lock_guard) = open_and_start_security_log(
            pin2,
            64 * 1024,
            5,
            &[],
            Some(Box::new(move || {
                ran_bg.store(true, Ordering::SeqCst);
                Ok(())
            })),
        )?;
        assert!(ran.load(Ordering::SeqCst));
        assert!(handle.shutdown_and_flush(Duration::from_secs(2)).drained);

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn failing_rotation_drops_records_without_exceeding_cap_and_recovers()
    -> Result<(), Box<dyn std::error::Error>> {
        use super::verify_security_log_permissions;
        use miraserve_core::{SecurityLogTarget as _, SecurityLogWriteOutcome};
        use std::os::unix::fs::PermissionsExt as _;

        let base = unique_dir("rot-drop")?;
        let log_path = base.join("security.log");
        let dir = PinnedWritableDir::open_validated(&base)?;
        let pinned = PinnedLogDir::new(&log_path, dir, true)?;
        let file = pinned.dir.open_read_write_regular(&pinned.file_name)?;
        fs::set_permissions(&log_path, fs::Permissions::from_mode(0o640))?;
        verify_security_log_permissions(&file)?;

        let lock_file = acquire_security_log_lock(&pinned.dir, &pinned.file_name, &log_path)?;
        let mut target = SecurityLogFileTarget {
            dir: pinned.dir,
            file_name: pinned.file_name,
            path: pinned.configured_path,
            active: Some(file),
            written: 0,
            max_bytes: 120,
            keep: 2,
            rotation_error_reported: false,
            lock_file,
            repair_pending: false,
            write_fault: None,
            rename_fault: None,
            open_fault: None,
            size_fault: None,
            truncate_fault: None,
            seek_fault: None,
            nlink_fault: None,
            on_drop: None,
        };

        // First 80-byte record fits within 120-byte cap.
        let rec_a = format!("{{\"id\":\"a\",\"pad\":\"{}\"}}\n", "x".repeat(60));
        assert_eq!(rec_a.len(), 80);
        assert!(matches!(
            target.write_record(rec_a.as_bytes()),
            SecurityLogWriteOutcome::Written
        ));
        assert_eq!(fs::metadata(&log_path)?.len(), 80);

        // Place a symbolic link at `security.log.1` so rotation fails.
        let backup1 = base.join("security.log.1");
        let decoy = base.join("decoy.txt");
        fs::write(&decoy, b"keep")?;
        std::os::unix::fs::symlink(&decoy, &backup1)?;

        // Next 80-byte record would exceed 120 bytes -> rotation fails -> record dropped, file stays 80 bytes.
        let rec_b = format!("{{\"id\":\"b\",\"pad\":\"{}\"}}\n", "y".repeat(60));
        assert!(matches!(
            target.write_record(rec_b.as_bytes()),
            SecurityLogWriteOutcome::RotationFailed(_)
        ));
        assert_eq!(fs::metadata(&log_path)?.len(), 80);

        // Remove the symlinked backup -> next record rotates cleanly and writing resumes.
        fs::remove_file(&backup1)?;
        let rec_c = format!("{{\"id\":\"c\",\"pad\":\"{}\"}}\n", "z".repeat(60));
        assert!(matches!(
            target.write_record(rec_c.as_bytes()),
            SecurityLogWriteOutcome::Written
        ));
        assert_eq!(fs::read_to_string(&backup1)?, rec_a);
        assert_eq!(fs::read_to_string(&log_path)?, rec_c);

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn bad_mode_reopen_through_real_write_record_drops_and_preserves_files()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt as _;

        let base = unique_dir("bad-mode-rot")?;
        let log_path = base.join("security.log");
        let backup1 = base.join("security.log.1");
        let old_contents = "{\"rule\":\"rewrite:previous\"}\n";
        fs::write(&backup1, old_contents)?;
        fs::set_permissions(&backup1, fs::Permissions::from_mode(0o640))?;

        // Pre-create `security.log` with disallowed mode `0o644` and start the target with
        // `active: None` (the exact state after `active -> .1` succeeded and before reopen
        // succeeded) so the REAL `SecurityLogFileTarget::write_record` ->
        // `rotate_security_log_if_needed` -> `open_security_log_regular` path encounters `0o644`
        // directly.
        fs::write(&log_path, b"")?;
        fs::set_permissions(&log_path, fs::Permissions::from_mode(0o644))?;

        let dir = PinnedWritableDir::open_validated(&base)?;
        let pinned = PinnedLogDir::new(&log_path, dir, true)?;
        let lock_file = acquire_security_log_lock(&pinned.dir, &pinned.file_name, &log_path)?;
        let target = SecurityLogFileTarget {
            dir: pinned.dir,
            file_name: pinned.file_name,
            path: pinned.configured_path,
            active: None,
            written: 0,
            max_bytes: 1024,
            keep: 2,
            rotation_error_reported: false,
            lock_file,
            repair_pending: false,
            write_fault: None,
            rename_fault: None,
            open_fault: None,
            size_fault: None,
            truncate_fault: None,
            seek_fault: None,
            nlink_fault: None,
            on_drop: None,
        };
        let tel = Arc::new(TelemetryRegistry::new());
        let handle = SecurityLogHandle::start(Box::new(target), Some(Arc::clone(&tel)))?;

        // Send an event while `security.log` has mode 0644 -> real rotation opener rejects it and
        // counts the drop under reason="rotation" without writing to either file.
        handle.record_event(&unit_sample_event("rewrite:dropped-bad-mode"));
        assert!(handle.flush(Duration::from_secs(2)));
        assert_eq!(handle.dropped_count(SecurityLogDropReason::Rotation), 1);
        assert_eq!(
            tel.security_log_dropped_count(SecurityLogDropReason::Rotation),
            1
        );
        assert_eq!(fs::read_to_string(&log_path)?, "");
        assert_eq!(fs::read_to_string(&backup1)?, old_contents);

        // Fix permissions on `security.log` to 0640 -> next event reopens cleanly and writes JSON.
        fs::set_permissions(&log_path, fs::Permissions::from_mode(0o640))?;
        handle.record_event(&unit_sample_event("rewrite:recovered-good-mode"));
        assert!(handle.flush(Duration::from_secs(2)));
        assert_eq!(handle.dropped_count(SecurityLogDropReason::Rotation), 1);
        assert!(handle.shutdown_and_flush(Duration::from_secs(2)).drained);

        let recovered_text = fs::read_to_string(&log_path)?;
        let parsed: serde_json::Value = serde_json::from_str(recovered_text.trim())?;
        assert_eq!(
            parsed.get("rule").and_then(serde_json::Value::as_str),
            Some("rewrite:recovered-good-mode")
        );
        assert_eq!(fs::read_to_string(&backup1)?, old_contents);

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn startup_failure_stages_prepare_pin_open_permissions_have_no_e_code()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt as _;

        let base = unique_dir("stages")?;
        if let Some(reason) = miraserve_config::sandbox_tree_rejection(&base.to_string_lossy()) {
            eprintln!("skipping stage test under restricted temp path: {reason}");
            let _ = fs::remove_dir_all(&base);
            return Ok(());
        }
        let www = base.join("www");
        let cfg_dir = base.join("cfg");
        let logs = base.join("logs");
        let other_dir = base.join("other");
        fs::create_dir_all(&www)?;
        fs::create_dir_all(&cfg_dir)?;
        fs::create_dir_all(&logs)?;
        fs::create_dir_all(&other_dir)?;
        let cfg_path = cfg_dir.join("miraserve.kdl");
        let kdl = format!(
            "server {{ listen \"127.0.0.1:8443\" }}\nsite \"s.test\" {{ root \"{}\" }}\n",
            www.display()
        );
        let (cfg, _) = parse_kdl("test.kdl", &kdl)?;
        let ctx = LogBindContext {
            config: &cfg,
            config_path: Some(&cfg_path),
            acme_dir: None,
            secret_files: &[],
            aliases: SecurityLogAliasInputs::default(),
        };

        // 1. Stage `prepare`: hard-linked file overlap across different directories.
        let access_file = other_dir.join("access.log");
        fs::write(&access_file, b"")?;
        let hard_sec = logs.join("sec-hard.log");
        fs::hard_link(&access_file, &hard_sec)?;
        let specs = vec![
            CliLogSpec {
                role: CliLogRole::Access,
                path: access_file.clone(),
                rotating: false,
            },
            CliLogSpec {
                role: CliLogRole::Security,
                path: hard_sec.clone(),
                rotating: true,
            },
        ];
        let mut policy = SandboxPolicy::from_config_with_file(&cfg, Some(&cfg_path), None);
        let err = prebind_cli_logs(&mut policy, &specs, &ctx, 5)
            .err()
            .ok_or("hard-linked overlap must fail")?;
        assert!(err.contains("stage 'prepare'"), "got: {err}");
        assert!(err.contains(&hard_sec.display().to_string()), "got: {err}");
        assert!(!has_e_code(&err), "must not contain E-code: {err}");
        fs::remove_file(&hard_sec)?;

        // 2. Stage `pin`: symlinked parent directory replaced between prebind and finalize.
        let alias = base.join("sec-alias");
        let target_a = logs.join("sub-a");
        let target_b = logs.join("sub-b");
        fs::create_dir_all(&target_a)?;
        fs::create_dir_all(&target_b)?;
        std::os::unix::fs::symlink(&target_a, &alias)?;
        let pin_sec = alias.join("security.log");
        let specs = vec![CliLogSpec {
            role: CliLogRole::Security,
            path: pin_sec.clone(),
            rotating: true,
        }];
        let mut policy = SandboxPolicy::from_config_with_file(&cfg, Some(&cfg_path), None);
        let pre = prebind_cli_logs(&mut policy, &specs, &ctx, 5)?;
        fs::remove_file(&alias)?;
        std::os::unix::fs::symlink(&target_b, &alias)?;
        let err = finalize_cli_logs(&mut policy, &specs, pre, &ctx, 5)
            .err()
            .ok_or("moved parent alias must fail at pin stage")?;
        assert!(err.contains("stage 'pin'"), "got: {err}");
        assert!(err.contains(&pin_sec.display().to_string()), "got: {err}");
        assert!(!has_e_code(&err), "must not contain E-code: {err}");

        // 3. Stage `open`: leaf is a symbolic link.
        let sym_leaf = logs.join("sym-security.log");
        let real_target = logs.join("real.txt");
        fs::write(&real_target, b"")?;
        std::os::unix::fs::symlink(&real_target, &sym_leaf)?;
        let dir = PinnedWritableDir::open_validated(&logs)?;
        let target = PinnedLogDir::new(&sym_leaf, dir, true)?;
        let err = open_and_start_security_log(target, 64 * 1024, 5, &[], None)
            .err()
            .ok_or("symlink leaf must fail at open stage")?;
        assert!(err.contains("stage 'open'"), "got: {err}");
        assert!(err.contains(&sym_leaf.display().to_string()), "got: {err}");
        assert!(!has_e_code(&err), "must not contain E-code: {err}");

        // 4. Stage `permissions`: existing file has mode 0o644 and 0o660 -> rejected;
        //    existing 0o600 and 0o640 -> accepted.
        for bad_mode in [0o644_u32, 0o660_u32] {
            let p = logs.join(format!("bad-{bad_mode:o}.log"));
            fs::write(&p, b"")?;
            fs::set_permissions(&p, fs::Permissions::from_mode(bad_mode))?;
            let dir = PinnedWritableDir::open_validated(&logs)?;
            let target = PinnedLogDir::new(&p, dir, true)?;
            let err = open_and_start_security_log(target, 64 * 1024, 5, &[], None)
                .err()
                .ok_or("disallowed mode must fail at permissions stage")?;
            assert!(err.contains("stage 'permissions'"), "got: {err}");
            assert!(err.contains(&p.display().to_string()), "got: {err}");
            assert!(!has_e_code(&err), "must not contain E-code: {err}");
        }

        for ok_mode in [0o600_u32, 0o640_u32] {
            let p = logs.join(format!("ok-{ok_mode:o}.log"));
            fs::write(&p, b"")?;
            fs::set_permissions(&p, fs::Permissions::from_mode(ok_mode))?;
            let dir = PinnedWritableDir::open_validated(&logs)?;
            let target = PinnedLogDir::new(&p, dir, true)?;
            let (handle, _lock_guard) =
                open_and_start_security_log(target, 64 * 1024, 5, &[], None)?;
            assert!(handle.shutdown_and_flush(Duration::from_secs(2)).drained);
        }

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn startup_policy_includes_security_log_parent_even_when_log_max_bytes_is_zero()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = unique_dir("policy-rot")?;
        if let Some(reason) = platform_log_dir_rejection(&base) {
            eprintln!("skipping policy rotation test under restricted temp path: {reason}");
            let _ = fs::remove_dir_all(&base);
            return Ok(());
        }
        let www = base.join("www");
        let access_dir = base.join("access-dir");
        let sec_dir = base.join("sec-dir");
        fs::create_dir_all(&www)?;
        fs::create_dir_all(&access_dir)?;
        fs::create_dir_all(&sec_dir)?;
        let cfg_path = base.join("cfg.kdl");
        let kdl = format!(
            "server {{ listen \"127.0.0.1:8443\" }}\nsite \"p.test\" {{ root \"{}\" }}\n",
            www.display().to_string().replace('\\', "/")
        );
        fs::write(&cfg_path, &kdl)?;
        let (mut cfg, _) = parse_kdl("cfg.kdl", &kdl)?;
        let access_log = access_dir.join("access.log");
        let sec_log = sec_dir.join("security.log");
        let inputs = super::StartupPolicyInputs {
            config_path: Some(&cfg_path),
            acme_dir: None,
            log_file: None,
            access_log: Some(&access_log),
            security_log: Some(&sec_log),
            pid_file: None,
            check_stdio_aliases: false,
            log_max_bytes: 0,
            log_keep: 5,
            keyd_auth_secret_file: None,
            no_sandbox: false,
        };
        let prepared = super::prepare_runtime_startup_policy_for_inspection(&mut cfg, &inputs)
            .map_err(|v| v.join("; "))?;
        let canon_sec = fs::canonicalize(&sec_dir)?;
        let canon_acc = fs::canonicalize(&access_dir)?;
        let has_dir = |canon: &std::path::Path, raw: &std::path::Path| {
            prepared.policy.read_write_paths.iter().any(|p| {
                p == canon
                    || p == raw
                    || p.as_os_str()
                        .to_string_lossy()
                        .eq_ignore_ascii_case(&raw.to_string_lossy())
            })
        };
        assert!(
            has_dir(&canon_sec, &sec_dir),
            "security-log parent must be granted writable even when log_max_bytes == 0: {:?}",
            prepared.policy.read_write_paths
        );
        assert!(
            !has_dir(&canon_acc, &access_dir),
            "non-rotating access-log parent must not be granted writable when log_max_bytes == 0: {:?}",
            prepared.policy.read_write_paths
        );
        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn partial_record_truncation_failure_stays_pending_and_restart_repairs_fragment()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = unique_dir("repair-pending")?;

        // 1. Truncation failure after abandoning a partial write keeps `repair_pending` set,
        //    drops subsequent records under reason="rotation" without writing after the fragment,
        //    and recovers cleanly once truncation succeeds (including checking rotated backups).
        let log_path = base.join("pending.log");
        let dir = PinnedWritableDir::open_validated(&base)?;
        let pin = PinnedLogDir::new(&log_path, dir, true)?;
        let mut target = open_security_log_file(pin, 650, 3)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&log_path, fs::Permissions::from_mode(0o640))?;
        }
        target.repair_trailing_fragment()?;

        // Write fault: record 1 succeeds, record 2 writes 20 bytes then fails.
        let write_calls = Arc::new(AtomicUsize::new(0));
        let write_calls_bg = Arc::clone(&write_calls);
        target.write_fault = Some(Box::new(move |file, rest| {
            let n = write_calls_bg.fetch_add(1, Ordering::SeqCst);
            match n {
                1 => {
                    let cut = 20.min(rest.len().saturating_sub(1));
                    let slice = rest.get(..cut).unwrap_or(&[]);
                    match file.write_all(slice) {
                        Ok(()) => Some(Ok(slice.len())),
                        Err(err) => Some(Err(err)),
                    }
                }
                2 => Some(Err(io::Error::other("simulated disk-full after prefix"))),
                _ => None,
            }
        }));

        // Truncate fault: fail the first 3 truncation attempts (1 on abandon + 2 subsequent
        // writes), then allow truncation to succeed on attempt 4+.
        let trunc_calls = Arc::new(AtomicUsize::new(0));
        let trunc_calls_bg = Arc::clone(&trunc_calls);
        target.truncate_fault = Some(Box::new(move |_file, _new_len| {
            let n = trunc_calls_bg.fetch_add(1, Ordering::SeqCst);
            if n < 3 {
                Some(Err(io::Error::other("simulated truncation failure")))
            } else {
                None
            }
        }));

        let tel = Arc::new(TelemetryRegistry::new());
        let cfg = SecurityLogQueueConfig {
            retry_max_bytes: 16,
            retry_initial_backoff: Duration::from_millis(15),
            retry_max_backoff: Duration::from_millis(50),
            ..SecurityLogQueueConfig::default()
        };
        let handle =
            SecurityLogHandle::start_with_config(Box::new(target), Some(Arc::clone(&tel)), cfg)?;

        handle.record_event(&unit_sample_event("rewrite:keep-1"));
        assert!(handle.flush(Duration::from_secs(2)));
        let keep_1_len = fs::metadata(&log_path)?.len();
        assert!(keep_1_len > 0);

        // Partial write + unretainable retry -> abandoned -> truncation attempt #1 fails.
        handle.record_event(&unit_sample_event("rewrite:abandoned-partial"));
        assert!(handle.wait_queue_drained(Duration::from_secs(2)));
        assert_eq!(handle.dropped_count(SecurityLogDropReason::Retry), 1);
        assert_eq!(
            fs::metadata(&log_path)?.len(),
            keep_1_len + 20,
            "failed truncation must leave repair pending"
        );
        std::thread::sleep(Duration::from_millis(30));

        // Next 2 records retry truncation (attempts #2 and #3 fail) -> dropped under "rotation",
        // and NOTHING is written after the fragment.
        handle.record_event(&unit_sample_event("rewrite:drop-pending-1"));
        assert!(handle.flush(Duration::from_secs(2)));
        handle.record_event(&unit_sample_event("rewrite:drop-pending-2"));
        assert!(handle.flush(Duration::from_secs(2)));
        assert_eq!(handle.dropped_count(SecurityLogDropReason::Rotation), 2);
        assert_eq!(
            tel.security_log_dropped_count(SecurityLogDropReason::Rotation),
            2
        );
        assert_eq!(
            fs::metadata(&log_path)?.len(),
            keep_1_len + 20,
            "new records must never be written after an unrepaired fragment"
        );

        // Next record triggers truncation attempt #4 (succeeds!), repairs the fragment, and writes
        // cleanly; a following record forces rotation so we validate both backup and active files.
        handle.record_event(&unit_sample_event("rewrite:after-repair-1"));
        handle.record_event(&unit_sample_event("rewrite:after-repair-2"));
        assert!(handle.flush(Duration::from_secs(2)));
        assert!(handle.shutdown_and_flush(Duration::from_secs(2)).drained);
        assert_eq!(handle.dropped_count(SecurityLogDropReason::Rotation), 2);
        assert!(trunc_calls.load(Ordering::SeqCst) >= 4);

        let mut rules = Vec::new();
        for name in [
            "pending.log.3",
            "pending.log.2",
            "pending.log.1",
            "pending.log",
        ] {
            let p = base.join(name);
            if p.is_file() {
                let text = fs::read_to_string(&p)?;
                assert!(
                    text.ends_with('\n'),
                    "{name} must end cleanly with newline: {text:?}"
                );
                for line in text.lines() {
                    let v: serde_json::Value = serde_json::from_str(line)
                        .map_err(|e| format!("invalid JSON line in {name}: {e}\nline={line:?}"))?;
                    if let Some(r) = v.get("rule").and_then(serde_json::Value::as_str) {
                        rules.push(r.to_owned());
                    }
                }
            }
        }
        assert!(base.join("pending.log.1").is_file());
        assert_eq!(
            rules,
            vec![
                "rewrite:keep-1",
                "rewrite:after-repair-1",
                "rewrite:after-repair-2",
            ]
        );

        // 2. Restart over a file ending in a trailing fragment after a valid JSON line repairs
        //    the file immediately at startup, and subsequent writes across rotation leave only
        //    valid JSON in active and backup files.
        let restart_path = base.join("restart.log");
        let existing_valid = "{\"rule\":\"rewrite:before-crash\"}\n";
        fs::write(&restart_path, format!("{existing_valid}{{\"rule\":\"trunc"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&restart_path, fs::Permissions::from_mode(0o640))?;
        }
        let dir_r = PinnedWritableDir::open_validated(&base)?;
        let pin_r = PinnedLogDir::new(&restart_path, dir_r, true)?;
        let (handle_r, _lock_guard_r) = open_and_start_security_log(pin_r, 400, 2, &[], None)?;
        // Repaired on open even before any new record is submitted.
        assert_eq!(fs::read_to_string(&restart_path)?, existing_valid);

        handle_r.record_event(&unit_sample_event("rewrite:post-restart-1"));
        handle_r.record_event(&unit_sample_event("rewrite:post-restart-2"));
        assert!(handle_r.flush(Duration::from_secs(2)));
        assert!(handle_r.shutdown_and_flush(Duration::from_secs(2)).drained);

        let mut restart_rules = Vec::new();
        for name in ["restart.log.2", "restart.log.1", "restart.log"] {
            let p = base.join(name);
            if p.is_file() {
                let text = fs::read_to_string(&p)?;
                assert!(text.ends_with('\n'), "{name} missing trailing newline");
                for line in text.lines() {
                    let v: serde_json::Value = serde_json::from_str(line)
                        .map_err(|e| format!("invalid JSON in {name}: {e}\nline={line:?}"))?;
                    if let Some(r) = v.get("rule").and_then(serde_json::Value::as_str) {
                        restart_rules.push(r.to_owned());
                    }
                }
            }
        }
        assert!(base.join("restart.log.1").is_file());
        assert_eq!(
            restart_rules,
            vec![
                "rewrite:before-crash",
                "rewrite:post-restart-1",
                "rewrite:post-restart-2",
            ]
        );

        // 3. Restart over a file containing only a fragment with NO '\n' truncates it to 0 bytes.
        let no_nl_path = base.join("no-newline.log");
        fs::write(&no_nl_path, b"{\"only\":\"fragment-without-newline")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&no_nl_path, fs::Permissions::from_mode(0o640))?;
        }
        let dir_n = PinnedWritableDir::open_validated(&base)?;
        let pin_n = PinnedLogDir::new(&no_nl_path, dir_n, true)?;
        let (handle_n, _lock_guard_n) = open_and_start_security_log(pin_n, 4096, 2, &[], None)?;
        assert_eq!(fs::metadata(&no_nl_path)?.len(), 0);
        assert!(handle_n.shutdown_and_flush(Duration::from_secs(2)).drained);

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn unknown_file_length_fails_startup_open_stage_and_rotation_reopen()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = unique_dir("unknown-len")?;

        // 1. Startup size-query error fails at stage "open" (exits 1 in `run`) and never substitutes 0.
        let startup_path = base.join("startup-stat-err.log");
        fs::write(&startup_path, b"{\"rule\":\"rewrite:existing\"}\n")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&startup_path, fs::Permissions::from_mode(0o640))?;
        }
        let dir1 = PinnedWritableDir::open_validated(&base)?;
        let pin1 = PinnedLogDir::new(&startup_path, dir1, true)?;
        let err = open_security_log_file_with_size_query(pin1, 4096, 3, |_file| {
            Err(io::Error::other("simulated startup size-query failure"))
        })
        .err()
        .ok_or("startup size-query failure must return error")?;
        assert!(err.contains("security-log"), "got: {err}");
        assert!(err.contains("stage 'open'"), "got: {err}");
        assert!(
            err.contains(&startup_path.display().to_string()),
            "got: {err}"
        );
        assert!(
            err.contains("simulated startup size-query failure"),
            "got: {err}"
        );
        assert!(!has_e_code(&err), "must not contain E-code: {err}");

        // 1b. Startup open + startup repair calls the shared length-query function `query_file_len`
        //     EXACTLY ONCE (startup repair reuses the length already queried at stage "open").
        let single_query_path = base.join("single-startup-query.log");
        let valid_line = "{\"rule\":\"rewrite:before-single\"}\n";
        fs::write(&single_query_path, format!("{valid_line}{{\"rule\":\"frag"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&single_query_path, fs::Permissions::from_mode(0o640))?;
        }
        reset_query_file_len_calls();
        let dir1b = PinnedWritableDir::open_validated(&base)?;
        let pin1b = PinnedLogDir::new(&single_query_path, dir1b, true)?;
        let target1b = open_security_log_file(pin1b, 4096, 3)?;
        assert_eq!(
            query_file_len_calls(),
            1,
            "open_security_log_file must call query_file_len exactly once"
        );
        let (handle1b, _guard1b) = start_security_log_writer(target1b, None)?;
        assert_eq!(
            query_file_len_calls(),
            1,
            "open + startup repair must call query_file_len exactly once"
        );
        assert_eq!(fs::read_to_string(&single_query_path)?, valid_line);
        assert!(handle1b.shutdown_and_flush(Duration::from_secs(2)).drained);

        // 2. Reopen-after-rotation size-query error counts as a rotation failure (reason="rotation"),
        //    never substitutes 0, preserves the cap, and recovers once size queries succeed again.
        let rot_path = base.join("reopen-stat-err.log");
        let dir2 = PinnedWritableDir::open_validated(&base)?;
        let pin2 = PinnedLogDir::new(&rot_path, dir2, true)?;
        let mut target = open_security_log_file(pin2, 350, 3)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&rot_path, fs::Permissions::from_mode(0o640))?;
        }
        target.repair_trailing_fragment()?;

        let size_calls = Arc::new(AtomicUsize::new(0));
        let size_calls_bg = Arc::clone(&size_calls);
        target.size_fault = Some(Box::new(move |_file| {
            let n = size_calls_bg.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                Some(Err(io::Error::other("simulated reopen size-query failure")))
            } else {
                None
            }
        }));

        let tel = Arc::new(TelemetryRegistry::new());
        let handle = SecurityLogHandle::start(Box::new(target), Some(Arc::clone(&tel)))?;

        // Record 1 (~270 B) fits inside 350 B cap.
        handle.record_event(&unit_sample_event("rewrite:first-ok"));
        assert!(handle.flush(Duration::from_secs(2)));
        let after_first = fs::read_to_string(&rot_path)?;
        assert_eq!(after_first.lines().count(), 1);
        assert!(after_first.len() <= 350);

        // Record 2 (~270 B) triggers rotation; after the single shift to `.1`, reopen size query
        // fails -> dropped under "rotation", `.1` retains `after_first` (<= 350 B), and the active
        // file stays empty without exceeding the cap.
        handle.record_event(&unit_sample_event("rewrite:dropped-reopen-len"));
        assert!(handle.flush(Duration::from_secs(2)));
        assert_eq!(size_calls.load(Ordering::SeqCst), 1);
        assert_eq!(handle.dropped_count(SecurityLogDropReason::Rotation), 1);
        assert_eq!(
            tel.security_log_dropped_count(SecurityLogDropReason::Rotation),
            1
        );
        assert_eq!(
            fs::read_to_string(base.join("reopen-stat-err.log.1"))?,
            after_first
        );
        assert_eq!(fs::read_to_string(&rot_path)?, "");

        // Record 3 retries opening the active file WITHOUT shifting `.1` to `.2`; size query now
        // succeeds -> clean recovery and write.
        handle.record_event(&unit_sample_event("rewrite:recovered-after-len"));
        assert!(handle.flush(Duration::from_secs(2)));
        assert!(handle.shutdown_and_flush(Duration::from_secs(2)).drained);
        assert_eq!(handle.dropped_count(SecurityLogDropReason::Rotation), 1);
        assert!(
            !base.join("reopen-stat-err.log.2").exists(),
            "retry after failed open must not shift .1 into .2"
        );

        let bak_text = fs::read_to_string(base.join("reopen-stat-err.log.1"))?;
        let active_text = fs::read_to_string(&rot_path)?;
        let bak_json: serde_json::Value = serde_json::from_str(bak_text.trim())?;
        let active_json: serde_json::Value = serde_json::from_str(active_text.trim())?;
        assert_eq!(
            bak_json.get("rule").and_then(serde_json::Value::as_str),
            Some("rewrite:first-ok")
        );
        assert_eq!(
            active_json.get("rule").and_then(serde_json::Value::as_str),
            Some("rewrite:recovered-after-len")
        );

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn case_variant_backup_hard_link_events_log_1025_rejected_on_case_insensitive_dir()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = unique_dir("ci-bak-1025")?;
        if let Some(reason) = platform_log_dir_rejection(&base) {
            eprintln!("skipping case-variant backup test under restricted temp path: {reason}");
            let _ = fs::remove_dir_all(&base);
            return Ok(());
        }
        let www = base.join("www");
        let cfg_dir = base.join("cfg");
        let logs = base.join("logs");
        let other_dir = base.join("other");
        fs::create_dir_all(&www)?;
        fs::create_dir_all(&cfg_dir)?;
        fs::create_dir_all(&logs)?;
        fs::create_dir_all(&other_dir)?;
        if !dir_is_case_insensitive(&logs)? {
            eprintln!("skipping Events.log.1025 case-variant backup test on case-sensitive dir");
            let _ = fs::remove_dir_all(&base);
            return Ok(());
        }

        let cfg_path = cfg_dir.join("miraserve.kdl");
        let kdl = format!(
            "server {{ listen \"127.0.0.1:8443\" }}\nsite \"s.test\" {{ root \"{}\" }}\n",
            www.display().to_string().replace('\\', "/")
        );
        let (cfg, _) = parse_kdl("test.kdl", &kdl)?;
        let ctx = LogBindContext {
            config: &cfg,
            config_path: Some(&cfg_path),
            acme_dir: None,
            secret_files: &[],
            aliases: SecurityLogAliasInputs::default(),
        };

        // Store the hard link as `Events.log.1025` while `--security-log` configures `events.log`.
        let access_file = other_dir.join("access.log");
        let sec_active = logs.join("events.log");
        let sec_bak_variant = logs.join("Events.log.1025");
        fs::write(&access_file, b"")?;
        fs::hard_link(&access_file, &sec_bak_variant)?;

        let specs = vec![
            CliLogSpec {
                role: CliLogRole::Access,
                path: access_file.clone(),
                rotating: false,
            },
            CliLogSpec {
                role: CliLogRole::Security,
                path: sec_active.clone(),
                rotating: true,
            },
        ];

        // With `log_keep = 1025`, canonical lookup of `events.log.1025` matches `Events.log.1025`
        // by file identity and rejects the overlap at stage "prepare".
        let mut policy_1025 = SandboxPolicy::from_config_with_file(&cfg, Some(&cfg_path), None);
        let err = prebind_cli_logs(&mut policy_1025, &specs, &ctx, 1025)
            .err()
            .ok_or("hard link stored as Events.log.1025 must fail when log_keep=1025")?;
        assert!(err.contains("stage 'prepare'"), "got: {err}");
        assert!(
            err.contains(&sec_active.display().to_string()),
            "got: {err}"
        );
        assert!(!has_e_code(&err), "must not contain E-code: {err}");

        // With `log_keep = 1024`, `.1025` is outside the configured backup range and passes.
        let mut policy_1024 = SandboxPolicy::from_config_with_file(&cfg, Some(&cfg_path), None);
        assert!(prebind_cli_logs(&mut policy_1024, &specs, &ctx, 1024).is_ok());

        // Post-open recheck also rejects the `Events.log.1025` hard link at `log_keep = 1025`.
        let pin_acc = PinnedLogDir::new(
            &access_file,
            PinnedWritableDir::open_validated(&other_dir)?,
            false,
        )?;
        let pin_sec =
            PinnedLogDir::new(&sec_active, PinnedWritableDir::open_validated(&logs)?, true)?;
        let opened_cli = open_active_cli_logs(None, Some(pin_acc), 0, 1025)?;
        let opened_sec = open_security_log_file(pin_sec, 4096, 1025)?;
        let err_open = recheck_opened_security_log_overlaps(
            &opened_cli,
            &opened_sec,
            1025,
            &SecurityLogAliasInputs::default(),
        )
        .err()
        .ok_or("post-open recheck must reject Events.log.1025 hard link")?;
        assert!(err_open.contains("stage 'prepare'"), "got: {err_open}");
        drop(opened_cli);
        drop(opened_sec);

        // When the directory also normalizes Unicode NFC/NFD names (e.g. macOS APFS or ext4
        // casefold), a backup stored with decomposed `e\u{0301}` collides with configured
        // composed `\u{00e9}` because the identity path no longer uses an ASCII prefix filter.
        let composed_probe = logs.join("caf\u{00e9}-probe.tmp");
        let decomposed_probe = logs.join("cafe\u{0301}-probe.tmp");
        fs::write(&composed_probe, b"probe")?;
        let dir_normalizes_unicode = match (
            fs::File::open(&composed_probe),
            fs::File::open(&decomposed_probe),
        ) {
            (Ok(fa), Ok(fb)) => matches!(
                (file_identity(&fa)?, file_identity(&fb)?),
                (Some(a), Some(b)) if a == b
            ),
            _ => false,
        };
        let _ = fs::remove_file(&composed_probe);
        if dir_normalizes_unicode {
            let uni_acc = other_dir.join("uni-access.log");
            let uni_sec = logs.join("caf\u{00e9}.log");
            let uni_bak_nfd = logs.join("cafe\u{0301}.log.1025");
            fs::write(&uni_acc, b"")?;
            fs::hard_link(&uni_acc, &uni_bak_nfd)?;
            let uni_specs = vec![
                CliLogSpec {
                    role: CliLogRole::Access,
                    path: uni_acc,
                    rotating: false,
                },
                CliLogSpec {
                    role: CliLogRole::Security,
                    path: uni_sec,
                    rotating: true,
                },
            ];
            let mut uni_policy = SandboxPolicy::from_config_with_file(&cfg, Some(&cfg_path), None);
            let uni_err = prebind_cli_logs(&mut uni_policy, &uni_specs, &ctx, 1025)
                .err()
                .ok_or("decomposed Unicode backup hard link must be rejected at log_keep=1025")?;
            assert!(uni_err.contains("stage 'prepare'"), "got: {uni_err}");
        }

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn directory_enumeration_filters_unrelated_names_skips_solo_log_and_scans_once_per_stage()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = unique_dir("enum-cost")?;
        if let Some(reason) = platform_log_dir_rejection(&base) {
            eprintln!("skipping enumeration test under restricted temp path: {reason}");
            let _ = fs::remove_dir_all(&base);
            return Ok(());
        }
        let www = base.join("www");
        let cfg_dir = base.join("cfg");
        let logs = base.join("logs");
        let other_dir = base.join("other");
        fs::create_dir_all(&www)?;
        fs::create_dir_all(&cfg_dir)?;
        fs::create_dir_all(&logs)?;
        fs::create_dir_all(&other_dir)?;

        // Populate both directories with many unrelated filenames.
        for i in 0..400_u32 {
            fs::write(logs.join(format!("unrelated-{i:04}.txt")), b"")?;
            fs::write(other_dir.join(format!("other-{i:04}.txt")), b"")?;
        }

        let cfg_path = cfg_dir.join("miraserve.kdl");
        let kdl = format!(
            "server {{ listen \"127.0.0.1:8443\" }}\nsite \"s.test\" {{ root \"{}\" }}\n",
            www.display().to_string().replace('\\', "/")
        );
        let (cfg, _) = parse_kdl("test.kdl", &kdl)?;
        let ctx = LogBindContext {
            config: &cfg,
            config_path: Some(&cfg_path),
            acme_dir: None,
            secret_files: &[],
            aliases: SecurityLogAliasInputs::default(),
        };

        let sec_path = logs.join("events.log");
        let acc_shared = logs.join("access.log");
        let run_shared = logs.join("runtime.log");
        let acc_other = other_dir.join("access.log");
        fs::write(&sec_path, b"")?;
        fs::write(&acc_shared, b"")?;
        fs::write(&run_shared, b"")?;
        fs::write(&acc_other, b"")?;

        // 1. Solo `--security-log` (no second log to compare): skips enumeration completely across
        //    prebind, finalize, and post-open stages.
        let solo_specs = vec![CliLogSpec {
            role: CliLogRole::Security,
            path: sec_path.clone(),
            rotating: true,
        }];
        reset_overlap_dir_enumerations();
        let mut solo_policy = SandboxPolicy::from_config_with_file(&cfg, Some(&cfg_path), None);
        let solo_pre = prebind_cli_logs(&mut solo_policy, &solo_specs, &ctx, u32::MAX)?;
        assert_eq!(overlap_dir_enumerations(), 0);
        let solo_pinned =
            finalize_cli_logs(&mut solo_policy, &solo_specs, solo_pre, &ctx, u32::MAX)?;
        assert_eq!(overlap_dir_enumerations(), 0);
        let solo_cli = open_active_cli_logs(None, None, 0, u32::MAX)?;
        let solo_sec = open_security_log_file(
            solo_pinned.first().ok_or("missing pinned")?.clone(),
            4096,
            u32::MAX,
        )?;
        recheck_opened_security_log_overlaps(
            &solo_cli,
            &solo_sec,
            u32::MAX,
            &SecurityLogAliasInputs::default(),
        )?;
        assert_eq!(overlap_dir_enumerations(), 0);
        drop(solo_cli);
        drop(solo_sec);

        // 2. Three logs sharing the SAME directory: each startup stage enumerates that directory
        //    exactly ONCE even with a large keep value (`u32::MAX`).
        let shared_specs = vec![
            CliLogSpec {
                role: CliLogRole::Runtime,
                path: run_shared,
                rotating: true,
            },
            CliLogSpec {
                role: CliLogRole::Access,
                path: acc_shared,
                rotating: true,
            },
            CliLogSpec {
                role: CliLogRole::Security,
                path: sec_path.clone(),
                rotating: true,
            },
        ];
        reset_overlap_dir_enumerations();
        let mut shared_policy = SandboxPolicy::from_config_with_file(&cfg, Some(&cfg_path), None);
        let shared_pre = prebind_cli_logs(&mut shared_policy, &shared_specs, &ctx, u32::MAX)?;
        assert_eq!(overlap_dir_enumerations(), 1);
        reset_overlap_dir_enumerations();
        let shared_pinned = finalize_cli_logs(
            &mut shared_policy,
            &shared_specs,
            shared_pre,
            &ctx,
            u32::MAX,
        )?;
        assert_eq!(overlap_dir_enumerations(), 1);
        let opened_shared_cli = open_active_cli_logs(
            Some(shared_pinned.first().ok_or("runtime")?.clone()),
            Some(shared_pinned.get(1).ok_or("access")?.clone()),
            4096,
            u32::MAX,
        )?;
        let opened_shared_sec = open_security_log_file(
            shared_pinned.get(2).ok_or("security")?.clone(),
            4096,
            u32::MAX,
        )?;
        reset_overlap_dir_enumerations();
        recheck_opened_security_log_overlaps(
            &opened_shared_cli,
            &opened_shared_sec,
            u32::MAX,
            &SecurityLogAliasInputs::default(),
        )?;
        assert_eq!(overlap_dir_enumerations(), 1);
        drop(opened_shared_cli);
        drop(opened_shared_sec);

        // 3. Disjoint directories with many unrelated names + large keep value (`1_000_000` and
        //    `u32::MAX`): a non-rotating access log in `other_dir` is NEVER enumerated (checked
        //    with one pinned basename lookup), so only the rotating security-log directory is
        //    enumerated once per stage (1 total); rejects a hard link at index 50,000, and
        //    accepts when keep < 50,000.
        let split_specs = vec![
            CliLogSpec {
                role: CliLogRole::Access,
                path: acc_other.clone(),
                rotating: false,
            },
            CliLogSpec {
                role: CliLogRole::Security,
                path: sec_path,
                rotating: true,
            },
        ];
        reset_overlap_dir_enumerations();
        let mut split_policy = SandboxPolicy::from_config_with_file(&cfg, Some(&cfg_path), None);
        assert!(prebind_cli_logs(&mut split_policy, &split_specs, &ctx, u32::MAX).is_ok());
        assert_eq!(
            overlap_dir_enumerations(),
            1,
            "non-rotating access log directory must never be enumerated"
        );

        let hard_50k = logs.join("events.log.50000");
        fs::hard_link(&acc_other, &hard_50k)?;
        reset_overlap_dir_enumerations();
        let mut collide_policy = SandboxPolicy::from_config_with_file(&cfg, Some(&cfg_path), None);
        let err = prebind_cli_logs(&mut collide_policy, &split_specs, &ctx, 1_000_000)
            .err()
            .ok_or("hard link at backup index 50,000 must be rejected when log_keep=1_000_000")?;
        assert!(err.contains("stage 'prepare'"), "got: {err}");
        assert_eq!(overlap_dir_enumerations(), 1);

        let mut below_policy = SandboxPolicy::from_config_with_file(&cfg, Some(&cfg_path), None);
        assert!(prebind_cli_logs(&mut below_policy, &split_specs, &ctx, 49_999).is_ok());

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn security_log_ownership_lock_runs_before_repair_and_blocks_second_writer()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = unique_dir("ownership-lock")?;
        let sec_path = base.join("events.log");
        let lock_path = base.join("events.log.lock");
        let existing_valid = "{\"rule\":\"rewrite:before\"}\n";
        let trailing_frag = "{\"rule\":\"partial";
        fs::write(&sec_path, format!("{existing_valid}{trailing_frag}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&sec_path, fs::Permissions::from_mode(0o640))?;
        }

        // 1. Pre-hold the exclusive lock on `events.log.lock` via another open handle: startup
        //    must fail at stage "lock" with the lock path and MUST NOT run repair or modify the
        //    trailing fragment on disk.
        let dir_holder = PinnedWritableDir::open_validated(&base)?;
        let held_lock =
            acquire_security_log_lock(&dir_holder, OsStr::new("events.log"), &sec_path)?;
        assert!(lock_path.is_file(), "lock file must be created beside log");
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let mode = fs::metadata(&lock_path)?.mode() & 0o7777;
            assert!(
                mode == 0o600 || mode == 0o640,
                "lock file mode must be 0600 or 0640, got {mode:04o}"
            );
        }

        reset_security_log_startup_events();
        let dir_second = PinnedWritableDir::open_validated(&base)?;
        let pin_second = PinnedLogDir::new(&sec_path, dir_second, true)?;
        let err = open_and_start_security_log(pin_second, 4096, 3, &[], None)
            .err()
            .ok_or("second writer must fail when lock is held")?;
        assert!(err.contains("stage 'lock'"), "got: {err}");
        assert!(
            err.contains(&lock_path.display().to_string()),
            "lock error must include lock path: {err}"
        );
        assert!(!has_e_code(&err), "must not contain E-code: {err}");
        assert!(
            take_security_log_startup_events().is_empty(),
            "repair must never run when lock acquisition fails"
        );
        assert_eq!(
            fs::read_to_string(&sec_path)?,
            format!("{existing_valid}{trailing_frag}"),
            "log file must remain untouched when lock fails"
        );

        // 2. Release the external lock: startup acquires the lock strictly BEFORE repair, repairs
        //    the trailing fragment, keeps holding the lock across rotation, AND keeps holding it
        //    through the CLI lock guard even after `shutdown_and_flush` returns until the guard
        //    is dropped.
        drop(held_lock);
        reset_security_log_startup_events();
        let dir_owner = PinnedWritableDir::open_validated(&base)?;
        let pin_owner = PinnedLogDir::new(&sec_path, dir_owner, true)?;
        let mut opened_owner = open_security_log_file(pin_owner, 350, 3)?;
        let (target_dropped_tx, target_dropped_rx) = std::sync::mpsc::sync_channel::<()>(1);
        opened_owner.on_drop = Some(NotifyOnDrop(target_dropped_tx));
        verify_security_log_permissions(opened_owner.active_file()?)?;
        let (handle, lock_guard) = start_security_log_writer(opened_owner, None)?;
        let events = take_security_log_startup_events();
        assert_eq!(
            events,
            vec!["lock", "repair"],
            "lock must always be acquired strictly before startup repair"
        );
        assert_eq!(fs::read_to_string(&sec_path)?, existing_valid);

        // Trigger rotation while the handle is alive: the lock file must survive rotation and
        // still block a second writer at stage "lock".
        handle.record_event(&unit_sample_event("rewrite:trigger-rot-1"));
        handle.record_event(&unit_sample_event("rewrite:trigger-rot-2"));
        assert!(handle.flush(Duration::from_secs(2)));
        assert!(base.join("events.log.1").is_file());
        assert!(lock_path.is_file());

        let dir_contender = PinnedWritableDir::open_validated(&base)?;
        let pin_contender = PinnedLogDir::new(&sec_path, dir_contender, true)?;
        let err_after_rot = open_and_start_security_log(pin_contender, 350, 3, &[], None)
            .err()
            .ok_or("lock must remain held across rotation")?;
        assert!(
            err_after_rot.contains("stage 'lock'"),
            "got: {err_after_rot}"
        );

        // After `shutdown_and_flush` returns, wait until the detached worker thread has dropped
        // its `SecurityLogFileTarget` (including its own `lock_file` copy) so the lock probes
        // below test `lock_guard` alone with no worker race.
        assert!(handle.shutdown_and_flush(Duration::from_secs(2)).drained);
        drop(handle);
        target_dropped_rx
            .recv_timeout(Duration::from_secs(2))
            .map_err(|err| format!("worker did not drop SecurityLogFileTarget in time: {err}"))?;
        let probe_lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)?;
        assert!(
            matches!(probe_lock.try_lock(), Err(fs::TryLockError::WouldBlock)),
            "lock must stay held by CLI guard after worker target and its lock copy have dropped"
        );
        drop(lock_guard);
        // A child process spawned concurrently by another test briefly shares every open
        // descriptor between fork and exec, so poll for a bounded time.
        let release_deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            match probe_lock.try_lock() {
                Ok(()) => break,
                Err(err) if std::time::Instant::now() >= release_deadline => {
                    return Err(
                        format!("lock must be released after CLI guard drops: {err:?}").into(),
                    );
                }
                Err(_) => std::thread::sleep(Duration::from_millis(10)),
            }
        }
        drop(probe_lock);

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn startup_alias_checks_reject_pid_reload_lock_and_stdio_aliases_at_prepare_stage()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = unique_dir("alias-checks")?;
        if let Some(reason) = platform_log_dir_rejection(&base) {
            eprintln!("skipping alias check test under restricted temp path: {reason}");
            let _ = fs::remove_dir_all(&base);
            return Ok(());
        }
        let www = base.join("www");
        let cfg_dir = base.join("cfg");
        let logs = base.join("logs");
        let pid_dir = base.join("run");
        fs::create_dir_all(&www)?;
        fs::create_dir_all(&cfg_dir)?;
        fs::create_dir_all(&logs)?;
        fs::create_dir_all(&pid_dir)?;
        let cfg_path = cfg_dir.join("miraserve.kdl");
        let kdl = format!(
            "server {{ listen \"127.0.0.1:8443\" }}\nsite \"s.test\" {{ root \"{}\" }}\n",
            www.display().to_string().replace('\\', "/")
        );
        let (cfg, _) = parse_kdl("test.kdl", &kdl)?;

        let sec_path = logs.join("events.log");
        let sec_bak1 = logs.join("events.log.1");
        let sec_lock = logs.join("events.log.lock");
        fs::write(&sec_path, b"")?;
        fs::write(&sec_bak1, b"")?;
        fs::write(&sec_lock, b"")?;

        let sec_specs = vec![CliLogSpec {
            role: CliLogRole::Security,
            path: sec_path.clone(),
            rotating: true,
        }];

        // 1. `--pid-file` aliases the security log directly, its `.1` backup (via hard link),
        //    and its `.lock` file (via hard link).
        let pid_direct = sec_path.clone();
        let pid_hl_bak = pid_dir.join("hl-bak.pid");
        let pid_hl_lock = pid_dir.join("hl-lock.pid");
        fs::hard_link(&sec_bak1, &pid_hl_bak)?;
        fs::hard_link(&sec_lock, &pid_hl_lock)?;

        for pid_case in [&pid_direct, &pid_hl_bak, &pid_hl_lock] {
            let ctx = LogBindContext {
                config: &cfg,
                config_path: Some(&cfg_path),
                acme_dir: None,
                secret_files: &[],
                aliases: SecurityLogAliasInputs {
                    pid_file: Some(pid_case.as_path()),
                    ..SecurityLogAliasInputs::default()
                },
            };
            let mut policy = SandboxPolicy::from_config_with_file(&cfg, Some(&cfg_path), None);
            let err = prebind_cli_logs(&mut policy, &sec_specs, &ctx, 5)
                .err()
                .ok_or_else(|| {
                    format!("expected --pid-file alias '{}' to fail", pid_case.display())
                })?;
            assert!(err.contains("stage 'prepare'"), "got: {err}");
            assert!(!has_e_code(&err), "must not contain E-code: {err}");
        }

        // 2. `<pid-file>.reload` aliases the security log's active file or `.lock` file.
        let pid_for_reload_active = pid_dir.join("reload-active.pid");
        let reload_active = pid_dir.join("reload-active.pid.reload");
        fs::hard_link(&sec_path, &reload_active)?;
        let ctx_ra = LogBindContext {
            config: &cfg,
            config_path: Some(&cfg_path),
            acme_dir: None,
            secret_files: &[],
            aliases: SecurityLogAliasInputs {
                pid_file: Some(pid_for_reload_active.as_path()),
                ..SecurityLogAliasInputs::default()
            },
        };
        let mut policy_ra = SandboxPolicy::from_config_with_file(&cfg, Some(&cfg_path), None);
        let err_ra = prebind_cli_logs(&mut policy_ra, &sec_specs, &ctx_ra, 5)
            .err()
            .ok_or("expected .reload alias of active security log to fail")?;
        assert!(err_ra.contains("stage 'prepare'"), "got: {err_ra}");

        // 3. Stdout/stderr regular-file identity aliasing active, backup, or lock file.
        let active_id = file_identity(&fs::File::open(&sec_path)?)?.ok_or("active id")?;
        let bak_id = file_identity(&fs::File::open(&sec_bak1)?)?.ok_or("backup id")?;
        let lock_id = file_identity(&fs::File::open(&sec_lock)?)?.ok_or("lock id")?;
        for (stream, id, expected_diag) in [
            ("stdout", active_id, StartupDiagStream::Stderr),
            ("stderr", bak_id, StartupDiagStream::Stdout),
            ("stdout", lock_id, StartupDiagStream::Stderr),
        ] {
            let (stdout_probe, stderr_probe) = if stream == "stdout" {
                (StdioStreamProbe::Regular(id), StdioStreamProbe::NonRegular)
            } else {
                (StdioStreamProbe::NonRegular, StdioStreamProbe::Regular(id))
            };
            let ctx_io = LogBindContext {
                config: &cfg,
                config_path: Some(&cfg_path),
                acme_dir: None,
                secret_files: &[],
                aliases: SecurityLogAliasInputs {
                    stdio_inspection_active: true,
                    stdout_probe,
                    stderr_probe,
                    ..SecurityLogAliasInputs::default()
                },
            };
            let mut policy_io = SandboxPolicy::from_config_with_file(&cfg, Some(&cfg_path), None);
            let err_io = prebind_cli_logs(&mut policy_io, &sec_specs, &ctx_io, 5)
                .err()
                .ok_or("expected stdio alias to fail")?;
            assert!(err_io.contains("stage 'prepare'"), "got: {err_io}");
            assert!(err_io.contains(stream), "got: {err_io}");
            assert_eq!(
                ctx_io.aliases.alias_mask.get().diag_stream(),
                expected_diag,
                "stream={stream}"
            );
        }
        // Both stdout and stderr aliased -> suppress diagnostic completely.
        let ctx_both = LogBindContext {
            config: &cfg,
            config_path: Some(&cfg_path),
            acme_dir: None,
            secret_files: &[],
            aliases: SecurityLogAliasInputs {
                stdio_inspection_active: true,
                stdout_probe: StdioStreamProbe::Regular(active_id),
                stderr_probe: StdioStreamProbe::Regular(bak_id),
                ..SecurityLogAliasInputs::default()
            },
        };
        let mut policy_both = SandboxPolicy::from_config_with_file(&cfg, Some(&cfg_path), None);
        let err_both = prebind_cli_logs(&mut policy_both, &sec_specs, &ctx_both, 5)
            .err()
            .ok_or("expected dual stdio alias to fail")?;
        assert!(err_both.contains("stage 'prepare'"), "got: {err_both}");
        assert_eq!(
            ctx_both.aliases.alias_mask.get().diag_stream(),
            StartupDiagStream::Suppress
        );

        // 4. Lock file is excluded from lexical overlap names, yet post-open recheck still catches
        //    a not-yet-existing `--pid-file` pointing at `<security-log>.lock` by identity once
        //    the lock file is opened and before repair runs.
        assert!(
            rotating_destination_names_overlap(
                OsStr::new("events.log"),
                true,
                OsStr::new("events.log.lock"),
                false,
                5
            )
            .is_none(),
            "lock file must be excluded from lexical overlap names"
        );
        let fresh_sec = logs.join("fresh.log");
        let fresh_lock_as_pid = logs.join("fresh.log.lock");
        let pin_fresh =
            PinnedLogDir::new(&fresh_sec, PinnedWritableDir::open_validated(&logs)?, true)?;
        let opened_fresh = open_security_log_file(pin_fresh, 4096, 5)?;
        let opened_empty = open_active_cli_logs(None, None, 0, 5)?;
        let err_lock_alias = recheck_opened_security_log_overlaps(
            &opened_empty,
            &opened_fresh,
            5,
            &SecurityLogAliasInputs {
                pid_file: Some(fresh_lock_as_pid.as_path()),
                ..SecurityLogAliasInputs::default()
            },
        )
        .err()
        .ok_or("post-open recheck must reject --pid-file aliasing the opened lock file")?;
        assert!(
            err_lock_alias.contains("stage 'prepare'"),
            "got: {err_lock_alias}"
        );
        drop(opened_fresh);

        // 5. Disjoint `--pid-file` passes cleanly.
        let disjoint_pid = pid_dir.join("ok.pid");
        let ctx_ok = LogBindContext {
            config: &cfg,
            config_path: Some(&cfg_path),
            acme_dir: None,
            secret_files: &[],
            aliases: SecurityLogAliasInputs {
                pid_file: Some(disjoint_pid.as_path()),
                ..SecurityLogAliasInputs::default()
            },
        };
        let mut policy_ok = SandboxPolicy::from_config_with_file(&cfg, Some(&cfg_path), None);
        assert!(prebind_cli_logs(&mut policy_ok, &sec_specs, &ctx_ok, 5).is_ok());

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn repeated_rotation_open_failures_shift_backups_at_most_once_per_generation()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = unique_dir("rot-preserve-backups")?;
        let log_path = base.join("events.log");
        let bak1 = base.join("events.log.1");
        let bak2 = base.join("events.log.2");
        let bak3 = base.join("events.log.3");
        let rotating_sibling = base.join("events.log.rotating");

        let active_initial = "{\"rule\":\"rewrite:active-orig\"}\n";
        let bak1_initial = "{\"rule\":\"rewrite:backup-1\"}\n";
        let bak2_initial = "{\"rule\":\"rewrite:backup-2\"}\n";
        let bak3_initial = "{\"rule\":\"rewrite:backup-3\"}\n";
        fs::write(&log_path, active_initial)?;
        fs::write(&bak1, bak1_initial)?;
        fs::write(&bak2, bak2_initial)?;
        fs::write(&bak3, bak3_initial)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&log_path, fs::Permissions::from_mode(0o640))?;
        }

        let dir = PinnedWritableDir::open_validated(&base)?;
        let pin = PinnedLogDir::new(&log_path, dir, true)?;
        // Cap at 280 B so each ~260 B record fits in an empty file, while active_initial (32 B)
        // + ~260 B exceeds 280 B and triggers rotation on attempt 1.
        let mut target = open_security_log_file(pin, 280, 3)?;
        target.repair_trailing_fragment()?;

        let size_attempts = Arc::new(AtomicUsize::new(0));
        let size_attempts_bg = Arc::clone(&size_attempts);
        target.size_fault = Some(Box::new(move |_file| {
            let n = size_attempts_bg.fetch_add(1, Ordering::SeqCst);
            if n < 3 {
                Some(Err(io::Error::other(format!(
                    "simulated rotation-open failure #{n}"
                ))))
            } else {
                None
            }
        }));

        let tel = Arc::new(TelemetryRegistry::new());
        let handle = SecurityLogHandle::start(Box::new(target), Some(Arc::clone(&tel)))?;

        // Attempt 1 shifts backups ONCE (.2 -> .3, .1 -> .2, active -> .1) and fails while
        // validating the replacement active file. Attempts 2 and 3 detect that the open handle is
        // no longer the active entry and retry ONLY opening and validating the active name,
        // leaving .1..3 byte-for-byte identical.
        for idx in 1..=3 {
            handle.record_event(&unit_sample_event(&format!("rewrite:rot-fail-{idx}")));
            assert!(handle.flush(Duration::from_secs(2)));
            assert_eq!(handle.dropped_count(SecurityLogDropReason::Rotation), idx);
            assert_eq!(
                tel.security_log_dropped_count(SecurityLogDropReason::Rotation),
                idx
            );
            assert_eq!(fs::read_to_string(&bak1)?, active_initial);
            assert_eq!(fs::read_to_string(&bak2)?, bak1_initial);
            assert_eq!(fs::read_to_string(&bak3)?, bak2_initial);
            assert!(
                !rotating_sibling.exists(),
                "rotation must never create a .rotating staging file"
            );
        }
        assert_eq!(size_attempts.load(Ordering::SeqCst), 3);

        // Attempt 4: active-file open and validation succeeds without shifting backups again,
        // binding the new active handle and writing the record.
        handle.record_event(&unit_sample_event("rewrite:rot-ok-4"));
        assert!(handle.flush(Duration::from_secs(2)));
        assert_eq!(handle.dropped_count(SecurityLogDropReason::Rotation), 3);
        assert_eq!(fs::read_to_string(&bak1)?, active_initial);
        assert_eq!(fs::read_to_string(&bak2)?, bak1_initial);
        assert_eq!(fs::read_to_string(&bak3)?, bak2_initial);
        let active_after_4 = fs::read_to_string(&log_path)?;
        let parsed_4: serde_json::Value = serde_json::from_str(active_after_4.trim())?;
        assert_eq!(
            parsed_4.get("rule").and_then(serde_json::Value::as_str),
            Some("rewrite:rot-ok-4")
        );

        // Attempt 5 (next generation): crossing the 280 B cap shifts history once for the new
        // generation.
        handle.record_event(&unit_sample_event("rewrite:rot-gen2-5"));
        assert!(handle.flush(Duration::from_secs(2)));
        assert!(handle.shutdown_and_flush(Duration::from_secs(2)).drained);
        assert_eq!(handle.dropped_count(SecurityLogDropReason::Rotation), 3);
        assert_eq!(fs::read_to_string(&bak3)?, bak1_initial);
        assert_eq!(fs::read_to_string(&bak2)?, active_initial);
        assert_eq!(fs::read_to_string(&bak1)?, active_after_4);
        let active_after_5 = fs::read_to_string(&log_path)?;
        let parsed_5: serde_json::Value = serde_json::from_str(active_after_5.trim())?;
        assert_eq!(
            parsed_5.get("rule").and_then(serde_json::Value::as_str),
            Some("rewrite:rot-gen2-5")
        );
        assert!(!rotating_sibling.exists());

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn access_log_rotation_ignores_populated_rotating_sibling()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = unique_dir("access-rot-sibling")?;
        let access_path = base.join("access.log");
        let sibling_path = base.join("access.log.rotating");
        let sibling_contents = b"operator-owned sibling file that must never be touched\n";
        fs::write(&sibling_path, sibling_contents)?;

        let mut inner = RotatingLogInner::open(&access_path, 32, 2)?;
        inner.buffer = Some(Vec::with_capacity(64));

        // First line fits inside the 32-byte cap.
        let line1 = b"first-access-log-line-24b\n";
        let line2 = b"second-access-log-line-25\n";
        if let Some(buf) = inner.buffer.as_mut() {
            buf.extend_from_slice(line1);
            buf.extend_from_slice(line2);
        }
        let (rem_bytes, rem_lines) = inner.flush_buffer(true);
        assert_eq!((rem_bytes, rem_lines), (0, 0));

        // Rotation succeeded as in v0.1.13: line1 moved to `.1`, line2 is in `access.log`,
        // and the populated `access.log.rotating` sibling was ignored and left byte-identical.
        assert_eq!(fs::read(base.join("access.log.1"))?, line1);
        assert_eq!(fs::read(&access_path)?, line2);
        assert_eq!(fs::read(&sibling_path)?, sibling_contents);

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn hard_linked_security_log_and_lock_file_refused_at_startup_and_rotation()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt as _;

        let base = unique_dir("nlink-refusal")?;

        // 1. Hard-linked active file at startup: refused at stage "prepare" BEFORE repair.
        let active_path = base.join("active.log");
        let active_alias = base.join("active-alias.log");
        let existing = "{\"rule\":\"rewrite:keep\"}\n{\"rule\":\"partial";
        fs::write(&active_path, existing)?;
        fs::set_permissions(&active_path, fs::Permissions::from_mode(0o640))?;
        fs::hard_link(&active_path, &active_alias)?;

        reset_security_log_startup_events();
        let pin_active = PinnedLogDir::new(
            &active_path,
            PinnedWritableDir::open_validated(&base)?,
            true,
        )?;
        let err_active = open_and_start_security_log(pin_active, 4096, 3, &[], None)
            .err()
            .ok_or("hard-linked active security log must be refused at startup")?;
        assert!(err_active.contains("stage 'prepare'"), "got: {err_active}");
        assert!(
            err_active.contains(&active_path.display().to_string()),
            "got: {err_active}"
        );
        assert!(!has_e_code(&err_active), "got: {err_active}");
        assert!(
            !take_security_log_startup_events().contains(&"repair"),
            "repair must never run on a hard-linked active security log"
        );
        assert_eq!(
            fs::read_to_string(&active_path)?,
            existing,
            "trailing fragment must remain untouched when hard-linked active file is refused"
        );
        fs::remove_file(&active_alias)?;

        // 2. Hard-linked lock file at startup: refused at stage "prepare" BEFORE lock/repair.
        let lock_sec = base.join("lock-hl.log");
        let lock_file = base.join("lock-hl.log.lock");
        let lock_alias = base.join("lock-hl-alias.lock");
        fs::write(&lock_sec, existing)?;
        fs::set_permissions(&lock_sec, fs::Permissions::from_mode(0o640))?;
        fs::write(&lock_file, b"")?;
        fs::set_permissions(&lock_file, fs::Permissions::from_mode(0o640))?;
        fs::hard_link(&lock_file, &lock_alias)?;

        reset_security_log_startup_events();
        let pin_lock =
            PinnedLogDir::new(&lock_sec, PinnedWritableDir::open_validated(&base)?, true)?;
        let err_lock = open_and_start_security_log(pin_lock, 4096, 3, &[], None)
            .err()
            .ok_or("hard-linked lock file must be refused at startup")?;
        assert!(err_lock.contains("stage 'prepare'"), "got: {err_lock}");
        assert!(
            err_lock.contains(&lock_file.display().to_string()),
            "got: {err_lock}"
        );
        assert!(!has_e_code(&err_lock), "got: {err_lock}");
        assert!(
            take_security_log_startup_events().is_empty(),
            "lock and repair must not run when lock file has nlink > 1"
        );
        assert_eq!(fs::read_to_string(&lock_sec)?, existing);
        fs::remove_file(&lock_alias)?;

        // 3. Hard-linked active file on rotation open: fails rotation (reason="rotation") without
        //    shifting backups again, and recovers once the extra link is removed.
        let rot_path = base.join("rot-hl.log");
        let rot_bak1 = base.join("rot-hl.log.1");
        let rot_alias = base.join("rot-hl-alias.log");
        let old_line = "{\"rule\":\"rewrite:before-rot-hl\"}\n";
        fs::write(&rot_bak1, old_line)?;
        fs::set_permissions(&rot_bak1, fs::Permissions::from_mode(0o640))?;
        fs::write(&rot_path, b"")?;
        fs::set_permissions(&rot_path, fs::Permissions::from_mode(0o640))?;
        fs::hard_link(&rot_path, &rot_alias)?;

        let dir_rot = PinnedWritableDir::open_validated(&base)?;
        let pin_rot = PinnedLogDir::new(&rot_path, dir_rot, true)?;
        let rot_lock = acquire_security_log_lock(&pin_rot.dir, &pin_rot.file_name, &rot_path)?;
        let target = SecurityLogFileTarget {
            dir: pin_rot.dir,
            file_name: pin_rot.file_name,
            path: pin_rot.configured_path,
            active: None,
            written: 0,
            max_bytes: 1024,
            keep: 2,
            rotation_error_reported: false,
            lock_file: rot_lock,
            repair_pending: false,
            write_fault: None,
            rename_fault: None,
            open_fault: None,
            size_fault: None,
            truncate_fault: None,
            seek_fault: None,
            nlink_fault: None,
            on_drop: None,
        };
        let tel = Arc::new(TelemetryRegistry::new());
        let handle = SecurityLogHandle::start(Box::new(target), Some(Arc::clone(&tel)))?;

        handle.record_event(&unit_sample_event("rewrite:dropped-rot-nlink"));
        assert!(handle.flush(Duration::from_secs(2)));
        assert_eq!(handle.dropped_count(SecurityLogDropReason::Rotation), 1);
        assert_eq!(
            tel.security_log_dropped_count(SecurityLogDropReason::Rotation),
            1
        );
        assert_eq!(fs::read_to_string(&rot_path)?, "");
        assert_eq!(fs::read_to_string(&rot_bak1)?, old_line);
        assert!(!base.join("rot-hl.log.2").exists());

        // Removing the extra hard link lets the next event open and write cleanly.
        fs::remove_file(&rot_alias)?;
        handle.record_event(&unit_sample_event("rewrite:recovered-rot-nlink"));
        assert!(handle.flush(Duration::from_secs(2)));
        assert!(handle.shutdown_and_flush(Duration::from_secs(2)).drained);
        assert_eq!(handle.dropped_count(SecurityLogDropReason::Rotation), 1);
        let written_text = fs::read_to_string(&rot_path)?;
        let parsed: serde_json::Value = serde_json::from_str(written_text.trim())?;
        assert_eq!(
            parsed.get("rule").and_then(serde_json::Value::as_str),
            Some("rewrite:recovered-rot-nlink")
        );

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn lock_file_with_0666_mode_rejected_at_permissions_stage()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt as _;

        let base = unique_dir("lock-mode-0666")?;
        let sec_path = base.join("events.log");
        let lock_path = base.join("events.log.lock");
        let existing = "{\"rule\":\"rewrite:before-0666\"}\n{\"rule\":\"partial";
        fs::write(&sec_path, existing)?;
        fs::set_permissions(&sec_path, fs::Permissions::from_mode(0o640))?;
        fs::write(&lock_path, b"")?;
        fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o666))?;

        reset_security_log_startup_events();
        let pin = PinnedLogDir::new(&sec_path, PinnedWritableDir::open_validated(&base)?, true)?;
        let err = open_and_start_security_log(pin, 4096, 3, &[], None)
            .err()
            .ok_or("existing 0666 lock file must be rejected")?;
        assert!(err.contains("stage 'permissions'"), "got: {err}");
        assert!(err.contains(&lock_path.display().to_string()), "got: {err}");
        assert!(!has_e_code(&err), "got: {err}");
        assert!(
            take_security_log_startup_events().is_empty(),
            "lock and repair must not run for a 0666 lock file"
        );
        assert_eq!(fs::read_to_string(&sec_path)?, existing);

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn windows_active_security_log_blocks_second_writable_open_and_allows_reader()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = unique_dir("win-share")?;
        let sec_path = base.join("events.log");
        let pin = PinnedLogDir::new(&sec_path, PinnedWritableDir::open_validated(&base)?, true)?;
        let (handle, _lock_guard) = open_and_start_security_log(pin, 4096, 3, &[], None)?;

        // A second ordinary writable open of the live active file MUST fail with
        // ERROR_SHARING_VIOLATION (raw OS error 32).
        let write_err = fs::OpenOptions::new()
            .write(true)
            .open(&sec_path)
            .err()
            .ok_or("second ordinary writable open of live active security log must fail")?;
        assert_eq!(
            write_err.raw_os_error(),
            Some(32),
            "expected Windows ERROR_SHARING_VIOLATION (32), got: {write_err:?}"
        );

        // A read-only open of the live active file MUST succeed.
        let reader = fs::File::open(&sec_path)?;
        drop(reader);

        assert!(handle.shutdown_and_flush(Duration::from_secs(2)).drained);
        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn repair_updates_written_after_truncate_even_when_seek_fails()
    -> Result<(), Box<dyn std::error::Error>> {
        use miraserve_core::{SecurityLogTarget as _, SecurityLogWriteOutcome};

        let base = unique_dir("seek-after-trunc")?;
        let sec_path = base.join("seek-repair.log");
        let valid_line = "{\"rule\":\"rewrite:kept-before-seek-err\"}\n";
        let fragment = "{\"rule\":\"trailing-frag";
        fs::write(&sec_path, format!("{valid_line}{fragment}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&sec_path, fs::Permissions::from_mode(0o640))?;
        }

        let pin = PinnedLogDir::new(&sec_path, PinnedWritableDir::open_validated(&base)?, true)?;
        let mut target = open_security_log_file(pin, 4096, 3)?;
        assert_eq!(target.written, (valid_line.len() + fragment.len()) as u64);
        assert!(target.repair_pending);

        // Fail the first 2 seeks during repair (attempt 1: after truncation; attempt 2: retry on
        // next write_record), then allow attempt 3 to succeed.
        let seek_attempts = Arc::new(AtomicUsize::new(0));
        let seek_attempts_bg = Arc::clone(&seek_attempts);
        target.seek_fault = Some(Box::new(move |_file, _pos| {
            let n = seek_attempts_bg.fetch_add(1, Ordering::SeqCst);
            if n < 2 {
                Some(Err(io::Error::other(
                    "simulated seek failure after truncate",
                )))
            } else {
                None
            }
        }));

        // First repair truncates the file, immediately updates `written` to `valid_line.len()`,
        // then returns the seek error while keeping `repair_pending == true`.
        let err1 = target
            .repair_trailing_fragment()
            .err()
            .ok_or("expected simulated seek error")?;
        assert!(err1.to_string().contains("simulated seek failure"));
        assert_eq!(
            target.written,
            valid_line.len() as u64,
            "written must update immediately after successful truncation"
        );
        assert!(
            target.repair_pending,
            "repair_pending must stay true until positioning succeeds"
        );
        assert_eq!(fs::read_to_string(&sec_path)?, valid_line);

        // Second write retries repair (using the updated `written == valid_line.len()`, not the
        // stale pre-truncation length): seek still fails, so the record is dropped under rotation
        // and `repair_pending` remains true.
        let dropped_line = b"{\"rule\":\"rewrite:dropped-during-seek-err\"}\n";
        assert!(matches!(
            target.write_record(dropped_line),
            SecurityLogWriteOutcome::RotationFailed(_)
        ));
        assert!(target.repair_pending);
        assert_eq!(fs::read_to_string(&sec_path)?, valid_line);

        // Third write: seek succeeds -> repair completes without EOF error, `repair_pending`
        // clears, and the new record is written cleanly right after `valid_line`.
        let ok_line = b"{\"rule\":\"rewrite:after-seek-recovery\"}\n";
        assert!(matches!(
            target.write_record(ok_line),
            SecurityLogWriteOutcome::Written
        ));
        assert!(!target.repair_pending);
        assert_eq!(seek_attempts.load(Ordering::SeqCst), 3);
        assert_eq!(
            fs::read_to_string(&sec_path)?,
            format!("{valid_line}{}", std::str::from_utf8(ok_line)?)
        );

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn stateless_rotation_recovers_across_restarts_for_every_rename_and_open_failure_keep1_and_gaps()
    -> Result<(), Box<dyn std::error::Error>> {
        use miraserve_core::{SecurityLogTarget as _, SecurityLogWriteOutcome};

        #[derive(Clone, Copy)]
        enum FailPoint {
            Rename2To3,
            Rename1To2,
            RenameActiveTo1,
            OpenAbsent,
            OpenSizeValidation,
        }

        let base = unique_dir("rot-stateless")?;
        let active_orig = "{\"rule\":\"rewrite:active-orig\"}\n";
        let bak1_orig = "{\"rule\":\"rewrite:bak1-orig\"}\n";
        let bak2_orig = "{\"rule\":\"rewrite:bak2-orig\"}\n";
        let bak3_orig = "{\"rule\":\"rewrite:bak3-orig\"}\n";
        let rec = |label: &str| {
            format!(
                "{{\"rule\":\"rewrite:{label}\",\"pad\":\"{}\"}}\n",
                "x".repeat(45)
            )
        };

        // 1. With keep=3 and active + .1–.3 populated, inject a failure at EACH rename
        //    (.2->.3, .1->.2, active->.1) AND at open (both before creating `active` and during
        //    post-open length validation), then simulate a full process restart (drop target,
        //    open a brand-new SecurityLogFileTarget) and retry. Assert final contents equal
        //    EXACTLY one rotation: .3 drops off, nothing else is lost or moved twice.
        for (case_idx, fail_point) in [
            FailPoint::Rename2To3,
            FailPoint::Rename1To2,
            FailPoint::RenameActiveTo1,
            FailPoint::OpenAbsent,
            FailPoint::OpenSizeValidation,
        ]
        .into_iter()
        .enumerate()
        {
            let dir_path = base.join(format!("restart-case-{case_idx}"));
            fs::create_dir_all(&dir_path)?;
            let log_path = dir_path.join("events.log");
            let bak1 = dir_path.join("events.log.1");
            let bak2 = dir_path.join("events.log.2");
            let bak3 = dir_path.join("events.log.3");
            fs::write(&log_path, active_orig)?;
            fs::write(&bak1, bak1_orig)?;
            fs::write(&bak2, bak2_orig)?;
            fs::write(&bak3, bak3_orig)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                fs::set_permissions(&log_path, fs::Permissions::from_mode(0o640))?;
            }

            let pin1 = PinnedLogDir::new(
                &log_path,
                PinnedWritableDir::open_validated(&dir_path)?,
                true,
            )?;
            let mut target1 = open_security_log_file(pin1, 100, 3)?;
            target1.repair_trailing_fragment()?;

            match fail_point {
                FailPoint::Rename2To3 => {
                    target1.rename_fault = Some(Box::new(|src, dst| {
                        if src == OsStr::new("events.log.2") && dst == OsStr::new("events.log.3") {
                            Some(Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "injected .2 -> .3 failure",
                            )))
                        } else {
                            None
                        }
                    }));
                }
                FailPoint::Rename1To2 => {
                    target1.rename_fault = Some(Box::new(|src, dst| {
                        if src == OsStr::new("events.log.1") && dst == OsStr::new("events.log.2") {
                            Some(Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "injected .1 -> .2 failure",
                            )))
                        } else {
                            None
                        }
                    }));
                }
                FailPoint::RenameActiveTo1 => {
                    target1.rename_fault = Some(Box::new(|src, dst| {
                        if src == OsStr::new("events.log") && dst == OsStr::new("events.log.1") {
                            Some(Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "injected active -> .1 failure",
                            )))
                        } else {
                            None
                        }
                    }));
                }
                FailPoint::OpenAbsent => {
                    target1.open_fault = Some(Box::new(|_| {
                        Some(Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "injected open failure before active creation",
                        )))
                    }));
                }
                FailPoint::OpenSizeValidation => {
                    target1.size_fault = Some(Box::new(|_| {
                        Some(Err(io::Error::other("injected post-open size failure")))
                    }));
                }
            }

            assert!(matches!(
                target1.write_record(rec("dropped-before-restart").as_bytes()),
                SecurityLogWriteOutcome::RotationFailed(_)
            ));

            // Check the expected gap left on disk before simulating a restart.
            match fail_point {
                FailPoint::Rename2To3 => {
                    assert_eq!(fs::read_to_string(&log_path)?, active_orig);
                    assert_eq!(fs::read_to_string(&bak1)?, bak1_orig);
                    assert_eq!(fs::read_to_string(&bak2)?, bak2_orig);
                    assert_eq!(fs::read_to_string(&bak3)?, bak3_orig);
                }
                FailPoint::Rename1To2 => {
                    assert_eq!(fs::read_to_string(&log_path)?, active_orig);
                    assert_eq!(fs::read_to_string(&bak1)?, bak1_orig);
                    assert!(!bak2.exists(), "gap must remain at .2");
                    assert_eq!(fs::read_to_string(&bak3)?, bak2_orig);
                }
                FailPoint::RenameActiveTo1 => {
                    assert_eq!(fs::read_to_string(&log_path)?, active_orig);
                    assert!(!bak1.exists(), "gap must remain at .1");
                    assert_eq!(fs::read_to_string(&bak2)?, bak1_orig);
                    assert_eq!(fs::read_to_string(&bak3)?, bak2_orig);
                }
                FailPoint::OpenAbsent => {
                    assert!(!log_path.exists(), "active must be absent before creation");
                    assert_eq!(fs::read_to_string(&bak1)?, active_orig);
                    assert_eq!(fs::read_to_string(&bak2)?, bak1_orig);
                    assert_eq!(fs::read_to_string(&bak3)?, bak2_orig);
                }
                FailPoint::OpenSizeValidation => {
                    assert_eq!(fs::read_to_string(&log_path)?, "");
                    assert_eq!(fs::read_to_string(&bak1)?, active_orig);
                    assert_eq!(fs::read_to_string(&bak2)?, bak1_orig);
                    assert_eq!(fs::read_to_string(&bak3)?, bak2_orig);
                }
            }

            // Simulate process restart: drop target1 completely and open a brand-new target.
            drop(target1);
            let pin2 = PinnedLogDir::new(
                &log_path,
                PinnedWritableDir::open_validated(&dir_path)?,
                true,
            )?;
            let mut target2 = open_security_log_file(pin2, 100, 3)?;
            target2.repair_trailing_fragment()?;

            let retry_renames: Arc<Mutex<Vec<(OsString, OsString)>>> =
                Arc::new(Mutex::new(Vec::new()));
            let retry_renames_bg = Arc::clone(&retry_renames);
            target2.rename_fault = Some(Box::new(move |src, dst| {
                if let Ok(mut log) = retry_renames_bg.lock() {
                    log.push((src.to_os_string(), dst.to_os_string()));
                }
                None
            }));

            let after_restart_rec = rec("after-restart");
            assert!(matches!(
                target2.write_record(after_restart_rec.as_bytes()),
                SecurityLogWriteOutcome::Written
            ));

            // Verify exact renames performed after restart: no completed step is ever repeated.
            let expected_retry_renames: Vec<(OsString, OsString)> = match fail_point {
                FailPoint::Rename2To3 => vec![
                    (
                        OsString::from("events.log.2"),
                        OsString::from("events.log.3"),
                    ),
                    (
                        OsString::from("events.log.1"),
                        OsString::from("events.log.2"),
                    ),
                    (OsString::from("events.log"), OsString::from("events.log.1")),
                ],
                FailPoint::Rename1To2 => vec![
                    (
                        OsString::from("events.log.1"),
                        OsString::from("events.log.2"),
                    ),
                    (OsString::from("events.log"), OsString::from("events.log.1")),
                ],
                FailPoint::RenameActiveTo1 => {
                    vec![(OsString::from("events.log"), OsString::from("events.log.1"))]
                }
                FailPoint::OpenAbsent | FailPoint::OpenSizeValidation => Vec::new(),
            };
            assert_eq!(
                *retry_renames
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
                expected_retry_renames,
                "restart case {case_idx} performed unexpected renames"
            );

            // Final contents must equal EXACTLY one rotation across every restart case.
            assert_eq!(fs::read_to_string(&log_path)?, after_restart_rec);
            assert_eq!(fs::read_to_string(&bak1)?, active_orig);
            assert_eq!(fs::read_to_string(&bak2)?, bak1_orig);
            assert_eq!(fs::read_to_string(&bak3)?, bak2_orig);
            drop(target2);
        }

        // 2. Same-worker sequential retries through .2->.3, .1->.2, active->.1, and absent-active
        //    open failure hit step (a) directly when active is absent and never repeat a move.
        let seq_dir = base.join("same-worker-seq");
        fs::create_dir_all(&seq_dir)?;
        let seq_log = seq_dir.join("events.log");
        let seq_bak1 = seq_dir.join("events.log.1");
        let seq_bak2 = seq_dir.join("events.log.2");
        let seq_bak3 = seq_dir.join("events.log.3");
        fs::write(&seq_log, active_orig)?;
        fs::write(&seq_bak1, bak1_orig)?;
        fs::write(&seq_bak2, bak2_orig)?;
        fs::write(&seq_bak3, bak3_orig)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&seq_log, fs::Permissions::from_mode(0o640))?;
        }
        let pin_seq =
            PinnedLogDir::new(&seq_log, PinnedWritableDir::open_validated(&seq_dir)?, true)?;
        let mut target_seq = open_security_log_file(pin_seq, 100, 3)?;
        target_seq.repair_trailing_fragment()?;
        let rename_log: Arc<Mutex<Vec<(OsString, OsString)>>> = Arc::new(Mutex::new(Vec::new()));
        let failed_pairs: Arc<Mutex<std::collections::HashSet<(OsString, OsString)>>> =
            Arc::new(Mutex::new(std::collections::HashSet::new()));
        let rename_log_bg = Arc::clone(&rename_log);
        let failed_pairs_bg = Arc::clone(&failed_pairs);
        target_seq.rename_fault = Some(Box::new(move |src, dst| {
            let pair = (src.to_os_string(), dst.to_os_string());
            if let Ok(mut log) = rename_log_bg.lock() {
                log.push(pair.clone());
            }
            if let Ok(mut seen) = failed_pairs_bg.lock()
                && seen.insert(pair)
            {
                return Some(Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "injected one-shot rename error",
                )));
            }
            None
        }));
        let open_fails = Arc::new(AtomicUsize::new(0));
        let open_fails_bg = Arc::clone(&open_fails);
        target_seq.open_fault = Some(Box::new(move |_| {
            if open_fails_bg.fetch_add(1, Ordering::SeqCst) == 0 {
                Some(Err(io::Error::other("injected absent-active open failure")))
            } else {
                None
            }
        }));
        for n in 1..=4 {
            assert!(matches!(
                target_seq.write_record(rec(&format!("seq-fail-{n}")).as_bytes()),
                SecurityLogWriteOutcome::RotationFailed(_)
            ));
        }
        assert!(
            !seq_log.exists(),
            "after open_fault, active file must be absent on disk"
        );
        let seq_final = rec("seq-ok-5");
        assert!(matches!(
            target_seq.write_record(seq_final.as_bytes()),
            SecurityLogWriteOutcome::Written
        ));
        assert_eq!(fs::read_to_string(&seq_log)?, seq_final);
        assert_eq!(fs::read_to_string(&seq_bak1)?, active_orig);
        assert_eq!(fs::read_to_string(&seq_bak2)?, bak1_orig);
        assert_eq!(fs::read_to_string(&seq_bak3)?, bak2_orig);
        assert_eq!(
            *rename_log
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            vec![
                (
                    OsString::from("events.log.2"),
                    OsString::from("events.log.3")
                ),
                (
                    OsString::from("events.log.2"),
                    OsString::from("events.log.3")
                ),
                (
                    OsString::from("events.log.1"),
                    OsString::from("events.log.2")
                ),
                (
                    OsString::from("events.log.1"),
                    OsString::from("events.log.2")
                ),
                (OsString::from("events.log"), OsString::from("events.log.1")),
                (OsString::from("events.log"), OsString::from("events.log.1")),
            ]
        );
        drop(target_seq);

        // 3. Missing `.1` at the start (`keep=3`, `.1` absent, `.2` & `.3` populated):
        //    m = 1, so .2 and .3 are never moved and only active -> .1 runs.
        let gap1_dir = base.join("missing-bak1");
        fs::create_dir_all(&gap1_dir)?;
        let gap1_log = gap1_dir.join("events.log");
        let gap1_bak1 = gap1_dir.join("events.log.1");
        let gap1_bak2 = gap1_dir.join("events.log.2");
        let gap1_bak3 = gap1_dir.join("events.log.3");
        fs::write(&gap1_log, active_orig)?;
        fs::write(&gap1_bak2, bak2_orig)?;
        fs::write(&gap1_bak3, bak3_orig)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&gap1_log, fs::Permissions::from_mode(0o640))?;
        }
        let pin_gap1 = PinnedLogDir::new(
            &gap1_log,
            PinnedWritableDir::open_validated(&gap1_dir)?,
            true,
        )?;
        let mut target_gap1 = open_security_log_file(pin_gap1, 100, 3)?;
        target_gap1.repair_trailing_fragment()?;
        let gap1_renames: Arc<Mutex<Vec<(OsString, OsString)>>> = Arc::new(Mutex::new(Vec::new()));
        let gap1_renames_bg = Arc::clone(&gap1_renames);
        target_gap1.rename_fault = Some(Box::new(move |src, dst| {
            if let Ok(mut log) = gap1_renames_bg.lock() {
                log.push((src.to_os_string(), dst.to_os_string()));
            }
            None
        }));
        let gap1_final = rec("gap1-ok");
        assert!(matches!(
            target_gap1.write_record(gap1_final.as_bytes()),
            SecurityLogWriteOutcome::Written
        ));
        assert_eq!(
            *gap1_renames
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            vec![(OsString::from("events.log"), OsString::from("events.log.1"))]
        );
        assert_eq!(fs::read_to_string(&gap1_log)?, gap1_final);
        assert_eq!(fs::read_to_string(&gap1_bak1)?, active_orig);
        assert_eq!(fs::read_to_string(&gap1_bak2)?, bak2_orig);
        assert_eq!(fs::read_to_string(&gap1_bak3)?, bak3_orig);
        drop(target_gap1);

        // 4. Missing `.2` at pre-check leaves `.3` intact; a `NotFound` error during `.2 -> .3`
        //    is a rotation failure (drops the record under `reason="rotation"`, never lets `.1`
        //    overwrite `.2`, and the next attempt rediscovers any gap from disk).
        let nf_log = base.join("missing-bak2.log");
        let nf_bak1 = base.join("missing-bak2.log.1");
        let nf_bak2 = base.join("missing-bak2.log.2");
        let nf_bak3 = base.join("missing-bak2.log.3");
        fs::write(&nf_log, active_orig)?;
        fs::write(&nf_bak1, bak1_orig)?;
        fs::write(&nf_bak3, bak3_orig)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&nf_log, fs::Permissions::from_mode(0o640))?;
        }
        let pin_nf = PinnedLogDir::new(&nf_log, PinnedWritableDir::open_validated(&base)?, true)?;
        let mut target_nf = open_security_log_file(pin_nf, 280, 3)?;
        target_nf.repair_trailing_fragment()?;
        let tel_nf = Arc::new(TelemetryRegistry::new());
        let handle_nf = SecurityLogHandle::start(Box::new(target_nf), Some(Arc::clone(&tel_nf)))?;
        handle_nf.record_event(&unit_sample_event("rewrite:missing-bak2-ok"));
        assert!(handle_nf.flush(Duration::from_secs(2)));
        assert!(handle_nf.shutdown_and_flush(Duration::from_secs(2)).drained);
        assert_eq!(handle_nf.dropped_count(SecurityLogDropReason::Rotation), 0);
        assert_eq!(fs::read_to_string(&nf_bak1)?, active_orig);
        assert_eq!(fs::read_to_string(&nf_bak2)?, bak1_orig);
        assert_eq!(fs::read_to_string(&nf_bak3)?, bak3_orig);

        let rnf_log = base.join("rename-notfound.log");
        let rnf_bak1 = base.join("rename-notfound.log.1");
        let rnf_bak2 = base.join("rename-notfound.log.2");
        let rnf_bak3 = base.join("rename-notfound.log.3");
        fs::write(&rnf_log, active_orig)?;
        fs::write(&rnf_bak1, bak1_orig)?;
        fs::write(&rnf_bak2, bak2_orig)?;
        fs::write(&rnf_bak3, bak3_orig)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&rnf_log, fs::Permissions::from_mode(0o640))?;
        }
        let toctou_pin =
            PinnedLogDir::new(&rnf_log, PinnedWritableDir::open_validated(&base)?, true)?;
        let mut toctou_target = open_security_log_file(toctou_pin, 300, 3)?;
        toctou_target.repair_trailing_fragment()?;
        let inject_notfound = Arc::new(AtomicBool::new(true));
        let inject_notfound_bg = Arc::clone(&inject_notfound);
        let rnf_renames: Arc<Mutex<Vec<(OsString, OsString)>>> = Arc::new(Mutex::new(Vec::new()));
        let rnf_renames_bg = Arc::clone(&rnf_renames);
        toctou_target.rename_fault = Some(Box::new(move |src, dst| {
            if let Ok(mut log) = rnf_renames_bg.lock() {
                log.push((src.to_os_string(), dst.to_os_string()));
            }
            if inject_notfound_bg.load(Ordering::SeqCst)
                && src == OsStr::new("rename-notfound.log.2")
            {
                Some(Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "simulated NotFound during .2 -> .3 shift",
                )))
            } else {
                None
            }
        }));
        let toctou_tel = Arc::new(TelemetryRegistry::new());
        let toctou_handle =
            SecurityLogHandle::start(Box::new(toctou_target), Some(Arc::clone(&toctou_tel)))?;

        // Attempt 1: `.2 -> .3` fails with `NotFound` while `.2` still exists. The shift MUST
        // stop immediately, drop the record under `reason="rotation"`, never attempt `.1 -> .2`
        // or `active -> .1`, and leave every existing slot (especially `.2`) byte-identical.
        toctou_handle.record_event(&unit_sample_event("rewrite:toctou-notfound-dropped"));
        assert!(toctou_handle.flush(Duration::from_secs(2)));
        assert_eq!(
            toctou_handle.dropped_count(SecurityLogDropReason::Rotation),
            1
        );
        assert_eq!(
            toctou_tel.security_log_dropped_count(SecurityLogDropReason::Rotation),
            1
        );
        assert_eq!(
            *rnf_renames
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            vec![(
                OsString::from("rename-notfound.log.2"),
                OsString::from("rename-notfound.log.3"),
            )],
            "a NotFound rename error must abort the shift before .1 -> .2 can overwrite .2"
        );
        assert_eq!(fs::read_to_string(&rnf_log)?, active_orig);
        assert_eq!(fs::read_to_string(&rnf_bak1)?, bak1_orig);
        assert_eq!(
            fs::read_to_string(&rnf_bak2)?,
            bak2_orig,
            ".1 must never overwrite an existing .2 slot after .2 -> .3 returns NotFound"
        );
        assert_eq!(fs::read_to_string(&rnf_bak3)?, bak3_orig);

        // Attempt 2: once `.2` is actually absent on disk, the next attempt's pre-check
        // rediscovers the gap at `.2` and shifts only `.1 -> .2` and `active -> .1`, leaving `.3`
        // untouched.
        fs::remove_file(&rnf_bak2)?;
        inject_notfound.store(false, Ordering::SeqCst);
        rnf_renames
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        toctou_handle.record_event(&unit_sample_event("rewrite:toctou-rediscovered-ok"));
        assert!(toctou_handle.flush(Duration::from_secs(2)));
        assert!(
            toctou_handle
                .shutdown_and_flush(Duration::from_secs(2))
                .drained
        );
        assert_eq!(
            toctou_handle.dropped_count(SecurityLogDropReason::Rotation),
            1
        );
        assert_eq!(
            *rnf_renames
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            vec![
                (
                    OsString::from("rename-notfound.log.1"),
                    OsString::from("rename-notfound.log.2"),
                ),
                (
                    OsString::from("rename-notfound.log"),
                    OsString::from("rename-notfound.log.1"),
                ),
            ]
        );
        let rnf_active_text = fs::read_to_string(&rnf_log)?;
        let rnf_parsed: serde_json::Value = serde_json::from_str(rnf_active_text.trim())?;
        assert_eq!(
            rnf_parsed.get("rule").and_then(serde_json::Value::as_str),
            Some("rewrite:toctou-rediscovered-ok")
        );
        assert_eq!(fs::read_to_string(&rnf_bak1)?, active_orig);
        assert_eq!(fs::read_to_string(&rnf_bak2)?, bak1_orig);
        assert_eq!(fs::read_to_string(&rnf_bak3)?, bak3_orig);

        // 5. `keep == 1`: fail at active->.1 then restart and retry; fail at open then restart
        //    and retry. `.1` holds `active_orig`, `active` holds the new record, `.2` absent.
        for (k1_idx, fail_open) in [false, true].into_iter().enumerate() {
            let k1_dir = base.join(format!("keep1-case-{k1_idx}"));
            fs::create_dir_all(&k1_dir)?;
            let k1_log = k1_dir.join("keep1.log");
            let k1_bak1 = k1_dir.join("keep1.log.1");
            fs::write(&k1_log, active_orig)?;
            fs::write(&k1_bak1, bak1_orig)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                fs::set_permissions(&k1_log, fs::Permissions::from_mode(0o640))?;
            }
            let pin_k1 =
                PinnedLogDir::new(&k1_log, PinnedWritableDir::open_validated(&k1_dir)?, true)?;
            let mut target_k1 = open_security_log_file(pin_k1, 100, 1)?;
            target_k1.repair_trailing_fragment()?;
            if fail_open {
                target_k1.open_fault = Some(Box::new(|_| {
                    Some(Err(io::Error::other("injected keep=1 open failure")))
                }));
            } else {
                target_k1.rename_fault = Some(Box::new(|src, dst| {
                    assert_eq!(src, OsStr::new("keep1.log"));
                    assert_eq!(dst, OsStr::new("keep1.log.1"));
                    Some(Err(io::Error::other("injected keep=1 rename failure")))
                }));
            }
            assert!(matches!(
                target_k1.write_record(rec("k1-fail").as_bytes()),
                SecurityLogWriteOutcome::RotationFailed(_)
            ));
            if fail_open {
                assert!(!k1_log.exists());
                assert_eq!(fs::read_to_string(&k1_bak1)?, active_orig);
            } else {
                assert_eq!(fs::read_to_string(&k1_log)?, active_orig);
                assert_eq!(fs::read_to_string(&k1_bak1)?, bak1_orig);
            }
            // Restart and retry.
            drop(target_k1);
            let pin_k1_b =
                PinnedLogDir::new(&k1_log, PinnedWritableDir::open_validated(&k1_dir)?, true)?;
            let mut target_k1_b = open_security_log_file(pin_k1_b, 100, 1)?;
            target_k1_b.repair_trailing_fragment()?;
            let k1_final = rec("k1-ok");
            assert!(matches!(
                target_k1_b.write_record(k1_final.as_bytes()),
                SecurityLogWriteOutcome::Written
            ));
            assert_eq!(fs::read_to_string(&k1_log)?, k1_final);
            assert_eq!(fs::read_to_string(&k1_bak1)?, active_orig);
            assert!(!k1_dir.join("keep1.log.2").exists());
            drop(target_k1_b);
        }

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn stdio_probe_treats_regular_streams_as_uncleared_on_enumeration_or_lookup_error()
    -> Result<(), Box<dyn std::error::Error>> {
        struct FaultResetGuard;
        impl Drop for FaultResetGuard {
            fn drop(&mut self) {
                TEST_ENUMERATION_FAULT.with(|f| f.set(TestEnumerationFault::None));
                TEST_LOOKUP_FAULT.with(|f| f.set(false));
            }
        }
        let _reset = FaultResetGuard;

        let base = unique_dir("stdio-probe-faults")?;
        if let Some(reason) = platform_log_dir_rejection(&base) {
            eprintln!("skipping stdio probe fault test under restricted temp path: {reason}");
            let _ = fs::remove_dir_all(&base);
            return Ok(());
        }
        let www = base.join("www");
        let cfg_dir = base.join("cfg");
        let logs = base.join("logs");
        fs::create_dir_all(&www)?;
        fs::create_dir_all(&cfg_dir)?;
        fs::create_dir_all(&logs)?;
        let active_path = logs.join("events.log");
        let bak1_path = logs.join("events.log.1");
        let unrelated_path = logs.join("aaa_unrelated.txt");
        let disjoint_path = base.join("disjoint.err");
        fs::write(&active_path, b"{\"rule\":\"rewrite:active\"}\n")?;
        fs::write(&bak1_path, b"{\"rule\":\"rewrite:bak1\"}\n")?;
        fs::write(&unrelated_path, b"unrelated\n")?;
        fs::write(&disjoint_path, b"")?;

        let active_id = file_identity(&fs::File::open(&active_path)?)?.ok_or("active id")?;
        let bak1_id = file_identity(&fs::File::open(&bak1_path)?)?.ok_or("bak1 id")?;
        let disjoint_id = file_identity(&fs::File::open(&disjoint_path)?)?.ok_or("disjoint id")?;

        // 1. Enumeration error on open with regular-file stdout/stderr: all-or-nothing rule marks
        //    every regular-file stream Uncleared -> Suppress.
        TEST_ENUMERATION_FAULT.with(|f| f.set(TestEnumerationFault::OnOpen));
        let mask_enum_aliased = probe_security_log_stdio_aliases_with_streams(
            &active_path,
            5,
            StdioStreamProbe::Regular(bak1_id),
            StdioStreamProbe::Regular(active_id),
        );
        assert_eq!(mask_enum_aliased.stderr, StdioStreamClearance::Uncleared);
        assert_eq!(mask_enum_aliased.stdout, StdioStreamClearance::Uncleared);
        assert_eq!(mask_enum_aliased.diag_stream(), StartupDiagStream::Suppress);

        // 2. Enumeration error with regular-file stdout disjoint from active:
        //    regular-file stdout is Uncleared -> Suppress.
        let mask_enum_disjoint_reg = probe_security_log_stdio_aliases_with_streams(
            &active_path,
            5,
            StdioStreamProbe::Regular(disjoint_id),
            StdioStreamProbe::Regular(active_id),
        );
        assert_eq!(
            mask_enum_disjoint_reg.stdout,
            StdioStreamClearance::Uncleared
        );
        assert_eq!(
            mask_enum_disjoint_reg.diag_stream(),
            StartupDiagStream::Suppress
        );

        // 3. Enumeration error with stderr regular file and stdout NOT a regular file (e.g. pipe):
        //    non-regular stdout IS Cleared -> diagnostic routes to stdout.
        let mask_enum_nonreg = probe_security_log_stdio_aliases_with_streams(
            &active_path,
            5,
            StdioStreamProbe::NonRegular,
            StdioStreamProbe::Regular(active_id),
        );
        assert_eq!(mask_enum_nonreg.stdout, StdioStreamClearance::Cleared);
        assert_eq!(mask_enum_nonreg.stderr, StdioStreamClearance::Uncleared);
        assert_eq!(mask_enum_nonreg.diag_stream(), StartupDiagStream::Stdout);

        // 4. Mid-scan iterator error AFTER the directory was opened and at least 1 entry was read
        //    (testing BOTH `io::ErrorKind::NotFound` and `io::ErrorKind::Other`, even when active
        //    and `.lock` do NOT exist and only `.1` exists): EVERY regular-file stream becomes
        //    Uncleared -> Suppress.
        let mid_dir = base.join("mid-scan-logs");
        fs::create_dir_all(&mid_dir)?;
        let mid_active = mid_dir.join("events.log"); // intentionally absent
        let mid_bak1 = mid_dir.join("events.log.1");
        fs::write(&mid_bak1, b"{\"rule\":\"rewrite:mid-bak1\"}\n")?;
        fs::write(mid_dir.join("aaa_other.txt"), b"x\n")?;
        let mid_bak1_id = file_identity(&fs::File::open(&mid_bak1)?)?.ok_or("mid bak1 id")?;

        for kind in [io::ErrorKind::NotFound, io::ErrorKind::Other] {
            TEST_ENUMERATION_FAULT.with(|f| {
                f.set(TestEnumerationFault::MidScan {
                    after_entries: 1,
                    kind,
                });
            });
            reset_overlap_dir_enumerations();
            let mask_mid = probe_security_log_stdio_aliases_with_streams(
                &mid_active,
                5,
                StdioStreamProbe::Regular(disjoint_id),
                StdioStreamProbe::Regular(mid_bak1_id),
            );
            assert_eq!(
                overlap_dir_enumerations(),
                1,
                "stdio probe must use the shared streaming pinned scan"
            );
            assert_eq!(mask_mid.stdout, StdioStreamClearance::Uncleared);
            assert_eq!(mask_mid.stderr, StdioStreamClearance::Uncleared);
            assert_eq!(mask_mid.diag_stream(), StartupDiagStream::Suppress);
        }
        TEST_ENUMERATION_FAULT.with(|f| f.set(TestEnumerationFault::None));

        // 4b. When no error occurs, NotFound of individual entries (`events.log` and `.lock`
        //     absent while `events.log.1` exists) succeeds cleanly: `.1` is Aliased and disjoint
        //     regular file is Cleared.
        let mask_missing_entries = probe_security_log_stdio_aliases_with_streams(
            &mid_active,
            5,
            StdioStreamProbe::Regular(disjoint_id),
            StdioStreamProbe::Regular(mid_bak1_id),
        );
        assert_eq!(mask_missing_entries.stderr, StdioStreamClearance::Aliased);
        assert_eq!(mask_missing_entries.stdout, StdioStreamClearance::Cleared);
        assert_eq!(
            mask_missing_entries.diag_stream(),
            StartupDiagStream::Stdout
        );

        // 4c. NotFound of the PARENT directory alone counts as "no destination files exist" ->
        //     regular streams are Cleared (while Unknown remains Uncleared).
        let missing_parent_sec = base.join("does-not-exist-yet").join("events.log");
        let mask_missing_parent = probe_security_log_stdio_aliases_with_streams(
            &missing_parent_sec,
            5,
            StdioStreamProbe::Regular(disjoint_id),
            StdioStreamProbe::Regular(disjoint_id),
        );
        assert_eq!(mask_missing_parent.stdout, StdioStreamClearance::Cleared);
        assert_eq!(mask_missing_parent.stderr, StdioStreamClearance::Cleared);
        assert_eq!(mask_missing_parent.diag_stream(), StartupDiagStream::Stderr);

        // 5. Lookup error with regular-file stdout/stderr: both treated as Uncleared -> Suppress.
        TEST_LOOKUP_FAULT.with(|f| f.set(true));
        let mask_lookup = probe_security_log_stdio_aliases_with_streams(
            &active_path,
            5,
            StdioStreamProbe::Regular(disjoint_id),
            StdioStreamProbe::Regular(disjoint_id),
        );
        assert_eq!(mask_lookup.stdout, StdioStreamClearance::Uncleared);
        assert_eq!(mask_lookup.stderr, StdioStreamClearance::Uncleared);
        assert_eq!(mask_lookup.diag_stream(), StartupDiagStream::Suppress);
        TEST_LOOKUP_FAULT.with(|f| f.set(false));

        // 6. Healthy probe with stderr aliased to active and stdout positively proven disjoint:
        //    stdout IS Cleared -> diagnostic routes to stdout.
        let mask_ok = probe_security_log_stdio_aliases_with_streams(
            &active_path,
            5,
            StdioStreamProbe::Regular(disjoint_id),
            StdioStreamProbe::Regular(active_id),
        );
        assert_eq!(mask_ok.stderr, StdioStreamClearance::Aliased);
        assert_eq!(mask_ok.stdout, StdioStreamClearance::Cleared);
        assert_eq!(mask_ok.diag_stream(), StartupDiagStream::Stdout);

        // 7. Mid-scan iterator error inside `prebind_cli_logs` marks regular-file stdout/stderr
        //    Uncleared -> Suppress.
        let cfg_path = cfg_dir.join("miraserve.kdl");
        let kdl = format!(
            "server {{ listen \"127.0.0.1:8443\" }}\nsite \"s.test\" {{ root \"{}\" }}\n",
            www.display().to_string().replace('\\', "/")
        );
        let (cfg, _) = parse_kdl("test.kdl", &kdl)?;
        let specs = vec![CliLogSpec {
            role: CliLogRole::Security,
            path: active_path,
            rotating: true,
        }];
        let ctx = LogBindContext {
            config: &cfg,
            config_path: Some(&cfg_path),
            acme_dir: None,
            secret_files: &[],
            aliases: SecurityLogAliasInputs {
                stdio_inspection_active: true,
                stdout_probe: StdioStreamProbe::Regular(bak1_id),
                stderr_probe: StdioStreamProbe::Regular(active_id),
                ..SecurityLogAliasInputs::default()
            },
        };
        TEST_ENUMERATION_FAULT.with(|f| {
            f.set(TestEnumerationFault::MidScan {
                after_entries: 1,
                kind: io::ErrorKind::Other,
            });
        });
        let mut policy = SandboxPolicy::from_config_with_file(&cfg, Some(&cfg_path), None);
        let err = prebind_cli_logs(&mut policy, &specs, &ctx, 5)
            .err()
            .ok_or("mid-scan iterator error in prebind_cli_logs must fail")?;
        assert!(err.contains("stage 'prepare'"), "got: {err}");
        assert_eq!(
            ctx.aliases.alias_mask.get().diag_stream(),
            StartupDiagStream::Suppress
        );
        TEST_ENUMERATION_FAULT.with(|f| f.set(TestEnumerationFault::None));

        // 8. `verify_configured_destination` failure leads to suppression BOTH inside the probe
        //    (symlinked leaf) AND inside `finalize_cli_logs` (parent symlink swapped between
        //    prebind and finalize, overriding an earlier `Cleared` probe result).
        #[cfg(unix)]
        {
            let sym_sec = logs.join("symlink-events.log");
            std::os::unix::fs::symlink(&disjoint_path, &sym_sec)?;
            let mask_sym = probe_security_log_stdio_aliases_with_streams(
                &sym_sec,
                5,
                StdioStreamProbe::Regular(disjoint_id),
                StdioStreamProbe::Regular(disjoint_id),
            );
            assert_eq!(mask_sym.stdout, StdioStreamClearance::Uncleared);
            assert_eq!(mask_sym.stderr, StdioStreamClearance::Uncleared);
            assert_eq!(mask_sym.diag_stream(), StartupDiagStream::Suppress);

            let dir_a = base.join("pin-a");
            let dir_b = base.join("pin-b");
            fs::create_dir_all(&dir_a)?;
            fs::create_dir_all(&dir_b)?;
            let alias_dir = base.join("pin-alias");
            std::os::unix::fs::symlink(&dir_a, &alias_dir)?;
            let swapped_sec = alias_dir.join("events.log");

            // Early probe clears disjoint regular-file stdout/stderr against `dir_a`.
            let early_mask = probe_security_log_stdio_aliases_with_streams(
                &swapped_sec,
                5,
                StdioStreamProbe::Regular(disjoint_id),
                StdioStreamProbe::Regular(disjoint_id),
            );
            assert_eq!(early_mask.diag_stream(), StartupDiagStream::Stderr);

            let swap_specs = vec![CliLogSpec {
                role: CliLogRole::Security,
                path: swapped_sec,
                rotating: true,
            }];
            let pre_ctx = LogBindContext {
                config: &cfg,
                config_path: Some(&cfg_path),
                acme_dir: None,
                secret_files: &[],
                aliases: SecurityLogAliasInputs {
                    stdio_inspection_active: true,
                    stdout_probe: StdioStreamProbe::Regular(disjoint_id),
                    stderr_probe: StdioStreamProbe::Regular(disjoint_id),
                    ..SecurityLogAliasInputs::default()
                },
            };
            let mut swap_policy = SandboxPolicy::from_config_with_file(&cfg, Some(&cfg_path), None);
            let prebound = prebind_cli_logs(&mut swap_policy, &swap_specs, &pre_ctx, 5)?;
            let mask_after_prebind = early_mask.merge(pre_ctx.aliases.alias_mask.get());
            assert_eq!(mask_after_prebind.diag_stream(), StartupDiagStream::Stderr);

            // Swap `pin-alias` from `dir_a` to `dir_b` before `finalize_cli_logs`.
            fs::remove_file(&alias_dir)?;
            std::os::unix::fs::symlink(&dir_b, &alias_dir)?;

            let fin_ctx = LogBindContext {
                config: &cfg,
                config_path: Some(&cfg_path),
                acme_dir: None,
                secret_files: &[],
                aliases: SecurityLogAliasInputs {
                    stdio_inspection_active: true,
                    stdout_probe: StdioStreamProbe::Regular(disjoint_id),
                    stderr_probe: StdioStreamProbe::Regular(disjoint_id),
                    ..SecurityLogAliasInputs::default()
                },
            };
            let fin_err = finalize_cli_logs(&mut swap_policy, &swap_specs, prebound, &fin_ctx, 5)
                .err()
                .ok_or("swapped parent must fail verify_configured_destination")?;
            assert!(fin_err.contains("stage 'pin'"), "got: {fin_err}");
            let final_mask = mask_after_prebind.merge(fin_ctx.aliases.alias_mask.get());
            assert_eq!(final_mask.stdout, StdioStreamClearance::Uncleared);
            assert_eq!(final_mask.stderr, StdioStreamClearance::Uncleared);
            assert_eq!(final_mask.diag_stream(), StartupDiagStream::Suppress);
        }

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn run_server_suppresses_diagnostic_on_enumeration_error_preserving_aliased_files()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt as _;

        struct RunServerFaultGuard;
        impl Drop for RunServerFaultGuard {
            fn drop(&mut self) {
                TEST_ENUMERATION_FAULT.with(|f| f.set(TestEnumerationFault::None));
                TEST_STDIO_OVERRIDE.with(|cell| {
                    *cell.borrow_mut() = None;
                });
            }
        }
        let _guard = RunServerFaultGuard;

        let base = unique_dir("run-enum-stdio")?;
        if let Some(reason) = platform_log_dir_rejection(&base) {
            eprintln!("skipping run_server stdio test under restricted temp path: {reason}");
            let _ = fs::remove_dir_all(&base);
            return Ok(());
        }
        let www = base.join("www");
        let logs = base.join("logs");
        fs::create_dir_all(&www)?;
        fs::create_dir_all(&logs)?;
        fs::write(www.join("index.html"), b"ok\n")?;

        let cfg_path = base.join("server.kdl");
        let kdl = format!(
            "server {{ listen \"127.0.0.1:8443\" }}\nsite \"s.test\" {{ root \"{}\" }}\n",
            www.display()
        );
        fs::write(&cfg_path, kdl)?;
        let bad_cfg_path = base.join("invalid.kdl");
        fs::write(&bad_cfg_path, b"not valid kdl {{{{")?;

        let active_path = logs.join("events.log");
        let bak1_path = logs.join("events.log.1");
        let active_bytes = b"{\"rule\":\"rewrite:active-protected-bytes\"}\n";
        let bak1_bytes = b"{\"rule\":\"rewrite:backup1-protected-bytes\"}\n";
        fs::write(&active_path, active_bytes)?;
        fs::write(&bak1_path, bak1_bytes)?;
        fs::set_permissions(&active_path, fs::Permissions::from_mode(0o640))?;
        fs::set_permissions(&bak1_path, fs::Permissions::from_mode(0o640))?;

        let expected_failure = format!("{:?}", std::process::ExitCode::FAILURE);

        // Test both valid config and invalid config under both OnOpen and MidScan iterator errors,
        // with stderr aliased to active and stdout aliased to `.1`.
        for fault in [
            TestEnumerationFault::OnOpen,
            TestEnumerationFault::MidScan {
                after_entries: 1,
                kind: io::ErrorKind::NotFound,
            },
        ] {
            for config in [&cfg_path, &bad_cfg_path] {
                let stdout_file = fs::OpenOptions::new().append(true).open(&bak1_path)?;
                let stderr_file = fs::OpenOptions::new().write(true).open(&active_path)?;
                TEST_STDIO_OVERRIDE.with(|cell| {
                    *cell.borrow_mut() = Some(TestStdioOverride {
                        stdout: Some(stdout_file),
                        stderr: Some(stderr_file),
                        stdout_fstat_fails: false,
                        stderr_fstat_fails: false,
                        probe_calls: 0,
                    });
                });
                TEST_ENUMERATION_FAULT.with(|f| f.set(fault));

                let args = RunArgs {
                    config: config.clone(),
                    dev_tls: true,
                    pid_file: None,
                    acme_dir: None,
                    log_level: "info".to_owned(),
                    log_file: None,
                    access_log: None,
                    security_log: Some(active_path.clone()),
                    log_max_bytes: 0,
                    log_keep: 5,
                    no_sandbox: true,
                    keyd_auth_secret_file: None,
                };
                let code = run_server(&args);
                TEST_ENUMERATION_FAULT.with(|f| f.set(TestEnumerationFault::None));
                TEST_STDIO_OVERRIDE.with(|cell| {
                    *cell.borrow_mut() = None;
                });

                assert_eq!(
                    format!("{code:?}"),
                    expected_failure,
                    "config={} fault={fault:?} must exit 1",
                    config.display()
                );
                assert_eq!(
                    fs::read(&active_path)?,
                    active_bytes,
                    "active file aliased by stderr must keep its exact bytes (config={})",
                    config.display()
                );
                assert_eq!(
                    fs::read(&bak1_path)?,
                    bak1_bytes,
                    ".1 backup aliased by stdout must keep its exact bytes (config={})",
                    config.display()
                );
            }
        }

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn run_server_without_security_log_skips_stdio_probing_and_writes_to_stderr_even_if_fstat_fails()
    -> Result<(), Box<dyn std::error::Error>> {
        struct OverrideResetGuard;
        impl Drop for OverrideResetGuard {
            fn drop(&mut self) {
                TEST_STDIO_OVERRIDE.with(|cell| {
                    *cell.borrow_mut() = None;
                });
            }
        }
        let _guard = OverrideResetGuard;

        let base = unique_dir("no-seclog-stdio")?;
        if let Some(reason) = platform_log_dir_rejection(&base) {
            eprintln!("skipping no-security-log stdio test under restricted temp path: {reason}");
            let _ = fs::remove_dir_all(&base);
            return Ok(());
        }
        let www = base.join("www");
        let log_dir_as_file = base.join("existing-dir");
        let logs = base.join("logs");
        fs::create_dir_all(&www)?;
        fs::create_dir_all(&log_dir_as_file)?;
        fs::create_dir_all(&logs)?;
        fs::write(www.join("index.html"), b"ok\n")?;

        let cfg_path = base.join("server.kdl");
        let kdl = format!(
            "server {{ listen \"127.0.0.1:8443\" }}\nsite \"s.test\" {{ root \"{}\" }}\n",
            www.display()
        );
        fs::write(&cfg_path, kdl)?;
        let bad_cfg_path = base.join("invalid.kdl");
        fs::write(&bad_cfg_path, b"not valid kdl {{{{")?;

        let expected_failure = format!("{:?}", std::process::ExitCode::FAILURE);

        // Without `--security-log`, `run_server` MUST NOT probe stdio or merge clearance in any
        // startup path: even when `fstat(stderr)` would fail, refusals at config load, docroot
        // overlap (prebind), and ordinary log-file open (post-finalization) all perform zero
        // probes, zero clearance merges, and write to `stderr` (never `stdout`). Direct
        // `finalize_cli_logs` refusal with zero clearance merges is verified in
        // `cli_binding_fails_when_alias_moves_after_validation`.
        let cases: Vec<(&str, PathBuf, Option<PathBuf>, &str)> = vec![
            ("invalid-config", bad_cfg_path.clone(), None, "error:"),
            (
                "docroot-overlap",
                cfg_path.clone(),
                Some(www.join("overlap.log")),
                "error: refusing to start:",
            ),
            (
                "ordinary-log-open-fail",
                cfg_path.clone(),
                Some(log_dir_as_file),
                "error: failed to initialize logging:",
            ),
        ];

        for (label, config, log_file, expected_prefix) in cases {
            let stdout_path = base.join(format!("{label}.out"));
            let stderr_path = base.join(format!("{label}.err"));
            let stdout_file = fs::File::create(&stdout_path)?;
            let stderr_file = fs::File::create(&stderr_path)?;
            TEST_STDIO_OVERRIDE.with(|cell| {
                *cell.borrow_mut() = Some(TestStdioOverride {
                    stdout: Some(stdout_file),
                    stderr: Some(stderr_file),
                    stdout_fstat_fails: false,
                    stderr_fstat_fails: true,
                    probe_calls: 0,
                });
            });
            reset_clearance_merges();

            let args = RunArgs {
                config,
                dev_tls: true,
                pid_file: None,
                acme_dir: None,
                log_level: "info".to_owned(),
                log_file,
                access_log: None,
                security_log: None,
                log_max_bytes: 0,
                log_keep: 5,
                no_sandbox: true,
                keyd_auth_secret_file: None,
            };
            let code = run_server(&args);
            let probe_calls = TEST_STDIO_OVERRIDE.with(|cell| {
                cell.borrow_mut()
                    .take()
                    .map_or(usize::MAX, |ov| ov.probe_calls)
            });
            let merges = clearance_merges();

            assert_eq!(format!("{code:?}"), expected_failure, "case={label}");
            assert_eq!(
                probe_calls, 0,
                "case={label} must perform zero stdio probes when --security-log is None"
            );
            assert_eq!(
                merges, 0,
                "case={label} must perform zero clearance merges when --security-log is None"
            );
            let stderr_text = fs::read_to_string(&stderr_path)?;
            let stdout_text = fs::read_to_string(&stdout_path)?;
            assert!(
                stderr_text.contains(expected_prefix),
                "case={label}: expected stderr to contain {expected_prefix:?}, got: {stderr_text:?}"
            );
            assert!(
                stdout_text.is_empty(),
                "case={label}: expected stdout to stay empty, got: {stdout_text:?}"
            );
        }

        // Control: WITH `--security-log` and the same `stderr_fstat_fails: true`, stdio probing
        // DOES run and refuses to write to the uninspectable `stderr`; a prebind refusal with
        // `--security-log` DOES merge clearance.
        let ctrl_stderr_path = base.join("control.err");
        let ctrl_stderr_file = fs::File::create(&ctrl_stderr_path)?;
        TEST_STDIO_OVERRIDE.with(|cell| {
            *cell.borrow_mut() = Some(TestStdioOverride {
                stdout: None,
                stderr: Some(ctrl_stderr_file),
                stdout_fstat_fails: false,
                stderr_fstat_fails: true,
                probe_calls: 0,
            });
        });
        let ctrl_args = RunArgs {
            config: bad_cfg_path,
            dev_tls: true,
            pid_file: None,
            acme_dir: None,
            log_level: "info".to_owned(),
            log_file: None,
            access_log: None,
            security_log: Some(base.join("logs").join("events.log")),
            log_max_bytes: 0,
            log_keep: 5,
            no_sandbox: true,
            keyd_auth_secret_file: None,
        };
        let ctrl_code = run_server(&ctrl_args);
        let ctrl_probes = TEST_STDIO_OVERRIDE
            .with(|cell| cell.borrow_mut().take().map_or(0, |ov| ov.probe_calls));
        assert_eq!(format!("{ctrl_code:?}"), expected_failure);
        assert!(
            ctrl_probes > 0,
            "with --security-log, stdio probing must run"
        );
        assert!(
            fs::read_to_string(&ctrl_stderr_path)?.is_empty(),
            "with --security-log and failing fstat(stderr), stderr must not be written"
        );

        let ctrl_sec_target = logs.join("ctrl-sec-target.log");
        fs::write(&ctrl_sec_target, b"")?;
        let sym_sec_ctrl = logs.join("sym-ctrl-sec.log");
        std::os::unix::fs::symlink(&ctrl_sec_target, &sym_sec_ctrl)?;
        let ctrl_fin_stderr_path = base.join("control-fin.err");
        let ctrl_fin_stderr_file = fs::File::create(&ctrl_fin_stderr_path)?;
        TEST_STDIO_OVERRIDE.with(|cell| {
            *cell.borrow_mut() = Some(TestStdioOverride {
                stdout: None,
                stderr: Some(ctrl_fin_stderr_file),
                stdout_fstat_fails: false,
                stderr_fstat_fails: false,
                probe_calls: 0,
            });
        });
        reset_clearance_merges();
        let ctrl_fin_args = RunArgs {
            config: cfg_path,
            dev_tls: true,
            pid_file: None,
            acme_dir: None,
            log_level: "info".to_owned(),
            log_file: None,
            access_log: None,
            security_log: Some(sym_sec_ctrl),
            log_max_bytes: 0,
            log_keep: 5,
            no_sandbox: true,
            keyd_auth_secret_file: None,
        };
        let ctrl_fin_code = run_server(&ctrl_fin_args);
        TEST_STDIO_OVERRIDE.with(|cell| {
            *cell.borrow_mut() = None;
        });
        assert_eq!(format!("{ctrl_fin_code:?}"), expected_failure);
        assert!(
            clearance_merges() > 0,
            "with --security-log active, prebind refusal clearance merge must run"
        );

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn inactive_alias_inputs_never_merge_clearance() {
        let inactive = SecurityLogAliasInputs::for_runtime(None, false);
        let ids: std::collections::HashSet<(u64, u64)> = [(1, 2)].into_iter().collect();
        reset_clearance_merges();
        inactive.mark_inspection_failed();
        let _ = inactive.record_sec_ids(&ids);
        let _ = inactive.record_optional_ids(&[Some((1, 2))]);
        assert_eq!(
            clearance_merges(),
            0,
            "inactive SecurityLogAliasInputs must treat every clearance callback as a no-op"
        );
    }

    #[cfg(unix)]
    #[test]
    fn normal_security_log_appends_use_open_descriptor_without_directory_search_permission()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt as _;

        struct RestoreDirPermGuard(PathBuf);
        impl Drop for RestoreDirPermGuard {
            fn drop(&mut self) {
                let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
            }
        }

        if rustix::process::geteuid().is_root() {
            eprintln!(
                "skipping unsearchable security-log directory append test while running as root"
            );
            return Ok(());
        }

        let base = unique_dir("append-no-dir-search")?;
        let log_dir = base.join("logs");
        fs::create_dir_all(&log_dir)?;
        let _restore = RestoreDirPermGuard(log_dir.clone());
        let log_path = log_dir.join("events.log");

        let pinned_dir = PinnedWritableDir::open_validated(&log_dir)?;
        let probe_dir = pinned_dir.clone();
        let pin = PinnedLogDir::new(&log_path, pinned_dir, true)?;
        let target = open_security_log_file(pin, 8192, 3)?;
        verify_security_log_permissions(target.active_file()?)?;
        let tel = Arc::new(TelemetryRegistry::new());
        let handle = SecurityLogHandle::start(Box::new(target), Some(Arc::clone(&tel)))?;

        // Write one baseline record while the directory is searchable.
        handle.record_event(&unit_sample_event("rewrite:before-chmod"));
        assert!(handle.flush(Duration::from_secs(2)));

        // Remove search permission (`x`) from the log directory. Verify that a pinned directory
        // lookup now fails with PermissionDenied, proving directory access would fail.
        fs::set_permissions(&log_dir, fs::Permissions::from_mode(0o600))?;
        let lookup_err = probe_dir
            .entry_identity(OsStr::new("events.log"))
            .err()
            .ok_or("pinned lookup must fail after removing directory search permission")?;
        assert_eq!(lookup_err.kind(), io::ErrorKind::PermissionDenied);

        // Normal appends below the cap MUST keep writing directly through the open descriptor
        // with zero drops and zero directory lookups. Flush after each admission so queue
        // contention cannot be mistaken for a descriptor-write regression.
        for idx in 1..=5 {
            handle.record_event(&unit_sample_event(&format!(
                "rewrite:while-dir-unsearchable-{idx}"
            )));
            assert!(handle.flush(Duration::from_secs(2)));
        }
        assert_eq!(handle.dropped_count(SecurityLogDropReason::Rotation), 0);
        assert_eq!(handle.dropped_count(SecurityLogDropReason::Retry), 0);
        assert_eq!(handle.dropped_count(SecurityLogDropReason::Queue), 0);
        assert_eq!(
            tel.security_log_dropped_count(SecurityLogDropReason::Rotation),
            0
        );

        // Restore directory permissions and verify all 6 records landed cleanly in `events.log`.
        fs::set_permissions(&log_dir, fs::Permissions::from_mode(0o700))?;
        assert!(handle.shutdown_and_flush(Duration::from_secs(2)).drained);

        let contents = fs::read_to_string(&log_path)?;
        let rules: Vec<String> = contents
            .lines()
            .map(|line| -> Result<String, Box<dyn std::error::Error>> {
                let v: serde_json::Value = serde_json::from_str(line)?;
                Ok(v.get("rule")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_owned())
            })
            .collect::<Result<Vec<_>, _>>()?;
        assert_eq!(
            rules,
            vec![
                "rewrite:before-chmod",
                "rewrite:while-dir-unsearchable-1",
                "rewrite:while-dir-unsearchable-2",
                "rewrite:while-dir-unsearchable-3",
                "rewrite:while-dir-unsearchable-4",
                "rewrite:while-dir-unsearchable-5",
            ]
        );

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn failed_reopen_leaves_active_none_and_small_record_retries_open_without_shifting()
    -> Result<(), Box<dyn std::error::Error>> {
        use miraserve_core::{SecurityLogTarget as _, SecurityLogWriteOutcome};

        let base = unique_dir("active-none-small-retry")?;
        let log_path = base.join("events.log");
        let bak1 = base.join("events.log.1");
        let bak2 = base.join("events.log.2");
        let active_orig = "{\"rule\":\"rewrite:orig-active\"}\n";
        let bak1_orig = "{\"rule\":\"rewrite:orig-bak1\"}\n";
        fs::write(&log_path, active_orig)?;
        fs::write(&bak1, bak1_orig)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&log_path, fs::Permissions::from_mode(0o640))?;
        }

        let pin = PinnedLogDir::new(&log_path, PinnedWritableDir::open_validated(&base)?, true)?;
        let mut target = open_security_log_file(pin, 120, 2)?;
        target.repair_trailing_fragment()?;
        target.open_fault = Some(Box::new(|_| {
            Some(Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "injected reopen failure after active -> .1",
            )))
        }));

        // Exceed cap -> `.1 -> .2` and `active -> .1` succeed, `active` becomes `None` before
        // reopen, and reopen fails.
        let big_rec = format!(
            "{{\"rule\":\"rewrite:big\",\"pad\":\"{}\"}}\n",
            "x".repeat(75)
        );
        assert!(matches!(
            target.write_record(big_rec.as_bytes()),
            SecurityLogWriteOutcome::RotationFailed(_)
        ));
        assert!(
            target.active.is_none(),
            "active descriptor must be None after rename succeeded and reopen failed"
        );
        assert!(!log_path.exists());
        assert_eq!(fs::read_to_string(&bak1)?, active_orig);
        assert_eq!(fs::read_to_string(&bak2)?, bak1_orig);

        // Clear the open fault and send a tiny record well below the 120-byte cap: because
        // `active` is `None`, it retries step (a) (reopen only, no backup shift) and writes.
        target.open_fault = None;
        let tiny_rec = "{\"rule\":\"rewrite:tiny\"}\n";
        assert!(tiny_rec.len() < 40);
        assert!(matches!(
            target.write_record(tiny_rec.as_bytes()),
            SecurityLogWriteOutcome::Written
        ));
        assert!(target.active.is_some());
        assert_eq!(fs::read_to_string(&log_path)?, tiny_rec);
        assert_eq!(fs::read_to_string(&bak1)?, active_orig);
        assert_eq!(fs::read_to_string(&bak2)?, bak1_orig);

        drop(target);
        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn symlinked_security_lock_or_backup_marks_regular_stdio_uncleared_and_suppresses_diagnostic()
    -> Result<(), Box<dyn std::error::Error>> {
        struct OverrideResetGuard;
        impl Drop for OverrideResetGuard {
            fn drop(&mut self) {
                TEST_STDIO_OVERRIDE.with(|cell| {
                    *cell.borrow_mut() = None;
                });
            }
        }
        let _guard = OverrideResetGuard;

        let base = unique_dir("sym-sidecar-stdio")?;
        if let Some(reason) = platform_log_dir_rejection(&base) {
            eprintln!("skipping symlinked sidecar stdio test under restricted temp path: {reason}");
            let _ = fs::remove_dir_all(&base);
            return Ok(());
        }
        let www = base.join("www");
        let logs = base.join("logs");
        fs::create_dir_all(&www)?;
        fs::create_dir_all(&logs)?;
        fs::write(www.join("index.html"), b"ok\n")?;

        let cfg_path = base.join("server.kdl");
        let kdl = format!(
            "server {{ listen \"127.0.0.1:8443\" }}\nsite \"s.test\" {{ root \"{}\" }}\n",
            www.display()
        );
        fs::write(&cfg_path, kdl)?;
        let bad_cfg_path = base.join("invalid.kdl");
        fs::write(&bad_cfg_path, b"not valid kdl {{{{")?;

        let target_path = base.join("stderr-target.txt");
        let sentinel = b"protected-symlink-target-bytes\n";
        fs::write(&target_path, sentinel)?;
        let disjoint_path = base.join("disjoint-stdout.txt");
        fs::write(&disjoint_path, b"")?;

        let target_id = file_identity(&fs::File::open(&target_path)?)?.ok_or("target id")?;
        let disjoint_id = file_identity(&fs::File::open(&disjoint_path)?)?.ok_or("disjoint id")?;
        let expected_failure = format!("{:?}", std::process::ExitCode::FAILURE);

        // 1. Symlinked `.lock` pointing to stderr's target file:
        //    shared scan must leave regular streams `Uncleared` (suppress diagnostic), even when
        //    config loading fails before the normal lock opener runs.
        let lock_sec = logs.join("sym-lock.log");
        let lock_sym = logs.join("sym-lock.log.lock");
        std::os::unix::fs::symlink(&target_path, &lock_sym)?;

        let mask_lock_reg = probe_security_log_stdio_aliases_with_streams(
            &lock_sec,
            5,
            StdioStreamProbe::Regular(disjoint_id),
            StdioStreamProbe::Regular(target_id),
        );
        assert_eq!(mask_lock_reg.stdout, StdioStreamClearance::Uncleared);
        assert_eq!(mask_lock_reg.stderr, StdioStreamClearance::Uncleared);
        assert_eq!(mask_lock_reg.diag_stream(), StartupDiagStream::Suppress);

        // Non-regular stdout remains Cleared while regular stderr stays Uncleared.
        let mask_lock_nonreg = probe_security_log_stdio_aliases_with_streams(
            &lock_sec,
            5,
            StdioStreamProbe::NonRegular,
            StdioStreamProbe::Regular(target_id),
        );
        assert_eq!(mask_lock_nonreg.stdout, StdioStreamClearance::Cleared);
        assert_eq!(mask_lock_nonreg.stderr, StdioStreamClearance::Uncleared);
        assert_eq!(mask_lock_nonreg.diag_stream(), StartupDiagStream::Stdout);

        // End-to-end `run_server` with both invalid config (fails before lock open) and valid
        // config (fails at lock open): stderr open on `.lock`'s target MUST stay byte-identical
        // and diagnostic MUST be suppressed when stdout is also a regular file.
        for config in [&bad_cfg_path, &cfg_path] {
            let stdout_file = fs::File::create(&disjoint_path)?;
            let stderr_file = fs::OpenOptions::new().append(true).open(&target_path)?;
            TEST_STDIO_OVERRIDE.with(|cell| {
                *cell.borrow_mut() = Some(TestStdioOverride {
                    stdout: Some(stdout_file),
                    stderr: Some(stderr_file),
                    stdout_fstat_fails: false,
                    stderr_fstat_fails: false,
                    probe_calls: 0,
                });
            });
            let args = RunArgs {
                config: config.clone(),
                dev_tls: true,
                pid_file: None,
                acme_dir: None,
                log_level: "info".to_owned(),
                log_file: None,
                access_log: None,
                security_log: Some(lock_sec.clone()),
                log_max_bytes: 0,
                log_keep: 5,
                no_sandbox: true,
                keyd_auth_secret_file: None,
            };
            let code = run_server(&args);
            TEST_STDIO_OVERRIDE.with(|cell| {
                *cell.borrow_mut() = None;
            });
            assert_eq!(
                format!("{code:?}"),
                expected_failure,
                "symlinked .lock with config={} must exit 1",
                config.display()
            );
            assert_eq!(
                fs::read(&target_path)?,
                sentinel,
                "stderr open on symlinked .lock target must never receive diagnostic (config={})",
                config.display()
            );
            assert!(
                fs::read(&disjoint_path)?.is_empty(),
                "regular stdout must stay empty when diagnostic is suppressed (config={})",
                config.display()
            );
        }

        // 2. Symlinked backup `.1` pointing to stderr's target file:
        //    shared scan also leaves regular streams `Uncleared` and suppresses diagnostics.
        let bak_sec = logs.join("sym-bak.log");
        let bak_sym = logs.join("sym-bak.log.1");
        std::os::unix::fs::symlink(&target_path, &bak_sym)?;

        let mask_bak = probe_security_log_stdio_aliases_with_streams(
            &bak_sec,
            5,
            StdioStreamProbe::Regular(disjoint_id),
            StdioStreamProbe::Regular(target_id),
        );
        assert_eq!(mask_bak.stdout, StdioStreamClearance::Uncleared);
        assert_eq!(mask_bak.stderr, StdioStreamClearance::Uncleared);
        assert_eq!(mask_bak.diag_stream(), StartupDiagStream::Suppress);

        let stdout_file = fs::File::create(&disjoint_path)?;
        let stderr_file = fs::OpenOptions::new().append(true).open(&target_path)?;
        TEST_STDIO_OVERRIDE.with(|cell| {
            *cell.borrow_mut() = Some(TestStdioOverride {
                stdout: Some(stdout_file),
                stderr: Some(stderr_file),
                stdout_fstat_fails: false,
                stderr_fstat_fails: false,
                probe_calls: 0,
            });
        });
        let bak_args = RunArgs {
            config: bad_cfg_path,
            dev_tls: true,
            pid_file: None,
            acme_dir: None,
            log_level: "info".to_owned(),
            log_file: None,
            access_log: None,
            security_log: Some(bak_sec),
            log_max_bytes: 0,
            log_keep: 5,
            no_sandbox: true,
            keyd_auth_secret_file: None,
        };
        let bak_code = run_server(&bak_args);
        TEST_STDIO_OVERRIDE.with(|cell| {
            *cell.borrow_mut() = None;
        });
        assert_eq!(format!("{bak_code:?}"), expected_failure);
        assert_eq!(fs::read(&target_path)?, sentinel);
        assert_eq!(fs::read(&disjoint_path)?, b"");

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn unlinked_active_security_log_reopens_before_writing_and_fstat_failure_retries()
    -> Result<(), Box<dyn std::error::Error>> {
        use miraserve_core::{SecurityLogTarget as _, SecurityLogWriteOutcome};
        use std::os::unix::fs::MetadataExt as _;

        let base = unique_dir("unlinked-active-reopen")?;
        let log_dir = base.join("logs");
        fs::create_dir_all(&log_dir)?;
        let log_path = log_dir.join("events.log");

        let pinned_dir = PinnedWritableDir::open_validated(&log_dir)?;
        let pin = PinnedLogDir::new(&log_path, pinned_dir, true)?;
        let target = open_security_log_file(pin, 8192, 3)?;
        verify_security_log_permissions(target.active_file()?)?;
        let tel = Arc::new(TelemetryRegistry::new());
        let handle = SecurityLogHandle::start(Box::new(target), Some(Arc::clone(&tel)))?;

        // Write one baseline record and flush it to the initial active file.
        handle.record_event(&unit_sample_event("rewrite:before-unlink"));
        assert!(handle.flush(Duration::from_secs(2)));
        assert!(fs::read_to_string(&log_path)?.contains("rewrite:before-unlink"));

        // Remove the active name while the writer is running.
        fs::remove_file(&log_path)?;
        assert!(!log_path.exists());

        // Write one fitting record well below the 8192-byte cap: `fstat` observes `nlink() == 0`,
        // clears `active`, and takes the existing reopen path BEFORE writing the record.
        handle.record_event(&unit_sample_event("rewrite:after-unlink"));
        assert!(handle.flush(Duration::from_secs(2)));
        assert_eq!(handle.dropped_count(SecurityLogDropReason::Rotation), 0);
        assert_eq!(handle.dropped_count(SecurityLogDropReason::Retry), 0);
        assert_eq!(handle.dropped_count(SecurityLogDropReason::Queue), 0);
        assert_eq!(handle.dropped_count(SecurityLogDropReason::Oversized), 0);
        assert_eq!(
            tel.security_log_dropped_count(SecurityLogDropReason::Rotation),
            0
        );
        assert_eq!(
            tel.security_log_dropped_count(SecurityLogDropReason::Retry),
            0
        );
        assert_eq!(
            tel.security_log_dropped_count(SecurityLogDropReason::Queue),
            0
        );
        assert_eq!(
            tel.security_log_dropped_count(SecurityLogDropReason::Oversized),
            0
        );
        assert!(handle.shutdown_and_flush(Duration::from_secs(2)).drained);

        // Read the record back from the configured path: recreated, no `.1` backup.
        assert!(!log_dir.join("events.log.1").exists());
        let contents = fs::read_to_string(&log_path)?;
        let rules: Vec<String> = contents
            .lines()
            .map(|line| -> Result<String, Box<dyn std::error::Error>> {
                let v: serde_json::Value = serde_json::from_str(line)?;
                Ok(v.get("rule")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_owned())
            })
            .collect::<Result<Vec<_>, _>>()?;
        assert_eq!(rules, vec!["rewrite:after-unlink"]);

        // If `fstat` itself fails, the record is treated as a write failure (retried/dropped under
        // the existing retry rules without substituting a link count or dropping `active`).
        let fstat_path = log_dir.join("fstat-err.log");
        let pin2 = PinnedLogDir::new(
            &fstat_path,
            PinnedWritableDir::open_validated(&log_dir)?,
            true,
        )?;
        let mut target2 = open_security_log_file(pin2, 8192, 3)?;
        target2.repair_trailing_fragment()?;
        let orig_ino2 = target2.active_file()?.metadata()?.ino();
        let fstat_calls = Arc::new(AtomicUsize::new(0));
        let fstat_calls_bg = Arc::clone(&fstat_calls);
        target2.nlink_fault = Some(Box::new(move |_file| {
            if fstat_calls_bg.fetch_add(1, Ordering::SeqCst) == 0 {
                Some(Err(io::Error::other("simulated fstat failure")))
            } else {
                None
            }
        }));
        let outcome = target2.write_record(b"{\"rule\":\"rewrite:fstat-fail\"}\n");
        assert!(matches!(
            outcome,
            SecurityLogWriteOutcome::WriteFailed {
                bytes_written: 0,
                ..
            }
        ));
        assert!(
            target2.active.is_some(),
            "fstat failure must not substitute nlink=0 or clear active"
        );
        assert_eq!(fs::read_to_string(&fstat_path)?, "");

        // Under the worker, a transient fstat failure retries and writes to the same active inode.
        fstat_calls.store(0, Ordering::SeqCst);
        let tel2 = Arc::new(TelemetryRegistry::new());
        let cfg2 = SecurityLogQueueConfig {
            retry_initial_backoff: Duration::from_millis(15),
            retry_max_backoff: Duration::from_millis(50),
            ..SecurityLogQueueConfig::default()
        };
        let handle2 =
            SecurityLogHandle::start_with_config(Box::new(target2), Some(Arc::clone(&tel2)), cfg2)?;
        handle2.record_event(&unit_sample_event("rewrite:after-fstat-retry"));
        assert!(handle2.flush(Duration::from_secs(2)));
        assert_eq!(fstat_calls.load(Ordering::SeqCst), 2);
        assert_eq!(handle2.dropped_count(SecurityLogDropReason::Rotation), 0);
        assert_eq!(handle2.dropped_count(SecurityLogDropReason::Retry), 0);
        assert!(handle2.shutdown_and_flush(Duration::from_secs(2)).drained);
        assert_eq!(fs::metadata(&fstat_path)?.ino(), orig_ino2);
        assert!(fs::read_to_string(&fstat_path)?.contains("rewrite:after-fstat-retry"));

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }
}
