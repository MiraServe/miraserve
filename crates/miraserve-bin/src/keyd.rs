//! Implementation of `miraserve keyd` — the split-privilege TLS signing daemon
//! (Threat Model T2: the inbound resolver delegates signing to keyd).

use std::io::{self, Write as _};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Args, ValueEnum};
use miraserve_config::{TlsVersion, load_file};
use miraserve_tls::{
    EarlyProcessIdentity, EnforcedSlotFailure, EnforcedSlotOutcome, KEYD_AUTH_SECRET_ENV,
    KeyStorageMode, KeyStorageProcessContext, KeyStorageReason, KeydEndpoint, KeydKeyStore,
    KeydServer, KeydUnixPeerPolicy, ProcessIdentityReport, SocketPolicyReport, StorageProfile,
    TargetOs, build_crypto_provider, check_enforce_platform_and_euid, current_target_os,
    finish_keyd_process_identity, generate_dev_certificate, load_keyd_auth_secret_file,
    load_keyd_auth_secret_from_env, not_checked_on_os, resolve_unix_user_uid,
};
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

/// CLI value enum for `--key-storage`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum KeyStorageModeArg {
    /// Load configured pairs with the existing loader.
    Compat,
    /// Check opened descriptors and read key and certificate bytes from the checked descriptors
    /// before binding.
    Enforce,
}

impl From<KeyStorageModeArg> for KeyStorageMode {
    fn from(value: KeyStorageModeArg) -> Self {
        match value {
            KeyStorageModeArg::Compat => Self::Compat,
            KeyStorageModeArg::Enforce => Self::Enforce,
        }
    }
}

/// CLI value enum for `--log-format`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub(crate) enum KeydLogFormat {
    /// Human-readable single-line text records.
    #[default]
    Text,
    /// Structured single-line JSON records.
    Json,
}

/// CLI value enum for `--format` (used with `--check-storage`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub(crate) enum CheckStorageFormat {
    /// Human-readable line report on stdout.
    #[default]
    Text,
    /// Single JSON object report on stdout.
    Json,
}

#[derive(Clone, Debug)]
struct SanitizedEnumValueParser<E: ValueEnum + Clone + Send + Sync + 'static>(
    clap::builder::EnumValueParser<E>,
);

impl<E: ValueEnum + Clone + Send + Sync + 'static> SanitizedEnumValueParser<E> {
    fn new() -> Self {
        Self(clap::builder::EnumValueParser::new())
    }
}

impl<E: ValueEnum + Clone + Send + Sync + 'static> clap::builder::TypedValueParser
    for SanitizedEnumValueParser<E>
{
    type Value = E;

    fn parse_ref(
        &self,
        cmd: &clap::Command,
        arg: Option<&clap::Arg>,
        value: &std::ffi::OsStr,
    ) -> Result<Self::Value, clap::Error> {
        match self.0.parse_ref(cmd, arg, value) {
            Ok(parsed) => Ok(parsed),
            Err(mut err) => {
                let sanitized = crate::check::sanitize_control_chars(&value.to_string_lossy());
                err.insert(
                    clap::error::ContextKind::InvalidValue,
                    clap::error::ContextValue::String(sanitized),
                );
                Err(err)
            }
        }
    }

    fn possible_values(
        &self,
    ) -> Option<Box<dyn Iterator<Item = clap::builder::PossibleValue> + '_>> {
        self.0.possible_values()
    }
}

/// Fixed scope note included in every `--check-storage` report (text and JSON).
const PREFLIGHT_ENV_NOTE: &str = "Results reflect this process's identity, supplementary groups, and mount view at execution time and do not certify the running daemon's mount view; run with the deployed service settings. Startup repeats enforcement.";

/// CLI arguments for `miraserve keyd`.
#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)]
pub(crate) struct KeydArgs {
    /// IPC socket path (`"/run/miraserve-keyd/keyd.sock"`) or loopback TCP (`"tcp://127.0.0.1:9444"`).
    #[arg(long, default_value = default_socket())]
    pub(crate) socket: String,

    /// Optional MiraServe KDL config file whose global and per-site cert/key pairs should be loaded.
    #[arg(long)]
    pub(crate) config: Option<PathBuf>,

    /// Direct PEM certificate chain file to load into the isolated key vault.
    #[arg(long)]
    pub(crate) cert: Option<PathBuf>,

    /// Direct PEM private key file matching `--cert`.
    #[arg(long)]
    pub(crate) key: Option<PathBuf>,

    /// Comma-separated SNI hostnames bound to `--cert`/`--key`.
    #[arg(long, value_delimiter = ',')]
    pub(crate) hosts: Vec<String>,

    /// Generate an ephemeral ECDSA P-256 dev certificate inside `keyd` when no PEM files are given.
    #[arg(long)]
    pub(crate) dev_tls: bool,

    /// Opt in to signing legacy TLS 1.2 ECDHE `ServerKeyExchange` messages for all keys
    /// (by default, TLS 1.2 signing is permitted ONLY on keys whose config explicitly enables
    /// `compat-tls-1-2` or `min-version "1.2"`).
    #[arg(long)]
    pub(crate) allow_tls12: bool,

    /// Path to a 32-byte (Base64 or 64-hex) shared HMAC-SHA256 IPC auth secret file
    /// (recommended for `tcp://127.0.0.1:<port>` listeners; falls back to
    /// `MIRASERVE_KEYD_AUTH_SECRET` or ephemeral CSPRNG secret).
    #[arg(long)]
    pub(crate) auth_secret_file: Option<PathBuf>,

    /// Authorize a specific unprivileged worker Unix user (username or numeric UID, e.g.
    /// `miraserve`) over a `0660` Unix socket via exact kernel `SO_PEERCRED` UID matching
    /// (`cred.uid() == keyd_uid || cred.uid() == worker_uid`, never authorizing
    /// unrelated processes sharing the worker's group).
    #[arg(long, value_name = "USER_OR_UID")]
    pub(crate) allow_peer_user: Option<String>,

    /// Deprecated: allow Unix socket peers matching `keyd`'s primary GID (`0660` socket).
    /// Prefer `--allow-peer-user <user>`.
    #[arg(long)]
    pub(crate) allow_group_peers: bool,

    /// Log level filter (e.g. `"info"`, `"debug"`, `"warn"`, or `RUST_LOG` expression).
    #[arg(long, default_value = "info")]
    pub(crate) log_level: String,

    /// Key-storage mode: 'compat' (default) uses the existing loader; 'enforce' checks opened
    /// descriptors and reads each key and certificate from the checked descriptors before binding,
    /// refusing startup if any check fails.
    #[arg(
        long,
        value_parser = SanitizedEnumValueParser::<KeyStorageModeArg>::new(),
        value_name = "MODE"
    )]
    pub(crate) key_storage: Option<KeyStorageModeArg>,

    /// Format for enforce-mode key-storage records (text or json).
    #[arg(
        long,
        value_parser = SanitizedEnumValueParser::<KeydLogFormat>::new(),
        value_name = "FORMAT",
        default_value = "text",
        help = "Format for enforce-mode key-storage records (text or json)."
    )]
    pub(crate) log_format: KeydLogFormat,

    /// Run the startup enforcement loader and certificate-key pair checks without binding the keyd
    /// endpoint, print a single report on stdout, and exit 0 only if all checks pass. Run with the
    /// deployed service settings.
    #[arg(long)]
    pub(crate) check_storage: bool,

    /// Output format for --check-storage ('text' or 'json').
    #[arg(
        long,
        value_parser = SanitizedEnumValueParser::<CheckStorageFormat>::new(),
        value_name = "FORMAT",
        requires = "check_storage"
    )]
    pub(crate) format: Option<CheckStorageFormat>,
}

#[cfg(unix)]
const fn default_socket() -> &'static str {
    "/run/miraserve-keyd/keyd.sock"
}

#[cfg(not(unix))]
const fn default_socket() -> &'static str {
    "tcp://127.0.0.1:9444"
}

/// Runs the isolated `miraserve-keyd` TLS signing daemon until `SIGINT`/`SIGTERM`, or runs
/// offline key-storage preflight when `--check-storage` is set.
pub(crate) fn run_keyd(args: &KeydArgs) -> ExitCode {
    if args.check_storage && matches!(args.key_storage, Some(KeyStorageModeArg::Compat)) {
        let mut stderr = io::stderr().lock();
        let _ = writeln!(
            stderr,
            "error: --check-storage cannot be combined with --key-storage compat"
        );
        return ExitCode::from(2);
    }

    if args.check_storage {
        init_preflight_tracing(args);
        return run_check_storage(args);
    }

    let mode: KeyStorageMode = args
        .key_storage
        .map_or(KeyStorageMode::Compat, KeyStorageMode::from);

    match mode {
        KeyStorageMode::Compat => run_keyd_compat(args),
        KeyStorageMode::Enforce => {
            init_enforce_tracing(args);
            run_keyd_enforce(args)
        }
    }
}

fn build_enforced_env_filter(log_level: &str) -> EnvFilter {
    if let Ok(env_val) = std::env::var(EnvFilter::DEFAULT_ENV)
        && !env_val.chars().any(crate::check::is_c0_del_c1)
        && let Ok(filter) = EnvFilter::try_new(&env_val)
    {
        return filter;
    }
    if !log_level.chars().any(crate::check::is_c0_del_c1)
        && let Ok(filter) = EnvFilter::try_new(log_level)
    {
        return filter;
    }
    let level_sanitized = crate::check::sanitize_control_chars(log_level);
    let mut stderr = io::stderr().lock();
    let _ = writeln!(
        stderr,
        "warning: ignoring invalid --log-level '{level_sanitized}'"
    );
    EnvFilter::new("info")
}

fn init_enforce_tracing(args: &KeydArgs) {
    use std::io::IsTerminal as _;

    let filter = build_enforced_env_filter(args.log_level.as_str());
    let use_ansi = io::stderr().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_ansi(use_ansi)
        .try_init();
}

/// Initializes preflight tracing on `stderr` so `stdout` carries ONLY the single preflight report.
fn init_preflight_tracing(args: &KeydArgs) {
    use std::io::IsTerminal as _;

    let filter = build_enforced_env_filter(args.log_level.as_str());
    let use_ansi = io::stderr().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(io::stderr)
        .with_target(false)
        .with_ansi(use_ansi)
        .try_init();
}

/// Runs the compat keyd startup, bind, ready, and shutdown sequence.
#[allow(clippy::too_many_lines)]
fn run_keyd_compat(args: &KeydArgs) -> ExitCode {
    use std::io::IsTerminal as _;

    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(args.log_level.as_str()));
    let use_ansi = io::stderr().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_ansi(use_ansi)
        .try_init();

    let endpoint = match KeydEndpoint::parse(&args.socket) {
        Ok(ep) => ep,
        Err(err) => {
            let mut stderr = io::stderr().lock();
            let _ = writeln!(stderr, "error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let explicit_secret = match &args.auth_secret_file {
        Some(path) => match load_keyd_auth_secret_file(path) {
            Ok(secret) => Some(secret),
            Err(err) => {
                let mut stderr = io::stderr().lock();
                let _ = writeln!(
                    stderr,
                    "error: failed to load --auth-secret-file '{}': {err}",
                    path.display()
                );
                return ExitCode::FAILURE;
            }
        },
        None => match load_keyd_auth_secret_from_env() {
            Ok(secret) => secret,
            Err(err) => {
                let mut stderr = io::stderr().lock();
                let _ = writeln!(stderr, "error: {err}");
                return ExitCode::FAILURE;
            }
        },
    };

    if matches!(endpoint, KeydEndpoint::LoopbackTcp(_)) && explicit_secret.is_none() {
        let mut stderr = io::stderr().lock();
        let _ = writeln!(
            stderr,
            "error: loopback TCP keyd listeners require an explicit shared HMAC-SHA256 secret \
             via --auth-secret-file <path> or {KEYD_AUTH_SECRET_ENV} so workers can authenticate"
        );
        return ExitCode::FAILURE;
    }

    let mut store = KeydKeyStore::new();

    if let Some(cfg_path) = &args.config {
        let (cfg, _report) = match load_file(cfg_path) {
            Ok(loaded) => loaded,
            Err(err) => {
                let mut stderr = io::stderr().lock();
                let _ = writeln!(stderr, "error: failed to load config: {err}");
                return ExitCode::FAILURE;
            }
        };
        if let Some(cfg_sock) = &cfg.server.tls.keyd_socket
            && cfg_sock != &args.socket
        {
            warn!(
                cli_socket = %args.socket,
                config_keyd_socket = %cfg_sock,
                "CLI --socket differs from config server.tls.keyd-socket"
            );
        }
        let server_allow_tls12 = args.allow_tls12 || cfg.server.tls.min_version == TlsVersion::V1_2;
        if let (Some(cert), Some(key)) = (&cfg.server.tls.cert, &cfg.server.tls.key)
            && let Err(err) = store.load_pem_pair_with_policy(
                "server-default",
                Vec::new(),
                true,
                cert,
                key,
                server_allow_tls12,
            )
        {
            let mut stderr = io::stderr().lock();
            let _ = writeln!(stderr, "error: failed to load server cert/key: {err}");
            return ExitCode::FAILURE;
        }
        for (idx, site) in cfg.sites.iter().enumerate() {
            if let Some(stls) = &site.tls
                && let (Some(cert), Some(key)) = (&stls.cert, &stls.key)
                && let Err(err) = store.load_pem_pair_with_policy(
                    format!("site-{idx}"),
                    site.hosts.clone(),
                    store.is_empty(),
                    cert,
                    key,
                    args.allow_tls12 || stls.compat_tls_1_2,
                )
            {
                let mut stderr = io::stderr().lock();
                let _ = writeln!(stderr, "error: failed to load site[{idx}] cert/key: {err}");
                return ExitCode::FAILURE;
            }
        }
    }

    match (&args.cert, &args.key) {
        (Some(cert), Some(key)) => {
            if let Err(err) = store.load_pem_pair_with_policy(
                "cli-default",
                args.hosts.clone(),
                true,
                cert,
                key,
                args.allow_tls12,
            ) {
                let mut stderr = io::stderr().lock();
                let _ = writeln!(stderr, "error: failed to load --cert/--key: {err}");
                return ExitCode::FAILURE;
            }
        }
        (Some(_), None) | (None, Some(_)) => {
            let mut stderr = io::stderr().lock();
            let _ = writeln!(stderr, "error: --cert and --key must be provided together");
            return ExitCode::FAILURE;
        }
        (None, None) => {}
    }

    if store.is_empty() && args.dev_tls {
        let provider = build_crypto_provider(true);
        let hosts = if args.hosts.is_empty() {
            vec!["localhost".to_owned()]
        } else {
            args.hosts.clone()
        };
        match generate_dev_certificate(&hosts, &provider) {
            Ok((ck, _pem)) => {
                if let Err(err) = store.insert_certified_key_with_policy(
                    "dev-default",
                    hosts,
                    true,
                    ck,
                    args.allow_tls12,
                ) {
                    let mut stderr = io::stderr().lock();
                    let _ = writeln!(stderr, "error: {err}");
                    return ExitCode::FAILURE;
                }
            }
            Err(err) => {
                let mut stderr = io::stderr().lock();
                let _ = writeln!(stderr, "error: failed to generate dev cert: {err}");
                return ExitCode::FAILURE;
            }
        }
    }

    if store.is_empty() {
        let mut stderr = io::stderr().lock();
        let _ = writeln!(
            stderr,
            "error: no certificates loaded into keyd (pass --cert/--key, --config, or --dev-tls)"
        );
        return ExitCode::FAILURE;
    }

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(err) => {
            let mut stderr = io::stderr().lock();
            let _ = writeln!(stderr, "error: failed to build Tokio runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    let allow_tls12 = args.allow_tls12;
    let unix_peer_policy = if let Some(peer_user) = &args.allow_peer_user {
        match resolve_unix_user_uid(peer_user) {
            Ok(peer_uid) => KeydUnixPeerPolicy::SameUidOrPeerUid(peer_uid),
            Err(err) => {
                let mut stderr = io::stderr().lock();
                let _ = writeln!(
                    stderr,
                    "error: invalid --allow-peer-user '{peer_user}': {err}"
                );
                return ExitCode::FAILURE;
            }
        }
    } else if args.allow_group_peers {
        warn!("--allow-group-peers is deprecated; prefer --allow-peer-user <worker-user>");
        KeydUnixPeerPolicy::SameUidOrGroup
    } else {
        KeydUnixPeerPolicy::SameUidOnly
    };
    rt.block_on(async move {
        let start_res = KeydServer::start_with_options(
            endpoint,
            store,
            allow_tls12,
            explicit_secret,
            unix_peer_policy,
        )
        .await;

        let running = match start_res {
            Ok(r) => r,
            Err(err) => {
                error!(error = %err, "failed to start miraserve-keyd");
                let mut stderr = io::stderr().lock();
                let _ = writeln!(stderr, "error: {err}");
                return ExitCode::FAILURE;
            }
        };

        info!(
            endpoint = %running.endpoint().to_socket_string(),
            allow_tls12,
            authenticated = running.auth_secret().is_some(),
            "miraserve-keyd ready; awaiting worker signing IPC"
        );

        wait_for_shutdown_signal().await;
        info!(
            signatures_served = running.signatures_served(),
            "shutting down miraserve-keyd"
        );
        running.shutdown().await;
        ExitCode::SUCCESS
    })
}

// ---------------------------------------------------------------------------
// Shared enforce loader (used by daemon `enforce` and offline preflight)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SlotOrigin {
    Config,
    Cli,
    EphemeralDev,
}

impl SlotOrigin {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Config => "config",
            Self::Cli => "cli",
            Self::EphemeralDev => "ephemeral_dev",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DefaultRule {
    AlwaysTrue,
    IfStoreEmpty,
}

#[derive(Debug, Clone)]
struct FileSlotCandidate {
    slot: String,
    origin: SlotOrigin,
    hosts: Vec<String>,
    default_rule: DefaultRule,
    cert: PathBuf,
    key: PathBuf,
    allow_tls12: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct EnforcedSlotReport {
    pub(crate) slot: String,
    pub(crate) origin: SlotOrigin,
    pub(crate) profile: Option<StorageProfile>,
    pub(crate) checks_completed: Vec<&'static str>,
    pub(crate) not_checked_on_this_platform: &'static [&'static str],
    pub(crate) passed: bool,
    pub(crate) reason: Option<KeyStorageReason>,
}

pub(crate) struct EnforcedLoadOutcome {
    pub(crate) report: ProcessIdentityReport,
    pub(crate) global_error: Option<KeyStorageReason>,
    pub(crate) slots: Vec<EnforcedSlotReport>,
}

fn global_outcome(report: ProcessIdentityReport, reason: KeyStorageReason) -> EnforcedLoadOutcome {
    EnforcedLoadOutcome {
        report,
        global_error: Some(reason),
        slots: Vec::new(),
    }
}

/// Executes the shared enforced startup/preflight loader pipeline in fixed precedence order.
/// Preflight returns before starting the configured keyd endpoint.
fn execute_enforced_pipeline(
    args: &KeydArgs,
    stop_on_first_slot_failure: bool,
    start_daemon: bool,
    on_finished: impl FnOnce(EnforcedLoadOutcome) -> ExitCode,
) -> ExitCode {
    execute_enforced_pipeline_with_hooks(
        args,
        stop_on_first_slot_failure,
        start_daemon,
        check_enforce_platform_and_euid,
        |store, cand, is_default, ctx| {
            store.load_pem_pair_enforced_with_policy(
                cand.slot,
                cand.hosts,
                is_default,
                &cand.cert,
                &cand.key,
                cand.allow_tls12,
                ctx,
            )
        },
        || {},
        on_finished,
    )
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
fn execute_enforced_pipeline_with_hooks(
    args: &KeydArgs,
    stop_on_first_slot_failure: bool,
    start_daemon: bool,
    platform_euid_check: impl FnOnce() -> Result<
        EarlyProcessIdentity,
        (KeyStorageReason, ProcessIdentityReport),
    >,
    mut load_pair: impl FnMut(
        &mut KeydKeyStore,
        FileSlotCandidate,
        bool,
        &KeyStorageProcessContext,
    ) -> Result<EnforcedSlotOutcome, EnforcedSlotFailure>,
    mut on_before_bind: impl FnMut(),
    on_finished: impl FnOnce(EnforcedLoadOutcome) -> ExitCode,
) -> ExitCode {
    // Steps 1-2: platform gate and EUID 0 check BEFORE endpoint, auth, config, user, or key opens.
    let early: EarlyProcessIdentity = match platform_euid_check() {
        Ok(e) => e,
        Err((reason, report)) => return on_finished(global_outcome(report, reason)),
    };
    let mut report = early.to_partial_report();

    // Step 3: global input validation (endpoint, auth secret, config, peer user, CLI pair completeness).
    let Ok(endpoint) = KeydEndpoint::parse(&args.socket) else {
        return on_finished(global_outcome(report, KeyStorageReason::EndpointInvalid));
    };
    if matches!(endpoint, KeydEndpoint::LoopbackTcp(_)) {
        report.socket_policy = Some(SocketPolicyReport::LoopbackTcp);
    }

    let explicit_secret = match &args.auth_secret_file {
        Some(path) => match load_keyd_auth_secret_file(path) {
            Ok(secret) => Some(secret),
            Err(_) => {
                return on_finished(global_outcome(report, KeyStorageReason::AuthSecretInvalid));
            }
        },
        None => match load_keyd_auth_secret_from_env() {
            Ok(secret) => secret,
            Err(_) => {
                return on_finished(global_outcome(report, KeyStorageReason::AuthSecretInvalid));
            }
        },
    };

    if matches!(endpoint, KeydEndpoint::LoopbackTcp(_)) && explicit_secret.is_none() {
        return on_finished(global_outcome(report, KeyStorageReason::AuthSecretRequired));
    }

    let mut file_candidates: Vec<FileSlotCandidate> = Vec::new();
    let mut configured_sandbox_user: Option<String> = None;

    if let Some(cfg_path) = &args.config {
        let Ok((cfg, _report)) = load_file(cfg_path) else {
            return on_finished(global_outcome(report, KeyStorageReason::ConfigLoadFailed));
        };
        configured_sandbox_user.clone_from(&cfg.server.sandbox.user);
        if let Some(cfg_sock) = &cfg.server.tls.keyd_socket
            && cfg_sock != &args.socket
        {
            let cli_socket = crate::check::sanitize_control_chars(&args.socket);
            let config_keyd_socket = crate::check::sanitize_control_chars(cfg_sock);
            warn!(
                cli_socket = %cli_socket,
                config_keyd_socket = %config_keyd_socket,
                "CLI --socket differs from config server.tls.keyd-socket"
            );
        }
        let server_allow_tls12 = args.allow_tls12 || cfg.server.tls.min_version == TlsVersion::V1_2;
        if let (Some(cert), Some(key)) = (&cfg.server.tls.cert, &cfg.server.tls.key) {
            file_candidates.push(FileSlotCandidate {
                slot: "server-default".to_owned(),
                origin: SlotOrigin::Config,
                hosts: Vec::new(),
                default_rule: DefaultRule::AlwaysTrue,
                cert: PathBuf::from(cert),
                key: PathBuf::from(key),
                allow_tls12: server_allow_tls12,
            });
        }
        for (idx, site) in cfg.sites.iter().enumerate() {
            if let Some(stls) = &site.tls
                && let (Some(cert), Some(key)) = (&stls.cert, &stls.key)
            {
                file_candidates.push(FileSlotCandidate {
                    slot: format!("site-{idx}"),
                    origin: SlotOrigin::Config,
                    hosts: site.hosts.clone(),
                    default_rule: DefaultRule::IfStoreEmpty,
                    cert: PathBuf::from(cert),
                    key: PathBuf::from(key),
                    allow_tls12: args.allow_tls12 || stls.compat_tls_1_2,
                });
            }
        }
    }

    let mut allow_peer_user_uid: Option<u32> = None;
    let unix_peer_policy = if let Some(peer_user) = &args.allow_peer_user {
        match resolve_unix_user_uid(peer_user) {
            Ok(peer_uid) => {
                allow_peer_user_uid = Some(peer_uid);
                KeydUnixPeerPolicy::SameUidOrPeerUid(peer_uid)
            }
            Err(_) => {
                return on_finished(global_outcome(
                    report,
                    KeyStorageReason::AllowPeerUserInvalid,
                ));
            }
        }
    } else if args.allow_group_peers {
        warn!("--allow-group-peers is deprecated; prefer --allow-peer-user <worker-user>");
        KeydUnixPeerPolicy::SameUidOrGroup
    } else {
        KeydUnixPeerPolicy::SameUidOnly
    };
    report.allow_peer_user_uid = allow_peer_user_uid;
    report.socket_policy = Some(SocketPolicyReport::from_endpoint_and_policy(
        &endpoint,
        unix_peer_policy,
    ));

    match (&args.cert, &args.key) {
        (Some(cert), Some(key)) => {
            file_candidates.push(FileSlotCandidate {
                slot: "cli-default".to_owned(),
                origin: SlotOrigin::Cli,
                hosts: args.hosts.clone(),
                default_rule: DefaultRule::AlwaysTrue,
                cert: cert.clone(),
                key: key.clone(),
                allow_tls12: args.allow_tls12,
            });
        }
        (Some(_), None) | (None, Some(_)) => {
            return on_finished(global_outcome(
                report,
                KeyStorageReason::CertKeyPairIncomplete,
            ));
        }
        (None, None) => {}
    }

    // Steps 4-6: worker UID comparison and Linux UID map / overflow UID checks before slot loading.
    let ctx: KeyStorageProcessContext = match finish_keyd_process_identity(
        &early,
        &endpoint,
        unix_peer_policy,
        allow_peer_user_uid,
        configured_sandbox_user.as_deref(),
    ) {
        Ok(c) => c,
        Err((reason, full_report)) => return on_finished(global_outcome(full_report, reason)),
    };

    let mut store = KeydKeyStore::new();
    let mut slots: Vec<EnforcedSlotReport> = Vec::new();

    if file_candidates.is_empty() {
        if args.dev_tls {
            let provider = build_crypto_provider(true);
            let hosts = if args.hosts.is_empty() {
                vec!["localhost".to_owned()]
            } else {
                args.hosts.clone()
            };
            match generate_dev_certificate(&hosts, &provider) {
                Ok((ck, _pem)) => {
                    match store.insert_certified_key_with_policy(
                        "dev-default",
                        hosts,
                        true,
                        ck,
                        args.allow_tls12,
                    ) {
                        Ok(()) => {
                            slots.push(EnforcedSlotReport {
                                slot: "dev-default".to_owned(),
                                origin: SlotOrigin::EphemeralDev,
                                profile: None,
                                checks_completed: Vec::new(),
                                not_checked_on_this_platform: &[],
                                passed: true,
                                reason: None,
                            });
                        }
                        Err(_) => {
                            slots.push(EnforcedSlotReport {
                                slot: "dev-default".to_owned(),
                                origin: SlotOrigin::EphemeralDev,
                                profile: None,
                                checks_completed: Vec::new(),
                                not_checked_on_this_platform: &[],
                                passed: false,
                                reason: Some(KeyStorageReason::KeyNoSupportedSchemes),
                            });
                        }
                    }
                }
                Err(_) => {
                    return on_finished(global_outcome(
                        ctx.report,
                        KeyStorageReason::DevCertGenerationFailed,
                    ));
                }
            }
        } else {
            return on_finished(global_outcome(
                ctx.report,
                KeyStorageReason::NoCertificatesConfigured,
            ));
        }
    } else {
        for cand in file_candidates {
            let is_default = match cand.default_rule {
                DefaultRule::AlwaysTrue => true,
                DefaultRule::IfStoreEmpty => store.is_empty(),
            };
            let slot_name = cand.slot.clone();
            let slot_origin = cand.origin;
            match load_pair(&mut store, cand, is_default, &ctx) {
                Ok(EnforcedSlotOutcome {
                    profile,
                    checks_completed,
                    not_checked_on_this_platform,
                }) => {
                    slots.push(EnforcedSlotReport {
                        slot: slot_name,
                        origin: slot_origin,
                        profile: Some(profile),
                        checks_completed,
                        not_checked_on_this_platform,
                        passed: true,
                        reason: None,
                    });
                }
                Err(EnforcedSlotFailure {
                    reason,
                    profile,
                    checks_completed,
                    not_checked_on_this_platform,
                }) => {
                    slots.push(EnforcedSlotReport {
                        slot: slot_name,
                        origin: slot_origin,
                        profile,
                        checks_completed,
                        not_checked_on_this_platform,
                        passed: false,
                        reason: Some(reason),
                    });
                    if stop_on_first_slot_failure {
                        break;
                    }
                }
            }
        }
    }

    let all_passed = !slots.is_empty() && slots.iter().all(|s| s.passed);
    if !start_daemon || !all_passed {
        return on_finished(EnforcedLoadOutcome {
            report: ctx.report,
            global_error: None,
            slots,
        });
    }

    on_before_bind();

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(err) => {
            let err_sanitized = crate::check::sanitize_control_chars(&err.to_string());
            let mut stderr = io::stderr().lock();
            let _ = writeln!(
                stderr,
                "error: failed to build Tokio runtime: {err_sanitized}"
            );
            return ExitCode::FAILURE;
        }
    };

    let allow_tls12 = args.allow_tls12;
    let slot_count = slots.len();
    let socket_policy_str = ctx.report.socket_policy.map_or("unknown", |p| p.as_str());
    let worker_cmp_str = ctx
        .report
        .worker_uid_comparison
        .map_or("not_known", |w| w.as_str());
    let log_format = args.log_format;

    #[cfg(unix)]
    let unix_socket_display = match &endpoint {
        KeydEndpoint::Unix(p) => Some(crate::check::sanitize_control_chars(
            &p.display().to_string(),
        )),
        KeydEndpoint::LoopbackTcp(_) => None,
    };
    #[cfg(not(unix))]
    let unix_socket_display: Option<String> = None;

    rt.block_on(async move {
        let start_res = KeydServer::start_with_options_and_socket_display(
            endpoint,
            store,
            allow_tls12,
            explicit_secret,
            unix_peer_policy,
            unix_socket_display,
        )
        .await;

        let running = match start_res {
            Ok(r) => r,
            Err(err) => {
                let err_sanitized = crate::check::sanitize_control_chars(&err.to_string());
                error!(error = %err_sanitized, "failed to start miraserve-keyd");
                let mut stderr = io::stderr().lock();
                let _ = writeln!(stderr, "error: {err_sanitized}");
                return ExitCode::FAILURE;
            }
        };

        {
            let mut stderr = io::stderr().lock();
            write_enforce_summary(
                &mut stderr,
                log_format,
                socket_policy_str,
                worker_cmp_str,
                slot_count,
            );
            let _ = stderr.flush();
        }

        let endpoint_sanitized =
            crate::check::sanitize_control_chars(&running.endpoint().to_socket_string());
        info!(
            endpoint = %endpoint_sanitized,
            allow_tls12,
            authenticated = running.auth_secret().is_some(),
            "miraserve-keyd ready; awaiting worker signing IPC"
        );

        wait_for_shutdown_signal().await;
        info!(
            signatures_served = running.signatures_served(),
            "shutting down miraserve-keyd"
        );
        running.shutdown().await;
        ExitCode::SUCCESS
    })
}

fn run_check_storage(args: &KeydArgs) -> ExitCode {
    let os = current_target_os();
    let format = args.format.unwrap_or_default();
    let cwd = std::env::current_dir()
        .ok()
        .map(|p| crate::check::sanitize_control_chars(&p.to_string_lossy()));

    execute_enforced_pipeline(args, false, false, |outcome| {
        let passed = outcome.global_error.is_none()
            && !outcome.slots.is_empty()
            && outcome.slots.iter().all(|s| s.passed);
        if let Err(err) = write_check_storage_report_to_stdout(format, &outcome, cwd.as_deref(), os)
        {
            let err_sanitized = crate::check::sanitize_control_chars(&err.to_string());
            let mut stderr = io::stderr().lock();
            let _ = writeln!(
                stderr,
                "error: failed to write --check-storage report: {err_sanitized}"
            );
            return ExitCode::FAILURE;
        }
        if passed {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        }
    })
}

fn write_check_storage_report_to_stdout(
    format: CheckStorageFormat,
    outcome: &EnforcedLoadOutcome,
    cwd: Option<&str>,
    os: TargetOs,
) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::fd::AsFd as _;

        let stdout = io::stdout().lock();
        let dup_fd = stdout.as_fd().try_clone_to_owned()?;
        let mut out = std::fs::File::from(dup_fd);
        write_check_storage_report(&mut out, format, outcome, cwd, os)
    }
    #[cfg(not(unix))]
    {
        let mut stdout = io::stdout().lock();
        write_check_storage_report(&mut stdout, format, outcome, cwd, os)
    }
}

#[allow(clippy::too_many_lines)]
fn write_check_storage_report<W: io::Write>(
    out: &mut W,
    format: CheckStorageFormat,
    outcome: &EnforcedLoadOutcome,
    cwd: Option<&str>,
    os: TargetOs,
) -> io::Result<()> {
    let passed = outcome.global_error.is_none()
        && !outcome.slots.is_empty()
        && outcome.slots.iter().all(|s| s.passed);
    let platform_not_checked = not_checked_on_os(os);
    let sanitized_cwd = cwd.map(crate::check::sanitize_control_chars);

    match format {
        CheckStorageFormat::Text => {
            let r = &outcome.report;
            let user_id_str = r.euid.map_or_else(|| "none".to_owned(), |v| v.to_string());
            let group_id_str = r.egid.map_or_else(|| "none".to_owned(), |v| v.to_string());
            let groups_s = r.groups.as_ref().map_or_else(
                || "none".to_owned(),
                |g| {
                    let inner: Vec<String> = g.iter().map(u32::to_string).collect();
                    format!("[{}]", inner.join(","))
                },
            );
            let cwd_s = sanitized_cwd.as_deref().unwrap_or("none");
            let sp_s = r.socket_policy.map_or("none", |p| p.as_str());
            let apu_s = r
                .allow_peer_user_uid
                .map_or_else(|| "none".to_owned(), |v| v.to_string());
            let sandbox_status_str = r.sandbox_user_status.map_or("none", |s| s.as_str());
            let sandbox_uid_str = r
                .sandbox_user_uid
                .map_or_else(|| "none".to_owned(), |v| v.to_string());
            let dis_s = r
                .sources_disagree
                .map_or("none", |b| if b { "true" } else { "false" });
            let wuc_s = r.worker_uid_comparison.map_or("none", |w| w.as_str());

            writeln!(
                out,
                "environment: euid={user_id_str} egid={group_id_str} groups={groups_s} cwd={cwd_s} \
                 socket_policy={sp_s} allow_peer_user_uid={apu_s} \
                 sandbox_user_status={sandbox_status_str} sandbox_user_uid={sandbox_uid_str} \
                 sources_disagree={dis_s} worker_uid_comparison={wuc_s}"
            )?;
            writeln!(out, "note: {PREFLIGHT_ENV_NOTE}")?;

            if let Some(reason) = outcome.global_error {
                writeln!(
                    out,
                    "global_error: reason={} action=\"{}\"",
                    reason.code(),
                    reason.operator_action(os)
                )?;
                out.flush()?;
                return Ok(());
            }

            for slot in &outcome.slots {
                let profile_s = slot.profile.map_or("none", StorageProfile::as_str);
                let checks_s = if slot.checks_completed.is_empty() {
                    "none".to_owned()
                } else {
                    slot.checks_completed.join(",")
                };
                if slot.passed {
                    let not_chk_s = if slot.not_checked_on_this_platform.is_empty() {
                        "none".to_owned()
                    } else {
                        slot.not_checked_on_this_platform.join(",")
                    };
                    writeln!(
                        out,
                        "slot {}: OK origin={} profile={profile_s} checks_completed={checks_s} not_checked_on_this_platform={not_chk_s}",
                        slot.slot,
                        slot.origin.as_str(),
                    )?;
                } else {
                    let reason = slot
                        .reason
                        .unwrap_or(KeyStorageReason::NoCertificatesConfigured);
                    writeln!(
                        out,
                        "slot {}: FAIL origin={} profile={profile_s} checks_completed={checks_s} reason={} action=\"{}\"",
                        slot.slot,
                        slot.origin.as_str(),
                        reason.code(),
                        reason.operator_action(os),
                    )?;
                }
            }
        }
        CheckStorageFormat::Json => {
            let r = &outcome.report;
            let global_err_json = outcome.global_error.map(|reason| {
                serde_json::json!({
                    "reason": reason.code(),
                    "action": reason.operator_action(os),
                })
            });
            let keys_json: Vec<serde_json::Value> = if outcome.global_error.is_some() {
                Vec::new()
            } else {
                outcome
                    .slots
                    .iter()
                    .map(|slot| {
                        serde_json::json!({
                            "slot": slot.slot,
                            "origin": slot.origin.as_str(),
                            "profile": slot.profile.map(StorageProfile::as_str),
                            "checks_completed": slot.checks_completed,
                            "not_checked_on_this_platform": slot.not_checked_on_this_platform,
                            "passed": slot.passed,
                            "reason": slot.reason.map(KeyStorageReason::code),
                            "action": slot.reason.map(|reason| reason.operator_action(os)),
                        })
                    })
                    .collect()
            };
            let report_json = serde_json::json!({
                "passed": passed,
                "mode": "enforce",
                "environment": {
                    "euid": r.euid,
                    "egid": r.egid,
                    "groups": r.groups,
                    "cwd": sanitized_cwd,
                    "socket_policy": r.socket_policy.map(miraserve_tls::SocketPolicyReport::as_str),
                    "allow_peer_user_uid": r.allow_peer_user_uid,
                    "sandbox_user_status": r.sandbox_user_status.map(miraserve_tls::SandboxUserStatus::as_str),
                    "sandbox_user_uid": r.sandbox_user_uid,
                    "sources_disagree": r.sources_disagree,
                    "worker_uid_comparison": r.worker_uid_comparison.map(miraserve_tls::WorkerUidComparison::as_str),
                    "note": PREFLIGHT_ENV_NOTE,
                },
                "global_error": global_err_json,
                "not_checked_on_this_platform": platform_not_checked,
                "keys": keys_json,
            });
            let pretty = serde_json::to_string_pretty(&report_json).map_err(io::Error::other)?;
            writeln!(out, "{pretty}")?;
        }
    }

    out.flush()
}

fn run_keyd_enforce(args: &KeydArgs) -> ExitCode {
    let os = current_target_os();
    let log_format = args.log_format;
    execute_enforced_pipeline(args, true, true, |outcome| {
        let mut stderr = io::stderr().lock();
        if let Some(reason) = outcome.global_error {
            write_enforce_refusal(&mut stderr, log_format, None, reason, os);
            return ExitCode::FAILURE;
        }
        if let Some(failed) = outcome.slots.iter().find(|s| !s.passed) {
            let reason = failed
                .reason
                .unwrap_or(KeyStorageReason::NoCertificatesConfigured);
            write_enforce_refusal(
                &mut stderr,
                log_format,
                Some(failed.slot.as_str()),
                reason,
                os,
            );
            return ExitCode::FAILURE;
        }
        write_enforce_refusal(
            &mut stderr,
            log_format,
            None,
            KeyStorageReason::NoCertificatesConfigured,
            os,
        );
        ExitCode::FAILURE
    })
}

// ---------------------------------------------------------------------------
// Enforce-mode key-storage record rendering (`--log-format text|json`, stderr only)
// ---------------------------------------------------------------------------

fn write_enforce_refusal<W: io::Write>(
    sink: &mut W,
    format: KeydLogFormat,
    slot: Option<&str>,
    reason: KeyStorageReason,
    os: miraserve_tls::TargetOs,
) {
    let code = reason.code();
    let action = reason.operator_action(os);
    match format {
        KeydLogFormat::Text => match slot {
            Some(s) => {
                let _ = writeln!(
                    sink,
                    "error: keyd enforce failed for slot '{s}' (reason={code}): {action}"
                );
            }
            None => {
                let _ = writeln!(sink, "error: keyd enforce failed (reason={code}): {action}");
            }
        },
        KeydLogFormat::Json => {
            let record = serde_json::json!({
                "ts": format_utc_timestamp_now(),
                "level": "ERROR",
                "event": "key_storage_refused",
                "slot": slot,
                "mode": "enforce",
                "reason": code,
                "action": action,
            });
            if let Ok(line) = serde_json::to_string(&record) {
                let _ = writeln!(sink, "{line}");
            }
        }
    }
}

fn write_enforce_summary<W: io::Write>(
    sink: &mut W,
    format: KeydLogFormat,
    socket_policy: &str,
    worker_uid_comparison: &str,
    slots: usize,
) {
    match format {
        KeydLogFormat::Text => {
            let _ = writeln!(
                sink,
                "INFO key_storage_enforced mode=\"enforce\" socket_policy=\"{socket_policy}\" worker_uid_comparison=\"{worker_uid_comparison}\" slots={slots}"
            );
        }
        KeydLogFormat::Json => {
            let record = serde_json::json!({
                "ts": format_utc_timestamp_now(),
                "level": "INFO",
                "event": "key_storage_enforced",
                "mode": "enforce",
                "socket_policy": socket_policy,
                "worker_uid_comparison": worker_uid_comparison,
                "slots": slots,
            });
            if let Ok(line) = serde_json::to_string(&record) {
                let _ = writeln!(sink, "{line}");
            }
        }
    }
}

/// Formats the current UTC system clock as RFC 3339 `YYYY-MM-DDTHH:MM:SS.ffffffZ`.
fn format_utc_timestamp_now() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let total_secs = dur.as_secs();
    let micros = dur.subsec_micros();
    let days = i64::try_from(total_secs / 86_400).unwrap_or(0);
    let rem = total_secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{micros:06}Z")
}

/// Converts days since 1970-01-01 to proleptic Gregorian `(year, month, day)`.
const fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    #[allow(clippy::cast_sign_loss)]
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    #[allow(clippy::cast_possible_wrap)]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    #[allow(clippy::cast_possible_truncation)]
    (year, m as u32, d as u32)
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};

        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("miraserve-keyd received SIGINT");
            }
            () = async {
                if let Some(s) = sigterm.as_mut() {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                info!("miraserve-keyd received SIGTERM");
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FailingWriter;

    impl io::Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
        }
    }

    struct FlushFailingWriter(Vec<u8>);

    impl io::Write for FlushFailingWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "flush failed"))
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    struct PrivateTestDir {
        path: PathBuf,
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    impl PrivateTestDir {
        fn new(tag: &str) -> Result<Self, Box<dyn std::error::Error>> {
            use std::os::unix::fs::DirBuilderExt as _;
            use std::sync::atomic::{AtomicU64, Ordering};

            static SEQ: AtomicU64 = AtomicU64::new(0);
            let base = std::env::temp_dir();
            let pid = std::process::id();
            loop {
                let mut raw = [0_u8; 16];
                rustls::crypto::aws_lc_rs::default_provider()
                    .secure_random
                    .fill(&mut raw)
                    .map_err(|_| "CSPRNG fill failed")?;
                let mut hex = String::with_capacity(32);
                for b in raw {
                    use std::fmt::Write as _;
                    let _ = write!(hex, "{b:02x}");
                }
                let n = SEQ.fetch_add(1, Ordering::Relaxed);
                let path = base.join(format!("ms-keyd-unit-{tag}-{pid}-{n}-{hex}"));
                let mut builder = std::fs::DirBuilder::new();
                builder.mode(0o700);
                match builder.create(&path) {
                    Ok(()) => return Ok(Self { path }),
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(e) => return Err(e.into()),
                }
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    impl Drop for PrivateTestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn enforce_refusal_and_summary_render_consistently_in_text_and_json()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut t_global = Vec::new();
        write_enforce_refusal(
            &mut t_global,
            KeydLogFormat::Text,
            None,
            KeyStorageReason::RunningAsRoot,
            miraserve_tls::TargetOs::Linux,
        );
        assert_eq!(
            String::from_utf8(t_global)?,
            "error: keyd enforce failed (reason=running_as_root): Run miraserve keyd under a dedicated non-root account (docs/DEPLOYMENT.md section 2.3).\n"
        );

        let mut t_slot = Vec::new();
        write_enforce_refusal(
            &mut t_slot,
            KeydLogFormat::Text,
            Some("site-0"),
            KeyStorageReason::KeyFileModeInvalid,
            miraserve_tls::TargetOs::Linux,
        );
        assert_eq!(
            String::from_utf8(t_slot)?,
            "error: keyd enforce failed for slot 'site-0' (reason=key_file_mode_invalid): Store each signing key as a regular file owned by the keyd account with mode 0400 or 0600 without symbolic links (docs/DEPLOYMENT.md section 2.3).\n"
        );

        let mut j_slot = Vec::new();
        write_enforce_refusal(
            &mut j_slot,
            KeydLogFormat::Json,
            Some("site-0"),
            KeyStorageReason::KeyFileModeInvalid,
            miraserve_tls::TargetOs::Linux,
        );
        let jv: serde_json::Value = serde_json::from_slice(&j_slot)?;
        assert_eq!(
            jv.get("event").and_then(|v| v.as_str()),
            Some("key_storage_refused")
        );
        assert_eq!(jv.get("slot").and_then(|v| v.as_str()), Some("site-0"));
        assert_eq!(
            jv.get("reason").and_then(|v| v.as_str()),
            Some("key_file_mode_invalid")
        );

        let mut j_sum = Vec::new();
        write_enforce_summary(
            &mut j_sum,
            KeydLogFormat::Json,
            "unix_same_uid_only",
            "not_known",
            2,
        );
        let sv: serde_json::Value = serde_json::from_slice(&j_sum)?;
        assert_eq!(
            sv.get("event").and_then(|v| v.as_str()),
            Some("key_storage_enforced")
        );
        assert_eq!(sv.get("slots").and_then(serde_json::Value::as_u64), Some(2));
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn check_storage_report_renders_text_and_json_for_mixed_global_and_windows()
    -> Result<(), Box<dyn std::error::Error>> {
        use miraserve_tls::{SandboxUserStatus, WorkerUidComparison};

        // Mixed pass/fail + mixed profiles (LinuxFull + LinuxOverlayAncestor)
        let mixed = EnforcedLoadOutcome {
            report: ProcessIdentityReport {
                euid: Some(998),
                egid: Some(998),
                groups: Some(vec![997, 998]),
                socket_policy: Some(SocketPolicyReport::UnixSameUidOrPeerUid),
                allow_peer_user_uid: Some(997),
                sandbox_user_status: Some(SandboxUserStatus::Resolved),
                sandbox_user_uid: Some(997),
                sources_disagree: Some(false),
                worker_uid_comparison: Some(WorkerUidComparison::ConfiguredUidDiffersFromKeyd),
            },
            global_error: None,
            slots: vec![
                EnforcedSlotReport {
                    slot: "server-default".to_owned(),
                    origin: SlotOrigin::Config,
                    profile: Some(StorageProfile::LinuxFull),
                    checks_completed: vec!["no_follow_walk", "scheme_policy"],
                    not_checked_on_this_platform: &[],
                    passed: true,
                    reason: None,
                },
                EnforcedSlotReport {
                    slot: "site-0".to_owned(),
                    origin: SlotOrigin::Config,
                    profile: Some(StorageProfile::LinuxOverlayAncestor),
                    checks_completed: vec!["no_follow_walk", "ancestor_overlay_mount_id"],
                    not_checked_on_this_platform: &[],
                    passed: true,
                    reason: None,
                },
                EnforcedSlotReport {
                    slot: "site-1".to_owned(),
                    origin: SlotOrigin::Config,
                    profile: None,
                    checks_completed: vec!["no_follow_walk", "key_regular_file"],
                    not_checked_on_this_platform: &[],
                    passed: false,
                    reason: Some(KeyStorageReason::KeyFileModeInvalid),
                },
            ],
        };
        let mut text_out = Vec::new();
        write_check_storage_report(
            &mut text_out,
            CheckStorageFormat::Text,
            &mixed,
            Some("/"),
            TargetOs::Linux,
        )?;
        let text = String::from_utf8(text_out)?;
        assert!(text.contains("environment: euid=998 egid=998 groups=[997,998] cwd=/ socket_policy=unix_same_uid_or_peer_uid allow_peer_user_uid=997 sandbox_user_status=resolved sandbox_user_uid=997 sources_disagree=false worker_uid_comparison=configured_uid_differs_from_keyd\n"));
        assert!(text.contains(&format!("note: {PREFLIGHT_ENV_NOTE}\n")));
        assert!(text.contains("slot server-default: OK origin=config profile=linux_full checks_completed=no_follow_walk,scheme_policy not_checked_on_this_platform=none\n"));
        assert!(text.contains("slot site-0: OK origin=config profile=linux_overlay_ancestor "));
        assert!(text.contains("slot site-1: FAIL origin=config profile=none checks_completed=no_follow_walk,key_regular_file reason=key_file_mode_invalid "));

        let mut json_out = Vec::new();
        write_check_storage_report(
            &mut json_out,
            CheckStorageFormat::Json,
            &mixed,
            Some("/"),
            TargetOs::Linux,
        )?;
        let jv: serde_json::Value = serde_json::from_slice(&json_out)?;
        assert_eq!(
            jv.get("passed").and_then(serde_json::Value::as_bool),
            Some(false)
        );
        assert!(
            jv.get("global_error")
                .is_some_and(serde_json::Value::is_null)
        );
        assert_eq!(
            jv.get("keys")
                .and_then(serde_json::Value::as_array)
                .map(Vec::len),
            Some(3)
        );

        // Write and flush errors propagate for both text and JSON rendering
        for fmt in [CheckStorageFormat::Text, CheckStorageFormat::Json] {
            let mut fail_w = FailingWriter;
            assert!(
                write_check_storage_report(&mut fail_w, fmt, &mixed, Some("/"), TargetOs::Linux)
                    .is_err()
            );
            let mut fail_f = FlushFailingWriter(Vec::new());
            assert!(
                write_check_storage_report(&mut fail_f, fmt, &mixed, Some("/"), TargetOs::Linux)
                    .is_err()
            );
        }

        // Windows global error: null Unix identity fields, exact action, keys=[], fixed note present
        let win_err = EnforcedLoadOutcome {
            report: ProcessIdentityReport::default(),
            global_error: Some(KeyStorageReason::PlatformEnforceUnavailable),
            slots: Vec::new(),
        };
        let mut win_json = Vec::new();
        write_check_storage_report(
            &mut win_json,
            CheckStorageFormat::Json,
            &win_err,
            Some("C:\\miraserve"),
            TargetOs::Windows,
        )?;
        let wv: serde_json::Value = serde_json::from_slice(&win_json)?;
        assert_eq!(
            wv.get("passed").and_then(serde_json::Value::as_bool),
            Some(false)
        );
        assert!(
            wv.pointer("/environment/euid")
                .is_some_and(serde_json::Value::is_null)
        );
        assert_eq!(
            wv.pointer("/environment/note")
                .and_then(serde_json::Value::as_str),
            Some(PREFLIGHT_ENV_NOTE)
        );
        assert_eq!(
            wv.pointer("/global_error/reason")
                .and_then(serde_json::Value::as_str),
            Some("platform_enforce_unavailable")
        );
        assert_eq!(
            wv.pointer("/global_error/action")
                .and_then(serde_json::Value::as_str),
            Some(
                "Use compat mode on this platform. Verify key permissions, ACLs, owner SIDs, and account separation separately."
            )
        );
        assert_eq!(
            wv.get("keys")
                .and_then(serde_json::Value::as_array)
                .map(Vec::len),
            Some(0)
        );
        assert_eq!(
            wv.get("not_checked_on_this_platform")
                .and_then(serde_json::Value::as_array)
                .map(Vec::len),
            Some(4)
        );

        // Flush failure also propagates on global_error early return in text mode
        let mut win_flush_fail = FlushFailingWriter(Vec::new());
        assert!(
            write_check_storage_report(
                &mut win_flush_fail,
                CheckStorageFormat::Text,
                &win_err,
                None,
                TargetOs::Windows,
            )
            .is_err()
        );

        // Unsupported non-Windows OS uses non-SID fixed action
        let mut other_text = Vec::new();
        write_check_storage_report(
            &mut other_text,
            CheckStorageFormat::Text,
            &win_err,
            None,
            TargetOs::Other,
        )?;
        assert!(
            String::from_utf8(other_text)?
                .contains("global_error: reason=platform_enforce_unavailable action=\"Use compat mode on this platform.\"")
        );
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn enforced_pipeline_identity_precedence_and_loader_dispatch()
    -> Result<(), Box<dyn std::error::Error>> {
        use miraserve_tls::{SandboxUserStatus, WorkerUidComparison};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let base_args = || KeydArgs {
            socket: "/tmp/miraserve-hook-test.sock".to_owned(),
            config: None,
            cert: Some(PathBuf::from("/nonexistent/cert.pem")),
            key: Some(PathBuf::from("/nonexistent/key.pem")),
            hosts: Vec::new(),
            dev_tls: false,
            allow_tls12: false,
            auth_secret_file: None,
            allow_peer_user: None,
            allow_group_peers: false,
            log_level: "info".to_owned(),
            key_storage: Some(KeyStorageModeArg::Enforce),
            log_format: KeydLogFormat::Text,
            check_storage: true,
            format: Some(CheckStorageFormat::Json),
        };

        let run_hooked_with_mode =
            |args: &KeydArgs,
             start_daemon: bool,
             early_res: Result<EarlyProcessIdentity, (KeyStorageReason, ProcessIdentityReport)>|
             -> (EnforcedLoadOutcome, usize, usize) {
                let slot_dispatches = AtomicUsize::new(0);
                let pre_bind_dispatches = AtomicUsize::new(0);
                let mut captured: Option<EnforcedLoadOutcome> = None;
                let _ = execute_enforced_pipeline_with_hooks(
                    args,
                    start_daemon,
                    start_daemon,
                    || early_res,
                    |_store, _cand, _is_def, _ctx| {
                        slot_dispatches.fetch_add(1, Ordering::SeqCst);
                        Err(EnforcedSlotFailure {
                            reason: KeyStorageReason::KeyFileNotFound,
                            profile: None,
                            checks_completed: Vec::new(),
                            not_checked_on_this_platform: &[],
                        })
                    },
                    || {
                        let calls = pre_bind_dispatches.fetch_add(1, Ordering::SeqCst) + 1;
                        assert_eq!(calls, 0, "pre-bind hook invoked");
                    },
                    |outcome| {
                        captured = Some(outcome);
                        ExitCode::SUCCESS
                    },
                );
                (
                    captured.unwrap_or(EnforcedLoadOutcome {
                        report: ProcessIdentityReport::default(),
                        global_error: None,
                        slots: Vec::new(),
                    }),
                    slot_dispatches.load(Ordering::SeqCst),
                    pre_bind_dispatches.load(Ordering::SeqCst),
                )
            };

        let run_hooked =
            |args: &KeydArgs,
             early_res: Result<EarlyProcessIdentity, (KeyStorageReason, ProcessIdentityReport)>|
             -> (EnforcedLoadOutcome, usize, usize) {
                run_hooked_with_mode(args, false, early_res)
            };

        let self_early = EarlyProcessIdentity {
            euid: 2000,
            egid: 2000,
            groups: Some(vec![2000]),
        };

        // Platform gate refusal precedes endpoint/config evaluation and slot-loader dispatch.
        let mut bad_ep = base_args();
        bad_ep.socket = "tcp://192.0.2.1:9444".to_owned();
        let (out_plat, loads_plat, binds_plat) = run_hooked(
            &bad_ep,
            Err((
                KeyStorageReason::PlatformEnforceUnavailable,
                ProcessIdentityReport::default(),
            )),
        );
        assert_eq!(
            out_plat.global_error,
            Some(KeyStorageReason::PlatformEnforceUnavailable)
        );
        assert_eq!(out_plat.report.euid, None);
        assert_eq!(out_plat.report.socket_policy, None);
        assert_eq!(loads_plat, 0);
        assert_eq!(binds_plat, 0);

        // Root refusal precedes malformed endpoint/config parsing and slot-loader dispatch.
        let root_early = EarlyProcessIdentity {
            euid: 0,
            egid: 0,
            groups: Some(vec![0]),
        };
        let mut root_bad = base_args();
        root_bad.socket = "tcp://192.0.2.1:9444".to_owned();
        root_bad.config = Some(PathBuf::from("/nonexistent/malformed.kdl"));
        root_bad.dev_tls = true;
        let (out_root, loads_root, binds_root) = run_hooked(
            &root_bad,
            Err((
                KeyStorageReason::RunningAsRoot,
                root_early.to_partial_report(),
            )),
        );
        assert_eq!(out_root.global_error, Some(KeyStorageReason::RunningAsRoot));
        assert_eq!(out_root.report.euid, Some(0));
        assert_eq!(out_root.report.socket_policy, None);
        assert_eq!(loads_root, 0);
        assert_eq!(binds_root, 0);

        // Invalid endpoint leaves socket_policy and later fields null.
        let (out_bad_ep, loads_bad_ep, binds_bad_ep) = run_hooked(&bad_ep, Ok(self_early.clone()));
        assert_eq!(
            out_bad_ep.global_error,
            Some(KeyStorageReason::EndpointInvalid)
        );
        assert_eq!(out_bad_ep.report.euid, Some(2000));
        assert_eq!(out_bad_ep.report.socket_policy, None);
        assert_eq!(out_bad_ep.report.allow_peer_user_uid, None);
        assert_eq!(loads_bad_ep, 0);
        assert_eq!(binds_bad_ep, 0);

        // Valid loopback TCP endpoint with missing auth secret preserves socket_policy=loopback_tcp
        // and leaves later unevaluated fields null.
        let mut tcp_no_secret = base_args();
        tcp_no_secret.socket = "tcp://127.0.0.1:19444".to_owned();
        tcp_no_secret.auth_secret_file = None;
        let (out_no_sec, loads_no_sec, binds_no_sec) =
            run_hooked(&tcp_no_secret, Ok(self_early.clone()));
        assert_eq!(
            out_no_sec.global_error,
            Some(KeyStorageReason::AuthSecretRequired)
        );
        assert_eq!(out_no_sec.report.euid, Some(2000));
        assert_eq!(
            out_no_sec.report.socket_policy,
            Some(SocketPolicyReport::LoopbackTcp)
        );
        assert_eq!(out_no_sec.report.allow_peer_user_uid, None);
        assert_eq!(out_no_sec.report.sandbox_user_status, None);
        assert_eq!(out_no_sec.report.sandbox_user_uid, None);
        assert_eq!(out_no_sec.report.sources_disagree, None);
        assert_eq!(out_no_sec.report.worker_uid_comparison, None);
        assert_eq!(loads_no_sec, 0);
        assert_eq!(binds_no_sec, 0);

        // Valid explicit peer followed by incomplete CLI cert/key pair preserves resolved peer UID
        // and socket policy while leaving unevaluated sandbox/comparison fields null.
        let mut partial_cli = base_args();
        partial_cli.cert = Some(PathBuf::from("/nonexistent/cert.pem"));
        partial_cli.key = None;
        partial_cli.allow_peer_user = Some("2001".to_owned());
        let (out_partial, loads_partial, binds_partial) =
            run_hooked(&partial_cli, Ok(self_early.clone()));
        assert_eq!(
            out_partial.global_error,
            Some(KeyStorageReason::CertKeyPairIncomplete)
        );
        assert_eq!(out_partial.report.euid, Some(2000));
        assert_eq!(
            out_partial.report.socket_policy,
            Some(SocketPolicyReport::UnixSameUidOrPeerUid)
        );
        assert_eq!(out_partial.report.allow_peer_user_uid, Some(2001));
        assert_eq!(out_partial.report.sandbox_user_status, None);
        assert_eq!(out_partial.report.sandbox_user_uid, None);
        assert_eq!(out_partial.report.sources_disagree, None);
        assert_eq!(out_partial.report.worker_uid_comparison, None);
        assert_eq!(loads_partial, 0);
        assert_eq!(binds_partial, 0);

        // Equal --allow-peer-user refuses before slot-loader dispatch.
        let mut eq_peer = base_args();
        eq_peer.allow_peer_user = Some("2000".to_owned());
        let (out_eqp, loads_eqp, binds_eqp) = run_hooked(&eq_peer, Ok(self_early.clone()));
        assert_eq!(
            out_eqp.global_error,
            Some(KeyStorageReason::WorkerUidEqualsKeydUid)
        );
        assert_eq!(
            out_eqp.report.worker_uid_comparison,
            Some(WorkerUidComparison::ConfiguredUidEqualsKeyd)
        );
        assert_eq!(out_eqp.report.allow_peer_user_uid, Some(2000));
        assert_eq!(
            out_eqp.report.sandbox_user_status,
            Some(SandboxUserStatus::NotConfigured)
        );
        assert_eq!(out_eqp.report.sources_disagree, None);
        assert_eq!(loads_eqp, 0);
        assert_eq!(binds_eqp, 0);

        // Both --allow-peer-user and --allow-group-peers select peer-user precedence.
        let mut both_flags = base_args();
        both_flags.cert = None;
        both_flags.key = None;
        both_flags.dev_tls = true;
        both_flags.allow_peer_user = Some("2001".to_owned());
        both_flags.allow_group_peers = true;
        let (out_both, loads_both, binds_both) = run_hooked(&both_flags, Ok(self_early.clone()));
        assert_eq!(out_both.global_error, None);
        assert_eq!(
            out_both.report.socket_policy,
            Some(SocketPolicyReport::UnixSameUidOrPeerUid)
        );
        assert_eq!(out_both.report.allow_peer_user_uid, Some(2001));
        assert_eq!(
            out_both.report.worker_uid_comparison,
            Some(WorkerUidComparison::ConfiguredUidDiffersFromKeyd)
        );
        assert_eq!(loads_both, 0);
        assert_eq!(binds_both, 0);

        // --allow-group-peers alone reports unix_same_uid_or_group and not_known.
        let mut grp_only = base_args();
        grp_only.cert = None;
        grp_only.key = None;
        grp_only.dev_tls = true;
        grp_only.allow_group_peers = true;
        let (out_grp, loads_grp, binds_grp) = run_hooked(&grp_only, Ok(self_early.clone()));
        assert_eq!(out_grp.global_error, None);
        assert_eq!(
            out_grp.report.socket_policy,
            Some(SocketPolicyReport::UnixSameUidOrGroup)
        );
        assert_eq!(
            out_grp.report.worker_uid_comparison,
            Some(WorkerUidComparison::NotKnown)
        );
        assert_eq!(loads_grp, 0);
        assert_eq!(binds_grp, 0);

        // Empty store without --dev-tls reports no_certificates_configured with full identity report.
        let mut no_certs = base_args();
        no_certs.cert = None;
        no_certs.key = None;
        no_certs.dev_tls = false;
        let (out_empty, loads_empty, binds_empty) = run_hooked(&no_certs, Ok(self_early.clone()));
        assert_eq!(
            out_empty.global_error,
            Some(KeyStorageReason::NoCertificatesConfigured)
        );
        assert_eq!(
            out_empty.report.socket_policy,
            Some(SocketPolicyReport::UnixSameUidOnly)
        );
        assert_eq!(loads_empty, 0);
        assert_eq!(binds_empty, 0);

        // Exclusively created private temp root for config-based cases.
        let tmp_dir = PrivateTestDir::new("pipeline")?;
        let web_dir = tmp_dir.path.join("www");
        std::fs::create_dir(&web_dir)?;
        let secret_path = tmp_dir.path.join("auth.secret");
        std::fs::write(
            &secret_path,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
        )?;
        let bad_secret_path = tmp_dir.path.join("bad.secret");
        std::fs::write(&bad_secret_path, "not-a-secret\n")?;
        let bad_cfg_path = tmp_dir.path.join("bad.kdl");
        std::fs::write(&bad_cfg_path, "invalid {{{ kdl")?;

        // Bad auth secret file on TCP preserves socket_policy=loopback_tcp.
        let mut args_bad_sec = base_args();
        args_bad_sec.socket = "tcp://127.0.0.1:19455".to_owned();
        args_bad_sec.auth_secret_file = Some(bad_secret_path);
        let (out_bad_sec, loads_bad_sec, binds_bad_sec) =
            run_hooked(&args_bad_sec, Ok(self_early.clone()));
        assert_eq!(
            out_bad_sec.global_error,
            Some(KeyStorageReason::AuthSecretInvalid)
        );
        assert_eq!(
            out_bad_sec.report.socket_policy,
            Some(SocketPolicyReport::LoopbackTcp)
        );
        assert_eq!(loads_bad_sec, 0);
        assert_eq!(binds_bad_sec, 0);

        // Bad config file reports config_load_failed before peer-user evaluation.
        let mut args_bad_cfg = base_args();
        args_bad_cfg.config = Some(bad_cfg_path);
        let (out_bad_cfg, loads_bad_cfg, binds_bad_cfg) =
            run_hooked(&args_bad_cfg, Ok(self_early.clone()));
        assert_eq!(
            out_bad_cfg.global_error,
            Some(KeyStorageReason::ConfigLoadFailed)
        );
        assert_eq!(out_bad_cfg.report.socket_policy, None);
        assert_eq!(loads_bad_cfg, 0);
        assert_eq!(binds_bad_cfg, 0);

        let write_cfg = |name: &str, sandbox_user: &str| -> Result<PathBuf, io::Error> {
            let p = tmp_dir.path.join(name);
            let web_esc = web_dir.to_string_lossy().replace('\\', "\\\\");
            std::fs::write(
                &p,
                format!(
                    "server {{\n    listen \"127.0.0.1:8443\"\n    sandbox {{\n        user \"{sandbox_user}\"\n    }}\n}}\nsite \"a.test\" {{\n    root \"{web_esc}\"\n}}\n"
                ),
            )?;
            Ok(p)
        };

        let cfg_disagree = write_cfg("disagree.kdl", "2002")?;
        let mut args_dis = base_args();
        args_dis.cert = None;
        args_dis.key = None;
        args_dis.dev_tls = true;
        args_dis.config = Some(cfg_disagree);
        args_dis.allow_peer_user = Some("2001".to_owned());
        let (out_dis, _, binds_dis) = run_hooked(&args_dis, Ok(self_early.clone()));
        assert_eq!(out_dis.global_error, None);
        assert_eq!(out_dis.report.allow_peer_user_uid, Some(2001));
        assert_eq!(
            out_dis.report.sandbox_user_status,
            Some(SandboxUserStatus::Resolved)
        );
        assert_eq!(out_dis.report.sandbox_user_uid, Some(2002));
        assert_eq!(out_dis.report.sources_disagree, Some(true));
        assert_eq!(
            out_dis.report.worker_uid_comparison,
            Some(WorkerUidComparison::ConfiguredUidsDifferFromKeydButDisagree)
        );
        assert_eq!(binds_dis, 0);

        let cfg_unres = write_cfg("unres.kdl", "miraserve_no_such_user_xyz_99999")?;
        let mut args_unres = base_args();
        args_unres.cert = None;
        args_unres.key = None;
        args_unres.dev_tls = true;
        args_unres.config = Some(cfg_unres);
        args_unres.allow_peer_user = Some("2001".to_owned());
        let (out_unres, _, binds_unres) = run_hooked(&args_unres, Ok(self_early.clone()));
        assert_eq!(out_unres.global_error, None);
        assert_eq!(
            out_unres.report.sandbox_user_status,
            Some(SandboxUserStatus::Unresolvable)
        );
        assert_eq!(out_unres.report.sandbox_user_uid, None);
        assert_eq!(out_unres.report.sources_disagree, None);
        assert_eq!(binds_unres, 0);

        let cfg_tcp_eq = write_cfg("tcp_eq.kdl", "2000")?;
        let mut args_tcp_eq = base_args();
        args_tcp_eq.socket = "tcp://127.0.0.1:19455".to_owned();
        args_tcp_eq.auth_secret_file = Some(secret_path);
        args_tcp_eq.config = Some(cfg_tcp_eq);
        let (out_tcp_eq, loads_tcp_eq, binds_tcp_eq) = run_hooked(&args_tcp_eq, Ok(self_early));
        assert_eq!(
            out_tcp_eq.global_error,
            Some(KeyStorageReason::WorkerUidEqualsKeydUid)
        );
        assert_eq!(
            out_tcp_eq.report.socket_policy,
            Some(SocketPolicyReport::LoopbackTcp)
        );
        assert_eq!(
            out_tcp_eq.report.worker_uid_comparison,
            Some(WorkerUidComparison::ConfiguredUidEqualsKeyd)
        );
        assert_eq!(loads_tcp_eq, 0);
        assert_eq!(binds_tcp_eq, 0);

        // Invalid explicit --allow-peer-user refuses before slot-loader dispatch.
        let mut args_bad_peer = base_args();
        args_bad_peer.allow_peer_user = Some("0".to_owned());
        let (out_bp, loads_bp, binds_bp) = run_hooked(
            &args_bad_peer,
            Ok(EarlyProcessIdentity {
                euid: 2000,
                egid: 2000,
                groups: Some(vec![2000]),
            }),
        );
        assert_eq!(
            out_bp.global_error,
            Some(KeyStorageReason::AllowPeerUserInvalid)
        );
        assert_eq!(loads_bp, 0);
        assert_eq!(binds_bp, 0);

        // Run the dev-certificate generation refusal case with daemon start-up enabled.
        let mut args_bad_dev = base_args();
        args_bad_dev.cert = None;
        args_bad_dev.key = None;
        args_bad_dev.dev_tls = true;
        args_bad_dev.check_storage = false;
        args_bad_dev.format = None;
        args_bad_dev.hosts = vec!["invalid\u{00e9}.test".to_owned()];
        let (out_bad_dev, loads_bad_dev, binds_bad_dev) = run_hooked_with_mode(
            &args_bad_dev,
            true,
            Ok(EarlyProcessIdentity {
                euid: 2000,
                egid: 2000,
                groups: Some(vec![2000]),
            }),
        );
        assert_eq!(
            out_bad_dev.global_error,
            Some(KeyStorageReason::DevCertGenerationFailed)
        );
        assert!(out_bad_dev.slots.is_empty());
        assert_eq!(out_bad_dev.report.euid, Some(2000));
        assert_eq!(
            out_bad_dev.report.socket_policy,
            Some(SocketPolicyReport::UnixSameUidOnly)
        );
        assert_eq!(loads_bad_dev, 0);
        assert_eq!(binds_bad_dev, 0);

        Ok(())
    }
}
