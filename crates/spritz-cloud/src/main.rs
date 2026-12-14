mod config;
mod enroll;
mod metrics;
mod sync;
mod upstream;
mod webhook;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use spritz_proto::feed::{
    encode_hex, generate_keypair, key_id_for_public_key_hex, load_feed_file_with_min_serial,
    parse_ed25519_public_keys, parse_ed25519_secret_key, parse_feed_str, sign_feed_with_key_id,
    signature_path_for, validate_feed_id, FeedPolicy, DEFAULT_MAX_FEED_BYTES,
    DEFAULT_MAX_FEED_ENTRIES, DEFAULT_MIN_V4_PREFIX, DEFAULT_MIN_V6_PREFIX, HARD_MIN_V4_PREFIX,
    HARD_MIN_V6_PREFIX,
};
use spritz_proto::ipc::{IpcEvent, SignalListener, IPC_PROTOCOL_VERSION};
use spritz_proto::util::{format_utc_rfc3339, parse_duration_nonzero, read_regular_file_bounded};
use ureq::Agent;

use config::{CloudConfig, LogFormat, DEFAULT_CLOUD_CONFIG_PATH, DEFAULT_FEEDS_DIR};
use enroll::{read_enroll_token, run_enroll, EnrollOptions, DEFAULT_ENROLL_TOKEN_OUT_PATH};
use metrics::{load_status_snapshot, render_human_status, render_prometheus, CloudTelemetry};
use sync::{
    atomic_write_file_mode, build_agent, build_agents, build_no_redirect_agent, redact_url_for_log,
    sync_feed, FeedHttpCache, SyncOutcome,
};
use upstream::{UpstreamEventSender, UpstreamUploaderHandle};
use webhook::{WebhookDispatcherHandle, WebhookEventSender};

const VERSION: &str = match option_env!("SPRITZ_VERSION") {
    Some(v) => {
        if v.is_empty() {
            env!("CARGO_PKG_VERSION")
        } else {
            v
        }
    }
    None => env!("CARGO_PKG_VERSION"),
};

const BASE_RETRY_SECS: u64 = 30;
const MAX_RETRY_SECS: u64 = 300;
const MAX_SECRET_KEY_FILE_BYTES: usize = 4096;
/// POSIX socket mode for `signal_socket`: owner (`spritz-cloud`) read/write, group (`spritz`) write-only.
const SIGNAL_SOCKET_MODE: u32 = 0o620;

#[derive(Debug, Parser)]
#[command(
    name = "spritz-cloud",
    version = VERSION,
    about = "Unprivileged, zero-capability HTTPS feed sync, Ed25519 signing, and IPC companion for spritz"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Validate /etc/spritz/cloud.toml without performing network requests
    Check {
        /// Path to cloud.toml configuration file
        #[arg(short, long, default_value = DEFAULT_CLOUD_CONFIG_PATH)]
        config: PathBuf,
    },
    /// Perform a one-shot HTTPS sync of all (or one named) configured feed(s)
    Sync {
        /// Path to cloud.toml configuration file
        #[arg(short, long, default_value = DEFAULT_CLOUD_CONFIG_PATH)]
        config: PathBuf,
        /// Optional single feed name to sync
        #[arg(short, long)]
        feed: Option<String>,
    },
    /// Run the continuous unprivileged feed sync & local IPC daemon (supports SIGHUP reload)
    Run {
        /// Path to cloud.toml configuration file
        #[arg(short, long, default_value = DEFAULT_CLOUD_CONFIG_PATH)]
        config: PathBuf,
        /// Override daemon log output format (text or json)
        #[arg(long, value_enum)]
        log_format: Option<LogFormat>,
    },
    /// Inspect spritz-cloud feed sync, IPC, webhook, and upstream health from state_path
    Status {
        /// Path to cloud.toml configuration file (used to resolve global.state_path if --state is omitted)
        #[arg(short, long, default_value = DEFAULT_CLOUD_CONFIG_PATH)]
        config: PathBuf,
        /// Explicit path to cloud status JSON file (overrides global.state_path)
        #[arg(long)]
        state: Option<PathBuf>,
        /// Output status snapshot as JSON
        #[arg(long, conflicts_with = "prometheus")]
        json: bool,
        /// Output Prometheus exposition metrics
        #[arg(long, conflicts_with = "json")]
        prometheus: bool,
    },
    /// Send a synthetic test alert to a configured `[webhooks.<name>]` endpoint
    TestWebhook {
        /// Path to cloud.toml configuration file
        #[arg(short, long, default_value = DEFAULT_CLOUD_CONFIG_PATH)]
        config: PathBuf,
        /// Configured webhook name under `[webhooks.<name>]`
        name: String,
    },
    /// Generate a fresh Ed25519 signing keypair for publishing signed threat feeds
    Keygen {
        /// Write the 64-char hex secret key seed to this file (mode 0600) instead of printing it
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Overwrite an existing secret key file
        #[arg(long)]
        force: bool,
    },
    /// Validate a CIDR feed file and produce a detached Ed25519 `.sig` envelope with key_id, feed_id, and serial
    Sign {
        /// Path to Ed25519 secret key file (64-char hex seed or 128-char hex secret key)
        #[arg(short, long)]
        key: PathBuf,
        /// Feed identifier bound into the signature (must match `feed_id` / section name in spritz.toml)
        #[arg(long)]
        feed_id: String,
        /// Strictly increasing monotonic serial number (prevents rollback replay)
        #[arg(long)]
        serial: u64,
        /// Signature validity duration from now (e.g. 24h, 48h, 7d)
        #[arg(long, default_value = "48h")]
        expires_in: String,
        /// Minimum allowed IPv4 prefix length validated before signing (8..=32)
        #[arg(long, default_value_t = DEFAULT_MIN_V4_PREFIX)]
        min_v4_prefix: u8,
        /// Minimum allowed IPv6 prefix length validated before signing (16..=128)
        #[arg(long, default_value_t = DEFAULT_MIN_V6_PREFIX)]
        min_v6_prefix: u8,
        /// Output path for the detached signature (defaults to `<feed-file>.sig`)
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Path to the CIDR feed file to validate and sign
        feed_file: PathBuf,
    },
    /// Verify a feed file and its detached `.sig` offline against one or more Ed25519 public keys
    Verify {
        /// One or more trusted 64-char hex Ed25519 public keys (repeat for rotation windows)
        #[arg(short = 'k', long = "public-key", required = true)]
        public_keys: Vec<String>,
        /// Expected `feed_id` bound inside the signature
        #[arg(long)]
        feed_id: String,
        /// Optional minimum acceptable serial (rejects lower serials as rollback)
        #[arg(long)]
        min_serial: Option<u64>,
        /// Optional maximum feed file age (e.g. 48h)
        #[arg(long)]
        max_age: Option<String>,
        /// Path to the CIDR feed file (companion `<feed-file>.sig` is read automatically)
        feed_file: PathBuf,
    },
    /// Enroll this node with a spritz-hub via authenticated GET /v1/manifest
    Enroll {
        /// HTTPS origin of the spritz-hub server (e.g. https://hub.example.com)
        #[arg(long)]
        hub: String,
        /// Path to a file containing the subscriber Bearer token (preferred over stdin/env)
        #[arg(long, conflicts_with = "token_env")]
        token_file: Option<PathBuf>,
        /// Environment variable holding the subscriber Bearer token (default: SPRITZ_ENROLL_TOKEN)
        #[arg(long)]
        token_env: Option<String>,
        /// Destination path to write the mode-0600 bearer_token_file
        #[arg(long, default_value = DEFAULT_ENROLL_TOKEN_OUT_PATH)]
        out_token_file: PathBuf,
        /// Destination path to write the generated cloud.toml
        #[arg(short, long, default_value = DEFAULT_CLOUD_CONFIG_PATH)]
        cloud_config: PathBuf,
        /// Optional path to write the matching spritz.toml [feeds.*] snippet
        #[arg(long)]
        spritz_feeds_snippet: Option<PathBuf>,
        /// Directory where synced feed files are stored
        #[arg(long, default_value = DEFAULT_FEEDS_DIR)]
        output_dir: PathBuf,
        /// Optional custom CA certificate bundle PEM for internal hubs
        #[arg(long)]
        ca_cert: Option<PathBuf>,
        /// Pin one or more expected 64-char hex Ed25519 feed signing public keys
        #[arg(long = "pin-pubkey")]
        pin_pubkeys: Vec<String>,
        /// Opt in to sharing ban signals upstream (disabled by default for privacy)
        #[arg(long)]
        contribute: bool,
        /// Overwrite existing cloud.toml / token / snippet files
        #[arg(long)]
        force: bool,
    },
}

fn log_format_to_u8(fmt: LogFormat) -> u8 {
    match fmt {
        LogFormat::Text => 0,
        LogFormat::Json => 1,
    }
}

fn log_format_from_u8(val: u8) -> LogFormat {
    if val == 1 {
        LogFormat::Json
    } else {
        LogFormat::Text
    }
}

const MAX_LOG_ERROR_CHARS: usize = 512;

pub(crate) fn sanitize_log_str(s: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max_chars));
    for (count, ch) in s.chars().enumerate() {
        if count >= max_chars {
            out.push_str("...");
            break;
        }
        if ch.is_control() {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}

pub(crate) fn emit_log(
    log_format: LogFormat,
    level: &str,
    event: &str,
    text: impl FnOnce() -> String,
    json_fields: impl FnOnce() -> Value,
) {
    match log_format {
        LogFormat::Text => {
            let safe: String = text()
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect();
            eprintln!("{safe}");
        }
        LogFormat::Json => {
            let mut fields = json_fields();
            if let Some(obj) = fields.as_object_mut() {
                obj.insert("ts".into(), json!(format_utc_rfc3339(SystemTime::now())));
                obj.insert("level".into(), json!(level));
                obj.insert("event".into(), json!(event));
            }
            eprintln!("{fields}");
        }
    }
}

fn compute_retry_backoff(
    interval: Duration,
    consecutive_failures: u32,
    feed_name: &str,
) -> Duration {
    let shift = consecutive_failures.saturating_sub(1).min(4);
    let base_secs = BASE_RETRY_SECS.saturating_mul(1u64 << shift);
    let cap_secs = interval.as_secs().clamp(1, MAX_RETRY_SECS);
    let clamped = base_secs.min(cap_secs).max(1);
    let now_nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos() as u64;
    let name_hash = feed_name.bytes().fold(0u64, |acc, b| {
        acc.wrapping_mul(31).wrapping_add(u64::from(b))
    });
    let jitter_max = (clamped / 8).max(1);
    let jitter = if clamped > 2 {
        (now_nanos ^ name_hash) % jitter_max
    } else {
        0
    };
    Duration::from_secs(
        clamped
            .saturating_add(jitter)
            .min(interval.as_secs().max(1)),
    )
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match execute(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn execute(cli: Cli) -> Result<(), String> {
    match cli.command {
        Commands::Check { config } => {
            let cfg = CloudConfig::from_file(&config)?;
            let _ = build_agent(cfg.request_timeout, cfg.ca_cert.as_deref())?;
            for warning in &cfg.warnings {
                eprintln!("warning: {warning}");
            }
            println!(
                "Cloud config OK: output_dir={} feeds={} webhooks={} upstream={} timeout={}s signal_socket={}",
                cfg.output_dir.display(),
                cfg.feeds.len(),
                cfg.webhooks.len(),
                if cfg.upstream.is_some() {
                    "enabled"
                } else {
                    "disabled"
                },
                cfg.request_timeout.as_secs(),
                cfg.signal_socket
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "disabled".into())
            );
            Ok(())
        }
        Commands::Sync { config, feed } => run_sync_once(&config, feed.as_deref()),
        Commands::Run { config, log_format } => run_daemon(&config, log_format),
        Commands::Enroll {
            hub,
            token_file,
            token_env,
            out_token_file,
            cloud_config,
            spritz_feeds_snippet,
            output_dir,
            ca_cert,
            pin_pubkeys,
            contribute,
            force,
        } => {
            let token = read_enroll_token(token_file.as_deref(), token_env.as_deref())?;
            let opts = EnrollOptions {
                hub_url: hub,
                out_token_file: out_token_file.clone(),
                cloud_config_path: cloud_config.clone(),
                spritz_feeds_snippet: spritz_feeds_snippet.clone(),
                output_dir,
                ca_cert,
                pin_pubkeys,
                contribute,
                force,
            };
            let summary = run_enroll(&opts, &token)?;
            println!(
                "Enrolled node '{}' (feeds={}, upstream={})",
                summary.node_id,
                summary.feeds_configured,
                if summary.upstream_enabled {
                    "enabled"
                } else {
                    "disabled"
                }
            );
            println!("  token file:   {} (mode 0600)", out_token_file.display());
            println!("  cloud config: {} (mode 0640)", cloud_config.display());
            for (feed_id, key_id) in &summary.key_ids {
                println!("  feed '{feed_id}': Ed25519 key_id={key_id}");
            }
            if let Some(snippet_path) = spritz_feeds_snippet {
                println!("  spritz feeds: {} (mode 0640)", snippet_path.display());
            } else if summary.feeds_configured > 0 {
                println!("\nAdd the following to /etc/spritz/spritz.toml:\n");
                print!("{}", summary.spritz_snippet);
            }
            Ok(())
        }
        Commands::Status {
            config,
            state,
            json,
            prometheus,
        } => run_status(&config, state.as_deref(), json, prometheus),
        Commands::TestWebhook { config, name } => run_test_webhook(&config, &name),
        Commands::Keygen { out, force } => run_keygen(out.as_deref(), force),
        Commands::Sign {
            key,
            feed_id,
            serial,
            expires_in,
            min_v4_prefix,
            min_v6_prefix,
            out,
            feed_file,
        } => run_sign(
            &key,
            &feed_id,
            serial,
            &expires_in,
            min_v4_prefix,
            min_v6_prefix,
            out.as_deref(),
            &feed_file,
        ),
        Commands::Verify {
            public_keys,
            feed_id,
            min_serial,
            max_age,
            feed_file,
        } => run_verify(
            &public_keys,
            &feed_id,
            min_serial,
            max_age.as_deref(),
            &feed_file,
        ),
    }
}

fn emit_config_warnings(log_format: LogFormat, warnings: &[String]) {
    for warning in warnings {
        emit_log(
            log_format,
            "warn",
            "config_warning",
            || format!("[spritz-cloud] warn: {warning}"),
            || json!({ "warning": warning }),
        );
    }
}

fn run_test_webhook(config_path: &Path, webhook_name: &str) -> Result<(), String> {
    let ctx = CloudConfig::load_for_webhook_test(config_path, webhook_name)?;
    for warning in &ctx.warnings {
        eprintln!("warning: {warning}");
    }
    let agent = build_no_redirect_agent(ctx.request_timeout, ctx.ca_cert.as_deref())?;
    let ts_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let test_event = IpcEvent::Ban {
        v: IPC_PROTOCOL_VERSION,
        ts_unix,
        jail: "test".into(),
        target: "198.51.100.1".into(),
        family: "ipv4".into(),
        timeout_secs: 60,
        strike: 1,
        coalesced: false,
    };
    webhook::send_webhook(&agent, &ctx.webhook, &test_event)?;
    println!(
        "Webhook '{}' test delivery OK -> {} (format={})",
        ctx.webhook.name,
        redact_url_for_log(&ctx.webhook.url),
        ctx.webhook.format.as_str()
    );
    Ok(())
}

fn run_keygen(out_path: Option<&Path>, force: bool) -> Result<(), String> {
    let kp = generate_keypair()?;
    let seed_hex = encode_hex(kp.sk.seed().as_ref());
    let pk_hex = encode_hex(kp.pk.as_ref());
    let key_id = key_id_for_public_key_hex(&pk_hex)?;

    if let Some(dest) = out_path {
        if let Some(parent) = dest.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create '{}': {e}", parent.display()))?;
        }
        let payload = format!("{seed_hex}\n");
        if force {
            atomic_write_file_mode(dest, payload.as_bytes(), 0o600)?;
        } else if !sync::write_new_file_mode(dest, payload.as_bytes(), 0o600)? {
            return Err(format!(
                "secret key file '{}' already exists (pass --force to overwrite)",
                dest.display()
            ));
        }
        println!("secret_key_file: {}", dest.display());
        println!("key_id:          {key_id}");
        println!("public_key:      {pk_hex}");
    } else {
        println!("key_id:          {key_id}");
        println!("public_key:      {pk_hex}");
        println!("secret_key_seed: {seed_hex}");
        eprintln!(
            "note: store secret_key_seed securely (mode 0600); never commit it to version control"
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_sign(
    key_path: &Path,
    feed_id: &str,
    serial: u64,
    expires_in: &str,
    min_v4_prefix: u8,
    min_v6_prefix: u8,
    out_path: Option<&Path>,
    feed_file: &Path,
) -> Result<(), String> {
    validate_feed_id(feed_id)?;
    if !(HARD_MIN_V4_PREFIX..=32).contains(&min_v4_prefix) {
        return Err(format!(
            "min_v4_prefix must be in {HARD_MIN_V4_PREFIX}..=32 (got {min_v4_prefix})"
        ));
    }
    if !(HARD_MIN_V6_PREFIX..=128).contains(&min_v6_prefix) {
        return Err(format!(
            "min_v6_prefix must be in {HARD_MIN_V6_PREFIX}..=128 (got {min_v6_prefix})"
        ));
    }
    let validity = parse_duration_nonzero(expires_in, "expires-in")?;
    let (key_raw, key_mode) = spritz_proto::util::read_regular_utf8_file_bounded_with_mode(
        key_path,
        MAX_SECRET_KEY_FILE_BYTES,
        "key file",
    )?;
    if let Some(mode) = key_mode {
        if mode & 0o077 != 0 {
            eprintln!(
                "warning: secret key file '{}' has overly permissive mode {:04o}; restrict with chmod 0600",
                key_path.display(),
                mode
            );
        }
    }
    let kp = parse_ed25519_secret_key(&key_raw)?;

    let (feed_bytes, _) = read_regular_file_bounded(feed_file, DEFAULT_MAX_FEED_BYTES)
        .map_err(|e| format!("failed to read feed '{}': {e}", feed_file.display()))?;
    let feed_str = std::str::from_utf8(&feed_bytes)
        .map_err(|e| format!("feed '{}' is not valid UTF-8: {e}", feed_file.display()))?;

    // Validate the feed BEFORE signing so poisoned/malformed lists can never be signed by mistake.
    let policy = FeedPolicy {
        feed_id: Some(feed_id.to_string()),
        min_v4_prefix,
        min_v6_prefix,
        max_entries: DEFAULT_MAX_FEED_ENTRIES,
        max_file_bytes: DEFAULT_MAX_FEED_BYTES,
        max_age: None,
        public_keys_hex: Vec::new(),
    };
    let parsed = parse_feed_str(feed_str, &policy)?;

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let expires_at = now_unix
        .checked_add(validity.as_secs())
        .ok_or_else(|| "expires_at timestamp overflow".to_string())?;
    let sig_text = sign_feed_with_key_id(&feed_bytes, feed_id, serial, expires_at, &kp);
    let pk_hex = encode_hex(kp.pk.as_ref());
    let key_id = key_id_for_public_key_hex(&pk_hex)?;

    let dest = out_path
        .map(PathBuf::from)
        .unwrap_or_else(|| signature_path_for(feed_file));
    atomic_write_file_mode(&dest, sig_text.as_bytes(), 0o644)?;

    println!(
        "Signed '{}' -> '{}' (feed_id={feed_id}, key_id={key_id}, serial={serial}, expires_at={expires_at}, v4={}, v6={})",
        feed_file.display(),
        dest.display(),
        parsed.v4.len(),
        parsed.v6.len()
    );
    Ok(())
}

fn run_verify(
    public_keys: &[String],
    feed_id: &str,
    min_serial: Option<u64>,
    max_age: Option<&str>,
    feed_file: &Path,
) -> Result<(), String> {
    validate_feed_id(feed_id)?;
    parse_ed25519_public_keys(public_keys)?;
    let max_age_dur = match max_age {
        Some(s) => Some(parse_duration_nonzero(s, "max-age")?),
        None => None,
    };
    let policy = FeedPolicy {
        feed_id: Some(feed_id.to_string()),
        max_age: max_age_dur,
        public_keys_hex: public_keys
            .iter()
            .map(|k| k.trim().to_ascii_lowercase())
            .collect(),
        ..FeedPolicy::default()
    };
    let parsed = load_feed_file_with_min_serial(feed_file, &policy, min_serial, SystemTime::now())?;
    println!(
        "Feed signature OK: path={} feed_id={feed_id} key_id={} serial={} expires_at={} v4={} v6={}",
        feed_file.display(),
        parsed.signature_key_id.as_deref().unwrap_or("-"),
        parsed.signature_serial.unwrap_or(0),
        parsed.signature_expires_at.unwrap_or(0),
        parsed.v4.len(),
        parsed.v6.len()
    );
    Ok(())
}

fn run_status(
    config_path: &Path,
    explicit_state: Option<&Path>,
    json_out: bool,
    prometheus_out: bool,
) -> Result<(), String> {
    let state_path = match explicit_state {
        Some(p) => p.to_path_buf(),
        None => {
            let cfg = CloudConfig::from_file(config_path)?;
            cfg.state_path.ok_or_else(|| {
                format!(
                    "global.state_path is not configured in '{}' (pass --state <path> or set global.state_path)",
                    config_path.display()
                )
            })?
        }
    };
    let snap = load_status_snapshot(&state_path)?;
    if json_out {
        let body = serde_json::to_string_pretty(&snap)
            .map_err(|e| format!("failed to format status JSON: {e}"))?;
        println!("{body}");
    } else if prometheus_out {
        print!("{}", render_prometheus(&snap));
    } else {
        print!("{}", render_human_status(&snap));
    }
    Ok(())
}

fn run_sync_once(config_path: &Path, only_feed: Option<&str>) -> Result<(), String> {
    let cfg = CloudConfig::from_file(config_path)?;
    for warning in &cfg.warnings {
        eprintln!("warning: {warning}");
    }
    if cfg.feeds.is_empty() {
        return Err("no enabled feeds found in cloud config".into());
    }
    let agent = build_agent(cfg.request_timeout, cfg.ca_cert.as_deref())?;
    let telemetry = CloudTelemetry::new(VERSION, &cfg);
    let mut matched = 0usize;
    let mut failures = 0usize;

    for feed in &cfg.feeds {
        if let Some(target) = only_feed {
            if feed.name != target {
                continue;
            }
        }
        matched += 1;
        let mut cache = FeedHttpCache::seeded_from_disk(feed);
        match sync_feed(&agent, feed, &mut cache) {
            Ok(SyncOutcome::Updated {
                v4_cidrs,
                v6_cidrs,
                bytes,
            }) => {
                telemetry.record_feed_updated(&feed.name, v4_cidrs, v6_cidrs, cache.last_serial);
                println!(
                    "[spritz-cloud] synced feed '{}' -> '{}' (v4={v4_cidrs}, v6={v6_cidrs}, bytes={bytes})",
                    feed.name,
                    feed.output_path.display()
                );
            }
            Ok(SyncOutcome::NotModified) => {
                telemetry.record_feed_not_modified(&feed.name);
                println!("[spritz-cloud] feed '{}' unchanged (304)", feed.name);
            }
            Err(e) => {
                failures += 1;
                telemetry.record_feed_error(&feed.name, &e, 1);
                let safe_err = sanitize_log_str(&e, MAX_LOG_ERROR_CHARS);
                eprintln!(
                    "[spritz-cloud] ERROR syncing feed '{}': {safe_err}",
                    feed.name
                );
            }
        }
    }

    if let Err(e) =
        telemetry.flush_if_dirty(cfg.state_path.as_deref(), cfg.metrics_path.as_deref(), true)
    {
        eprintln!("[spritz-cloud] warn: failed to write status/metrics files: {e}");
    }

    if let Some(target) = only_feed {
        if matched == 0 {
            return Err(format!("feed '{target}' not found in cloud config"));
        }
    }
    if failures > 0 {
        return Err(format!("{failures} feed sync(s) failed"));
    }
    Ok(())
}

struct ActiveIpcListener {
    path: PathBuf,
    stop: Arc<AtomicBool>,
    handle: JoinHandle<()>,
}

impl ActiveIpcListener {
    fn spawn(
        path: PathBuf,
        log_format: Arc<AtomicU8>,
        webhook_tx: Option<WebhookEventSender>,
        upstream_tx: Option<UpstreamEventSender>,
        telemetry: Arc<CloudTelemetry>,
    ) -> Result<Self, String> {
        let listener = SignalListener::bind(path.clone(), SIGNAL_SOCKET_MODE)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let handle = thread::Builder::new()
            .name("ipc-listener".to_string())
            .spawn(move || {
                while !stop_thread.load(Ordering::Relaxed) {
                    match listener.recv_event() {
                        Ok(Some(event)) => {
                            let fmt = log_format_from_u8(log_format.load(Ordering::Relaxed));
                            log_ipc_event(fmt, &event);
                            match &event {
                                IpcEvent::Ban { .. } => telemetry.record_ipc_ban(),
                                IpcEvent::StatusSnapshot { active_bans, .. } => {
                                    telemetry.record_ipc_status(*active_bans);
                                }
                            }
                            let send_webhook = webhook_tx
                                .as_ref()
                                .is_some_and(WebhookEventSender::is_active);
                            let send_upstream = upstream_tx
                                .as_ref()
                                .is_some_and(UpstreamEventSender::is_active);
                            if send_webhook && send_upstream {
                                if let Some(ref tx) = webhook_tx {
                                    if !tx.try_send(event.clone()) {
                                        telemetry.record_webhook_queue_dropped();
                                    }
                                }
                                if let Some(ref tx) = upstream_tx {
                                    if !tx.try_send(event) {
                                        telemetry.record_upstream_dropped(1);
                                    }
                                }
                            } else if send_webhook {
                                if let Some(ref tx) = webhook_tx {
                                    if !tx.try_send(event) {
                                        telemetry.record_webhook_queue_dropped();
                                    }
                                }
                            } else if send_upstream {
                                if let Some(ref tx) = upstream_tx {
                                    if !tx.try_send(event) {
                                        telemetry.record_upstream_dropped(1);
                                    }
                                }
                            }
                        }
                        Ok(None) => {}
                        Err(e) => {
                            telemetry.record_ipc_invalid();
                            let fmt = log_format_from_u8(log_format.load(Ordering::Relaxed));
                            let safe_err = sanitize_log_str(&e, MAX_LOG_ERROR_CHARS);
                            emit_log(
                                fmt,
                                "warn",
                                "ipc_recv_error",
                                || format!("[spritz-cloud] warn: invalid IPC datagram: {safe_err}"),
                                || json!({ "error": safe_err }),
                            );
                        }
                    }
                }
            })
            .map_err(|e| format!("failed to spawn IPC listener thread: {e}"))?;
        Ok(Self { path, stop, handle })
    }

    fn shutdown(self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.handle.join();
    }
}

fn log_ipc_event(log_format: LogFormat, event: &IpcEvent) {
    match event {
        IpcEvent::Ban {
            ts_unix,
            jail,
            target,
            family,
            timeout_secs,
            strike,
            coalesced,
            ..
        } => emit_log(
            log_format,
            "info",
            "ipc_ban",
            || {
                format!(
                    "[spritz-cloud] IPC BAN jail={jail} target={target} family={family} timeout={timeout_secs}s strike={strike} coalesced={coalesced}"
                )
            },
            || {
                json!({
                    "ts_unix": ts_unix,
                    "jail": jail,
                    "target": target,
                    "family": family,
                    "timeout_secs": timeout_secs,
                    "strike": strike,
                    "coalesced": coalesced,
                })
            },
        ),
        IpcEvent::StatusSnapshot {
            ts_unix,
            table,
            active_bans,
            feed_v4_cidrs,
            feed_v6_cidrs,
            jails_count,
            feeds_count,
            ..
        } => emit_log(
            log_format,
            "info",
            "ipc_status",
            || {
                format!(
                    "[spritz-cloud] IPC STATUS table={table} active_bans={active_bans} feed_v4={feed_v4_cidrs} feed_v6={feed_v6_cidrs} jails={jails_count} feeds={feeds_count}"
                )
            },
            || {
                json!({
                    "ts_unix": ts_unix,
                    "table": table,
                    "active_bans": active_bans,
                    "feed_v4_cidrs": feed_v4_cidrs,
                    "feed_v6_cidrs": feed_v6_cidrs,
                    "jails_count": jails_count,
                    "feeds_count": feeds_count,
                })
            },
        ),
    }
}

const TELEMETRY_FLUSH_INTERVAL: Duration = Duration::from_secs(2);

struct CloudRuntime {
    cfg: CloudConfig,
    agent: Agent,
    log_format: LogFormat,
    shared_log_format: Arc<AtomicU8>,
    telemetry: Arc<CloudTelemetry>,
    webhook_dispatcher: WebhookDispatcherHandle,
    upstream_uploader: UpstreamUploaderHandle,
    ipc_listener: Option<ActiveIpcListener>,
    caches: Vec<FeedHttpCache>,
    next_due: Vec<Instant>,
    consecutive_failures: Vec<u32>,
    last_telemetry_flush: Instant,
}

impl CloudRuntime {
    fn from_config(
        cfg: CloudConfig,
        log_format_override: Option<LogFormat>,
    ) -> Result<Self, String> {
        if cfg.feeds.is_empty() && cfg.signal_socket.is_none() {
            return Err("no enabled feeds or signal_socket found in cloud config".into());
        }
        let (agent, post_agent) = build_agents(cfg.request_timeout, cfg.ca_cert.as_deref())?;
        let log_format = log_format_override.unwrap_or(cfg.log_format);
        let shared_log_format = Arc::new(AtomicU8::new(log_format_to_u8(log_format)));
        let telemetry = Arc::new(CloudTelemetry::new(VERSION, &cfg));
        let webhook_dispatcher = WebhookDispatcherHandle::spawn(
            post_agent.clone(),
            cfg.webhooks.clone(),
            log_format,
            Arc::clone(&telemetry),
        )?;
        let upstream_uploader = UpstreamUploaderHandle::spawn(
            post_agent,
            cfg.upstream.clone(),
            log_format,
            Arc::clone(&telemetry),
        )?;
        let ipc_listener = match cfg.signal_socket.clone() {
            Some(sock) => Some(ActiveIpcListener::spawn(
                sock,
                Arc::clone(&shared_log_format),
                webhook_dispatcher.event_sender(),
                upstream_uploader.event_sender(),
                Arc::clone(&telemetry),
            )?),
            None => None,
        };
        let caches: Vec<FeedHttpCache> = cfg
            .feeds
            .iter()
            .map(FeedHttpCache::seeded_from_disk)
            .collect();
        let count = cfg.feeds.len();
        let mut rt = Self {
            cfg,
            agent,
            log_format,
            shared_log_format,
            telemetry,
            webhook_dispatcher,
            upstream_uploader,
            ipc_listener,
            caches,
            next_due: vec![Instant::now(); count],
            consecutive_failures: vec![0; count],
            last_telemetry_flush: Instant::now(),
        };
        rt.flush_telemetry(true);
        Ok(rt)
    }

    fn flush_telemetry(&mut self, force: bool) {
        if self.cfg.state_path.is_none() && self.cfg.metrics_path.is_none() {
            return;
        }
        if !force && self.last_telemetry_flush.elapsed() < TELEMETRY_FLUSH_INTERVAL {
            return;
        }
        if let Err(e) = self.telemetry.flush_if_dirty(
            self.cfg.state_path.as_deref(),
            self.cfg.metrics_path.as_deref(),
            force,
        ) {
            emit_log(
                self.log_format,
                "warn",
                "telemetry_flush_error",
                || format!("[spritz-cloud] warn: failed writing status/metrics files: {e}"),
                || json!({ "error": e }),
            );
        }
        self.last_telemetry_flush = Instant::now();
    }

    fn log_reload_error(&self, err: &str) {
        emit_log(
            self.log_format,
            "error",
            "cloud_reload_error",
            || {
                format!(
                    "[spritz-cloud] ERROR SIGHUP reload rejected (keeping previous config): {err}"
                )
            },
            || json!({ "error": err }),
        );
    }

    fn try_reload(&mut self, config_path: &Path, log_format_override: Option<LogFormat>) {
        let mut new_cfg = match CloudConfig::from_file(config_path) {
            Ok(c) if !c.feeds.is_empty() || c.signal_socket.is_some() => c,
            Ok(_) => {
                self.log_reload_error("no enabled feeds or signal_socket found in cloud config");
                return;
            }
            Err(e) => {
                self.log_reload_error(&e);
                return;
            }
        };

        let (new_agent, new_post_agent) =
            match build_agents(new_cfg.request_timeout, new_cfg.ca_cert.as_deref()) {
                Ok(agents) => agents,
                Err(e) => {
                    self.log_reload_error(&e);
                    return;
                }
            };

        let new_log_format = log_format_override.unwrap_or(new_cfg.log_format);
        // Rebind signal_socket only when its configured path actually changed. Bind the new
        // socket BEFORE tearing down the working old listener so a bind error leaves the
        // existing IPC listener operational and consistent with `self.cfg` and `self.telemetry`.
        let socket_changed = self.ipc_listener.as_ref().map(|l| l.path.as_path())
            != new_cfg.signal_socket.as_deref();
        if socket_changed {
            match new_cfg.signal_socket.clone() {
                Some(sock) => match ActiveIpcListener::spawn(
                    sock,
                    Arc::clone(&self.shared_log_format),
                    self.webhook_dispatcher.event_sender(),
                    self.upstream_uploader.event_sender(),
                    Arc::clone(&self.telemetry),
                ) {
                    Ok(new_listener) => {
                        if let Some(old_ipc) = self.ipc_listener.replace(new_listener) {
                            old_ipc.shutdown();
                        }
                    }
                    Err(e) => {
                        emit_log(
                            self.log_format,
                            "error",
                            "cloud_reload_error",
                            || {
                                format!(
                                    "[spritz-cloud] ERROR failed to bind new signal_socket on SIGHUP (keeping previous socket): {e}"
                                )
                            },
                            || json!({ "error": e }),
                        );
                        new_cfg.signal_socket = self.ipc_listener.as_ref().map(|l| l.path.clone());
                    }
                },
                None => {
                    if let Some(old_ipc) = self.ipc_listener.take() {
                        old_ipc.shutdown();
                    }
                }
            }
        }
        self.telemetry.apply_reload(&new_cfg);
        self.webhook_dispatcher.reload(
            new_post_agent.clone(),
            new_cfg.webhooks.clone(),
            new_log_format,
        );
        self.upstream_uploader
            .reload(new_post_agent, new_cfg.upstream.clone(), new_log_format);

        // Preserve monotonic anti-rollback serials for surviving feeds whose identity matches
        // and whose trusted signing keys overlap, and carry forward ETag/Last-Modified for
        // unchanged feeds so SIGHUP re-syncs get lightweight 304 Not Modified responses instead
        // of full re-downloads.
        let mut new_caches: Vec<FeedHttpCache> = Vec::with_capacity(new_cfg.feeds.len());
        for new_feed in &new_cfg.feeds {
            let mut cache = FeedHttpCache::seeded_from_disk(new_feed);
            for (old_feed, old_cache) in self.cfg.feeds.iter().zip(self.caches.iter()) {
                let same_feed = old_feed.name == new_feed.name
                    && old_feed.url == new_feed.url
                    && old_feed.policy.feed_id == new_feed.policy.feed_id
                    && old_feed.policy.shares_signing_key(&new_feed.policy);
                if same_feed {
                    if let Some(prev) = old_cache.last_serial {
                        cache.last_serial = Some(cache.last_serial.map_or(prev, |d| d.max(prev)));
                    }
                    let identical_source = old_feed.signature_url == new_feed.signature_url
                        && old_feed.output_path == new_feed.output_path
                        && old_feed.policy == new_feed.policy;
                    if identical_source {
                        cache.etag = old_cache.etag.clone();
                        cache.last_modified = old_cache.last_modified.clone();
                    }
                }
            }
            new_caches.push(cache);
        }

        self.log_format = new_log_format;
        self.shared_log_format
            .store(log_format_to_u8(new_log_format), Ordering::Relaxed);
        let n = new_cfg.feeds.len();
        self.cfg = new_cfg;
        self.agent = new_agent;
        self.caches = new_caches;
        self.next_due = vec![Instant::now(); n];
        self.consecutive_failures = vec![0; n];
        self.flush_telemetry(true);
        emit_config_warnings(self.log_format, &self.cfg.warnings);

        emit_log(
            self.log_format,
            "info",
            "cloud_reload",
            || {
                format!(
                    "[spritz-cloud] reloaded '{}' (feeds={}, webhooks={}, upstream={}, signal_socket={})",
                    config_path.display(),
                    self.cfg.feeds.len(),
                    self.cfg.webhooks.len(),
                    if self.cfg.upstream.is_some() {
                        "enabled"
                    } else {
                        "disabled"
                    },
                    self.cfg
                        .signal_socket
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "disabled".into())
                )
            },
            || {
                json!({
                    "config_path": config_path.display().to_string(),
                    "feeds": self.cfg.feeds.len(),
                    "webhooks": self.cfg.webhooks.len(),
                    "upstream": self.cfg.upstream.is_some(),
                    "signal_socket": self.cfg.signal_socket.as_ref().map(|p| p.display().to_string()),
                })
            },
        );
    }

    fn shutdown(mut self) {
        if let Some(ipc) = self.ipc_listener.take() {
            ipc.shutdown();
        }
        self.webhook_dispatcher.shutdown();
        self.upstream_uploader.shutdown();
        let _ = self.telemetry.flush_if_dirty(
            self.cfg.state_path.as_deref(),
            self.cfg.metrics_path.as_deref(),
            true,
        );
    }
}

fn run_daemon(config_path: &Path, log_format_override: Option<LogFormat>) -> Result<(), String> {
    let initial_cfg = CloudConfig::from_file(config_path)?;
    let mut rt = CloudRuntime::from_config(initial_cfg, log_format_override)?;
    emit_config_warnings(rt.log_format, &rt.cfg.warnings);

    let shutdown = Arc::new(AtomicBool::new(false));
    let reload_requested = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(&shutdown))
        .map_err(|e| format!("failed to register SIGINT handler: {e}"))?;
    signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(&shutdown))
        .map_err(|e| format!("failed to register SIGTERM handler: {e}"))?;
    signal_hook::flag::register(signal_hook::consts::SIGHUP, Arc::clone(&reload_requested))
        .map_err(|e| format!("failed to register SIGHUP handler: {e}"))?;

    emit_log(
        rt.log_format,
        "info",
        "cloud_start",
        || {
            format!(
                "[spritz-cloud] started (output_dir={}, feeds={}, signal_socket={})",
                rt.cfg.output_dir.display(),
                rt.cfg.feeds.len(),
                rt.cfg
                    .signal_socket
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "disabled".into())
            )
        },
        || {
            json!({
                "output_dir": rt.cfg.output_dir.display().to_string(),
                "feeds": rt.cfg.feeds.len(),
                "signal_socket": rt.cfg.signal_socket.as_ref().map(|p| p.display().to_string()),
            })
        },
    );

    while !shutdown.load(Ordering::Relaxed) {
        if reload_requested.swap(false, Ordering::AcqRel) {
            rt.try_reload(config_path, log_format_override);
        }

        let now = Instant::now();
        for idx in 0..rt.cfg.feeds.len() {
            if shutdown.load(Ordering::Relaxed) || reload_requested.load(Ordering::Relaxed) {
                break;
            }
            if now < rt.next_due[idx] {
                continue;
            }
            let feed = &rt.cfg.feeds[idx];
            match sync_feed(&rt.agent, feed, &mut rt.caches[idx]) {
                Ok(SyncOutcome::Updated {
                    v4_cidrs,
                    v6_cidrs,
                    bytes,
                }) => {
                    rt.consecutive_failures[idx] = 0;
                    let serial = rt.caches[idx].last_serial;
                    rt.telemetry
                        .record_feed_updated(&feed.name, v4_cidrs, v6_cidrs, serial);
                    emit_log(
                        rt.log_format,
                        "info",
                        "feed_synced",
                        || {
                            format!(
                                "[spritz-cloud] synced feed '{}' -> '{}' (v4={v4_cidrs}, v6={v6_cidrs}, bytes={bytes})",
                                feed.name,
                                feed.output_path.display()
                            )
                        },
                        || {
                            json!({
                                "feed": feed.name,
                                "path": feed.output_path.display().to_string(),
                                "v4_cidrs": v4_cidrs,
                                "v6_cidrs": v6_cidrs,
                                "bytes": bytes,
                                "signature_serial": serial,
                            })
                        },
                    );
                    rt.next_due[idx] = Instant::now() + feed.interval;
                }
                Ok(SyncOutcome::NotModified) => {
                    rt.consecutive_failures[idx] = 0;
                    rt.telemetry.record_feed_not_modified(&feed.name);
                    rt.next_due[idx] = Instant::now() + feed.interval;
                }
                Err(e) => {
                    rt.consecutive_failures[idx] = rt.consecutive_failures[idx].saturating_add(1);
                    rt.telemetry
                        .record_feed_error(&feed.name, &e, rt.consecutive_failures[idx]);
                    let retry = compute_retry_backoff(
                        feed.interval,
                        rt.consecutive_failures[idx],
                        &feed.name,
                    );
                    let safe_err = sanitize_log_str(&e, MAX_LOG_ERROR_CHARS);
                    emit_log(
                        rt.log_format,
                        "error",
                        "feed_sync_error",
                        || {
                            format!(
                                "[spritz-cloud] ERROR syncing feed '{}': {safe_err}; retrying in {}s",
                                feed.name,
                                retry.as_secs()
                            )
                        },
                        || {
                            json!({
                                "feed": feed.name,
                                "error": safe_err,
                                "retry_secs": retry.as_secs(),
                                "consecutive_failures": rt.consecutive_failures[idx],
                            })
                        },
                    );
                    rt.next_due[idx] = Instant::now() + retry;
                }
            }
            rt.flush_telemetry(false);
        }

        rt.flush_telemetry(false);

        let sleep_dur = rt
            .next_due
            .iter()
            .map(|due| due.saturating_duration_since(Instant::now()))
            .min()
            .unwrap_or(Duration::from_millis(250))
            .min(Duration::from_millis(250));
        if !sleep_dur.is_zero() {
            thread::sleep(sleep_dur);
        }
    }

    let final_fmt = rt.log_format;
    rt.shutdown();
    emit_log(
        final_fmt,
        "info",
        "cloud_shutdown",
        || "[spritz-cloud] shutting down".into(),
        || json!({}),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_backoff_scales_exponentially_and_respects_interval_cap() {
        let interval = Duration::from_secs(3600);
        let d1 = compute_retry_backoff(interval, 1, "feed-a");
        let d2 = compute_retry_backoff(interval, 2, "feed-a");
        let d5 = compute_retry_backoff(interval, 5, "feed-a");
        assert!(d1 >= Duration::from_secs(30) && d1 <= Duration::from_secs(35));
        assert!(d2 >= Duration::from_secs(60) && d2 <= Duration::from_secs(70));
        assert!(d5 >= Duration::from_secs(300) && d5 <= Duration::from_secs(340));

        let short_interval = Duration::from_secs(10);
        assert!(compute_retry_backoff(short_interval, 3, "feed-b") <= short_interval);
    }

    #[test]
    fn keygen_sign_and_verify_cli_workflow_with_key_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let key1 = dir.path().join("key1.seed");
        let key2 = dir.path().join("key2.seed");
        run_keygen(Some(&key1), false).unwrap();
        run_keygen(Some(&key2), false).unwrap();
        // Refuses overwrite without --force
        assert!(run_keygen(Some(&key1), false).is_err());

        let kp1 = parse_ed25519_secret_key(&fs::read_to_string(&key1).unwrap()).unwrap();
        let kp2 = parse_ed25519_secret_key(&fs::read_to_string(&key2).unwrap()).unwrap();
        let pk1 = encode_hex(kp1.pk.as_ref());
        let pk2 = encode_hex(kp2.pk.as_ref());

        let feed_path = dir.path().join("community.list");
        fs::write(&feed_path, "198.51.100.0/24\n2001:db8:bad::/48\n").unwrap();

        // Sign with key1 (serial 10) and verify with [pk1, pk2]
        run_sign(&key1, "community", 10, "24h", 8, 16, None, &feed_path).unwrap();
        run_verify(
            &[pk1.clone(), pk2.clone()],
            "community",
            Some(10),
            None,
            &feed_path,
        )
        .unwrap();

        // Rotate to key2 (serial 11) and verify with [pk1, pk2] then retired [pk2]
        run_sign(&key2, "community", 11, "24h", 8, 16, None, &feed_path).unwrap();
        run_verify(
            &[pk1.clone(), pk2.clone()],
            "community",
            Some(11),
            None,
            &feed_path,
        )
        .unwrap();
        run_verify(
            std::slice::from_ref(&pk2),
            "community",
            Some(11),
            None,
            &feed_path,
        )
        .unwrap();
        // Old key alone now rejects key2-signed feed
        assert!(run_verify(&[pk1], "community", None, None, &feed_path).is_err());

        // Refuses to sign a poisoned /0 feed
        let bad_feed = dir.path().join("poison.list");
        fs::write(&bad_feed, "0.0.0.0/0\n").unwrap();
        assert!(run_sign(&key2, "community", 12, "24h", 8, 16, None, &bad_feed).is_err());
    }
}
