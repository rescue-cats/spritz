mod config;
mod sync;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use spritz_proto::util::format_utc_rfc3339;
use ureq::Agent;

use config::{CloudConfig, FeedSourceConfig, LogFormat, DEFAULT_CLOUD_CONFIG_PATH};
use sync::{build_agent, sync_feed, FeedHttpCache, SyncOutcome};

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

#[derive(Debug, Parser)]
#[command(
    name = "spritz-cloud",
    version = VERSION,
    about = "Unprivileged, zero-capability HTTPS feed sync and cloud companion daemon for spritz"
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
    /// Run the continuous unprivileged feed sync daemon (supports SIGHUP reload)
    Run {
        /// Path to cloud.toml configuration file
        #[arg(short, long, default_value = DEFAULT_CLOUD_CONFIG_PATH)]
        config: PathBuf,
        /// Override daemon log output format (text or json)
        #[arg(long, value_enum)]
        log_format: Option<LogFormat>,
    },
}

fn emit_log(
    log_format: LogFormat,
    level: &str,
    event: &str,
    text: impl FnOnce() -> String,
    json_fields: impl FnOnce() -> Value,
) {
    match log_format {
        LogFormat::Text => eprintln!("{}", text()),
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
    // Add small deterministic jitter (up to ~12.5%) to avoid synchronized fleet retries.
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
            println!(
                "Cloud config OK: output_dir={} feeds={} timeout={}s",
                cfg.output_dir.display(),
                cfg.feeds.len(),
                cfg.request_timeout.as_secs()
            );
            Ok(())
        }
        Commands::Sync { config, feed } => run_sync_once(&config, feed.as_deref()),
        Commands::Run { config, log_format } => run_daemon(&config, log_format),
    }
}

fn run_sync_once(config_path: &Path, only_feed: Option<&str>) -> Result<(), String> {
    let cfg = CloudConfig::from_file(config_path)?;
    if cfg.feeds.is_empty() {
        return Err("no enabled feeds found in cloud config".into());
    }
    let agent = build_agent(cfg.request_timeout, cfg.ca_cert.as_deref())?;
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
                println!(
                    "[spritz-cloud] synced feed '{}' -> '{}' (v4={v4_cidrs}, v6={v6_cidrs}, bytes={bytes})",
                    feed.name,
                    feed.output_path.display()
                );
            }
            Ok(SyncOutcome::NotModified) => {
                println!("[spritz-cloud] feed '{}' unchanged (304)", feed.name);
            }
            Err(e) => {
                failures += 1;
                eprintln!("[spritz-cloud] ERROR syncing feed '{}': {e}", feed.name);
            }
        }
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

type FeedIdentityKey = (String, String, Option<String>, Option<String>);

fn feed_identity_key(f: &FeedSourceConfig) -> FeedIdentityKey {
    (
        f.name.clone(),
        f.url.clone(),
        f.policy.feed_id.clone(),
        f.policy.public_key_hex.clone(),
    )
}

struct CloudRuntime {
    cfg: CloudConfig,
    agent: Agent,
    log_format: LogFormat,
    caches: Vec<FeedHttpCache>,
    next_due: Vec<Instant>,
    consecutive_failures: Vec<u32>,
}

impl CloudRuntime {
    fn from_config(
        cfg: CloudConfig,
        log_format_override: Option<LogFormat>,
    ) -> Result<Self, String> {
        if cfg.feeds.is_empty() {
            return Err("no enabled feeds found in cloud config".into());
        }
        let agent = build_agent(cfg.request_timeout, cfg.ca_cert.as_deref())?;
        let log_format = log_format_override.unwrap_or(cfg.log_format);
        let caches: Vec<FeedHttpCache> = cfg
            .feeds
            .iter()
            .map(FeedHttpCache::seeded_from_disk)
            .collect();
        let count = cfg.feeds.len();
        Ok(Self {
            cfg,
            agent,
            log_format,
            caches,
            next_due: vec![Instant::now(); count],
            consecutive_failures: vec![0; count],
        })
    }

    fn try_reload(&mut self, config_path: &Path, log_format_override: Option<LogFormat>) {
        let new_cfg = match CloudConfig::from_file(config_path) {
            Ok(c) if !c.feeds.is_empty() => c,
            Ok(_) => {
                emit_log(
                    self.log_format,
                    "error",
                    "cloud_reload_error",
                    || {
                        "[spritz-cloud] ERROR SIGHUP reload rejected: no enabled feeds (keeping previous config)".into()
                    },
                    || json!({ "error": "no enabled feeds found in cloud config" }),
                );
                return;
            }
            Err(e) => {
                emit_log(
                    self.log_format,
                    "error",
                    "cloud_reload_error",
                    || {
                        format!(
                            "[spritz-cloud] ERROR SIGHUP reload rejected (keeping previous config): {e}"
                        )
                    },
                    || json!({ "error": e }),
                );
                return;
            }
        };

        let new_agent = match build_agent(new_cfg.request_timeout, new_cfg.ca_cert.as_deref()) {
            Ok(a) => a,
            Err(e) => {
                emit_log(
                    self.log_format,
                    "error",
                    "cloud_reload_error",
                    || {
                        format!(
                            "[spritz-cloud] ERROR SIGHUP reload rejected (keeping previous config): {e}"
                        )
                    },
                    || json!({ "error": e }),
                );
                return;
            }
        };

        // Preserve monotonic anti-rollback serials for surviving feeds whose identity
        // (name, url, feed_id, public_key) did not change (taking max with on-disk serial),
        // while clearing HTTP ETag/Last-Modified so SIGHUP forces a fresh sync.
        let prev_serials: HashMap<FeedIdentityKey, u64> = self
            .cfg
            .feeds
            .iter()
            .zip(self.caches.iter())
            .filter_map(|(f, c)| c.last_serial.map(|s| (feed_identity_key(f), s)))
            .collect();

        let new_caches: Vec<FeedHttpCache> = new_cfg
            .feeds
            .iter()
            .map(|f| {
                let mut cache = FeedHttpCache::seeded_from_disk(f);
                if let Some(&prev) = prev_serials.get(&feed_identity_key(f)) {
                    cache.last_serial = Some(cache.last_serial.map_or(prev, |d| d.max(prev)));
                }
                cache
            })
            .collect();

        let count = new_cfg.feeds.len();
        self.log_format = log_format_override.unwrap_or(new_cfg.log_format);
        self.cfg = new_cfg;
        self.agent = new_agent;
        self.caches = new_caches;
        self.next_due = vec![Instant::now(); count];
        self.consecutive_failures = vec![0; count];

        emit_log(
            self.log_format,
            "info",
            "cloud_reload",
            || {
                format!(
                    "[spritz-cloud] reloaded '{}' (feeds={})",
                    config_path.display(),
                    self.cfg.feeds.len()
                )
            },
            || {
                json!({
                    "config_path": config_path.display().to_string(),
                    "feeds": self.cfg.feeds.len(),
                })
            },
        );
    }
}

fn run_daemon(config_path: &Path, log_format_override: Option<LogFormat>) -> Result<(), String> {
    let initial_cfg = CloudConfig::from_file(config_path)?;
    let mut rt = CloudRuntime::from_config(initial_cfg, log_format_override)?;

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
                "[spritz-cloud] started (output_dir={}, feeds={})",
                rt.cfg.output_dir.display(),
                rt.cfg.feeds.len()
            )
        },
        || {
            json!({
                "output_dir": rt.cfg.output_dir.display().to_string(),
                "feeds": rt.cfg.feeds.len(),
            })
        },
    );

    while !shutdown.load(Ordering::Relaxed) {
        if reload_requested.swap(false, Ordering::AcqRel) {
            rt.try_reload(config_path, log_format_override);
        }

        let now = Instant::now();
        for idx in 0..rt.cfg.feeds.len() {
            if shutdown.load(Ordering::Relaxed) {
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
                    rt.next_due[idx] = Instant::now() + feed.interval;
                }
                Err(e) => {
                    rt.consecutive_failures[idx] = rt.consecutive_failures[idx].saturating_add(1);
                    let retry = compute_retry_backoff(
                        feed.interval,
                        rt.consecutive_failures[idx],
                        &feed.name,
                    );
                    emit_log(
                        rt.log_format,
                        "error",
                        "feed_sync_error",
                        || {
                            format!(
                                "[spritz-cloud] ERROR syncing feed '{}': {e}; retrying in {}s",
                                feed.name,
                                retry.as_secs()
                            )
                        },
                        || {
                            json!({
                                "feed": feed.name,
                                "error": e,
                                "retry_secs": retry.as_secs(),
                                "consecutive_failures": rt.consecutive_failures[idx],
                            })
                        },
                    );
                    rt.next_due[idx] = Instant::now() + retry;
                }
            }
        }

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

    emit_log(
        rt.log_format,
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
}
