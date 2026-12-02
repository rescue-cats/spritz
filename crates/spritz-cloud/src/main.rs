mod config;
mod sync;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};

use config::{CloudConfig, DEFAULT_CLOUD_CONFIG_PATH};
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
    },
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
        Commands::Run { config } => run_daemon(&config),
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
        let mut cache = FeedHttpCache::default();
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

fn run_daemon(config_path: &Path) -> Result<(), String> {
    let mut cfg = CloudConfig::from_file(config_path)?;
    if cfg.feeds.is_empty() {
        return Err("no enabled feeds found in cloud config".into());
    }

    let shutdown = Arc::new(AtomicBool::new(false));
    let reload_requested = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(&shutdown))
        .map_err(|e| format!("failed to register SIGINT handler: {e}"))?;
    signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(&shutdown))
        .map_err(|e| format!("failed to register SIGTERM handler: {e}"))?;
    signal_hook::flag::register(signal_hook::consts::SIGHUP, Arc::clone(&reload_requested))
        .map_err(|e| format!("failed to register SIGHUP handler: {e}"))?;

    let mut agent = build_agent(cfg.request_timeout, cfg.ca_cert.as_deref())?;
    let mut caches: Vec<FeedHttpCache> = vec![FeedHttpCache::default(); cfg.feeds.len()];
    let mut next_due: Vec<Instant> = vec![Instant::now(); cfg.feeds.len()];

    eprintln!(
        "[spritz-cloud] started (output_dir={}, feeds={})",
        cfg.output_dir.display(),
        cfg.feeds.len()
    );

    while !shutdown.load(Ordering::Relaxed) {
        if reload_requested.swap(false, Ordering::AcqRel) {
            match CloudConfig::from_file(config_path) {
                Ok(new_cfg) if !new_cfg.feeds.is_empty() => {
                    match build_agent(new_cfg.request_timeout, new_cfg.ca_cert.as_deref()) {
                        Ok(new_agent) => {
                            // Preserve monotonic anti-rollback serials for surviving feeds whose
                            // identity (name, url, feed_id, public_key) did not change, while
                            // clearing HTTP ETag/Last-Modified so SIGHUP forces a fresh sync.
                            let prev_serials: HashMap<
                                (String, String, Option<String>, Option<String>),
                                u64,
                            > = cfg
                                .feeds
                                .iter()
                                .zip(caches)
                                .filter_map(|(f, c)| {
                                    c.last_serial.map(|s| {
                                        (
                                            (
                                                f.name.clone(),
                                                f.url.clone(),
                                                f.policy.feed_id.clone(),
                                                f.policy.public_key_hex.clone(),
                                            ),
                                            s,
                                        )
                                    })
                                })
                                .collect();
                            caches = new_cfg
                                .feeds
                                .iter()
                                .map(|f| {
                                    let key = (
                                        f.name.clone(),
                                        f.url.clone(),
                                        f.policy.feed_id.clone(),
                                        f.policy.public_key_hex.clone(),
                                    );
                                    FeedHttpCache {
                                        last_serial: prev_serials.get(&key).copied(),
                                        ..FeedHttpCache::default()
                                    }
                                })
                                .collect();
                            cfg = new_cfg;
                            agent = new_agent;
                            next_due = vec![Instant::now(); cfg.feeds.len()];
                            eprintln!(
                                "[spritz-cloud] reloaded '{}' (feeds={})",
                                config_path.display(),
                                cfg.feeds.len()
                            );
                        }
                        Err(e) => {
                            eprintln!(
                                "[spritz-cloud] ERROR SIGHUP reload rejected (keeping previous config): {e}"
                            );
                        }
                    }
                }
                Ok(_) => {
                    eprintln!(
                        "[spritz-cloud] ERROR SIGHUP reload rejected: no enabled feeds (keeping previous config)"
                    );
                }
                Err(e) => {
                    eprintln!(
                        "[spritz-cloud] ERROR SIGHUP reload rejected (keeping previous config): {e}"
                    );
                }
            }
        }

        let now = Instant::now();
        for (idx, feed) in cfg.feeds.iter().enumerate() {
            if shutdown.load(Ordering::Relaxed) {
                break;
            }
            if now < next_due[idx] {
                continue;
            }
            match sync_feed(&agent, feed, &mut caches[idx]) {
                Ok(SyncOutcome::Updated {
                    v4_cidrs,
                    v6_cidrs,
                    bytes,
                }) => {
                    eprintln!(
                        "[spritz-cloud] synced feed '{}' -> '{}' (v4={v4_cidrs}, v6={v6_cidrs}, bytes={bytes})",
                        feed.name,
                        feed.output_path.display()
                    );
                    next_due[idx] = Instant::now() + feed.interval;
                }
                Ok(SyncOutcome::NotModified) => {
                    next_due[idx] = Instant::now() + feed.interval;
                }
                Err(e) => {
                    let retry = feed.interval.min(Duration::from_secs(300));
                    eprintln!(
                        "[spritz-cloud] ERROR syncing feed '{}': {e}; retrying in {}s",
                        feed.name,
                        retry.as_secs()
                    );
                    next_due[idx] = Instant::now() + retry;
                }
            }
        }

        thread::sleep(Duration::from_millis(500));
    }

    eprintln!("[spritz-cloud] shutting down");
    Ok(())
}
