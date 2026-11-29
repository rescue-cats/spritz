use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::json;

use crate::config::{Config, JailConfig, LogFormat, LogSourceKind};
use crate::ip::{discover_local_interface_ips, IgnoreList, IpKey};
use crate::logging::emit_json_log;
pub use crate::logging::format_utc_rfc3339;
use crate::matcher::{JailMatcher, MatchScratch};
use crate::nft::NftClient;
use crate::source::{
    spawn_file_tailer_with_hub, spawn_journald_tailer_with_format, ChildRegistry, FileWatcherHub,
    LogEvent,
};
use crate::tracker::{EscalationTracker, FailureTracker};

struct CompiledJail {
    config: JailConfig,
    matcher: JailMatcher,
    scratch: MatchScratch,
    tracker: FailureTracker,
    escalation: Option<EscalationTracker>,
}

struct PendingBan {
    key: IpKey,
    ban_time: Duration,
    strike: u32,
    jail_idx: usize,
    jail_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum SourceKey {
    File(PathBuf),
    Journald {
        units: Vec<String>,
        syslog_identifier: Option<String>,
    },
}

struct ActiveTailers {
    stop: Arc<AtomicBool>,
    children: Arc<ChildRegistry>,
    watcher_hub: Arc<FileWatcherHub>,
    rx: mpsc::Receiver<LogEvent>,
    handles: Vec<JoinHandle<()>>,
}

impl ActiveTailers {
    fn shutdown(self) {
        self.stop.store(true, Ordering::Relaxed);
        self.children.kill_all();
        self.watcher_hub.wake_all();
        drop(self.rx);
        for h in self.handles {
            let _ = h.join();
        }
    }
}

pub fn run_daemon(config: &Config, dry_run: bool) -> Result<(), String> {
    run_daemon_inner(None, config, dry_run, None)
}

pub fn run_daemon_with_path(
    config_path: &Path,
    config: &Config,
    dry_run: bool,
) -> Result<(), String> {
    run_daemon_inner(Some(config_path), config, dry_run, None)
}

pub fn run_daemon_with_options(
    config_path: &Path,
    config: &Config,
    dry_run: bool,
    log_format_override: Option<LogFormat>,
) -> Result<(), String> {
    run_daemon_inner(Some(config_path), config, dry_run, log_format_override)
}

struct CompiledRuntime {
    jails: Vec<CompiledJail>,
    sources: Vec<SourceKey>,
    source_subscribers: Vec<Vec<usize>>,
}

fn compile_jails_and_sources(config: &Config) -> Result<CompiledRuntime, String> {
    if config.jails.is_empty() {
        return Err("no enabled jails found in configuration".into());
    }

    let mut compiled_jails = Vec::with_capacity(config.jails.len());
    let mut source_map: HashMap<SourceKey, usize> = HashMap::new();
    let mut sources: Vec<SourceKey> = Vec::new();
    let mut source_subscribers: Vec<Vec<usize>> = Vec::new();

    for jail_cfg in &config.jails {
        let matcher = JailMatcher::compile(
            &jail_cfg.fail_regex,
            &jail_cfg.ignore_regex,
            config.max_line_bytes,
        )?;
        let scratch = matcher.new_scratch();
        let tracker = FailureTracker::new(
            jail_cfg.find_time,
            jail_cfg.max_retries,
            jail_cfg.max_tracked_ips,
        );
        let escalation = jail_cfg.escalation.map(|esc| {
            EscalationTracker::new(
                jail_cfg.ban_time,
                esc.multiplier,
                esc.max_ban_time,
                esc.window,
                jail_cfg.max_tracked_ips,
            )
        });
        let jail_idx = compiled_jails.len();
        compiled_jails.push(CompiledJail {
            config: jail_cfg.clone(),
            matcher,
            scratch,
            tracker,
            escalation,
        });

        let key = match &jail_cfg.source {
            LogSourceKind::File(p) => SourceKey::File(p.clone()),
            LogSourceKind::Journald {
                units,
                syslog_identifier,
            } => SourceKey::Journald {
                units: units.clone(),
                syslog_identifier: syslog_identifier.clone(),
            },
        };

        let source_id = if let Some(&id) = source_map.get(&key) {
            id
        } else {
            let id = sources.len();
            source_map.insert(key.clone(), id);
            sources.push(key);
            source_subscribers.push(Vec::new());
            id
        };
        source_subscribers[source_id].push(jail_idx);
    }

    Ok(CompiledRuntime {
        jails: compiled_jails,
        sources,
        source_subscribers,
    })
}

fn spawn_tailers(config: &Config, sources: Vec<SourceKey>, log_format: LogFormat) -> ActiveTailers {
    let stop = Arc::new(AtomicBool::new(false));
    let children = Arc::new(ChildRegistry::default());
    let watcher_hub = FileWatcherHub::new();
    // Each LogEvent carries up to a 64 KiB line-framed chunk, so 32 slots bounds in-flight RAM
    // to ~2 MiB while still holding ~25,000 lines during bursts.
    let (tx, rx) = mpsc::sync_channel::<LogEvent>(32);
    let mut handles = Vec::with_capacity(sources.len());

    for (source_id, source_key) in sources.into_iter().enumerate() {
        match source_key {
            SourceKey::File(path) => {
                handles.push(spawn_file_tailer_with_hub(
                    source_id,
                    path,
                    true,
                    tx.clone(),
                    Arc::clone(&stop),
                    Arc::clone(&watcher_hub),
                    log_format,
                ));
            }
            SourceKey::Journald {
                units,
                syslog_identifier,
            } => {
                handles.push(spawn_journald_tailer_with_format(
                    source_id,
                    config.journalctl_bin.clone(),
                    units,
                    syslog_identifier,
                    tx.clone(),
                    Arc::clone(&stop),
                    Arc::clone(&children),
                    log_format,
                ));
            }
        }
    }
    drop(tx);

    ActiveTailers {
        stop,
        children,
        watcher_hub,
        rx,
        handles,
    }
}

fn run_daemon_inner(
    config_path: Option<&Path>,
    initial_config: &Config,
    dry_run: bool,
    log_format_override: Option<LogFormat>,
) -> Result<(), String> {
    let CompiledRuntime {
        jails: mut compiled_jails,
        sources: initial_sources,
        mut source_subscribers,
    } = compile_jails_and_sources(initial_config)?;
    let mut active_cfg = initial_config.clone();
    let mut log_format = log_format_override.unwrap_or(active_cfg.log_format);

    let mut nft = NftClient::new(&active_cfg.nft_bin, &active_cfg.table_name, dry_run)?
        .with_log_format(log_format);
    nft.init_with_interfaces(&active_cfg.global_ignores, &active_cfg.ignore_interfaces)?;
    match log_format {
        LogFormat::Text => eprintln!(
            "[spritz] initialized nftables table 'inet {}' (dry_run={dry_run}, jails={}, ignore_interfaces={})",
            active_cfg.table_name,
            active_cfg.jails.len(),
            active_cfg.ignore_interfaces.len()
        ),
        LogFormat::Json => emit_json_log(
            "info",
            "init",
            json!({
                "table": active_cfg.table_name,
                "dry_run": dry_run,
                "jails": active_cfg.jails.len(),
                "ignore_interfaces": active_cfg.ignore_interfaces.len(),
            }),
        ),
    }

    let shutdown = Arc::new(AtomicBool::new(false));
    let reload_requested = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(&shutdown))
        .map_err(|e| format!("failed to register SIGINT handler: {e}"))?;
    signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(&shutdown))
        .map_err(|e| format!("failed to register SIGTERM handler: {e}"))?;
    signal_hook::flag::register(signal_hook::consts::SIGHUP, Arc::clone(&reload_requested))
        .map_err(|e| format!("failed to register SIGHUP handler: {e}"))?;

    let mut tailers = spawn_tailers(&active_cfg, initial_sources, log_format);

    let mut last_prune = Instant::now();
    let prune_interval = Duration::from_secs(60);

    // Rate-limit automatic nftables table self-healing if an external tool flushes the ruleset.
    let mut last_nft_recover: Option<Instant> = None;
    const NFT_RECOVER_COOLDOWN: Duration = Duration::from_secs(5);

    // Only read /proc/net/* periodically when the user explicitly opted into ignore_self_refresh.
    let mut last_local_ips: Vec<IpAddr> =
        if active_cfg.ignore_self && active_cfg.ignore_self_refresh.is_some() {
            discover_local_interface_ips()
        } else {
            Vec::new()
        };
    let mut last_self_refresh = Instant::now();

    const MAX_LINES_PER_BATCH: usize = 8192;
    const MAX_BANS_PER_BATCH: usize = 256;
    let mut pending_bans: Vec<PendingBan> = Vec::new();
    let mut nft_batch: Vec<(IpKey, Duration, String)> = Vec::new();

    while !shutdown.load(Ordering::Relaxed) {
        if reload_requested.swap(false, Ordering::AcqRel) {
            if let Some(path) = config_path {
                match reload_configuration(path, &active_cfg, dry_run, log_format_override) {
                    Ok(ReloadOutcome {
                        config: new_cfg,
                        nft: new_nft,
                        log_format: new_log_format,
                        runtime:
                            CompiledRuntime {
                                jails: new_jails,
                                sources: new_sources,
                                source_subscribers: new_subs,
                            },
                    }) => {
                        tailers.shutdown();
                        log_format = new_log_format;
                        tailers = spawn_tailers(&new_cfg, new_sources, log_format);
                        active_cfg = new_cfg;
                        nft = new_nft;
                        compiled_jails = new_jails;
                        source_subscribers = new_subs;
                        last_local_ips =
                            if active_cfg.ignore_self && active_cfg.ignore_self_refresh.is_some() {
                                discover_local_interface_ips()
                            } else {
                                Vec::new()
                            };
                        last_self_refresh = Instant::now();
                        match log_format {
                            LogFormat::Text => eprintln!(
                                "[spritz] reloaded config from '{}' (jails={}, whitelisted_v4={}, whitelisted_v6={}, ignore_interfaces={})",
                                path.display(),
                                active_cfg.jails.len(),
                                active_cfg.global_ignores.v4_cidrs().len(),
                                active_cfg.global_ignores.v6_cidrs().len(),
                                active_cfg.ignore_interfaces.len()
                            ),
                            LogFormat::Json => emit_json_log(
                                "info",
                                "reload",
                                json!({
                                    "config_path": path.display().to_string(),
                                    "jails": active_cfg.jails.len(),
                                    "whitelisted_v4": active_cfg.global_ignores.v4_cidrs().len(),
                                    "whitelisted_v6": active_cfg.global_ignores.v6_cidrs().len(),
                                    "ignore_interfaces": active_cfg.ignore_interfaces.len(),
                                }),
                            ),
                        }
                    }
                    Err(e) => match log_format {
                        LogFormat::Text => eprintln!(
                            "[spritz] ERROR SIGHUP reload rejected (keeping previous config active): {e}"
                        ),
                        LogFormat::Json => {
                            emit_json_log("error", "reload_error", json!({ "error": e }))
                        }
                    },
                }
            } else {
                match log_format {
                    LogFormat::Text => eprintln!(
                        "[spritz] warn: SIGHUP received but daemon has no config file path"
                    ),
                    LogFormat::Json => emit_json_log(
                        "warn",
                        "reload_skipped",
                        json!({ "reason": "no config file path" }),
                    ),
                }
            }
        }

        match tailers.rx.recv_timeout(Duration::from_millis(250)) {
            Ok(first_event) => {
                let now = Instant::now();
                pending_bans.clear();
                let mut lines_processed = process_log_event(
                    &first_event,
                    &source_subscribers,
                    &mut compiled_jails,
                    now,
                    &mut pending_bans,
                );

                // Drain any already-queued chunks without blocking so attack bursts coalesce into
                // a single atomic `nft -f -` transaction while single bans flush immediately.
                while lines_processed < MAX_LINES_PER_BATCH
                    && pending_bans.len() < MAX_BANS_PER_BATCH
                {
                    match tailers.rx.try_recv() {
                        Ok(ev) => {
                            lines_processed += process_log_event(
                                &ev,
                                &source_subscribers,
                                &mut compiled_jails,
                                now,
                                &mut pending_bans,
                            );
                        }
                        Err(_) => break,
                    }
                }

                if !pending_bans.is_empty() {
                    nft_batch.clear();
                    nft_batch.extend(
                        pending_bans
                            .iter()
                            .map(|pb| (pb.key, pb.ban_time, pb.jail_name.clone())),
                    );

                    let mut batch_res = nft.ban_batch(&nft_batch);

                    // Self-healing recovery: if an external tool (e.g. `systemctl restart nftables`,
                    // `ufw`, `firewalld`, or `spritz teardown`) removed `table inet <name>`, rebuild
                    // the table/sets/rules once per cooldown and retry the batch atomically.
                    if let Err(ref err) = batch_res {
                        if NftClient::is_missing_table_or_set_error(err)
                            && last_nft_recover
                                .map(|t| t.elapsed() >= NFT_RECOVER_COOLDOWN)
                                .unwrap_or(true)
                        {
                            last_nft_recover = Some(Instant::now());
                            match log_format {
                                LogFormat::Text => eprintln!(
                                    "[spritz] warn: nftables table 'inet {}' missing ({err}); re-initializing",
                                    active_cfg.table_name
                                ),
                                LogFormat::Json => emit_json_log(
                                    "warn",
                                    "nft_table_missing",
                                    json!({ "table": active_cfg.table_name, "error": err }),
                                ),
                            }
                            match nft.init_with_interfaces(
                                &active_cfg.global_ignores,
                                &active_cfg.ignore_interfaces,
                            ) {
                                Ok(()) => {
                                    match log_format {
                                        LogFormat::Text => eprintln!(
                                            "[spritz] recovered nftables table 'inet {}'",
                                            active_cfg.table_name
                                        ),
                                        LogFormat::Json => emit_json_log(
                                            "info",
                                            "nft_table_recovered",
                                            json!({ "table": active_cfg.table_name }),
                                        ),
                                    }
                                    batch_res = nft.ban_batch(&nft_batch);
                                }
                                Err(re) => match log_format {
                                    LogFormat::Text => eprintln!(
                                        "[spritz] ERROR failed to recover nftables table 'inet {}': {re}",
                                        active_cfg.table_name
                                    ),
                                    LogFormat::Json => emit_json_log(
                                        "error",
                                        "nft_table_recover_error",
                                        json!({ "table": active_cfg.table_name, "error": re }),
                                    ),
                                },
                            }
                        }
                    }

                    match batch_res {
                        Ok(()) => {
                            for pb in &pending_bans {
                                commit_and_log_ban(pb, &mut compiled_jails, now, log_format);
                            }
                        }
                        Err(e) => {
                            match log_format {
                                LogFormat::Text => eprintln!(
                                    "[spritz] ERROR failed to apply ban batch ({} entries): {e}",
                                    pending_bans.len()
                                ),
                                LogFormat::Json => emit_json_log(
                                    "error",
                                    "ban_batch_error",
                                    json!({ "count": pending_bans.len(), "error": e }),
                                ),
                            }
                            if pending_bans.len() > 1 {
                                for pb in &pending_bans {
                                    match nft.ban(pb.key, pb.ban_time, &pb.jail_name) {
                                        Ok(()) => {
                                            commit_and_log_ban(
                                                pb,
                                                &mut compiled_jails,
                                                now,
                                                log_format,
                                            );
                                        }
                                        Err(ie) => match log_format {
                                            LogFormat::Text => eprintln!(
                                                "[spritz] ERROR failed to ban ip={} jail={}: {ie}",
                                                pb.key, pb.jail_name
                                            ),
                                            LogFormat::Json => emit_json_log(
                                                "error",
                                                "ban_error",
                                                json!({
                                                    "ip": pb.key.to_string(),
                                                    "jail": pb.jail_name,
                                                    "error": ie,
                                                }),
                                            ),
                                        },
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }

        if active_cfg.ignore_self {
            if let Some(refresh_interval) = active_cfg.ignore_self_refresh {
                if last_self_refresh.elapsed() >= refresh_interval {
                    last_self_refresh = Instant::now();
                    let current_local_ips = discover_local_interface_ips();
                    if current_local_ips != last_local_ips {
                        match refresh_self_ignores(&mut active_cfg, &mut compiled_jails, &nft) {
                            Ok(()) => {
                                last_local_ips = current_local_ips;
                                match log_format {
                                    LogFormat::Text => eprintln!(
                                        "[spritz] refreshed ignore_self whitelist (whitelisted_v4={}, whitelisted_v6={})",
                                        active_cfg.global_ignores.v4_cidrs().len(),
                                        active_cfg.global_ignores.v6_cidrs().len()
                                    ),
                                    LogFormat::Json => emit_json_log(
                                        "info",
                                        "refresh_self",
                                        json!({
                                            "whitelisted_v4": active_cfg.global_ignores.v4_cidrs().len(),
                                            "whitelisted_v6": active_cfg.global_ignores.v6_cidrs().len(),
                                        }),
                                    ),
                                }
                            }
                            Err(e) => match log_format {
                                LogFormat::Text => eprintln!(
                                    "[spritz] ERROR failed to refresh ignore_self whitelist: {e}"
                                ),
                                LogFormat::Json => emit_json_log(
                                    "error",
                                    "refresh_self_error",
                                    json!({ "error": e }),
                                ),
                            },
                        }
                    }
                }
            }
        }

        if last_prune.elapsed() >= prune_interval {
            let now = Instant::now();
            for jail in &mut compiled_jails {
                jail.tracker.prune(now);
                if let Some(ref mut esc) = jail.escalation {
                    esc.prune(now);
                }
            }
            last_prune = now;
        }
    }

    match log_format {
        LogFormat::Text => eprintln!(
            "[spritz] shutting down (preserving active bans in kernel table 'inet {}')",
            active_cfg.table_name
        ),
        LogFormat::Json => emit_json_log(
            "info",
            "shutdown",
            json!({ "table": active_cfg.table_name, "preserved_bans": true }),
        ),
    }
    tailers.shutdown();
    Ok(())
}

struct ReloadOutcome {
    config: Config,
    nft: NftClient,
    log_format: LogFormat,
    runtime: CompiledRuntime,
}

fn reload_configuration(
    config_path: &Path,
    current_cfg: &Config,
    dry_run: bool,
    log_format_override: Option<LogFormat>,
) -> Result<ReloadOutcome, String> {
    let new_cfg = Config::from_file(config_path)?;
    if new_cfg.table_name != current_cfg.table_name {
        return Err(format!(
            "cannot change global.table_name on SIGHUP ('{}' -> '{}'); restart spritz instead",
            current_cfg.table_name, new_cfg.table_name
        ));
    }
    let runtime = compile_jails_and_sources(&new_cfg)?;
    let log_format = log_format_override.unwrap_or(new_cfg.log_format);
    let new_nft =
        NftClient::new(&new_cfg.nft_bin, &new_cfg.table_name, dry_run)?.with_log_format(log_format);
    new_nft.init_with_interfaces(&new_cfg.global_ignores, &new_cfg.ignore_interfaces)?;
    Ok(ReloadOutcome {
        config: new_cfg,
        nft: new_nft,
        log_format,
        runtime,
    })
}

fn refresh_self_ignores(
    active_cfg: &mut Config,
    compiled_jails: &mut [CompiledJail],
    nft: &NftClient,
) -> Result<(), String> {
    let new_global = IgnoreList::from_options(
        &active_cfg.raw_global_ignore_ips,
        active_cfg.include_default_ignores,
        true,
    )?;
    nft.refresh_whitelists(&new_global)?;
    for jail in compiled_jails.iter_mut() {
        let mut updated = new_global.clone();
        if !jail.config.raw_ignore_ips.is_empty() {
            let extra = IgnoreList::from_strings(&jail.config.raw_ignore_ips, false)?;
            updated.extend_from(&extra);
        }
        jail.config.ignore_ips = updated;
    }
    active_cfg.global_ignores = new_global;
    Ok(())
}

fn commit_and_log_ban(
    pb: &PendingBan,
    compiled_jails: &mut [CompiledJail],
    now: Instant,
    log_format: LogFormat,
) {
    let (ban_time, strike) = match compiled_jails
        .get_mut(pb.jail_idx)
        .and_then(|j| j.escalation.as_mut())
    {
        Some(esc) => esc.record_ban(pb.key, now),
        None => (pb.ban_time, pb.strike),
    };
    match log_format {
        LogFormat::Text => {
            if strike > 1 {
                eprintln!(
                    "[spritz] BAN jail={} ip={} timeout={}s strike={}",
                    pb.jail_name,
                    pb.key,
                    ban_time.as_secs(),
                    strike
                );
            } else {
                eprintln!(
                    "[spritz] BAN jail={} ip={} timeout={}s",
                    pb.jail_name,
                    pb.key,
                    ban_time.as_secs()
                );
            }
        }
        LogFormat::Json => emit_json_log(
            "info",
            "ban",
            json!({
                "jail": pb.jail_name,
                "ip": pb.key.to_string(),
                "timeout_secs": ban_time.as_secs(),
                "strike": strike,
            }),
        ),
    }
}

fn process_log_event(
    event: &LogEvent,
    source_subscribers: &[Vec<usize>],
    compiled_jails: &mut [CompiledJail],
    now: Instant,
    pending_bans: &mut Vec<PendingBan>,
) -> usize {
    let mut lines_processed = 0usize;
    let Some(jail_indices) = source_subscribers.get(event.source_id) else {
        return 0;
    };

    for line in event.lines() {
        lines_processed += 1;
        for &jail_idx in jail_indices {
            let jail = &mut compiled_jails[jail_idx];
            if let Some(raw_ip) = jail
                .matcher
                .match_line_with_scratch(line, &mut jail.scratch)
            {
                let key = IpKey::from_ip(raw_ip);
                if key.is_unbannable_special() || jail.config.ignore_ips.contains_key(key) {
                    continue;
                }
                if jail.tracker.record_failure(key, now) {
                    let (ban_time, strike) = match jail.escalation.as_ref() {
                        Some(esc) => {
                            let extra_pending = pending_bans
                                .iter()
                                .filter(|pb| pb.jail_idx == jail_idx && pb.key == key)
                                .count() as u32;
                            esc.preview_ban(key, now, extra_pending)
                        }
                        None => (jail.config.ban_time, 1),
                    };
                    pending_bans.push(PendingBan {
                        key,
                        ban_time,
                        strike,
                        jail_idx,
                        jail_name: jail.config.name.clone(),
                    });
                }
            }
        }
    }
    lines_processed
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::UNIX_EPOCH;

    #[test]
    fn formats_utc_rfc3339_timestamps_accurately() {
        assert_eq!(format_utc_rfc3339(UNIX_EPOCH), "1970-01-01T00:00:00Z");
        // 2026-11-27T01:23:45Z
        let t = UNIX_EPOCH + Duration::from_secs(1_795_742_625);
        assert_eq!(format_utc_rfc3339(t), "2026-11-27T01:23:45Z");
    }
}
