mod feeds;
mod reload;
mod writer;

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::json;

use crate::config::{Config, JailConfig, LogFormat, LogSourceKind};
use crate::ip::{discover_local_interface_ips, IpKey};
use crate::logging::emit_json_log;
use crate::matcher::{JailMatcher, MatchScratch};
use crate::nft::NftClient;
use crate::source::{
    spawn_journald_tailer, spawn_multiplexed_file_tailer, BufferPool, ChildRegistry,
    FileSourceSpec, JournaldSourceSpec, LogEvent, MultiplexedFileTailer,
};
use crate::tracker::FailureTracker;

use feeds::FeedManager;
use reload::{carry_over_failure_trackers, prepare_reload, refresh_self_ignores, ReloadPlan};
use writer::{BanTrigger, NftWriterConfig, NftWriterHandle, WriterJailSpec, WriterReloadRequest};

const MAX_LINES_PER_BATCH: usize = 8192;
const MAX_BANS_PER_BATCH: usize = 256;

struct CompiledJail {
    config: JailConfig,
    matcher: JailMatcher,
    scratch: MatchScratch,
    tracker: FailureTracker,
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
    file_tailer: Option<MultiplexedFileTailer>,
    pool: BufferPool,
    rx: Receiver<LogEvent>,
    journal_handles: Vec<JoinHandle<()>>,
}

impl ActiveTailers {
    fn shutdown(self) {
        self.stop.store(true, Ordering::Relaxed);
        self.children.kill_all();
        if let Some(ft) = self.file_tailer {
            ft.wake_for_shutdown();
            drop(self.rx);
            ft.join();
        } else {
            drop(self.rx);
        }
        for h in self.journal_handles {
            let _ = h.join();
        }
    }
}

struct CompiledRuntime {
    jails: Vec<CompiledJail>,
    writer_jails: Vec<WriterJailSpec>,
    sources: Vec<SourceKey>,
    source_subscribers: Vec<Vec<usize>>,
}

fn compile_jails_and_sources(config: &Config) -> Result<CompiledRuntime, String> {
    if config.jails.is_empty() && config.feeds.is_empty() {
        return Err("no enabled jails or feeds found in configuration".into());
    }

    let mut compiled_jails = Vec::with_capacity(config.jails.len());
    let mut writer_jails = Vec::with_capacity(config.jails.len());
    let mut source_map: HashMap<SourceKey, usize> = HashMap::new();
    let mut sources: Vec<SourceKey> = Vec::new();
    let mut source_subscribers: Vec<Vec<usize>> = Vec::new();

    for jail_cfg in &config.jails {
        let matcher = JailMatcher::compile(
            &jail_cfg.fail_regexes,
            &jail_cfg.ignore_regexes,
            config.max_line_bytes,
        )?;
        let scratch = matcher.new_scratch();
        let tracker = FailureTracker::new(
            jail_cfg.find_time,
            jail_cfg.max_retries,
            jail_cfg.max_tracked_ips,
        );
        let jail_idx = compiled_jails.len();
        compiled_jails.push(CompiledJail {
            config: jail_cfg.clone(),
            matcher,
            scratch,
            tracker,
        });
        writer_jails.push(WriterJailSpec {
            name: Arc::from(jail_cfg.name.as_str()),
            ban_time: jail_cfg.ban_time,
            escalation: jail_cfg.escalation,
            max_tracked_ips: jail_cfg.max_tracked_ips,
        });

        let source_key = match &jail_cfg.source {
            LogSourceKind::File(path) => SourceKey::File(path.clone()),
            LogSourceKind::Journald {
                units,
                syslog_identifier,
            } => SourceKey::Journald {
                units: units.clone(),
                syslog_identifier: syslog_identifier.clone(),
            },
        };
        let source_id = match source_map.get(&source_key) {
            Some(&id) => id,
            None => {
                let id = sources.len();
                source_map.insert(source_key.clone(), id);
                sources.push(source_key);
                source_subscribers.push(Vec::new());
                id
            }
        };
        source_subscribers[source_id].push(jail_idx);
    }

    Ok(CompiledRuntime {
        jails: compiled_jails,
        writer_jails,
        sources,
        source_subscribers,
    })
}

fn spawn_tailers(config: &Config, sources: Vec<SourceKey>, log_format: LogFormat) -> ActiveTailers {
    let stop = Arc::new(AtomicBool::new(false));
    let children = Arc::new(ChildRegistry::default());
    // Each LogEvent carries up to a 64 KiB line-framed chunk, so 32 slots bounds in-flight RAM
    // to ~2 MiB while still holding ~25,000 lines during bursts.
    let (tx, rx) = mpsc::sync_channel::<LogEvent>(32);
    let pool = BufferPool::new(32);

    let mut file_specs: Vec<FileSourceSpec> = Vec::new();
    let mut journal_handles: Vec<JoinHandle<()>> = Vec::new();

    for (source_id, source_key) in sources.into_iter().enumerate() {
        match source_key {
            SourceKey::File(path) => {
                file_specs.push(FileSourceSpec {
                    source_id,
                    path,
                    start_at_end: true,
                });
            }
            SourceKey::Journald {
                units,
                syslog_identifier,
            } => {
                journal_handles.push(spawn_journald_tailer(
                    JournaldSourceSpec {
                        source_id,
                        journalctl_bin: config.journalctl_bin.clone(),
                        units,
                        syslog_identifier,
                        log_format,
                    },
                    tx.clone(),
                    Arc::clone(&stop),
                    Arc::clone(&children),
                    Some(pool.clone()),
                ));
            }
        }
    }

    let file_tailer = if file_specs.is_empty() {
        None
    } else {
        Some(spawn_multiplexed_file_tailer(
            file_specs,
            tx.clone(),
            Arc::clone(&stop),
            log_format,
            Some(pool.clone()),
        ))
    };
    drop(tx);

    ActiveTailers {
        stop,
        children,
        file_tailer,
        pool,
        rx,
        journal_handles,
    }
}

pub fn run_daemon(
    config_path: &Path,
    initial_config: &Config,
    dry_run: bool,
    log_format_override: Option<LogFormat>,
) -> Result<(), String> {
    let CompiledRuntime {
        jails: mut compiled_jails,
        writer_jails: initial_writer_jails,
        sources: initial_sources,
        mut source_subscribers,
    } = compile_jails_and_sources(initial_config)?;
    let mut active_cfg = initial_config.clone();
    let mut log_format = log_format_override.unwrap_or(active_cfg.log_format);

    let nft = NftClient::new(&active_cfg.nft_bin, &active_cfg.nft_table, dry_run)?
        .with_log_format(log_format);
    let enable_feeds = !active_cfg.feeds.is_empty();
    nft.init_with_options(
        &active_cfg.global_ignores,
        &active_cfg.ignore_interfaces,
        enable_feeds,
    )?;
    match log_format {
        LogFormat::Text => eprintln!(
            "[spritz] initialized nftables table 'inet {}' (dry_run={dry_run}, jails={}, feeds={}, ignore_interfaces={})",
            active_cfg.nft_table,
            active_cfg.jails.len(),
            active_cfg.feeds.len(),
            active_cfg.ignore_interfaces.len()
        ),
        LogFormat::Json => emit_json_log(
            "info",
            "init",
            json!({
                "table": active_cfg.nft_table,
                "dry_run": dry_run,
                "jails": active_cfg.jails.len(),
                "feeds": active_cfg.feeds.len(),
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

    let nft_writer = NftWriterHandle::spawn(NftWriterConfig {
        nft,
        global_ignores: active_cfg.global_ignores.clone(),
        ignore_interfaces: active_cfg.ignore_interfaces.clone(),
        enable_feeds,
        ban_set_policy: active_cfg.ban_set_policy,
        log_format,
        jail_specs: initial_writer_jails,
    });

    let mut feed_manager = FeedManager::new(active_cfg.feeds.clone(), log_format);
    if let Some((v4, v6)) = feed_manager.reload_all(log_format, true) {
        nft_writer.refresh_feeds(v4, v6);
    }

    let mut has_log_sources = !initial_sources.is_empty();
    let mut tailers = spawn_tailers(&active_cfg, initial_sources, log_format);

    let mut last_prune = Instant::now();
    let prune_interval = Duration::from_secs(60);

    // Only read /proc/net/* periodically when the user explicitly opted into ignore_self_refresh.
    let mut last_local_ips: Vec<IpAddr> =
        if active_cfg.ignore_self && active_cfg.ignore_self_refresh.is_some() {
            discover_local_interface_ips()
        } else {
            Vec::new()
        };
    let mut last_self_refresh = Instant::now();

    while !shutdown.load(Ordering::Relaxed) {
        if reload_requested.swap(false, Ordering::AcqRel) {
            let now = Instant::now();
            match prepare_reload(config_path, &active_cfg, dry_run, log_format_override) {
                Ok(ReloadPlan {
                    config: new_cfg,
                    nft: new_nft,
                    log_format: new_log_format,
                    full_init,
                    runtime:
                        CompiledRuntime {
                            jails: mut new_jails,
                            writer_jails: new_writer_jails,
                            sources: new_sources,
                            source_subscribers: new_subs,
                        },
                }) => match nft_writer.reload(WriterReloadRequest {
                    nft: new_nft,
                    ignores: new_cfg.global_ignores.clone(),
                    ignore_interfaces: new_cfg.ignore_interfaces.clone(),
                    enable_feeds: !new_cfg.feeds.is_empty(),
                    ban_set_policy: new_cfg.ban_set_policy,
                    log_format: new_log_format,
                    full_init,
                    new_jails: new_writer_jails,
                    now,
                }) {
                    Ok(()) => {
                        let old_jails = std::mem::take(&mut compiled_jails);
                        carry_over_failure_trackers(old_jails, &mut new_jails, now);
                        tailers.shutdown();
                        log_format = new_log_format;
                        has_log_sources = !new_sources.is_empty();
                        tailers = spawn_tailers(&new_cfg, new_sources, log_format);
                        let mut new_feed_manager =
                            FeedManager::new(new_cfg.feeds.clone(), log_format);
                        new_feed_manager.carry_over_serials(&feed_manager);
                        feed_manager = new_feed_manager;
                        if let Some((v4, v6)) = feed_manager.reload_all(log_format, true) {
                            nft_writer.refresh_feeds(v4, v6);
                        }
                        active_cfg = new_cfg;
                        compiled_jails = new_jails;
                        source_subscribers = new_subs;
                        last_local_ips = if active_cfg.ignore_self
                            && active_cfg.ignore_self_refresh.is_some()
                        {
                            discover_local_interface_ips()
                        } else {
                            Vec::new()
                        };
                        last_self_refresh = Instant::now();
                        match log_format {
                            LogFormat::Text => eprintln!(
                                "[spritz] reloaded config from '{}' (jails={}, feeds={}, ignored_v4={}, ignored_v6={}, ignore_interfaces={})",
                                config_path.display(),
                                active_cfg.jails.len(),
                                active_cfg.feeds.len(),
                                active_cfg.global_ignores.v4_cidrs().len(),
                                active_cfg.global_ignores.v6_cidrs().len(),
                                active_cfg.ignore_interfaces.len()
                            ),
                            LogFormat::Json => emit_json_log(
                                "info",
                                "reload",
                                json!({
                                    "config_path": config_path.display().to_string(),
                                    "jails": active_cfg.jails.len(),
                                    "feeds": active_cfg.feeds.len(),
                                    "ignored_v4": active_cfg.global_ignores.v4_cidrs().len(),
                                    "ignored_v6": active_cfg.global_ignores.v6_cidrs().len(),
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
                },
                Err(e) => match log_format {
                    LogFormat::Text => eprintln!(
                        "[spritz] ERROR SIGHUP reload rejected (keeping previous config active): {e}"
                    ),
                    LogFormat::Json => {
                        emit_json_log("error", "reload_error", json!({ "error": e }))
                    }
                },
            }
        }

        if has_log_sources {
            match tailers.rx.recv_timeout(Duration::from_millis(250)) {
                Ok(first_event) => {
                    let now = Instant::now();
                    let mut triggers: Vec<BanTrigger> = Vec::new();
                    let mut lines_processed = process_log_event(
                        &first_event,
                        &source_subscribers,
                        &mut compiled_jails,
                        now,
                        &mut triggers,
                    );
                    tailers.pool.recycle(first_event.data);

                    // Drain any already-queued chunks without blocking so attack bursts coalesce into
                    // a single atomic `nft -f -` transaction while single bans dispatch immediately.
                    while lines_processed < MAX_LINES_PER_BATCH
                        && triggers.len() < MAX_BANS_PER_BATCH
                    {
                        match tailers.rx.try_recv() {
                            Ok(ev) => {
                                lines_processed += process_log_event(
                                    &ev,
                                    &source_subscribers,
                                    &mut compiled_jails,
                                    now,
                                    &mut triggers,
                                );
                                tailers.pool.recycle(ev.data);
                            }
                            Err(_) => break,
                        }
                    }

                    if !triggers.is_empty() {
                        nft_writer.send_bans(triggers);
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        } else {
            std::thread::sleep(Duration::from_millis(250));
        }

        if !feed_manager.is_empty() && feed_manager.take_dirty() {
            // Brief coalesce delay so simultaneous `.list` + `.sig` atomic renames settle together.
            std::thread::sleep(Duration::from_millis(100));
            let _ = feed_manager.take_dirty();
            if let Some((v4, v6)) = feed_manager.reload_all(log_format, false) {
                nft_writer.refresh_feeds(v4, v6);
            }
        }

        if active_cfg.ignore_self {
            if let Some(refresh_interval) = active_cfg.ignore_self_refresh {
                if last_self_refresh.elapsed() >= refresh_interval {
                    last_self_refresh = Instant::now();
                    let current_local_ips = discover_local_interface_ips();
                    if current_local_ips != last_local_ips {
                        match refresh_self_ignores(
                            &mut active_cfg,
                            &mut compiled_jails,
                            &nft_writer,
                        ) {
                            Ok(()) => {
                                last_local_ips = current_local_ips;
                                match log_format {
                                    LogFormat::Text => eprintln!(
                                        "[spritz] refreshed ignore_self sets (ignored_v4={}, ignored_v6={})",
                                        active_cfg.global_ignores.v4_cidrs().len(),
                                        active_cfg.global_ignores.v6_cidrs().len()
                                    ),
                                    LogFormat::Json => emit_json_log(
                                        "info",
                                        "refresh_self",
                                        json!({
                                            "ignored_v4": active_cfg.global_ignores.v4_cidrs().len(),
                                            "ignored_v6": active_cfg.global_ignores.v6_cidrs().len(),
                                        }),
                                    ),
                                }
                            }
                            Err(e) => match log_format {
                                LogFormat::Text => eprintln!(
                                    "[spritz] ERROR failed to refresh ignore_self sets: {e}"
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
            }
            nft_writer.send_prune(now);
            if !feed_manager.is_empty() {
                if let Some((v4, v6)) = feed_manager.reload_all(log_format, false) {
                    nft_writer.refresh_feeds(v4, v6);
                }
            }
            last_prune = now;
        }
    }

    match log_format {
        LogFormat::Text => eprintln!(
            "[spritz] shutting down (preserving active bans in kernel table 'inet {}')",
            active_cfg.nft_table
        ),
        LogFormat::Json => emit_json_log(
            "info",
            "shutdown",
            json!({ "table": active_cfg.nft_table, "preserved_bans": true }),
        ),
    }
    tailers.shutdown();
    nft_writer.shutdown();
    Ok(())
}

fn process_log_event(
    event: &LogEvent,
    source_subscribers: &[Vec<usize>],
    compiled_jails: &mut [CompiledJail],
    now: Instant,
    triggers: &mut Vec<BanTrigger>,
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
                    triggers.push(BanTrigger { key, jail_idx, now });
                }
            }
        }
    }
    lines_processed
}
