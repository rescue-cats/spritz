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
use crate::ip::{discover_local_interface_ips, IgnoreList, IpKey};
use crate::logging::{emit_json_log, emit_log};
use crate::matcher::{JailMatcher, MatchScratch};
use crate::nft::NftClient;
use crate::source::{
    spawn_journald_tailer, spawn_multiplexed_file_tailer, BufferPool, ChildRegistry,
    FileSourceSpec, JournaldSourceSpec, LogEvent, MultiplexedFileTailer,
};
use crate::tracker::FailureTracker;

use reload::{carry_over_failure_trackers, prepare_reload, refresh_self_ignores, ReloadPlan};
use writer::{BanTrigger, NftWriterConfig, NftWriterHandle, WriterJailSpec, WriterReloadRequest};

const MAX_LINES_PER_BATCH: usize = 8192;
const MAX_BANS_PER_BATCH: usize = 256;
const FEED_DEBOUNCE: Duration = Duration::from_millis(100);
const PRUNE_INTERVAL: Duration = Duration::from_secs(60);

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
        matches: Vec<String>,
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

pub(super) fn merge_jail_ignores(config: &Config) -> Result<IgnoreList, String> {
    let mut raw: Vec<String> = Vec::new();
    for jail in &config.jails {
        raw.extend(jail.raw_ignore_ips.iter().cloned());
    }
    IgnoreList::from_strings(&raw, false)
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
                matches,
            } => SourceKey::Journald {
                units: units.clone(),
                syslog_identifier: syslog_identifier.clone(),
                matches: matches.clone(),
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
                matches,
            } => {
                journal_handles.push(spawn_journald_tailer(
                    JournaldSourceSpec {
                        source_id,
                        journalctl_bin: config.journalctl_bin.clone(),
                        units,
                        syslog_identifier,
                        matches,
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

fn initial_local_ips(cfg: &Config) -> Vec<IpAddr> {
    // Only read /proc/net/* periodically when the user explicitly opted into ignore_self_refresh.
    if cfg.ignore_self && cfg.ignore_self_refresh.is_some() {
        discover_local_interface_ips()
    } else {
        Vec::new()
    }
}

struct DaemonLoop {
    active_cfg: Config,
    log_format: LogFormat,
    compiled_jails: Vec<CompiledJail>,
    source_subscribers: Vec<Vec<usize>>,
    has_log_sources: bool,
    tailers: ActiveTailers,
    nft_writer: NftWriterHandle,
    feed_dirty_since: Option<Instant>,
    last_local_ips: Vec<IpAddr>,
    last_self_refresh: Instant,
    last_prune: Instant,
}

impl DaemonLoop {
    fn handle_sighup_reload(
        &mut self,
        config_path: &Path,
        dry_run: bool,
        log_format_override: Option<LogFormat>,
    ) {
        let now = Instant::now();
        let plan = match prepare_reload(config_path, &self.active_cfg, dry_run, log_format_override)
        {
            Ok(plan) => plan,
            Err(e) => {
                self.log_reload_error(&e);
                return;
            }
        };

        let ReloadPlan {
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
        } = plan;

        let new_jail_ignores = match merge_jail_ignores(&new_cfg) {
            Ok(ig) => ig,
            Err(e) => {
                self.log_reload_error(&e);
                return;
            }
        };

        if let Err(e) = self.nft_writer.reload(WriterReloadRequest {
            nft: new_nft,
            ignores: new_cfg.global_ignores.clone(),
            jail_ignores: new_jail_ignores,
            ignore_interfaces: new_cfg.ignore_interfaces.clone(),
            feeds: new_cfg.feeds.clone(),
            ban_set_policy: new_cfg.ban_set_policy,
            log_format: new_log_format,
            signal_socket: new_cfg.signal_socket.clone(),
            full_init,
            new_jails: new_writer_jails,
            now,
        }) {
            self.log_reload_error(&e);
            return;
        }

        let old_jails = std::mem::take(&mut self.compiled_jails);
        carry_over_failure_trackers(old_jails, &mut new_jails, now);

        let old_tailers = std::mem::replace(
            &mut self.tailers,
            spawn_tailers(&new_cfg, new_sources.clone(), new_log_format),
        );
        old_tailers.shutdown();

        self.log_format = new_log_format;
        self.has_log_sources = !new_sources.is_empty();
        self.feed_dirty_since = None;
        let _ = self.nft_writer.take_feed_dirty();
        self.last_local_ips = initial_local_ips(&new_cfg);
        self.last_self_refresh = Instant::now();
        self.active_cfg = new_cfg;
        self.compiled_jails = new_jails;
        self.source_subscribers = new_subs;

        emit_log(
            self.log_format,
            "info",
            "reload",
            || {
                format!(
                    "[spritz] reloaded config from '{}' (jails={}, feeds={}, ignored_v4={}, ignored_v6={}, ignore_interfaces={})",
                    config_path.display(),
                    self.active_cfg.jails.len(),
                    self.active_cfg.feeds.len(),
                    self.active_cfg.global_ignores.v4_cidrs().len(),
                    self.active_cfg.global_ignores.v6_cidrs().len(),
                    self.active_cfg.ignore_interfaces.len()
                )
            },
            || {
                json!({
                    "config_path": config_path.display().to_string(),
                    "jails": self.active_cfg.jails.len(),
                    "feeds": self.active_cfg.feeds.len(),
                    "ignored_v4": self.active_cfg.global_ignores.v4_cidrs().len(),
                    "ignored_v6": self.active_cfg.global_ignores.v6_cidrs().len(),
                    "ignore_interfaces": self.active_cfg.ignore_interfaces.len(),
                })
            },
        );
    }

    fn log_reload_error(&self, err: &str) {
        emit_log(
            self.log_format,
            "error",
            "reload_error",
            || {
                format!(
                    "[spritz] ERROR SIGHUP reload rejected (keeping previous config active): {err}"
                )
            },
            || json!({ "error": err }),
        );
    }

    /// Wait for the next log event (up to `wait_timeout`) and drain queued bursts without blocking.
    /// Returns `false` if the log channel disconnected.
    fn poll_log_events(&mut self, wait_timeout: Duration) -> bool {
        if !self.has_log_sources {
            std::thread::sleep(wait_timeout);
            return true;
        }
        match self.tailers.rx.recv_timeout(wait_timeout) {
            Ok(first_event) => {
                let now = Instant::now();
                let mut triggers: Vec<BanTrigger> = Vec::new();
                let mut lines_processed = process_log_event(
                    &first_event,
                    &self.source_subscribers,
                    &mut self.compiled_jails,
                    now,
                    &mut triggers,
                );
                self.tailers.pool.recycle(first_event.data);

                // Drain any already-queued chunks without blocking so attack bursts coalesce into
                // a single atomic `nft -f -` transaction while single bans dispatch immediately.
                while lines_processed < MAX_LINES_PER_BATCH && triggers.len() < MAX_BANS_PER_BATCH {
                    match self.tailers.rx.try_recv() {
                        Ok(ev) => {
                            lines_processed += process_log_event(
                                &ev,
                                &self.source_subscribers,
                                &mut self.compiled_jails,
                                now,
                                &mut triggers,
                            );
                            self.tailers.pool.recycle(ev.data);
                        }
                        Err(_) => break,
                    }
                }

                if !triggers.is_empty() {
                    self.nft_writer.send_bans(triggers);
                }
                true
            }
            Err(mpsc::RecvTimeoutError::Timeout) => true,
            Err(mpsc::RecvTimeoutError::Disconnected) => false,
        }
    }

    /// Non-blocking 100ms coalesce debounce for feed inotify events so simultaneous `.list` + `.sig`
    /// atomic renames settle together without pausing log ingestion. Actual disk reading and Ed25519
    /// verification execute asynchronously on the `nft-writer` thread.
    fn maybe_dispatch_feed_reload(&mut self) {
        if self.active_cfg.feeds.is_empty() {
            return;
        }
        if self.nft_writer.take_feed_dirty() {
            self.feed_dirty_since = Some(Instant::now());
        }
        if let Some(dirty_at) = self.feed_dirty_since {
            if dirty_at.elapsed() >= FEED_DEBOUNCE && self.nft_writer.reload_feeds(false) {
                self.feed_dirty_since = None;
            }
        }
    }

    fn maybe_refresh_self_ignores(&mut self) {
        if !self.active_cfg.ignore_self {
            return;
        }
        let Some(refresh_interval) = self.active_cfg.ignore_self_refresh else {
            return;
        };
        if self.last_self_refresh.elapsed() < refresh_interval {
            return;
        }
        self.last_self_refresh = Instant::now();
        let current_local_ips = discover_local_interface_ips();
        if current_local_ips == self.last_local_ips {
            return;
        }
        match refresh_self_ignores(
            &mut self.active_cfg,
            &mut self.compiled_jails,
            &self.nft_writer,
        ) {
            Ok(()) => {
                self.last_local_ips = current_local_ips;
                emit_log(
                    self.log_format,
                    "info",
                    "refresh_self",
                    || {
                        format!(
                            "[spritz] refreshed ignore_self sets (ignored_v4={}, ignored_v6={})",
                            self.active_cfg.global_ignores.v4_cidrs().len(),
                            self.active_cfg.global_ignores.v6_cidrs().len()
                        )
                    },
                    || {
                        json!({
                            "ignored_v4": self.active_cfg.global_ignores.v4_cidrs().len(),
                            "ignored_v6": self.active_cfg.global_ignores.v6_cidrs().len(),
                        })
                    },
                );
            }
            Err(e) => emit_log(
                self.log_format,
                "error",
                "refresh_self_error",
                || format!("[spritz] ERROR failed to refresh ignore_self sets: {e}"),
                || json!({ "error": e }),
            ),
        }
    }

    fn maybe_prune(&mut self) {
        if self.last_prune.elapsed() < PRUNE_INTERVAL {
            return;
        }
        let now = Instant::now();
        for jail in &mut self.compiled_jails {
            jail.tracker.prune(now);
        }
        self.nft_writer.send_prune(now);
        self.last_prune = now;
    }

    fn shutdown(self) {
        match self.log_format {
            LogFormat::Text => eprintln!(
                "[spritz] shutting down (preserving active bans in kernel table 'inet {}')",
                self.active_cfg.nft_table
            ),
            LogFormat::Json => emit_json_log(
                "info",
                "shutdown",
                json!({ "table": self.active_cfg.nft_table, "preserved_bans": true }),
            ),
        }
        self.tailers.shutdown();
        self.nft_writer.shutdown();
    }
}

pub fn run_daemon(
    config_path: &Path,
    initial_config: &Config,
    dry_run: bool,
    log_format_override: Option<LogFormat>,
) -> Result<(), String> {
    let CompiledRuntime {
        jails: compiled_jails,
        writer_jails: initial_writer_jails,
        sources: initial_sources,
        source_subscribers,
    } = compile_jails_and_sources(initial_config)?;
    let active_cfg = initial_config.clone();
    let log_format = log_format_override.unwrap_or(active_cfg.log_format);

    let nft = NftClient::new(&active_cfg.nft_bin, &active_cfg.nft_table, dry_run)?
        .with_log_format(log_format);
    let enable_feeds = active_cfg.has_block_feeds();
    let jail_ignores = merge_jail_ignores(&active_cfg)?;
    let feed_dirty = Arc::new(AtomicBool::new(false));
    let mut initial_feed_manager = feeds::FeedManager::new(
        active_cfg.feeds.clone(),
        Arc::clone(&feed_dirty),
        log_format,
    );
    let initial_feed_snap = initial_feed_manager.reload_all(log_format, true);
    let initial_effective_ignores = match &initial_feed_snap {
        Some(snap) if !snap.allow_v4.is_empty() || !snap.allow_v6.is_empty() => active_cfg
            .global_ignores
            .with_extra_cidrs(&snap.allow_v4, &snap.allow_v6),
        _ => active_cfg.global_ignores.clone(),
    };
    nft.init_with_options(
        &initial_effective_ignores,
        &active_cfg.ignore_interfaces,
        enable_feeds,
    )?;
    emit_log(
        log_format,
        "info",
        "init",
        || {
            format!(
                "[spritz] initialized nftables table 'inet {}' (dry_run={dry_run}, jails={}, feeds={}, ignore_interfaces={})",
                active_cfg.nft_table,
                active_cfg.jails.len(),
                active_cfg.feeds.len(),
                active_cfg.ignore_interfaces.len()
            )
        },
        || {
            json!({
                "table": active_cfg.nft_table,
                "dry_run": dry_run,
                "jails": active_cfg.jails.len(),
                "feeds": active_cfg.feeds.len(),
                "ignore_interfaces": active_cfg.ignore_interfaces.len(),
            })
        },
    );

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
        jail_ignores,
        ignore_interfaces: active_cfg.ignore_interfaces.clone(),
        feeds: active_cfg.feeds.clone(),
        preloaded_feeds: Some((initial_feed_manager, feed_dirty, initial_feed_snap)),
        ban_set_policy: active_cfg.ban_set_policy,
        log_format,
        signal_socket: active_cfg.signal_socket.clone(),
        jail_specs: initial_writer_jails,
    });

    let has_log_sources = !initial_sources.is_empty();
    let tailers = spawn_tailers(&active_cfg, initial_sources, log_format);
    let last_local_ips = initial_local_ips(&active_cfg);
    let now = Instant::now();

    let mut state = DaemonLoop {
        active_cfg,
        log_format,
        compiled_jails,
        source_subscribers,
        has_log_sources,
        tailers,
        nft_writer,
        feed_dirty_since: None,
        last_local_ips,
        last_self_refresh: now,
        last_prune: now,
    };

    while !shutdown.load(Ordering::Relaxed) {
        if reload_requested.swap(false, Ordering::AcqRel) {
            state.handle_sighup_reload(config_path, dry_run, log_format_override);
        }

        let wait_timeout = match state.feed_dirty_since {
            Some(dirty_at) => FEED_DEBOUNCE
                .saturating_sub(dirty_at.elapsed())
                .min(Duration::from_millis(50))
                .max(Duration::from_millis(5)),
            None => Duration::from_millis(250),
        };
        if !state.poll_log_events(wait_timeout) {
            break;
        }

        state.maybe_dispatch_feed_reload();
        state.maybe_refresh_self_ignores();
        state.maybe_prune();
    }

    state.shutdown();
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
