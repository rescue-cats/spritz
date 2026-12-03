use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ipnet::{Ipv4Net, Ipv6Net};
use serde_json::json;
use spritz_proto::ipc::{IpcEvent, SignalEmitter, IPC_PROTOCOL_VERSION};

use crate::config::{BanEscalation, BanSetPolicy, FeedConfig, FeedMode, LogFormat};
use crate::ip::{IgnoreList, IpKey};
use crate::logging::emit_json_log;
use crate::nft::{NftClient, NftError};
use crate::tracker::EscalationTracker;

use super::feeds::{FeedManager, FeedSnapshot};
use super::MAX_BANS_PER_BATCH;

const NFT_RECOVER_COOLDOWN: Duration = Duration::from_secs(5);
const RECENT_BAN_COOLDOWN: Duration = Duration::from_secs(2);
const MAX_RECENT_BANS: usize = 16_384;
/// Fallback memory ceiling for `ActiveBanState` when `max_active_bans = 0` (eviction disabled).
const UNBOUNDED_TRACKING_CAP: usize = 131_072;

#[derive(Debug, Clone)]
pub(super) struct WriterJailSpec {
    pub(super) name: Arc<str>,
    pub(super) ban_time: Duration,
    pub(super) escalation: Option<BanEscalation>,
    pub(super) max_tracked_ips: usize,
}

pub(super) struct WriterJailState {
    pub(super) name: Arc<str>,
    pub(super) ban_time: Duration,
    pub(super) escalation: Option<EscalationTracker>,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct BanTrigger {
    pub(super) key: IpKey,
    pub(super) jail_idx: usize,
    pub(super) now: Instant,
}

struct PendingWriterBan {
    key: IpKey,
    ban_time: Duration,
    strike: u32,
    jail_idx: usize,
    jail_name: Arc<str>,
    shed_comment: bool,
    now: Instant,
}

/// Tracks active kernel ban deadlines and parent-prefix child counts inside `nft-writer` to
/// power all 4 kernel-memory protection layers:
/// 1. Cross-jail / delayed-log ban-downgrade guard (F-07)
/// 2. Adaptive prefix coalescing (IPv6 `/64 -> /48`, optional IPv4 `/32 -> /24`)
/// 3. Pressure-scaled first-strike TTL & comment shedding
/// 4. Fail-closed soonest-to-expire eviction
#[derive(Default)]
struct ActiveBanState {
    bans: HashMap<IpKey, Instant>,
    /// Lazy-tombstone min-heap ordered by expiry deadline for amortized O(k log N) pruning and
    /// soonest-to-expire eviction (avoids O(N) scans and ~2 MiB per-batch Vec allocations at cap).
    expiry_heap: BinaryHeap<Reverse<(Instant, IpKey)>>,
    v6_48_children: HashMap<IpKey, HashSet<IpKey>>,
    v4_24_children: HashMap<IpKey, HashSet<IpKey>>,
}

impl ActiveBanState {
    fn len(&self) -> usize {
        self.bans.len()
    }

    fn clear(&mut self) {
        self.bans.clear();
        self.expiry_heap.clear();
        self.v6_48_children.clear();
        self.v4_24_children.clear();
    }

    fn compact_expiry_heap(&mut self) {
        self.expiry_heap.clear();
        self.expiry_heap
            .extend(self.bans.iter().map(|(&k, &until)| Reverse((until, k))));
        if self.expiry_heap.capacity() > 4096
            && self.expiry_heap.len().saturating_mul(4) < self.expiry_heap.capacity()
        {
            self.expiry_heap.shrink_to(self.bans.len().max(1024));
        }
    }

    fn is_covered(&self, key: IpKey, now: Instant, ban_time: Duration) -> bool {
        let new_until = now.checked_add(ban_time);
        if let Some(&existing_until) = self.bans.get(&key) {
            if existing_until > now && new_until.map(|u| u <= existing_until).unwrap_or(true) {
                return true;
            }
        }
        // If an enclosing `/48` or `/24` prefix ban is already active in the kernel, suppress
        // child `/64`/`/32` insertions for its remaining lifetime so buffered or ongoing rotation
        // floods cannot re-populate child sets right after promotion.
        let parent = key.parent_v6_48().or_else(|| key.parent_v4_24());
        if let Some(p) = parent {
            if let Some(&parent_until) = self.bans.get(&p) {
                if parent_until > now {
                    return true;
                }
            }
        }
        false
    }

    /// Compute effective ban duration and whether to shed the element comment under flood pressure.
    fn apply_pressure(
        effective_active: usize,
        ban_time: Duration,
        strike: u32,
        policy: BanSetPolicy,
    ) -> (Duration, bool) {
        if policy.ban_pressure_watermark == 0 || effective_active < policy.ban_pressure_watermark {
            return (ban_time, false);
        }
        // Under flood pressure, always shed element comments to reduce slab + JSON footprint.
        // Repeat offenders (strike > 1) keep their full escalated duration; first-strike noise
        // scales smoothly down toward `ban_pressure_min_time`.
        if strike > 1 {
            return (ban_time, true);
        }
        let min_time = policy.ban_pressure_min_time.min(ban_time);
        if min_time >= ban_time {
            return (ban_time, true);
        }
        let wm = policy.ban_pressure_watermark;
        let ceiling = if policy.max_active_bans > wm {
            policy.max_active_bans
        } else {
            wm.saturating_mul(2).max(wm + 1)
        };
        let span = ceiling.saturating_sub(wm).max(1);
        let over = effective_active.saturating_sub(wm).min(span);
        // Scale strictly below `ban_time` as soon as we cross the watermark so pressure relief
        // begins immediately and reaches `min_time` at `ceiling`.
        let frac = ((over + 1).min(span)) as f64 / span as f64;
        let base_s = ban_time.as_secs().max(1) as f64;
        let min_s = min_time.as_secs().max(1) as f64;
        let scaled = (base_s - (base_s - min_s) * frac).round().max(min_s) as u64;
        (Duration::from_secs(scaled.max(1)), true)
    }

    fn record(&mut self, key: IpKey, until: Instant, now: Instant, max_cap: usize) {
        let cap = if max_cap > 0 {
            max_cap.saturating_mul(2).max(4096)
        } else {
            UNBOUNDED_TRACKING_CAP
        };
        if self.bans.len() >= cap {
            self.prune(now);
            if self.bans.len() >= cap {
                self.clear();
            }
        }
        let (inserted, updated) = match self.bans.get_mut(&key) {
            Some(prev) => {
                if until > *prev {
                    *prev = until;
                    (false, true)
                } else {
                    (false, false)
                }
            }
            None => {
                self.bans.insert(key, until);
                (true, true)
            }
        };
        if updated {
            self.expiry_heap.push(Reverse((until, key)));
            if self.expiry_heap.len() > self.bans.len().saturating_mul(4).max(1024) {
                self.compact_expiry_heap();
            }
        }
        if inserted {
            if let Some(p) = key.parent_v6_48() {
                self.v6_48_children.entry(p).or_default().insert(key);
            } else if let Some(p) = key.parent_v4_24() {
                self.v4_24_children.entry(p).or_default().insert(key);
            }
        }
    }

    fn remove(&mut self, key: IpKey) {
        if self.bans.remove(&key).is_some() {
            if let Some(p) = key.parent_v6_48() {
                if let Some(set) = self.v6_48_children.get_mut(&p) {
                    set.remove(&key);
                    if set.is_empty() {
                        self.v6_48_children.remove(&p);
                    }
                }
            } else if let Some(p) = key.parent_v4_24() {
                if let Some(set) = self.v4_24_children.get_mut(&p) {
                    set.remove(&key);
                    if set.is_empty() {
                        self.v4_24_children.remove(&p);
                    }
                }
            }
        }
    }

    fn prune(&mut self, now: Instant) {
        while let Some(&Reverse((until, key))) = self.expiry_heap.peek() {
            if until > now {
                break;
            }
            self.expiry_heap.pop();
            if self.bans.get(&key) == Some(&until) {
                self.remove(key);
            }
        }
        if self.expiry_heap.len() > self.bans.len().saturating_mul(4).max(1024) {
            self.compact_expiry_heap();
        }
        if self.bans.capacity() > 4096 && self.bans.len().saturating_mul(4) < self.bans.capacity() {
            self.bans.shrink_to(self.bans.len().max(1024));
        }
        if self.v6_48_children.capacity() > 1024
            && self.v6_48_children.len().saturating_mul(4) < self.v6_48_children.capacity()
        {
            self.v6_48_children
                .shrink_to(self.v6_48_children.len().max(256));
        }
        if self.v4_24_children.capacity() > 1024
            && self.v4_24_children.len().saturating_mul(4) < self.v4_24_children.capacity()
        {
            self.v4_24_children
                .shrink_to(self.v4_24_children.len().max(256));
        }
    }

    /// Select up to `count` soonest-to-expire entries not in `excluded` for fail-closed eviction.
    fn pick_soonest_evictions(
        &mut self,
        count: usize,
        excluded: &HashSet<IpKey>,
        out: &mut Vec<IpKey>,
    ) {
        if count == 0 || self.bans.is_empty() {
            return;
        }
        let target_len = out.len().saturating_add(count);
        let mut repush: Vec<Reverse<(Instant, IpKey)>> =
            Vec::with_capacity(count.saturating_add(excluded.len()).min(256));
        while out.len() < target_len {
            let Some(entry @ Reverse((until, key))) = self.expiry_heap.pop() else {
                break;
            };
            // Skip stale tombstones from evicted/updated entries.
            if self.bans.get(&key) != Some(&until) {
                continue;
            }
            // Keep popped live entries in `repush` so a failed `nft` commit never loses track of
            // them; on a successful commit `self.remove(evicted)` turns them into cheap tombstones.
            repush.push(entry);
            if excluded.contains(&key) {
                continue;
            }
            out.push(key);
        }
        for entry in repush {
            self.expiry_heap.push(entry);
        }
    }
}

pub(super) struct NftWriterConfig {
    pub(super) nft: NftClient,
    pub(super) global_ignores: IgnoreList,
    pub(super) jail_ignores: IgnoreList,
    pub(super) ignore_interfaces: Vec<String>,
    pub(super) feeds: Vec<FeedConfig>,
    pub(super) preloaded_feeds: Option<(FeedManager, Arc<AtomicBool>, Option<FeedSnapshot>)>,
    pub(super) ban_set_policy: BanSetPolicy,
    pub(super) log_format: LogFormat,
    pub(super) signal_socket: Option<PathBuf>,
    pub(super) jail_specs: Vec<WriterJailSpec>,
}

pub(super) struct WriterReloadRequest {
    pub(super) nft: NftClient,
    pub(super) ignores: IgnoreList,
    pub(super) jail_ignores: IgnoreList,
    pub(super) ignore_interfaces: Vec<String>,
    pub(super) feeds: Vec<FeedConfig>,
    pub(super) ban_set_policy: BanSetPolicy,
    pub(super) log_format: LogFormat,
    pub(super) signal_socket: Option<PathBuf>,
    pub(super) full_init: bool,
    pub(super) new_jails: Vec<WriterJailSpec>,
    pub(super) now: Instant,
}

enum NftCommand {
    BanBatch(Vec<BanTrigger>),
    PruneEscalations(Instant),
    ReloadFeeds {
        force: bool,
    },
    RefreshIgnores {
        ignores: IgnoreList,
        ack: SyncSender<Result<(), String>>,
    },
    Reload {
        req: Box<WriterReloadRequest>,
        ack: SyncSender<Result<(), String>>,
    },
}

pub(super) struct NftWriterHandle {
    tx: Option<SyncSender<NftCommand>>,
    handle: Option<JoinHandle<()>>,
    feed_dirty: Arc<AtomicBool>,
}

impl NftWriterHandle {
    pub(super) fn spawn(mut cfg: NftWriterConfig) -> Self {
        let (tx, rx) = mpsc::sync_channel::<NftCommand>(32);
        let preloaded = cfg.preloaded_feeds.take();
        let feed_dirty = preloaded
            .as_ref()
            .map(|(_, d, _)| Arc::clone(d))
            .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
        let feed_dirty_thread = Arc::clone(&feed_dirty);
        let handle = thread::Builder::new()
            .name("nft-writer".to_string())
            .spawn(move || {
                let (mut state, initial_block_feeds) = NftWriterState::new_with_preloaded(
                    cfg,
                    preloaded,
                    feed_dirty_thread,
                    Instant::now(),
                );
                match initial_block_feeds {
                    Some((v4, v6)) => {
                        if state.enable_feeds {
                            state.apply_feed_refresh(v4, v6);
                        }
                    }
                    None => state.reload_and_apply_feeds(true),
                }
                state.emit_status_snapshot();
                state.run_loop(rx);
            })
            .expect("failed to spawn nft writer thread");
        Self {
            tx: Some(tx),
            handle: Some(handle),
            feed_dirty,
        }
    }

    pub(super) fn take_feed_dirty(&self) -> bool {
        self.feed_dirty.swap(false, Ordering::AcqRel)
    }

    pub(super) fn send_bans(&self, batch: Vec<BanTrigger>) {
        if let Some(ref tx) = self.tx {
            let _ = tx.send(NftCommand::BanBatch(batch));
        }
    }

    pub(super) fn send_prune(&self, now: Instant) {
        if let Some(ref tx) = self.tx {
            let _ = tx.try_send(NftCommand::PruneEscalations(now));
        }
    }

    pub(super) fn reload_feeds(&self, force: bool) -> bool {
        if let Some(ref tx) = self.tx {
            tx.try_send(NftCommand::ReloadFeeds { force }).is_ok()
        } else {
            false
        }
    }

    pub(super) fn refresh_ignores(&self, ignores: IgnoreList) -> Result<(), String> {
        let Some(ref tx) = self.tx else {
            return Err("nft writer thread is not running".into());
        };
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        tx.send(NftCommand::RefreshIgnores {
            ignores,
            ack: ack_tx,
        })
        .map_err(|_| "nft writer channel closed".to_string())?;
        ack_rx
            .recv()
            .map_err(|_| "nft writer exited before acknowledging ignore refresh".to_string())?
    }

    pub(super) fn reload(&self, req: WriterReloadRequest) -> Result<(), String> {
        let Some(ref tx) = self.tx else {
            return Err("nft writer thread is not running".into());
        };
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        tx.send(NftCommand::Reload {
            req: Box::new(req),
            ack: ack_tx,
        })
        .map_err(|_| "nft writer channel closed".to_string())?;
        ack_rx
            .recv()
            .map_err(|_| "nft writer exited before acknowledging reload".to_string())?
    }

    pub(super) fn shutdown(mut self) {
        drop(self.tx.take());
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

pub(super) fn build_writer_jails(
    specs: Vec<WriterJailSpec>,
    prev_jails: &mut Vec<WriterJailState>,
    now: Instant,
) -> Vec<WriterJailState> {
    let mut prev_escalations: HashMap<Arc<str>, EscalationTracker> = HashMap::new();
    for old in prev_jails.drain(..) {
        if let Some(esc) = old.escalation {
            prev_escalations.insert(old.name, esc);
        }
    }

    specs
        .into_iter()
        .map(|spec| {
            let escalation = spec.escalation.map(|esc_cfg| {
                if let Some(mut existing) = prev_escalations.remove(&spec.name) {
                    existing.reconfigure(
                        spec.ban_time,
                        esc_cfg.multiplier,
                        esc_cfg.max_ban_time,
                        esc_cfg.decay,
                        spec.max_tracked_ips,
                        now,
                    );
                    existing
                } else {
                    EscalationTracker::new(
                        spec.ban_time,
                        esc_cfg.multiplier,
                        esc_cfg.max_ban_time,
                        esc_cfg.decay,
                        spec.max_tracked_ips,
                    )
                }
            });
            WriterJailState {
                name: spec.name,
                ban_time: spec.ban_time,
                escalation,
            }
        })
        .collect()
}

struct NftWriterState {
    nft: NftClient,
    base_global_ignores: IgnoreList,
    effective_ignores: IgnoreList,
    jail_ignores: IgnoreList,
    ignore_interfaces: Vec<String>,
    enable_feeds: bool,
    feed_dirty: Arc<AtomicBool>,
    feed_manager: FeedManager,
    last_feeds: FeedSnapshot,
    feed_apply_pending: bool,
    ban_set_policy: BanSetPolicy,
    log_format: LogFormat,
    signal_emitter: Option<SignalEmitter>,
    jails: Vec<WriterJailState>,
    last_nft_recover: Option<Instant>,
    pending_bans: Vec<PendingWriterBan>,
    nft_batch: Vec<(IpKey, Duration, Option<Arc<str>>)>,
    nft_evictions: Vec<IpKey>,
    seen_in_batch: HashSet<(usize, IpKey)>,
    recent_bans: HashMap<(usize, IpKey), Instant>,
    active_bans: ActiveBanState,
}

fn build_signal_emitter(path: Option<PathBuf>, log_format: LogFormat) -> Option<SignalEmitter> {
    let sock_path = path?;
    match SignalEmitter::new(sock_path) {
        Ok(emitter) => Some(emitter),
        Err(e) => {
            match log_format {
                LogFormat::Text => {
                    eprintln!("[spritz] warn: failed to initialize signal_socket emitter: {e}")
                }
                LogFormat::Json => {
                    emit_json_log("warn", "signal_socket_error", json!({ "error": e }))
                }
            }
            None
        }
    }
}

type InitialBlockFeeds = (Vec<Ipv4Net>, Vec<Ipv6Net>);

impl NftWriterState {
    #[cfg(test)]
    fn new(mut cfg: NftWriterConfig, feed_dirty: Arc<AtomicBool>, now: Instant) -> Self {
        let preloaded = cfg.preloaded_feeds.take();
        Self::new_with_preloaded(cfg, preloaded, feed_dirty, now).0
    }

    fn new_with_preloaded(
        cfg: NftWriterConfig,
        preloaded: Option<(FeedManager, Arc<AtomicBool>, Option<FeedSnapshot>)>,
        feed_dirty: Arc<AtomicBool>,
        now: Instant,
    ) -> (Self, Option<InitialBlockFeeds>) {
        let mut empty = Vec::new();
        let jails = build_writer_jails(cfg.jail_specs, &mut empty, now);
        let enable_feeds = cfg.feeds.iter().any(|f| f.mode == FeedMode::Block);
        let signal_emitter = build_signal_emitter(cfg.signal_socket, cfg.log_format);
        let (feed_manager, effective_ignores, last_feeds, initial_block_feeds) = match preloaded {
            Some((fm, _d, snap)) => {
                let (allow_v4, allow_v6, block_v4, block_v6) = match snap {
                    Some(s) => (s.allow_v4, s.allow_v6, s.block_v4, s.block_v6),
                    None => (Vec::new(), Vec::new(), Vec::new(), Vec::new()),
                };
                let eff = if !allow_v4.is_empty() || !allow_v6.is_empty() {
                    cfg.global_ignores.with_extra_cidrs(&allow_v4, &allow_v6)
                } else {
                    cfg.global_ignores.clone()
                };
                let lf = FeedSnapshot {
                    block_v4: Vec::new(),
                    block_v6: Vec::new(),
                    allow_v4,
                    allow_v6,
                };
                (fm, eff, lf, Some((block_v4, block_v6)))
            }
            None => (
                FeedManager::new(cfg.feeds, Arc::clone(&feed_dirty), cfg.log_format),
                cfg.global_ignores.clone(),
                FeedSnapshot::default(),
                None,
            ),
        };
        let state = Self {
            nft: cfg.nft,
            base_global_ignores: cfg.global_ignores,
            effective_ignores,
            jail_ignores: cfg.jail_ignores,
            ignore_interfaces: cfg.ignore_interfaces,
            enable_feeds,
            feed_dirty,
            feed_manager,
            last_feeds,
            feed_apply_pending: false,
            ban_set_policy: cfg.ban_set_policy,
            log_format: cfg.log_format,
            signal_emitter,
            jails,
            last_nft_recover: None,
            pending_bans: Vec::new(),
            nft_batch: Vec::new(),
            nft_evictions: Vec::new(),
            seen_in_batch: HashSet::new(),
            recent_bans: HashMap::new(),
            active_bans: ActiveBanState::default(),
        };
        (state, initial_block_feeds)
    }

    fn run_loop(&mut self, rx: Receiver<NftCommand>) {
        let mut deferred_cmd: Option<NftCommand> = None;
        let mut triggers: Vec<BanTrigger> = Vec::new();

        loop {
            let cmd = match deferred_cmd.take() {
                Some(c) => c,
                None => match rx.recv() {
                    Ok(c) => c,
                    Err(_) => break,
                },
            };

            match cmd {
                NftCommand::BanBatch(first_batch) => {
                    triggers.clear();
                    triggers.extend(first_batch);

                    // Coalesce any additional ban batches that queued up while `nft` was committing
                    // the previous transaction, stopping before any non-ban control command so FIFO
                    // ordering with Reload / RefreshIgnores is strictly preserved.
                    while triggers.len() < MAX_BANS_PER_BATCH {
                        match rx.try_recv() {
                            Ok(NftCommand::BanBatch(more)) => triggers.extend(more),
                            Ok(other) => {
                                deferred_cmd = Some(other);
                                break;
                            }
                            Err(_) => break,
                        }
                    }

                    self.apply_ban_triggers(&triggers);
                }
                NftCommand::PruneEscalations(now) => {
                    self.prune(now);
                    self.reload_and_apply_feeds(false);
                    self.emit_status_snapshot();
                }
                NftCommand::ReloadFeeds { force } => self.reload_and_apply_feeds(force),
                NftCommand::RefreshIgnores { ignores, ack } => {
                    let res = self.refresh_ignores(ignores);
                    let _ = ack.send(res);
                }
                NftCommand::Reload { req, ack } => {
                    let res = self.apply_reload(*req);
                    let _ = ack.send(res);
                }
            }
        }
    }

    fn reload_and_apply_feeds(&mut self, force: bool) {
        if self.feed_manager.is_empty() {
            return;
        }
        let effective_force = force || self.feed_apply_pending;
        let Some(snap) = self
            .feed_manager
            .reload_all(self.log_format, effective_force)
        else {
            return;
        };

        let mut all_ok = true;
        let allow_changed =
            snap.allow_v4 != self.last_feeds.allow_v4 || snap.allow_v6 != self.last_feeds.allow_v6;
        if allow_changed
            || (effective_force && (!snap.allow_v4.is_empty() || !snap.allow_v6.is_empty()))
        {
            let new_effective = self
                .base_global_ignores
                .with_extra_cidrs(&snap.allow_v4, &snap.allow_v6);
            match self.apply_ignore_sets(&new_effective) {
                Ok(()) => {
                    self.effective_ignores = new_effective;
                    self.last_feeds.allow_v4 = snap.allow_v4;
                    self.last_feeds.allow_v6 = snap.allow_v6;
                }
                Err(e) => {
                    all_ok = false;
                    match self.log_format {
                        LogFormat::Text => {
                            eprintln!(
                                "[spritz] ERROR failed to refresh allowlist feed ignore sets: {e}"
                            )
                        }
                        LogFormat::Json => {
                            emit_json_log("error", "allow_feed_nft_error", json!({ "error": e }))
                        }
                    }
                }
            }
        }

        if self.enable_feeds
            && (effective_force
                || snap.block_v4 != self.last_feeds.block_v4
                || snap.block_v6 != self.last_feeds.block_v6)
            && !self.apply_feed_refresh(snap.block_v4, snap.block_v6)
        {
            all_ok = false;
        }

        self.feed_apply_pending = !all_ok;
    }

    fn apply_ignore_sets(&mut self, ignores: &IgnoreList) -> Result<(), String> {
        match self.nft.refresh_ignores(ignores) {
            Ok(()) => Ok(()),
            Err(e) if e.is_missing_table_or_set() => {
                self.nft
                    .init_with_options(ignores, &self.ignore_interfaces, self.enable_feeds)?;
                self.active_bans.clear();
                if self.enable_feeds
                    && (!self.last_feeds.block_v4.is_empty()
                        || !self.last_feeds.block_v6.is_empty())
                {
                    if let Err(fe) = self
                        .nft
                        .refresh_feeds(&self.last_feeds.block_v4, &self.last_feeds.block_v6)
                    {
                        self.last_feeds.block_v4.clear();
                        self.last_feeds.block_v6.clear();
                        self.feed_apply_pending = true;
                        match self.log_format {
                            LogFormat::Text => eprintln!(
                                "[spritz] warn: failed to restore feed sets after table recovery: {fe}"
                            ),
                            LogFormat::Json => emit_json_log(
                                "warn",
                                "feed_nft_error",
                                json!({ "error": fe.to_string() }),
                            ),
                        }
                    }
                }
                Ok(())
            }
            Err(e) => Err(e.into()),
        }
    }

    fn apply_feed_refresh(&mut self, v4: Vec<Ipv4Net>, v6: Vec<Ipv6Net>) -> bool {
        if !self.enable_feeds {
            return true;
        }
        let mut res = self.nft.refresh_feeds(&v4, &v6);
        if let Err(ref err) = res {
            if err.is_missing_table_or_set()
                && self
                    .nft
                    .init_with_options(&self.effective_ignores, &self.ignore_interfaces, true)
                    .is_ok()
            {
                self.active_bans.clear();
                res = self.nft.refresh_feeds(&v4, &v6);
            }
        }
        match res {
            Ok(()) => {
                self.last_feeds.block_v4 = v4;
                self.last_feeds.block_v6 = v6;
                true
            }
            Err(e) => {
                self.feed_apply_pending = true;
                match self.log_format {
                    LogFormat::Text => eprintln!("[spritz] ERROR failed to refresh feed sets: {e}"),
                    LogFormat::Json => {
                        emit_json_log("error", "feed_nft_error", json!({ "error": e.to_string() }))
                    }
                }
                false
            }
        }
    }

    fn prune(&mut self, now: Instant) {
        for jail in &mut self.jails {
            if let Some(ref mut esc) = jail.escalation {
                esc.prune(now);
            }
        }
        prune_recent_bans(&mut self.recent_bans, now);
        self.active_bans.prune(now);
    }

    fn refresh_ignores(&mut self, ignores: IgnoreList) -> Result<(), String> {
        let combined =
            ignores.with_extra_cidrs(&self.last_feeds.allow_v4, &self.last_feeds.allow_v6);
        self.apply_ignore_sets(&combined)?;
        self.base_global_ignores = ignores;
        self.effective_ignores = combined;
        Ok(())
    }

    fn apply_reload(&mut self, req: WriterReloadRequest) -> Result<(), String> {
        let enable_feeds = req.feeds.iter().any(|f| f.mode == FeedMode::Block);
        // Load feeds BEFORE touching kernel ignore_* sets so `mode = "allow"` CIDRs are committed
        // atomically in the same `nft` transaction with zero drop window.
        let mut new_feed_manager =
            FeedManager::new(req.feeds, Arc::clone(&self.feed_dirty), req.log_format);
        new_feed_manager.carry_over_serials(&self.feed_manager);
        let initial_snap = new_feed_manager.reload_all(req.log_format, true);
        let (allow_v4, allow_v6, block_v4, block_v6) = match initial_snap {
            Some(s) => (s.allow_v4, s.allow_v6, s.block_v4, s.block_v6),
            None => (Vec::new(), Vec::new(), Vec::new(), Vec::new()),
        };
        let combined_ignores = if !allow_v4.is_empty() || !allow_v6.is_empty() {
            req.ignores.with_extra_cidrs(&allow_v4, &allow_v6)
        } else {
            req.ignores.clone()
        };

        let mut table_recreated = false;
        let apply_res = if req.full_init {
            req.nft
                .init_with_options(&combined_ignores, &req.ignore_interfaces, enable_feeds)
        } else {
            // Preserve prerouting chain rule counters when ignore_interfaces did not change;
            // automatically fall back to full init if the table was deleted externally.
            match req.nft.refresh_ignores(&combined_ignores) {
                Ok(()) => Ok(()),
                Err(e) if e.is_missing_table_or_set() => {
                    table_recreated = true;
                    req.nft.init_with_options(
                        &combined_ignores,
                        &req.ignore_interfaces,
                        enable_feeds,
                    )
                }
                Err(e) => Err(e),
            }
        };

        apply_res?;
        let had_feeds = self.enable_feeds;
        self.nft = req.nft;
        self.base_global_ignores = req.ignores;
        self.effective_ignores = combined_ignores;
        self.jail_ignores = req.jail_ignores;
        self.ignore_interfaces = req.ignore_interfaces;
        self.enable_feeds = enable_feeds;
        if had_feeds && !enable_feeds {
            let _ = self.nft.delete_feed_sets();
        }
        self.feed_manager = new_feed_manager;
        self.last_feeds = FeedSnapshot {
            block_v4: Vec::new(),
            block_v6: Vec::new(),
            allow_v4,
            allow_v6,
        };
        self.feed_apply_pending = false;
        self.ban_set_policy = req.ban_set_policy;
        self.log_format = req.log_format;
        let socket_changed = self.signal_emitter.as_ref().map(SignalEmitter::target_path)
            != req.signal_socket.as_deref();
        if socket_changed {
            self.signal_emitter = build_signal_emitter(req.signal_socket, req.log_format);
        }
        self.jails = build_writer_jails(req.new_jails, &mut self.jails, req.now);
        self.recent_bans.clear();
        if table_recreated {
            self.active_bans.clear();
        } else {
            self.active_bans.prune(req.now);
        }
        if enable_feeds {
            self.apply_feed_refresh(block_v4, block_v6);
        }
        self.emit_status_snapshot();
        Ok(())
    }

    fn emit_status_snapshot(&self) {
        let Some(ref emitter) = self.signal_emitter else {
            return;
        };
        let ts_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let _ = emitter.try_send(&IpcEvent::StatusSnapshot {
            v: IPC_PROTOCOL_VERSION,
            ts_unix,
            table: self.nft.table_name().to_string(),
            active_bans: self.active_bans.len(),
            feed_v4_cidrs: self.last_feeds.block_v4.len(),
            feed_v6_cidrs: self.last_feeds.block_v6.len(),
            jails_count: self.jails.len(),
            feeds_count: self.feed_manager.len(),
        });
    }

    /// Layer 2: Promote IPv6 `/48` (or opt-in IPv4 `/24`) prefixes when enough distinct active +
    /// pending child bans accumulate inside a non-ignored parent prefix.
    fn coalesce_pending_prefixes(&mut self, now: Instant) {
        let v6_thresh = self.ban_set_policy.coalesce_v6_48_threshold;
        let v4_thresh = self.ban_set_policy.coalesce_v4_24_threshold;
        if v6_thresh < 2 && v4_thresh < 2 {
            return;
        }

        // Group pending children by candidate parent prefix.
        let mut pending_by_parent: HashMap<IpKey, Vec<usize>> = HashMap::new();
        for (idx, pb) in self.pending_bans.iter().enumerate() {
            let parent = if v6_thresh >= 2 {
                pb.key.parent_v6_48()
            } else {
                None
            }
            .or_else(|| {
                if v4_thresh >= 2 {
                    pb.key.parent_v4_24()
                } else {
                    None
                }
            });
            if let Some(p) = parent {
                pending_by_parent.entry(p).or_default().push(idx);
            }
        }

        let mut promoted_parents: HashMap<IpKey, PendingWriterBan> = HashMap::new();
        for (parent, indices) in pending_by_parent {
            if parent.is_unbannable_special()
                || self.effective_ignores.contains_key(parent)
                || self.jail_ignores.contains_key(parent)
            {
                continue;
            }
            let (thresh, existing_children) = match parent {
                IpKey::V6Prefix48(_) => (v6_thresh, self.active_bans.v6_48_children.get(&parent)),
                IpKey::V4Prefix24(_) => (v4_thresh, self.active_bans.v4_24_children.get(&parent)),
                _ => continue,
            };
            let mut seen_distinct: HashSet<IpKey> = HashSet::new();
            let mut live_existing: Vec<IpKey> = Vec::new();
            if let Some(children) = existing_children {
                for &child in children {
                    if self.active_bans.bans.get(&child).is_some_and(|&u| u > now) {
                        seen_distinct.insert(child);
                        live_existing.push(child);
                    }
                }
            }
            for &idx in &indices {
                seen_distinct.insert(self.pending_bans[idx].key);
            }
            if seen_distinct.len() < thresh {
                continue;
            }

            // Evict all currently live child bans under this parent atomically.
            self.nft_evictions.extend(live_existing);

            // Collapse all pending children into a single parent prefix ban (longest ban_time wins).
            let mut best_idx = indices[0];
            for &idx in &indices[1..] {
                if self.pending_bans[idx].ban_time > self.pending_bans[best_idx].ban_time {
                    best_idx = idx;
                }
            }
            let rep = &self.pending_bans[best_idx];
            promoted_parents.insert(
                parent,
                PendingWriterBan {
                    key: parent,
                    ban_time: rep.ban_time,
                    strike: rep.strike,
                    jail_idx: rep.jail_idx,
                    jail_name: Arc::clone(&rep.jail_name),
                    shed_comment: rep.shed_comment,
                    now: rep.now,
                },
            );
        }

        if promoted_parents.is_empty() {
            return;
        }

        self.pending_bans.retain(|pb| {
            let p = pb.key.parent_v6_48().or_else(|| pb.key.parent_v4_24());
            !p.is_some_and(|parent| promoted_parents.contains_key(&parent))
        });
        self.pending_bans.extend(promoted_parents.into_values());
    }

    /// Layer 4: If inserting this batch would exceed `max_active_bans`, prune expired entries
    /// first and then atomically evict the soonest-to-expire entries so new attackers are always
    /// banned.
    fn enforce_active_ban_cap(&mut self, latest_now: Option<Instant>) {
        let cap = self.ban_set_policy.max_active_bans;
        if cap == 0 {
            return;
        }

        // If even this single batch alone exceeds `max_active_bans`, keep the most recent entries
        // (and all promoted `/48`/`/24` prefixes) so kernel cardinality never spikes above the cap.
        if self.pending_bans.len() > cap {
            let mut drop_budget = self.pending_bans.len() - cap;
            self.pending_bans.retain(|pb| {
                if drop_budget > 0 && !matches!(pb.key, IpKey::V6Prefix48(_) | IpKey::V4Prefix24(_))
                {
                    drop_budget -= 1;
                    false
                } else {
                    true
                }
            });
            if self.pending_bans.len() > cap {
                let extra = self.pending_bans.len() - cap;
                self.pending_bans.drain(..extra);
            }
        }

        let now = latest_now.unwrap_or_else(Instant::now);
        let mut pending_keys: HashSet<IpKey> = HashSet::with_capacity(self.pending_bans.len());
        let mut new_unique = 0usize;
        for pb in &self.pending_bans {
            if pending_keys.insert(pb.key) && !self.active_bans.bans.contains_key(&pb.key) {
                new_unique += 1;
            }
        }
        let projected = self
            .active_bans
            .len()
            .saturating_sub(self.nft_evictions.len())
            .saturating_add(new_unique);
        if projected > cap {
            self.active_bans.prune(now);
            self.nft_evictions
                .retain(|k| self.active_bans.bans.contains_key(k));
            let new_unique_after = pending_keys
                .iter()
                .filter(|k| !self.active_bans.bans.contains_key(k))
                .count();
            let projected_after = self
                .active_bans
                .len()
                .saturating_sub(self.nft_evictions.len())
                .saturating_add(new_unique_after);
            if projected_after > cap {
                let excess = projected_after - cap;
                let mut excluded = pending_keys;
                excluded.extend(self.nft_evictions.iter().copied());
                self.active_bans
                    .pick_soonest_evictions(excess, &excluded, &mut self.nft_evictions);
            }
        }
    }

    fn apply_ban_triggers(&mut self, triggers: &[BanTrigger]) {
        self.pending_bans.clear();
        self.nft_evictions.clear();
        self.seen_in_batch.clear();

        let mut latest_now: Option<Instant> = None;
        for trig in triggers {
            latest_now = Some(latest_now.map_or(trig.now, |prev| prev.max(trig.now)));
            if self.effective_ignores.contains_key(trig.key) {
                continue;
            }
            let Some(jail) = self.jails.get(trig.jail_idx) else {
                continue;
            };
            let pair = (trig.jail_idx, trig.key);
            // Deduplicate repeat triggers for the same (jail, IP) within one batch so a single
            // unbanned burst cannot inflate escalation strikes or amplify BAN logs.
            if !self.seen_in_batch.insert(pair) {
                continue;
            }
            // Also suppress split-burst duplicates arriving within RECENT_BAN_COOLDOWN after a
            // successful ban while keeping manual `spritz unban` responsive seconds later.
            if let Some(&prev_at) = self.recent_bans.get(&pair) {
                if trig.now.saturating_duration_since(prev_at) < RECENT_BAN_COOLDOWN {
                    continue;
                }
            }
            let (base_ban_time, strike) = match jail.escalation.as_ref() {
                Some(esc) => esc.preview_ban(trig.key, trig.now, 0),
                None => (jail.ban_time, 1),
            };
            // Layer 3: Under flood pressure, shorten first-strike TTLs and shed element comments.
            // Include pending bans in this batch so even an instantaneous single-burst flood
            // engages pressure relief immediately.
            let effective_active = self
                .active_bans
                .len()
                .saturating_add(self.pending_bans.len());
            let (ban_time, shed_comment) = ActiveBanState::apply_pressure(
                effective_active,
                base_ban_time,
                strike,
                self.ban_set_policy,
            );
            // Never allow a shorter jail ban (or a child inside an already-promoted `/48` or `/24`)
            // to overwrite and downgrade an active longer ban in nftables.
            if self.active_bans.is_covered(trig.key, trig.now, ban_time) {
                continue;
            }
            self.pending_bans.push(PendingWriterBan {
                key: trig.key,
                ban_time,
                strike,
                jail_idx: trig.jail_idx,
                jail_name: Arc::clone(&jail.name),
                shed_comment,
                now: trig.now,
            });
        }

        if self.pending_bans.is_empty() {
            return;
        }

        self.coalesce_pending_prefixes(latest_now.unwrap_or_else(Instant::now));
        self.enforce_active_ban_cap(latest_now);

        self.nft_batch.clear();
        self.nft_batch.extend(self.pending_bans.iter().map(|pb| {
            let comment = (!pb.shed_comment).then(|| Arc::clone(&pb.jail_name));
            (pb.key, pb.ban_time, comment)
        }));

        let mut batch_res = self
            .nft
            .ban_batch_with_evictions(&self.nft_batch, &self.nft_evictions);

        if let Err(ref err) = batch_res {
            if self.try_recover_missing_table(err) {
                batch_res = self.nft.ban_batch_with_evictions(&self.nft_batch, &[]);
            }
        }

        match batch_res {
            Ok(()) => {
                for &evicted in &self.nft_evictions {
                    self.active_bans.remove(evicted);
                }
                for idx in 0..self.pending_bans.len() {
                    self.commit_and_log_ban(idx);
                }
            }
            Err(e) => {
                match self.log_format {
                    LogFormat::Text => eprintln!(
                        "[spritz] ERROR failed to apply ban batch ({} entries): {e}",
                        self.pending_bans.len()
                    ),
                    LogFormat::Json => emit_json_log(
                        "error",
                        "ban_batch_error",
                        json!({ "count": self.pending_bans.len(), "error": e.to_string() }),
                    ),
                }
                // Skip per-entry fallback on systemic errors (missing table, missing CAP_NET_ADMIN,
                // spawn failure, set capacity full) so we don't spawn up to 256+ doomed subprocesses.
                if self.pending_bans.len() > 1 && !e.is_systemic() {
                    self.apply_ban_batch_fallback();
                }
            }
        }
    }

    /// Self-healing recovery: if an external tool (e.g. `systemctl restart nftables`, `ufw`,
    /// `firewalld`, or `spritz teardown`) removed `table inet <name>`, rebuild the table/sets/
    /// rules once per cooldown so the caller can retry the batch atomically.
    fn try_recover_missing_table(&mut self, err: &NftError) -> bool {
        if !err.is_missing_table_or_set()
            || !self
                .last_nft_recover
                .map(|t| t.elapsed() >= NFT_RECOVER_COOLDOWN)
                .unwrap_or(true)
        {
            return false;
        }
        self.last_nft_recover = Some(Instant::now());
        match self.log_format {
            LogFormat::Text => eprintln!(
                "[spritz] warn: nftables table 'inet {}' missing ({err}); re-initializing",
                self.nft.table_name()
            ),
            LogFormat::Json => emit_json_log(
                "warn",
                "nft_table_missing",
                json!({ "table": self.nft.table_name(), "error": err.to_string() }),
            ),
        }
        match self.nft.init_with_options(
            &self.effective_ignores,
            &self.ignore_interfaces,
            self.enable_feeds,
        ) {
            Ok(()) => {
                self.active_bans.clear();
                self.nft_evictions.clear();
                if self.enable_feeds
                    && (!self.last_feeds.block_v4.is_empty()
                        || !self.last_feeds.block_v6.is_empty())
                {
                    if let Err(fe) = self
                        .nft
                        .refresh_feeds(&self.last_feeds.block_v4, &self.last_feeds.block_v6)
                    {
                        self.last_feeds.block_v4.clear();
                        self.last_feeds.block_v6.clear();
                        self.feed_apply_pending = true;
                        match self.log_format {
                            LogFormat::Text => eprintln!(
                                "[spritz] warn: failed to restore feed sets after table recovery: {fe}"
                            ),
                            LogFormat::Json => emit_json_log(
                                "warn",
                                "feed_nft_error",
                                json!({ "error": fe.to_string() }),
                            ),
                        }
                    }
                }
                match self.log_format {
                    LogFormat::Text => eprintln!(
                        "[spritz] recovered nftables table 'inet {}'",
                        self.nft.table_name()
                    ),
                    LogFormat::Json => emit_json_log(
                        "info",
                        "nft_table_recovered",
                        json!({ "table": self.nft.table_name() }),
                    ),
                }
                true
            }
            Err(re) => {
                match self.log_format {
                    LogFormat::Text => eprintln!(
                        "[spritz] ERROR failed to recover nftables table 'inet {}': {re}",
                        self.nft.table_name()
                    ),
                    LogFormat::Json => emit_json_log(
                        "error",
                        "nft_table_recover_error",
                        json!({ "table": self.nft.table_name(), "error": re.to_string() }),
                    ),
                }
                false
            }
        }
    }

    fn apply_ban_batch_fallback(&mut self) {
        for idx in 0..self.pending_bans.len() {
            let (key, ban_time, comment) = {
                let pb = &self.pending_bans[idx];
                (
                    pb.key,
                    pb.ban_time,
                    (!pb.shed_comment).then(|| Arc::clone(&pb.jail_name)),
                )
            };
            match self
                .nft
                .ban_optional_comment(key, ban_time, comment.as_deref())
            {
                Ok(()) => self.commit_and_log_ban(idx),
                Err(ie) => {
                    let systemic = ie.is_systemic();
                    let jail_name = &self.pending_bans[idx].jail_name;
                    match self.log_format {
                        LogFormat::Text => eprintln!(
                            "[spritz] ERROR failed to ban ip={key} jail={jail_name}: {ie}"
                        ),
                        LogFormat::Json => emit_json_log(
                            "error",
                            "ban_error",
                            json!({
                                "ip": key.to_string(),
                                "jail": jail_name.as_ref(),
                                "error": ie.to_string(),
                            }),
                        ),
                    }
                    if systemic {
                        break;
                    }
                }
            }
        }
    }

    fn commit_and_log_ban(&mut self, pending_idx: usize) {
        let pb = &self.pending_bans[pending_idx];
        if self.recent_bans.len() >= MAX_RECENT_BANS {
            prune_recent_bans(&mut self.recent_bans, pb.now);
            if self.recent_bans.len() >= MAX_RECENT_BANS {
                self.recent_bans.clear();
            }
        }
        self.recent_bans.insert((pb.jail_idx, pb.key), pb.now);

        let (_, strike) = match self
            .jails
            .get_mut(pb.jail_idx)
            .and_then(|j| j.escalation.as_mut())
        {
            Some(esc) => esc.record_ban(pb.key, pb.now),
            None => (pb.ban_time, pb.strike),
        };
        let ban_time = pb.ban_time;

        if let Some(until) = pb.now.checked_add(ban_time) {
            self.active_bans
                .record(pb.key, until, pb.now, self.ban_set_policy.max_active_bans);
        }
        if let Some(ref emitter) = self.signal_emitter {
            let ts_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let family = if matches!(pb.key, IpKey::V4(_) | IpKey::V4Prefix24(_)) {
                "ipv4"
            } else {
                "ipv6"
            };
            let coalesced = matches!(pb.key, IpKey::V4Prefix24(_) | IpKey::V6Prefix48(_));
            let _ = emitter.try_send(&IpcEvent::Ban {
                v: IPC_PROTOCOL_VERSION,
                ts_unix,
                jail: pb.jail_name.to_string(),
                target: pb.key.display_cidr(),
                family: family.to_string(),
                timeout_secs: ban_time.as_secs(),
                strike,
                coalesced,
            });
        }
        match self.log_format {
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
                    "jail": pb.jail_name.as_ref(),
                    "ip": pb.key.to_string(),
                    "timeout_secs": ban_time.as_secs(),
                    "strike": strike,
                }),
            ),
        }
    }
}

fn prune_recent_bans(recent_bans: &mut HashMap<(usize, IpKey), Instant>, now: Instant) {
    recent_bans.retain(|_, &mut ts| now.saturating_duration_since(ts) < RECENT_BAN_COOLDOWN);
    if recent_bans.capacity() > 4096 && recent_bans.len().saturating_mul(4) < recent_bans.capacity()
    {
        recent_bans.shrink_to(recent_bans.len().max(1024));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::daemon::compile_jails_and_sources;

    fn test_writer(
        toml_cfg: &str,
        nft: NftClient,
        ignores: IgnoreList,
        now: Instant,
    ) -> NftWriterState {
        let cfg = Config::from_toml_str(toml_cfg).unwrap();
        let rt = compile_jails_and_sources(&cfg).unwrap();
        let jail_ignores = crate::daemon::merge_jail_ignores(&cfg).unwrap();
        NftWriterState::new(
            NftWriterConfig {
                nft,
                global_ignores: ignores,
                jail_ignores,
                ignore_interfaces: Vec::new(),
                feeds: Vec::new(),
                preloaded_feeds: None,
                ban_set_policy: cfg.ban_set_policy,
                log_format: LogFormat::Text,
                signal_socket: None,
                jail_specs: rt.writer_jails,
            },
            Arc::new(AtomicBool::new(false)),
            now,
        )
    }

    #[test]
    fn apply_ban_triggers_deduplicates_burst_and_enforces_short_cooldown() {
        let t0 = Instant::now();
        let mut writer = test_writer(
            r#"
[global]
ban_time = "60s"
ban_time_multiplier = 2.0
ban_time_max = "600s"
ban_time_decay = "3600s"

[jails.sshd]
log_path = "/tmp/sshd.log"
fail_regexes = ['from <HOST>$']
"#,
            NftClient::new("/usr/sbin/nft", "spritz", true).unwrap(),
            IgnoreList::from_strings(&[], true).unwrap(),
            t0,
        );

        let ip = IpKey::V4("203.0.113.77".parse().unwrap());
        // 5 duplicate triggers in a single unbanned burst must commit ONLY strike 1.
        let burst = vec![
            BanTrigger {
                key: ip,
                jail_idx: 0,
                now: t0,
            };
            5
        ];
        writer.apply_ban_triggers(&burst);
        assert_eq!(writer.pending_bans.len(), 1);
        assert_eq!(
            writer.jails[0]
                .escalation
                .as_ref()
                .unwrap()
                .preview_ban(ip, t0, 0),
            (Duration::from_secs(120), 2)
        );

        // Split-burst trigger 500ms later (< 2s cooldown) must be suppressed.
        writer.apply_ban_triggers(&[BanTrigger {
            key: ip,
            jail_idx: 0,
            now: t0 + Duration::from_millis(500),
        }]);
        assert!(writer.pending_bans.is_empty());
        assert_eq!(
            writer.jails[0].escalation.as_ref().unwrap().preview_ban(
                ip,
                t0 + Duration::from_secs(1),
                0
            ),
            (Duration::from_secs(120), 2)
        );

        // After cooldown elapses (3s >= 2s), a new offense escalates cleanly to strike 2.
        writer.apply_ban_triggers(&[BanTrigger {
            key: ip,
            jail_idx: 0,
            now: t0 + Duration::from_secs(3),
        }]);
        assert_eq!(writer.pending_bans.len(), 1);
        assert_eq!(writer.pending_bans[0].strike, 2);
        assert_eq!(writer.pending_bans[0].ban_time, Duration::from_secs(120));
    }

    #[test]
    fn apply_ban_triggers_prevents_cross_jail_and_delayed_ban_downgrade() {
        let t0 = Instant::now();
        let mut writer = test_writer(
            r#"
[jails.long-jail]
log_path = "/tmp/long.log"
ban_time = "24h"
fail_regexes = ['^from <HOST>$']

[jails.short-jail]
log_path = "/tmp/short.log"
ban_time = "10m"
fail_regexes = ['^from <HOST>$']
"#,
            NftClient::new("/usr/sbin/nft", "spritz", true).unwrap(),
            IgnoreList::from_strings(&[], true).unwrap(),
            t0,
        );
        let long_idx = writer
            .jails
            .iter()
            .position(|j| &*j.name == "long-jail")
            .unwrap();
        let short_idx = writer
            .jails
            .iter()
            .position(|j| &*j.name == "short-jail")
            .unwrap();

        let ip = IpKey::V4("203.0.113.88".parse().unwrap());

        // 1. Long jail bans IP for 24h.
        writer.apply_ban_triggers(&[BanTrigger {
            key: ip,
            jail_idx: long_idx,
            now: t0,
        }]);
        assert_eq!(writer.pending_bans.len(), 1);
        assert_eq!(writer.pending_bans[0].ban_time, Duration::from_secs(86_400));

        // 2. Shorter jail trigger 5s later (or delayed 120s LoginGraceTime log) MUST NOT overwrite
        //    and downgrade the active 24h ban to 10m.
        writer.apply_ban_triggers(&[BanTrigger {
            key: ip,
            jail_idx: short_idx,
            now: t0 + Duration::from_secs(120),
        }]);
        assert!(
            writer.pending_bans.is_empty(),
            "shorter jail trigger must not downgrade active longer ban"
        );

        // 3. Re-triggering long-jail 150s later extends the deadline (t0 + 150s + 24h > t0 + 24h),
        //    keeping manual `spritz unban` + immediate re-offense responsive.
        writer.apply_ban_triggers(&[BanTrigger {
            key: ip,
            jail_idx: long_idx,
            now: t0 + Duration::from_secs(150),
        }]);
        assert_eq!(writer.pending_bans.len(), 1);
        assert_eq!(writer.pending_bans[0].ban_time, Duration::from_secs(86_400));
    }

    #[test]
    fn apply_ban_triggers_skips_fallback_storm_on_systemic_nft_error() {
        use std::os::unix::fs::PermissionsExt;
        use tempfile::tempdir;

        let dir = tempdir().unwrap();
        let count_file = dir.path().join("invocations");
        let fake_nft = dir.path().join("perm-denied-nft.sh");
        std::fs::write(
            &fake_nft,
            format!(
                "#!/bin/sh\necho x >> \"{}\"\necho 'Error: Operation not permitted' >&2\nexit 1\n",
                count_file.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake_nft, std::fs::Permissions::from_mode(0o755)).unwrap();

        let t0 = Instant::now();
        let mut writer = test_writer(
            r#"
[jails.sshd]
log_path = "/tmp/sshd.log"
fail_regexes = ['from <HOST>$']
"#,
            NftClient::new(&fake_nft, "spritz", false).unwrap(),
            IgnoreList::from_strings(&[], true).unwrap(),
            t0,
        );

        let triggers: Vec<BanTrigger> = (1..=20u8)
            .map(|n| BanTrigger {
                key: IpKey::V4(std::net::Ipv4Addr::new(203, 0, 113, n)),
                jail_idx: 0,
                now: t0,
            })
            .collect();

        writer.apply_ban_triggers(&triggers);

        let calls = std::fs::read_to_string(&count_file)
            .unwrap()
            .lines()
            .count();
        assert_eq!(
            calls, 1,
            "expected systemic EPERM to abort per-entry fallback (got {calls} nft spawns)"
        );
    }

    #[test]
    fn coalesces_ipv6_48_and_ipv4_24_while_respecting_ignore_overlaps() {
        let t0 = Instant::now();
        // Protect an admin IP inside 2001:db8:beef::/48 so that /48 MUST NOT coalesce!
        let mut writer = test_writer(
            r#"
[global]
ban_time = "10m"
coalesce_v6_48_threshold = 4
coalesce_v4_24_threshold = 4

[jails.sshd]
log_path = "/tmp/sshd.log"
fail_regexes = ['from <HOST>$']
"#,
            NftClient::new("/usr/sbin/nft", "spritz", true).unwrap(),
            IgnoreList::from_strings(
                &["2001:db8:beef:ffff::1".into(), "198.51.100.250".into()],
                true,
            )
            .unwrap(),
            t0,
        );

        // 1. First 3 /64s in 2001:db8:aaaa::/48 remain individual /64s.
        let batch1: Vec<BanTrigger> = (1..=3u16)
            .map(|n| BanTrigger {
                key: IpKey::from_ip(format!("2001:db8:aaaa:{n:x}::1").parse().unwrap()),
                jail_idx: 0,
                now: t0,
            })
            .collect();
        writer.apply_ban_triggers(&batch1);
        assert_eq!(writer.active_bans.len(), 3);
        assert!(writer.nft_evictions.is_empty());

        // 2. 4th /64 in 2001:db8:aaaa::/48 promotes to /48 and evicts the 3 prior /64s!
        writer.apply_ban_triggers(&[BanTrigger {
            key: IpKey::from_ip("2001:db8:aaaa:4::1".parse().unwrap()),
            jail_idx: 0,
            now: t0 + Duration::from_secs(1),
        }]);
        let parent_48 = IpKey::from_v6_prefix48("2001:db8:aaaa::".parse().unwrap());
        assert_eq!(writer.nft_evictions.len(), 3);
        assert_eq!(writer.active_bans.len(), 1);
        assert!(writer.active_bans.bans.contains_key(&parent_48));

        // 3. Subsequent /64 inside the promoted /48 (even arriving later with a newer deadline)
        // is skipped while the parent /48 remains active so rotation floods cannot re-pollute banned_v6.
        writer.apply_ban_triggers(&[BanTrigger {
            key: IpKey::from_ip("2001:db8:aaaa:99::1".parse().unwrap()),
            jail_idx: 0,
            now: t0 + Duration::from_secs(5),
        }]);
        assert!(writer.pending_bans.is_empty());
        assert_eq!(writer.active_bans.len(), 1);

        // 4. 4 /64s inside 2001:db8:beef::/48 MUST NOT coalesce because 2001:db8:beef:ffff::1 is ignored.
        let ignored_parent_batch: Vec<BanTrigger> = (1..=4u16)
            .map(|n| BanTrigger {
                key: IpKey::from_ip(format!("2001:db8:beef:{n:x}::1").parse().unwrap()),
                jail_idx: 0,
                now: t0 + Duration::from_secs(2),
            })
            .collect();
        writer.apply_ban_triggers(&ignored_parent_batch);
        assert!(!writer
            .active_bans
            .bans
            .contains_key(&IpKey::from_v6_prefix48("2001:db8:beef::".parse().unwrap())));
        assert_eq!(writer.active_bans.len(), 5);

        // 5. Opt-in IPv4 /24 coalescing works on non-ignored 203.0.113.0/24, refuses on 198.51.100.0/24.
        let v4_ok: Vec<BanTrigger> = (1..=4u8)
            .map(|n| BanTrigger {
                key: IpKey::V4(std::net::Ipv4Addr::new(203, 0, 113, n)),
                jail_idx: 0,
                now: t0 + Duration::from_secs(3),
            })
            .collect();
        writer.apply_ban_triggers(&v4_ok);
        assert!(writer
            .active_bans
            .bans
            .contains_key(&IpKey::from_v4_prefix24("203.0.113.0".parse().unwrap())));
        assert_eq!(writer.active_bans.len(), 6);

        let v4_blocked: Vec<BanTrigger> = (1..=4u8)
            .map(|n| BanTrigger {
                key: IpKey::V4(std::net::Ipv4Addr::new(198, 51, 100, n)),
                jail_idx: 0,
                now: t0 + Duration::from_secs(4),
            })
            .collect();
        writer.apply_ban_triggers(&v4_blocked);
        assert!(!writer
            .active_bans
            .bans
            .contains_key(&IpKey::from_v4_prefix24("198.51.100.0".parse().unwrap())));
        assert_eq!(writer.active_bans.len(), 10);
    }

    #[test]
    fn pressure_sheds_comments_shortens_first_strike_and_evicts_soonest_to_expire() {
        let t0 = Instant::now();
        let mut writer = test_writer(
            r#"
[global]
ban_time = "300s"
ban_time_multiplier = 2.0
ban_time_max = "1200s"
ban_pressure_watermark = 10
ban_pressure_min_time = "30s"
max_active_bans = 20

[jails.sshd]
log_path = "/tmp/sshd.log"
fail_regexes = ['from <HOST>$']
"#,
            NftClient::new("/usr/sbin/nft", "spritz", true).unwrap(),
            IgnoreList::from_strings(&[], true).unwrap(),
            t0,
        );

        // Insert 10 IPs below watermark (comments retained, full 300s TTL).
        let below: Vec<BanTrigger> = (1..=10u8)
            .map(|n| BanTrigger {
                key: IpKey::V4(std::net::Ipv4Addr::new(198, 51, 100, n)),
                jail_idx: 0,
                now: t0,
            })
            .collect();
        writer.apply_ban_triggers(&below);
        assert_eq!(writer.active_bans.len(), 10);
        assert!(writer
            .nft_batch
            .iter()
            .all(|(_, d, c)| *d == Duration::from_secs(300) && c.is_some()));

        // Insert 10 more IPs above watermark (10..20): comments shed, first-strike TTL < 300s.
        let pressure: Vec<BanTrigger> = (11..=20u8)
            .map(|n| BanTrigger {
                key: IpKey::V4(std::net::Ipv4Addr::new(198, 51, 100, n)),
                jail_idx: 0,
                now: t0 + Duration::from_secs(5),
            })
            .collect();
        writer.apply_ban_triggers(&pressure);
        assert_eq!(writer.active_bans.len(), 20);
        assert!(writer
            .nft_batch
            .iter()
            .all(|(_, d, c)| *d < Duration::from_secs(300) && c.is_none()));
        // Last entry at ceiling should hit min_time (30s).
        assert_eq!(writer.nft_batch.last().unwrap().1, Duration::from_secs(30));

        // Repeat offender (strike 2 on 198.51.100.1) under pressure must KEEP full 600s escalated TTL!
        let repeat_ip = IpKey::V4(std::net::Ipv4Addr::new(198, 51, 100, 1));
        writer.apply_ban_triggers(&[BanTrigger {
            key: repeat_ip,
            jail_idx: 0,
            now: t0 + Duration::from_secs(10),
        }]);
        assert_eq!(writer.pending_bans.len(), 1);
        assert_eq!(writer.pending_bans[0].strike, 2);
        assert_eq!(writer.pending_bans[0].ban_time, Duration::from_secs(600));
        assert!(writer.pending_bans[0].shed_comment);

        // Now add 5 brand-new attackers above max_active_bans (20): soonest-to-expire entries must be evicted!
        let overflow: Vec<BanTrigger> = (1..=5u8)
            .map(|n| BanTrigger {
                key: IpKey::V4(std::net::Ipv4Addr::new(203, 0, 113, n)),
                jail_idx: 0,
                now: t0 + Duration::from_secs(12),
            })
            .collect();
        writer.apply_ban_triggers(&overflow);
        assert_eq!(writer.nft_evictions.len(), 5);
        assert_eq!(writer.active_bans.len(), 20);
        // The repeat offender with 600s TTL must survive eviction, and all 5 new attackers must be present.
        assert!(writer.active_bans.bans.contains_key(&repeat_ip));
        for n in 1..=5u8 {
            assert!(writer
                .active_bans
                .bans
                .contains_key(&IpKey::V4(std::net::Ipv4Addr::new(203, 0, 113, n))));
        }
    }

    #[test]
    fn emits_ban_and_status_ipc_events_non_blockingly_over_unix_datagram() {
        use spritz_proto::ipc::SignalListener;

        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("signals.sock");
        let listener = SignalListener::bind(sock_path.clone(), 0o660).unwrap();

        let t0 = Instant::now();
        let cfg = Config::from_toml_str(&format!(
            r#"
[global]
ban_time = "120s"
signal_socket = "{}"

[jails.sshd]
log_path = "/tmp/sshd.log"
fail_regexes = ['from <HOST>$']
"#,
            sock_path.display()
        ))
        .unwrap();
        let rt = compile_jails_and_sources(&cfg).unwrap();
        let mut writer = NftWriterState::new(
            NftWriterConfig {
                nft: NftClient::new("/usr/sbin/nft", "spritz", true).unwrap(),
                global_ignores: IgnoreList::from_strings(&[], true).unwrap(),
                jail_ignores: IgnoreList::from_strings(&[], false).unwrap(),
                ignore_interfaces: Vec::new(),
                feeds: Vec::new(),
                preloaded_feeds: None,
                ban_set_policy: cfg.ban_set_policy,
                log_format: LogFormat::Text,
                signal_socket: cfg.signal_socket.clone(),
                jail_specs: rt.writer_jails,
            },
            Arc::new(AtomicBool::new(false)),
            t0,
        );

        let ip = IpKey::V4("198.51.100.88".parse().unwrap());
        writer.apply_ban_triggers(&[BanTrigger {
            key: ip,
            jail_idx: 0,
            now: t0,
        }]);
        writer.emit_status_snapshot();

        match listener.recv_event().unwrap().unwrap() {
            IpcEvent::Ban {
                v,
                jail,
                target,
                family,
                timeout_secs,
                strike,
                coalesced,
                ..
            } => {
                assert_eq!(v, IPC_PROTOCOL_VERSION);
                assert_eq!(jail, "sshd");
                assert_eq!(target, "198.51.100.88");
                assert_eq!(family, "ipv4");
                assert_eq!(timeout_secs, 120);
                assert_eq!(strike, 1);
                assert!(!coalesced);
            }
            other => panic!("expected Ban IPC event, got {other:?}"),
        }

        match listener.recv_event().unwrap().unwrap() {
            IpcEvent::StatusSnapshot {
                v,
                table,
                active_bans,
                jails_count,
                feeds_count,
                ..
            } => {
                assert_eq!(v, IPC_PROTOCOL_VERSION);
                assert_eq!(table, "spritz");
                assert_eq!(active_bans, 1);
                assert_eq!(jails_count, 1);
                assert_eq!(feeds_count, 0);
            }
            other => panic!("expected StatusSnapshot IPC event, got {other:?}"),
        }
    }

    #[test]
    fn allowlist_feed_blocks_bans_and_prefix_coalescing_over_allowed_cidrs() {
        let dir = tempfile::tempdir().unwrap();
        let allow_path = dir.path().join("cloudflare.list");
        std::fs::write(&allow_path, "198.51.100.10/32\n2001:db8:cafe:1234::/64\n").unwrap();

        let t0 = Instant::now();
        let cfg = Config::from_toml_str(&format!(
            r#"
[global]
ban_time = "60s"
coalesce_v4_24_threshold = 2
coalesce_v6_48_threshold = 2

[jails.sshd]
log_path = "/tmp/sshd.log"
fail_regexes = ['from <HOST>$']

[feeds.cloudflare]
mode = "allow"
path = "{}"
"#,
            allow_path.display()
        ))
        .unwrap();
        assert!(!cfg.has_block_feeds());
        let rt = compile_jails_and_sources(&cfg).unwrap();
        let mut writer = NftWriterState::new(
            NftWriterConfig {
                nft: NftClient::new("/usr/sbin/nft", "spritz", true).unwrap(),
                global_ignores: cfg.global_ignores.clone(),
                jail_ignores: IgnoreList::from_strings(&[], false).unwrap(),
                ignore_interfaces: Vec::new(),
                feeds: cfg.feeds.clone(),
                preloaded_feeds: None,
                ban_set_policy: cfg.ban_set_policy,
                log_format: LogFormat::Text,
                signal_socket: None,
                jail_specs: rt.writer_jails,
            },
            Arc::new(AtomicBool::new(false)),
            t0,
        );
        writer.reload_and_apply_feeds(true);

        // Directly allowlisted IP is never banned; sibling IPs in the same /24 are banned
        // individually WITHOUT coalescing into 198.51.100.0/24 (which would overlap .10!).
        let allowed = IpKey::V4("198.51.100.10".parse().unwrap());
        let peer1 = IpKey::V4("198.51.100.11".parse().unwrap());
        let peer2 = IpKey::V4("198.51.100.12".parse().unwrap());
        writer.apply_ban_triggers(&[
            BanTrigger {
                key: allowed,
                jail_idx: 0,
                now: t0,
            },
            BanTrigger {
                key: peer1,
                jail_idx: 0,
                now: t0,
            },
            BanTrigger {
                key: peer2,
                jail_idx: 0,
                now: t0,
            },
        ]);
        assert!(!writer.active_bans.bans.contains_key(&allowed));
        assert!(writer.active_bans.bans.contains_key(&peer1));
        assert!(writer.active_bans.bans.contains_key(&peer2));
        assert!(!writer
            .active_bans
            .bans
            .contains_key(&IpKey::from_v4_prefix24("198.51.100.0".parse().unwrap())));
    }

    #[test]
    fn coalescing_respects_per_jail_ignore_ips_and_deduplicates_multi_jail_hits() {
        let t0 = Instant::now();
        let mut writer = test_writer(
            r#"
[global]
ban_time = "60s"
coalesce_v4_24_threshold = 2

[jails.a]
log_path = "/tmp/a.log"
fail_regexes = ['from <HOST>$']
ignore_ips = ["198.51.100.10/32"]

[jails.b]
log_path = "/tmp/b.log"
fail_regexes = ['from <HOST>$']
"#,
            NftClient::new("/usr/sbin/nft", "spritz", true).unwrap(),
            IgnoreList::from_strings(&[], true).unwrap(),
            t0,
        );

        // 1. Two distinct peers in 198.51.100.0/24 must NOT coalesce because jail `a` ignores .10.
        let p1 = IpKey::V4("198.51.100.11".parse().unwrap());
        let p2 = IpKey::V4("198.51.100.12".parse().unwrap());
        writer.apply_ban_triggers(&[
            BanTrigger {
                key: p1,
                jail_idx: 1,
                now: t0,
            },
            BanTrigger {
                key: p2,
                jail_idx: 1,
                now: t0,
            },
        ]);
        assert!(!writer
            .active_bans
            .bans
            .contains_key(&IpKey::from_v4_prefix24("198.51.100.0".parse().unwrap())));

        // 2. One IP hitting BOTH jails a and b in the same batch must NOT falsely coalesce /24.
        let single = IpKey::V4("203.0.113.5".parse().unwrap());
        writer.apply_ban_triggers(&[
            BanTrigger {
                key: single,
                jail_idx: 0,
                now: t0,
            },
            BanTrigger {
                key: single,
                jail_idx: 1,
                now: t0,
            },
        ]);
        assert!(writer.active_bans.bans.contains_key(&single));
        assert!(!writer
            .active_bans
            .bans
            .contains_key(&IpKey::from_v4_prefix24("203.0.113.0".parse().unwrap())));
    }
}
