use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::json;

use crate::config::{BanEscalation, BanSetPolicy, Config, JailConfig, LogFormat, LogSourceKind};
use crate::ip::{discover_local_interface_ips, IgnoreList, IpKey};
use crate::logging::emit_json_log;
pub use crate::logging::format_utc_rfc3339;
use crate::matcher::{JailMatcher, MatchScratch};
use crate::nft::NftClient;
use crate::source::{
    spawn_journald_tailer_with_format, spawn_multiplexed_file_tailer, BufferPool, ChildRegistry,
    FileSourceSpec, LogEvent, MultiplexedFileTailer,
};
use crate::tracker::{EscalationTracker, FailureTracker};

const MAX_LINES_PER_BATCH: usize = 8192;
const MAX_BANS_PER_BATCH: usize = 256;
const NFT_RECOVER_COOLDOWN: Duration = Duration::from_secs(5);
const RECENT_BAN_COOLDOWN: Duration = Duration::from_secs(2);
const MAX_RECENT_BANS: usize = 16_384;
/// Fallback memory ceiling for `ActiveBanState` when `max_active_bans = 0` (eviction disabled).
const UNBOUNDED_TRACKING_CAP: usize = 131_072;

struct CompiledJail {
    config: JailConfig,
    matcher: JailMatcher,
    scratch: MatchScratch,
    tracker: FailureTracker,
}

#[derive(Debug, Clone)]
struct WriterJailSpec {
    name: Arc<str>,
    ban_time: Duration,
    escalation: Option<BanEscalation>,
    max_tracked_ips: usize,
}

struct WriterJailState {
    name: Arc<str>,
    ban_time: Duration,
    escalation: Option<EscalationTracker>,
}

#[derive(Debug, Clone, Copy)]
struct BanTrigger {
    key: IpKey,
    jail_idx: usize,
    now: Instant,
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
    v6_48_children: HashMap<IpKey, HashSet<IpKey>>,
    v4_24_children: HashMap<IpKey, HashSet<IpKey>>,
}

impl ActiveBanState {
    fn len(&self) -> usize {
        self.bans.len()
    }

    fn clear(&mut self) {
        self.bans.clear();
        self.v6_48_children.clear();
        self.v4_24_children.clear();
    }

    fn is_covered(&self, key: IpKey, now: Instant, ban_time: Duration) -> bool {
        let new_until = now.checked_add(ban_time);
        if let Some(&existing_until) = self.bans.get(&key) {
            if existing_until > now && new_until.map(|u| u <= existing_until).unwrap_or(true) {
                return true;
            }
        }
        let parent = key.parent_v6_48().or_else(|| key.parent_v4_24());
        if let Some(p) = parent {
            if let Some(&parent_until) = self.bans.get(&p) {
                if parent_until > now && new_until.map(|u| u <= parent_until).unwrap_or(true) {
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
        let inserted = match self.bans.get_mut(&key) {
            Some(prev) => {
                if until > *prev {
                    *prev = until;
                }
                false
            }
            None => {
                self.bans.insert(key, until);
                true
            }
        };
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
        let mut expired = Vec::new();
        for (&k, &until) in &self.bans {
            if until <= now {
                expired.push(k);
            }
        }
        for k in expired {
            self.remove(k);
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
        &self,
        count: usize,
        excluded: &HashSet<IpKey>,
        out: &mut Vec<IpKey>,
    ) {
        if count == 0 || self.bans.is_empty() {
            return;
        }
        let mut candidates: Vec<(Instant, IpKey)> = self
            .bans
            .iter()
            .filter(|(k, _)| !excluded.contains(k))
            .map(|(&k, &until)| (until, k))
            .collect();
        if candidates.is_empty() {
            return;
        }
        let take = count.min(candidates.len());
        if take < candidates.len() {
            candidates.select_nth_unstable_by_key(take, |&(until, _)| until);
            candidates.truncate(take);
        }
        out.extend(candidates.into_iter().map(|(_, k)| k));
    }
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

enum NftCommand {
    BanBatch(Vec<BanTrigger>),
    PruneEscalations(Instant),
    RefreshIgnores {
        ignores: IgnoreList,
        ack: SyncSender<Result<(), String>>,
    },
    Reload {
        nft: NftClient,
        ignores: IgnoreList,
        ignore_interfaces: Vec<String>,
        ban_set_policy: BanSetPolicy,
        log_format: LogFormat,
        full_init: bool,
        new_jails: Vec<WriterJailSpec>,
        now: Instant,
        ack: SyncSender<Result<(), String>>,
    },
}

struct NftWriterHandle {
    tx: Option<SyncSender<NftCommand>>,
    handle: Option<JoinHandle<()>>,
}

impl NftWriterHandle {
    fn spawn(
        nft: NftClient,
        global_ignores: IgnoreList,
        ignore_interfaces: Vec<String>,
        ban_set_policy: BanSetPolicy,
        log_format: LogFormat,
        jail_specs: Vec<WriterJailSpec>,
    ) -> Self {
        let (tx, rx) = mpsc::sync_channel::<NftCommand>(32);
        let handle = thread::Builder::new()
            .name("nft-writer".to_string())
            .spawn(move || {
                run_nft_writer(
                    rx,
                    nft,
                    global_ignores,
                    ignore_interfaces,
                    ban_set_policy,
                    log_format,
                    jail_specs,
                );
            })
            .expect("failed to spawn nft writer thread");
        Self {
            tx: Some(tx),
            handle: Some(handle),
        }
    }

    fn send_bans(&self, batch: Vec<BanTrigger>) {
        if let Some(ref tx) = self.tx {
            let _ = tx.send(NftCommand::BanBatch(batch));
        }
    }

    fn send_prune(&self, now: Instant) {
        if let Some(ref tx) = self.tx {
            let _ = tx.try_send(NftCommand::PruneEscalations(now));
        }
    }

    fn refresh_ignores(&self, ignores: IgnoreList) -> Result<(), String> {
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

    #[allow(clippy::too_many_arguments)]
    fn reload(
        &self,
        nft: NftClient,
        ignores: IgnoreList,
        ignore_interfaces: Vec<String>,
        ban_set_policy: BanSetPolicy,
        log_format: LogFormat,
        full_init: bool,
        new_jails: Vec<WriterJailSpec>,
        now: Instant,
    ) -> Result<(), String> {
        let Some(ref tx) = self.tx else {
            return Err("nft writer thread is not running".into());
        };
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        tx.send(NftCommand::Reload {
            nft,
            ignores,
            ignore_interfaces,
            ban_set_policy,
            log_format,
            full_init,
            new_jails,
            now,
            ack: ack_tx,
        })
        .map_err(|_| "nft writer channel closed".to_string())?;
        ack_rx
            .recv()
            .map_err(|_| "nft writer exited before acknowledging reload".to_string())?
    }

    fn shutdown(mut self) {
        drop(self.tx.take());
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn build_writer_jails(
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

fn run_nft_writer(
    rx: Receiver<NftCommand>,
    mut nft: NftClient,
    mut global_ignores: IgnoreList,
    mut ignore_interfaces: Vec<String>,
    mut ban_set_policy: BanSetPolicy,
    mut log_format: LogFormat,
    initial_specs: Vec<WriterJailSpec>,
) {
    let mut empty = Vec::new();
    let mut jails = build_writer_jails(initial_specs, &mut empty, Instant::now());
    let mut last_nft_recover: Option<Instant> = None;
    let mut deferred_cmd: Option<NftCommand> = None;
    let mut triggers: Vec<BanTrigger> = Vec::new();
    let mut pending_bans: Vec<PendingWriterBan> = Vec::new();
    let mut nft_batch: Vec<(IpKey, Duration, Option<Arc<str>>)> = Vec::new();
    let mut nft_evictions: Vec<IpKey> = Vec::new();
    let mut seen_in_batch: HashSet<(usize, IpKey)> = HashSet::new();
    let mut recent_bans: HashMap<(usize, IpKey), Instant> = HashMap::new();
    let mut active_bans = ActiveBanState::default();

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

                apply_ban_triggers(
                    &triggers,
                    &mut jails,
                    &nft,
                    &global_ignores,
                    &ignore_interfaces,
                    ban_set_policy,
                    log_format,
                    &mut last_nft_recover,
                    &mut pending_bans,
                    &mut nft_batch,
                    &mut nft_evictions,
                    &mut seen_in_batch,
                    &mut recent_bans,
                    &mut active_bans,
                );
            }
            NftCommand::PruneEscalations(now) => {
                for jail in &mut jails {
                    if let Some(ref mut esc) = jail.escalation {
                        esc.prune(now);
                    }
                }
                prune_recent_bans(&mut recent_bans, now);
                active_bans.prune(now);
            }
            NftCommand::RefreshIgnores { ignores, ack } => {
                let res = match nft.refresh_ignores(&ignores) {
                    Ok(()) => {
                        global_ignores = ignores;
                        Ok(())
                    }
                    Err(e) if NftClient::is_missing_table_or_set_error(&e) => {
                        match nft.init_with_interfaces(&ignores, &ignore_interfaces) {
                            Ok(()) => {
                                global_ignores = ignores;
                                active_bans.clear();
                                Ok(())
                            }
                            Err(re) => Err(re),
                        }
                    }
                    Err(e) => Err(e),
                };
                let _ = ack.send(res);
            }
            NftCommand::Reload {
                nft: new_nft,
                ignores: new_ignores,
                ignore_interfaces: new_ifaces,
                ban_set_policy: new_policy,
                log_format: new_log_format,
                full_init,
                new_jails,
                now,
                ack,
            } => {
                let mut table_recreated = false;
                let apply_res = if full_init {
                    new_nft.init_with_interfaces(&new_ignores, &new_ifaces)
                } else {
                    // Preserve prerouting chain rule counters when ignore_interfaces did not change;
                    // automatically fall back to full init if the table was deleted externally.
                    match new_nft.refresh_ignores(&new_ignores) {
                        Ok(()) => Ok(()),
                        Err(e) if NftClient::is_missing_table_or_set_error(&e) => {
                            table_recreated = true;
                            new_nft.init_with_interfaces(&new_ignores, &new_ifaces)
                        }
                        Err(e) => Err(e),
                    }
                };
                match apply_res {
                    Ok(()) => {
                        nft = new_nft;
                        global_ignores = new_ignores;
                        ignore_interfaces = new_ifaces;
                        ban_set_policy = new_policy;
                        log_format = new_log_format;
                        jails = build_writer_jails(new_jails, &mut jails, now);
                        recent_bans.clear();
                        if table_recreated {
                            active_bans.clear();
                        } else {
                            active_bans.prune(now);
                        }
                        let _ = ack.send(Ok(()));
                    }
                    Err(e) => {
                        let _ = ack.send(Err(e));
                    }
                }
            }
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

/// Layer 2: Promote IPv6 `/48` (or opt-in IPv4 `/24`) prefixes when enough distinct active +
/// pending child bans accumulate inside a non-ignored parent prefix.
fn coalesce_pending_prefixes(
    pending_bans: &mut Vec<PendingWriterBan>,
    active_bans: &ActiveBanState,
    global_ignores: &IgnoreList,
    policy: BanSetPolicy,
    evictions: &mut Vec<IpKey>,
) {
    let v6_thresh = policy.coalesce_v6_48_threshold;
    let v4_thresh = policy.coalesce_v4_24_threshold;
    if v6_thresh < 2 && v4_thresh < 2 {
        return;
    }

    // Group pending children by candidate parent prefix.
    let mut pending_by_parent: HashMap<IpKey, Vec<usize>> = HashMap::new();
    for (idx, pb) in pending_bans.iter().enumerate() {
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
        if parent.is_unbannable_special() || global_ignores.contains_key(parent) {
            continue;
        }
        let (thresh, existing_children) = match parent {
            IpKey::V6Prefix48(_) => (v6_thresh, active_bans.v6_48_children.get(&parent)),
            IpKey::V4Prefix24(_) => (v4_thresh, active_bans.v4_24_children.get(&parent)),
            _ => continue,
        };
        let mut distinct_count = existing_children.map_or(0, HashSet::len);
        for &idx in &indices {
            let k = pending_bans[idx].key;
            if !existing_children.is_some_and(|s| s.contains(&k)) {
                distinct_count += 1;
            }
        }
        if distinct_count < thresh {
            continue;
        }

        // Evict all currently active child bans under this parent atomically.
        if let Some(children) = existing_children {
            evictions.extend(children.iter().copied());
        }

        // Collapse all pending children into a single parent prefix ban (longest ban_time wins).
        let mut best_idx = indices[0];
        for &idx in &indices[1..] {
            if pending_bans[idx].ban_time > pending_bans[best_idx].ban_time {
                best_idx = idx;
            }
        }
        let rep = &pending_bans[best_idx];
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

    pending_bans.retain(|pb| {
        let p = pb.key.parent_v6_48().or_else(|| pb.key.parent_v4_24());
        !p.is_some_and(|parent| promoted_parents.contains_key(&parent))
    });
    pending_bans.extend(promoted_parents.into_values());
}

#[allow(clippy::too_many_arguments)]
fn apply_ban_triggers(
    triggers: &[BanTrigger],
    jails: &mut [WriterJailState],
    nft: &NftClient,
    global_ignores: &IgnoreList,
    ignore_interfaces: &[String],
    ban_set_policy: BanSetPolicy,
    log_format: LogFormat,
    last_nft_recover: &mut Option<Instant>,
    pending_bans: &mut Vec<PendingWriterBan>,
    nft_batch: &mut Vec<(IpKey, Duration, Option<Arc<str>>)>,
    nft_evictions: &mut Vec<IpKey>,
    seen_in_batch: &mut HashSet<(usize, IpKey)>,
    recent_bans: &mut HashMap<(usize, IpKey), Instant>,
    active_bans: &mut ActiveBanState,
) {
    pending_bans.clear();
    nft_evictions.clear();
    seen_in_batch.clear();

    let mut latest_now: Option<Instant> = None;
    for trig in triggers {
        latest_now = Some(latest_now.map_or(trig.now, |prev| prev.max(trig.now)));
        let Some(jail) = jails.get(trig.jail_idx) else {
            continue;
        };
        let pair = (trig.jail_idx, trig.key);
        // Deduplicate repeat triggers for the same (jail, IP) within one batch so a single
        // unbanned burst cannot inflate escalation strikes or amplify BAN logs.
        if !seen_in_batch.insert(pair) {
            continue;
        }
        // Also suppress split-burst duplicates arriving within RECENT_BAN_COOLDOWN after a
        // successful ban while keeping manual `spritz unban` responsive seconds later.
        if let Some(&prev_at) = recent_bans.get(&pair) {
            if trig.now.saturating_duration_since(prev_at) < RECENT_BAN_COOLDOWN {
                continue;
            }
        }
        let (base_ban_time, strike) = match jail.escalation.as_ref() {
            Some(esc) => esc.preview_ban(trig.key, trig.now, 0),
            None => (jail.ban_time, 1),
        };
        // Layer 3: Under flood pressure, shorten first-strike TTLs and shed element comments.
        // Include pending bans in this batch so even an instantaneous single-burst flood engages
        // pressure relief immediately.
        let effective_active = active_bans.len().saturating_add(pending_bans.len());
        let (ban_time, shed_comment) =
            ActiveBanState::apply_pressure(effective_active, base_ban_time, strike, ban_set_policy);
        // Never allow a shorter jail ban (or a child inside an already-promoted `/48` or `/24`)
        // to overwrite and downgrade an active longer ban in nftables.
        if active_bans.is_covered(trig.key, trig.now, ban_time) {
            continue;
        }
        pending_bans.push(PendingWriterBan {
            key: trig.key,
            ban_time,
            strike,
            jail_idx: trig.jail_idx,
            jail_name: Arc::clone(&jail.name),
            shed_comment,
            now: trig.now,
        });
    }

    if pending_bans.is_empty() {
        return;
    }

    // Layer 2: Coalesce high-density IPv6 `/64`s into `/48` (and optional IPv4 `/32`s into `/24`).
    coalesce_pending_prefixes(
        pending_bans,
        active_bans,
        global_ignores,
        ban_set_policy,
        nft_evictions,
    );

    // Layer 4: If inserting this batch would exceed `max_active_bans`, prune expired entries first
    // and then atomically evict the soonest-to-expire entries so new attackers are always banned.
    if ban_set_policy.max_active_bans > 0 {
        // If even this single batch alone exceeds `max_active_bans`, keep the most recent entries
        // (and all promoted `/48`/`/24` prefixes) so kernel cardinality never spikes above the cap.
        if pending_bans.len() > ban_set_policy.max_active_bans {
            let excess = pending_bans.len() - ban_set_policy.max_active_bans;
            let mut drop_budget = excess;
            pending_bans.retain(|pb| {
                if drop_budget > 0 && !matches!(pb.key, IpKey::V6Prefix48(_) | IpKey::V4Prefix24(_))
                {
                    drop_budget -= 1;
                    false
                } else {
                    true
                }
            });
            if pending_bans.len() > ban_set_policy.max_active_bans {
                let extra = pending_bans.len() - ban_set_policy.max_active_bans;
                pending_bans.drain(..extra);
            }
        }
        let now = latest_now.unwrap_or_else(Instant::now);
        let mut pending_keys: HashSet<IpKey> = HashSet::with_capacity(pending_bans.len());
        let mut new_unique = 0usize;
        for pb in pending_bans.iter() {
            if pending_keys.insert(pb.key) && !active_bans.bans.contains_key(&pb.key) {
                new_unique += 1;
            }
        }
        let coalesced_removed = nft_evictions.len();
        let projected = active_bans
            .len()
            .saturating_sub(coalesced_removed)
            .saturating_add(new_unique);
        if projected > ban_set_policy.max_active_bans {
            active_bans.prune(now);
            nft_evictions.retain(|k| active_bans.bans.contains_key(k));
            let new_unique_after = pending_keys
                .iter()
                .filter(|k| !active_bans.bans.contains_key(k))
                .count();
            let projected_after = active_bans
                .len()
                .saturating_sub(nft_evictions.len())
                .saturating_add(new_unique_after);
            if projected_after > ban_set_policy.max_active_bans {
                let excess = projected_after - ban_set_policy.max_active_bans;
                let mut excluded = pending_keys;
                excluded.extend(nft_evictions.iter().copied());
                active_bans.pick_soonest_evictions(excess, &excluded, nft_evictions);
            }
        }
    }

    nft_batch.clear();
    nft_batch.extend(pending_bans.iter().map(|pb| {
        let comment = (!pb.shed_comment).then(|| Arc::clone(&pb.jail_name));
        (pb.key, pb.ban_time, comment)
    }));

    let mut batch_res = nft.ban_batch_with_evictions(nft_batch, nft_evictions);

    // Self-healing recovery: if an external tool (e.g. `systemctl restart nftables`, `ufw`,
    // `firewalld`, or `spritz teardown`) removed `table inet <name>`, rebuild the table/sets/rules
    // once per cooldown and retry the batch atomically.
    if let Err(ref err) = batch_res {
        if NftClient::is_missing_table_or_set_error(err)
            && last_nft_recover
                .map(|t| t.elapsed() >= NFT_RECOVER_COOLDOWN)
                .unwrap_or(true)
        {
            *last_nft_recover = Some(Instant::now());
            match log_format {
                LogFormat::Text => eprintln!(
                    "[spritz] warn: nftables table 'inet {}' missing ({err}); re-initializing",
                    nft.table_name()
                ),
                LogFormat::Json => emit_json_log(
                    "warn",
                    "nft_table_missing",
                    json!({ "table": nft.table_name(), "error": err }),
                ),
            }
            match nft.init_with_interfaces(global_ignores, ignore_interfaces) {
                Ok(()) => {
                    active_bans.clear();
                    nft_evictions.clear();
                    match log_format {
                        LogFormat::Text => eprintln!(
                            "[spritz] recovered nftables table 'inet {}'",
                            nft.table_name()
                        ),
                        LogFormat::Json => emit_json_log(
                            "info",
                            "nft_table_recovered",
                            json!({ "table": nft.table_name() }),
                        ),
                    }
                    batch_res = nft.ban_batch_with_evictions(nft_batch, &[]);
                }
                Err(re) => match log_format {
                    LogFormat::Text => eprintln!(
                        "[spritz] ERROR failed to recover nftables table 'inet {}': {re}",
                        nft.table_name()
                    ),
                    LogFormat::Json => emit_json_log(
                        "error",
                        "nft_table_recover_error",
                        json!({ "table": nft.table_name(), "error": re }),
                    ),
                },
            }
        }
    }

    match batch_res {
        Ok(()) => {
            for &evicted in nft_evictions.iter() {
                active_bans.remove(evicted);
            }
            for pb in pending_bans.iter() {
                commit_and_log_ban(
                    pb,
                    jails,
                    recent_bans,
                    active_bans,
                    ban_set_policy.max_active_bans,
                    log_format,
                );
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
            // Skip per-entry fallback on systemic errors (missing table, missing CAP_NET_ADMIN,
            // spawn failure, set capacity full) so we don't spawn up to 256+ doomed subprocesses.
            if pending_bans.len() > 1 && !NftClient::is_systemic_error(&e) {
                for pb in pending_bans.iter() {
                    let comment = (!pb.shed_comment).then_some(pb.jail_name.as_ref());
                    match nft.ban_optional_comment(pb.key, pb.ban_time, comment) {
                        Ok(()) => commit_and_log_ban(
                            pb,
                            jails,
                            recent_bans,
                            active_bans,
                            ban_set_policy.max_active_bans,
                            log_format,
                        ),
                        Err(ie) => {
                            let systemic = NftClient::is_systemic_error(&ie);
                            match log_format {
                                LogFormat::Text => eprintln!(
                                    "[spritz] ERROR failed to ban ip={} jail={}: {ie}",
                                    pb.key, pb.jail_name
                                ),
                                LogFormat::Json => emit_json_log(
                                    "error",
                                    "ban_error",
                                    json!({
                                        "ip": pb.key.to_string(),
                                        "jail": pb.jail_name.as_ref(),
                                        "error": ie,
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
        }
    }
}

fn commit_and_log_ban(
    pb: &PendingWriterBan,
    jails: &mut [WriterJailState],
    recent_bans: &mut HashMap<(usize, IpKey), Instant>,
    active_bans: &mut ActiveBanState,
    max_active_bans: usize,
    log_format: LogFormat,
) {
    if recent_bans.len() >= MAX_RECENT_BANS {
        prune_recent_bans(recent_bans, pb.now);
        if recent_bans.len() >= MAX_RECENT_BANS {
            recent_bans.clear();
        }
    }
    recent_bans.insert((pb.jail_idx, pb.key), pb.now);

    let (_, strike) = match jails
        .get_mut(pb.jail_idx)
        .and_then(|j| j.escalation.as_mut())
    {
        Some(esc) => esc.record_ban(pb.key, pb.now),
        None => (pb.ban_time, pb.strike),
    };
    let ban_time = pb.ban_time;

    if let Some(until) = pb.now.checked_add(ban_time) {
        active_bans.record(pb.key, until, pb.now, max_active_bans);
    }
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
                "jail": pb.jail_name.as_ref(),
                "ip": pb.key.to_string(),
                "timeout_secs": ban_time.as_secs(),
                "strike": strike,
            }),
        ),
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
    writer_jails: Vec<WriterJailSpec>,
    sources: Vec<SourceKey>,
    source_subscribers: Vec<Vec<usize>>,
}

fn compile_jails_and_sources(config: &Config) -> Result<CompiledRuntime, String> {
    if config.jails.is_empty() {
        return Err("no enabled jails found in configuration".into());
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
        writer_jails,
        sources,
        source_subscribers,
    })
}

fn carry_over_failure_trackers(
    old_jails: Vec<CompiledJail>,
    new_jails: &mut [CompiledJail],
    now: Instant,
) {
    let mut old_map: HashMap<String, FailureTracker> = old_jails
        .into_iter()
        .map(|j| (j.config.name, j.tracker))
        .collect();
    for jail in new_jails.iter_mut() {
        if let Some(mut prev) = old_map.remove(&jail.config.name) {
            prev.reconfigure(
                jail.config.find_time,
                jail.config.max_retries,
                jail.config.max_tracked_ips,
                now,
            );
            jail.tracker = prev;
        }
    }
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
                journal_handles.push(spawn_journald_tailer_with_format(
                    source_id,
                    config.journalctl_bin.clone(),
                    units,
                    syslog_identifier,
                    tx.clone(),
                    Arc::clone(&stop),
                    Arc::clone(&children),
                    log_format,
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

fn run_daemon_inner(
    config_path: Option<&Path>,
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
    nft.init_with_interfaces(&active_cfg.global_ignores, &active_cfg.ignore_interfaces)?;
    match log_format {
        LogFormat::Text => eprintln!(
            "[spritz] initialized nftables table 'inet {}' (dry_run={dry_run}, jails={}, ignore_interfaces={})",
            active_cfg.nft_table,
            active_cfg.jails.len(),
            active_cfg.ignore_interfaces.len()
        ),
        LogFormat::Json => emit_json_log(
            "info",
            "init",
            json!({
                "table": active_cfg.nft_table,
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

    let nft_writer = NftWriterHandle::spawn(
        nft,
        active_cfg.global_ignores.clone(),
        active_cfg.ignore_interfaces.clone(),
        active_cfg.ban_set_policy,
        log_format,
        initial_writer_jails,
    );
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
            if let Some(path) = config_path {
                let now = Instant::now();
                match prepare_reload(path, &active_cfg, dry_run, log_format_override) {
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
                    }) => match nft_writer.reload(
                        new_nft,
                        new_cfg.global_ignores.clone(),
                        new_cfg.ignore_interfaces.clone(),
                        new_cfg.ban_set_policy,
                        new_log_format,
                        full_init,
                        new_writer_jails,
                        now,
                    ) {
                        Ok(()) => {
                            let old_jails = std::mem::take(&mut compiled_jails);
                            carry_over_failure_trackers(old_jails, &mut new_jails, now);
                            tailers.shutdown();
                            log_format = new_log_format;
                            tailers = spawn_tailers(&new_cfg, new_sources, log_format);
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
                                    "[spritz] reloaded config from '{}' (jails={}, ignored_v4={}, ignored_v6={}, ignore_interfaces={})",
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
                while lines_processed < MAX_LINES_PER_BATCH && triggers.len() < MAX_BANS_PER_BATCH {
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

struct ReloadPlan {
    config: Config,
    nft: NftClient,
    log_format: LogFormat,
    full_init: bool,
    runtime: CompiledRuntime,
}

fn prepare_reload(
    config_path: &Path,
    current_cfg: &Config,
    dry_run: bool,
    log_format_override: Option<LogFormat>,
) -> Result<ReloadPlan, String> {
    let new_cfg = Config::from_file(config_path)?;
    if new_cfg.nft_table != current_cfg.nft_table {
        return Err(format!(
            "cannot change global.nft_table on SIGHUP ('{}' -> '{}'); restart spritz instead",
            current_cfg.nft_table, new_cfg.nft_table
        ));
    }
    let runtime = compile_jails_and_sources(&new_cfg)?;
    let log_format = log_format_override.unwrap_or(new_cfg.log_format);
    let new_nft =
        NftClient::new(&new_cfg.nft_bin, &new_cfg.nft_table, dry_run)?.with_log_format(log_format);
    let full_init = new_cfg.ignore_interfaces != current_cfg.ignore_interfaces;
    Ok(ReloadPlan {
        config: new_cfg,
        nft: new_nft,
        log_format,
        full_init,
        runtime,
    })
}

fn refresh_self_ignores(
    active_cfg: &mut Config,
    compiled_jails: &mut [CompiledJail],
    nft_writer: &NftWriterHandle,
) -> Result<(), String> {
    let new_global = IgnoreList::from_options(
        &active_cfg.raw_global_ignore_ips,
        active_cfg.ignore_defaults,
        true,
    )?;
    nft_writer.refresh_ignores(new_global.clone())?;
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

    #[test]
    fn reload_preserves_failure_and_escalation_trackers_for_surviving_jails() {
        let cfg_toml = r#"
[global]
ban_time = "60s"
ban_time_multiplier = 2.0
ban_time_max = "600s"
ban_time_decay = "3600s"
max_retries = 3

[jails.sshd]
log_path = "/tmp/sshd.log"
fail_regexes = ['from <HOST>$']
"#;
        let cfg = Config::from_toml_str(cfg_toml).unwrap();
        let mut rt1 = compile_jails_and_sources(&cfg).unwrap();
        let t0 = Instant::now();
        let ip = IpKey::V4("203.0.113.55".parse().unwrap());

        // Record 2 of 3 failures in rt1
        assert!(!rt1.jails[0].tracker.record_failure(ip, t0));
        assert!(!rt1.jails[0]
            .tracker
            .record_failure(ip, t0 + Duration::from_secs(1)));

        // Carry over FailureTracker into newly compiled runtime (simulating SIGHUP)
        let mut rt2 = compile_jails_and_sources(&cfg).unwrap();
        carry_over_failure_trackers(rt1.jails, &mut rt2.jails, t0 + Duration::from_secs(2));
        // 3rd failure immediately triggers ban because prior 2 hits survived reload
        assert!(rt2.jails[0]
            .tracker
            .record_failure(ip, t0 + Duration::from_secs(3)));

        // Carry over EscalationTracker into newly built writer jails (simulating SIGHUP)
        let mut empty = Vec::new();
        let mut w1 = build_writer_jails(rt1.writer_jails, &mut empty, t0);
        let (d1, s1) = w1[0].escalation.as_mut().unwrap().record_ban(ip, t0);
        assert_eq!((d1, s1), (Duration::from_secs(60), 1));

        let mut w2 = build_writer_jails(rt2.writer_jails, &mut w1, t0 + Duration::from_secs(5));
        let (d2, s2) = w2[0]
            .escalation
            .as_mut()
            .unwrap()
            .record_ban(ip, t0 + Duration::from_secs(10));
        assert_eq!((d2, s2), (Duration::from_secs(120), 2));
    }

    #[test]
    fn apply_ban_triggers_deduplicates_burst_and_enforces_short_cooldown() {
        let cfg = Config::from_toml_str(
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
        )
        .unwrap();
        let rt = compile_jails_and_sources(&cfg).unwrap();
        let t0 = Instant::now();
        let mut empty = Vec::new();
        let mut jails = build_writer_jails(rt.writer_jails, &mut empty, t0);
        let nft = NftClient::new("/usr/sbin/nft", "spritz", true).unwrap();
        let ignores = IgnoreList::from_strings(&[], true).unwrap();
        let policy = BanSetPolicy::default();
        let mut last_recover = None;
        let mut pending_bans = Vec::new();
        let mut nft_batch = Vec::new();
        let mut nft_evictions = Vec::new();
        let mut seen_in_batch = HashSet::new();
        let mut recent_bans = HashMap::new();
        let mut active_bans = ActiveBanState::default();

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
        apply_ban_triggers(
            &burst,
            &mut jails,
            &nft,
            &ignores,
            &[],
            policy,
            LogFormat::Text,
            &mut last_recover,
            &mut pending_bans,
            &mut nft_batch,
            &mut nft_evictions,
            &mut seen_in_batch,
            &mut recent_bans,
            &mut active_bans,
        );
        assert_eq!(pending_bans.len(), 1);
        assert_eq!(
            jails[0].escalation.as_ref().unwrap().preview_ban(ip, t0, 0),
            (Duration::from_secs(120), 2)
        );

        // Split-burst trigger 500ms later (< 2s cooldown) must be suppressed.
        apply_ban_triggers(
            &[BanTrigger {
                key: ip,
                jail_idx: 0,
                now: t0 + Duration::from_millis(500),
            }],
            &mut jails,
            &nft,
            &ignores,
            &[],
            policy,
            LogFormat::Text,
            &mut last_recover,
            &mut pending_bans,
            &mut nft_batch,
            &mut nft_evictions,
            &mut seen_in_batch,
            &mut recent_bans,
            &mut active_bans,
        );
        assert!(pending_bans.is_empty());
        assert_eq!(
            jails[0]
                .escalation
                .as_ref()
                .unwrap()
                .preview_ban(ip, t0 + Duration::from_secs(1), 0),
            (Duration::from_secs(120), 2)
        );

        // After cooldown elapses (3s >= 2s), a new offense escalates cleanly to strike 2.
        apply_ban_triggers(
            &[BanTrigger {
                key: ip,
                jail_idx: 0,
                now: t0 + Duration::from_secs(3),
            }],
            &mut jails,
            &nft,
            &ignores,
            &[],
            policy,
            LogFormat::Text,
            &mut last_recover,
            &mut pending_bans,
            &mut nft_batch,
            &mut nft_evictions,
            &mut seen_in_batch,
            &mut recent_bans,
            &mut active_bans,
        );
        assert_eq!(pending_bans.len(), 1);
        assert_eq!(pending_bans[0].strike, 2);
        assert_eq!(pending_bans[0].ban_time, Duration::from_secs(120));
    }

    #[test]
    fn apply_ban_triggers_prevents_cross_jail_and_delayed_ban_downgrade() {
        let cfg = Config::from_toml_str(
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
        )
        .unwrap();
        let rt = compile_jails_and_sources(&cfg).unwrap();
        let t0 = Instant::now();
        let mut empty = Vec::new();
        let mut jails = build_writer_jails(rt.writer_jails, &mut empty, t0);
        let long_idx = jails.iter().position(|j| &*j.name == "long-jail").unwrap();
        let short_idx = jails.iter().position(|j| &*j.name == "short-jail").unwrap();

        let nft = NftClient::new("/usr/sbin/nft", "spritz", true).unwrap();
        let ignores = IgnoreList::from_strings(&[], true).unwrap();
        let policy = BanSetPolicy::default();
        let mut last_recover = None;
        let mut pending_bans = Vec::new();
        let mut nft_batch = Vec::new();
        let mut nft_evictions = Vec::new();
        let mut seen_in_batch = HashSet::new();
        let mut recent_bans = HashMap::new();
        let mut active_bans = ActiveBanState::default();

        let ip = IpKey::V4("203.0.113.88".parse().unwrap());

        // 1. Long jail bans IP for 24h.
        apply_ban_triggers(
            &[BanTrigger {
                key: ip,
                jail_idx: long_idx,
                now: t0,
            }],
            &mut jails,
            &nft,
            &ignores,
            &[],
            policy,
            LogFormat::Text,
            &mut last_recover,
            &mut pending_bans,
            &mut nft_batch,
            &mut nft_evictions,
            &mut seen_in_batch,
            &mut recent_bans,
            &mut active_bans,
        );
        assert_eq!(pending_bans.len(), 1);
        assert_eq!(pending_bans[0].ban_time, Duration::from_secs(86_400));

        // 2. Shorter jail trigger 5s later (or delayed 120s LoginGraceTime log) MUST NOT overwrite
        //    and downgrade the active 24h ban to 10m.
        apply_ban_triggers(
            &[BanTrigger {
                key: ip,
                jail_idx: short_idx,
                now: t0 + Duration::from_secs(120),
            }],
            &mut jails,
            &nft,
            &ignores,
            &[],
            policy,
            LogFormat::Text,
            &mut last_recover,
            &mut pending_bans,
            &mut nft_batch,
            &mut nft_evictions,
            &mut seen_in_batch,
            &mut recent_bans,
            &mut active_bans,
        );
        assert!(
            pending_bans.is_empty(),
            "shorter jail trigger must not downgrade active longer ban"
        );

        // 3. Re-triggering long-jail 150s later extends the deadline (t0 + 150s + 24h > t0 + 24h),
        //    keeping manual `spritz unban` + immediate re-offense responsive.
        apply_ban_triggers(
            &[BanTrigger {
                key: ip,
                jail_idx: long_idx,
                now: t0 + Duration::from_secs(150),
            }],
            &mut jails,
            &nft,
            &ignores,
            &[],
            policy,
            LogFormat::Text,
            &mut last_recover,
            &mut pending_bans,
            &mut nft_batch,
            &mut nft_evictions,
            &mut seen_in_batch,
            &mut recent_bans,
            &mut active_bans,
        );
        assert_eq!(pending_bans.len(), 1);
        assert_eq!(pending_bans[0].ban_time, Duration::from_secs(86_400));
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

        let cfg = Config::from_toml_str(
            r#"
[jails.sshd]
log_path = "/tmp/sshd.log"
fail_regexes = ['from <HOST>$']
"#,
        )
        .unwrap();
        let rt = compile_jails_and_sources(&cfg).unwrap();
        let t0 = Instant::now();
        let mut empty = Vec::new();
        let mut jails = build_writer_jails(rt.writer_jails, &mut empty, t0);
        let nft = NftClient::new(&fake_nft, "spritz", false).unwrap();
        let ignores = IgnoreList::from_strings(&[], true).unwrap();
        let policy = BanSetPolicy::default();
        let mut last_recover = None;
        let mut pending_bans = Vec::new();
        let mut nft_batch = Vec::new();
        let mut nft_evictions = Vec::new();
        let mut seen_in_batch = HashSet::new();
        let mut recent_bans = HashMap::new();
        let mut active_bans = ActiveBanState::default();

        let triggers: Vec<BanTrigger> = (1..=20u8)
            .map(|n| BanTrigger {
                key: IpKey::V4(std::net::Ipv4Addr::new(203, 0, 113, n)),
                jail_idx: 0,
                now: t0,
            })
            .collect();

        apply_ban_triggers(
            &triggers,
            &mut jails,
            &nft,
            &ignores,
            &[],
            policy,
            LogFormat::Text,
            &mut last_recover,
            &mut pending_bans,
            &mut nft_batch,
            &mut nft_evictions,
            &mut seen_in_batch,
            &mut recent_bans,
            &mut active_bans,
        );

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
        let cfg = Config::from_toml_str(
            r#"
[global]
ban_time = "10m"
coalesce_v6_48_threshold = 4
coalesce_v4_24_threshold = 4

[jails.sshd]
log_path = "/tmp/sshd.log"
fail_regexes = ['from <HOST>$']
"#,
        )
        .unwrap();
        let rt = compile_jails_and_sources(&cfg).unwrap();
        let t0 = Instant::now();
        let mut empty = Vec::new();
        let mut jails = build_writer_jails(rt.writer_jails, &mut empty, t0);
        let nft = NftClient::new("/usr/sbin/nft", "spritz", true).unwrap();
        // Protect an admin IP inside 2001:db8:beef::/48 so that /48 MUST NOT coalesce!
        let ignores = IgnoreList::from_strings(
            &["2001:db8:beef:ffff::1".into(), "198.51.100.250".into()],
            true,
        )
        .unwrap();
        let policy = cfg.ban_set_policy;
        let mut last_recover = None;
        let mut pending_bans = Vec::new();
        let mut nft_batch = Vec::new();
        let mut nft_evictions = Vec::new();
        let mut seen_in_batch = HashSet::new();
        let mut recent_bans = HashMap::new();
        let mut active_bans = ActiveBanState::default();

        // 1. First 3 /64s in 2001:db8:aaaa::/48 remain individual /64s.
        let batch1: Vec<BanTrigger> = (1..=3u16)
            .map(|n| BanTrigger {
                key: IpKey::from_ip(format!("2001:db8:aaaa:{n:x}::1").parse().unwrap()),
                jail_idx: 0,
                now: t0,
            })
            .collect();
        apply_ban_triggers(
            &batch1,
            &mut jails,
            &nft,
            &ignores,
            &[],
            policy,
            LogFormat::Text,
            &mut last_recover,
            &mut pending_bans,
            &mut nft_batch,
            &mut nft_evictions,
            &mut seen_in_batch,
            &mut recent_bans,
            &mut active_bans,
        );
        assert_eq!(active_bans.len(), 3);
        assert!(nft_evictions.is_empty());

        // 2. 4th /64 in 2001:db8:aaaa::/48 promotes to /48 and evicts the 3 prior /64s!
        apply_ban_triggers(
            &[BanTrigger {
                key: IpKey::from_ip("2001:db8:aaaa:4::1".parse().unwrap()),
                jail_idx: 0,
                now: t0 + Duration::from_secs(1),
            }],
            &mut jails,
            &nft,
            &ignores,
            &[],
            policy,
            LogFormat::Text,
            &mut last_recover,
            &mut pending_bans,
            &mut nft_batch,
            &mut nft_evictions,
            &mut seen_in_batch,
            &mut recent_bans,
            &mut active_bans,
        );
        let parent_48 = IpKey::from_v6_prefix48("2001:db8:aaaa::".parse().unwrap());
        assert_eq!(nft_evictions.len(), 3);
        assert_eq!(active_bans.len(), 1);
        assert!(active_bans.bans.contains_key(&parent_48));

        // 3. Subsequent /64 inside the promoted /48 with <= remaining TTL is skipped (covered).
        apply_ban_triggers(
            &[BanTrigger {
                key: IpKey::from_ip("2001:db8:aaaa:99::1".parse().unwrap()),
                jail_idx: 0,
                now: t0 + Duration::from_secs(1),
            }],
            &mut jails,
            &nft,
            &ignores,
            &[],
            policy,
            LogFormat::Text,
            &mut last_recover,
            &mut pending_bans,
            &mut nft_batch,
            &mut nft_evictions,
            &mut seen_in_batch,
            &mut recent_bans,
            &mut active_bans,
        );
        assert!(pending_bans.is_empty());

        // 4. 4 /64s inside 2001:db8:beef::/48 MUST NOT coalesce because 2001:db8:beef:ffff::1 is ignored.
        let ignored_parent_batch: Vec<BanTrigger> = (1..=4u16)
            .map(|n| BanTrigger {
                key: IpKey::from_ip(format!("2001:db8:beef:{n:x}::1").parse().unwrap()),
                jail_idx: 0,
                now: t0 + Duration::from_secs(2),
            })
            .collect();
        apply_ban_triggers(
            &ignored_parent_batch,
            &mut jails,
            &nft,
            &ignores,
            &[],
            policy,
            LogFormat::Text,
            &mut last_recover,
            &mut pending_bans,
            &mut nft_batch,
            &mut nft_evictions,
            &mut seen_in_batch,
            &mut recent_bans,
            &mut active_bans,
        );
        assert!(!active_bans
            .bans
            .contains_key(&IpKey::from_v6_prefix48("2001:db8:beef::".parse().unwrap())));
        assert_eq!(active_bans.len(), 5);

        // 5. Opt-in IPv4 /24 coalescing works on non-ignored 203.0.113.0/24, refuses on 198.51.100.0/24.
        let v4_ok: Vec<BanTrigger> = (1..=4u8)
            .map(|n| BanTrigger {
                key: IpKey::V4(std::net::Ipv4Addr::new(203, 0, 113, n)),
                jail_idx: 0,
                now: t0 + Duration::from_secs(3),
            })
            .collect();
        apply_ban_triggers(
            &v4_ok,
            &mut jails,
            &nft,
            &ignores,
            &[],
            policy,
            LogFormat::Text,
            &mut last_recover,
            &mut pending_bans,
            &mut nft_batch,
            &mut nft_evictions,
            &mut seen_in_batch,
            &mut recent_bans,
            &mut active_bans,
        );
        assert!(active_bans
            .bans
            .contains_key(&IpKey::from_v4_prefix24("203.0.113.0".parse().unwrap())));
        assert_eq!(active_bans.len(), 6);

        let v4_blocked: Vec<BanTrigger> = (1..=4u8)
            .map(|n| BanTrigger {
                key: IpKey::V4(std::net::Ipv4Addr::new(198, 51, 100, n)),
                jail_idx: 0,
                now: t0 + Duration::from_secs(4),
            })
            .collect();
        apply_ban_triggers(
            &v4_blocked,
            &mut jails,
            &nft,
            &ignores,
            &[],
            policy,
            LogFormat::Text,
            &mut last_recover,
            &mut pending_bans,
            &mut nft_batch,
            &mut nft_evictions,
            &mut seen_in_batch,
            &mut recent_bans,
            &mut active_bans,
        );
        assert!(!active_bans
            .bans
            .contains_key(&IpKey::from_v4_prefix24("198.51.100.0".parse().unwrap())));
        assert_eq!(active_bans.len(), 10);
    }

    #[test]
    fn pressure_sheds_comments_shortens_first_strike_and_evicts_soonest_to_expire() {
        let cfg = Config::from_toml_str(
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
        )
        .unwrap();
        let rt = compile_jails_and_sources(&cfg).unwrap();
        let t0 = Instant::now();
        let mut empty = Vec::new();
        let mut jails = build_writer_jails(rt.writer_jails, &mut empty, t0);
        let nft = NftClient::new("/usr/sbin/nft", "spritz", true).unwrap();
        let ignores = IgnoreList::from_strings(&[], true).unwrap();
        let policy = cfg.ban_set_policy;
        let mut last_recover = None;
        let mut pending_bans = Vec::new();
        let mut nft_batch = Vec::new();
        let mut nft_evictions = Vec::new();
        let mut seen_in_batch = HashSet::new();
        let mut recent_bans = HashMap::new();
        let mut active_bans = ActiveBanState::default();

        // Insert 10 IPs below watermark (comments retained, full 300s TTL).
        let below: Vec<BanTrigger> = (1..=10u8)
            .map(|n| BanTrigger {
                key: IpKey::V4(std::net::Ipv4Addr::new(198, 51, 100, n)),
                jail_idx: 0,
                now: t0,
            })
            .collect();
        apply_ban_triggers(
            &below,
            &mut jails,
            &nft,
            &ignores,
            &[],
            policy,
            LogFormat::Text,
            &mut last_recover,
            &mut pending_bans,
            &mut nft_batch,
            &mut nft_evictions,
            &mut seen_in_batch,
            &mut recent_bans,
            &mut active_bans,
        );
        assert_eq!(active_bans.len(), 10);
        assert!(nft_batch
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
        apply_ban_triggers(
            &pressure,
            &mut jails,
            &nft,
            &ignores,
            &[],
            policy,
            LogFormat::Text,
            &mut last_recover,
            &mut pending_bans,
            &mut nft_batch,
            &mut nft_evictions,
            &mut seen_in_batch,
            &mut recent_bans,
            &mut active_bans,
        );
        assert_eq!(active_bans.len(), 20);
        assert!(nft_batch
            .iter()
            .all(|(_, d, c)| *d < Duration::from_secs(300) && c.is_none()));
        // Last entry at ceiling should hit min_time (30s).
        assert_eq!(nft_batch.last().unwrap().1, Duration::from_secs(30));

        // Repeat offender (strike 2 on 198.51.100.1) under pressure must KEEP full 600s escalated TTL!
        let repeat_ip = IpKey::V4(std::net::Ipv4Addr::new(198, 51, 100, 1));
        apply_ban_triggers(
            &[BanTrigger {
                key: repeat_ip,
                jail_idx: 0,
                now: t0 + Duration::from_secs(10),
            }],
            &mut jails,
            &nft,
            &ignores,
            &[],
            policy,
            LogFormat::Text,
            &mut last_recover,
            &mut pending_bans,
            &mut nft_batch,
            &mut nft_evictions,
            &mut seen_in_batch,
            &mut recent_bans,
            &mut active_bans,
        );
        assert_eq!(pending_bans.len(), 1);
        assert_eq!(pending_bans[0].strike, 2);
        assert_eq!(pending_bans[0].ban_time, Duration::from_secs(600));
        assert!(pending_bans[0].shed_comment);

        // Now add 5 brand-new attackers above max_active_bans (20): soonest-to-expire entries must be evicted!
        let overflow: Vec<BanTrigger> = (1..=5u8)
            .map(|n| BanTrigger {
                key: IpKey::V4(std::net::Ipv4Addr::new(203, 0, 113, n)),
                jail_idx: 0,
                now: t0 + Duration::from_secs(12),
            })
            .collect();
        apply_ban_triggers(
            &overflow,
            &mut jails,
            &nft,
            &ignores,
            &[],
            policy,
            LogFormat::Text,
            &mut last_recover,
            &mut pending_bans,
            &mut nft_batch,
            &mut nft_evictions,
            &mut seen_in_batch,
            &mut recent_bans,
            &mut active_bans,
        );
        assert_eq!(nft_evictions.len(), 5);
        assert_eq!(active_bans.len(), 20);
        // The repeat offender with 600s TTL must survive eviction, and all 5 new attackers must be present.
        assert!(active_bans.bans.contains_key(&repeat_ip));
        for n in 1..=5u8 {
            assert!(active_bans
                .bans
                .contains_key(&IpKey::V4(std::net::Ipv4Addr::new(203, 0, 113, n))));
        }
    }
}
