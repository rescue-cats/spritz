use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use crate::ip::IpKey;

/// Inline hit-timestamp capacity inside `MultiHits`.
const INLINE_HITS: usize = 4;
const ONE_SEC_US: u64 = 1_000_000;

/// Compact failure-timestamp window per tracked IP.
///
/// Single-attempt IPs (e.g. distributed spoofed-IP floods and 1-shot scanners) stay completely
/// inline in `One(ts)` (16 bytes, zero heap allocation). Only repeat offenders (2+ hits within
/// `find_time`) box a `MultiHits` window.
#[derive(Debug)]
enum HitWindow {
    One(u64),
    Multi(Box<MultiHits>),
}

#[derive(Debug)]
enum MultiHits {
    Inline { len: u8, buf: [u64; INLINE_HITS] },
    Heap(VecDeque<u64>),
}

impl HitWindow {
    #[inline]
    fn new(ts: u64) -> Self {
        Self::One(ts)
    }

    #[inline]
    fn len(&self) -> usize {
        match self {
            Self::One(_) => 1,
            Self::Multi(m) => match m.as_ref() {
                MultiHits::Inline { len, .. } => *len as usize,
                MultiHits::Heap(q) => q.len(),
            },
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    fn back(&self) -> Option<u64> {
        match self {
            Self::One(ts) => Some(*ts),
            Self::Multi(m) => match m.as_ref() {
                MultiHits::Inline { len, buf } => {
                    if *len == 0 {
                        None
                    } else {
                        Some(buf[*len as usize - 1])
                    }
                }
                MultiHits::Heap(q) => q.back().copied(),
            },
        }
    }

    /// Remove timestamps strictly older than `cutoff`. Returns `true` if any timestamps remain.
    #[inline]
    fn prune_before(&mut self, cutoff: u64) -> bool {
        match self {
            Self::One(ts) => *ts >= cutoff,
            Self::Multi(m) => {
                match m.as_mut() {
                    MultiHits::Inline { len, buf } => {
                        let n = *len as usize;
                        let mut first_keep = 0;
                        while first_keep < n && buf[first_keep] < cutoff {
                            first_keep += 1;
                        }
                        if first_keep > 0 {
                            buf.copy_within(first_keep..n, 0);
                            *len = (n - first_keep) as u8;
                        }
                    }
                    MultiHits::Heap(q) => {
                        while let Some(&front) = q.front() {
                            if front < cutoff {
                                q.pop_front();
                            } else {
                                break;
                            }
                        }
                    }
                }
                !self.is_empty()
            }
        }
    }

    #[inline]
    fn push(&mut self, ts: u64, max_retries: usize) {
        match self {
            Self::One(prev) => {
                let first = *prev;
                *self = Self::Multi(Box::new(MultiHits::Inline {
                    len: 2,
                    buf: [first, ts, 0, 0],
                }));
            }
            Self::Multi(m) => match m.as_mut() {
                MultiHits::Inline { len, buf } => {
                    let n = *len as usize;
                    if n < INLINE_HITS {
                        buf[n] = ts;
                        *len = (n + 1) as u8;
                    } else {
                        let init_cap = max_retries.saturating_sub(1).clamp(INLINE_HITS + 1, 16);
                        let mut q = VecDeque::with_capacity(init_cap);
                        q.extend(buf.iter().copied());
                        q.push_back(ts);
                        **m = MultiHits::Heap(q);
                    }
                }
                MultiHits::Heap(q) => q.push_back(ts),
            },
        }
    }
}

#[inline]
fn duration_to_us(d: Duration) -> u64 {
    d.as_micros().min(u64::MAX as u128) as u64
}

/// Threshold above which idle hashmaps / queues reclaim capacity after pruning a flood.
const SHRINK_CAP_THRESHOLD: usize = 4096;
const SHRINK_MIN_CAP: usize = 1024;

/// Shared bounded `IpKey` map with amortized O(1) least-recently-seen eviction,
/// lazy tombstone compaction, and post-flood capacity shrinking.
#[derive(Debug)]
struct BoundedIpMap<V> {
    max_tracked_ips: usize,
    epoch: Option<Instant>,
    entries: HashMap<IpKey, V>,
    order: VecDeque<(IpKey, u64)>,
    last_prune_us: Option<u64>,
}

impl<V> BoundedIpMap<V> {
    fn new(max_tracked_ips: usize) -> Self {
        Self {
            max_tracked_ips: max_tracked_ips.max(1),
            epoch: None,
            entries: HashMap::new(),
            order: VecDeque::new(),
            last_prune_us: None,
        }
    }

    #[inline]
    fn elapsed_us(&mut self, now: Instant) -> u64 {
        let epoch = *self.epoch.get_or_insert(now);
        duration_to_us(now.saturating_duration_since(epoch))
    }

    #[inline]
    fn elapsed_us_readonly(&self, now: Instant) -> u64 {
        self.epoch
            .map(|ep| duration_to_us(now.saturating_duration_since(ep)))
            .unwrap_or(0)
    }

    fn enforce_cap_with_prune(
        &mut self,
        protected: IpKey,
        now_us: u64,
        retain_fn: impl FnMut(&IpKey, &mut V) -> bool,
        entry_ts: fn(&V) -> Option<u64>,
    ) {
        if self.entries.len() <= self.max_tracked_ips {
            return;
        }
        // Rate-limit full-table sweeps to avoid O(N²) CPU DoS under high-rate IP floods.
        let should_prune = self
            .last_prune_us
            .map(|lp| now_us.saturating_sub(lp) >= ONE_SEC_US)
            .unwrap_or(true);
        if should_prune {
            self.prune_us(now_us, retain_fn, entry_ts);
        }
        while self.entries.len() > self.max_tracked_ips {
            self.evict_oldest_o1(Some(protected), entry_ts);
        }
    }

    fn trim_to_cap(&mut self, entry_ts: fn(&V) -> Option<u64>) {
        while self.entries.len() > self.max_tracked_ips {
            self.evict_oldest_o1(None, entry_ts);
        }
    }

    fn push_order(&mut self, key: IpKey, now_us: u64, entry_ts: fn(&V) -> Option<u64>) {
        self.order.push_back((key, now_us));
        // Bound stale tombstone accumulation in `order`.
        let max_order = self.max_tracked_ips.saturating_mul(4).max(64);
        if self.order.len() > max_order {
            self.compact_order(entry_ts);
        }
    }

    fn prune_us(
        &mut self,
        now_us: u64,
        mut retain_fn: impl FnMut(&IpKey, &mut V) -> bool,
        entry_ts: fn(&V) -> Option<u64>,
    ) {
        self.last_prune_us = Some(now_us);
        self.entries.retain(|k, v| retain_fn(k, v));
        if self.order.len() > self.entries.len() {
            self.compact_order(entry_ts);
        }
        self.maybe_shrink();
    }

    fn maybe_shrink(&mut self) {
        if self.entries.capacity() > SHRINK_CAP_THRESHOLD
            && self.entries.len().saturating_mul(4) < self.entries.capacity()
        {
            self.entries
                .shrink_to(self.entries.len().max(SHRINK_MIN_CAP));
        }
        if self.order.capacity() > SHRINK_CAP_THRESHOLD
            && self.order.len().saturating_mul(4) < self.order.capacity()
        {
            self.order.shrink_to(self.order.len().max(SHRINK_MIN_CAP));
        }
    }

    /// Amortized O(1) eviction of the least-recently-seen IP using a single HashMap entry lookup.
    fn evict_oldest_o1(&mut self, protected: Option<IpKey>, entry_ts: fn(&V) -> Option<u64>) {
        while let Some((candidate, ts)) = self.order.pop_front() {
            if protected == Some(candidate) {
                continue;
            }
            if let Entry::Occupied(occ) = self.entries.entry(candidate) {
                if entry_ts(occ.get()) == Some(ts) {
                    occ.remove();
                    return;
                }
            }
        }
        // Fallback if queue was somehow drained while map still over cap.
        if let Some(&any_key) = self.entries.keys().find(|&&k| protected != Some(k)) {
            self.entries.remove(&any_key);
        }
    }

    fn compact_order(&mut self, entry_ts: fn(&V) -> Option<u64>) {
        if self.entries.is_empty() {
            self.order.clear();
            return;
        }
        let mut seen: HashSet<IpKey> = HashSet::with_capacity(self.entries.len());
        self.order.retain(|(k, ts)| {
            self.entries.get(k).and_then(entry_ts) == Some(*ts) && seen.insert(*k)
        });
    }
}

/// Ephemeral in-memory failure counter for a single jail.
///
/// Tracks only *unbanned* failing IPs within `find_time`. Once an IP hits `max_retries`,
/// it is evicted from this map and handed off to `nftables` (which owns ban expiration).
///
/// Eviction when `max_tracked_ips` is reached is amortized O(1) via an age queue so
/// distributed IP-spoofing floods cannot cause O(N²) CPU stalls. Timestamps are stored
/// as compact `u64` microsecond offsets (zero heap allocation for single-hit IPs; a
/// single boxed inline window for 2..=4 hits).
#[derive(Debug)]
pub struct FailureTracker {
    find_time_us: u64,
    max_retries: usize,
    inner: BoundedIpMap<HitWindow>,
}

impl FailureTracker {
    pub fn new(find_time: Duration, max_retries: usize, max_tracked_ips: usize) -> Self {
        Self {
            find_time_us: duration_to_us(find_time),
            max_retries: max_retries.max(1),
            inner: BoundedIpMap::new(max_tracked_ips),
        }
    }

    /// Update tracker limits in place during SIGHUP reload while preserving tracked IP windows.
    pub fn reconfigure(
        &mut self,
        find_time: Duration,
        max_retries: usize,
        max_tracked_ips: usize,
        now: Instant,
    ) {
        self.find_time_us = duration_to_us(find_time);
        self.max_retries = max_retries.max(1);
        self.inner.max_tracked_ips = max_tracked_ips.max(1);
        let now_us = self.inner.elapsed_us(now);
        self.prune_us(now_us);
        self.inner.trim_to_cap(HitWindow::back);
    }

    /// Record a failed attempt at `now`.
    /// Returns `true` if `key` reached `max_retries` within `find_time` (and removes it from RAM).
    pub fn record_failure(&mut self, key: IpKey, now: Instant) -> bool {
        if self.max_retries <= 1 {
            self.inner.entries.remove(&key);
            return true;
        }

        let now_us = self.inner.elapsed_us(now);
        let cutoff = now_us.checked_sub(self.find_time_us);

        let (inserted_new, push_order) = match self.inner.entries.entry(key) {
            Entry::Occupied(mut occ) => {
                let entry = occ.get_mut();
                let prev_back = entry.back();
                let still_alive = cutoff.map(|c| entry.prune_before(c)).unwrap_or(true);
                if !still_alive {
                    *entry = HitWindow::new(now_us);
                } else if entry.len() + 1 >= self.max_retries {
                    occ.remove();
                    return true;
                } else {
                    entry.push(now_us, self.max_retries);
                }
                // Avoid duplicate (key, now_us) entries in `order` when multiple hits share
                // the same batch timestamp, preventing O(N²) `compact_order` stalls.
                (false, prev_back != Some(now_us))
            }
            Entry::Vacant(vac) => {
                vac.insert(HitWindow::new(now_us));
                (true, true)
            }
        };

        if inserted_new {
            let find_time_us = self.find_time_us;
            self.inner.enforce_cap_with_prune(
                key,
                now_us,
                |_, window| {
                    now_us
                        .checked_sub(find_time_us)
                        .map(|c| window.prune_before(c))
                        .unwrap_or(true)
                },
                HitWindow::back,
            );
        }

        if push_order {
            self.inner.push_order(key, now_us, HitWindow::back);
        }
        false
    }

    /// Remove stale timestamps and empty IP entries older than `find_time`, and reclaim
    /// excess heap capacity after high-cardinality floods subside.
    pub fn prune(&mut self, now: Instant) {
        let now_us = self.inner.elapsed_us(now);
        self.prune_us(now_us);
    }

    fn prune_us(&mut self, now_us: u64) {
        let cutoff = now_us.checked_sub(self.find_time_us);
        self.inner.prune_us(
            now_us,
            |_, window| cutoff.map(|c| window.prune_before(c)).unwrap_or(true),
            HitWindow::back,
        );
    }

    pub fn tracked_len(&self) -> usize {
        self.inner.entries.len()
    }

    pub fn hits_capacity(&self) -> usize {
        self.inner.entries.capacity()
    }

    pub fn order_len(&self) -> usize {
        self.inner.order.len()
    }

    pub fn order_capacity(&self) -> usize {
        self.inner.order.capacity()
    }
}

/// Optional per-jail bounded in-memory repeat-offender strike tracker.
///
/// Escalates ban duration as `min(base_ban_time * multiplier^(strike - 1), max_ban_time)`
/// while repeat bans occur within `window`. Only instantiated when `ban_time_multiplier > 1.0`
/// (zero overhead when disabled). Uses the same amortized O(1) eviction bound as `FailureTracker`.
#[derive(Debug)]
pub struct EscalationTracker {
    base_ban_time: Duration,
    multiplier: f64,
    max_ban_time: Duration,
    window_us: u64,
    inner: BoundedIpMap<(u32, u64)>,
}

#[inline]
fn strike_ts(entry: &(u32, u64)) -> Option<u64> {
    Some(entry.1)
}

impl EscalationTracker {
    pub fn new(
        base_ban_time: Duration,
        multiplier: f64,
        max_ban_time: Duration,
        window: Duration,
        max_tracked_ips: usize,
    ) -> Self {
        Self {
            base_ban_time,
            multiplier: multiplier.max(1.0),
            max_ban_time: max_ban_time.max(base_ban_time),
            window_us: duration_to_us(window),
            inner: BoundedIpMap::new(max_tracked_ips),
        }
    }

    /// Preview the escalated ban duration and strike count for `key` at `now` without mutating
    /// tracker state (allowing callers to commit strikes only after `nft` succeeds).
    pub fn preview_ban(
        &self,
        key: IpKey,
        now: Instant,
        extra_pending_strikes: u32,
    ) -> (Duration, u32) {
        let now_us = self.inner.elapsed_us_readonly(now);
        let cutoff = now_us.checked_sub(self.window_us);
        let base_strike = match self.inner.entries.get(&key).copied() {
            Some((prev_count, prev_ts)) if cutoff.map(|c| prev_ts >= c).unwrap_or(true) => {
                prev_count.saturating_add(1)
            }
            _ => 1,
        };
        let strike = base_strike.saturating_add(extra_pending_strikes);
        (self.compute_duration(strike), strike)
    }

    /// Update escalation parameters in place during SIGHUP reload while preserving repeat-offender strikes.
    pub fn reconfigure(
        &mut self,
        base_ban_time: Duration,
        multiplier: f64,
        max_ban_time: Duration,
        window: Duration,
        max_tracked_ips: usize,
        now: Instant,
    ) {
        self.base_ban_time = base_ban_time;
        self.multiplier = multiplier.max(1.0);
        self.max_ban_time = max_ban_time.max(base_ban_time);
        self.window_us = duration_to_us(window);
        self.inner.max_tracked_ips = max_tracked_ips.max(1);
        let now_us = self.inner.elapsed_us(now);
        self.prune_us(now_us);
        self.inner.trim_to_cap(strike_ts);
    }

    /// Record a ban for `key` at `now` and return `(escalated_duration, strike_count)`.
    pub fn record_ban(&mut self, key: IpKey, now: Instant) -> (Duration, u32) {
        let now_us = self.inner.elapsed_us(now);
        let cutoff = now_us.checked_sub(self.window_us);

        let (strike, inserted_new, push_order) = match self.inner.entries.entry(key) {
            Entry::Occupied(mut occ) => {
                let (prev_count, prev_ts) = *occ.get();
                let next_strike = if cutoff.map(|c| prev_ts >= c).unwrap_or(true) {
                    prev_count.saturating_add(1)
                } else {
                    1
                };
                *occ.get_mut() = (next_strike, now_us);
                (next_strike, false, prev_ts != now_us)
            }
            Entry::Vacant(vac) => {
                vac.insert((1, now_us));
                (1, true, true)
            }
        };

        if inserted_new {
            let window_us = self.window_us;
            self.inner.enforce_cap_with_prune(
                key,
                now_us,
                |_, (_, ts)| {
                    now_us
                        .checked_sub(window_us)
                        .map(|c| *ts >= c)
                        .unwrap_or(true)
                },
                strike_ts,
            );
        }

        if push_order {
            self.inner.push_order(key, now_us, strike_ts);
        }

        let duration = self.compute_duration(strike);
        (duration, strike)
    }

    fn compute_duration(&self, strike: u32) -> Duration {
        let base_secs = self.base_ban_time.as_secs().max(1) as f64;
        let max_secs = self.max_ban_time.as_secs().max(1) as f64;
        let exp = strike.saturating_sub(1).min(64) as i32;
        let scaled = base_secs * self.multiplier.powi(exp);
        let clamped = if scaled.is_finite() {
            scaled.min(max_secs).max(base_secs)
        } else {
            max_secs
        };
        Duration::from_secs(clamped.round() as u64)
    }

    /// Remove strike entries older than `window` and reclaim excess capacity after floods.
    pub fn prune(&mut self, now: Instant) {
        let now_us = self.inner.elapsed_us(now);
        self.prune_us(now_us);
    }

    fn prune_us(&mut self, now_us: u64) {
        let cutoff = now_us.checked_sub(self.window_us);
        self.inner.prune_us(
            now_us,
            |_, (_, ts)| cutoff.map(|c| *ts >= c).unwrap_or(true),
            strike_ts,
        );
    }

    pub fn tracked_len(&self) -> usize {
        self.inner.entries.len()
    }

    pub fn strikes_capacity(&self) -> usize {
        self.inner.entries.capacity()
    }

    pub fn order_len(&self) -> usize {
        self.inner.order.len()
    }

    pub fn order_capacity(&self) -> usize {
        self.inner.order.capacity()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn triggers_ban_and_forgets_ip() {
        let mut tracker = FailureTracker::new(Duration::from_secs(60), 3, 100);
        let ip = IpKey::V4("203.0.113.10".parse().unwrap());
        let t0 = Instant::now();

        assert!(!tracker.record_failure(ip, t0));
        assert!(!tracker.record_failure(ip, t0 + Duration::from_secs(10)));
        assert_eq!(tracker.tracked_len(), 1);
        assert!(tracker.record_failure(ip, t0 + Duration::from_secs(20)));
        assert_eq!(tracker.tracked_len(), 0);
    }

    #[test]
    fn expires_old_attempts_outside_find_time() {
        let mut tracker = FailureTracker::new(Duration::from_secs(30), 3, 100);
        let ip = IpKey::V4("203.0.113.11".parse().unwrap());
        let t0 = Instant::now();

        assert!(!tracker.record_failure(ip, t0));
        assert!(!tracker.record_failure(ip, t0 + Duration::from_secs(10)));
        assert!(!tracker.record_failure(ip, t0 + Duration::from_secs(35)));
        assert!(tracker.record_failure(ip, t0 + Duration::from_secs(36)));
    }

    #[test]
    fn bounds_memory_and_cpu_under_ip_flood() {
        let mut tracker = FailureTracker::new(Duration::from_secs(600), 5, 1000);
        let t0 = Instant::now();
        let start = Instant::now();
        for i in 0..50_000u32 {
            let ip = IpKey::V4(std::net::Ipv4Addr::from(0x0b00_0000u32 + i));
            tracker.record_failure(ip, t0 + Duration::from_micros(i as u64));
        }
        assert!(tracker.tracked_len() <= 1000);
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "eviction took too long: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn escalation_tracker_scales_clamps_decays_and_bounds_flood() {
        let mut esc = EscalationTracker::new(
            Duration::from_secs(60),
            2.0,
            Duration::from_secs(200),
            Duration::from_secs(600),
            500,
        );
        let ip = IpKey::V4("203.0.113.50".parse().unwrap());
        let t0 = Instant::now();

        assert_eq!(esc.preview_ban(ip, t0, 0), (Duration::from_secs(60), 1));
        assert_eq!(esc.preview_ban(ip, t0, 1), (Duration::from_secs(120), 2));
        assert_eq!(esc.tracked_len(), 0);

        assert_eq!(esc.record_ban(ip, t0), (Duration::from_secs(60), 1));
        assert_eq!(
            esc.preview_ban(ip, t0 + Duration::from_secs(10), 0),
            (Duration::from_secs(120), 2)
        );
        assert_eq!(
            esc.record_ban(ip, t0 + Duration::from_secs(10)),
            (Duration::from_secs(120), 2)
        );
        // 60 * 2^2 = 240 -> clamped to max 200
        assert_eq!(
            esc.record_ban(ip, t0 + Duration::from_secs(20)),
            (Duration::from_secs(200), 3)
        );
        assert_eq!(
            esc.record_ban(ip, t0 + Duration::from_secs(30)),
            (Duration::from_secs(200), 4)
        );

        // After window expires, decays back to strike 1 (base ban_time)
        assert_eq!(
            esc.record_ban(ip, t0 + Duration::from_secs(700)),
            (Duration::from_secs(60), 1)
        );

        // Flood bounding stays <= cap in O(1)
        let start = Instant::now();
        for i in 0..20_000u32 {
            let k = IpKey::V4(std::net::Ipv4Addr::from(0x0c00_0000u32 + i));
            esc.record_ban(
                k,
                t0 + Duration::from_secs(701) + Duration::from_micros(i as u64),
            );
        }
        assert!(esc.tracked_len() <= 500);
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn handles_inline_boundary_and_heap_promotion_for_high_max_retries() {
        let t0 = Instant::now();
        let ip = IpKey::V4("203.0.113.99".parse().unwrap());

        // Single hit stays inline in HitWindow::One (zero heap allocation)
        let mut inline_tracker = FailureTracker::new(Duration::from_secs(60), 5, 100);
        assert!(!inline_tracker.record_failure(ip, t0));
        assert!(matches!(
            inline_tracker.inner.entries.get(&ip),
            Some(HitWindow::One(_))
        ));

        // Hits 2..=4 stay in MultiHits::Inline, 5th bans & removes
        for s in 1..4 {
            assert!(!inline_tracker.record_failure(ip, t0 + Duration::from_secs(s)));
        }
        assert!(matches!(
            inline_tracker.inner.entries.get(&ip),
            Some(HitWindow::Multi(m)) if matches!(m.as_ref(), MultiHits::Inline { len: 4, .. })
        ));
        assert!(inline_tracker.record_failure(ip, t0 + Duration::from_secs(4)));
        assert_eq!(inline_tracker.tracked_len(), 0);

        // max_retries = 8 promotes cleanly from Inline to Heap on 5th hit and expires old hits
        let mut heap_tracker = FailureTracker::new(Duration::from_secs(30), 8, 100);
        for s in 0..7 {
            assert!(!heap_tracker.record_failure(ip, t0 + Duration::from_secs(s)));
        }
        assert!(matches!(
            heap_tracker.inner.entries.get(&ip),
            Some(HitWindow::Multi(m)) if matches!(m.as_ref(), MultiHits::Heap(q) if q.len() == 7)
        ));
        // Advance past the first 3 hits (t=0,1,2) so 4 remain (t=3,4,5,6), plus 1 new -> 5 (not banned yet)
        assert!(!heap_tracker.record_failure(ip, t0 + Duration::from_millis(32_500)));
        // 3 more hits before t=3s expires keep t=3..=6 in window -> 4 + 4 = 8 -> ban triggered
        assert!(!heap_tracker.record_failure(ip, t0 + Duration::from_millis(32_600)));
        assert!(!heap_tracker.record_failure(ip, t0 + Duration::from_millis(32_700)));
        assert!(heap_tracker.record_failure(ip, t0 + Duration::from_millis(32_800)));
        assert_eq!(heap_tracker.tracked_len(), 0);
    }
}
