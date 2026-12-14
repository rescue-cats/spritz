use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use spritz_proto::util::read_regular_utf8_file_bounded;

use crate::config::CloudConfig;
use crate::sync::{atomic_write_file_mode, redact_url_for_log};

pub const CLOUD_STATUS_SCHEMA_VERSION: u8 = 1;
const MAX_STATE_FILE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FeedHealth {
    pub last_sync_unix: Option<u64>,
    pub last_outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub v4_cidrs: usize,
    pub v6_cidrs: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_serial: Option<u64>,
    pub consecutive_failures: u32,
    pub sync_updated_total: u64,
    pub sync_not_modified_total: u64,
    pub sync_error_total: u64,
    #[serde(default)]
    pub sync_auth_error_total: u64,
}

impl Default for FeedHealth {
    fn default() -> Self {
        Self {
            last_sync_unix: None,
            last_outcome: "pending".into(),
            last_error: None,
            v4_cidrs: 0,
            v6_cidrs: 0,
            signature_serial: None,
            consecutive_failures: 0,
            sync_updated_total: 0,
            sync_not_modified_total: 0,
            sync_error_total: 0,
            sync_auth_error_total: 0,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct IpcHealth {
    pub ban_events_total: u64,
    pub status_events_total: u64,
    pub invalid_datagrams_total: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_event_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_core_active_bans: Option<usize>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebhookHealth {
    pub delivered_total: u64,
    pub error_total: u64,
    pub rate_limited_total: u64,
    pub queue_dropped_total: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpstreamHealth {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    pub batches_sent_total: u64,
    pub batches_failed_total: u64,
    #[serde(default)]
    pub batches_rejected_total: u64,
    pub events_sent_total: u64,
    pub events_dropped_total: u64,
    pub consecutive_failures: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_success_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CloudStatusSnapshot {
    pub schema_version: u8,
    pub version: String,
    pub started_at_unix: u64,
    pub updated_at_unix: u64,
    pub output_dir: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal_socket: Option<String>,
    pub feeds: BTreeMap<String, FeedHealth>,
    pub ipc: IpcHealth,
    pub webhooks: BTreeMap<String, WebhookHealth>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream: Option<UpstreamHealth>,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn get_or_insert_str<'a, V: Default>(map: &'a mut BTreeMap<String, V>, key: &str) -> &'a mut V {
    if !map.contains_key(key) {
        map.insert(key.to_owned(), V::default());
    }
    map.get_mut(key).expect("key was just inserted")
}

pub struct CloudTelemetry {
    inner: Mutex<CloudStatusSnapshot>,
    dirty: AtomicBool,
    // Lock-free IPC hot-path counters merged into `snapshot()`.
    ipc_ban_events: AtomicU64,
    ipc_status_events: AtomicU64,
    ipc_invalid_datagrams: AtomicU64,
    ipc_last_event_unix: AtomicU64,
    ipc_has_core_active_bans: AtomicBool,
    ipc_last_core_active_bans: AtomicUsize,
}

impl CloudTelemetry {
    pub fn new(version: &str, cfg: &CloudConfig) -> Self {
        let now = now_unix();
        let mut feeds = BTreeMap::new();
        for f in &cfg.feeds {
            feeds.insert(f.name.clone(), FeedHealth::default());
        }
        let mut webhooks = BTreeMap::new();
        for w in &cfg.webhooks {
            webhooks.insert(w.name.clone(), WebhookHealth::default());
        }
        let upstream = cfg.upstream.as_ref().map(|u| UpstreamHealth {
            url: redact_url_for_log(&u.url),
            node_id: u.node_id.clone(),
            batches_sent_total: 0,
            batches_failed_total: 0,
            batches_rejected_total: 0,
            events_sent_total: 0,
            events_dropped_total: 0,
            consecutive_failures: 0,
            last_success_unix: None,
            last_error: None,
        });
        Self {
            inner: Mutex::new(CloudStatusSnapshot {
                schema_version: CLOUD_STATUS_SCHEMA_VERSION,
                version: version.to_string(),
                started_at_unix: now,
                updated_at_unix: now,
                output_dir: cfg.output_dir.display().to_string(),
                signal_socket: cfg.signal_socket.as_ref().map(|p| p.display().to_string()),
                feeds,
                ipc: IpcHealth::default(),
                webhooks,
                upstream,
            }),
            dirty: AtomicBool::new(true),
            ipc_ban_events: AtomicU64::new(0),
            ipc_status_events: AtomicU64::new(0),
            ipc_invalid_datagrams: AtomicU64::new(0),
            ipc_last_event_unix: AtomicU64::new(0),
            ipc_has_core_active_bans: AtomicBool::new(false),
            ipc_last_core_active_bans: AtomicUsize::new(0),
        }
    }

    pub fn apply_reload(&self, cfg: &CloudConfig) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.output_dir = cfg.output_dir.display().to_string();
        guard.signal_socket = cfg.signal_socket.as_ref().map(|p| p.display().to_string());

        let mut new_feeds = BTreeMap::new();
        for f in &cfg.feeds {
            let entry = guard.feeds.remove(&f.name).unwrap_or_default();
            new_feeds.insert(f.name.clone(), entry);
        }
        guard.feeds = new_feeds;

        let mut new_webhooks = BTreeMap::new();
        for w in &cfg.webhooks {
            let entry = guard.webhooks.remove(&w.name).unwrap_or_default();
            new_webhooks.insert(w.name.clone(), entry);
        }
        guard.webhooks = new_webhooks;

        guard.upstream = cfg.upstream.as_ref().map(|u| {
            let redacted = redact_url_for_log(&u.url);
            match guard.upstream.take() {
                Some(mut prev) if prev.url == redacted => {
                    prev.node_id = u.node_id.clone();
                    prev
                }
                _ => UpstreamHealth {
                    url: redacted,
                    node_id: u.node_id.clone(),
                    batches_sent_total: 0,
                    batches_failed_total: 0,
                    batches_rejected_total: 0,
                    events_sent_total: 0,
                    events_dropped_total: 0,
                    consecutive_failures: 0,
                    last_success_unix: None,
                    last_error: None,
                },
            }
        });
        guard.updated_at_unix = now_unix();
        self.dirty.store(true, Ordering::Release);
    }

    pub fn record_feed_updated(
        &self,
        feed: &str,
        v4_cidrs: usize,
        v6_cidrs: usize,
        signature_serial: Option<u64>,
    ) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let ts = now_unix();
        let entry = get_or_insert_str(&mut guard.feeds, feed);
        entry.last_sync_unix = Some(ts);
        entry.last_outcome = "updated".into();
        entry.last_error = None;
        entry.v4_cidrs = v4_cidrs;
        entry.v6_cidrs = v6_cidrs;
        entry.signature_serial = signature_serial;
        entry.consecutive_failures = 0;
        entry.sync_updated_total = entry.sync_updated_total.saturating_add(1);
        guard.updated_at_unix = ts;
        self.dirty.store(true, Ordering::Release);
    }

    pub fn record_feed_not_modified(&self, feed: &str) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let ts = now_unix();
        let entry = get_or_insert_str(&mut guard.feeds, feed);
        entry.last_sync_unix = Some(ts);
        entry.last_outcome = "not_modified".into();
        entry.last_error = None;
        entry.consecutive_failures = 0;
        entry.sync_not_modified_total = entry.sync_not_modified_total.saturating_add(1);
        guard.updated_at_unix = ts;
        self.dirty.store(true, Ordering::Release);
    }

    pub fn record_feed_error(&self, feed: &str, err: &str, consecutive_failures: u32) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let ts = now_unix();
        let entry = get_or_insert_str(&mut guard.feeds, feed);
        let is_401 = err.contains("HTTP 401");
        let is_403 = err.contains("HTTP 403");
        entry.last_outcome = if is_401 {
            "unauthorized".into()
        } else if is_403 {
            "forbidden".into()
        } else {
            "error".into()
        };
        entry.last_error = Some(truncate_error(err));
        entry.consecutive_failures = consecutive_failures;
        entry.sync_error_total = entry.sync_error_total.saturating_add(1);
        if is_401 || is_403 {
            entry.sync_auth_error_total = entry.sync_auth_error_total.saturating_add(1);
        }
        guard.updated_at_unix = ts;
        self.dirty.store(true, Ordering::Release);
    }

    pub fn record_ipc_ban(&self) {
        self.ipc_ban_events.fetch_add(1, Ordering::Relaxed);
        self.ipc_last_event_unix
            .store(now_unix(), Ordering::Relaxed);
        self.dirty.store(true, Ordering::Release);
    }

    pub fn record_ipc_status(&self, active_bans: usize) {
        self.ipc_status_events.fetch_add(1, Ordering::Relaxed);
        self.ipc_last_event_unix
            .store(now_unix(), Ordering::Relaxed);
        self.ipc_last_core_active_bans
            .store(active_bans, Ordering::Relaxed);
        self.ipc_has_core_active_bans.store(true, Ordering::Release);
        self.dirty.store(true, Ordering::Release);
    }

    pub fn record_ipc_invalid(&self) {
        self.ipc_invalid_datagrams.fetch_add(1, Ordering::Relaxed);
        self.dirty.store(true, Ordering::Release);
    }

    pub fn record_webhook_ok(&self, name: &str) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let entry = get_or_insert_str(&mut guard.webhooks, name);
        entry.delivered_total = entry.delivered_total.saturating_add(1);
        entry.last_error = None;
        guard.updated_at_unix = now_unix();
        self.dirty.store(true, Ordering::Release);
    }

    pub fn record_webhook_error(&self, name: &str, err: &str) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let entry = get_or_insert_str(&mut guard.webhooks, name);
        entry.error_total = entry.error_total.saturating_add(1);
        entry.last_error = Some(truncate_error(err));
        guard.updated_at_unix = now_unix();
        self.dirty.store(true, Ordering::Release);
    }

    pub fn record_webhook_rate_limited(&self, name: &str) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let entry = get_or_insert_str(&mut guard.webhooks, name);
        entry.rate_limited_total = entry.rate_limited_total.saturating_add(1);
        guard.updated_at_unix = now_unix();
        self.dirty.store(true, Ordering::Release);
    }

    pub fn record_webhook_queue_dropped(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for entry in guard.webhooks.values_mut() {
            entry.queue_dropped_total = entry.queue_dropped_total.saturating_add(1);
        }
        guard.updated_at_unix = now_unix();
        self.dirty.store(true, Ordering::Release);
    }

    pub fn record_upstream_ok(&self, events_count: usize) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let ts = now_unix();
        if let Some(ref mut up) = guard.upstream {
            up.batches_sent_total = up.batches_sent_total.saturating_add(1);
            up.events_sent_total = up.events_sent_total.saturating_add(events_count as u64);
            up.consecutive_failures = 0;
            up.last_success_unix = Some(ts);
            up.last_error = None;
        }
        guard.updated_at_unix = ts;
        self.dirty.store(true, Ordering::Release);
    }

    pub fn record_upstream_error(&self, err: &str, consecutive_failures: u32) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref mut up) = guard.upstream {
            up.batches_failed_total = up.batches_failed_total.saturating_add(1);
            up.consecutive_failures = consecutive_failures;
            up.last_error = Some(truncate_error(err));
        }
        guard.updated_at_unix = now_unix();
        self.dirty.store(true, Ordering::Release);
    }

    pub fn record_upstream_rejected(&self, events_count: usize, err: &str) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref mut up) = guard.upstream {
            up.batches_rejected_total = up.batches_rejected_total.saturating_add(1);
            up.events_dropped_total = up.events_dropped_total.saturating_add(events_count as u64);
            up.consecutive_failures = 0;
            up.last_error = Some(truncate_error(err));
        }
        guard.updated_at_unix = now_unix();
        self.dirty.store(true, Ordering::Release);
    }

    pub fn record_upstream_dropped(&self, count: usize) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref mut up) = guard.upstream {
            up.events_dropped_total = up.events_dropped_total.saturating_add(count as u64);
        }
        guard.updated_at_unix = now_unix();
        self.dirty.store(true, Ordering::Release);
    }

    pub fn snapshot(&self) -> CloudStatusSnapshot {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let last_event = self.ipc_last_event_unix.load(Ordering::Relaxed);
        guard.ipc = IpcHealth {
            ban_events_total: self.ipc_ban_events.load(Ordering::Relaxed),
            status_events_total: self.ipc_status_events.load(Ordering::Relaxed),
            invalid_datagrams_total: self.ipc_invalid_datagrams.load(Ordering::Relaxed),
            last_event_unix: (last_event != 0).then_some(last_event),
            last_core_active_bans: self
                .ipc_has_core_active_bans
                .load(Ordering::Acquire)
                .then(|| self.ipc_last_core_active_bans.load(Ordering::Relaxed)),
        };
        guard.updated_at_unix = now_unix();
        guard.clone()
    }

    pub fn flush_if_dirty(
        &self,
        state_path: Option<&Path>,
        metrics_path: Option<&Path>,
        force: bool,
    ) -> Result<(), String> {
        if state_path.is_none() && metrics_path.is_none() {
            return Ok(());
        }
        if !force && !self.dirty.swap(false, Ordering::AcqRel) {
            return Ok(());
        }
        if force {
            self.dirty.store(false, Ordering::Release);
        }
        let snap = self.snapshot();
        let mut errors: Vec<String> = Vec::new();
        if let Some(path) = state_path {
            if let Err(e) = write_state_file(path, &snap) {
                errors.push(e);
            }
        }
        if let Some(path) = metrics_path {
            if let Err(e) = write_metrics_file(path, &snap) {
                errors.push(e);
            }
        }
        if !errors.is_empty() {
            // Re-arm dirty so transient I/O errors are retried on the next flush interval.
            self.dirty.store(true, Ordering::Release);
            return Err(errors.join("; "));
        }
        Ok(())
    }
}

fn ensure_parent_dir(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create '{}': {e}", parent.display()))?;
    }
    Ok(())
}

fn write_state_file(path: &Path, snap: &CloudStatusSnapshot) -> Result<(), String> {
    ensure_parent_dir(path)?;
    let body = serde_json::to_vec_pretty(snap)
        .map_err(|e| format!("failed to serialize cloud status JSON: {e}"))?;
    atomic_write_file_mode(path, &body, 0o640)
}

fn write_metrics_file(path: &Path, snap: &CloudStatusSnapshot) -> Result<(), String> {
    ensure_parent_dir(path)?;
    let body = render_prometheus(snap);
    atomic_write_file_mode(path, body.as_bytes(), 0o644)
}

pub fn load_status_snapshot(path: &Path) -> Result<CloudStatusSnapshot, String> {
    let raw = read_regular_utf8_file_bounded(path, MAX_STATE_FILE_BYTES, "cloud status file")?;
    serde_json::from_str(&raw)
        .map_err(|e| format!("failed to parse cloud status '{}': {e}", path.display()))
}

fn truncate_error(err: &str) -> String {
    const MAX_LEN: usize = 256;
    let cleaned: String = err
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_LEN)
        .collect();
    cleaned
}

struct PromLabel<'a>(&'a str);

impl fmt::Display for PromLabel<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for c in self.0.chars() {
            match c {
                '\\' => f.write_str("\\\\")?,
                '"' => f.write_str("\\\"")?,
                '\n' => f.write_str("\\n")?,
                _ => f.write_char(c)?,
            }
        }
        Ok(())
    }
}

pub fn render_prometheus(snap: &CloudStatusSnapshot) -> String {
    let mut out = String::with_capacity(2048);
    let _ = writeln!(
        out,
        "# HELP spritz_cloud_up Whether spritz-cloud status snapshot is present."
    );
    let _ = writeln!(out, "# TYPE spritz_cloud_up gauge");
    let _ = writeln!(out, "spritz_cloud_up 1");

    let _ = writeln!(
        out,
        "# HELP spritz_cloud_started_timestamp_seconds Unix timestamp when spritz-cloud started."
    );
    let _ = writeln!(out, "# TYPE spritz_cloud_started_timestamp_seconds gauge");
    let _ = writeln!(
        out,
        "spritz_cloud_started_timestamp_seconds {}",
        snap.started_at_unix
    );

    let _ = writeln!(
        out,
        "# HELP spritz_cloud_updated_timestamp_seconds Unix timestamp of the latest spritz-cloud status update."
    );
    let _ = writeln!(out, "# TYPE spritz_cloud_updated_timestamp_seconds gauge");
    let _ = writeln!(
        out,
        "spritz_cloud_updated_timestamp_seconds {}",
        snap.updated_at_unix
    );

    if !snap.feeds.is_empty() {
        let _ = writeln!(
            out,
            "# HELP spritz_cloud_feed_v4_cidrs Number of validated IPv4 CIDRs in the latest synced feed."
        );
        let _ = writeln!(out, "# TYPE spritz_cloud_feed_v4_cidrs gauge");
        for (name, f) in &snap.feeds {
            let lbl = PromLabel(name);
            let _ = writeln!(
                out,
                "spritz_cloud_feed_v4_cidrs{{feed=\"{lbl}\"}} {}",
                f.v4_cidrs
            );
        }

        let _ = writeln!(
            out,
            "# HELP spritz_cloud_feed_v6_cidrs Number of validated IPv6 CIDRs in the latest synced feed."
        );
        let _ = writeln!(out, "# TYPE spritz_cloud_feed_v6_cidrs gauge");
        for (name, f) in &snap.feeds {
            let lbl = PromLabel(name);
            let _ = writeln!(
                out,
                "spritz_cloud_feed_v6_cidrs{{feed=\"{lbl}\"}} {}",
                f.v6_cidrs
            );
        }

        let _ = writeln!(
            out,
            "# HELP spritz_cloud_feed_last_sync_timestamp_seconds Unix timestamp of the last successful sync."
        );
        let _ = writeln!(
            out,
            "# TYPE spritz_cloud_feed_last_sync_timestamp_seconds gauge"
        );
        for (name, f) in &snap.feeds {
            let lbl = PromLabel(name);
            let _ = writeln!(
                out,
                "spritz_cloud_feed_last_sync_timestamp_seconds{{feed=\"{lbl}\"}} {}",
                f.last_sync_unix.unwrap_or(0)
            );
        }

        let _ = writeln!(
            out,
            "# HELP spritz_cloud_feed_consecutive_failures Consecutive HTTPS sync failures for a feed."
        );
        let _ = writeln!(out, "# TYPE spritz_cloud_feed_consecutive_failures gauge");
        for (name, f) in &snap.feeds {
            let lbl = PromLabel(name);
            let _ = writeln!(
                out,
                "spritz_cloud_feed_consecutive_failures{{feed=\"{lbl}\"}} {}",
                f.consecutive_failures
            );
        }

        let _ = writeln!(
            out,
            "# HELP spritz_cloud_feed_sync_total Total feed sync attempts by outcome."
        );
        let _ = writeln!(out, "# TYPE spritz_cloud_feed_sync_total counter");
        for (name, f) in &snap.feeds {
            let lbl = PromLabel(name);
            let _ = writeln!(
                out,
                "spritz_cloud_feed_sync_total{{feed=\"{lbl}\",outcome=\"updated\"}} {}",
                f.sync_updated_total
            );
            let _ = writeln!(
                out,
                "spritz_cloud_feed_sync_total{{feed=\"{lbl}\",outcome=\"not_modified\"}} {}",
                f.sync_not_modified_total
            );
            let _ = writeln!(
                out,
                "spritz_cloud_feed_sync_total{{feed=\"{lbl}\",outcome=\"error\"}} {}",
                f.sync_error_total
            );
            let _ = writeln!(
                out,
                "spritz_cloud_feed_sync_total{{feed=\"{lbl}\",outcome=\"auth_error\"}} {}",
                f.sync_auth_error_total
            );
        }
    }

    let _ = writeln!(
        out,
        "# HELP spritz_cloud_ipc_events_total Total local AF_UNIX IPC datagrams processed by type."
    );
    let _ = writeln!(out, "# TYPE spritz_cloud_ipc_events_total counter");
    let _ = writeln!(
        out,
        "spritz_cloud_ipc_events_total{{type=\"ban\"}} {}",
        snap.ipc.ban_events_total
    );
    let _ = writeln!(
        out,
        "spritz_cloud_ipc_events_total{{type=\"status\"}} {}",
        snap.ipc.status_events_total
    );
    let _ = writeln!(
        out,
        "spritz_cloud_ipc_events_total{{type=\"invalid\"}} {}",
        snap.ipc.invalid_datagrams_total
    );

    if !snap.webhooks.is_empty() {
        let _ = writeln!(
            out,
            "# HELP spritz_cloud_webhook_deliveries_total Total webhook deliveries by outcome."
        );
        let _ = writeln!(out, "# TYPE spritz_cloud_webhook_deliveries_total counter");
        for (name, w) in &snap.webhooks {
            let lbl = PromLabel(name);
            let _ = writeln!(
                out,
                "spritz_cloud_webhook_deliveries_total{{webhook=\"{lbl}\",outcome=\"ok\"}} {}",
                w.delivered_total
            );
            let _ = writeln!(
                out,
                "spritz_cloud_webhook_deliveries_total{{webhook=\"{lbl}\",outcome=\"error\"}} {}",
                w.error_total
            );
            let _ = writeln!(
                out,
                "spritz_cloud_webhook_deliveries_total{{webhook=\"{lbl}\",outcome=\"rate_limited\"}} {}",
                w.rate_limited_total
            );
            let _ = writeln!(
                out,
                "spritz_cloud_webhook_deliveries_total{{webhook=\"{lbl}\",outcome=\"queue_dropped\"}} {}",
                w.queue_dropped_total
            );
        }
    }

    if let Some(ref up) = snap.upstream {
        let _ = writeln!(
            out,
            "# HELP spritz_cloud_upstream_batches_total Total batched HTTPS upstream signal uploads by outcome."
        );
        let _ = writeln!(out, "# TYPE spritz_cloud_upstream_batches_total counter");
        let _ = writeln!(
            out,
            "spritz_cloud_upstream_batches_total{{outcome=\"ok\"}} {}",
            up.batches_sent_total
        );
        let _ = writeln!(
            out,
            "spritz_cloud_upstream_batches_total{{outcome=\"error\"}} {}",
            up.batches_failed_total
        );
        let _ = writeln!(
            out,
            "spritz_cloud_upstream_batches_total{{outcome=\"rejected\"}} {}",
            up.batches_rejected_total
        );
        let _ = writeln!(
            out,
            "# HELP spritz_cloud_upstream_events_sent_total Total IPC events uploaded to upstream."
        );
        let _ = writeln!(
            out,
            "# TYPE spritz_cloud_upstream_events_sent_total counter"
        );
        let _ = writeln!(
            out,
            "spritz_cloud_upstream_events_sent_total {}",
            up.events_sent_total
        );
        let _ = writeln!(
            out,
            "# HELP spritz_cloud_upstream_events_dropped_total Total IPC events dropped due to upstream queue/buffer caps."
        );
        let _ = writeln!(
            out,
            "# TYPE spritz_cloud_upstream_events_dropped_total counter"
        );
        let _ = writeln!(
            out,
            "spritz_cloud_upstream_events_dropped_total {}",
            up.events_dropped_total
        );
        let _ = writeln!(
            out,
            "# HELP spritz_cloud_upstream_consecutive_failures Consecutive upstream batch upload failures."
        );
        let _ = writeln!(
            out,
            "# TYPE spritz_cloud_upstream_consecutive_failures gauge"
        );
        let _ = writeln!(
            out,
            "spritz_cloud_upstream_consecutive_failures {}",
            up.consecutive_failures
        );
    }

    out
}

pub fn render_human_status(snap: &CloudStatusSnapshot) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "spritz-cloud {}", snap.version);
    let _ = writeln!(out, "Output dir:    {}", snap.output_dir);
    let _ = writeln!(
        out,
        "Signal socket: {}",
        snap.signal_socket.as_deref().unwrap_or("disabled")
    );
    let _ = writeln!(
        out,
        "IPC events:    ban={} status={} invalid={}",
        snap.ipc.ban_events_total, snap.ipc.status_events_total, snap.ipc.invalid_datagrams_total
    );

    if !snap.feeds.is_empty() {
        let _ = writeln!(out, "\nFeeds ({}):", snap.feeds.len());
        let _ = writeln!(
            out,
            "{:<24} {:<13} {:>8} {:>8} {:>10} {:>6}",
            "NAME", "STATE", "V4", "V6", "SERIAL", "FAILS"
        );
        for (name, f) in &snap.feeds {
            let serial = f
                .signature_serial
                .map(|s| s.to_string())
                .unwrap_or_else(|| "-".into());
            let _ = writeln!(
                out,
                "{:<24} {:<13} {:>8} {:>8} {:>10} {:>6}",
                name, f.last_outcome, f.v4_cidrs, f.v6_cidrs, serial, f.consecutive_failures
            );
            if f.last_outcome == "unauthorized" || f.last_outcome == "forbidden" {
                let _ = writeln!(
                    out,
                    "  [entitlement/auth error] {}: check token validity or subscription scope",
                    f.last_error.as_deref().unwrap_or(&f.last_outcome)
                );
            }
        }
    }

    if !snap.webhooks.is_empty() {
        let _ = writeln!(out, "\nWebhooks ({}):", snap.webhooks.len());
        let _ = writeln!(
            out,
            "{:<24} {:>8} {:>8} {:>12} {:>10}",
            "NAME", "OK", "ERRORS", "RATE_LIMITED", "DROPPED"
        );
        for (name, w) in &snap.webhooks {
            let _ = writeln!(
                out,
                "{:<24} {:>8} {:>8} {:>12} {:>10}",
                name, w.delivered_total, w.error_total, w.rate_limited_total, w.queue_dropped_total
            );
        }
    }

    if let Some(ref up) = snap.upstream {
        let _ = writeln!(out, "\nUpstream:");
        let _ = writeln!(
            out,
            "  url={} node_id={} batches_ok={} batches_err={} batches_rejected={} events_sent={} dropped={} fails={}",
            up.url,
            up.node_id.as_deref().unwrap_or("anonymous"),
            up.batches_sent_total,
            up.batches_failed_total,
            up.batches_rejected_total,
            up.events_sent_total,
            up.events_dropped_total,
            up.consecutive_failures
        );
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telemetry_tracks_counters_flushes_atomically_and_renders_prometheus() {
        let cfg = CloudConfig::from_toml_str(
            r#"
[global]
output_dir = "/tmp/feeds"
signal_socket = "/tmp/signals.sock"

[feeds.community]
url = "https://feeds.example.invalid/community.list"

[webhooks.ops]
url = "https://hooks.example.invalid/services/T/B/X"

[upstream]
url = "https://hub.example.invalid/v1/signals"
node_id = "edge-01"
"#,
        )
        .unwrap();

        let tel = CloudTelemetry::new("2.1.0", &cfg);
        tel.record_feed_updated("community", 120, 4, Some(42));
        tel.record_ipc_ban();
        tel.record_ipc_status(7);
        tel.record_ipc_invalid();
        tel.record_webhook_ok("ops");
        tel.record_webhook_rate_limited("ops");
        tel.record_upstream_ok(5);
        tel.record_upstream_dropped(1);

        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("status.json");
        let prom_path = dir.path().join("spritz-cloud.prom");
        tel.flush_if_dirty(Some(&state_path), Some(&prom_path), false)
            .unwrap();

        let loaded = load_status_snapshot(&state_path).unwrap();
        assert_eq!(loaded.feeds["community"].v4_cidrs, 120);
        assert_eq!(loaded.feeds["community"].signature_serial, Some(42));
        assert_eq!(loaded.ipc.ban_events_total, 1);
        assert_eq!(loaded.ipc.last_core_active_bans, Some(7));
        assert_eq!(loaded.webhooks["ops"].delivered_total, 1);
        assert_eq!(loaded.webhooks["ops"].rate_limited_total, 1);
        assert_eq!(loaded.upstream.as_ref().unwrap().events_sent_total, 5);
        assert_eq!(
            loaded.upstream.as_ref().unwrap().url,
            "https://hub.example.invalid"
        );

        let prom = fs::read_to_string(&prom_path).unwrap();
        assert!(prom.contains("spritz_cloud_up 1"));
        assert!(prom.contains("spritz_cloud_feed_v4_cidrs{feed=\"community\"} 120"));
        assert!(prom.contains("spritz_cloud_ipc_events_total{type=\"ban\"} 1"));
        assert!(prom
            .contains("spritz_cloud_webhook_deliveries_total{webhook=\"ops\",outcome=\"ok\"} 1"));
        assert!(prom.contains("spritz_cloud_upstream_events_sent_total 5"));

        let human = render_human_status(&loaded);
        assert!(human.contains("community"));
        assert!(human.contains("edge-01"));

        // Verify 401/403 entitlement errors are classified distinctly in status & Prometheus.
        tel.record_feed_error(
            "community",
            "HTTP 403 while fetching 'https://hub.example.invalid'",
            1,
        );
        let snap_403 = tel.snapshot();
        assert_eq!(snap_403.feeds["community"].last_outcome, "forbidden");
        assert_eq!(snap_403.feeds["community"].sync_auth_error_total, 1);
        assert!(render_prometheus(&snap_403)
            .contains("spritz_cloud_feed_sync_total{feed=\"community\",outcome=\"auth_error\"} 1"));
        assert!(render_human_status(&snap_403).contains("[entitlement/auth error]"));
    }
}
